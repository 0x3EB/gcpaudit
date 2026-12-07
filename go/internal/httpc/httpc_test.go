package httpc

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gcpaudit/internal/j"
	"gcpaudit/internal/netx"
)

// tokens : source de jetons de test (jeton numéroté, rafraîchissable, erreurs programmées).
type tokens struct {
	mu          sync.Mutex
	gen         int
	refreshable bool
	errs        []error // erreurs renvoyées par les prochains Token(), dans l'ordre
	permanent   error   // erreur renvoyée à chaque Token()
	invalidated int
	calls       int
}

func (s *tokens) Token() (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	if s.permanent != nil {
		return "", s.permanent
	}
	if len(s.errs) > 0 {
		e := s.errs[0]
		s.errs = s.errs[1:]
		return "", e
	}
	return fmt.Sprintf("tok%d", s.gen), nil
}

func (s *tokens) Invalidate() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.refreshable {
		return false
	}
	s.invalidated++
	s.gen++
	return true
}

func client(hc *http.Client, ts TokenSource) (*Client, *sleeper) {
	c := New(hc, ts)
	sl := &sleeper{}
	c.sleep = sl.sleep
	return c, sl
}

func status(r *j.OMap) string  { return j.Of(r).G("status").Str() }
func errText(r *j.OMap) string { return j.Of(r).G("error").Str() }

func TestUnauthorizedRefresh(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		if r.Header.Get("Authorization") != "Bearer tok1" || r.URL.Path == "/always401" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(401)
			io.WriteString(w, `{"error": {"code": 401, "message": "Request had invalid authentication credentials.", "status": "UNAUTHENTICATED"}}`)
			return
		}
		io.WriteString(w, `{"ok": 1}`)
	}))
	defer srv.Close()

	// jeton expiré côté serveur : rafraîchi, requête rejouée ; le 401 n'est pas compté
	ts := &tokens{refreshable: true}
	c, sl := client(srv.Client(), ts)
	if r := c.Get(srv.URL+"/x", nil); marshal(r) != `{"status":"ok","data":{"ok":1}}` {
		t.Errorf("après rafraîchissement : %s", marshal(r))
	}
	if marshal(c.Stats()) != `{"200":1}` || ts.invalidated != 1 || atomic.LoadInt32(&hits) != 2 || len(sl.got()) != 0 {
		t.Errorf("stats %v, invalidations %d, requêtes %d, attentes %v", c.Stats(), ts.invalidated, hits, sl.got())
	}

	// 401 persistant : 2 rafraîchissements au plus (google-auth), puis refus
	atomic.StoreInt32(&hits, 0)
	ts = &tokens{refreshable: true}
	c, _ = client(srv.Client(), ts)
	r := c.Get(srv.URL+"/always401", nil)
	if status(r) != "denied" || errText(r) != "Request had invalid authentication credentials." || atomic.LoadInt32(&hits) != 3 ||
		ts.invalidated != 2 || marshal(c.Stats()) != `{"401":1}` {
		t.Errorf("401 persistant : %s, %d requêtes, %d invalidations, stats %v", marshal(r), hits, ts.invalidated, c.Stats())
	}

	// jeton brut (non rafraîchissable) : un seul essai
	atomic.StoreInt32(&hits, 0)
	c, _ = client(srv.Client(), &tokens{gen: 7})
	if r := c.Get(srv.URL+"/x", nil); status(r) != "denied" || atomic.LoadInt32(&hits) != 1 {
		t.Errorf("jeton brut : %s, %d requêtes", marshal(r), hits)
	}

	// rafraîchissement refusé définitivement après un 401 : session expirée, plus aucun appel
	atomic.StoreInt32(&hits, 0)
	c, _ = client(srv.Client(), &refuseAfterInvalidate{tokens: &tokens{}})
	r = c.Get(srv.URL+"/always401", nil)
	if !strings.HasPrefix(errText(r), "jeton indisponible (session expirée ?) : RefreshError: ") || atomic.LoadInt32(&hits) != 1 ||
		marshal(c.Stats()) != `{"exception":1}` || c.AuthFailed() == "" {
		t.Errorf("rafraîchissement refusé : %s, %d requêtes, stats %v", marshal(r), hits, c.Stats())
	}
}

// genTokens : source à génération, comme auth.Source : InvalidateToken(old) n'efface que si old est encore le
// jeton courant.
type genTokens struct {
	mu          sync.Mutex
	cur         string
	gen         int
	invalidates int
	olds        []string
}

func (s *genTokens) Token() (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cur == "" {
		s.gen++
		s.cur = fmt.Sprintf("tok%d", s.gen)
	}
	return s.cur, nil
}

func (s *genTokens) Invalidate() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.invalidates++
	s.cur = ""
	return true
}

func (s *genTokens) InvalidateToken(old string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.olds = append(s.olds, old)
	if s.cur == old {
		s.cur = ""
	}
	return true
}

// 401 concurrents pour le même jeton : InvalidateToken(jeton envoyé), un seul nouveau jeton (pas de série).
func TestInvalidateTokenConcurrent(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok2" {
			w.WriteHeader(401)
			io.WriteString(w, `{"error": {"code": 401, "message": "expired"}}`)
			return
		}
		io.WriteString(w, `{"ok": 1}`)
	}))
	defer srv.Close()
	ts := &genTokens{}
	ts.Token() // tok1, que le serveur refuse
	c, _ := client(srv.Client(), ts)
	var wg sync.WaitGroup
	res := make([]*j.OMap, 16)
	for i := range res {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res[i] = c.Get(srv.URL+"/x", nil)
		}()
	}
	wg.Wait()
	for _, r := range res {
		if status(r) != "ok" {
			t.Fatalf("résultat %s", marshal(r))
		}
	}
	bad := len(ts.olds) == 0
	for _, o := range ts.olds {
		bad = bad || o != "tok1" // seul le jeton refusé est invalidé ; les retardataires partent avec tok2
	}
	if bad || ts.gen != 2 || ts.invalidates != 0 || c.Stats()["200"] != 16 || len(c.Stats()) != 1 {
		t.Errorf("jetons obtenus %d, Invalidate %d, InvalidateToken %v, stats %v", ts.gen, ts.invalidates, ts.olds, c.Stats())
	}
}

// permErr : erreur de jeton typée comme celles du paquet auth (interface Permanent).
type permErr struct {
	msg  string
	perm bool
}

func (e permErr) Error() string   { return e.msg }
func (e permErr) Permanent() bool { return e.perm }

// refuseAfterInvalidate : jeton valide, puis refresh token révoqué au premier rafraîchissement.
type refuseAfterInvalidate struct {
	*tokens
	bad bool
}

func (s *refuseAfterInvalidate) Token() (string, error) {
	if s.bad {
		return "", errors.New("obtention du jeton refusée (HTTP 400) : Token has been expired or revoked.")
	}
	return s.tokens.Token()
}

func (s *refuseAfterInvalidate) Invalidate() bool {
	s.bad = true
	return true
}

func TestFatalNetworkErrors(t *testing.T) {
	// faux proxy : 407 au CONNECT
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Proxy-Authenticate", "Negotiate")
		w.Header().Add("Proxy-Authenticate", "NTLM")
		w.WriteHeader(http.StatusProxyAuthRequired)
	}))
	defer proxy.Close()
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer tlsSrv.Close()
	tlsSrv.Config.ErrorLog = log.New(io.Discard, "", 0) // « TLS handshake error » attendu

	viaNetx, err := netx.New(netx.Options{Proxy: proxy.URL})
	if err != nil {
		t.Fatal(err)
	}
	pu, _ := http.NewRequest("GET", proxy.URL, nil)
	bare := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu.URL)}}
	dns := &http.Client{Transport: &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
		return nil, &net.DNSError{Err: "no such host", Name: "cloudresourcemanager.googleapis.com", IsNotFound: true}
	}}}
	// serveur DNS sans réponse (Windows 11002) : indication et pas de relance, comme NameResolutionError en Python
	dnsAgain := &http.Client{Transport: &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
		return nil, &net.DNSError{Err: "getaddrinfow: Nonauthoritative host not found.", Name: "sts.googleapis.com",
			IsTemporary: true}
	}}}
	untrusted := &http.Client{Transport: &http.Transport{}}

	for _, c := range []struct {
		name string
		hc   *http.Client
		url  string
		hint string
		also string
	}{
		{"407 (netx)", viaNetx, "https://cloudresourcemanager.googleapis.com/v1/projects/p-407", HintProxyAuth,
			"407 Proxy Authentication Required (Proxy-Authenticate : Negotiate, NTLM)"},
		{"407 (net/http)", bare, "https://storage.googleapis.com/storage/v1/b", HintProxyAuthBasic, "Proxy Authentication Required"},
		{"DNS", dns, "https://cloudresourcemanager.googleapis.com/v1/projects/p", HintDNS, "no such host"},
		{"DNS sans réponse", dnsAgain, "https://cloudresourcemanager.googleapis.com/v1/projects/p", HintDNS, "getaddrinfow: "},
		{"TLS", untrusted, tlsSrv.URL + "/x", HintTLS, "x509: "},
	} {
		cl, sl := client(c.hc, &tokens{})
		r := cl.Get(c.url, nil)
		e := errText(r)
		if !strings.HasPrefix(e, c.hint+" — *url.Error: ") || !strings.Contains(e, c.also) || j.RuneLen(e) > 400 ||
			len(sl.got()) != 0 || marshal(cl.Stats()) != `{"exception":1}` || marshal(r.Keys()) != `["status","error"]` {
			t.Errorf("%s : %s (attentes %v, stats %v)", c.name, marshal(r), sl.got(), cl.Stats())
		}
	}
	// un identifiant contenant « 407 » dans l'URL d'une erreur réseau ordinaire n'est pas un refus du proxy
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	cl, sl := client(&http.Client{Transport: &http.Transport{}}, nil)
	cl.Retries = 1
	r := cl.Get("http://"+addr+"/v1/projects/prod-407:getIamPolicy", nil)
	if strings.Contains(errText(r), "proxy") || len(sl.got()) != 1 {
		t.Errorf("faux positif 407 : %s", marshal(r))
	}
}

func TestTransientNetworkRetried(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close() // connexion refusée
	c, sl := client(&http.Client{Transport: &http.Transport{}}, nil)
	r := c.Get("http://"+addr+"/x", nil)
	want := []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second}
	if fmt.Sprint(sl.got()) != fmt.Sprint(want) || marshal(c.Stats()) != `{"exception":5}` ||
		!strings.HasPrefix(errText(r), "*url.Error: Get \"http://"+addr+"/x\": dial tcp ") {
		t.Errorf("relances : %s, attentes %v, stats %v", marshal(r), sl.got(), c.Stats())
	}
	// plafond de 20 s sur l'attente réseau (essais 5+)
	c, sl = client(&http.Client{Transport: &http.Transport{}}, nil)
	c.Retries = 6
	c.Get("http://"+addr+"/x", nil)
	if g := sl.got(); len(g) != 6 || g[4] != 16*time.Second || g[5] != 20*time.Second {
		t.Errorf("attentes réseau %v", g)
	}
}

func TestBodyReadErrorRetried(t *testing.T) {
	var n int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&n, 1) == 1 { // corps tronqué : Content-Length 50, connexion fermée après 5 octets
			conn, brw, _ := w.(http.Hijacker).Hijack()
			brw.WriteString("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 50\r\n\r\n{\"a\":")
			brw.Flush()
			conn.Close()
			return
		}
		io.WriteString(w, `{"a": 2}`)
	}))
	defer srv.Close()
	c, sl := client(srv.Client(), nil)
	r := c.Get(srv.URL+"/x", nil)
	if marshal(r) != `{"status":"ok","data":{"a":2}}` || marshal(c.Stats()) != `{"200":1,"exception":1}` ||
		fmt.Sprint(sl.got()) != "[1s]" {
		t.Errorf("corps tronqué : %s, stats %v, attentes %v", marshal(r), c.Stats(), sl.got())
	}
	// sans relance : erreur réseau explicite
	atomic.StoreInt32(&n, 0)
	c, _ = client(srv.Client(), nil)
	c.Retries = 0
	r = c.Get(srv.URL+"/x", nil)
	if e := errText(r); !strings.HasPrefix(e, "*url.Error: Get ") || !strings.Contains(e, "lecture de la réponse (HTTP 200) interrompue : unexpected EOF") {
		t.Errorf("corps tronqué sans relance : %s", e)
	}
}

func TestTokenFailures(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		io.WriteString(w, `{}`)
	}))
	defer srv.Close()

	// point d'accès de jetons injoignable (certificat expiré) : erreur réseau définitive, pas une session expirée
	tlsErr := errors.New(`impossible de joindre oauth2.googleapis.com (Post "https://oauth2.googleapis.com/token": ` +
		`tls: failed to verify certificate: x509: certificate has expired or is not yet valid) : vérifier le proxy`)
	c, sl := client(srv.Client(), &tokens{permanent: tlsErr})
	r := c.Get(srv.URL+"/x", nil)
	if !strings.HasPrefix(errText(r), HintTLS+" — RefreshError: impossible de joindre") || c.AuthFailed() != "" ||
		len(sl.got()) != 0 || atomic.LoadInt32(&hits) != 0 {
		t.Errorf("jeton, TLS : %s (auth_failed %q)", marshal(r), c.AuthFailed())
	}
	// 407 du proxy pendant l'obtention du jeton (message de netx repris par auth)
	c, _ = client(srv.Client(), &tokens{permanent: errors.New("impossible de joindre sts.googleapis.com (Post ...: " +
		"le proxy p:3128 refuse le tunnel : 407 Proxy Authentication Required (Proxy-Authenticate : NTLM))")})
	if r := c.Get(srv.URL+"/x", nil); !strings.HasPrefix(errText(r), HintProxyAuth+" — RefreshError: ") {
		t.Errorf("jeton, 407 : %s", marshal(r))
	}

	// erreur qui se déclare définitive (paquet auth) sans motif AUTH_PERMANENT : arrêt ; sinon relance
	c, sl = client(srv.Client(), &tokens{permanent: permErr{"jeton expiré (non rafraîchissable)", true}})
	if r := c.Get(srv.URL+"/x", nil); errText(r) != "jeton indisponible (session expirée ?) : RefreshError: jeton expiré (non rafraîchissable)" ||
		len(sl.got()) != 0 || c.AuthFailed() == "" {
		t.Errorf("Permanent() : %s, attentes %v", marshal(r), sl.got())
	}
	c, sl = client(srv.Client(), &tokens{errs: []error{permErr{"refus (HTTP 503)", false}}})
	if r := c.Get(srv.URL+"/x", nil); status(r) != "ok" || len(sl.got()) != 1 || c.AuthFailed() != "" {
		t.Errorf("transitoire : %s, attentes %v", marshal(r), sl.got())
	}
	atomic.StoreInt32(&hits, 0)

	// session expirée : arrêt définitif, aucun appel réseau ensuite, y compris en parallèle
	ts := &tokens{permanent: errors.New("obtention du jeton refusée (HTTP 400) : Token has been expired or revoked.")}
	c, sl = client(srv.Client(), ts)
	var wg sync.WaitGroup
	res := make([]*j.OMap, 32)
	for i := range res {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res[i] = c.Get(srv.URL+"/x", nil)
			_ = c.Stats()
		}()
	}
	wg.Wait()
	want := "jeton indisponible (session expirée ?) : RefreshError: obtention du jeton refusée (HTTP 400) : " +
		"Token has been expired or revoked."
	for _, r := range res {
		if marshal(r) != marshal(j.M("status", "error", "error", want)) {
			t.Fatalf("session expirée : %s", marshal(r))
		}
	}
	calls := ts.calls
	if r := c.Post(srv.URL+"/y", nil, nil); errText(r) != want || ts.calls != calls || atomic.LoadInt32(&hits) != 0 || len(sl.got()) != 0 {
		t.Errorf("après échec définitif : %s, %d appels de jeton, %d requêtes", marshal(r), ts.calls-calls, hits)
	}
	if c.Stats()["exception"] < 1 || c.Stats()["exception"] > 32 {
		t.Errorf("stats %v", c.Stats())
	}
	// reconnexion
	c.ResetAuth(&tokens{})
	if r := c.Get(srv.URL+"/x", nil); status(r) != "ok" || c.AuthFailed() != "" || atomic.LoadInt32(&hits) != 1 {
		t.Errorf("après ResetAuth : %s", marshal(r))
	}
}

func TestThrottle(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "{}") }))
	defer srv.Close()
	c, sl := client(srv.Client(), nil)
	c.Delay = time.Hour // première requête : aucune attente (pas de débordement de time.Since(zéro))
	c.Get(srv.URL, nil)
	if len(sl.got()) != 0 {
		t.Fatalf("attente avant la première requête : %v", sl.got())
	}
	c.Get(srv.URL, nil)
	if g := sl.got(); len(g) != 1 || g[0] <= 59*time.Minute || g[0] > time.Hour {
		t.Errorf("délai entre requêtes : %v", g)
	}
	c, sl = client(srv.Client(), nil)
	c.Delay, c.Jitter = 0, 3*time.Hour
	for i := 0; i < 5; i++ {
		c.Get(srv.URL, nil)
	}
	for _, d := range sl.got() {
		if d <= 0 || d >= 3*time.Hour {
			t.Errorf("aléa %v", d)
		}
	}
	c, sl = client(srv.Client(), nil)
	c.Delay, c.Jitter = -time.Hour, -time.Hour
	c.Get(srv.URL, nil)
	c.Get(srv.URL, nil)
	if len(sl.got()) != 0 {
		t.Errorf("délai négatif : %v", sl.got())
	}
}

func TestRequestHeadersAndZeroClient(t *testing.T) {
	var mu sync.Mutex
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		seen = append(seen, fmt.Sprintf("%s %s ua=%q auth=%q quota=%q ct=%q body=%q", r.Method, r.URL.RequestURI(),
			r.UserAgent(), r.Header.Get("Authorization"), r.Header.Get("X-Goog-User-Project"), r.Header.Get("Content-Type"), b))
		mu.Unlock()
		if strings.HasPrefix(r.URL.Path, "/b") && r.Header.Get("X-Goog-User-Project") == "" {
			w.WriteHeader(403) // API « client » sans projet de quota
			io.WriteString(w, `{"error": {"code": 403, "message": "The securitycenter.googleapis.com API requires a quota project, which is not set by default."}}`)
			return
		}
		io.WriteString(w, "{}")
	}))
	defer srv.Close()
	c, _ := client(srv.Client(), &tokens{gen: 3})
	c.UserAgent, c.QuotaProject = "gcpaudit/9.9", "quota-prj"
	c.Get(srv.URL+"/a?x=1", j.M("filter", "state:ENABLED", "pageSize", 200, "n", nil, "l", []string{"a", "b"}))
	if r := c.Post(srv.URL+"/b:getIamPolicy", nil, nil); status(r) != "ok" {
		t.Errorf("rappel avec le projet de quota : %s", marshal(r))
	}
	c.Get(srv.URL+"/a", nil) // même hôte : le projet de quota est désormais envoyé d'emblée
	want := []string{
		`GET /a?x=1&filter=state%3AENABLED&l=a&l=b&pageSize=200 ua="gcpaudit/9.9" auth="Bearer tok3" quota="" ct="" body=""`,
		`POST /b:getIamPolicy ua="gcpaudit/9.9" auth="Bearer tok3" quota="" ct="application/json" body="{}"`,
		`POST /b:getIamPolicy ua="gcpaudit/9.9" auth="Bearer tok3" quota="quota-prj" ct="application/json" body="{}"`,
		`GET /a ua="gcpaudit/9.9" auth="Bearer tok3" quota="quota-prj" ct="" body=""`,
	}
	if strings.Join(seen, "\n") != strings.Join(want, "\n") {
		t.Errorf("requêtes\n%s", strings.Join(seen, "\n"))
	}
	if h := c.QuotaAPIs(); len(h) != 1 || h[0] != strings.TrimPrefix(srv.URL, "http://") {
		t.Errorf("API apprises %v", h)
	}
	// URL invalide : erreur immédiate, sans relance
	c, sl := client(srv.Client(), nil)
	if r := c.Get(srv.URL+"/a%zz\n", nil); !strings.HasPrefix(errText(r), "*url.Error: parse ") || len(sl.got()) != 0 ||
		marshal(c.Stats()) != `{"exception":1}` {
		t.Errorf("URL invalide : %s, attentes %v", marshal(r), sl.got())
	}
	// client construit sans New : pas de panique (statistiques, attente)
	z := &Client{HTTP: srv.Client(), Retries: 1}
	if r := z.Get(srv.URL, nil); status(r) != "ok" || z.Stats()["200"] != 1 {
		t.Errorf("client nul : %s", marshal(r))
	}
}
