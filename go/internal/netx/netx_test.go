package netx

import (
	"bufio"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf16"
)

// ------------------------------------------------------------------ fonctions portables du proxy Windows

// Table générée par testdata/gen_winproxy_cases.py (first_proxy, bypassed, redact_url Python).
func TestWinproxyParity(t *testing.T) {
	b, err := os.ReadFile("testdata/winproxy_cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		FirstProxy [][3]any    `json:"first_proxy"`
		Bypassed   [][3]any    `json:"bypassed"`
		Redact     [][2]string `json:"redact_url"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.FirstProxy) < 30 || len(doc.Bypassed) < 60 || len(doc.Redact) < 5 {
		t.Fatal("table incomplète")
	}
	for _, c := range doc.FirstProxy {
		want, _ := c[2].(string) // null -> ""
		if got := firstProxy(c[0].(string), c[1].(string)); got != want {
			t.Errorf("firstProxy(%q, %q) = %q, Python %q", c[0], c[1], got, want)
		}
	}
	for _, c := range doc.Bypassed {
		if got := bypassed(c[0].(string), c[1].(string)); got != c[2].(bool) {
			t.Errorf("bypassed(%q, %q) = %v, Python %v", c[0], c[1], got, c[2])
		}
	}
	for _, c := range doc.Redact {
		if got := RedactURL(c[0]); got != c[1] {
			t.Errorf("RedactURL(%q) = %q, Python %q", c[0], got, c[1])
		}
	}
	if hostname("https://CloudResourceManager.googleapis.com:443/x") != "cloudresourcemanager.googleapis.com" ||
		hostname("://") != "" {
		t.Error("hostname")
	}
}

// ------------------------------------------------------------------ ordre de résolution du proxy

// fakeSystem : proxy système simulé (WinHTTP) ; remet le cache à zéro.
func fakeSystem(t *testing.T, proxy, src string) *int32 {
	t.Helper()
	var n int32
	old := sysResolver
	sysResolver = func(u string) (string, string) {
		atomic.AddInt32(&n, 1)
		if u != RefURL {
			t.Errorf("proxy système résolu pour %q", u)
		}
		return proxy, src
	}
	reset := func() {
		sysMu.Lock()
		sysDone, sysURL, sysSrc = false, "", ""
		sysMu.Unlock()
	}
	reset()
	t.Cleanup(func() { sysResolver = old; reset() })
	return &n
}

// clearProxyEnv : aucune variable de proxy (restaurées en fin de test).
func clearProxyEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{"https_proxy", "http_proxy", "all_proxy", "no_proxy"} {
		for _, n := range []string{k, strings.ToUpper(k)} {
			t.Setenv(n, "")
			os.Unsetenv(n)
		}
	}
}

func proxyFor(t *testing.T, hc *http.Client, rawurl string) string {
	t.Helper()
	req, _ := http.NewRequest("GET", rawurl, nil)
	u, err := hc.Transport.(*http.Transport).Proxy(req)
	if err != nil {
		t.Fatal(err)
	}
	if u == nil {
		return ""
	}
	return u.String()
}

func TestDescribeOrder(t *testing.T) {
	clearProxyEnv(t)
	n := fakeSystem(t, "http://pac-proxy.corp:8080", "script PAC")
	cases := []struct {
		env  map[string]string
		o    Options
		want string
	}{
		{nil, Options{Proxy: "http://u:secret@px:3128"}, "http://***@px:3128 (--proxy)"},
		{nil, Options{Proxy: "px:3128"}, "px:3128 (--proxy)"},
		{map[string]string{"HTTPS_PROXY": "http://env:1"}, Options{Proxy: "px:3128"}, "px:3128 (--proxy)"},
		{map[string]string{"HTTPS_PROXY": "http://a:b@env:1"}, Options{}, "http://***@env:1 (variables d'environnement)"},
		{map[string]string{"https_proxy": "http://low:1", "HTTPS_PROXY": "http://up:1"}, Options{}, "http://low:1 (variables d'environnement)"},
		{map[string]string{"ALL_PROXY": "socks5://s:1080"}, Options{}, "socks5://s:1080 (variables d'environnement)"},
		{map[string]string{"HTTPS_PROXY": "http://h:1", "ALL_PROXY": "socks5://s:1080"}, Options{}, "http://h:1 (variables d'environnement)"},
		{map[string]string{"HTTP_PROXY": "http://plain:1"}, Options{}, "http://pac-proxy.corp:8080 (script PAC)"},
		{map[string]string{"https_proxy": "", "HTTPS_PROXY": "http://up:1"}, Options{}, "http://pac-proxy.corp:8080 (script PAC)"},
		{nil, Options{}, "http://pac-proxy.corp:8080 (script PAC)"},
	}
	for _, c := range cases {
		if _, low := c.env["https_proxy"]; low && runtime.GOOS == "windows" {
			continue // noms de variables insensibles à la casse sous Windows : une seule variable
		}
		clearProxyEnv(t)
		for k, v := range c.env {
			t.Setenv(k, v)
		}
		if got := Describe(c.o); got != c.want {
			t.Errorf("Describe(%+v, env %v) = %q, attendu %q", c.o, c.env, got, c.want)
		}
	}
	clearProxyEnv(t)
	if p, src := Resolve(Options{}); p != "http://pac-proxy.corp:8080" || src != "script PAC" {
		t.Errorf("Resolve = %q, %q", p, src)
	}
	if got := ProxyDesc(Options{Proxy: "http://u:p@x:1"}); got != "http://***@x:1" {
		t.Errorf("ProxyDesc = %q", got)
	}
	if *n != 1 {
		t.Errorf("proxy système résolu %d fois (attendu : une)", *n)
	}
	fakeSystem(t, "", "script PAC")
	if got := Describe(Options{}); got != "connexion directe (script PAC)" {
		t.Errorf("PAC DIRECT : %q", got)
	}
	fakeSystem(t, "", "paramètres Windows")
	if got := Describe(Options{}); got != "connexion directe (paramètres Windows)" {
		t.Errorf("exclusion : %q", got)
	}
	fakeSystem(t, "", "")
	if got := Describe(Options{}); got != "" {
		t.Errorf("sans proxy : %q", got)
	}
}

func TestProxySelection(t *testing.T) {
	clearProxyEnv(t)
	fakeSystem(t, "http://sys:8080", "détection automatique (WPAD)")
	hc, err := New(Options{})
	if err != nil {
		t.Fatal(err)
	}
	// proxy système : tous les hôtes (comme args.proxy forcé en Python)
	for _, u := range []string{"https://oauth2.googleapis.com/token", "https://accounts.google.com/", "http://x/"} {
		if got := proxyFor(t, hc, u); got != "http://sys:8080" {
			t.Errorf("système %s -> %q", u, got)
		}
	}
	// --proxy prioritaire, y compris sur NO_PROXY
	t.Setenv("NO_PROXY", "*")
	hc, err = New(Options{Proxy: "user:pw@corp-proxy:3128"})
	if err != nil {
		t.Fatal(err)
	}
	if got := proxyFor(t, hc, "https://storage.googleapis.com/"); got != "http://user:pw@corp-proxy:3128" {
		t.Errorf("--proxy -> %q", got)
	}
	// environnement : https_proxy / all_proxy par schéma, NO_PROXY par hôte
	clearProxyEnv(t)
	t.Setenv("HTTPS_PROXY", "env-proxy:8080")
	t.Setenv("ALL_PROXY", "socks5://all:1080")
	t.Setenv("NO_PROXY", "localhost, .internal.corp,169.254.0.0/16,Metadata.Google.Internal")
	hc, err = New(Options{})
	if err != nil {
		t.Fatal(err)
	}
	for u, want := range map[string]string{
		"https://compute.googleapis.com/x":             "http://env-proxy:8080",
		"http://plain.example/":                        "socks5://all:1080",
		"https://svc.internal.corp/":                   "",
		"https://internal.corp/":                       "",
		"http://169.254.169.254/computeMetadata":       "",
		"http://metadata.google.internal/":             "",
		"https://localhost:8443/":                      "",
		"https://notlocalhost.example/":                "http://env-proxy:8080",
		"https://cloudresourcemanager.googleapis.com/": "http://env-proxy:8080",
	} {
		if got := proxyFor(t, hc, u); got != want {
			t.Errorf("env %s -> %q, attendu %q", u, got, want)
		}
	}
	// valeurs invalides : erreur claire, sans identifiants
	for _, o := range []Options{{Proxy: "http://user:secret@bad host:80"}, {Proxy: "ftp://p:21"}, {Proxy: "http://"}} {
		_, err := New(o)
		if err == nil || strings.Contains(err.Error(), "secret") || !strings.Contains(err.Error(), "--proxy") {
			t.Errorf("New(%q) : %v", o.Proxy, err)
		}
	}
	clearProxyEnv(t)
	t.Setenv("HTTPS_PROXY", "http://u:secret@bad host:1")
	if _, err := New(Options{}); err == nil || strings.Contains(err.Error(), "secret") ||
		!strings.Contains(strings.ToUpper(err.Error()), "HTTPS_PROXY") {
		t.Errorf("HTTPS_PROXY invalide : %v", err)
	}
	// proxy système inutilisable : avertissement, connexion directe
	clearProxyEnv(t)
	fakeSystem(t, "http://bad host:1", "script PAC")
	var warned []string
	hc, err = New(Options{Warn: func(s string) { warned = append(warned, s) }})
	if err != nil || proxyFor(t, hc, "https://x.googleapis.com/") != "" || len(warned) != 1 ||
		!strings.HasPrefix(warned[0], "proxy système http://bad host:1 (script PAC) inutilisable") {
		t.Errorf("proxy système invalide : %v %q", err, warned)
	}
}

func TestNoProxy(t *testing.T) {
	cases := []struct {
		u, list string
		want    bool
	}{
		{"https://a.googleapis.com/", "googleapis.com", true},
		{"https://a.googleapis.com/", ".googleapis.com", true},
		{"https://googleapis.com/", ".googleapis.com", true},
		{"https://a.googleapis.com/", "GoogleApis.COM", true},
		{"https://a.googleapis.com/", "apis.com", true}, // suffixe brut, comme requests
		{"https://a.googleapis.com/", "google.com", false},
		{"https://a.googleapis.com/", "*", true},
		{"https://a.googleapis.com:8443/", "a.googleapis.com:8443", true},
		{"https://a.googleapis.com/", "a.googleapis.com:8443", false},
		{"https://10.1.2.3/", "10.0.0.0/8", true},
		{"https://10.1.2.3/", "10.1.2.3", true},
		{"https://10.1.2.3/", "11.0.0.0/8,10.1.2.4", false},
		{"https://x/", "", false},
		{"https://x/", " , ,", false},
	}
	for _, c := range cases {
		u, _ := url.Parse(c.u)
		if got := noProxy(u, c.list); got != c.want {
			t.Errorf("noProxy(%s, %q) = %v", c.u, c.list, got)
		}
	}
}

// ------------------------------------------------------------------ AC d'entreprise

func writeFile(t *testing.T, name string, b []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func utf16le(s string) []byte {
	out := []byte{0xFF, 0xFE}
	for _, u := range utf16.Encode([]rune(s)) {
		out = append(out, byte(u), byte(u>>8))
	}
	return out
}

func TestCAFile(t *testing.T) {
	clearProxyEnv(t)
	fakeSystem(t, "", "")
	for _, k := range caEnv {
		t.Setenv(k, "")
		os.Unsetenv(k)
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") }))
	defer srv.Close()
	der := srv.Certificate().Raw
	pemb := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	get := func(o Options) error {
		hc, err := New(o)
		if err != nil {
			return err
		}
		resp, err := hc.Get(srv.URL)
		if err != nil {
			return err
		}
		resp.Body.Close()
		return nil
	}
	good := map[string][]byte{"pem": pemb, "der": der, "bom": append([]byte{0xEF, 0xBB, 0xBF}, pemb...),
		"utf16": utf16le(string(pemb)), "bundle": append([]byte("# bundle\r\njunk\r\n"), pemb...)}
	for name, b := range good {
		var warned []string
		if err := get(Options{CAFile: writeFile(t, "ca."+name, b), Warn: func(s string) { warned = append(warned, s) }}); err != nil || len(warned) > 0 {
			t.Errorf("AC %s : %v %v", name, err, warned)
		}
	}
	// sans AC : certificat inconnu (preuve que le test est significatif)
	if err := get(Options{}); err == nil || !strings.Contains(err.Error(), "x509") {
		t.Errorf("sans AC : %v", err)
	}
	if err := get(Options{Insecure: true, CAFile: "/inexistant"}); err != nil {
		t.Errorf("--insecure : %v", err)
	}
	// fichier inutilisable : avertissement (texte du contrat, sans préfixe), jamais bloquant
	absent := filepath.Join(t.TempDir(), "absent.pem")
	for path, why := range map[string]string{absent: "fichier illisible",
		writeFile(t, "vide.pem", nil):                      "aucun certificat lisible",
		writeFile(t, "x.pem", []byte("pas un certificat")): "aucun certificat lisible"} {
		var warned []string
		hc, err := New(Options{CAFile: path, Warn: func(s string) { warned = append(warned, s) }})
		if want := "--ca-file=" + path + " : " + why + ", variable ignorée"; err != nil || hc == nil ||
			len(warned) != 1 || warned[0] != want {
			t.Errorf("--ca-file %s : %v %q, attendu %q", path, err, warned, want)
		}
	}
	// variables : inutilisable -> avertie et retirée ; --ca-file inutilisable -> repli sur la variable
	bad := writeFile(t, "bad.pem", []byte("xx"))
	t.Setenv("REQUESTS_CA_BUNDLE", bad)
	t.Setenv("CURL_CA_BUNDLE", writeFile(t, "ok.cer", der))
	var warned []string
	if err := get(Options{CAFile: bad, Warn: func(s string) { warned = append(warned, s) }}); err != nil {
		t.Errorf("repli sur CURL_CA_BUNDLE : %v", err)
	}
	if len(warned) != 2 || warned[0] != "--ca-file="+bad+" : aucun certificat lisible, variable ignorée" ||
		warned[1] != "REQUESTS_CA_BUNDLE="+bad+" : aucun certificat lisible, variable ignorée" ||
		os.Getenv("REQUESTS_CA_BUNDLE") != "" {
		t.Errorf("avertissements %q, REQUESTS_CA_BUNDLE=%q", warned, os.Getenv("REQUESTS_CA_BUNDLE"))
	}
	// variable illisible
	t.Setenv("SSL_CERT_FILE", absent)
	warned = nil
	New(Options{Warn: func(s string) { warned = append(warned, s) }})
	if len(warned) != 1 || warned[0] != "SSL_CERT_FILE="+absent+" : fichier illisible, variable ignorée" ||
		os.Getenv("SSL_CERT_FILE") != "" {
		t.Errorf("SSL_CERT_FILE illisible : %q", warned)
	}
}

// ------------------------------------------------------------------ délais

func TestTimeoutsPerRead(t *testing.T) {
	clearProxyEnv(t)
	fakeSystem(t, "", "")
	stall := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f := w.(http.Flusher)
		switch r.URL.Path {
		case "/trickle": // 8 morceaux toutes les 150 ms : 1,2 s au total, jamais 600 ms sans données
			for i := 0; i < 8; i++ {
				io.WriteString(w, "x")
				f.Flush()
				time.Sleep(150 * time.Millisecond)
			}
		case "/stall-body":
			w.Header().Set("Content-Length", "100")
			io.WriteString(w, "début")
			f.Flush()
			select {
			case <-stall:
			case <-time.After(5 * time.Second):
			}
		case "/stall-headers":
			select {
			case <-stall:
			case <-time.After(5 * time.Second):
			}
		}
	}))
	defer srv.Close()
	defer close(stall) // avant srv.Close (ordre inverse) : débloque les gestionnaires en attente
	hc, err := New(Options{Timeout: 600 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	if hc.Timeout != 0 {
		t.Errorf("durée totale imposée : %v", hc.Timeout)
	}
	t0 := time.Now()
	resp, err := hc.Get(srv.URL + "/trickle")
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || string(b) != "xxxxxxxx" || time.Since(t0) < 1100*time.Millisecond {
		t.Errorf("réponse lente mais continue : %q %v (%v)", b, err, time.Since(t0))
	}
	t0 = time.Now()
	resp, err = hc.Get(srv.URL + "/stall-body")
	if err != nil {
		t.Fatal(err)
	}
	_, err = io.ReadAll(resp.Body)
	resp.Body.Close()
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() || time.Since(t0) > 3*time.Second {
		t.Errorf("corps bloqué : %v (%v)", err, time.Since(t0))
	}
	t0 = time.Now()
	_, err = hc.Get(srv.URL + "/stall-headers")
	if err == nil || time.Since(t0) > 3*time.Second {
		t.Errorf("en-têtes bloqués : %v (%v)", err, time.Since(t0))
	}
	tr := hc.Transport.(*http.Transport)
	if tr.TLSHandshakeTimeout != 600*time.Millisecond || tr.ResponseHeaderTimeout != 600*time.Millisecond ||
		tr.IdleConnTimeout != 300*time.Millisecond || tr.DialContext == nil {
		t.Errorf("transport : %+v", tr)
	}
	if hc, _ := New(Options{}); hc.Transport.(*http.Transport).ResponseHeaderTimeout != 60*time.Second {
		t.Error("délai par défaut 60 s")
	}
}

// Une écriture (requête) repousse l'échéance de la lecture déjà en attente (boucle de lecture de net/http).
func TestIdleConnWriteExtendsPendingRead(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		line, _ := br.ReadString('\n')
		time.Sleep(350 * time.Millisecond) // réponse 350 ms après la requête
		io.WriteString(c, "re:"+line)
		time.Sleep(2 * time.Second) // connexion gardée ouverte : l'inactivité doit expirer avant
	}()
	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c := &idleConn{Conn: raw, timeout: 600 * time.Millisecond}
	defer c.Close()
	got := make(chan string, 1)
	go func() { // lecture en attente sur la connexion inactive, comme net/http
		b := make([]byte, 64)
		n, err := c.Read(b)
		got <- fmt.Sprintf("%q %v", b[:n], err)
	}()
	time.Sleep(450 * time.Millisecond) // inactive depuis 450 ms : sans report, échéance 150 ms après l'envoi
	if _, err := c.Write([]byte("ping\n")); err != nil {
		t.Fatal(err)
	}
	if r := <-got; r != `"re:ping\n" <nil>` {
		t.Errorf("lecture : %s", r)
	}
	t0 := time.Now()
	_, err = c.Read(make([]byte, 8))
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() || time.Since(t0) > 1500*time.Millisecond {
		t.Errorf("inactivité : %v (%v)", err, time.Since(t0))
	}
}

// ------------------------------------------------------------------ proxy CONNECT

// fakeProxy : proxy HTTP de test (CONNECT) : 407 si auth est non vide, sinon tunnel vers la cible.
func fakeProxy(t *testing.T, auth []string) (*httptest.Server, *[]string) {
	t.Helper()
	var mu sync.Mutex
	var agents []string
	p := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "CONNECT attendu", http.StatusMethodNotAllowed)
			return
		}
		mu.Lock()
		agents = append(agents, r.Header.Get("User-Agent"))
		mu.Unlock()
		if len(auth) > 0 {
			for _, a := range auth {
				w.Header().Add("Proxy-Authenticate", a)
			}
			w.WriteHeader(http.StatusProxyAuthRequired)
			return
		}
		dst, err := net.Dial("tcp", r.Host)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		cl, brw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			dst.Close()
			return
		}
		brw.WriteString("HTTP/1.1 200 Connection established\r\n\r\n")
		brw.Flush()
		go func() { io.Copy(dst, cl); dst.Close() }()
		io.Copy(cl, dst)
		cl.Close()
	}))
	t.Cleanup(p.Close)
	return p, &agents
}

func TestProxyConnect(t *testing.T) {
	clearProxyEnv(t)
	fakeSystem(t, "", "")
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "cible") }))
	defer target.Close()
	ca := writeFile(t, "ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: target.Certificate().Raw}))

	// tunnel accepté : User-Agent du CONNECT = Options.UserAgent
	p, agents := fakeProxy(t, nil)
	hc, err := New(Options{Proxy: p.URL, CAFile: ca, UserAgent: "gcpaudit/test"})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := hc.Get(target.URL)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(b) != "cible" || len(*agents) != 1 || (*agents)[0] != "gcpaudit/test" {
		t.Errorf("tunnel : %q, User-Agent %q", b, *agents)
	}

	// 407 : statut normalisé et méthodes demandées
	p407, _ := fakeProxy(t, []string{"Negotiate", "NTLM", `Basic realm="corp"`, "ntlm"})
	hc, err = New(Options{Proxy: p407.URL, CAFile: ca})
	if err != nil {
		t.Fatal(err)
	}
	_, err = hc.Get(target.URL)
	var pe *ProxyError
	if !errors.As(err, &pe) || pe.Code != 407 || strings.Join(pe.Auth, ",") != "Negotiate,NTLM,Basic" ||
		!strings.Contains(err.Error(), "407 Proxy Authentication Required (Proxy-Authenticate : Negotiate, NTLM, Basic)") {
		t.Errorf("407 : %v", err)
	}
	if e := (&ProxyError{Proxy: "p:1", Code: 403, Status: "403 Forbidden"}); e.Error() != "le proxy p:1 refuse le tunnel : 403 Forbidden" {
		t.Errorf("ProxyError : %q", e.Error())
	}
}
