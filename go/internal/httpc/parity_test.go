package httpc

import (
	"encoding/base64"
	"errors"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"gcpaudit/internal/j"
)

// Jeu de parité généré par testdata/gen_http_parity.py : le vrai http.Client Python sur une fausse session
// (réponses dans l'ordre, RefreshError google-auth). On rejoue les mêmes réponses sur un serveur httptest et
// on compare requêtes, résultats, statistiques, attentes et auth_failed.

const parityFile = "testdata/http_parity.json"

const pyBase = "https://api.example.test"

func loadParity(t *testing.T) j.V {
	t.Helper()
	f, err := os.Open(parityFile)
	if err != nil {
		t.Fatalf("%v (régénérer : <venv>/bin/python internal/httpc/testdata/gen_http_parity.py)", err)
	}
	defer f.Close()
	v, err := j.Decode(f)
	if err != nil {
		t.Fatal(err)
	}
	return j.Of(v)
}

func marshal(v any) string {
	b, err := j.Marshal(v, 0)
	if err != nil {
		panic(err)
	}
	return string(b)
}

// sleeper : attentes enregistrées sans dormir.
type sleeper struct {
	mu sync.Mutex
	d  []time.Duration
}

func (s *sleeper) sleep(d time.Duration) {
	s.mu.Lock()
	s.d = append(s.d, d)
	s.mu.Unlock()
}

func (s *sleeper) got() []time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]time.Duration(nil), s.d...)
}

// replay : file d'événements partagée entre le faux serveur (réponses) et la source de jetons (échecs).
type replay struct {
	mu     sync.Mutex
	events []j.V
	reqs   []string
	bad    []string
}

func (r *replay) pop() (j.V, bool) {
	if len(r.events) == 0 {
		return j.V{}, false
	}
	e := r.events[0]
	r.events = r.events[1:]
	return e, true
}

func (r *replay) Token() (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.events) > 0 && r.events[0].Has("auth_error") {
		e, _ := r.pop()
		return "", errors.New(e.G("auth_error").Str())
	}
	return "ya29.test", nil
}

func (r *replay) Invalidate() bool { return false } // la fausse session Python ne rafraîchit pas

func reqKey(method, path string, q url.Values, body any, quota string) string {
	var pairs []string
	for k, vs := range q {
		for _, v := range vs {
			pairs = append(pairs, marshal([]string{k, v}))
		}
	}
	sort.Strings(pairs)
	k := method + " " + path + " [" + strings.Join(pairs, ",") + "] " + marshal(body)
	if quota != "" {
		k += " quota=" + quota
	}
	return k
}

func (r *replay) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	b, _ := io.ReadAll(req.Body)
	var body any
	if len(b) > 0 {
		body, _ = j.DecodeBytes(b)
	}
	r.mu.Lock()
	r.reqs = append(r.reqs, reqKey(req.Method, req.URL.Path, req.URL.Query(), body, req.Header.Get(QuotaHeader)))
	e, ok := r.pop()
	r.mu.Unlock()
	if !ok || e.Has("auth_error") {
		r.mu.Lock()
		r.bad = append(r.bad, "requête inattendue "+req.Method+" "+req.URL.String())
		r.mu.Unlock()
		w.WriteHeader(599)
		return
	}
	for _, kv := range e.G("headers").Items() {
		w.Header().Set(kv.K, kv.V.Str())
	}
	w.WriteHeader(e.G("status").Int())
	if e.Has("body_b64") { // octets bruts (charsets, UTF-8 mal formé)
		b, _ := base64.StdEncoding.DecodeString(e.G("body_b64").Str())
		w.Write(b)
		return
	}
	io.WriteString(w, e.G("body").Str())
}

// arg : argument JSON de l'appel Python -> valeur Go (URL du faux serveur, nil pour None).
func arg(v j.V, srv string) any {
	if s, ok := v.X.(string); ok && strings.HasPrefix(s, pyBase) {
		return srv + strings.TrimPrefix(s, pyBase)
	}
	return v.X
}

func omap(x any) *j.OMap {
	o, _ := x.(*j.OMap)
	return o
}

func TestHTTPParity(t *testing.T) {
	doc := loadParity(t)
	defer func(f func() float64) { randFloat = f }(randFloat)
	randFloat = func() float64 { return 0.5 }
	for _, cs := range doc.G("cases").L() {
		t.Run(cs.G("name").Str(), func(t *testing.T) {
			rp := &replay{events: cs.G("events").L()}
			srv := httptest.NewServer(rp)
			defer srv.Close()
			c := New(srv.Client(), rp)
			c.Retries = cs.G("retries").Int()
			c.QuotaProject = cs.G("quota").Str()
			sl := &sleeper{}
			c.sleep = sl.sleep
			for i, call := range cs.G("calls").L() {
				a := func(k int) any { return arg(call.I(k), srv.URL) }
				var got *j.OMap
				switch call.I(0).Str() {
				case "get":
					got = c.Get(a(1).(string), omap(a(2)))
				case "post":
					got = c.Post(a(1).(string), a(2), nil)
				case "paged":
					got = c.Paged(a(1).(string), call.I(2).Str(), omap(a(3)), call.I(4).Int(), call.I(5).Str(), call.I(6).Str())
				case "aggregated":
					got = c.Aggregated(a(1).(string), call.I(2).Str(), call.I(3).Int())
				default:
					t.Fatalf("appel inconnu %v", call.X)
				}
				if w, g := marshal(cs.G("results").I(i).X), marshal(got); w != g {
					t.Errorf("appel %d\n  Go     %s\n  Python %s", i, g, w)
				}
			}
			// requêtes : celles de la session Python, hors échecs de jeton (aucune requête HTTP côté Go)
			var want []string
			evs := cs.G("events").L()
			for i, r := range cs.G("requests").L() {
				if evs[i].Has("auth_error") {
					continue
				}
				u, _ := url.Parse(r.G("url").Str())
				q := url.Values{}
				for _, p := range r.G("query").L() {
					q.Add(p.I(0).Str(), p.I(1).Str())
				}
				want = append(want, reqKey(r.G("method").Str(), u.Path, q, r.G("body").X, r.G("quota").Str()))
			}
			if w, g := strings.Join(want, "\n"), strings.Join(rp.reqs, "\n"); w != g {
				t.Errorf("requêtes\n  Go     %s\n  Python %s", g, w)
			}
			if len(rp.bad) > 0 || len(rp.events) > 0 {
				t.Errorf("rejeu : %v, %d événement(s) non consommé(s)", rp.bad, len(rp.events))
			}
			ws := map[string]int{}
			for _, kv := range cs.G("stats").Items() {
				ws[kv.K] = kv.V.Int()
			}
			if w, g := marshal(ws), marshal(c.Stats()); w != g {
				t.Errorf("statistiques Go %s, Python %s", g, w)
			}
			gs := sl.got()
			wsl := cs.G("sleeps").L()
			ok := len(gs) == len(wsl)
			for k := 0; ok && k < len(gs); k++ {
				ok = math.Abs(gs[k].Seconds()-wsl[k].Float()) < 1e-9
			}
			if !ok {
				t.Errorf("attentes Go %v, Python %s", gs, marshal(cs.G("sleeps").X))
			}
			if w, g := cs.G("quota_apis").Int(), len(c.QuotaAPIs()); w != g {
				t.Errorf("API exigeant le projet de quota : Go %d, Python %d", g, w)
			}
			if w, g := cs.G("auth_failed").Str(), c.AuthFailed(); w != g {
				t.Errorf("auth_failed Go %q, Python %q", g, w)
			}
		})
	}
}

func TestConstantsParity(t *testing.T) {
	cst := loadParity(t).G("constants")
	var codes []int
	for k := range retryCodes {
		codes = append(codes, k)
	}
	sort.Ints(codes)
	if w, g := marshal(cst.G("retry_codes").X), marshal(codes); w != g {
		t.Errorf("RETRY_CODES Go %s, Python %s", g, w)
	}
	if MaxRetryAfter.Seconds() != cst.G("max_retry_after").Float() {
		t.Errorf("MAX_RETRY_AFTER %v", MaxRetryAfter)
	}
	if w, g := marshal(cst.G("auth_permanent").X), marshal(AuthPermanent); w != g {
		t.Errorf("AUTH_PERMANENT Go %s, Python %s", g, w)
	}
	// FATAL_NET : mêmes indications, motif Python -> indication Go équivalente
	want := map[string]string{"Tunnel connection failed: 407": HintProxyAuth, "Proxy Authentication Required": HintProxyAuthBasic,
		"CERTIFICATE_VERIFY_FAILED": HintTLS, "NameResolutionError": HintDNS, "Failed to resolve": HintDNS,
		"getaddrinfo failed": HintDNS}
	fn := cst.G("fatal_net").L()
	if len(fn) != len(want) {
		t.Errorf("FATAL_NET : %d motifs Python, %d connus", len(fn), len(want))
	}
	for _, f := range fn {
		if w, ok := want[f.I(0).Str()]; !ok || w != f.I(1).Str() {
			t.Errorf("FATAL_NET %q : indication Python %q, Go %q", f.I(0).Str(), f.I(1).Str(), w)
		}
	}
}
