// Package collecttest : banc de parité de la collecte (tests seulement). Rejoue les réponses HTTP
// enregistrées par testdata/gen_parity.py (faux serveur Python déterministe) et journalise les requêtes et
// les appels de l'API client pour les comparer à ceux du Python.
package collecttest

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"testing"

	"gcpaudit/internal/httpc"
	"gcpaudit/internal/j"
)

// Load : fichier JSON (ordre des clés conservé).
func Load(t testing.TB, path string) j.V {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("%v (régénérer : <venv>/bin/python internal/collect/testdata/gen_parity.py)", err)
	}
	defer f.Close()
	v, err := j.Decode(f)
	if err != nil {
		t.Fatal(err)
	}
	return j.Of(v)
}

// Canon : JSON canonique (clés triées, compact) : valeurs Go et valeurs décodées comparables.
func Canon(v any) string {
	b, err := j.Marshal(v, 0)
	if err != nil {
		panic(err)
	}
	x, err := j.DecodeBytes(b)
	if err != nil {
		panic(err)
	}
	var sb strings.Builder
	walk(&sb, x)
	return sb.String()
}

func walk(b *strings.Builder, v any) {
	switch x := v.(type) {
	case *j.OMap:
		if x == nil {
			b.WriteString("null")
			return
		}
		ks := x.Keys()
		sort.Strings(ks)
		b.WriteByte('{')
		for i, k := range ks {
			if i > 0 {
				b.WriteByte(',')
			}
			kb, _ := j.Marshal(k, 0)
			b.Write(kb)
			b.WriteByte(':')
			e, _ := x.Get(k)
			walk(b, e)
		}
		b.WriteByte('}')
	case []any:
		b.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				b.WriteByte(',')
			}
			walk(b, e)
		}
		b.WriteByte(']')
	default:
		s, _ := j.Marshal(x, 0)
		b.Write(s)
	}
}

// WireKey : identité d'une requête HTTP (méthode, URL de base, paramètres décodés triés, corps canonique).
func WireKey(method, base string, pairs [][2]string, body any) string {
	ps := append([][2]string(nil), pairs...)
	sort.Slice(ps, func(a, b int) bool {
		if ps[a][0] != ps[b][0] {
			return ps[a][0] < ps[b][0]
		}
		return ps[a][1] < ps[b][1]
	})
	q := make([]string, len(ps))
	for i, p := range ps {
		q[i] = url.QueryEscape(p[0]) + "=" + url.QueryEscape(p[1])
	}
	return method + " " + base + "?" + strings.Join(q, "&") + " " + Canon(body)
}

type rec struct {
	status int
	body   string
}

// Replay : http.RoundTripper qui sert les réponses enregistrées par le Python et compte les requêtes.
type Replay struct {
	mu         sync.Mutex
	resp       map[string]rec
	Want       map[string]int
	Got        map[string]int
	Unexpected []string
}

func NewReplay(reqs j.V) *Replay {
	r := &Replay{resp: map[string]rec{}, Want: map[string]int{}, Got: map[string]int{}}
	for _, e := range reqs.L() {
		var pairs [][2]string
		for _, p := range e.G("query").L() {
			pairs = append(pairs, [2]string{p.I(0).Str(), p.I(1).Str()})
		}
		k := WireKey(e.G("method").Str(), e.G("base").Str(), pairs, e.G("body").X) + quotaKey(e.G("quota").Str())
		r.resp[k] = rec{e.G("status").Int(), e.G("response").Str()}
		r.Want[k] += e.G("count").Int()
	}
	return r
}

func (r *Replay) RoundTrip(req *http.Request) (*http.Response, error) {
	base := req.URL.Scheme + "://" + req.URL.Host + req.URL.EscapedPath()
	var pairs [][2]string
	for k, vs := range req.URL.Query() {
		for _, v := range vs {
			pairs = append(pairs, [2]string{k, v})
		}
	}
	var body any
	if req.Body != nil {
		b, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		if len(b) > 0 {
			if body, err = j.DecodeBytes(b); err != nil {
				return nil, fmt.Errorf("corps non JSON : %q", b)
			}
		}
	}
	k := WireKey(req.Method, base, pairs, body) + quotaKey(req.Header.Get(httpc.QuotaHeader))
	r.mu.Lock()
	r.Got[k]++
	rc, ok := r.resp[k]
	if !ok {
		r.Unexpected = append(r.Unexpected, k)
		rc = rec{404, `{"error": {"code": 404, "message": "requête inattendue (absente du journal Python)"}}`}
	}
	r.mu.Unlock()
	return &http.Response{StatusCode: rc.status, Header: http.Header{}, Request: req,
		Body: io.NopCloser(bytes.NewReader([]byte(rc.body)))}, nil
}

// quotaKey : en-tête du projet de quota dans l'identité d'une requête (absent : rien).
func quotaKey(q string) string {
	if q == "" {
		return ""
	}
	return " quota=" + q
}

// ClientQuota : Client avec le projet de quota du cas Python (champ « quota », vide : aucun).
func (r *Replay) ClientQuota(c j.V) *httpc.Client {
	cl := r.Client()
	cl.QuotaProject = c.G("quota").Str()
	return cl
}

// Client : vrai httpc.Client branché sur le rejeu (sans relance : réponses déterministes).
func (r *Replay) Client() *httpc.Client {
	c := httpc.New(&http.Client{Transport: r}, nil)
	c.Retries = 0
	return c
}

// Check : mêmes requêtes HTTP (multiensemble) que le Python.
func (r *Replay) Check(t testing.TB) {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	CheckCounts(t, "requête HTTP", r.Want, r.Got)
}

// LogAPI : enveloppe httpc.API qui journalise chaque appel avec ses arguments normalisés comme le Python
// (params vides -> null, corps nil -> {}, max_pages 0 -> 100, jetons par défaut).
type LogAPI struct {
	Inner httpc.API
	mu    sync.Mutex
	Calls map[string]int
}

func NewLogAPI(inner httpc.API) *LogAPI { return &LogAPI{Inner: inner, Calls: map[string]int{}} }

func (l *LogAPI) rec(o *j.OMap) {
	k := Canon(o)
	l.mu.Lock()
	l.Calls[k]++
	l.mu.Unlock()
}

func nz(p *j.OMap) any {
	if p.Len() == 0 {
		return nil
	}
	return p
}

func (l *LogAPI) Get(u string, params *j.OMap) *j.OMap {
	l.rec(j.M("fn", "get", "url", u, "params", nz(params)))
	return l.Inner.Get(u, params)
}

func (l *LogAPI) Post(u string, body any, params *j.OMap) *j.OMap {
	b := body
	if b == nil {
		b = j.NewMap()
	}
	l.rec(j.M("fn", "post", "url", u, "params", nz(params), "body", b))
	return l.Inner.Post(u, body, params)
}

func (l *LogAPI) Paged(u, field string, params *j.OMap, maxPages int, tp, tf string) *j.OMap {
	mp := maxPages
	if mp <= 0 {
		mp = 100
	}
	if tp == "" {
		tp = "pageToken"
	}
	if tf == "" {
		tf = "nextPageToken"
	}
	l.rec(j.M("fn", "paged", "url", u, "field", field, "params", nz(params), "max_pages", mp,
		"token_param", tp, "token_field", tf))
	return l.Inner.Paged(u, field, params, maxPages, tp, tf)
}

func (l *LogAPI) Aggregated(u, kind string, maxPages int) *j.OMap {
	mp := maxPages
	if mp <= 0 {
		mp = 100
	}
	l.rec(j.M("fn", "aggregated", "url", u, "kind", kind, "max_pages", mp))
	return l.Inner.Aggregated(u, kind, maxPages)
}

func (l *LogAPI) Stats() map[string]int { return l.Inner.Stats() }

// Check : mêmes appels d'API client (multiensemble) que le journal Python.
func (l *LogAPI) Check(t testing.TB, want j.V) {
	t.Helper()
	w := map[string]int{}
	for _, e := range want.L() {
		w[Canon(e.G("call").X)] += e.G("count").Int()
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	CheckCounts(t, "appel d'API", w, l.Calls)
}

// CheckCounts : compare deux multiensembles et signale chaque écart.
func CheckCounts(t testing.TB, what string, want, got map[string]int) {
	t.Helper()
	var bad []string
	for k, n := range want {
		if got[k] != n {
			bad = append(bad, fmt.Sprintf("  %s : Python %d, Go %d", k, n, got[k]))
		}
	}
	for k, n := range got {
		if _, ok := want[k]; !ok {
			bad = append(bad, fmt.Sprintf("  %s : Python 0, Go %d", k, n))
		}
	}
	sort.Strings(bad)
	if len(bad) > 0 {
		if len(bad) > 25 {
			bad = append(bad[:25], fmt.Sprintf("  ... (%d écarts)", len(bad)))
		}
		t.Errorf("%s : %d écart(s)\n%s", what, len(bad), strings.Join(bad, "\n"))
	}
}

// Total : nombre total d'occurrences des clés contenant sub.
func Total(m map[string]int, sub string) int {
	n := 0
	for k, c := range m {
		if strings.Contains(k, sub) {
			n += c
		}
	}
	return n
}
