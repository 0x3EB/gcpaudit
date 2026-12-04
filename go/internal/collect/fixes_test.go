package collect

import (
	"strings"
	"sync"
	"testing"

	"gcpaudit/internal/collect/collecttest"
	"gcpaudit/internal/j"
)

// Cache d'organisation : une erreur transitoire (statut « error ») n'est pas mémorisée, elle est retentée
// pour le projet suivant ; un refus (denied, notfound...) l'est (collect.py once).
func TestSharedDoesNotCacheTransientErrors(t *testing.T) {
	s := NewShared()
	n := 0
	fail := func() *j.OMap { n++; return j.M("status", "error", "error", "HTTPError: 503") }
	c1 := New(nil, "p1", Options{Shared: s})
	if r := c1.once("crm.org:9", fail); j.Of(r).G("status").Str() != "error" || !c1.calls.Has("crm.org:9") {
		t.Errorf("erreur non enregistrée dans les appels du projet : %v", r)
	}
	c2 := New(nil, "p2", Options{Shared: s})
	c2.once("crm.org:9", fail)
	if n != 2 || s.Len() != 0 {
		t.Errorf("erreur transitoire mémorisée : %d collecte(s), cache %d", n, s.Len())
	}
	ok := func() *j.OMap { n++; return j.M("status", "denied", "http", 403, "error", "refus", "reason", "") }
	c2.once("crm.org:9", ok)
	New(nil, "p3", Options{Shared: s}).once("crm.org:9", ok)
	if n != 3 || s.Len() != 1 {
		t.Errorf("refus non mémorisé : %d collecte(s), cache %d", n, s.Len())
	}
}

// Noms Pub/Sub échappés dans le chemin comme quote(name, safe='/:@-._~+') (valeurs Python).
func TestQuoteSafePubsub(t *testing.T) {
	for in, want := range map[string]string{
		"projects/p/topics/t-1_a.b~c+d":  "projects/p/topics/t-1_a.b~c+d",
		"projects/p/topics/a%b":          "projects/p/topics/a%25b",
		"projects/p/subscriptions/s:x@y": "projects/p/subscriptions/s:x@y",
		"projects/p/topics/é ü?#&=":      "projects/p/topics/%C3%A9%20%C3%BC%3F%23%26%3D",
		"projects/p/topics/a b/c":        "projects/p/topics/a%20b/c",
		"":                               "",
	} {
		if got := quoteSafe(in, "/:@-._~+"); got != want {
			t.Errorf("quoteSafe(%q) = %q, Python %q", in, got, want)
		}
	}
	api := &recAPI{names: []any{j.M("name", "projects/p/topics/a%b é")}}
	c := New(api, "p", Options{Threads: 2})
	c.cPubsub()
	want := PS + "/projects/p/topics/a%25b%20%C3%A9:getIamPolicy"
	if !strings.Contains(strings.Join(api.gets, "\n"), want) || !c.calls.Has("pubsub.iam:projects/p/topics/a%b é") {
		t.Errorf("Pub/Sub : requêtes %v, clés %v", api.gets, c.calls.Keys())
	}
}

// recAPI : faux client : listes Pub/Sub, GET enregistrés.
type recAPI struct {
	mu    sync.Mutex
	names []any
	gets  []string
}

func (a *recAPI) Get(u string, _ *j.OMap) *j.OMap {
	a.mu.Lock()
	a.gets = append(a.gets, u)
	a.mu.Unlock()
	return j.M("status", "ok", "data", j.NewMap())
}

func (a *recAPI) Post(string, any, *j.OMap) *j.OMap { return j.M("status", "ok", "data", j.NewMap()) }

func (a *recAPI) Paged(u, _ string, _ *j.OMap, _ int, _, _ string) *j.OMap {
	if strings.HasSuffix(u, "/topics") {
		return j.M("status", "ok", "data", a.names)
	}
	return j.M("status", "ok", "data", []any{})
}

func (a *recAPI) Aggregated(string, string, int) *j.OMap { return j.M("status", "ok", "data", []any{}) }

func (a *recAPI) Stats() map[string]int { return map[string]int{} }

// Interruption (Ctrl+C dans la CLI) : Result(true) appelé d'une autre goroutine pendant Run, puis sérialisé comme le
// fait la CLI : aucune course (go test -race), collectes partielles cohérentes, résultat final inchangé.
func TestResultDuringRun(t *testing.T) {
	doc := collecttest.Load(t, parityFile)
	for _, name := range []string{"full", "pagination"} {
		var sc j.V
		for _, s := range doc.G("scenarios").L() {
			if s.G("name").Str() == name {
				sc = s
			}
		}
		rp := collecttest.NewReplay(sc.G("requests"))
		o := scenarioOptions(sc)
		o.Shared = NewShared()
		c := New(collecttest.NewLogAPI(rp.Client()), sc.G("projects").Strs()[0], o)
		done := make(chan *j.OMap)
		go func() { done <- c.Run() }()
		var raw *j.OMap
		n, prev := 0, 0
		for raw == nil {
			select {
			case raw = <-done:
			default:
				r := c.Result(true)
				m := j.Of(r).G("meta")
				k := len(j.Of(r).G("calls").Keys())
				if !m.G("interrupted").IsTrue() || k < prev || !tsRe.MatchString(m.G("collected_at").Str()) {
					t.Fatalf("%s : résultat partiel incohérent : %s", name, marshal(m.X))
				}
				_ = marshal(r) // la CLI écrit raw.json pendant que la collecte continue
				n, prev = n+1, k
			}
		}
		if n == 0 {
			t.Logf("%s : collecte terminée avant le premier Result(true)", name)
		}
		compareRaw(t, name, sc.G("raws").I(0), raw, true)
		if j.Of(raw).G("meta").Has("interrupted") {
			t.Errorf("%s : meta.interrupted sur une collecte complète", name)
		}
	}
}
