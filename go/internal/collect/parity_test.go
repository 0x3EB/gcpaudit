package collect

import (
	"fmt"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"gcpaudit/internal/collect/collecttest"
	"gcpaudit/internal/j"
	"gcpaudit/internal/version"
)

const parityFile = "testdata/collect_parity.json"

var tsRe = regexp.MustCompile(`^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$`)

func marshal(v any) string {
	b, err := j.Marshal(v, 0)
	if err != nil {
		panic(err)
	}
	return string(b)
}

func short(s string) string {
	if len(s) > 600 {
		return s[:600] + "…"
	}
	return s
}

// compareRaw : même meta (hors horodatages et version), mêmes clés « calls », même contenu de chaque
// résultat au caractère près (ordre des clés compris) ; l'ordre des clés de « calls » dépend des fils.
func compareRaw(t *testing.T, p string, want j.V, got *j.OMap, withStats bool) {
	t.Helper()
	g := j.Of(got)
	if marshal(want.Keys()) != marshal(g.Keys()) {
		t.Errorf("%s : clés de premier niveau %v != %v", p, g.Keys(), want.Keys())
	}
	wm, gm := want.G("meta"), g.G("meta")
	if marshal(wm.Keys()) != marshal(gm.Keys()) {
		t.Errorf("%s : clés meta Go %v, Python %v", p, gm.Keys(), wm.Keys())
	}
	for _, k := range []string{"tool", "project", "project_number"} {
		if marshal(wm.G(k).X) != marshal(gm.G(k).X) {
			t.Errorf("%s : meta.%s Go %s, Python %s", p, k, marshal(gm.G(k).X), marshal(wm.G(k).X))
		}
	}
	if gm.G("version").Str() != version.Version {
		t.Errorf("%s : meta.version %v", p, gm.G("version").X)
	}
	for _, k := range []string{"collected_at", "started_at"} {
		if !tsRe.MatchString(gm.G(k).Str()) {
			t.Errorf("%s : meta.%s %q", p, k, gm.G(k).Str())
		}
	}
	if withStats && collecttest.Canon(wm.G("http_stats").X) != collecttest.Canon(gm.G("http_stats").X) {
		t.Errorf("%s : http_stats Go %s, Python %s", p, marshal(gm.G("http_stats").X), marshal(wm.G("http_stats").X))
	}
	wc, gc := want.G("calls"), g.G("calls")
	wk, gk := j.SetOf(wc.Keys()...), j.SetOf(gc.Keys()...)
	if miss := wk.Minus(gk).Sorted(); len(miss) > 0 {
		t.Errorf("%s : clés absentes en Go : %v", p, miss)
	}
	if extra := gk.Minus(wk).Sorted(); len(extra) > 0 {
		t.Errorf("%s : clés en trop en Go : %v", p, extra)
	}
	for _, k := range wk.Inter(gk).Sorted() {
		w, gv := marshal(wc.G(k).X), marshal(gc.G(k).X)
		if w != gv {
			t.Errorf("%s : calls[%q]\n  Go     %s\n  Python %s", p, k, short(gv), short(w))
		}
	}
}

func scenarioOptions(sc j.V) Options {
	var only j.Set
	if sc.G("only").IsList() {
		only = j.SetOf(sc.G("only").Strs()...)
	}
	return Options{Threads: sc.G("threads").Int(), Only: only, Skip: j.SetOf(sc.G("skip").Strs()...),
		MaxEffectiveFW: sc.G("max_eff").Int()}
}

// orgLevel : requêtes portant sur des données d'organisation (mutualisées entre projets).
var orgLevel = []string{"/organizations/9", "/folders/7", "/folders/8", "googleapis.com/v1/roles/",
	"groups:lookup", "/memberships", "/accessPolicies"}

func TestCollectParity(t *testing.T) {
	doc := collecttest.Load(t, parityFile)
	for _, sc := range doc.G("scenarios").L() {
		t.Run(sc.G("name").Str(), func(t *testing.T) {
			rp := collecttest.NewReplay(sc.G("requests"))
			api := collecttest.NewLogAPI(rp.ClientQuota(sc))
			o := scenarioOptions(sc)
			if sc.G("shared").IsTrue() {
				o.Shared = NewShared()
			}
			for i, p := range sc.G("projects").Strs() {
				var lines []string
				o.Log = func(s string) { lines = append(lines, s) }
				raw := New(api, p, o).Run()
				compareRaw(t, p, sc.G("raws").I(i), raw, true)
				if w, g := marshal(sc.G("logs").I(i).X), marshal(lines); w != g {
					t.Errorf("%s : journal\n  Go     %s\n  Python %s", p, g, w)
				}
			}
			rp.Check(t)
			api.Check(t, sc.G("api_calls"))
			if len(rp.Unexpected) > 0 {
				t.Errorf("%d requête(s) inattendue(s)", len(rp.Unexpected))
			}
			switch sc.G("name").Str() {
			case "shared", "noshare":
				want := 1
				if sc.G("name").Str() == "noshare" {
					want = 2
				}
				for k, n := range rp.Got {
					// droits d'un compte de service dans l'organisation (Cloud Asset) : recherche propre à chaque projet,
					// jamais mutualisée (un même compte peut avoir des droits dans plusieurs organisations)
					if strings.Contains(k, "/organizations/9:searchAllIamPolicies") {
						continue
					}
					for _, s := range orgLevel {
						if strings.Contains(k, s) && n != want {
							t.Errorf("donnée d'organisation demandée %d fois (attendu %d) : %s", n, want, k)
						}
					}
				}
				if collecttest.Total(rp.Got, "/organizations/9:getIamPolicy") != want {
					t.Errorf("IAM d'organisation : %d requête(s)", collecttest.Total(rp.Got, "/organizations/9:getIamPolicy"))
				}
			}
		})
	}
}

// TestConcurrentProjects : deux projets collectés EN MÊME TEMPS sur le même cache (ce que le Python ne fait
// pas) : mêmes données que la collecte séquentielle Python, données d'organisation demandées une seule fois.
func TestConcurrentProjects(t *testing.T) {
	doc := collecttest.Load(t, parityFile)
	var sc j.V
	for _, s := range doc.G("scenarios").L() {
		if s.G("name").Str() == "shared" {
			sc = s
		}
	}
	rp := collecttest.NewReplay(sc.G("requests"))
	api := collecttest.NewLogAPI(rp.Client())
	o := scenarioOptions(sc)
	o.Shared = NewShared()
	projects := sc.G("projects").Strs()
	raws := make([]*j.OMap, len(projects))
	var wg sync.WaitGroup
	for i, p := range projects {
		wg.Add(1)
		go func() {
			defer wg.Done()
			raws[i] = New(api, p, o).Run()
		}()
	}
	wg.Wait()
	for i, p := range projects {
		compareRaw(t, p, sc.G("raws").I(i), raws[i], false)
	}
	rp.Check(t)
	api.Check(t, sc.G("api_calls"))
}

func TestListProjectsParity(t *testing.T) {
	doc := collecttest.Load(t, parityFile)
	for _, c := range doc.G("list_projects").L() {
		t.Run(c.G("name").Str(), func(t *testing.T) {
			rp := collecttest.NewReplay(c.G("requests"))
			api := collecttest.NewLogAPI(rp.Client())
			got := ListProjects(api)
			if w, g := marshal(c.G("result").X), marshal(got); w != g {
				t.Errorf("ListProjects\n  Go     %s\n  Python %s", g, w)
			}
			rp.Check(t)
			api.Check(t, c.G("api_calls"))
		})
	}
}

func TestConstantsParity(t *testing.T) {
	doc := collecttest.Load(t, parityFile)
	eq := func(name string, want j.V, got any) {
		if w, g := collecttest.Canon(want.X), collecttest.Canon(got); w != g {
			t.Errorf("%s\n  Go     %s\n  Python %s", name, g, w)
		}
	}
	eq("SERVICES", doc.G("services"), Services)
	eq("ORG_CONSTRAINTS", doc.G("org_constraints"), OrgConstraints)
	eq("SHARED_PREFIXES", doc.G("shared_prefixes"), SharedPrefixes)
	api := j.NewMap()
	for k, v := range API {
		api.Set(k, v)
	}
	eq("API", doc.G("api"), api)
	eq("MAX_*", doc.G("max"), j.M("bq_tables", MaxBQTables, "groups", MaxGroups, "ext_sa", MaxExtSA,
		"asset_sa", MaxAssetSA, "asset_sa2", MaxAssetSA2))
	for _, s := range doc.G("safe_id").L() {
		if got := SafeID.MatchString(s.I(0).Str()); got != s.I(1).IsTrue() {
			t.Errorf("SafeID(%q) = %v, Python %v", s.I(0).Str(), got, s.I(1).X)
		}
	}
	if SafeID.MatchString("abcde\n") {
		t.Error(`SafeID accepte « \n » final`)
	}
	refs := doc.G("project_ref").L()
	if len(refs) < 20 {
		t.Fatalf("project_ref : %d cas", len(refs))
	}
	for _, c := range refs {
		in := c.I(0).Str()
		got := SplitProjects(in)
		each, oks, gl := []any{}, []any{}, []any{}
		for _, x := range strings.Split(in, ",") {
			each = append(each, ProjectRef(x))
		}
		for _, x := range got {
			gl = append(gl, x)
			oks = append(oks, ProjectRefOK(x))
		}
		g := collecttest.Canon([]any{gl, each, oks})
		if w := collecttest.Canon([]any{c.I(1).X, c.I(2).X, c.I(3).X}); g != w {
			t.Errorf("project_ref(%q)\n  Go     %s\n  Python %s", in, g, w)
		}
	}
}

// ------------------------------------------------------------------ aides de concurrence

func TestPmapOrderLimitAndPanics(t *testing.T) {
	c := New(nil, "p", Options{Threads: 3})
	var cur, peak, ran int32
	items := make([]int, 40)
	for i := range items {
		items[i] = i
	}
	out := pmap(c, items, func(i int) string {
		n := atomic.AddInt32(&cur, 1)
		for {
			p := atomic.LoadInt32(&peak)
			if n <= p || atomic.CompareAndSwapInt32(&peak, p, n) {
				break
			}
		}
		for k := 0; k < 20000; k++ { // laisse les autres tâches démarrer
			_ = k * k
		}
		atomic.AddInt32(&cur, -1)
		atomic.AddInt32(&ran, 1)
		return fmt.Sprint(i * 2)
	})
	for i, s := range out {
		if s != fmt.Sprint(i*2) {
			t.Fatalf("ordre perdu : out[%d] = %s", i, s)
		}
	}
	if peak > 3 || peak < 1 {
		t.Errorf("parallélisme maximal %d (limite 3)", peak)
	}
	// une exception : toutes les tâches s'exécutent, la première (dans l'ordre) est relancée
	ran = 0
	func() {
		defer func() {
			if r := recover(); r != "KeyError: 'a'" {
				t.Errorf("panique relancée : %v", r)
			}
		}()
		pmap(c, items, func(i int) int {
			atomic.AddInt32(&ran, 1)
			switch i {
			case 7:
				panic("KeyError: 'a'")
			case 30:
				panic("KeyError: 'b'")
			}
			return i
		})
	}()
	if ran != int32(len(items)) {
		t.Errorf("%d tâches exécutées sur %d", ran, len(items))
	}
	if got := pmap(c, []int{}, func(i int) int { return i }); len(got) != 0 {
		t.Error("pmap vide")
	}
	if New(nil, "p", Options{Threads: 0}).threads != 1 || New(nil, "p", Options{Threads: -3}).threads != 1 {
		t.Error("threads = max(1, n)")
	}
}

func TestSharedOnceConcurrent(t *testing.T) {
	s := NewShared()
	var calls int32
	var wg sync.WaitGroup
	res := make([]*j.OMap, 64)
	for i := range res {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res[i] = s.do("crm.org:9", func() *j.OMap {
				atomic.AddInt32(&calls, 1)
				return j.M("status", "ok", "data", j.M("n", 1))
			})
		}()
	}
	wg.Wait()
	if calls != 1 {
		t.Fatalf("collecte exécutée %d fois", calls)
	}
	for _, r := range res {
		if r != res[0] {
			t.Fatal("résultats différents")
		}
	}
	// une collecte qui panique n'est pas mémorisée (Python : clé absente du dict, nouvel essai)
	func() {
		defer func() { _ = recover() }()
		s.do("iam.role:roles/x", func() *j.OMap { panic("KeyError: 'name'") })
	}()
	r := s.do("iam.role:roles/x", func() *j.OMap { return j.M("status", "ok") })
	if r == nil || s.Len() != 2 {
		t.Errorf("nouvel essai après panique : %v (cache %d)", r, s.Len())
	}
	// once : seules les clés aux préfixes partagés passent par le cache
	c := New(nil, "p", Options{Shared: s})
	n := 0
	f := func() *j.OMap { n++; return j.M("status", "ok") }
	c.once("crm.org:9", f)
	c.once("iam.role:projects/p/roles/x", f)
	c.once("iam.role:projects/p/roles/x", f)
	if n != 2 {
		t.Errorf("once : %d collecte(s), attendu 2 (clé partagée en cache, clé projet recollectée)", n)
	}
	c2 := New(nil, "p", Options{})
	c2.once("crm.org:9", f)
	if n != 3 {
		t.Error("sans cache partagé, once collecte toujours")
	}
}

func TestHelpers(t *testing.T) {
	for in, want := range map[string]string{"bk-1_a.b~c": "bk-1_a.b~c", "a/b c:é@": "a%2Fb%20c%3A%C3%A9%40", "": ""} {
		if got := quote(in); got != want {
			t.Errorf("quote(%q) = %q, attendu %q", in, got, want)
		}
	}
	for _, x := range []struct{ n, l, want int }{{3, 5, 3}, {9, 5, 5}, {0, 5, 0}, {-1, 5, 4}, {-9, 5, 0}, {-1, 0, 0}} {
		if got := cut(x.n, x.l); got != x.want {
			t.Errorf("cut(%d, %d) = %d, attendu %d", x.n, x.l, got, x.want)
		}
	}
	if rlast("a/b/c") != "c" || rlast("abc") != "abc" || rlast("a/") != "" {
		t.Error("rlast")
	}
	if pyErr(fmt.Errorf("x")) == "" || pyErr("KeyError: 'k'") != "KeyError: 'k'" || pyErr(3) != "3" {
		t.Error("pyErr")
	}
	var arr []int
	func() {
		defer func() {
			if r := recover(); r == nil || !strings.HasPrefix(pyErr(r), "RuntimeError: ") {
				t.Errorf("pyErr(runtime) = %v", r)
			}
		}()
		_ = arr[3]
	}()
}
