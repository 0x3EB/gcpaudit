package collect

import (
	"sort"
	"strings"
	"sync"
	"testing"

	"gcpaudit/internal/j"
)

// Corrections 2.3.2 de la collecte (HttpFixes232.test_osconfig_without_instances Python et équivalents Go) :
// OS Config sans inventaire des VM lisible, régions des déclencheurs Cloud Build quand celles de Compute sont
// inconnues.

// urlAPI : faux client : résultats « ok » vides, sauf ceux que pagedRes fournit ; URL demandées enregistrées.
type urlAPI struct {
	mu       sync.Mutex
	urls     []string
	pagedRes func(u string) *j.OMap // nil : liste vide
}

func (a *urlAPI) rec(u string) {
	a.mu.Lock()
	a.urls = append(a.urls, u)
	a.mu.Unlock()
}

// sorted : URL demandées, triées (les appels par emplacement sont concurrents).
func (a *urlAPI) sorted() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := append([]string(nil), a.urls...)
	sort.Strings(out)
	return out
}

func (a *urlAPI) Get(u string, _ *j.OMap) *j.OMap {
	a.rec(u)
	return j.M("status", "ok", "data", j.NewMap())
}

func (a *urlAPI) Post(u string, _ any, _ *j.OMap) *j.OMap {
	a.rec(u)
	return j.M("status", "ok", "data", j.NewMap())
}

func (a *urlAPI) Paged(u, _ string, _ *j.OMap, _ int, _, _ string) *j.OMap {
	a.rec(u)
	if a.pagedRes != nil {
		if r := a.pagedRes(u); r != nil {
			return r
		}
	}
	return j.M("status", "ok", "data", []any{})
}

func (a *urlAPI) Aggregated(u, _ string, _ int) *j.OMap {
	a.rec(u)
	return j.M("status", "ok", "data", []any{})
}

func (a *urlAPI) Stats() map[string]int { return map[string]int{} }

const vmUnknown = "inventaire des VM (compute.instances) illisible : zones à interroger inconnues"

func TestOsconfigWithoutInstances(t *testing.T) {
	api := &urlAPI{}
	c := New(api, "p", Options{})
	c.enabled = j.SetOf("osconfig.googleapis.com")
	c.put("compute.instances", j.M("status", "denied", "http", 403, "error", "x"))
	c.cOsconfig()
	for _, k := range []string{"osconfig.vulns", "osconfig.inventories"} {
		if g := marshal(c.call(k).X); g != marshal(j.M("status", "error", "error", vmUnknown)) {
			t.Errorf("%s : %s", k, g)
		}
	}
	if g := api.sorted(); marshal(g) != marshal([]string{OSC + "/projects/p/patchDeployments"}) {
		t.Errorf("requêtes %v", g)
	}

	// API Compute désactivée : aucune VM (listes vides) ; VM non collectées (--only) ou illisibles : erreur
	for _, tc := range []struct {
		name string
		inst *j.OMap
		want string
	}{
		{"api_off", j.M("status", "api_off", "api", "compute.googleapis.com"), "ok"},
		{"non collectées", nil, "error"},
		{"erreur", j.M("status", "error", "error", "HTTPError: 500"), "error"},
		{"aucune VM", j.M("status", "ok", "data", []any{}), "ok"},
	} {
		c := New(&urlAPI{}, "p", Options{})
		if tc.inst != nil {
			c.put("compute.instances", tc.inst)
		}
		c.cOsconfig()
		for _, k := range []string{"osconfig.vulns", "osconfig.inventories"} {
			if r := c.call(k); r.G("status").Str() != tc.want || (tc.want == "ok" && marshal(r.X) != `{"status":"ok","data":[]}`) {
				t.Errorf("%s : %s %s", tc.name, k, marshal(r.X))
			}
		}
	}

	// VM connues : une requête par zone
	api = &urlAPI{}
	c = New(api, "p", Options{Threads: 2})
	c.put("compute.instances", j.M("status", "ok", "data", []any{
		j.M("name", "v1", "zone", "https://www.googleapis.com/compute/v1/projects/p/zones/europe-west1-b")}))
	c.cOsconfig()
	want := []string{OSC + "/projects/p/locations/europe-west1-b/instances/-/inventories",
		OSC + "/projects/p/locations/europe-west1-b/instances/-/vulnerabilityReports", OSC + "/projects/p/patchDeployments"}
	if g := api.sorted(); marshal(g) != marshal(want) || c.call("osconfig.vulns").G("status").Str() != "ok" {
		t.Errorf("VM connues : requêtes %v, %s", g, marshal(c.call("osconfig.vulns").X))
	}
}

func TestCloudbuildRegions(t *testing.T) {
	trig := func(l string) string { return CB + "/projects/p/locations/" + l + "/triggers" }
	sa := CB + "/projects/p/locations/global/defaultServiceAccount"
	locs := CB2 + "/projects/p/locations"
	denied := func() *j.OMap { return j.M("status", "denied", "http", 403, "error", "refus", "reason", "") }
	for _, tc := range []struct {
		name    string
		regions *j.OMap // compute.regions (nil : non collecté)
		paged   func(u string) *j.OMap
		urls    []string
		result  string
	}{
		{"régions Compute connues", j.M("status", "ok", "data", []any{j.M("name", "europe-west1")}), nil,
			[]string{sa, trig("europe-west1"), trig("global")}, `{"status":"ok","data":[]}`},
		{"régions de Cloud Build", j.M("status", "denied", "http", 403, "error", "x"), func(u string) *j.OMap {
			if u == locs {
				return j.M("status", "ok", "data", []any{j.M("locationId", "global"), j.M("locationId", "us-central1"),
					j.M("locationId", "europe-west1"), j.M("locationId", "us-central1"), j.M("name", "sans id")})
			}
			return nil
		}, []string{sa, locs, trig("europe-west1"), trig("global"), trig("us-central1")}, `{"status":"ok","data":[]}`},
		{"aucun emplacement régional", nil, nil, []string{sa, locs, trig("global")}, `{"status":"ok","data":[]}`},
		{"emplacements illisibles", nil, func(u string) *j.OMap {
			if u == locs {
				return denied()
			}
			return nil
		}, []string{sa, locs, trig("global")}, `{"status":"ok","data":[],"truncated":true}`},
		{"déclencheurs refusés", nil, func(string) *j.OMap { return denied() }, []string{sa, locs, trig("global")},
			`{"status":"denied","error":"refus","failed_locations":[{"location":"global","status":"denied","http":403,` +
				`"error":"refus","reason":""}]}`},
	} {
		api := &urlAPI{pagedRes: tc.paged}
		c := New(api, "p", Options{Threads: 3})
		if tc.regions != nil {
			c.put("compute.regions", tc.regions)
		}
		c.cCloudbuild()
		w := append([]string(nil), tc.urls...)
		sort.Strings(w)
		if g := api.sorted(); marshal(g) != marshal(w) {
			t.Errorf("%s : requêtes\n  %s", tc.name, strings.Join(g, "\n  "))
		}
		if g := marshal(c.call("cloudbuild.triggers").X); g != tc.result {
			t.Errorf("%s : cloudbuild.triggers %s", tc.name, g)
		}
	}
	// emplacement qui n'est pas un objet : AttributeError Python (x.get), collecteur Cloud Build en erreur
	api := &urlAPI{pagedRes: func(u string) *j.OMap {
		if u == locs {
			return j.M("status", "ok", "data", []any{"us-east1"})
		}
		return nil
	}}
	func() {
		defer func() {
			if r := recover(); pyErr(r) != "AttributeError: 'str' object has no attribute 'get'" {
				t.Errorf("panique %v", r)
			}
		}()
		New(api, "p", Options{}).cCloudbuild()
	}()
}
