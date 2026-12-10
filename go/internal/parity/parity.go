// Package parity : compare le moteur Go au moteur Python de référence (testdata/parity.json produit par
// tools/gen_from_python.py, et testdata/parity_extra.json facultatif, même format, bases raw_<base>.json) : statut, constat, preuves (ordre des colonnes compris), notes, preuve, couverture.
//
// Variables d'environnement : PARITY_CASE=<sous-chaîne> (filtrer les cas), PARITY_MAX=<n> (exemples affichés
// par contrôle, défaut 2).
package parity

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"

	"gcpaudit/internal/j"
	"gcpaudit/internal/model"
)

type tcase struct {
	Name     string
	Base     string
	Muts     [][2]string
	Show     bool
	Domains  []string
	Profiles j.V // déclarations identity_profiles de la fiche de mission (facultatif)
	Envs     j.V // environnement des projets (environments) de la fiche de mission (facultatif)
	Expected *j.OMap
	Diff     *j.OMap
	DiffFrom string
	Absent   []string
}

var (
	loadOnce sync.Once
	bases    map[string]j.V
	cases    []tcase
	loadErr  error
)

func Dir() string {
	_, f, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(f), "..", "..", "testdata")
}

func readJSON(p string) (any, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return j.Decode(f)
}

func load() {
	bases = map[string]j.V{}
	for _, name := range []string{"parity.json", "parity_extra.json"} {
		path := filepath.Join(Dir(), name)
		if _, err := os.Stat(path); err != nil && name != "parity.json" {
			continue // jeu complémentaire facultatif
		}
		v, err := readJSON(path)
		if err != nil {
			loadErr = err
			return
		}
		for _, c := range j.Of(v).G("cases").L() {
			tc := tcase{Name: c.G("name").Str(), Base: c.G("base").Str(), Show: c.G("show").IsTrue(),
				Domains: c.G("domains").Strs(), Profiles: c.G("profiles"), Envs: c.G("environments"), Expected: c.G("expected").Map(),
				Diff:     c.G("diff").Map(),
				DiffFrom: c.G("diff_from").Str(), Absent: c.G("absent").Strs()}
			for _, m := range c.G("muts").L() {
				tc.Muts = append(tc.Muts, [2]string{m.I(0).Str(), m.I(1).Str()})
			}
			if _, ok := bases[tc.Base]; !ok {
				b, err := readJSON(filepath.Join(Dir(), "raw_"+tc.Base+".json"))
				if err != nil {
					loadErr = err
					return
				}
				bases[tc.Base] = j.Of(b)
			}
			cases = append(cases, tc)
		}
	}
}

// Raws : collectes de référence (raw_<base>.json) telles que générées par le Python.
func Raws() (map[string]j.V, error) {
	loadOnce.Do(load)
	return bases, loadErr
}

// Mutate : applique les mutations (mêmes règles que tools/gen_from_python.py).
func Mutate(raw j.V, muts [][2]string) j.V {
	if len(muts) == 0 {
		return raw
	}
	r := raw.Map().Copy()
	calls := raw.G("calls").Map().Copy()
	r.Set("calls", calls)
	for _, m := range muts {
		key, kind := m[0], m[1]
		x, _ := calls.Get(key)
		old := j.Of(x)
		switch kind {
		case "denied":
			calls.Set(key, j.M("status", "denied", "http", 403, "error", "mutation"))
		case "notfound":
			calls.Set(key, j.M("status", "notfound", "http", 404, "error", "mutation"))
		case "api_off":
			calls.Set(key, j.M("status", "api_off", "api", old.G("api").Or("mutation.googleapis.com").X))
		case "empty":
			if old.G("status").Str() != "ok" {
				continue
			}
			n := old.Map().Copy()
			d := old.G("data")
			switch {
			case d.IsList():
				n.Set("data", []any{})
			case d.IsMap():
				n.Set("data", j.NewMap())
			default:
				n.Set("data", nil)
			}
			calls.Set(key, n)
		}
	}
	return j.Of(r)
}

// Outcome : résultat normalisé par contrôle (même forme que outcome() côté Python).
func Outcome(results, coverage []*j.OMap) map[string]j.V {
	out := map[string]j.V{}
	for _, r := range results {
		g := j.Of(r)
		o := j.M("kind", "result", "status", g.G("status").X, "observed", g.G("observed").X,
			"evidence", g.G("evidence").X, "notes", g.G("notes").X, "proof", g.G("proof").X)
		if g.Has("details") {
			o.Set("details", g.G("details").X)
		}
		out[g.G("id").Str()] = normalize(o)
	}
	for _, c := range coverage {
		g := j.Of(c)
		e := g.G("error").X
		if g.G("status").Str() == "bug" {
			e = ""
		}
		o := j.M("kind", "coverage", "status", g.G("status").X, "key", g.G("key").X, "error", e)
		out[g.G("id").Str()] = normalize(o)
	}
	return out
}

// normalize : aller-retour JSON (types Go -> types JSON ordonnés).
func normalize(x any) j.V {
	b, err := j.Marshal(x, 0)
	if err != nil {
		panic(err)
	}
	v, err := j.DecodeBytes(b)
	if err != nil {
		panic(err)
	}
	return j.Of(v)
}

// Diff : première différence entre deux valeurs JSON (ordre des clés compris), "" si égales.
func Diff(path string, a, b j.V) string {
	switch {
	case a.IsNum() && b.IsNum():
		if a.Float() != b.Float() {
			return fmt.Sprintf("%s : %s ≠ %s", path, a.Py(), b.Py())
		}
		return ""
	case a.IsMap() && b.IsMap():
		ka, kb := a.Keys(), b.Keys()
		if strings.Join(ka, "\x00") != strings.Join(kb, "\x00") {
			return fmt.Sprintf("%s : clés %v ≠ %v", path, ka, kb)
		}
		for _, k := range ka {
			if d := Diff(path+"."+k, a.G(k), b.G(k)); d != "" {
				return d
			}
		}
		return ""
	case a.IsList() && b.IsList():
		la, lb := a.L(), b.L()
		for i := 0; i < len(la) && i < len(lb); i++ {
			if d := Diff(path+"["+strconv.Itoa(i)+"]", la[i], lb[i]); d != "" {
				return d
			}
		}
		if len(la) != len(lb) {
			return fmt.Sprintf("%s : %d élément(s) ≠ %d", path, len(la), len(lb))
		}
		return ""
	}
	if !j.Eq(a.X, b.X) {
		return fmt.Sprintf("%s : %s ≠ %s", path, short(a), short(b))
	}
	return ""
}

func short(v j.V) string {
	s := j.Repr(v.X)
	if j.RuneLen(s) > 300 {
		s = j.Head(s, 300) + "…"
	}
	return s
}

func expectedFor(c tcase, byName map[string]tcase) *j.OMap {
	if c.Expected != nil {
		return c.Expected
	}
	ref := byName[c.DiffFrom].Expected.Copy()
	for _, k := range c.Diff.Keys() {
		v, _ := c.Diff.Get(k)
		ref.Set(k, v)
	}
	for _, k := range c.Absent {
		ref.Delete(k)
	}
	return ref
}

// Run : compare les contrôles retenus par only (nil = tous les contrôles enregistrés) sur tous les cas.
func Run(t *testing.T, only func(string) bool) {
	t.Helper()
	if _, err := Raws(); err != nil {
		t.Fatalf("testdata illisible : %v (lancer tools/gen_from_python.py)", err)
	}
	reg := map[string]bool{}
	for _, id := range model.Registered() {
		if only == nil || only(id) {
			reg[id] = true
		}
	}
	if len(reg) == 0 {
		t.Fatal("aucun contrôle enregistré pour ce filtre")
	}
	byName := map[string]tcase{}
	for _, c := range cases {
		byName[c.Name] = c
	}
	filter := os.Getenv("PARITY_CASE")
	maxEx := 2
	if n, err := strconv.Atoi(os.Getenv("PARITY_MAX")); err == nil {
		maxEx = n
	}
	type fail struct {
		n  int
		ex []string
	}
	fails := map[string]*fail{}
	ncases := 0
	for _, c := range cases {
		if filter != "" && !strings.Contains(c.Name, filter) {
			continue
		}
		ncases++
		raw := Mutate(bases[c.Base], c.Muts)
		_, res, cov := model.RunWith(raw, c.Show, c.Domains, c.Profiles, c.Envs, func(id string) bool { return reg[id] })
		got := Outcome(res, cov)
		exp := j.Of(expectedFor(c, byName))
		ids := map[string]bool{}
		for id := range got {
			ids[id] = true
		}
		for _, id := range exp.Keys() {
			if reg[id] {
				ids[id] = true
			}
		}
		for id := range ids {
			e, g := exp.G(id), got[id]
			var d string
			switch {
			case e.Nil():
				d = "Python : aucun résultat ; Go : " + short(g)
			case g.Nil():
				d = "Go : aucun résultat ; Python : " + short(e)
			case e.G("unstable").IsTrue():
				if e.G("status").Str() != g.G("status").Str() || e.G("kind").Str() != g.G("kind").Str() {
					d = fmt.Sprintf("statut %s/%s ≠ %s/%s", e.G("kind").Str(), e.G("status").Str(), g.G("kind").Str(), g.G("status").Str())
				}
			default:
				d = Diff("", e, g)
			}
			if d != "" {
				f := fails[id]
				if f == nil {
					f = &fail{}
					fails[id] = f
				}
				f.n++
				if len(f.ex) < maxEx {
					f.ex = append(f.ex, fmt.Sprintf("[%s] %s", c.Name, d))
				}
			}
		}
	}
	ids := make([]string, 0, len(fails))
	for id := range fails {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		f := fails[id]
		t.Errorf("%s : %d cas divergent(s) sur %d\n    %s", id, f.n, ncases, strings.Join(f.ex, "\n    "))
	}
	if len(fails) == 0 {
		t.Logf("parité OK : %d contrôle(s) × %d cas", len(reg), ncases)
	}
}
