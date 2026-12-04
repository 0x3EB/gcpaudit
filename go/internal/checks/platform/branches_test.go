package platform

import (
	"os"
	"path/filepath"
	"sort"
	"testing"

	"gcpaudit/internal/j"
	"gcpaudit/internal/model"
	"gcpaudit/internal/parity"
)

// TestBranches : cas faits main (testdata/branches.json, produit par testdata/gen_branches.py à partir du
// moteur Python) pour les branches que le jeu de parité commun n'exerce pas : clés de raw_prod.json
// remplacées, résultat attendu du Python restreint aux contrôles de ce paquet.
func TestBranches(t *testing.T) {
	bases, err := parity.Raws()
	if err != nil {
		t.Fatalf("testdata commun illisible : %v", err)
	}
	base, ok := bases["prod"]
	if !ok {
		t.Fatal("collecte raw_prod.json absente")
	}
	f, err := os.Open(filepath.Join("testdata", "branches.json"))
	if err != nil {
		t.Fatalf("testdata/branches.json : %v", err)
	}
	defer f.Close()
	doc, err := j.Decode(f)
	if err != nil {
		t.Fatal(err)
	}
	mine := map[string]bool{}
	for _, id := range model.Registered() {
		mine[id] = true
	}
	n := 0
	for _, c := range j.Of(doc).G("cases").L() {
		name := c.G("name").Str()
		raw := base.Map().Copy()
		calls := base.G("calls").Map().Copy()
		for _, kv := range c.G("set").Items() {
			calls.Set(kv.K, kv.V.X)
		}
		raw.Set("calls", calls)
		_, res, cov := model.Run(j.Of(raw), c.G("show").IsTrue(), []string{"example.com"}, func(id string) bool { return mine[id] })
		got := parity.Outcome(res, cov)
		exp := c.G("expected")
		ids := map[string]bool{}
		for id := range got {
			ids[id] = true
		}
		for _, id := range exp.Keys() {
			ids[id] = true
		}
		sorted := make([]string, 0, len(ids))
		for id := range ids {
			sorted = append(sorted, id)
		}
		sort.Strings(sorted)
		for _, id := range sorted {
			e, g := exp.G(id), got[id]
			switch {
			case e.Nil():
				t.Errorf("[%s] %s : Python sans résultat, Go %s", name, id, j.Repr(g.X))
			case g.Nil():
				t.Errorf("[%s] %s : Go sans résultat, Python %s", name, id, j.Repr(e.X))
			default:
				if d := parity.Diff("", e, g); d != "" {
					t.Errorf("[%s] %s %s", name, id, d)
				}
			}
		}
		n++
	}
	t.Logf("%d cas de branches comparés", n)
}
