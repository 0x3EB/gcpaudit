package moreb

import (
	"os"
	"path/filepath"
	"sort"
	"testing"

	"gcpaudit/internal/j"
	"gcpaudit/internal/model"
	"gcpaudit/internal/parity"
)

// TestCrafted : collectes construites à la main (testdata/gen_crafted.py, résultat attendu produit par le moteur
// Python) pour les branches que testdata/parity.json n'exerce pas : erreurs de type, tris, plafonds, notes...
func TestCrafted(t *testing.T) {
	f, err := os.Open(filepath.Join("testdata", "crafted.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	doc, err := j.Decode(f)
	if err != nil {
		t.Fatal(err)
	}
	reg := map[string]bool{}
	for _, id := range model.Registered() {
		reg[id] = true
	}
	for _, c := range j.Of(doc).G("cases").L() {
		name := c.G("name").Str()
		_, res, cov := model.Run(c.G("raw"), false, nil, func(id string) bool { return reg[id] })
		got := parity.Outcome(res, cov)
		exp := c.G("expected")
		ids := map[string]bool{}
		for id := range got {
			ids[id] = true
		}
		for _, id := range exp.Keys() {
			ids[id] = true
		}
		var sorted []string
		for id := range ids {
			sorted = append(sorted, id)
		}
		sort.Strings(sorted)
		for _, id := range sorted {
			e, g := exp.G(id), got[id]
			switch {
			case e.Nil():
				t.Errorf("[%s] %s : Python aucun résultat ; Go %s", name, id, j.Repr(g.X))
			case g.Nil():
				t.Errorf("[%s] %s : Go aucun résultat ; Python %s", name, id, j.Repr(e.X))
			default:
				if d := parity.Diff("", e, g); d != "" {
					t.Errorf("[%s] %s : %s", name, id, d)
				}
			}
		}
	}
}
