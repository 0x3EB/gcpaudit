package data

import (
	"os"
	"sort"
	"testing"

	"gcpaudit/internal/j"
	"gcpaudit/internal/model"
	"gcpaudit/internal/parity"
)

// TestEdge : cas limites construits à la main (testdata/edge.json, produit par testdata/gen_edge.py avec le
// moteur Python de référence) pour les branches que testdata/parity.json n'exerce pas.
func TestEdge(t *testing.T) {
	f, err := os.Open("testdata/edge.json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	v, err := j.Decode(f)
	if err != nil {
		t.Fatal(err)
	}
	cases := j.Of(v).G("cases").L()
	if len(cases) == 0 {
		t.Fatal("edge.json : aucun cas")
	}
	for _, c := range cases {
		name := c.G("name").Str()
		exp := c.G("expected")
		_, res, cov := model.Run(c.G("raw"), false, []string{"example.com"}, nil)
		got := parity.Outcome(res, cov)
		ids := exp.Keys()
		for id := range got {
			if !exp.Has(id) {
				ids = append(ids, id)
			}
		}
		sort.Strings(ids)
		for _, id := range ids {
			e, g := exp.G(id), got[id]
			switch {
			case e.Nil():
				t.Errorf("[%s] %s : Python aucun résultat ; Go %s", name, id, j.Repr(g.X))
			case g.Nil():
				t.Errorf("[%s] %s : Go aucun résultat ; Python %s", name, id, j.Repr(e.X))
			default:
				if d := parity.Diff("", e, g); d != "" {
					t.Errorf("[%s] %s %s", name, id, d)
				}
			}
		}
	}
	t.Logf("%d cas limites", len(cases))
}
