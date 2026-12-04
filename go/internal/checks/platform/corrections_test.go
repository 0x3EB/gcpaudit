package platform

import (
	"os"
	"path/filepath"
	"testing"

	"gcpaudit/internal/j"
	"gcpaudit/internal/model"
	"gcpaudit/internal/parity"
)

// TestCorrections : cas faits main des corrections du 2026-12-04 (testdata/corrections.json, produit par
// testdata/gen_corrections.py avec le moteur Python de référence) : branches que les jeux de parité n'exercent pas.
func TestCorrections(t *testing.T) {
	bases, err := parity.Raws()
	if err != nil {
		t.Fatalf("testdata commun illisible : %v", err)
	}
	f, err := os.Open(filepath.Join("testdata", "corrections.json"))
	if err != nil {
		t.Fatalf("testdata/corrections.json : %v (lancer testdata/gen_corrections.py)", err)
	}
	defer f.Close()
	doc, err := j.Decode(f)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, cs := range j.Of(doc).G("cases").L() {
		n++
		name := cs.G("name").Str()
		base, ok := bases[cs.G("base").Str()]
		if !ok {
			t.Fatalf("[%s] base inconnue", name)
		}
		raw := base.Map().Copy()
		calls := base.G("calls").Map().Copy()
		for _, k := range cs.G("del").Strs() {
			calls.Delete(k)
		}
		calls.Update(cs.G("set").Map())
		raw.Set("calls", calls)
		raw.Set("meta", base.G("meta").Map().Copy().Update(cs.G("meta").Map()))
		ids := j.SetOf(cs.G("ids").Strs()...)
		_, res, cov := model.Run(j.Of(raw), false, cs.G("domains").Strs(), func(id string) bool { return ids[id] })
		got := parity.Outcome(res, cov)
		exp := cs.G("expected")
		for _, id := range ids.Sorted() {
			e, g := exp.G(id), got[id]
			switch {
			case e.Nil() && g.Nil():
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
	if n == 0 {
		t.Fatal("corrections.json : aucun cas")
	}
	t.Logf("%d cas de corrections comparés", n)
}
