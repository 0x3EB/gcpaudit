package morea

import (
	"os"
	"path/filepath"
	"sort"
	"testing"

	"gcpaudit/internal/j"
	"gcpaudit/internal/model"
	"gcpaudit/internal/parity"
)

// TestExtra : cas synthétiques (testdata/extra.json, produit par testdata/gen_extra.py avec le moteur Python)
// couvrant les branches que testdata/parity.json n'exerce pas : données nulles, regex Unicode, tris, troncatures.
func TestExtra(t *testing.T) {
	f, err := os.Open(filepath.Join("testdata", "extra.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	doc, err := j.Decode(f)
	if err != nil {
		t.Fatal(err)
	}
	bases, err := parity.Raws()
	if err != nil {
		t.Fatal(err)
	}
	reg := map[string]bool{}
	for _, id := range model.Registered() {
		reg[id] = true
	}
	n := 0
	for _, c := range j.Of(doc).G("cases").L() {
		name := c.G("name").Str()
		base, ok := bases[c.G("base").Str()]
		if !ok {
			t.Fatalf("%s : base %s inconnue", name, c.G("base").Str())
		}
		r := base.Map().Copy()
		calls := base.G("calls").Map().Copy()
		r.Set("calls", calls)
		for _, kv := range c.G("set").Items() {
			if kv.V.Nil() {
				calls.Delete(kv.K)
			} else {
				calls.Set(kv.K, kv.V.X)
			}
		}
		_, res, cov := model.Run(j.Of(r), false, []string{"example.com"}, func(id string) bool { return reg[id] })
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
				t.Errorf("[%s] %s : Python : aucun résultat ; Go : %s", name, id, j.Repr(g.X))
			case g.Nil():
				t.Errorf("[%s] %s : Go : aucun résultat ; Python : %s", name, id, j.Repr(e.X))
			default:
				if d := parity.Diff("", e, g); d != "" {
					t.Errorf("[%s] %s : %s", name, id, d)
				}
			}
		}
		n++
	}
	t.Logf("%d cas synthétiques", n)
}
