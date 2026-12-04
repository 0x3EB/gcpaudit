package iam

import (
	"os"
	"path/filepath"
	"sort"
	"testing"

	"gcpaudit/internal/j"
	m "gcpaudit/internal/model"
	"gcpaudit/internal/parity"
)

// TestParityExtra : cas complémentaires (testdata/extra_cases.json, produits par testdata/gen_extra.py à partir
// du moteur Python) qui exercent les branches absentes du jeu de parité commun.
func TestParityExtra(t *testing.T) {
	bases, err := parity.Raws()
	if err != nil {
		t.Fatalf("testdata illisible : %v", err)
	}
	f, err := os.Open(filepath.Join("testdata", "extra_cases.json"))
	if err != nil {
		t.Fatalf("extra_cases.json : %v (lancer testdata/gen_extra.py)", err)
	}
	defer f.Close()
	doc, err := j.Decode(f)
	if err != nil {
		t.Fatal(err)
	}
	reg := map[string]bool{}
	for _, id := range m.Registered() {
		reg[id] = true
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
		meta := base.G("meta").Map().Copy()
		for _, k := range cs.G("meta_del").Strs() {
			meta.Delete(k)
		}
		meta.Update(cs.G("meta").Map())
		raw.Set("meta", meta)

		_, res, cov := m.Run(j.Of(raw), cs.G("show").IsTrue(), cs.G("domains").Strs(), func(id string) bool { return reg[id] })
		got := parity.Outcome(res, cov)
		exp := cs.G("expected")
		ids := j.SetOf(exp.Keys()...)
		for id := range got {
			ids.Add(id)
		}
		keys := ids.Sorted()
		sort.Strings(keys)
		for _, id := range keys {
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
	t.Logf("parité complémentaire : %d cas", n)
}
