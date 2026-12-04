package compute

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"gcpaudit/internal/j"
	m "gcpaudit/internal/model"
	"gcpaudit/internal/parity"
)

// TestEdge : cas limites (branches non exercées par testdata/parity.json) : collectes synthétiques dérivées
// de raw_prod.json, résultats attendus produits par le moteur Python (testdata/gen_edge.py -> edge.json).
func TestEdge(t *testing.T) {
	f, err := os.Open(filepath.Join("testdata", "edge.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	doc, err := j.Decode(f)
	if err != nil {
		t.Fatal(err)
	}
	raws, err := parity.Raws()
	if err != nil {
		t.Fatal(err)
	}
	ours := map[string]bool{}
	for _, id := range m.Registered() {
		if strings.HasPrefix(id, "NET-") || strings.HasPrefix(id, "CE-") {
			ours[id] = true
		}
	}
	n := 0
	for _, cs := range j.Of(doc).G("cases").L() {
		n++
		raw := raws["prod"].Map().Copy()
		calls := raws["prod"].G("calls").Map().Copy()
		raw.Set("calls", calls)
		if cs.G("drop_eff").IsTrue() {
			for _, k := range calls.Keys() {
				if strings.HasPrefix(k, "compute.eff_fw:") {
					calls.Delete(k)
				}
			}
		}
		for _, kv := range cs.G("set").Items() {
			calls.Set(kv.K, kv.V.X)
		}
		_, res, cov := m.Run(j.Of(raw), cs.G("show").IsTrue(), []string{"example.com"}, func(id string) bool { return ours[id] })
		got, exp := parity.Outcome(res, cov), cs.G("expected")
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
				t.Errorf("[%s] %s : Python : aucun résultat ; Go : %s", cs.G("name").Str(), id, j.Repr(g.X))
			case g.Nil():
				t.Errorf("[%s] %s : Go : aucun résultat ; Python : %s", cs.G("name").Str(), id, j.Repr(e.X))
			default:
				if d := parity.Diff("", e, g); d != "" {
					t.Errorf("[%s] %s : %s", cs.G("name").Str(), id, d)
				}
			}
		}
	}
	t.Logf("%d cas limites", n)
}
