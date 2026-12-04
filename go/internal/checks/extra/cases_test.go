package extra

import (
	"os"
	"path/filepath"
	"testing"

	"gcpaudit/internal/checks/common"
	"gcpaudit/internal/j"
	m "gcpaudit/internal/model"
	"gcpaudit/internal/parity"
)

// Cas faits main (testdata/gen_cases.py, résultats du moteur Python) pour les branches que les collectes de
// démonstration n'exercent pas : contrôles d'extra.py et evaluator_for(...).open_ports(SENSITIVE).

var ids = j.SetOf("IAM-014", "IAM-015", "NET-013", "SRV-006", "SRV-007", "CB-001", "CB-002", "CB-003", "AR-001",
	"AR-002", "AR-003", "PS-001", "PS-002", "DP-001", "DP-002", "DP-003", "NB-001", "NB-002")

func loadCases(t *testing.T) []j.V {
	t.Helper()
	f, err := os.Open(filepath.Join("testdata", "cases.json"))
	if err != nil {
		t.Fatalf("testdata/cases.json illisible : %v (lancer testdata/gen_cases.py)", err)
	}
	defer f.Close()
	v, err := j.Decode(f)
	if err != nil {
		t.Fatal(err)
	}
	return j.Of(v).G("cases").L()
}

// applySets : mêmes règles que apply() de gen_cases.py.
func applySets(base j.V, sets j.V) j.V {
	r := base.Map().Copy()
	calls := base.G("calls").Map().Copy()
	r.Set("calls", calls)
	for _, kv := range sets.Items() {
		if n := len(kv.K); n >= 2 && kv.K[n-2:] == ":*" {
			prefix := kv.K[:n-1]
			for _, k := range calls.Keys() {
				if len(k) >= len(prefix) && k[:len(prefix)] == prefix {
					calls.Delete(k)
				}
			}
			continue
		}
		if kv.V.Nil() {
			calls.Delete(kv.K)
		} else {
			calls.Set(kv.K, kv.V.X)
		}
	}
	return j.Of(r)
}

func TestHandmadeCases(t *testing.T) {
	bases, err := parity.Raws()
	if err != nil {
		t.Fatal(err)
	}
	for _, cs := range loadCases(t) {
		name := cs.G("name").Str()
		base, ok := bases[cs.G("base").Str()]
		if !ok {
			t.Fatalf("%s : base %s inconnue", name, cs.G("base").Str())
		}
		raw := applySets(base, cs.G("set"))
		_, res, cov := m.Run(raw, cs.G("show").IsTrue(), cs.G("domains").Strs(), func(id string) bool { return ids[id] })
		got := parity.Outcome(res, cov)
		exp := cs.G("expected")
		for id := range ids {
			e, g := exp.G(id), got[id]
			switch {
			case e.Nil() && g.Nil():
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
		checkEvaluators(t, name, raw, cs.G("evaluators"))
	}
}

func checkEvaluators(t *testing.T, name string, raw, exp j.V) {
	t.Helper()
	c := m.NewCtx(raw, false, nil)
	var got []any
	func() {
		defer func() {
			if r := recover(); r != nil { // comme le try/except de gen_cases.py
				got = nil
			}
		}()
		effs := EffEntries(c)
		insts := c.Opt("compute.instances").L()
		for _, e := range effs {
			var inst j.V
			found := false
			for _, i := range insts {
				if i.G("name").Str() == e.Name && j.Last(i.G("zone").Str()) == e.Zone {
					inst, found = i, true
					break
				}
			}
			if !found {
				continue
			}
			opened, all := EvaluatorFor(c, inst, e.Nic, e.Eff).OpenPorts(common.SensitivePorts())
			var op []any
			for _, o := range opened {
				op = append(op, []any{o.Proto, o.Port, o.Rule})
			}
			if op == nil {
				op = []any{}
			}
			var allV any
			if all != "" {
				allV = all
			}
			got = append(got, j.M("zone", e.Zone, "name", e.Name, "nic", e.Nic, "open", op, "all", allV))
		}
	}()
	if got == nil {
		got = []any{}
	}
	b, _ := j.Marshal(got, 0)
	gv, _ := j.DecodeBytes(b)
	if d := parity.Diff("evaluators", exp, j.Of(gv)); d != "" {
		t.Errorf("[%s] %s", name, d)
	}
}
