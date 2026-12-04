package preflight

import (
	"encoding/json"
	"testing"

	"gcpaudit/internal/collect/collecttest"
	"gcpaudit/internal/j"
)

// TestPreflightParity : mêmes requêtes HTTP, mêmes appels d'API et mêmes résultats que run_preflight Python
// (données : internal/collect/testdata/gen_parity.py).
func TestPreflightParity(t *testing.T) {
	doc := collecttest.Load(t, "testdata/preflight_parity.json")
	for _, c := range doc.G("cases").L() {
		t.Run(c.G("name").Str(), func(t *testing.T) {
			rp := collecttest.NewReplay(c.G("requests"))
			api := collecttest.NewLogAPI(rp.ClientQuota(c))
			got := Run(api, c.G("project").Str())
			want := c.G("result").L()
			if len(got) != len(want) {
				t.Fatalf("%d résultats, Python %d", len(got), len(want))
			}
			for i, w := range want {
				g := []string{got[i].Cap, got[i].Status, got[i].Err, got[i].Role, got[i].Checks}
				gb, _ := json.Marshal(g)
				wb, _ := json.Marshal(w.Strs())
				if string(gb) != string(wb) {
					t.Errorf("sonde %d\n  Go     %s\n  Python %s", i, gb, wb)
				}
			}
			rp.Check(t)
			api.Check(t, c.G("api_calls"))
		})
	}
}

// TestProbesUntouched : Run ne modifie pas les sondes générées (copie des paramètres avant « _body »/{p}).
func TestProbesUntouched(t *testing.T) {
	before, _ := j.Marshal(Probes, 0)
	rp := collecttest.NewReplay(j.Of(nil))
	Run(collecttest.NewLogAPI(rp.Client()), "p1")
	after, _ := j.Marshal(Probes, 0)
	if string(before) != string(after) {
		t.Error("Probes modifié par Run")
	}
	if len(Label) != 10 || len(Hint) != 5 || Hint["disabled"] == "" {
		t.Error("Label / Hint")
	}
	for k := range Hint {
		if Label[k] == "" {
			t.Errorf("conseil sans libellé : %s", k)
		}
	}
}
