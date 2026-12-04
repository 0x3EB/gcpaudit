package all

import (
	"testing"

	"gcpaudit/internal/model"
	"gcpaudit/internal/parity"
)

func TestAllRegistered(t *testing.T) {
	reg := map[string]bool{}
	for _, id := range model.Registered() {
		reg[id] = true
	}
	var missing []string
	for _, m := range model.Meta {
		if !reg[m.ID] {
			missing = append(missing, m.ID)
		}
	}
	if len(missing) > 0 || len(reg) != len(model.Meta) {
		t.Fatalf("%d/%d contrôles enregistrés ; manquants : %v", len(reg), len(model.Meta), missing)
	}
}

func TestParityAll(t *testing.T) { parity.Run(t, nil) }
