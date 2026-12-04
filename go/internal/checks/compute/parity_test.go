package compute

import (
	"testing"

	m "gcpaudit/internal/model"
	"gcpaudit/internal/parity"
)

func TestParity(t *testing.T) { parity.Run(t, nil) }

// FW_REMED : la constante portée doit être celle des métadonnées générées (NET-003 à NET-006).
func TestFWRemed(t *testing.T) {
	for _, id := range []string{"NET-003", "NET-004", "NET-005", "NET-006"} {
		meta, ok := m.MetaOf(id)
		if !ok || meta.Remediation != fwRemed {
			t.Errorf("%s : remédiation %q ≠ FW_REMED", id, meta.Remediation)
		}
	}
}
