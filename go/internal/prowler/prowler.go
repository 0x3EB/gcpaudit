// Package prowler : correspondance des contrôles GCP de Prowler avec gcpaudit.
package prowler

// Entry : contrôle Prowler -> identifiant gcpaudit ("" = non couvert, raison dans NotCovered).
type Entry struct{ Name, ID string }

// Covered : nombre de contrôles Prowler couverts.
func Covered() int {
	n := 0
	for _, e := range Map {
		if e.ID != "" {
			n++
		}
	}
	return n
}
