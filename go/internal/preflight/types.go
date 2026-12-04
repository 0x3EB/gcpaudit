package preflight

import "gcpaudit/internal/j"

// Probe : une requête légère par capacité.
type Probe struct {
	Cap, Method, URL string
	Params           *j.OMap // « {p} » remplacé par le projet ; « _body » = corps du POST
	Role, Checks     string
}
