// Package all : enregistre tous les contrôles (import pour effets de bord).
package all

import (
	_ "gcpaudit/internal/checks/compute"
	_ "gcpaudit/internal/checks/data"
	_ "gcpaudit/internal/checks/extra"
	_ "gcpaudit/internal/checks/iam"
	_ "gcpaudit/internal/checks/morea"
	_ "gcpaudit/internal/checks/moreb"
	_ "gcpaudit/internal/checks/platform"
)
