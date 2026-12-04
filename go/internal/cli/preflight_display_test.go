package cli

import (
	"testing"

	"gcpaudit/internal/collect/collecttest"
)

// TestPreflightDisplayParity : rendu de la commande preflight (sans couleurs) identique à cmd_preflight Python sur
// les cas du banc de parité du préflight, dont les identités fédérées avec et sans projet de quota
// (données : internal/collect/testdata/gen_parity.py).
func TestPreflightDisplayParity(t *testing.T) {
	doc := collecttest.Load(t, "../preflight/testdata/preflight_parity.json")
	for _, c := range doc.G("cases").L() {
		t.Run(c.G("name").Str(), func(t *testing.T) {
			rp := collecttest.NewReplay(c.G("requests"))
			a := mustParse(t, "preflight", "-p", c.G("project").Str())
			a.conn = &conn{api: rp.ClientQuota(c), ident: "auditeur@corp.example", desc: "test"}
			rc, out, errs := runCmd(a)
			d := c.G("display")
			if rc != d.G("rc").Int() {
				t.Errorf("code Go %d, Python %d", rc, d.G("rc").Int())
			}
			if w := d.G("stdout").Str(); out != w {
				t.Errorf("sortie standard\n--- Go\n%s\n--- Python\n%s", out, w)
			}
			if w := d.G("stderr").Str(); errs != w {
				t.Errorf("sortie d'erreur\n--- Go\n%s\n--- Python\n%s", errs, w)
			}
		})
	}
}
