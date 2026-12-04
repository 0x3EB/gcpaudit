package all

import (
	"os"
	"strings"
	"testing"

	"gcpaudit/internal/j"
	"gcpaudit/internal/model"
)

// Ancêtre sans resourceId (donnée malformée) : les contrôles qui en dépendent sont « non évalués » (bug), la
// commande de preuve garde <ORG_ID> ; l'analyse va au bout (Python : safe_org_id, test_malformed_ancestry...).
func TestMalformedAncestryDoesNotAbort(t *testing.T) {
	b, err := os.ReadFile("../../../testdata/raw_prod.json")
	if err != nil {
		t.Fatal(err)
	}
	v, err := j.DecodeBytes(b)
	if err != nil {
		t.Fatal(err)
	}
	raw := j.Of(v)
	anc := raw.G("calls").G("crm.ancestry").G("data").G("ancestor").L()
	if len(anc) < 2 {
		t.Fatal("ascendance de démonstration trop courte")
	}
	anc[1].Map().Delete("resourceId")
	ctx, results, coverage := model.Run(raw, false, nil, nil)
	bug := false
	for _, c := range coverage {
		cv := j.Of(c)
		if cv.G("id").Str() == "IAM-001" && cv.G("status").Str() == "bug" {
			bug = true
		}
	}
	if !bug {
		t.Error("IAM-001 devrait être « non évalué » (bug)")
	}
	if ctx.SafeOrgID() != "" {
		t.Error("SafeOrgID devrait être vide")
	}
	proof := false
	for _, r := range results {
		if strings.Contains(j.Of(r).G("proof").Str(), "<ORG_ID>") {
			proof = true
		}
	}
	if !proof {
		t.Error("une commande de preuve devrait garder <ORG_ID>")
	}
}
