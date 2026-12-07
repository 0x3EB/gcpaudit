package preflight

import (
	"testing"

	"gcpaudit/internal/j"
)

// TestStateQuota : statut affiché quand la cause est le projet de quota ou le type de jeton (QuotaProject Python :
// test_without_quota_project, test_preflight_states) ; 2.3.2 : 429 du client OAuth partagé, « qdenied » aussi sur
// serviceusage.services.use, pour un refus seulement.
func TestStateQuota(t *testing.T) {
	need := "Your application is authenticating by using local Application Default Credentials. The " +
		"securitycenter.googleapis.com API requires a quota project, which is not set by default. " +
		"[projet consommateur : projects/764086051850]"
	su := "Caller does not have required permission to use project qp. Grant the caller the " +
		"roles/serviceusage.serviceUsageConsumer role, or a custom role with the serviceusage.services.use permission."
	wif := j.M("status", "denied", "http", 401, "error", "Request had invalid authentication credentials.")
	for _, tc := range []struct {
		name    string
		r       *j.OMap
		tokenOK bool
		want    string
	}{
		{"projet de quota absent", j.M("status", "disabled", "http", 403, "error", need, "reason", "SERVICE_DISABLED"),
			true, "quota"},
		{"quota du client OAuth partagé épuisé", j.M("status", "error", "http", 429,
			"error", "Quota exceeded for consumer 'project_number:32555940559'", "reason", ""), true, "quota"},
		{"API non activée dans le projet de quota", j.M("status", "disabled", "http", 403, "quota_project", "qp",
			"error", "API has not been used in project qp"), true, "qdisabled"},
		{"USER_PROJECT_DENIED", j.M("status", "denied", "http", 403, "reason", "USER_PROJECT_DENIED",
			"quota_project", "qp", "error", "Caller does not have required permission to use project qp"), true, "qdenied"},
		{"serviceusage.services.use (format historique)", j.M("status", "denied", "http", 403, "reason", "forbidden",
			"quota_project", "qp", "error", su), true, "qdenied"},
		{"serviceusage.services.use sans refus", j.M("status", "error", "http", 400, "reason", "",
			"quota_project", "qp", "error", "serviceusage.services.use check failed"), true, "error"},
		{"404 avec le projet de quota", j.M("status", "notfound", "http", 404, "reason", "", "quota_project", "qp",
			"error", su), true, "notfound"},
		{"refus ordinaire avec le projet de quota", j.M("status", "denied", "http", 403,
			"reason", "IAM_PERMISSION_DENIED", "quota_project", "qp", "error", "refus"), true, "denied"},
		{"jeton refusé par l'API", wif, true, "unsupported"},
		{"aucun appel abouti : jeton expiré", wif, false, "denied"},
		{"API désactivée dans le projet audité", j.M("status", "disabled", "http", 403,
			"error", "GKE API has not been used in project p"), true, "disabled"},
	} {
		if g := State(tc.r, tc.tokenOK); g != tc.want {
			t.Errorf("%s : %s, attendu %s", tc.name, g, tc.want)
		}
	}
}
