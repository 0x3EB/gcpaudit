// Code généré par tools/gen_from_python.py à partir du gcpaudit Python. NE PAS MODIFIER.

package preflight

import "gcpaudit/internal/j"

// Probes : (capacité, méthode, url, paramètres, rôle suggéré, contrôles concernés) ; « {p} » = projet ;
// url spéciales : FOLDER_IAM, ORG_IAM, ORG_ASSET, ACM, EFF_FW ; paramètre « _body » = corps du POST.
var Probes = []Probe{
	{Cap: "Projet (lecture)", Method: "GET", URL: "https://cloudresourcemanager.googleapis.com/v1/projects/{p}", Params: nil, Role: "roles/viewer", Checks: "tous"},
	{Cap: "Hiérarchie (getAncestry)", Method: "POST", URL: "https://cloudresourcemanager.googleapis.com/v1/projects/{p}:getAncestry", Params: nil, Role: "roles/viewer", Checks: "héritage IAM"},
	{Cap: "Politique IAM du projet", Method: "POST", URL: "https://cloudresourcemanager.googleapis.com/v1/projects/{p}:getIamPolicy", Params: nil, Role: "roles/iam.securityReviewer", Checks: "IAM-*, PE-*, LOG-001"},
	{Cap: "API activées (Service Usage)", Method: "GET", URL: "https://serviceusage.googleapis.com/v1/projects/{p}/services", Params: j.M("filter", "state:ENABLED", "pageSize", 1), Role: "roles/serviceusage.serviceUsageViewer (inclus dans viewer)", Checks: "N/A, GOV-003, AR-002"},
	{Cap: "IAM dossier parent", Method: "POST", URL: "FOLDER_IAM", Params: nil, Role: "roles/iam.securityReviewer (dossier)", Checks: "héritage IAM, LOG-001"},
	{Cap: "IAM organisation", Method: "POST", URL: "ORG_IAM", Params: nil, Role: "roles/iam.securityReviewer (organisation)", Checks: "héritage IAM, LOG-001, IAM-002"},
	{Cap: "Contraintes d'organisation (v2)", Method: "GET", URL: "https://orgpolicy.googleapis.com/v2/projects/{p}/policies/compute.requireOsLogin:getEffectivePolicy", Params: nil, Role: "roles/orgpolicy.policyViewer", Checks: "GOV-002, CE-003/004/005, GCS-003"},
	{Cap: "Contraintes d'organisation (v1)", Method: "POST", URL: "https://cloudresourcemanager.googleapis.com/v1/projects/{p}:getEffectiveOrgPolicy", Params: j.M("_body", j.M("constraint", "constraints/compute.requireOsLogin")), Role: "roles/orgpolicy.policyViewer", Checks: "repli v1"},
	{Cap: "Contacts essentiels", Method: "GET", URL: "https://essentialcontacts.googleapis.com/v1/projects/{p}/contacts", Params: j.M("pageSize", 1), Role: "roles/essentialcontacts.viewer", Checks: "GOV-001"},
	{Cap: "Comptes de service", Method: "GET", URL: "https://iam.googleapis.com/v1/projects/{p}/serviceAccounts", Params: j.M("pageSize", 1), Role: "roles/iam.securityReviewer", Checks: "IAM-004/005, PE-002"},
	{Cap: "Définition de rôle", Method: "GET", URL: "https://iam.googleapis.com/v1/roles/viewer", Params: nil, Role: "aucun (public)", Checks: "PE-001"},
	{Cap: "Groupes (Cloud Identity)", Method: "GET", URL: "https://cloudidentity.googleapis.com/v1/groups:lookup", Params: j.M("groupKey.id", "probe-gcpaudit@example.invalid"), Role: "Groups Reader (Workspace) ; 404 = droit OK", Checks: "IAM-002 (via groupes), IAM-015"},
	{Cap: "Compute Engine", Method: "GET", URL: "https://compute.googleapis.com/compute/v1/projects/{p}/aggregated/instances", Params: j.M("maxResults", 1), Role: "roles/compute.viewer", Checks: "NET-*, CE-*, PE-003"},
	{Cap: "Pare-feu effectif", Method: "GET", URL: "EFF_FW", Params: nil, Role: "compute.instances.getEffectiveFirewalls (compute.viewer)", Checks: "NET-011, NET-013"},
	{Cap: "Cloud Storage", Method: "GET", URL: "https://storage.googleapis.com/storage/v1/b", Params: j.M("project", "{p}", "maxResults", 1), Role: "roles/storage.bucketViewer / viewer", Checks: "GCS-*"},
	{Cap: "Cloud SQL", Method: "GET", URL: "https://sqladmin.googleapis.com/v1/projects/{p}/instances", Params: j.M("maxResults", 1), Role: "roles/cloudsql.viewer", Checks: "SQL-*"},
	{Cap: "BigQuery", Method: "GET", URL: "https://bigquery.googleapis.com/bigquery/v2/projects/{p}/datasets", Params: j.M("maxResults", 1), Role: "roles/bigquery.metadataViewer", Checks: "BQ-*"},
	{Cap: "Cloud KMS", Method: "GET", URL: "https://cloudkms.googleapis.com/v1/projects/{p}/locations", Params: j.M("pageSize", 1), Role: "roles/cloudkms.viewer", Checks: "KMS-*"},
	{Cap: "Secret Manager", Method: "GET", URL: "https://secretmanager.googleapis.com/v1/projects/{p}/secrets", Params: j.M("pageSize", 1), Role: "roles/secretmanager.viewer", Checks: "SM-*"},
	{Cap: "Cloud Logging", Method: "GET", URL: "https://logging.googleapis.com/v2/projects/{p}/sinks", Params: j.M("pageSize", 1), Role: "roles/logging.viewer", Checks: "LOG-*"},
	{Cap: "Cloud Monitoring", Method: "GET", URL: "https://monitoring.googleapis.com/v3/projects/{p}/alertPolicies", Params: j.M("pageSize", 1), Role: "roles/monitoring.viewer", Checks: "LOG-004"},
	{Cap: "Cloud DNS", Method: "GET", URL: "https://dns.googleapis.com/dns/v1/projects/{p}/managedZones", Params: j.M("maxResults", 1), Role: "roles/dns.reader", Checks: "NET-009/010, LOG-005"},
	{Cap: "GKE", Method: "GET", URL: "https://container.googleapis.com/v1/projects/{p}/locations/-/clusters", Params: nil, Role: "roles/container.clusterViewer", Checks: "GKE-*"},
	{Cap: "Cloud Functions", Method: "GET", URL: "https://cloudfunctions.googleapis.com/v2/projects/{p}/locations/-/functions", Params: j.M("pageSize", 1), Role: "roles/cloudfunctions.viewer", Checks: "SRV-*"},
	{Cap: "Cloud Run", Method: "GET", URL: "https://run.googleapis.com/v1/projects/{p}/locations", Params: nil, Role: "roles/run.viewer", Checks: "SRV-002/003/004"},
	{Cap: "App Engine", Method: "GET", URL: "https://appengine.googleapis.com/v1/apps/{p}", Params: nil, Role: "roles/appengine.appViewer ; 404 = pas d'application", Checks: "SRV-006/007"},
	{Cap: "Cloud Build", Method: "GET", URL: "https://cloudbuild.googleapis.com/v1/projects/{p}/locations/global/triggers", Params: j.M("pageSize", 1), Role: "roles/cloudbuild.builds.viewer", Checks: "CB-*"},
	{Cap: "Artifact Registry", Method: "GET", URL: "https://artifactregistry.googleapis.com/v1/projects/{p}/locations", Params: j.M("pageSize", 1), Role: "roles/artifactregistry.reader", Checks: "AR-*"},
	{Cap: "Pub/Sub", Method: "GET", URL: "https://pubsub.googleapis.com/v1/projects/{p}/topics", Params: j.M("pageSize", 1), Role: "roles/pubsub.viewer", Checks: "PS-*"},
	{Cap: "Dataproc", Method: "GET", URL: "https://dataproc.googleapis.com/v1/projects/{p}/regions/europe-west1/clusters", Params: j.M("pageSize", 1), Role: "roles/dataproc.viewer", Checks: "DP-*"},
	{Cap: "Vertex AI Workbench", Method: "GET", URL: "https://notebooks.googleapis.com/v2/projects/{p}/locations/-/instances", Params: j.M("pageSize", 1), Role: "roles/notebooks.viewer", Checks: "NB-*"},
	{Cap: "Clés d'API", Method: "GET", URL: "https://apikeys.googleapis.com/v2/projects/{p}/locations/global/keys", Params: j.M("pageSize", 1), Role: "roles/serviceusage.apiKeysViewer", Checks: "KEY-*"},
	{Cap: "Cloud Asset (IAM publics)", Method: "GET", URL: "https://cloudasset.googleapis.com/v1/projects/{p}:searchAllIamPolicies", Params: j.M("pageSize", 1), Role: "roles/cloudasset.viewer", Checks: "GOV-007"},
	{Cap: "Cloud Asset (inventaire)", Method: "GET", URL: "https://cloudasset.googleapis.com/v1/projects/{p}:searchAllResources", Params: j.M("pageSize", 1), Role: "roles/cloudasset.viewer", Checks: "GOV-008"},
	{Cap: "Cloud Asset (droits des SA dans l'organisation)", Method: "GET", URL: "ORG_ASSET", Params: j.M("pageSize", 1), Role: "roles/cloudasset.viewer (organisation)", Checks: "PE-002, PE-005 (droits hors projet)"},
	{Cap: "Security Command Center", Method: "GET", URL: "https://securitycenter.googleapis.com/v2/projects/{p}/sources/-/findings", Params: j.M("pageSize", 1), Role: "roles/securitycenter.findingsViewer", Checks: "GOV-006"},
	{Cap: "Policy Analyzer (activité clés)", Method: "GET", URL: "https://policyanalyzer.googleapis.com/v1/projects/{p}/locations/global/activityTypes/serviceAccountKeyLastAuthentication/activities:query", Params: j.M("pageSize", 1), Role: "roles/policyanalyzer.activityAnalysisViewer", Checks: "IAM-016"},
	{Cap: "Policy Analyzer (activité SA)", Method: "GET", URL: "https://policyanalyzer.googleapis.com/v1/projects/{p}/locations/global/activityTypes/serviceAccountLastAuthentication/activities:query", Params: j.M("pageSize", 1), Role: "roles/policyanalyzer.activityAnalysisViewer", Checks: "IAM-017"},
	{Cap: "VM Manager (correctifs)", Method: "GET", URL: "https://osconfig.googleapis.com/v1/projects/{p}/patchDeployments", Params: j.M("pageSize", 1), Role: "roles/osconfig.patchDeploymentViewer", Checks: "CE-020, CE-022"},
	{Cap: "Container Analysis (CVE images)", Method: "GET", URL: "https://containeranalysis.googleapis.com/v1/projects/{p}/occurrences", Params: j.M("pageSize", 1, "filter", "kind=\"VULNERABILITY\""), Role: "roles/containeranalysis.occurrences.viewer", Checks: "AR-004"},
	{Cap: "VPC Service Controls", Method: "GET", URL: "ACM", Params: nil, Role: "roles/accesscontextmanager.policyReader (organisation)", Checks: "GOV-010"},
	{Cap: "Recommender IAM", Method: "GET", URL: "https://recommender.googleapis.com/v1/projects/{p}/locations/global/recommenders/google.iam.policy.Recommender/recommendations", Params: j.M("pageSize", 1), Role: "roles/recommender.iamViewer", Checks: "IAM-012"},
}

var Label = map[string]string{
	"ok":          "OK",
	"denied":      "REFUSÉ",
	"disabled":    "API NON ACTIVÉE",
	"notfound":    "OK (404)",
	"error":       "ERREUR",
	"skip":        "—",
	"quota":       "QUOTA REQUIS",
	"qdisabled":   "API NON ACTIVÉE",
	"qdenied":     "REFUSÉ",
	"unsupported": "NON SUPPORTÉ",
}

var Hint = map[string]string{
	"disabled":    "API désactivée dans le projet audité : rien à demander, la collecte en tient compte",
	"quota":       "--quota-project <projet où l'API est activée et où tu as serviceusage.services.use>",
	"qdisabled":   "API non activée dans le projet de quota : l'y activer, ou choisir un autre --quota-project",
	"qdenied":     "roles/serviceusage.serviceUsageConsumer manquant sur le projet de quota",
	"unsupported": "l'API refuse ce type de jeton (identité fédérée non prise en charge) : non évaluable, aucun rôle n'y changera rien",
}
