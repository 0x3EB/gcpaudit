"""Vérification préalable : une requête légère par capacité, pour savoir avant l'audit quels droits
ou quelles API manquent (et donc quels contrôles resteront « non évalués »)."""
from __future__ import annotations

from .collect import (ACM, AE, AK, AR, BQ, CA, CAN, CB, CE, CI, CRM1, CRM3, DNS, DP, EC, GCF, GCS, GKE, IAM, KMS,
                      LOG, MON, NB, OP2, OSC, PA, PS, REC, RUN1, SCC, SM, SQL, SU)
from .http import needs_quota

# (capacité, méthode, url, params, rôle suggéré, contrôles concernés) ; url spéciales : FOLDER_IAM, ORG_IAM, ORG_ASSET,
# ACM, EFF_FW
PROBES = [
    ("Projet (lecture)", "GET", f"{CRM1}/projects/{{p}}", None, "roles/viewer", "tous"),
    ("Hiérarchie (getAncestry)", "POST", f"{CRM1}/projects/{{p}}:getAncestry", None, "roles/viewer", "héritage IAM"),
    ("Politique IAM du projet", "POST", f"{CRM1}/projects/{{p}}:getIamPolicy", None, "roles/iam.securityReviewer", "IAM-*, PE-*, LOG-001"),
    ("API activées (Service Usage)", "GET", f"{SU}/projects/{{p}}/services", {"filter": "state:ENABLED", "pageSize": 1},
     "roles/serviceusage.serviceUsageViewer (inclus dans viewer)", "N/A, GOV-003, AR-002"),
    ("IAM dossier parent", "POST", "FOLDER_IAM", None, "roles/iam.securityReviewer (dossier)", "héritage IAM, LOG-001"),
    ("IAM organisation", "POST", "ORG_IAM", None, "roles/iam.securityReviewer (organisation)", "héritage IAM, LOG-001, IAM-002"),
    ("Contraintes d'organisation (v2)", "GET", f"{OP2}/projects/{{p}}/policies/compute.requireOsLogin:getEffectivePolicy",
     None, "roles/orgpolicy.policyViewer", "GOV-002, CE-003/004/005, GCS-003"),
    ("Contraintes d'organisation (v1)", "POST", f"{CRM1}/projects/{{p}}:getEffectiveOrgPolicy",
     {"_body": {"constraint": "constraints/compute.requireOsLogin"}}, "roles/orgpolicy.policyViewer", "repli v1"),
    ("Contacts essentiels", "GET", f"{EC}/projects/{{p}}/contacts", {"pageSize": 1}, "roles/essentialcontacts.viewer", "GOV-001"),
    ("Comptes de service", "GET", f"{IAM}/projects/{{p}}/serviceAccounts", {"pageSize": 1}, "roles/iam.securityReviewer", "IAM-004/005, PE-002"),
    ("Définition de rôle", "GET", f"{IAM}/roles/viewer", None, "aucun (public)", "PE-001"),
    ("Groupes (Cloud Identity)", "GET", f"{CI}/groups:lookup", {"groupKey.id": "probe-gcpaudit@example.invalid"},
     "Groups Reader (Workspace) ; 404 = droit OK", "IAM-002 (via groupes), IAM-015"),
    ("Compute Engine", "GET", f"{CE}/projects/{{p}}/aggregated/instances", {"maxResults": 1}, "roles/compute.viewer", "NET-*, CE-*, PE-003"),
    ("Pare-feu effectif", "GET", "EFF_FW", None, "compute.instances.getEffectiveFirewalls (compute.viewer)", "NET-011, NET-013"),
    ("Cloud Storage", "GET", f"{GCS}/b", {"project": "{p}", "maxResults": 1}, "roles/storage.bucketViewer / viewer", "GCS-*"),
    ("Cloud SQL", "GET", f"{SQL}/projects/{{p}}/instances", {"maxResults": 1}, "roles/cloudsql.viewer", "SQL-*"),
    ("BigQuery", "GET", f"{BQ}/projects/{{p}}/datasets", {"maxResults": 1}, "roles/bigquery.metadataViewer", "BQ-*"),
    ("Cloud KMS", "GET", f"{KMS}/projects/{{p}}/locations", {"pageSize": 1}, "roles/cloudkms.viewer", "KMS-*"),
    ("Secret Manager", "GET", f"{SM}/projects/{{p}}/secrets", {"pageSize": 1}, "roles/secretmanager.viewer", "SM-*"),
    ("Cloud Logging", "GET", f"{LOG}/projects/{{p}}/sinks", {"pageSize": 1}, "roles/logging.viewer", "LOG-*"),
    ("Cloud Monitoring", "GET", f"{MON}/projects/{{p}}/alertPolicies", {"pageSize": 1}, "roles/monitoring.viewer", "LOG-004"),
    ("Cloud DNS", "GET", f"{DNS}/projects/{{p}}/managedZones", {"maxResults": 1}, "roles/dns.reader", "NET-009/010, LOG-005"),
    ("GKE", "GET", f"{GKE}/projects/{{p}}/locations/-/clusters", None, "roles/container.clusterViewer", "GKE-*"),
    ("Cloud Functions", "GET", f"{GCF}/projects/{{p}}/locations/-/functions", {"pageSize": 1}, "roles/cloudfunctions.viewer", "SRV-*"),
    ("Cloud Run", "GET", f"{RUN1}/projects/{{p}}/locations", None, "roles/run.viewer", "SRV-002/003/004"),
    ("App Engine", "GET", f"{AE}/apps/{{p}}", None, "roles/appengine.appViewer ; 404 = pas d'application", "SRV-006/007"),
    ("Cloud Build", "GET", f"{CB}/projects/{{p}}/locations/global/triggers", {"pageSize": 1}, "roles/cloudbuild.builds.viewer", "CB-*"),
    ("Artifact Registry", "GET", f"{AR}/projects/{{p}}/locations", {"pageSize": 1}, "roles/artifactregistry.reader", "AR-*"),
    ("Pub/Sub", "GET", f"{PS}/projects/{{p}}/topics", {"pageSize": 1}, "roles/pubsub.viewer", "PS-*"),
    ("Dataproc", "GET", f"{DP}/projects/{{p}}/regions/europe-west1/clusters", {"pageSize": 1}, "roles/dataproc.viewer", "DP-*"),
    ("Vertex AI Workbench", "GET", f"{NB}/projects/{{p}}/locations/-/instances", {"pageSize": 1}, "roles/notebooks.viewer", "NB-*"),
    ("Clés d'API", "GET", f"{AK}/projects/{{p}}/locations/global/keys", {"pageSize": 1}, "roles/serviceusage.apiKeysViewer", "KEY-*"),
    ("Cloud Asset (IAM publics)", "GET", f"{CA}/projects/{{p}}:searchAllIamPolicies", {"pageSize": 1}, "roles/cloudasset.viewer", "GOV-007"),
    ("Cloud Asset (inventaire)", "GET", f"{CA}/projects/{{p}}:searchAllResources", {"pageSize": 1}, "roles/cloudasset.viewer", "GOV-008"),
    ("Cloud Asset (droits des SA dans l'organisation)", "GET", "ORG_ASSET", {"pageSize": 1},
     "roles/cloudasset.viewer (organisation)", "PE-002, PE-005 (droits hors projet)"),
    ("Security Command Center", "GET", f"{SCC}/projects/{{p}}/sources/-/findings", {"pageSize": 1}, "roles/securitycenter.findingsViewer", "GOV-006"),
    ("Policy Analyzer (activité clés)", "GET",
     f"{PA}/projects/{{p}}/locations/global/activityTypes/serviceAccountKeyLastAuthentication/activities:query",
     {"pageSize": 1}, "roles/policyanalyzer.activityAnalysisViewer", "IAM-016"),
    ("Policy Analyzer (activité SA)", "GET",
     f"{PA}/projects/{{p}}/locations/global/activityTypes/serviceAccountLastAuthentication/activities:query",
     {"pageSize": 1}, "roles/policyanalyzer.activityAnalysisViewer", "IAM-017"),
    ("VM Manager (correctifs)", "GET", f"{OSC}/projects/{{p}}/patchDeployments", {"pageSize": 1},
     "roles/osconfig.patchDeploymentViewer", "CE-020, CE-022"),
    ("Container Analysis (CVE images)", "GET", f"{CAN}/projects/{{p}}/occurrences", {"pageSize": 1, "filter": 'kind="VULNERABILITY"'},
     "roles/containeranalysis.occurrences.viewer", "AR-004"),
    ("VPC Service Controls", "GET", "ACM", None, "roles/accesscontextmanager.policyReader (organisation)", "GOV-010"),
    ("Recommender IAM", "GET", f"{REC}/projects/{{p}}/locations/global/recommenders/google.iam.policy.Recommender/recommendations",
     {"pageSize": 1}, "roles/recommender.iamViewer", "IAM-012"),
]

LABEL = {"ok": "OK", "denied": "REFUSÉ", "disabled": "API NON ACTIVÉE", "notfound": "OK (404)", "error": "ERREUR",
         "skip": "—", "quota": "QUOTA REQUIS", "qdisabled": "API NON ACTIVÉE", "qdenied": "REFUSÉ",
         "unsupported": "NON SUPPORTÉ"}
# conseil affiché à la place du rôle suggéré (statuts dont la cause n'est pas un rôle manquant)
HINT = {"disabled": "API désactivée dans le projet audité : rien à demander, la collecte en tient compte",
        "quota": "--quota-project <projet où l'API est activée et où tu as serviceusage.services.use>",
        "qdisabled": "API non activée dans le projet de quota : l'y activer, ou choisir un autre --quota-project",
        "qdenied": "roles/serviceusage.serviceUsageConsumer manquant sur le projet de quota",
        "unsupported": "l'API refuse ce type de jeton (identité fédérée non prise en charge) : non évaluable, "
                       "aucun rôle n'y changera rien"}


def state(r: dict, token_ok: bool) -> str:
    """Statut affiché : celui de l'appel, précisé quand la cause est le projet de quota (absent, API non activée
    ou droit manquant dans ce projet) ou un jeton que l'API refuse (401 alors que d'autres appels aboutissent)."""
    st = r["status"]
    if r.get("quota_project"):
        if st == "disabled":
            return "qdisabled"
        if st == "denied" and (r.get("reason") == "USER_PROJECT_DENIED" or
                               "serviceusage.services.use" in str(r.get("error") or "")):
            return "qdenied"
    elif needs_quota(r):
        return "quota"
    if st == "denied" and r.get("http") == 401 and token_ok:
        return "unsupported"
    return st


def run_preflight(client, project: str):
    anc = client.post(f"{CRM1}/projects/{project}:getAncestry", {})
    folder = org = None
    if anc["status"] == "ok":
        for a in anc["data"].get("ancestor", [])[1:]:
            rid = a.get("resourceId", {})
            if rid.get("type") == "folder" and folder is None:
                folder = rid.get("id")
            if rid.get("type") == "organization":
                org = rid.get("id")
    inst = client.aggregated(f"{CE}/projects/{project}/aggregated/instances", "instances", max_pages=1)
    first = (inst.get("data") or [None])[0] if inst["status"] == "ok" else None

    rows = []  # (capacité, résultat ou None si sonde sans objet, motif, rôle, contrôles)
    for cap, method, url, params, role, checks in PROBES:
        params = dict(params or {})
        body = params.pop("_body", {})
        params = {k: (v.replace("{p}", project) if isinstance(v, str) else v) for k, v in params.items()}
        if url == "FOLDER_IAM":
            if not folder:
                rows.append((cap, None, "pas de dossier parent", role, checks))
                continue
            url = f"{CRM3}/folders/{folder}:getIamPolicy"
        elif url == "ORG_IAM":
            if not org:
                rows.append((cap, None, "pas d'organisation", role, checks))
                continue
            url = f"{CRM3}/organizations/{org}:getIamPolicy"
        elif url == "ORG_ASSET":
            if not org:
                rows.append((cap, None, "pas d'organisation", role, checks))
                continue
            url = f"{CA}/organizations/{org}:searchAllIamPolicies"
        elif url == "ACM":
            if not org:
                rows.append((cap, None, "pas d'organisation", role, checks))
                continue
            url, params = f"{ACM}/accessPolicies", {"parent": f"organizations/{org}", "pageSize": 1}
        elif url == "EFF_FW":
            if not first:
                rows.append((cap, None, "aucune VM à tester", role, checks))
                continue
            zone = first["zone"].rsplit("/", 1)[-1]
            url = f"{CE}/projects/{project}/zones/{zone}/instances/{first['name']}/getEffectiveFirewalls"
            params = {"networkInterface": (first.get("networkInterfaces") or [{}])[0].get("name", "nic0")}
        url = url.replace("{p}", project)
        r = client.post(url, body, params) if method == "POST" else client.get(url, params)
        rows.append((cap, r, "", role, checks))
    # jeton valable dès qu'un appel aboutit : un 401 isolé est alors un refus de ce type de jeton par l'API
    token_ok = anc["status"] == "ok" or any(r is not None and r["status"] in ("ok", "notfound") for _, r, *_ in rows)
    return [(cap, "skip", why, role, checks) if r is None else
            (cap, state(r, token_ok), (r.get("error") or "")[:110], role, checks)
            for cap, r, why, role, checks in rows]
