#!/usr/bin/env python3
"""Jeu de parité complémentaire : collectes de référence supplémentaires exerçant les branches des contrôles
Python (gcpaudit/checks/*.py, model.py, fweff.py, secrets.py, privesc.py, sareach.py) que les démos raw_prod / raw_dev
n'atteignent pas (chemins conformes, formats alternatifs, valeurs absentes = défauts GCP...).

  * testdata/raw_conforme.json  projet durci dérivé de la démo prod : contraintes d'organisation appliquées, buckets
                                PAP/UBLA, journaux d'audit complets, métriques + alertes LOG-004, Cloud Asset
                                activé, SQL durci, GKE privé / Autopilot, serverless et Dataproc durcis...
  * testdata/raw_limites.json   cas limites : org policies v1/v2 (booleanPolicy, listPolicy, conditions,
                                denyAll/allowAll), conditions IAM, rôles personnalisés, groupes, SA étrangers,
                                Windows, IPv6, multi-NIC, Spot, politiques de pare-feu hiérarchiques / réseau /
                                régionales variées, secrets variés, SQL Server, Dataproc, GKE public...
  * testdata/raw_horsorg.json   projet hors organisation (pas de hiérarchie, de contraintes, de n° de projet en
                                méta, Policy Analyzer / DNS / Monitoring désactivés)
  * testdata/raw_unicode.json   base conforme + valeurs non ASCII réalistes (espaces insécables, accents, emoji) dans
                                les secrets, noms et contacts : sémantique Unicode des regex Python (\\s, \\w, \\b)
                                et longueurs en caractères ; sans mutations (un écart n'y fait échouer que 2 cas)
  * testdata/raw_sareach.json   accès aux comptes de service (tests/cases_sareach.py) : impersonation, rebond par
                                les ressources exécutées avec un compte, SA d'autres projets, droits hors projet
  * testdata/raw_profiles*.json fonction des comptes de service (tests/cases_profiles.py) : classification, droits
                                au-delà de la fonction, accès hors pipeline, déclarations de la fiche de mission
                                (cas avec « profiles » : identity_profiles) ; raw_profiles-domain-*.json : domaine
                                déduit du nom des comptes Terraform (tests/cases_domains.py : comptes d'étape des
                                fondations de référence de Google)
  * testdata/parity_extra.json  cas : chaque base (+ variantes secrets / sans domaine), chaque clé × mutation
                                (denied / api_off / notfound / empty) et des mutations multiples ciblées ;
                                résultats attendus calculés par run_checks, stockés en « diff » par rapport au cas
                                de base (même format que parity.json, chargé par internal/parity).

Les mutations et la normalisation des résultats sont celles de gen_from_python.py (importées) ; les résultats
qui varient selon PYTHONHASHSEED (ordre d'ensembles) sont marqués « unstable » comme dans parity.json. Un statut
« bug » du moteur Python fait échouer la génération (donnée invalide ou défaut Python à signaler).

Usage (depuis gcpaudit/go ; moteur pur, aucune dépendance) :
  python3 tools/gen_extra_fixtures.py              génère les fichiers
  python3 tools/gen_extra_fixtures.py --coverage   + couverture de branches avant/après (coverage.py requis)
"""
from __future__ import annotations

import copy
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
GO = os.path.dirname(HERE)
PYSRC = os.path.dirname(GO)
TESTDATA = os.path.join(GO, "testdata")
sys.path.insert(0, PYSRC)
sys.path.insert(0, HERE)

from gen_from_python import KINDS, mutate, outcome  # noqa: E402  mêmes règles que parity.json
from gcpaudit.checks.iam import BASELINE  # noqa: E402
from gcpaudit.demo import APP_SA, CE_SA, CI_SA, FOLDER, N, NET, ORG, P, build_demo, denied, off, ok  # noqa: E402

CPT = "https://www.googleapis.com/compute/v1/projects"
ZONE = f"{CPT}/{P}/zones/europe-west1-b"
REGION = f"{CPT}/{P}/regions/europe-west1"
CP = "https://www.googleapis.com/auth/cloud-platform"
CB_SA = f"{N}@cloudbuild.gserviceaccount.com"
AE_SA = f"{P}@appspot.gserviceaccount.com"
BUILD_SA = f"build-runner@{P}.iam.gserviceaccount.com"
GKE_SA = f"gke-nodes@{P}.iam.gserviceaccount.com"
OLD_SA = f"old-batch@{P}.iam.gserviceaccount.com"
DP_SA = f"dataproc-sa@{P}.iam.gserviceaccount.com"
NB_SA = f"notebook-sa@{P}.iam.gserviceaccount.com"
LEGACY_SA = f"legacy@{P}.iam.gserviceaccount.com"
FOREIGN_SA = "reporting@analytics-hub-prod.iam.gserviceaccount.com"
KMS_KEY = f"projects/{P}/locations/europe-west1/keyRings/shop/cryptoKeys/db"
IMG = CPT
COLLECTED = "2026-12-02T09:00:00Z"


def nf():
    return {"status": "notfound", "http": 404, "error": "not found"}


def role(*perms):
    return ok({"includedPermissions": list(perms)})


def v2(k, rules):
    d: dict = {"name": f"projects/{N}/policies/{k}"}
    if rules is not None:
        d["spec"] = {"rules": rules}
    return ok(d, api="v2")


def v1(k, d):
    return ok({"constraint": f"constraints/{k}", **d}, api="v1")


def md(items):
    return {"items": [{"key": k, "value": v} for k, v in items]}


def nic(net, sub="prod-eu-w1", nat=None, name="nic0", **kw):
    n = {"name": name, "network": f"{NET}/{net}", "subnetwork": f"{REGION}/subnetworks/{sub}", "networkIP": "10.10.0.2",
         "accessConfigs": [{"name": "External NAT", "type": "ONE_TO_ONE_NAT", "natIP": nat}] if nat else []}
    n.update(kw)
    return n


def inst(name, vid, sa: str | None = APP_SA, scopes=(CP,), nics=None, tags=(), meta=(), labels=None, status="RUNNING", disks=None,
         **extra):
    i = {"name": name, "id": vid, "zone": ZONE, "status": status, "canIpForward": False, "deletionProtection": True,
         "scheduling": {"automaticRestart": True, "onHostMaintenance": "MIGRATE", "provisioningModel": "STANDARD"},
         "tags": {"items": list(tags)}, "labels": labels or {},
         "serviceAccounts": [{"email": sa, "scopes": list(scopes)}] if sa else [],
         "networkInterfaces": nics if nics is not None else [nic("prod-vpc")],
         "metadata": md(meta),
         "shieldedInstanceConfig": {"enableSecureBoot": True, "enableVtpm": True, "enableIntegrityMonitoring": True},
         "disks": disks if disks is not None else [
             {"deviceName": name, "boot": True, "autoDelete": False,
              "licenses": [f"{CPT}/debian-cloud/global/licenses/debian-12-bookworm"]}]}
    i.update(extra)
    return i


def disk(name, image, users=None, **kw):
    d = {"name": name, "zone": ZONE, "sizeGb": "20", "users": [f"{ZONE}/instances/{u}" for u in (users or [name])],
         "sourceImage": image, "creationTimestamp": "2025-06-01T00:00:00Z"}
    d.update(kw)
    return d


def fwr(name, net, src=("0.0.0.0/0",), allowed=None, denied_=None, prio=1000, **kw):
    r = {"name": name, "network": f"{NET}/{net}", "direction": "INGRESS", "priority": prio, "sourceRanges": list(src)}
    if allowed is not None:
        r["allowed"] = allowed
    if denied_ is not None:
        r["denied"] = denied_
    r.update(kw)
    return r


def tcp(*ports):
    return {"IPProtocol": "tcp", "ports": list(ports)} if ports else {"IPProtocol": "tcp"}


def l4(proto, *ports):
    return {"ipProtocol": proto, "ports": list(ports)} if ports else {"ipProtocol": proto}


def prule(prio, action, src, *l4s, name=None, direction="INGRESS", **kw):
    r = {"priority": prio, "direction": direction, "action": action,
         "match": {"srcIpRanges": list(src), "layer4Configs": list(l4s)}}
    if name:
        r["ruleName"] = name
    for k in ("srcRegionCodes", "srcFqdns", "srcThreatIntelligences"):
        if k in kw:
            r["match"][k] = kw.pop(k)
    r.update(kw)
    return r


ROLES = {
    "roles/owner": ["resourcemanager.projects.setIamPolicy"],
    "roles/editor": ["iam.serviceAccounts.actAs", "compute.instances.create", "compute.instances.setMetadata",
                     "cloudbuild.builds.create"],
    "roles/viewer": ["compute.instances.get"],
    "roles/browser": ["resourcemanager.projects.get"],
    "roles/resourcemanager.organizationAdmin": ["resourcemanager.organizations.setIamPolicy"],
    "roles/iam.serviceAccountUser": ["iam.serviceAccounts.actAs"],
    "roles/iam.serviceAccountAdmin": ["iam.serviceAccounts.setIamPolicy", "iam.serviceAccounts.create"],
    "roles/iam.serviceAccountTokenCreator": ["iam.serviceAccounts.getAccessToken", "iam.serviceAccounts.signBlob"],
    "roles/storage.admin": ["storage.buckets.setIamPolicy", "storage.hmacKeys.create"],
    "roles/compute.instanceAdmin.v1": ["compute.instances.setMetadata", "compute.instances.create",
                                       "compute.instances.osAdminLogin"],
    "roles/cloudsql.client": ["cloudsql.instances.connect", "cloudsql.instances.get"],
    "roles/logging.logWriter": ["logging.logEntries.create"],
    "roles/artifactregistry.writer": ["artifactregistry.repositories.uploadArtifacts"],
    "roles/cloudbuild.builds.builder": ["cloudbuild.builds.get", "artifactregistry.repositories.uploadArtifacts",
                                        "logging.logEntries.create"],
    "roles/container.defaultNodeServiceAccount": ["monitoring.timeSeries.create", "logging.logEntries.create"],
    "roles/bigquery.dataViewer": ["bigquery.tables.getData"],
    "roles/dataproc.worker": ["dataproc.agents.get"],
    "roles/aiplatform.user": ["aiplatform.endpoints.predict"],
    "roles/cloudkms.admin": ["cloudkms.cryptoKeys.setIamPolicy"],
    "roles/cloudkms.cryptoKeyDecrypter": ["cloudkms.cryptoKeyVersions.useToDecrypt"],
    "roles/secretmanager.admin": ["secretmanager.versions.access", "secretmanager.secrets.setIamPolicy"],
}

METRIC_FILTERS = [
    ("owner-changes", '(protoPayload.serviceName="cloudresourcemanager.googleapis.com") AND (ProjectOwnership OR '
                      'projectOwnerInvitee) OR (protoPayload.serviceData.policyDelta.bindingDeltas.action="REMOVE" AND '
                      'protoPayload.serviceData.policyDelta.bindingDeltas.role="roles/owner")'),
    ("audit-config", 'protoPayload.methodName="SetIamPolicy" AND protoPayload.serviceData.policyDelta.auditConfigDeltas:*'),
    ("custom-roles", 'resource.type="iam_role" AND (protoPayload.methodName="google.iam.admin.v1.CreateRole" OR '
                     'protoPayload.methodName="google.iam.admin.v1.DeleteRole" OR '
                     'protoPayload.methodName="google.iam.admin.v1.UpdateRole")'),
    ("fw-changes", 'resource.type="gce_firewall_rule" AND (protoPayload.methodName:"compute.firewalls.patch" OR '
                   'protoPayload.methodName:"compute.firewalls.insert")'),
    ("route-changes", 'resource.type="gce_route" AND (protoPayload.methodName:"compute.routes.delete" OR '
                      'protoPayload.methodName:"compute.routes.insert")'),
    ("network-changes", 'resource.type="gce_network" AND (protoPayload.methodName:"compute.networks.insert" OR '
                        'protoPayload.methodName:"compute.networks.patch")'),
    ("gcs-iam", 'resource.type="gcs_bucket" AND protoPayload.methodName="storage.setIamPermissions"'),
    ("sql-changes", 'protoPayload.methodName="cloudsql.instances.update"'),
    ("vm-changes", 'resource.type="gce_instance" AND protoPayload.methodName:"compute.instances."'),
]


# ===================================================================== base « conforme »
def build_conforme() -> dict:
    """Projet durci : chaque contrôle doit pouvoir conclure « conforme » (ou observation neutre)."""
    demo = build_demo()
    c = {}
    c["crm.project"] = ok({"projectId": P, "projectNumber": N, "name": "Demo Shop Prod",
                           "parent": {"type": "folder", "id": FOLDER}, "lifecycleState": "ACTIVE",
                           "labels": {"env": "prod", "owner": "team-shop"}})
    c["crm.ancestry"] = demo["calls"]["crm.ancestry"]
    c["crm.org"] = demo["calls"]["crm.org"]
    c["crm.iam"] = ok({"version": 3, "etag": "BwX1", "bindings": [
        {"role": "roles/owner", "members": ["group:gcp-admins@example.com"]},
        {"role": "roles/viewer", "members": ["group:devs@example.com"]},
        {"role": "roles/compute.instanceAdmin.v1", "members": ["group:sre@example.com"],
         "condition": {"title": "heures-ouvrees", "expression": "request.time.getHours('Europe/Paris') < 19"}},
        {"role": "roles/cloudsql.client", "members": [f"serviceAccount:{APP_SA}"]},
        {"role": "roles/logging.logWriter", "members": [f"serviceAccount:{APP_SA}", f"serviceAccount:{BUILD_SA}",
                                                         f"serviceAccount:{GKE_SA}"]},
        {"role": "roles/artifactregistry.writer", "members": [f"serviceAccount:{BUILD_SA}"]},
        {"role": "roles/cloudbuild.builds.builder", "members": [f"serviceAccount:{CB_SA}"]},
        {"role": "roles/container.defaultNodeServiceAccount", "members": [f"serviceAccount:{GKE_SA}"]},
        {"role": "roles/dataproc.worker", "members": [f"serviceAccount:{DP_SA}"]},
        {"role": "roles/aiplatform.user", "members": [f"serviceAccount:{NB_SA}"]},
        {"role": "roles/bigquery.dataViewer", "members": [f"serviceAccount:{FOREIGN_SA}"]},
        {"role": "roles/editor", "members": [f"serviceAccount:{N}@cloudservices.gserviceaccount.com"]},
        {"role": "roles/artifactregistry.serviceAgent",
         "members": [f"serviceAccount:service-{N}@gcp-sa-artifactregistry.iam.gserviceaccount.com"]},
    ], "auditConfigs": [{"service": "storage.googleapis.com", "auditLogConfigs": [{"logType": "DATA_READ"}]}]})
    c[f"crm.iam.folder:{FOLDER}"] = demo["calls"][f"crm.iam.folder:{FOLDER}"]
    c[f"crm.iam.org:{ORG}"] = ok({"bindings": [{"role": "roles/resourcemanager.organizationAdmin",
                                                "members": ["group:gcp-admins@example.com"]}],
                                  "auditConfigs": [{"service": "allServices", "auditLogConfigs": [
                                      {"logType": "ADMIN_READ"}, {"logType": "DATA_READ"}, {"logType": "DATA_WRITE"}]}]})
    enabled = ["compute", "storage", "sqladmin", "iam", "cloudkms", "secretmanager", "logging", "monitoring", "dns",
               "container", "cloudfunctions", "run", "apikeys", "bigquery", "appengine", "cloudbuild",
               "artifactregistry", "pubsub", "notebooks", "osconfig", "containeranalysis", "containerscanning",
               "policyanalyzer", "cloudasset", "dataproc", "accessapproval", "essentialcontacts"]
    c["serviceusage.enabled"] = ok([{"name": f"projects/{N}/services/{s}.googleapis.com", "config": {"name": f"{s}.googleapis.com"}}
                                    if i % 3 else {"name": f"projects/{N}/services/{s}.googleapis.com"}
                                    for i, s in enumerate(enabled)])

    # ---- gouvernance
    listvals = {
        "iam.allowedPolicyMemberDomains": {"allowedValues": ["C01abc23d"]},
        "compute.trustedImageProjects": {"allowedValues": ["projects/debian-cloud", f"projects/{P}"]},
        "compute.restrictProtocolForwardingCreationForTypes": {"allowedValues": ["INTERNAL"]},
        "iam.serviceAccountKeyExpiryHours": {"allowedValues": ["24h"]},
        "essentialcontacts.allowedContactDomains": {"allowedValues": ["@example.com"]},
        "gcp.resourceLocations": {"allowedValues": ["in:eu-locations"], "deniedValues": ["in:us-locations"]},
        "run.allowedIngress": {"allowedValues": ["internal-and-cloud-load-balancing"]},
        "cloudfunctions.allowedIngressSettings": {"allowedValues": ["ALLOW_INTERNAL_ONLY"]},
    }
    for k, _ in BASELINE:
        if k in listvals:
            rules = [{"values": listvals[k]}]
        elif k == "compute.vmExternalIpAccess":
            rules = [{"denyAll": True}]
        elif k == "compute.skipDefaultNetworkCreation":
            rules = [{"condition": {"expression": "resource.matchTag('123/env', 'sandbox')", "title": "sandbox"},
                      "enforce": False}, {"enforce": True}]
        else:
            rules = [{"enforce": True}]
        c[f"orgpolicy:{k}"] = v2(k, rules)
    c["contacts.project"] = ok([{"name": f"projects/{N}/contacts/11", "email": "cloud-alerts@example.com",
                                 "notificationCategorySubscriptions": ["SECURITY", "TECHNICAL", "LEGAL", "SUSPENSION"]}])
    c["contacts.computed"] = ok([{"name": f"organizations/{ORG}/contacts/10", "email": "secops@example.com",
                                  "notificationCategorySubscriptions": ["ALL"]}] + c["contacts.project"]["data"])
    c["cloudidentity.lookup:secops@example.com"] = ok({"name": "groups/03x1"})
    c["cloudidentity.lookup:cloud-alerts@example.com"] = nf()
    c["acm.perimeters"] = ok([
        {"name": "accessPolicies/1/servicePerimeters/prod", "title": "prod-perimeter",
         "status": {"resources": [f"projects/{N}", "projects/555555555555"],
                    "restrictedServices": ["storage.googleapis.com", "bigquery.googleapis.com"]}},
        {"name": "accessPolicies/1/servicePerimeters/next", "spec": {"resources": [f"projects/{N}"]}}])
    c["accessapproval.settings"] = ok({"name": f"projects/{P}/accessApprovalSettings", "enrolledAncestor": True,
                                       "enrolledServices": [{"cloudProduct": "all", "enrollmentLevel": "BLOCK_ALL"}]})
    c["scc.findings"] = ok([{"finding": {"severity": "LOW", "category": "WEAK_SSL_POLICY", "findingClass": "MISCONFIGURATION",
                                         "resourceName": f"//compute.googleapis.com/projects/{P}/global/sslPolicies/x",
                                         "eventTime": "2026-11-30T10:00:00Z"}}])

    # ---- IAM
    sa_list = [{"email": APP_SA, "uniqueId": "1001", "createTime": "2024-01-10T00:00:00Z"},
               {"email": CI_SA, "uniqueId": "1002", "createTime": "2026-11-15T00:00:00Z"},
               {"email": BUILD_SA, "uniqueId": "1003", "createTime": "2024-02-01T00:00:00Z"},
               {"email": GKE_SA, "uniqueId": "1004", "createTime": "2024-02-01T00:00:00Z"},
               {"email": DP_SA, "uniqueId": "1005", "createTime": "2024-02-01T00:00:00Z"},
               {"email": NB_SA, "uniqueId": "1006", "createTime": "2024-02-01T00:00:00Z"},
               {"email": OLD_SA, "uniqueId": "1007", "createTime": "2021-02-01T00:00:00Z", "disabled": True}]
    c["iam.service_accounts"] = ok(sa_list)
    for sa in sa_list:
        c[f"iam.sa_keys:{sa['email']}"] = ok({})
        c[f"iam.sa_iam:{sa['email']}"] = ok({})
    c[f"iam.sa_iam:{APP_SA}"] = ok({"bindings": [
        {"role": "roles/iam.serviceAccountViewer", "members": ["group:devs@example.com"]},
        {"role": "roles/iam.serviceAccountTokenCreator",
         "members": [f"serviceAccount:{APP_SA}", f"serviceAccount:service-{N}@gcp-sa-cloudscheduler.iam.gserviceaccount.com"]}]})
    c["iam.custom_roles"] = ok([{"name": f"projects/{P}/roles/auditReader", "title": "Audit reader",
                                 "includedPermissions": ["logging.logEntries.list"]}])
    for r, perms in ROLES.items():
        c[f"iam.role:{r}"] = role(*perms)
    pool = f"projects/{N}/locations/global/workloadIdentityPools/github"
    pool2 = f"projects/{N}/locations/global/workloadIdentityPools/empty"
    c["iam.wif_pools"] = ok([{"name": pool, "state": "ACTIVE"}, {"name": pool2, "state": "ACTIVE"}])
    c[f"iam.wif_providers:{pool}"] = ok([
        {"name": f"{pool}/providers/gh-actions", "state": "ACTIVE",
         "oidc": {"issuerUri": "https://token.actions.githubusercontent.com"},
         "attributeCondition": "assertion.repository_owner=='example'",
         "attributeMapping": {"google.subject": "assertion.sub"}},
        {"name": f"{pool}/providers/old", "state": "DELETED", "oidc": {"issuerUri": "https://gitlab.com"}}])
    c[f"iam.wif_providers:{pool2}"] = ok([])
    c["policyanalyzer.serviceAccountKeyLastAuthentication"] = ok([])
    c["policyanalyzer.serviceAccountLastAuthentication"] = ok(
        [{"activity": {"serviceAccount": {"fullResourceName": f"//iam.googleapis.com/projects/{P}/serviceAccounts/{e}"},
                       "lastAuthenticatedTime": "2026-12-01T00:00:00Z"}} for e in (APP_SA, BUILD_SA, DP_SA, NB_SA)] +
        [{"activity": {"serviceAccount": {"fullResourceName": f"//iam.googleapis.com/projects/{P}/serviceAccounts/1004"},
                       "lastAuthenticatedTime": "2026-11-28T00:00:00Z"}}])
    c["recommender.iam"] = ok([{"name": "rec1", "priority": "P4", "recommenderSubtype": "REMOVE_ROLE",
                                "description": "Retirer roles/viewer", "stateInfo": {"state": "DISMISSED"}}])
    c["storage.hmac_keys"] = ok([{"accessId": "GOOG1OLD", "serviceAccountEmail": CI_SA, "state": "INACTIVE",
                                  "timeCreated": "2023-05-01T00:00:00Z"}])
    c["cloudidentity.scope"] = ok({"groups": 4, "queried": 4})
    c["cloudidentity.members:gcp-admins@example.com"] = ok([{"preferredMemberKey": {"id": "alice@example.com"}, "type": "USER"}])
    c["cloudidentity.members:devs@example.com"] = ok([{"preferredMemberKey": {"id": "dave@example.com"}, "type": "USER"},
                                                      {"preferredMemberKey": {"id": "erin@example.com"}}])
    c["cloudidentity.members:sre@example.com"] = ok([{"preferredMemberKey": {"id": "frank@example.com"}, "type": "USER"},
                                                     {"preferredMemberKey": {"id": "oncall@example.com"}, "type": "GROUP"}])
    c["cloudidentity.members:all-staff@example.com"] = ok([{"preferredMemberKey": {"id": "alice@example.com"}, "type": "USER"}])

    # ---- Compute
    c["compute.project"] = ok({"name": P, "commonInstanceMetadata": md([
        ("enable-oslogin", "TRUE"), ("enable-oslogin-2fa", "TRUE"), ("google-logging-enabled", "true"),
        ("startup-script", ""), ("enable-osconfig", "TRUE")])})
    c["compute.instances"] = ok([
        inst("app-1", "2001", tags=["web"], meta=[("enable-osconfig", "TRUE")], labels={"env": "prod", "app": "shop"},
             confidentialInstanceConfig={"enableConfidentialCompute": True}),
        inst("batch-1", "2002", sa=CI_SA, scopes=("https://www.googleapis.com/auth/devstorage.read_only",
                                                  "https://www.googleapis.com/auth/logging.write"),
             tags=["batch"], status="TERMINATED", lastStopTimestamp="2026-11-20T00:00:00Z", labels={"env": "prod"}),
        inst("gke-prod-pool-1-x1", "2003", sa=GKE_SA, nics=[nic("prod-vpc", "prod-gke")], labels={"goog-gke-node": ""}),
    ])
    c["compute.firewalls"] = ok([
        fwr("allow-https-public", "prod-vpc", allowed=[tcp("443")], targetTags=["web"], logConfig={"enable": True}),
        fwr("allow-lb-health", "prod-vpc", src=("130.211.0.0/22", "35.191.0.0/16"), allowed=[tcp("8080")], targetTags=["web"]),
        fwr("allow-iap-ssh", "prod-vpc", src=("35.235.240.0/20",), allowed=[tcp("22")], targetTags=["web", "batch"]),
        fwr("allow-app-to-db", "prod-vpc", src=("10.10.0.0/20",), allowed=[tcp("5432")], targetServiceAccounts=[APP_SA]),
        fwr("deny-telnet-internet", "prod-vpc", denied_=[tcp("23")], prio=100),
        {"name": "deny-all-egress", "network": f"{NET}/prod-vpc", "direction": "EGRESS", "priority": 65000,
         "destinationRanges": ["0.0.0.0/0"], "denied": [{"IPProtocol": "all"}]},
    ])
    c["compute.networks"] = ok([{"name": "prod-vpc", "autoCreateSubnetworks": False, "selfLink": f"{NET}/prod-vpc",
                                 "subnetworks": [f"{REGION}/subnetworks/prod-eu-w1", f"{REGION}/subnetworks/prod-gke"],
                                 "networkFirewallPolicyEnforcementOrder": "AFTER_CLASSIC_FIREWALL"}])
    strict = {"enable": True, "aggregationInterval": "INTERVAL_5_SEC", "flowSampling": 1, "metadata": "INCLUDE_ALL_METADATA"}
    c["compute.subnetworks"] = ok([
        {"name": "prod-eu-w1", "region": REGION, "network": f"{NET}/prod-vpc", "ipCidrRange": "10.10.0.0/20",
         "purpose": "PRIVATE", "privateIpGoogleAccess": True, "logConfig": strict},
        {"name": "prod-gke", "region": REGION, "network": f"{NET}/prod-vpc", "ipCidrRange": "10.20.0.0/20",
         "privateIpGoogleAccess": True, "enableFlowLogs": True,
         "logConfig": {"aggregationInterval": "INTERVAL_10_MIN", "flowSampling": 0.5, "metadata": "INCLUDE_ALL_METADATA"}},
        {"name": "proxy-only", "region": REGION, "network": f"{NET}/prod-vpc", "ipCidrRange": "10.30.0.0/23",
         "purpose": "REGIONAL_MANAGED_PROXY"}])
    c["compute.instance_templates"] = ok([{"name": "web-tpl", "properties": {
        "tags": {"items": ["web"]}, "serviceAccounts": [{"email": APP_SA}],
        "metadata": md([("startup-script", "#!/bin/bash\napt-get update -y\n")])}}])
    pol = f"{CPT}/{P}/global/sslPolicies/modern-tls12"
    c["compute.target_https_proxies"] = ok([{"name": "shop-https", "sslPolicy": pol}])
    c["compute.target_ssl_proxies"] = ok([{"name": "tcp-ssl", "sslPolicy": pol}])
    c["compute.ssl_policies"] = ok([{"name": "modern-tls12", "selfLink": pol, "profile": "MODERN", "minTlsVersion": "TLS_1_2"}])
    c["compute.forwarding_rules"] = ok([])
    c["compute.network_fw_policies"] = ok([])
    c["compute.regions"] = ok([{"name": "europe-west1"}])
    c["compute.backend_services"] = ok([
        {"name": "shop-backend", "loadBalancingScheme": "EXTERNAL_MANAGED", "protocol": "HTTPS",
         "securityPolicy": f"{CPT}/{P}/global/securityPolicies/armor", "logConfig": {"enable": True, "sampleRate": 1.0},
         "backends": [{"group": f"{REGION}/instanceGroups/web-mig"}]},
        {"name": "internal-api", "loadBalancingScheme": "INTERNAL_MANAGED", "protocol": "HTTP"}])
    c["compute.routers"] = ok([
        {"name": "nat-router", "region": REGION, "nats": [{"name": "nat-eu", "logConfig": {"enable": True, "filter": "ALL"}}]},
        {"name": "bgp-router", "region": REGION, "bgpPeers": [{"name": "onprem"}], "interfaces": [{"name": "if0"}]}])
    c["compute.vpn_gateways"] = ok([{"name": "ha-gw", "region": REGION}])
    c["compute.vpn_tunnels"] = ok([{"name": "to-onprem", "region": REGION, "status": "ESTABLISHED",
                                    "vpnGateway": f"{REGION}/vpnGateways/ha-gw"}])
    c["compute.addresses"] = ok([{"name": "lb-ip", "address": "34.120.1.1", "status": "IN_USE"}])
    c["compute.migs"] = ok([
        {"name": "web-mig", "region": REGION, "instanceGroup": f"{REGION}/instanceGroups/web-mig",
         "autoHealingPolicies": [{"healthCheck": "hc-web", "initialDelaySec": 300}],
         "distributionPolicy": {"zones": [{"zone": f"{ZONE}"}, {"zone": f"{CPT}/{P}/zones/europe-west1-c"}]}},
        {"name": "gke-prod-pool-1-grp", "zone": ZONE, "instanceGroup": f"{ZONE}/instanceGroups/gke-prod-pool-1-grp"}])
    c["compute.images"] = ok([{"name": "golden-2026"}])
    c["compute.image_iam:golden-2026"] = ok({"bindings": [{"role": "roles/compute.imageUser",
                                                           "members": ["group:devs@example.com"]}]})
    c["compute.snapshots"] = ok([{"name": "app-1-daily", "sourceDisk": f"{ZONE}/disks/app-1",
                                  "creationTimestamp": "2026-11-30T00:00:00Z", "autoCreated": True}])
    c["compute.disks"] = ok([
        disk("app-1", f"{IMG}/debian-cloud/global/images/debian-12-bookworm-v20251111",
             diskEncryptionKey={"kmsKeyName": KMS_KEY}, labels={"env": "prod"}),
        disk("batch-1", f"{IMG}/{P}/global/images/golden-2026", diskEncryptionKey={"sha256": "abc="}),
        disk("gke-prod-pool-1-x1", f"{IMG}/gke-node-images/global/images/gke-1311-cos-117"),
    ])
    c["compute.eff_fw_scope"] = ok({"queried": 0, "skipped": 0})
    c["osconfig.patch_deployments"] = ok([{"name": f"projects/{P}/patchDeployments/weekly",
                                           "recurringSchedule": {"frequency": "WEEKLY"},
                                           "lastExecuteTime": "2026-11-28T03:00:00Z"}])
    c["osconfig.inventories"] = ok([{"name": f"projects/{N}/locations/europe-west1-b/instances/{i}/inventory"}
                                    for i in ("2001", "2002")])
    c["osconfig.vulns"] = ok([{"name": f"projects/{N}/locations/europe-west1-b/instances/2001/vulnerabilityReport",
                               "vulnerabilities": [
                                   {"details": {"cve": "CVE-2025-0001", "severity": "MEDIUM", "cvssV3": {"baseScore": 5.3}}},
                                   {"details": {"cve": "CVE-2025-0002", "severity": "LOW"}}]}])
    c["containeranalysis.vulns"] = ok([
        {"resourceUri": f"https://europe-west1-docker.pkg.dev/{P}/images/front@sha256:def",
         "vulnerability": {"effectiveSeverity": "MEDIUM", "shortDescription": "CVE-2025-1111", "fixAvailable": True}},
        {"vulnerability": {"severity": "LOW", "fixAvailable": False}, "noteName": "projects/goog-vulnz/notes/CVE-2025-2222"}])

    # ---- Cloud Storage
    def bucket(name, **kw):
        b = {"name": name, "location": "EU",
             "iamConfiguration": {"uniformBucketLevelAccess": {"enabled": True}, "publicAccessPrevention": "enforced"},
             "versioning": {"enabled": True}, "logging": {"logBucket": "demo-shop-access-logs"},
             "lifecycle": {"rule": [{"action": {"type": "Delete"}, "condition": {"age": 365}}]},
             "encryption": {"defaultKmsKeyName": KMS_KEY}, "softDeletePolicy": {"retentionDurationSeconds": "604800"},
             "labels": {"env": "prod"}}
        b.update(kw)
        return b
    bks = [bucket("demo-shop-assets"),
           bucket("demo-shop-logs", retentionPolicy={"retentionPeriod": "31536000", "isLocked": True}),
           bucket("demo-shop-access-logs")]
    del bks[2]["softDeletePolicy"]
    c["storage.buckets"] = ok(bks)
    for b in bks:
        c[f"storage.iam:{b['name']}"] = ok({"bindings": [{"role": "roles/storage.objectViewer",
                                                          "members": [f"serviceAccount:{APP_SA}"]}]})

    # ---- Cloud SQL
    pgflags = [{"name": n, "value": v} for n, v in (
        ("log_error_verbosity", "default"), ("log_connections", "on"), ("log_disconnections", "on"),
        ("log_statement", "ddl"), ("log_min_messages", "warning"), ("log_min_error_statement", "error"),
        ("log_min_duration_statement", "-1"), ("cloudsql.enable_pgaudit", "on"), ("cloudsql.iam_authentication", "on"))]

    def sql(name, ver, flags, **kw):
        s = {"name": name, "databaseVersion": ver, "region": "europe-west1",
             "ipAddresses": [{"type": "PRIVATE", "ipAddress": "10.50.0.3"}],
             "diskEncryptionConfiguration": {"kmsKeyName": KMS_KEY},
             "settings": {"ipConfiguration": {"ipv4Enabled": False, "privateNetwork": f"projects/{P}/global/networks/prod-vpc",
                                              "sslMode": "ENCRYPTED_ONLY",
                                              "authorizedNetworks": [{"value": "203.0.113.0/24", "name": "bureau"}]},
                          "backupConfiguration": {"enabled": True, "pointInTimeRecoveryEnabled": True},
                          "databaseFlags": flags, "deletionProtectionEnabled": True, "availabilityType": "REGIONAL",
                          "passwordValidationPolicy": {"enablePasswordPolicy": True, "minLength": 14},
                          "userLabels": {"env": "prod"}}}
        for k, v in kw.items():
            if k == "settings":
                s["settings"].update(v)
            else:
                s[k] = v
        return s
    c["sql.instances"] = ok([
        sql("shop-pg", "POSTGRES_16", pgflags),
        sql("shop-pg-replica", "POSTGRES_16", pgflags, instanceType="READ_REPLICA_INSTANCE",
            settings={"availabilityType": "ZONAL", "backupConfiguration": {"enabled": False}}),
        sql("shop-mysql", "MYSQL_8_0_36", [{"name": "skip_show_database", "value": "on"}, {"name": "local_infile", "value": "off"},
                                           {"name": "cloudsql_iam_authentication", "value": "on"}],
            settings={"passwordValidationPolicy": {"enablePasswordPolicy": False}}),
        sql("shop-mssql", "SQLSERVER_2022_STANDARD", [{"name": n, "value": v} for n, v in (
            ("external scripts enabled", "off"), ("cross db ownership chaining", "off"), ("user connections", "0"),
            ("remote access", "off"), ("3625", "on"), ("contained database authentication", "off"))],
            settings={"ipConfiguration": {"ipv4Enabled": False, "privateNetwork": f"projects/{P}/global/networks/prod-vpc",
                                          "requireSsl": True}}),
    ])

    # ---- BigQuery
    c["bigquery.datasets"] = ok([{"datasetReference": {"datasetId": "analytics"}}])
    c["bigquery.dataset:analytics"] = ok({"access": [{"role": "OWNER", "groupByEmail": "data-owners@example.com"},
                                                     {"role": "READER", "iamMember": "group:analysts@example.com"},
                                                     {"role": "READER", "specialGroup": "projectReaders"}],
                                          "defaultEncryptionConfiguration": {"kmsKeyName": KMS_KEY}})
    c["bigquery.tables_scope"] = ok({"tables": 1, "read": 1, "datasets_unreadable": 0})
    c["bigquery.table:analytics.events"] = ok({"tableReference": {"tableId": "events"},
                                               "encryptionConfiguration": {"kmsKeyName": KMS_KEY}})

    # ---- KMS / Secret Manager
    kr = f"projects/{P}/locations/europe-west1/keyRings/shop"
    c["kms.locations"] = ok([{"locationId": "europe-west1"}])
    c["kms.keyrings"] = ok([{"name": kr}])
    c[f"kms.ring_iam:{kr}"] = ok({"bindings": [{"role": "roles/cloudkms.viewer", "members": ["group:sre@example.com"]}]})
    keys = [{"name": f"{kr}/cryptoKeys/db", "purpose": "ENCRYPT_DECRYPT", "primary": {"state": "ENABLED"},
             "rotationPeriod": "7776000s", "versionTemplate": {"protectionLevel": "HSM"}},
            {"name": f"{kr}/cryptoKeys/app", "purpose": "ENCRYPT_DECRYPT", "primary": {"state": "ENABLED"},
             "rotationPeriod": "2592000s"},
            {"name": f"{kr}/cryptoKeys/sign", "purpose": "ASYMMETRIC_SIGN"},
            {"name": f"{kr}/cryptoKeys/retired", "purpose": "ENCRYPT_DECRYPT", "primary": {"state": "DISABLED"}}]
    c[f"kms.keys:{kr}"] = ok(keys)
    for k in keys:
        c[f"kms.key_iam:{k['name']}"] = ok({})
    sec = f"projects/{N}/secrets/stripe-key"
    c["secretmanager.secrets"] = ok([{"name": sec, "createTime": "2025-01-10T00:00:00Z",
                                      "rotation": {"rotationPeriod": "7776000s", "nextRotationTime": "2027-01-01T00:00:00Z"}}])
    c[f"secretmanager.iam:{sec}"] = ok({"bindings": [{"role": "roles/secretmanager.secretAccessor",
                                                      "members": [f"serviceAccount:{APP_SA}"]}]})

    # ---- journalisation
    c["logging.sinks"] = ok([
        {"name": "_Required", "destination": f"logging.googleapis.com/projects/{P}/locations/global/buckets/_Required",
         "filter": 'LOG_ID("cloudaudit.googleapis.com/activity")'},
        {"name": "_Default", "destination": f"logging.googleapis.com/projects/{P}/locations/global/buckets/_Default",
         "filter": 'NOT LOG_ID("cloudaudit.googleapis.com/activity")',
         "exclusions": [{"name": "drop-debug", "filter": "severity<INFO"},
                        {"name": "old-audit", "filter": 'LOG_ID("cloudaudit.googleapis.com/data_access")', "disabled": True}]},
        {"name": "all-to-gcs", "destination": "storage.googleapis.com/demo-shop-logs"},
        {"name": "to-locked-lb", "destination": f"logging.googleapis.com/projects/{P}/locations/eu/buckets/audit-locked",
         "filter": ""},
        {"name": "to-bq", "destination": f"bigquery.googleapis.com/projects/{P}/datasets/logs", "filter": "severity>=WARNING"},
    ])
    c["logging.buckets"] = ok([{"name": f"projects/{P}/locations/global/buckets/_Default", "retentionDays": 400},
                               {"name": f"projects/{P}/locations/eu/buckets/audit-locked", "retentionDays": 400, "locked": True}])
    c["logging.metrics"] = ok([{"name": n, "filter": f} for n, f in METRIC_FILTERS])
    c["monitoring.alert_policies"] = ok(
        [{"name": f"projects/{P}/alertPolicies/{i}", "displayName": f"alerte {n}", "enabled": True,
          "notificationChannels": [f"projects/{P}/notificationChannels/1"],
          "conditions": [{"conditionThreshold": {"filter": f'metric.type="logging.googleapis.com/user/{n}"'}}]}
         for i, (n, _) in enumerate(METRIC_FILTERS)] +
        [{"name": f"projects/{P}/alertPolicies/99", "enabled": False, "notificationChannels": ["x"],
          "conditions": [{"conditionThreshold": {"filter": 'metric.type="logging.googleapis.com/user/ghost"'}}]}])
    c[f"logging.sinks.folder:{FOLDER}"] = ok([])
    c[f"logging.sinks.organization:{ORG}"] = ok([
        {"name": "org-all", "destination": "storage.googleapis.com/org-audit-archive", "includeChildren": True},
        {"name": "org-local", "destination": "storage.googleapis.com/org-local", "includeChildren": False}])
    c["dns.zones"] = ok([{"name": "shop-public", "dnsName": "shop.example.com.", "visibility": "public",
                          "dnssecConfig": {"state": "on", "defaultKeySpecs": [
                              {"keyType": "keySigning", "algorithm": "rsasha256"},
                              {"keyType": "zoneSigning", "algorithm": "ecdsap256sha256"}]}},
                         {"name": "corp-internal", "dnsName": "corp.internal.", "visibility": "private"}])
    c["dns.policies"] = ok([{"name": "dns-logging", "enableLogging": True, "networks": [{"networkUrl": f"{NET}/prod-vpc"}]}])

    # ---- GKE
    pool_ok = {"name": "pool-1", "version": "1.31.1-gke.1",
               "config": {"serviceAccount": GKE_SA, "imageType": "COS_CONTAINERD", "oauthScopes": [CP],
                          "workloadMetadataConfig": {"mode": "GKE_METADATA"},
                          "shieldedInstanceConfig": {"enableSecureBoot": True, "enableIntegrityMonitoring": True}},
               "management": {"autoUpgrade": True, "autoRepair": True}}
    common = {"legacyAbac": {"enabled": False}, "masterAuth": {"clientCertificateConfig": {}},
              "releaseChannel": {"channel": "REGULAR"}, "shieldedNodes": {"enabled": True},
              "binaryAuthorization": {"evaluationMode": "PROJECT_SINGLETON_POLICY_ENFORCE"},
              "databaseEncryption": {"state": "ENCRYPTED", "keyName": KMS_KEY},
              "securityPostureConfig": {"mode": "BASIC", "vulnerabilityMode": "VULNERABILITY_BASIC"},
              "authenticatorGroupsConfig": {"enabled": True, "securityGroup": "gke-security-groups@example.com"},
              "network": "prod-vpc", "subnetwork": "prod-gke", "location": "europe-west1",
              "workloadIdentityConfig": {"workloadPool": f"{P}.svc.id.goog"}}
    c["gke.clusters"] = ok([
        {"name": "prod", "endpoint": "10.20.0.2", "currentMasterVersion": "1.31.1-gke.1", **copy.deepcopy(common),
         "privateClusterConfig": {"enablePrivateEndpoint": True, "enablePrivateNodes": True},
         "masterAuthorizedNetworksConfig": {"enabled": True, "cidrBlocks": [{"cidrBlock": "10.0.0.0/8"}]},
         "networkPolicy": {"enabled": True, "provider": "CALICO"},
         "addonsConfig": {"kubernetesDashboard": {"disabled": True}},
         "loggingService": "logging.googleapis.com/kubernetes", "monitoringService": "monitoring.googleapis.com/kubernetes",
         "nodePools": [copy.deepcopy(pool_ok)]},
        {"name": "auto", "endpoint": "34.1.2.3", "currentMasterVersion": "1.31.2-gke.5", **copy.deepcopy(common),
         "autopilot": {"enabled": True},
         "controlPlaneEndpointsConfig": {"ipEndpointsConfig": {"enablePublicEndpoint": False}},
         "networkConfig": {"defaultEnablePrivateNodes": True, "datapathProvider": "ADVANCED_DATAPATH"},
         "binaryAuthorization": {"enabled": True},
         "securityPostureConfig": {"mode": "ENTERPRISE", "vulnerabilityMode": "VULNERABILITY_ENTERPRISE"},
         "loggingConfig": {"componentConfig": {"enableComponents": ["SYSTEM_COMPONENTS", "WORKLOADS"]}},
         "nodePools": [{"name": "default-pool", "version": "1.31.2-gke.5",
                        "config": {"serviceAccount": GKE_SA, "imageType": "COS_CONTAINERD"},
                        "management": {"autoUpgrade": True, "autoRepair": True}}]},
    ])

    # ---- serverless
    fn = f"projects/{P}/locations/europe-west1/functions/order-webhook"
    run_fn = f"projects/{P}/locations/europe-west1/services/order-webhook"
    svc = f"projects/{P}/locations/europe-west1/services/shop-front"
    c["functions.list"] = ok([{"name": fn, "environment": "GEN_2",
                               "buildConfig": {"runtime": "python312", "environmentVariables": {"PIP_INDEX": "https://pypi.org/simple"}},
                               "serviceConfig": {"service": run_fn, "ingressSettings": "ALLOW_INTERNAL_ONLY",
                                                 "uri": "https://order-webhook-xyz.a.run.app", "serviceAccountEmail": APP_SA,
                                                 "vpcConnector": f"projects/{P}/locations/europe-west1/connectors/serverless",
                                                 "environmentVariables": {"LOG_LEVEL": "info"},
                                                 "secretEnvironmentVariables": [{"key": "STRIPE", "secret": "stripe-key"}]}}])
    c[f"functions.iam:{fn}"] = ok({})
    c[f"run.iam:{run_fn}"] = ok({"bindings": [{"role": "roles/run.invoker", "members": [f"serviceAccount:{APP_SA}"]}]})
    c["run.services"] = ok([
        {"name": run_fn, "labels": {"goog-managed-by": "cloudfunctions"}},
        {"name": svc, "ingress": "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER", "uri": "https://shop-front-xyz.a.run.app",
         "labels": {"env": "prod"},
         "template": {"serviceAccount": APP_SA, "containers": [{"env": [
             {"name": "NODE_ENV", "value": "production"},
             {"name": "DB_PASS", "valueSource": {"secretKeyRef": {"secret": "db-pass", "version": "latest"}}}]}]}}])
    c[f"run.iam:{svc}"] = ok({})
    c["appengine.app"] = ok({"id": P, "servingStatus": "SERVING"})
    c["appengine.firewall"] = ok([{"priority": 100, "action": "ALLOW", "sourceRange": "10.0.0.0/8", "description": "interne"},
                                  {"priority": 2147483647, "action": "DENY", "sourceRange": "*", "description": "default"}])
    c["appengine.services"] = ok([{"id": "default"}, {"id": "api"}])
    c["appengine.versions:default"] = ok([
        {"id": "v20", "servingStatus": "SERVING", "env": "standard", "runtime": "python312",
         "handlers": [{"urlRegex": ".*", "securityLevel": "SECURE_ALWAYS"}], "envVariables": {"MODE": "prod"}},
        {"id": "v19", "servingStatus": "STOPPED", "env": "standard", "runtime": "python311",
         "handlers": [{"urlRegex": ".*", "securityLevel": "SECURE_OPTIONAL"}]}])
    c["appengine.versions:api"] = ok([{"id": "flex1", "servingStatus": "SERVING", "env": "flexible", "runtime": "python",
                                       "handlers": [{"urlRegex": ".*"}]}])
    c["cloudbuild.default_sa"] = ok({"serviceAccountEmail": f"projects/{P}/serviceAccounts/{BUILD_SA}"})
    c["cloudbuild.triggers"] = ok([
        {"name": "deploy-prod", "id": "t1", "serviceAccount": f"projects/{P}/serviceAccounts/{BUILD_SA}",
         "github": {"owner": "example", "name": "shop", "push": {"branch": "^main$"}},
         "substitutions": {"_REGION": "europe-west1"},
         "build": {"steps": [{"name": "gcr.io/cloud-builders/docker", "args": ["build", "-t", "img", "."],
                              "env": ["DOCKER_BUILDKIT=1"]},
                             {"name": "bash", "script": "echo deploying", "args": []}]}},
        {"name": "pr-check", "id": "t2",
         "github": {"pullRequest": {"branch": ".*", "commentControl": "COMMENTS_ENABLED_FOR_EXTERNAL_CONTRIBUTORS_ONLY"}}},
        {"name": "pr-gitlab", "id": "t3", "repositoryEventConfig": {"pullRequest": {"branch": "main"}},
         "approvalConfig": {"approvalRequired": True}}])
    repo = f"projects/{P}/locations/europe-west1/repositories/images"
    repo2 = f"projects/{P}/locations/europe-west1/repositories/py"
    c["artifactregistry.repos"] = ok([{"name": repo, "format": "DOCKER",
                                       "vulnerabilityScanningConfig": {"enablementState": "SCANNING_ACTIVE"}},
                                      {"name": repo2, "format": "PYTHON"}])
    c[f"artifactregistry.iam:{repo}"] = ok({"bindings": [{"role": "roles/artifactregistry.reader",
                                                          "members": [f"serviceAccount:{GKE_SA}"]}]})
    c[f"artifactregistry.iam:{repo2}"] = ok({})
    topic = f"projects/{P}/topics/orders"
    sub_push = f"projects/{P}/subscriptions/orders-push"
    sub_pull = f"projects/{P}/subscriptions/orders-pull"
    c["pubsub.topics"] = ok([{"name": topic, "labels": {"env": "prod"}}])
    c["pubsub.subscriptions"] = ok([{"name": sub_push, "pushConfig": {"pushEndpoint": "https://erp.example.com/hook",
                                                                      "oidcToken": {"serviceAccountEmail": APP_SA}}},
                                    {"name": sub_pull, "pushConfig": {}}])
    for r in (topic, sub_push, sub_pull):
        c[f"pubsub.iam:{r}"] = ok({})
    c["dataproc.clusters"] = ok([{"clusterName": "etl", "labels": {"goog-dataproc-location": "europe-west1"},
                                  "config": {"gceClusterConfig": {"internalIpOnly": True, "serviceAccount": DP_SA},
                                             "encryptionConfig": {"gcePdKmsKeyName": KMS_KEY}}}])
    c["notebooks.instances"] = ok([{"name": f"projects/{P}/locations/europe-west1-b/instances/ds-nb", "state": "ACTIVE",
                                    "gceSetup": {"disablePublicIp": True, "serviceAccounts": [{"email": NB_SA}],
                                                 "metadata": {"notebook-disable-root": "true",
                                                              "notebook-upgrade-schedule": "0 3 * * SUN",
                                                              "notebook-disable-downloads": "true",
                                                              "notebook-disable-terminal": "TRUE"}}}])
    c["apikeys.keys"] = ok([
        {"name": f"projects/{N}/locations/global/keys/k1", "displayName": "Maps front", "uid": "1234-5678-9abc-def0-1111",
         "createTime": "2026-11-01T00:00:00Z",
         "restrictions": {"browserKeyRestrictions": {"allowedReferrers": ["shop.example.com/*"]},
                          "apiTargets": [{"service": "maps-backend.googleapis.com"}]}},
        {"name": f"projects/{N}/locations/global/keys/k2", "displayName": "supprimée", "deleteTime": "2026-10-01T00:00:00Z",
         "createTime": "2020-01-01T00:00:00Z"}])
    c["asset.public_iam"] = ok([{"resource": "//storage.googleapis.com/demo-shop-public-site",
                                 "assetType": "storage.googleapis.com/Bucket",
                                 "policy": {"bindings": [{"role": "roles/storage.objectViewer", "members": ["allUsers"]}]}}])
    c["asset.resources"] = ok([
        {"name": f"//compute.googleapis.com/projects/{P}/zones/europe-west1-b/instances/app-1",
         "assetType": "compute.googleapis.com/Instance", "displayName": "app-1", "labels": {"env": "prod", "app": "shop"}},
        {"name": "//storage.googleapis.com/demo-shop-assets", "assetType": "storage.googleapis.com/Bucket",
         "displayName": "demo-shop-assets", "labels": {"env": "prod"}},
        {"name": f"//cloudresourcemanager.googleapis.com/projects/{N}", "assetType": "cloudresourcemanager.googleapis.com/Project"},
        {"name": f"//iam.googleapis.com/projects/{P}/serviceAccounts/{APP_SA}", "assetType": "iam.googleapis.com/ServiceAccount",
         "displayName": "app-backend"}])
    return {"meta": {**demo["meta"], "project_name": "Demo Shop Prod (conforme)"}, "calls": c}


# ===================================================================== base « limites »
def build_limites() -> dict:
    """Cas limites et formats alternatifs (part de la base conforme)."""
    raw = copy.deepcopy(build_conforme())
    raw["meta"]["project_name"] = "Demo Shop Prod (cas limites)"
    c = raw["calls"]
    c["crm.project"]["data"]["labels"] = {"environment": "staging"}
    en = [s for s in c["serviceusage.enabled"]["data"]
          if not any(x in s["name"] for x in ("cloudasset", "containerscanning"))]
    en += [{"name": f"projects/{N}/services/{s}", "config": {"name": s}}
           for s in ("generativelanguage.googleapis.com", "cloudaicompanion.googleapis.com",
                     "containerregistry.googleapis.com")]
    c["serviceusage.enabled"] = ok(en)

    # ---- contraintes d'organisation : API v1 / v2, conditions, valeurs, illisibles
    pol = {
        "iam.disableServiceAccountKeyCreation": v1("iam.disableServiceAccountKeyCreation", {"booleanPolicy": {"enforced": True}}),
        "iam.disableServiceAccountKeyUpload": v1("iam.disableServiceAccountKeyUpload", {"booleanPolicy": {}}),
        "iam.allowedPolicyMemberDomains": v1("iam.allowedPolicyMemberDomains",
                                             {"listPolicy": {"allowedValues": ["C01abc23d", "C02xyz98"]}}),
        "iam.automaticIamGrantsForDefaultServiceAccounts": v2("iam.automaticIamGrantsForDefaultServiceAccounts", [
            {"condition": {"expression": "resource.matchTag('123/env', 'prod')", "title": "prod"}, "enforce": True}]),
        "compute.requireOsLogin": v1("compute.requireOsLogin", {}),
        "compute.disableSerialPortAccess": v1("compute.disableSerialPortAccess", {"booleanPolicy": {"enforced": False}}),
        "compute.vmExternalIpAccess": v1("compute.vmExternalIpAccess", {"listPolicy": {"allValues": "DENY"}}),
        "compute.skipDefaultNetworkCreation": v2("compute.skipDefaultNetworkCreation", [
            {"condition": {"expression": "true"}, "enforce": False}, {"enforce": True}]),
        "compute.requireShieldedVm": denied(),
        "storage.uniformBucketLevelAccess": v2("storage.uniformBucketLevelAccess", None),
        "storage.publicAccessPrevention": v2("storage.publicAccessPrevention", [{"enforce": False}]),
        "sql.restrictPublicIp": v2("sql.restrictPublicIp", [{"denyAll": True}]),
        "sql.restrictAuthorizedNetworks": v2("sql.restrictAuthorizedNetworks", []),
        "iam.serviceAccountKeyExpiryHours": v2("iam.serviceAccountKeyExpiryHours", [
            {"values": {"allowedValues": ["1h", "8h", "24h", "168h", "336h", "720h"]}}]),
        "iam.disableCrossProjectServiceAccountUsage": off("orgpolicy.googleapis.com"),
        "compute.disableGuestAttributesAccess": v2("compute.disableGuestAttributesAccess", [{"enforce": True}]),
        "compute.disableNestedVirtualization": None,
        "compute.trustedImageProjects": v1("compute.trustedImageProjects",
                                           {"listPolicy": {"deniedValues": ["projects/untrusted-images"]}}),
        "compute.restrictProtocolForwardingCreationForTypes": v2("compute.restrictProtocolForwardingCreationForTypes", [
            {"values": {"allowedValues": ["INTERNAL"], "deniedValues": ["EXTERNAL"]}}]),
        "compute.disableVpcExternalIpv6": v2("compute.disableVpcExternalIpv6", [{"enforce": False}]),
        "compute.requireOsConfig": v1("compute.requireOsConfig", {"etag": "x"}),
        "storage.secureHttpTransport": v2("storage.secureHttpTransport", [{"allowAll": True}, {"enforce": True}]),
        "essentialcontacts.allowedContactDomains": v2("essentialcontacts.allowedContactDomains", [
            {"values": {"deniedValues": ["@gmail.com"]}}]),
        "gcp.resourceLocations": v1("gcp.resourceLocations", {"listPolicy": {"allValues": "ALLOW"}}),
        "run.allowedIngress": v2("run.allowedIngress", [{"values": {"allowedValues": ["is:internal"]}}]),
        "cloudfunctions.allowedIngressSettings": v2("cloudfunctions.allowedIngressSettings", [{"allowAll": True}]),
        "appengine.disableCodeDownload": nf(),
    }
    for k, v in pol.items():
        if v is None:
            del c[f"orgpolicy:{k}"]
        else:
            c[f"orgpolicy:{k}"] = v

    # ---- contacts, périmètres, Access Approval, ressources publiques, SCC, inventaire
    c["contacts.project"] = ok([{"name": f"projects/{N}/contacts/2", "email": "soc@example.com",
                                 "notificationCategorySubscriptions": ["TECHNICAL"]}])
    c["contacts.computed"] = ok([
        {"name": f"organizations/{ORG}/contacts/1", "email": "jean.dupont@example.com",
         "notificationCategorySubscriptions": ["SECURITY"]},
        {"name": f"projects/{N}/contacts/2", "email": "soc@example.com", "notificationCategorySubscriptions": ["TECHNICAL"]},
        {"name": f"folders/{FOLDER}/contacts/3", "email": "x9@example.com", "notificationCategorySubscriptions": ["LEGAL"]}])
    for k in [k for k in c if k.startswith("cloudidentity.lookup:")]:
        del c[k]
    c["cloudidentity.lookup:jean.dupont@example.com"] = nf()
    c["cloudidentity.lookup:soc@example.com"] = denied()
    c["acm.perimeters"] = ok([{"name": "accessPolicies/1/servicePerimeters/dry",
                               "spec": {"resources": [f"projects/{N}"]},
                               "status": {"resources": ["projects/555555555555"], "restrictedServices": ["storage.googleapis.com"]}},
                              {"name": "accessPolicies/1/servicePerimeters/other", "title": "autre"}])
    c["accessapproval.settings"] = ok({"name": f"projects/{P}/accessApprovalSettings", "enrolledServices": []})
    c["asset.public_iam"] = ok([
        {"resource": f"//compute.googleapis.com/projects/{P}/global/images/golden", "assetType": "compute.googleapis.com/Image",
         "policy": {"bindings": [{"role": "roles/compute.imageUser", "members": ["allAuthenticatedUsers", "group:x@example.com"]},
                                 {"role": "roles/compute.viewer", "members": ["allUsers"]}]}},
        {"resource": f"//dataproc.googleapis.com/projects/{P}/regions/europe-west1/clusters/etl",
         "assetType": "dataproc.googleapis.com/Cluster",
         "policy": {"bindings": [{"role": "roles/dataproc.viewer", "members": ["group:x@example.com"]}]}},
        {"resource": f"//cloudfunctions.googleapis.com/projects/{P}/locations/europe-west1/functions/f",
         "assetType": "cloudfunctions.googleapis.com/CloudFunction",
         "policy": {"bindings": [{"role": "roles/cloudfunctions.invoker", "members": ["allUsers"]}]}},
        {"resource": f"//notebooks.googleapis.com/projects/{P}/locations/europe-west1-b/instances/nb",
         "assetType": "notebooks.googleapis.com/Instance"}])
    sev = ["CRITICAL", "HIGH", "MEDIUM", "LOW", None, "INFO"]
    findings = []
    for i in range(301):
        f = {"category": f"CAT_{i % 7}", "findingClass": "VULNERABILITY" if i % 2 else "MISCONFIGURATION",
             "resourceName": f"//compute.googleapis.com/projects/{P}/zones/z/instances/vm-{i}" if i % 10 else
             f"//cloudresourcemanager.googleapis.com/projects/{N}/"}
        if sev[i % 6]:
            f["severity"] = sev[i % 6]
        if i % 4:
            f["eventTime"] = f"2026-11-{1 + i % 28:02d}T00:00:00Z"
        findings.append({"finding": f})
    c["scc.findings"] = ok(findings)
    res = [{"name": f"//compute.googleapis.com/projects/{P}/zones/z/instances/tmp-export",
            "assetType": "compute.googleapis.com/Instance", "displayName": "tmp-export"},
           {"name": "//storage.googleapis.com/qa-dumps", "assetType": "storage.googleapis.com/Bucket",
            "displayName": "qa-dumps", "labels": {"env": "QA"}},
           {"name": "//pubsub.googleapis.com/projects/x/topics/t", "assetType": "pubsub.googleapis.com/Topic",
            "labels": {"team": "poc-squad", "tmp": "1"}},
           {"name": "//sqladmin.googleapis.com/projects/x/instances/db-old-2023", "assetType": "sqladmin.googleapis.com/Instance",
            "labels": {"Stage": "prod"}},
           {"name": "//container.googleapis.com/projects/x/clusters/c1", "assetType": "container.googleapis.com/Cluster",
            "labels": {"lifecycle": "Recette"}},
           {"name": "//iam.googleapis.com/projects/x/serviceAccounts/sa", "assetType": "iam.googleapis.com/ServiceAccount"},
           {"assetType": "compute.googleapis.com/Disk", "displayName": "orphan"}]
    res += [{"name": f"//compute.googleapis.com/projects/{P}/zones/z/disks/data-{i:02d}",
             "assetType": "compute.googleapis.com/Disk"} for i in range(32)]
    c["asset.resources"] = ok(res)

    # ---- IAM : conditions, rôles personnalisés, domaines, SA étrangers, exemptions d'audit
    sa_admins = [{"preferredMemberKey": {"id": f"user{i:02d}@example.com"}, "type": "USER"} for i in range(40)]
    sa_admins.append({"preferredMemberKey": {"id": "contractor@partner.io"}, "type": "USER"})
    sa_admins.append({"preferredMemberKey": {"id": "nested@example.com"}, "type": "GROUP"})
    c["cloudidentity.members:sa-admins@example.com"] = ok(sa_admins)
    c["cloudidentity.members:breakglass@example.com"] = denied()
    c["crm.iam"] = ok({"version": 3, "bindings": [
        {"role": "roles/owner", "members": ["group:gcp-admins@example.com", "user:alice@example.com",
                                            "user:bob@example.com", "user:carol@example.com"]},
        {"role": "roles/viewer", "members": ["allUsers", "domain:example.com", "user:ext@sub.example.com",
                                             "user:someone@googlemail.com", "serviceAccount:weird-no-at",
                                             "serviceAccount:svc@partner.example.org"]},
        {"role": "roles/iam.serviceAccountTokenCreator", "members": ["group:breakglass@example.com"],
         "condition": {"expression": "request.time < timestamp('2027-01-01T00:00:00Z')"}},
        {"role": "roles/storage.admin", "members": [f"serviceAccount:{APP_SA}"]},
        {"role": "roles/editor", "members": [f"serviceAccount:{AE_SA}", f"serviceAccount:{CB_SA}"]},
        {"role": "roles/iam.serviceAccountAdmin", "members": ["group:sa-admins@example.com"]},
        {"role": "roles/iam.serviceAccountUser", "members": ["group:sa-admins@example.com"]},
        {"role": "roles/cloudkms.admin", "members": ["group:sa-admins@example.com"]},
        {"role": "roles/cloudkms.cryptoKeyDecrypter", "members": ["group:sa-admins@example.com"]},
        {"role": "roles/secretmanager.admin", "members": ["user:alice@example.com"]},
        {"role": f"projects/{P}/roles/superRole", "members": ["user:dave@example.com"]},
        {"role": f"organizations/{ORG}/roles/orgCustom", "members": ["user:erin@example.com"]},
        {"role": "roles/bigquery.dataViewer", "members": ["serviceAccount:other@appspot.gserviceaccount.com",
                                                          "serviceAccount:999999999999-compute@developer.gserviceaccount.com"]},
        {"role": "roles/logging.logWriter", "members": [f"serviceAccount:{OLD_SA}"]},
        {"role": "roles/viewer", "members": [f"deleted:serviceAccount:gone@{P}.iam.gserviceaccount.com?uid=42"]},
    ], "auditConfigs": [{"service": "allServices", "auditLogConfigs": [
        {"logType": "ADMIN_READ"}, {"logType": "DATA_READ", "exemptedMembers": ["user:bob@example.com"]},
        {"logType": "DATA_WRITE"}]}]})
    c["iam.custom_roles"] = ok([{"name": f"projects/{P}/roles/superRole", "title": "Super", "includedPermissions": [
        "iam.serviceAccounts.actAs", "iam.serviceAccounts.getAccessToken", "iam.serviceAccountKeys.create",
        "iam.roles.update", "orgpolicy.policy.set", "compute.projects.setCommonInstanceMetadata",
        "secretmanager.versions.access", "compute.instances.create", "run.services.create", "run.jobs.create"]}])
    sa_list = [{"email": APP_SA, "createTime": "2023-01-01T00:00:00Z"},
               {"email": CI_SA, "createTime": "2026-11-30"},
               {"email": LEGACY_SA, "createTime": "n/a"},
               {"email": OLD_SA, "createTime": "2021-02-01T00:00:00Z", "disabled": True},
               {"email": BUILD_SA, "createTime": "2024-02-01T00:00:00Z", "disabled": True}]
    c["iam.service_accounts"] = ok(sa_list)
    for k in [k for k in c if k.startswith(("iam.sa_keys:", "iam.sa_iam:"))]:
        del c[k]
    kp = f"projects/{P}/serviceAccounts"
    c[f"iam.sa_keys:{APP_SA}"] = ok({"keys": [
        {"name": f"{kp}/{APP_SA}/keys/aa11bb22cc33dd44", "validAfterTime": "2024-01-01", "keyOrigin": "USER_PROVIDED"},
        {"name": f"{kp}/{APP_SA}/keys/ee55ff66", "validAfterTime": "2023-06-01T00:00:00Z", "disabled": True}]})
    c[f"iam.sa_keys:{CI_SA}"] = ok({"keys": [{"name": f"{kp}/{CI_SA}/keys/c1c1c1c1", "validAfterTime": "2026-11-20T08:00:00Z",
                                              "validBeforeTime": "2026-12-20T08:00:00Z"}]})
    c[f"iam.sa_keys:{LEGACY_SA}"] = denied()
    c[f"iam.sa_keys:{OLD_SA}"] = ok({"keys": [{"name": f"{kp}/{OLD_SA}/keys/0ld0ld"}]})
    c[f"iam.sa_keys:{BUILD_SA}"] = ok({})
    c[f"iam.sa_iam:{APP_SA}"] = ok({"bindings": [
        {"role": "roles/iam.serviceAccountUser", "members": ["serviceAccount:runner@other-proj.iam.gserviceaccount.com",
                                                             "group:devs@example.com"]},
        {"role": "roles/iam.workloadIdentityUser", "members": [
            f"principalSet://iam.googleapis.com/projects/{N}/locations/global/workloadIdentityPools/github/attribute.repository/example/shop"]}]})
    c[f"iam.sa_iam:{CI_SA}"] = ok({"bindings": [{"role": "roles/iam.serviceAccountTokenCreator",
                                                 "members": ["user:carol@example.com"]}]})
    c[f"iam.sa_iam:{LEGACY_SA}"] = nf()
    c[f"iam.sa_iam:{OLD_SA}"] = ok({})
    c[f"iam.sa_iam:{BUILD_SA}"] = ok({"bindings": [{"role": "roles/iam.serviceAccountKeyAdmin",
                                                    "members": [f"serviceAccount:{BUILD_SA}"]}]})
    c["policyanalyzer.serviceAccountKeyLastAuthentication"] = ok([
        {"activity": {"serviceAccountKey": {"fullResourceName": f"//iam.googleapis.com/{kp}/{APP_SA}/keys/aa11bb22cc33dd44"},
                      "lastAuthenticatedTime": "2026-11-30T00:00:00Z"}}])
    c["policyanalyzer.serviceAccountLastAuthentication"] = ok([
        {"activity": {"serviceAccount": {"fullResourceName": f"//iam.googleapis.com/{kp}/{APP_SA}"},
                      "lastAuthenticatedTime": "2026-06-01T00:00:00Z"}}])
    pool = f"projects/{N}/locations/global/workloadIdentityPools/github"
    c[f"iam.wif_providers:{pool}"] = ok([
        {"name": f"{pool}/providers/gitlab", "state": "ACTIVE", "oidc": {"issuerUri": "https://gitlab.com"},
         "attributeMapping": {f"attribute.k{i}": f"assertion.claim_number_{i}" for i in range(12)}},
        {"name": f"{pool}/providers/aws-prod", "aws": {"accountId": "123456789012"}, "disabled": True},
        {"name": f"{pool}/providers/adfs", "saml": {"idpMetadataXml": "<xml/>"}},
        {"name": f"{pool}/providers/corp-idp", "oidc": {"issuerUri": "https://idp.example.com"},
         "attributeMapping": {"google.subject": "assertion.sub"}}])
    c["recommender.iam"] = ok([
        {"name": "r1", "priority": "P2", "recommenderSubtype": "REPLACE_ROLE", "description": "Remplacer roles/editor " * 20},
        {"name": "r2", "stateInfo": {"state": "ACTIVE"}, "description": "Retirer un rôle"},
        {"name": "r3", "stateInfo": {"state": "SUCCEEDED"}}])
    c["storage.hmac_keys"] = ok([{"accessId": "GOOG1ACTIVE", "serviceAccountEmail": CI_SA, "state": "ACTIVE",
                                  "timeCreated": "2025-01-01T00:00:00Z"},
                                 {"accessId": "GOOG1INACT", "state": "INACTIVE"}])
    for r in ("roles/iam.serviceAccountKeyAdmin", "roles/iam.workloadIdentityUser"):
        c[f"iam.role:{r}"] = role("iam.serviceAccountKeys.create" if "Key" in r else "iam.serviceAccounts.getAccessToken")

    # ---- réseau
    c["compute.networks"] = ok([
        {"name": "default", "autoCreateSubnetworks": True, "selfLink": f"{NET}/default"},
        {"name": "legacy-net", "IPv4Range": "10.240.0.0/16", "selfLink": f"{NET}/legacy-net"},
        {"name": "edge-vpc", "autoCreateSubnetworks": False, "selfLink": f"{NET}/edge-vpc",
         "networkFirewallPolicyEnforcementOrder": "BEFORE_CLASSIC_FIREWALL"},
        {"name": "empty-vpc", "autoCreateSubnetworks": False, "selfLink": f"{NET}/empty-vpc",
         "subnetworks": ["a", "b"], "peerings": [{"name": "to-shared"}]}])
    r4 = f"{CPT}/{P}/regions/europe-west4"
    c["compute.subnetworks"] = ok([
        {"name": "default", "region": REGION, "network": f"{NET}/default", "ipCidrRange": "10.132.0.0/20"},
        {"name": "default", "region": r4, "network": f"{NET}/default", "ipCidrRange": "10.164.0.0/20",
         "logConfig": {"enable": False}},
        {"name": "edge-sub", "region": REGION, "network": f"{NET}/edge-vpc", "ipCidrRange": "10.60.0.0/24",
         "purpose": "PRIVATE_RFC_1918", "privateIpGoogleAccess": True,
         "logConfig": {"enable": True, "aggregationInterval": "INTERVAL_5_SEC", "flowSampling": 1.0,
                       "metadata": "INCLUDE_ALL_METADATA", "filterExpr": "inIpRange(connection.src_ip, '10.0.0.0/8')"}},
        {"name": "orphan-sub", "region": REGION, "network": f"{NET}/edge-vpc", "ipCidrRange": "10.61.0.0/24"},
        {"name": "empty-sub", "region": r4, "network": f"{NET}/empty-vpc", "ipCidrRange": "10.62.0.0/24"}])
    fw = [
        fwr("allow-icmp", "default", allowed=[{"IPProtocol": "icmp"}], prio=65534),
        fwr("allow-all-tcp", "default", allowed=[tcp()], targetServiceAccounts=[APP_SA]),
        fwr("allow-ssh-legacy", "default", allowed=[tcp("22")], targetTags=["legacy"]),
        fwr("deny-ssh-all", "default", denied_=[tcp("22")], prio=100),
        fwr("sa-target-rule", "default", allowed=[tcp("8080")], targetServiceAccounts=[f"ghost@{P}.iam.gserviceaccount.com"]),
        fwr("allow-sensitive-range", "default", allowed=[tcp("1000-2000", "27017"), {"IPProtocol": "udp", "ports": ["53"]},
                                                         {"IPProtocol": "17", "ports": ["161"]}], targetTags=["legacy"]),
        fwr("ipv6-web", "default", src=("::/0",), allowed=[tcp("8443")], targetTags=["legacy"]),
        fwr("internal-any", "default", src=("10.0.0.0/8",), allowed=[{"IPProtocol": "all"}]),
        fwr("internal-any-small", "default", src=("10.1.2.0/24",), allowed=[{"IPProtocol": "all"}]),
        fwr("mixed-src", "default", src=("172.16.0.0/12", "0.0.0.0/0", "10.9.9.9"), allowed=[{"IPProtocol": "all"}],
            targetTags=["legacy"]),
        fwr("disabled-rule", "default", allowed=[{"IPProtocol": "all"}], disabled=True),
        {"name": "egress-any", "network": f"{NET}/default", "direction": "EGRESS", "destinationRanges": ["0.0.0.0/0"],
         "allowed": [{"IPProtocol": "all"}]},
        fwr("deny-internal", "default", src=("10.0.0.0/8",), denied_=[{"IPProtocol": "all"}]),
        fwr("deny-tagged-internet", "default", denied_=[tcp("3389")], prio=50, sourceTags=["bastion"]),
        fwr("orphan-tag", "default", allowed=[tcp("9200")], targetTags=["nothing-here"]),
        fwr("gke-prod-allow", "default", src=("10.20.0.0/14",), allowed=[tcp("10250")], targetTags=["gke-prod-node"]),
        fwr("edge-allow-https", "edge-vpc", allowed=[tcp("443")], logConfig={"enable": False}),
        fwr("edge-only", "edge-vpc", allowed=[tcp("8081")]),
        fwr("vnc-icmp", "edge-vpc", allowed=[tcp("5900"), {"IPProtocol": "icmp"}, {"IPProtocol": "esp"}]),
        fwr("edge-deny-tagged", "edge-vpc", denied_=[tcp("3389")], prio=10, sourceServiceAccounts=[APP_SA]),
        fwr("edge-disabled", "edge-vpc", allowed=[{"IPProtocol": "all"}], disabled=True),
        {"name": "edge-egress", "network": f"{NET}/edge-vpc", "direction": "EGRESS", "denied": [{"IPProtocol": "all"}]},
    ]
    c["compute.firewalls"] = ok(fw)
    byname = {r["name"]: r for r in fw}
    c["compute.network_fw_policies"] = ok([{"name": "edge-net", "type": "NETWORK"}])
    hier = {"name": "firewallPolicies/9001", "type": "HIERARCHY", "shortName": "org-baseline-v2", "rules": [
        prule(10, "deny", ["0.0.0.0/0"], l4("tcp", "3389"), name="geo-block-rdp", srcRegionCodes=["CN", "RU"]),
        prule(20, "allow", ["0.0.0.0/0"], l4("all"), name="disabled", disabled=True),
        prule(30, "allow", ["0.0.0.0/0"], l4("all"), name="egress", direction="EGRESS"),
        prule(40, "allow", ["0.0.0.0/0"], l4("tcp", "5985-5986"), name="winrm-mgmt",
              targetServiceAccounts=["mgmt@other.iam.gserviceaccount.com"]),
        prule(50, "allow", ["0.0.0.0/0"], l4("tcp", "6443"), targetResources=[f"{NET}/other-vpc"]),
        prule(60, "apply_security_profile_group", ["0.0.0.0/0"], l4("tcp", "8443"), name="ips-inspect"),
        prule(70, "allow", ["10.0.0.0/8"], l4("all"), name="internal"),
        prule(2147483645, "goto_next", ["0.0.0.0/0", "::/0"], l4("all"))]}
    folder_pol = {"name": "firewallPolicies/9002", "type": "HIERARCHY", "displayName": "folder-prod", "rules": [
        prule(100, "deny", ["0.0.0.0/0"], l4("6", "23"), name="deny-telnet"),
        prule(110, "allow", ["0.0.0.0/0"], l4("udp", "500"), name="fqdn-allow", srcFqdns=["partner.example.com"]),
        prule(2147483645, "goto_next", ["0.0.0.0/0"], l4("all"))]}
    netpol = {"name": f"projects/{P}/global/firewallPolicies/edge-net", "type": "NETWORK", "rules": [
        prule(1000, "allow", ["::/0"], l4("tcp", "9000"), name="allow-9000-v6"),
        prule(1001, "deny", ["0.0.0.0/0"], l4("tcp", "22"), name="deny-ssh"),
        prule(1002, "allow", ["0.0.0.0/0"], l4("icmp"), name="icmp"),
        prule(1003, "allow", ["0.0.0.0/0"], l4("tcp"), name="tcp-any",
              srcThreatIntelligences=["iplist-known-malicious-ips"])]}
    regpol = {"name": f"projects/{P}/regions/europe-west1/firewallPolicies/edge-reg", "type": "NETWORK_REGIONAL",
              "displayName": "edge-reg", "rules": [
                  prule(500, "allow", ["0.0.0.0/0"], l4("udp", "500", "4500"), name="ike"),
                  prule(500, "deny", ["0.0.0.0/0"], l4("udp", "4500"), name="same-prio-deny")]}
    custom = {"name": "firewallPolicies/9003", "type": "CUSTOM_TYPE", "rules": [
        prule(5, "allow", ["0.0.0.0/0"], l4("tcp", "7001"), name="weblogic")]}
    eff = "compute.eff_fw:europe-west1-b"
    for k in [k for k in c if k.startswith("compute.eff_fw:")]:
        del c[k]
    c[f"{eff}/win-1/nic0"] = ok({"firewalls": [byname[n] for n in ("edge-allow-https", "edge-only", "edge-deny-tagged",
                                                                     "edge-disabled", "edge-egress")],
                                  "firewallPolicies": [hier, folder_pol, netpol, regpol, custom]})
    c[f"{eff}/lin-blk/nic0"] = ok({"firewalls": [byname[n] for n in ("allow-icmp", "allow-ssh-legacy", "deny-ssh-all",
                                                                       "allow-sensitive-range", "ipv6-web",
                                                                       "deny-tagged-internet", "disabled-rule")],
                                    "firewallPolicys": [hier, netpol]})
    c[f"{eff}/multi-nic/nic1"] = ok({"firewalls": [], "firewallPolicys": []})
    c[f"{eff}/gke-node-md/nic0"] = denied()
    c[f"{eff}/all-open/nic0"] = ok({"firewalls": [fwr("open-all", "default", allowed=[{"IPProtocol": "all"}])]})
    c[f"{eff}/many-ports/nic0"] = ok({"firewalls": [fwr("many", "default", allowed=[tcp(*[str(p) for p in range(8000, 8020)])])],
                                      "firewallPolicys": [folder_pol]})
    c["compute.eff_fw_scope"] = ok({"queried": 6, "skipped": 2})
    pol_url = f"{CPT}/{P}/global/sslPolicies"
    c["compute.target_https_proxies"] = ok([{"name": "p-nopol"}, {"name": "p-unknown", "sslPolicy": f"{pol_url}/ghost"},
                                            {"name": "p-compat", "sslPolicy": f"{pol_url}/compat"}])
    c["compute.target_ssl_proxies"] = ok([{"name": "p-custom", "sslPolicy": f"{pol_url}/custom"},
                                          {"name": "p-modern", "sslPolicy": f"{pol_url}/modern"},
                                          {"name": "p-tls11", "sslPolicy": f"{pol_url}/tls11"}])
    c["compute.ssl_policies"] = ok([
        {"name": "compat", "selfLink": f"{pol_url}/compat"},
        {"name": "custom", "selfLink": f"{pol_url}/custom", "profile": "CUSTOM", "minTlsVersion": "TLS_1_2",
         "enabledFeatures": ["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "TLS_RSA_WITH_AES_128_GCM_SHA256",
                             "TLS_RSA_WITH_3DES_EDE_CBC_SHA"]},
        {"name": "modern", "selfLink": f"{pol_url}/modern", "profile": "RESTRICTED", "minTlsVersion": "TLS_1_2"},
        {"name": "tls11", "selfLink": f"{pol_url}/tls11", "profile": "MODERN", "minTlsVersion": "TLS_1_1"}])
    c["dns.zones"] = ok([
        {"name": "legacy-zone", "dnsName": "old.example.com.", "dnssecConfig": {"state": "on", "defaultKeySpecs": [
            {"keyType": "keySigning", "algorithm": "RSASHA1"}, {"keyType": "zoneSigning", "algorithm": "rsasha1"}]}},
        {"name": "ok-zone", "dnsName": "ok.example.com.", "visibility": "public",
         "dnssecConfig": {"state": "on", "defaultKeySpecs": [{"keyType": "keySigning", "algorithm": "rsasha256"}]}},
        {"name": "transfer-zone", "dnsName": "t.example.com.", "visibility": "public", "dnssecConfig": {"state": "transfer"}},
        {"name": "nodnssec", "dnsName": "n.example.com.", "visibility": "public"},
        {"name": "priv-on", "dnsName": "p.internal.", "visibility": "private", "dnssecConfig": {"state": "on"}}])
    c["dns.policies"] = ok([{"name": "nolog", "enableLogging": False, "networks": [{"networkUrl": f"{NET}/default"}]},
                            {"name": "edge-log", "enableLogging": True, "networks": [{"networkUrl": f"{NET}/edge-vpc"}]},
                            {"name": "empty", "enableLogging": True}])
    c["compute.backend_services"] = ok([
        {"name": "ext-default", "loadBalancingScheme": "EXTERNAL"},
        {"name": "ext-h2", "loadBalancingScheme": "EXTERNAL_MANAGED", "protocol": "HTTP2",
         "securityPolicy": f"{CPT}/{P}/global/securityPolicies/armor", "logConfig": {"enable": False, "sampleRate": 0.5}},
        {"name": "tcp-ext", "loadBalancingScheme": "EXTERNAL", "protocol": "TCP"},
        {"name": "int", "loadBalancingScheme": "INTERNAL_MANAGED", "protocol": "HTTPS",
         "backends": [{"group": f"{REGION}/instanceGroups/other-group"}, {}]}])
    c["compute.routers"] = ok([{"name": "idle-router", "region": REGION},
                               {"name": "nat-nolog", "region": REGION, "nats": [{"name": "nat-1"},
                                                                                 {"name": "nat-2", "logConfig": {"enable": False}}]},
                               {"name": "if-router", "region": REGION, "interfaces": [{"name": "if0"}]}])
    c["compute.vpn_tunnels"] = ok([{"name": "t-down", "region": REGION, "status": "FIRST_HANDSHAKE",
                                    "detailedStatus": "Waiting for peer", "vpnGateway": f"{REGION}/vpnGateways/gw-a"},
                                   {"name": "t-classic", "region": REGION, "status": "ESTABLISHED"}])
    c["compute.vpn_gateways"] = ok([{"name": "gw-a", "region": REGION}, {"name": "gw-b", "region": REGION}])
    c["compute.addresses"] = ok([{"name": "int-reserved", "address": "10.0.0.50", "status": "RESERVED",
                                  "addressType": "INTERNAL", "region": REGION, "creationTimestamp": "2024-01-01T00:00:00Z"},
                                 {"name": "glob-res", "address": "34.1.1.1", "status": "RESERVED"},
                                 {"name": "used", "address": "34.1.1.2", "status": "IN_USE", "region": REGION}])
    c["compute.migs"] = ok([{"name": "zonal-mig", "zone": ZONE, "instanceGroup": f"{ZONE}/instanceGroups/zonal-mig"},
                            {"name": "regional-1zone", "region": REGION, "autoHealingPolicies": [{"healthCheck": "hc"}],
                             "distributionPolicy": {"zones": [{"zone": ZONE}]},
                             "instanceGroup": f"{REGION}/instanceGroups/regional-1zone"}])
    c["compute.images"] = ok([{"name": "img-public"}, {"name": "img-unread"}, {"name": "img-private"}])
    del c["compute.image_iam:golden-2026"]
    c["compute.image_iam:img-public"] = ok({"bindings": [{"role": "roles/compute.imageUser", "members": ["allUsers"]}]})
    c["compute.image_iam:img-unread"] = denied()
    c["compute.image_iam:img-private"] = ok({})
    c["compute.snapshots"] = ok([{"name": "old-auto", "sourceDisk": f"{ZONE}/disks/win-1",
                                  "creationTimestamp": "2025-01-01T00:00:00Z", "autoCreated": True},
                                 {"name": "no-date", "sourceDisk": f"{ZONE}/disks/win-1"}])

    # ---- VM : Windows, multi-NIC, IPv6, Spot, arrêtées, nœuds GKE, secrets
    win_lic = f"{CPT}/windows-cloud/global/licenses/windows-server-2012-r2-dc"
    startup = ("#!/bin/bash\n"
               "export DB_PASSWORD=changeme\n"
               "export API_TOKEN=ghp_" "abcdefghijklmnopqrstuvwxyz0123456789\n"
               "export SECRET_KEY=Zx81kLmQ9pT\n"
               "export SECRET_KEY=Zx81kLmQ9pT\n"
               "mysql -u root --password=changeme -e 'select 1'\n"
               "sshpass -p Tr0ub4dor ssh deploy@10.0.0.5\n"
               "PGPASSWORD=Ab12 psql -h db\n"
               "curl https://admin:S3cretPw@internal.example.com/api\n"
               "aws configure set aws_access_key_id AKIA" "ABCDEFGHIJKLMNOP\n"
               "export AWS_ACCESS_KEY_ID=AKIA" "ABCDEFGHIJKLMNOP\n"
               "cat > /root/key <<EOF\n-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAA\nEOF\n"
               'echo \'{"type": "service_account", "project_id": "x"}\' > /etc/sa.json\n'
               "SLACK=xoxb-" "1234567890-abcdefghij\n"
               "TOKEN2=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U\n")
    c["compute.project"] = ok({"name": P, "commonInstanceMetadata": md([
        ("enable-oslogin", "false"), ("enable-oslogin-2fa", "FALSE"), ("serial-port-enable", "0"),
        ("ssh-keys", "alice:ssh-ed25519 AAAAC3Nza alice@laptop\r\n\r\nbad line without colon\r\nbob:ssh-rsa\n"
                     "carol:ssh-rsa AAAAB3 carol@pc\rdave:ssh-ed25519 AAAAC3 dave@mac  \n"),
        ("sshKeys", "legacy:ssh-rsa AAAAB3 legacy@old host"),
        ("startup-script", startup), ("block-project-ssh-keys", "no")])})
    gk = [{"key": "cluster-name", "value": "prod"}, {"key": "kube-env", "value": "KUBELET_KEY: abc\nCA_CERT: def"}]
    c["compute.instances"] = ok([
        inst("win-1", "3001", nics=[nic("edge-vpc", "edge-sub", nat="34.77.20.1")], deletionProtection=False,
             meta=[("windows-startup-script-ps1", "net user admin P@ssw0rd123 /add"), ("windows-keys", "{...}")],
             disks=[{"deviceName": "win-1", "boot": True, "licenses": [win_lic]}, {"boot": False, "autoDelete": True}]),
        inst("win-2", "3002", sa=None, nics=[nic("edge-vpc", "edge-sub")],
             disks=[{"deviceName": "win-2", "boot": True, "autoDelete": False,
                     "licenses": [f"{CPT}/my-licenses/global/licenses/byol"],
                     "guestOsFeatures": [{"type": "UEFI_COMPATIBLE"}, {"type": "WINDOWS"}]}]),
        inst("lin-blk", "3003", nics=[nic("default", "default", nat="34.77.20.3")], tags=["legacy"],
             meta=[("enable-oslogin", "FALSE"), ("block-project-ssh-keys", "TRUE"), ("serial-port-enable", "true"),
                   ("app-config", "password: hunter2hunter"), ("db-pass", "abc"), ("api-key", "${API_KEY}"),
                   ("client_secret", "s3cr3t-value-xyz"), ("enable-oslogin-2fa", "TRUE")]),
        inst("multi-nic", "3004", canIpForward=True, meta=[
            ("startup-script", "#!/bin/bash\nmysql -h db -u app -p'Qu0ted!Pass' shop\n"
                               "psql --password \"unterminated value\nnet user svc \"Svc#Pass99\" /add\n"
                               "sshpass -p \"Mixed'quote\" ssh h\n")], nics=[
            nic("edge-vpc", "edge-sub", accessConfigs=[{"name": "ephemeral"}]),
            nic("default", "default", name="nic1", ipv6AccessConfigs=[{"externalIpv6": "2600:1900:4000:1::"}, {}])]),
        inst("spot-1", "3005", sa=CE_SA, nics=[nic("default", "default")], shieldedInstanceConfig=None,
             scheduling={"automaticRestart": False, "onHostMaintenance": "TERMINATE", "provisioningModel": "SPOT",
                         "preemptible": True}, confidentialInstanceConfig={"confidentialInstanceType": "SEV"}),
        inst("vpc-only", "3006", nics=[nic("default", "default", nat="34.77.20.6")], tags=["legacy", "ssh"],
             shieldedInstanceConfig={"enableVtpm": True}),
        inst("susp-1", "3007", status="SUSPENDED", lastSuspendedTimestamp="2025-01-01T00:00:00Z",
             scheduling={"preemptible": True}),
        inst("stopped-x", "3008", status="TERMINATED", scheduling={}),
        inst("gke-node-md", "3009", nics=[nic("default", "default", nat="35.205.9.9")], meta=[], metadata={"items": gk}),
        inst("all-open", "3010", sa=None, nics=[nic("default", "default", nat="34.77.20.10")]),
        inst("many-ports", "3011", nics=[nic("default", "default", nat="34.77.20.11")], serviceAccounts=[{"email": CI_SA}]),
    ])
    del c["compute.instances"]["data"][4]["shieldedInstanceConfig"]
    c["compute.instance_templates"] = ok([
        {"name": "tpl-secrets", "properties": {"tags": {"items": ["tpl-only-tag"]},
                                               "serviceAccounts": [{"email": f"ghost@{P}.iam.gserviceaccount.com"}],
                                               "metadata": md([("user-data", "#cloud-config\npassword: Ubuntu2024!\n"),
                                                               ("API_TOKEN", "abcdef123456"), ("ssh-keys", "x:y")])}},
        {"name": "tpl-empty"}])
    c["compute.disks"] = ok([
        disk("win-1", f"{IMG}/windows-cloud/global/images/windows-server-2012-r2-dc-v20240111"),
        disk("win-2", f"{IMG}/{P}/global/images/win-golden"),
        disk("lin-blk", f"{IMG}/centos-cloud/global/images/centos-7-v20240110", diskEncryptionKey={"rsaEncryptedKey": "x"}),
        disk("multi-nic", f"{IMG}/ubuntu-os-cloud/global/images/ubuntu-2004-focal-v20240110"),
        disk("spot-1", f"{IMG}/rhel-cloud/global/images/rhel-7-v20240110"),
        disk("vpc-only", f"{IMG}/suse-cloud/global/images/sles-12-sp5-v20240110"),
        disk("susp-1", f"{IMG}/cos-cloud/global/images/cos-stable-105-17412-1-75"),
        disk("stopped-x", f"{IMG}/bitnami-launchpad/global/images/bitnami-wordpress-6-4"),
        disk("gke-node-md", f"{IMG}/gke-node-images/global/images/gke-1301-cos-109"),
        disk("all-open", f"{IMG}/debian-cloud/global/images/debian-11-bullseye-v20240110", users=["all-open", "many-ports"]),
        disk("many-ports", "global/images/local-img"),
        {"name": "data-1", "zone": ZONE, "users": [f"{ZONE}/instances/win-1"]},
        {"name": "old-regional", "region": REGION, "sizeGb": "200"}])
    c["osconfig.patch_deployments"] = ok([{"name": f"projects/{P}/patchDeployments/once"}])
    c["osconfig.inventories"] = ok([{"name": f"projects/{N}/locations/europe-west1-b/instances/3001/inventory"},
                                    {"name": f"projects/{N}/locations/europe-west1-b/inventory"}])
    c["osconfig.vulns"] = ok([
        {"name": f"projects/{N}/locations/europe-west1-b/instances/3001/vulnerabilityReport", "vulnerabilities": [
            {"details": {"cve": "CVE-2024-1", "severity": "CRITICAL", "cvssV3": {"baseScore": 9.8}}},
            {"details": {"cve": "CVE-2024-2", "severity": "high", "cvssV3": {"baseScore": None}}},
            {"details": {"cve": "CVE-2024-3"}}, {"details": {"severity": "LOW"}}, {}]},
        {"name": f"projects/{N}/locations/europe-west1-b/instances/9999/vulnerabilityReport",
         "vulnerabilities": [{"details": {"cve": "CVE-2024-4", "severity": "HIGH", "cvssV3": {"baseScore": 7.5}}}]},
        {"name": f"projects/{N}/locations/europe-west1-b/vulnerabilityReport"}],
        failed_locations=[{"location": "europe-west4-a", "status": "denied", "http": 403, "error": "denied"}])
    c["containeranalysis.vulns"] = ok([
        {"resourceUri": f"https://europe-west1-docker.pkg.dev/{P}/images/api@sha256:1",
         "vulnerability": {"effectiveSeverity": "CRITICAL", "shortDescription": "CVE-2021-44228", "fixAvailable": True}},
        {"resourceUri": f"https://europe-west1-docker.pkg.dev/{P}/images/api@sha256:2",
         "vulnerability": {"severity": "HIGH"}, "noteName": "projects/goog-vulnz/notes/CVE-2022-22965"},
        {"vulnerability": {"effectiveSeverity": "LOW"}},
        {"resourceUri": f"https://europe-west1-docker.pkg.dev/{P}/images/web@sha256:3",
         "vulnerability": {"effectiveSeverity": "MEDIUM", "fixAvailable": True}}])

    # ---- Cloud Storage (PAP partout : contrainte non appliquée mais tous les buckets protégés)
    def bucket(name, **kw):
        b = {"name": name, "location": "EU", "iamConfiguration": {"publicAccessPrevention": "enforced"}}
        b.update(kw)
        return b
    bks = [bucket("lim-public-acl", iamConfiguration={"uniformBucketLevelAccess": {"enabled": False},
                                                       "publicAccessPrevention": "enforced"},
                  softDeletePolicy={"retentionDurationSeconds": "86400"}),
           bucket("lim-pap-public", iamConfiguration={"uniformBucketLevelAccess": {"enabled": True},
                                                      "publicAccessPrevention": "enforced"},
                  retentionPolicy={"retentionPeriod": "86400"}, versioning={"enabled": False}, softDeletePolicy={},
                  lifecycle={"rule": []}),
           bucket("lim-noconfig", softDeletePolicy={"retentionDurationSeconds": "0"}, labels={"tier": "temp"}),
           bucket(f"artifacts.{P}.appspot.com", versioning={"enabled": True}, logging={"logBucket": "x"},
                  encryption={"defaultKmsKeyName": KMS_KEY})]
    for k in [k for k in c if k.startswith(("storage.iam:", "storage.default_acl:"))]:
        del c[k]
    c["storage.buckets"] = ok(bks)
    c["storage.iam:lim-public-acl"] = ok({})
    c["storage.iam:lim-pap-public"] = ok({"bindings": [{"role": "roles/storage.objectViewer", "members": ["allUsers"]}]})
    c["storage.iam:lim-noconfig"] = denied()
    c[f"storage.iam:artifacts.{P}.appspot.com"] = ok({"bindings": []})
    c["storage.default_acl:lim-public-acl"] = ok({"items": [{"entity": "allUsers", "role": "READER"},
                                                            {"entity": "project-owners-123", "role": "OWNER"}]})
    c["storage.default_acl:lim-pap-public"] = ok({})

    # ---- Cloud SQL : versions EOL, défauts, SQL Server, réseaux autorisés larges
    c["sql.instances"] = ok([
        {"name": "pg13", "databaseVersion": "POSTGRES_13", "region": "europe-west1",
         "ipAddresses": [{"type": "PRIMARY", "ipAddress": "34.76.2.2"}, {"type": "OUTGOING", "ipAddress": "34.76.2.3"}],
         "settings": {"ipConfiguration": {"ipv4Enabled": True, "requireSsl": False, "authorizedNetworks": [
             {"value": "10.0.0.0/7"}, {"value": "::/0", "name": "v6"}, {"value": "203.0.113.7", "name": "hote"},
             {"value": "198.51.100.0/24", "name": "bureau"}]},
             "backupConfiguration": {"enabled": False},
             "passwordValidationPolicy": {"enablePasswordPolicy": False},
             "databaseFlags": [{"name": n, "value": v} for n, v in (
                 ("log_connections", "off"), ("log_min_messages", "debug1"), ("log_error_verbosity", "terse"),
                 ("log_min_duration_statement", "100"), ("log_disconnections", "on"),
                 ("cloudsql.iam_authentication", "off"))]}},
        {"name": "my57", "databaseVersion": "MYSQL_5_7", "region": "europe-west1",
         "settings": {"ipConfiguration": {"requireSsl": True}}},
        {"name": "my80", "databaseVersion": "MYSQL_8_0", "settings": {
            "databaseFlags": [{"name": "skip_show_database", "value": "off"}]}},
        {"name": "mssql", "databaseVersion": "SQLSERVER_2019_STANDARD", "settings": {
            "ipConfiguration": {"sslMode": "ALLOW_UNENCRYPTED_AND_ENCRYPTED", "requireSsl": True},
            "databaseFlags": [{"name": n, "value": v} for n, v in (
                ("external scripts enabled", "on"), ("user connections", "100"), ("user options", "32"),
                ("contained database authentication", "on"))]}},
        {"name": "pg13-replica", "databaseVersion": "POSTGRES_13", "instanceType": "READ_REPLICA_INSTANCE", "settings": {}},
    ])

    # ---- BigQuery
    c["bigquery.datasets"] = ok([{"datasetReference": {"datasetId": d}} for d in ("analytics", "raw", "ml")])
    c["bigquery.dataset:analytics"] = ok({"access": [{"role": "READER", "iamMember": "allUsers"},
                                                     {"role": "WRITER", "specialGroup": "allAuthenticatedUsers"},
                                                     {"role": "OWNER", "userByEmail": "alice@example.com"}]})
    c["bigquery.dataset:raw"] = denied()
    c["bigquery.dataset:ml"] = ok({"access": [{"role": "READER", "specialGroup": "projectReaders"}],
                                   "defaultEncryptionConfiguration": {}})
    c["bigquery.tables_scope"] = ok({"tables": 5, "read": 2, "datasets_unreadable": 1})
    c["bigquery.table:analytics.events"] = ok({"tableReference": {"tableId": "events"}})
    c["bigquery.table:ml.model"] = ok({"encryptionConfiguration": {"kmsKeyName": KMS_KEY}})
    c["bigquery.table:analytics.secret"] = denied()

    # ---- KMS / secrets
    kr1 = f"projects/{P}/locations/europe-west1/keyRings/shop"
    kr2 = f"projects/{P}/locations/europe-west4/keyRings/locked"
    for k in [k for k in c if k.startswith(("kms.", "secretmanager.iam:"))]:
        del c[k]
    c["kms.locations"] = ok([{"locationId": "europe-west1"}, {"locationId": "europe-west4"}, {"locationId": "us-central1"}])
    c["kms.keyrings"] = ok([{"name": kr1}, {"name": kr2}],
                           failed_locations=[{"location": "us-central1", "status": "denied", "http": 403, "error": "denied"}])
    c[f"kms.ring_iam:{kr1}"] = ok({"bindings": [{"role": "roles/cloudkms.viewer", "members": ["allAuthenticatedUsers"]}]})
    c[f"kms.ring_iam:{kr2}"] = denied()
    keys = [{"name": f"{kr1}/cryptoKeys/k-norot", "purpose": "ENCRYPT_DECRYPT", "primary": {"state": "ENABLED"}},
            {"name": f"{kr1}/cryptoKeys/k-long", "purpose": "ENCRYPT_DECRYPT", "primary": {"state": "ENABLED"},
             "rotationPeriod": "31536000.5s"},
            {"name": f"{kr1}/cryptoKeys/k-hsm", "purpose": "ENCRYPT_DECRYPT", "primary": {"state": "ENABLED"},
             "versionTemplate": {"protectionLevel": "HSM"}},
            {"name": f"{kr1}/cryptoKeys/k-sign", "purpose": "ASYMMETRIC_SIGN"}]
    c[f"kms.keys:{kr1}"] = ok(keys)
    c[f"kms.keys:{kr2}"] = denied()
    c[f"kms.key_iam:{kr1}/cryptoKeys/k-norot"] = ok({"bindings": [{"role": "roles/cloudkms.cryptoKeyEncrypterDecrypter",
                                                                   "members": ["allUsers"]}]})
    s1, s2, s3 = (f"projects/{N}/secrets/{n}" for n in ("public-secret", "norot", "unread"))
    c["secretmanager.secrets"] = ok([{"name": s1, "createTime": "2025-01-10T00:00:00Z"}, {"name": s2},
                                     {"name": s3, "rotation": {"nextRotationTime": "2027-01-01T00:00:00Z"}}])
    c[f"secretmanager.iam:{s1}"] = ok({"bindings": [{"role": "roles/secretmanager.secretAccessor", "members": ["allUsers"]}]})
    c[f"secretmanager.iam:{s2}"] = ok({})
    c[f"secretmanager.iam:{s3}"] = denied()

    # ---- journalisation
    c["logging.sinks"] = ok([
        c["logging.sinks"]["data"][0],
        {"name": "_Default", "disabled": True,
         "destination": f"logging.googleapis.com/projects/{P}/locations/global/buckets/_Default",
         "exclusions": [{"name": "no-audit", "filter": 'logName:"cloudaudit.googleapis.com%2Fdata_access"'},
                        {"name": "old", "filter": 'LOG_ID("cloudaudit.googleapis.com/policy")', "disabled": True},
                        {"name": "debug"}]},
        {"name": "full-but-disabled", "destination": "storage.googleapis.com/lim-pap-public", "disabled": True},
        {"name": "to-bq", "destination": f"bigquery.googleapis.com/projects/{P}/datasets/logs", "filter": "severity>=ERROR"},
        {"name": "to-ext-bucket", "destination": "storage.googleapis.com/bucket-in-other-project", "filter": "x"},
        {"name": "to-unlocked", "destination": "storage.googleapis.com/lim-pap-public", "filter": "y"},
        {"name": "to-noret", "destination": "storage.googleapis.com/lim-public-acl", "filter": "z" * 200},
        {"name": "to-lb-unlocked", "destination": f"logging.googleapis.com/projects/{P}/locations/eu/buckets/app-logs",
         "filter": "resource.type=gce_instance"},
        {"name": "to-lb-other", "destination": "logging.googleapis.com/projects/other/locations/global/buckets/central",
         "filter": "severity>=ERROR"},
        {"name": "to-pubsub", "destination": f"pubsub.googleapis.com/projects/{P}/topics/logs", "filter": "severity>=WARNING"}])
    c["logging.buckets"] = ok([{"name": f"projects/{P}/locations/global/buckets/_Default"},
                               {"name": f"projects/{P}/locations/eu/buckets/app-logs", "retentionDays": 60, "locked": False}])
    c[f"logging.sinks.organization:{ORG}"] = ok([
        {"name": "org-filtered", "destination": "storage.googleapis.com/org-audit", "filter": "severity>=ERROR",
         "includeChildren": True},
        {"name": "org-local", "destination": "storage.googleapis.com/org-local", "includeChildren": False}])
    c["logging.metrics"] = ok([{"name": n, "filter": f} for n, f in METRIC_FILTERS[:3]] +
                              [{"name": "VM-Changes", "filter": METRIC_FILTERS[8][1]}, {"name": "nofilter"}])
    c["monitoring.alert_policies"] = ok([
        {"name": f"projects/{P}/alertPolicies/1", "displayName": "owners", "notificationChannels": ["c1"],
         "conditions": [{"conditionThreshold": {"filter": 'metric.type="logging.googleapis.com/user/owner-changes"'}}]},
        {"name": f"projects/{P}/alertPolicies/2", "enabled": False,
         "conditions": [{"conditionThreshold": {"filter": 'metric.type="logging.googleapis.com/user/audit-config"'}}]},
        {"name": f"projects/{P}/alertPolicies/3", "displayName": "vm", "notificationChannels": [],
         "conditions": [{"conditionMatchedLog": {"filter": "x"}},
                        {"conditionThreshold": {"filter": "metric.type = 'logging.googleapis.com/user/vm-changes'"}}]}])

    # ---- GKE : endpoints publics variés, identifiants statiques, absence de WI, pools hétérogènes
    def cl(name, **kw):
        d = {"name": name, "location": "europe-west1-b", "endpoint": "35.240.1.1", "currentMasterVersion": "1.27.3-gke.100",
             "nodePools": [{"name": "p1", "version": "1.27.3-gke.100", "config": {"serviceAccount": "default",
                                                                               "oauthScopes": [CP]},
                            "management": {"autoUpgrade": True, "autoRepair": True}}]}
        d.update(kw)
        return d
    c["gke.clusters"] = ok([
        cl("pub-any", masterAuthorizedNetworksConfig={"enabled": True, "cidrBlocks": [{"cidrBlock": "0.0.0.0/0"},
                                                                                       {"cidrBlock": "10.0.0.0/8"}]},
           legacyAbac={"enabled": True}, masterAuth={"username": "admin", "password": "x"},
           releaseChannel={"channel": "UNSPECIFIED"}, shieldedNodes={"enabled": True},
           privateClusterConfig={"enablePrivateNodes": False},
           networkConfig={"datapathProvider": "LEGACY_DATAPATH"}, network="default", subnetwork="default",
           binaryAuthorization={"evaluationMode": "DISABLED"},
           securityPostureConfig={"mode": "DISABLED", "vulnerabilityMode": "VULNERABILITY_BASIC"}),
        cl("pub-gcp", controlPlaneEndpointsConfig={"ipEndpointsConfig": {
            "authorizedNetworksConfig": {"enabled": True, "gcpPublicCidrsAccessEnabled": True,
                                         "cidrBlocks": [{"cidrBlock": "203.0.113.0/24"}]}}},
           masterAuth={"clientCertificate": "LS0tLS1CRUdJTi"}, workloadIdentityConfig={"workloadPool": f"{P}.svc.id.goog"},
           nodePools=[{"name": "wi-ok", "config": {"workloadMetadataConfig": {"mode": "GKE_METADATA"},
                                                   "serviceAccount": GKE_SA, "imageType": "UBUNTU_CONTAINERD",
                                                   "shieldedInstanceConfig": {"enableSecureBoot": True}},
                       "networkConfig": {"enablePrivateNodes": True}},
                      {"name": "wi-missing", "config": {"workloadMetadataConfig": {"mode": "GCE_METADATA"},
                                                        "serviceAccount": CE_SA, "imageType": "cos"}},
                      {"name": "noconfig"}],
           shieldedNodes={"enabled": True}, releaseChannel={"channel": "STABLE"},
           binaryAuthorization={"enabled": False, "evaluationMode": "EVALUATION_MODE_UNSPECIFIED"},
           loggingConfig={"componentConfig": {"enableComponents": []}},
           securityPostureConfig={"vulnerabilityMode": "VULNERABILITY_MODE_UNSPECIFIED"}),
        cl("pub-restricted", masterAuthorizedNetworksConfig={"enabled": True, "cidrBlocks": [{"cidrBlock": "198.51.100.0/24"}]},
           shieldedNodes={"enabled": False},
           nodePools=[{"name": "np", "config": {"serviceAccount": "", "imageType": "WINDOWS_LTSC_CONTAINERD"},
                       "management": {"autoUpgrade": False, "autoRepair": False}}],
           addonsConfig={"kubernetesDashboard": {}}, enableKubernetesAlpha=True, loggingService="none",
           networkPolicy={"enabled": False}, databaseEncryption={"state": "DECRYPTED"},
           authenticatorGroupsConfig={"enabled": False}),
        cl("mon-off", monitoringService="none", loggingService="logging.googleapis.com/kubernetes",
           addonsConfig={"kubernetesDashboard": {"disabled": False}}, location="europe-west1", nodePools=[],
           releaseChannel={"channel": ""}, autopilot={"enabled": False}),
        cl("auto-pub", autopilot={"enabled": True}, nodePools=[{"name": "ap", "config": {"imageType": "UBUNTU"}}],
           masterAuthorizedNetworksConfig={"enabled": False}),
    ])

    # ---- serverless
    fn1 = f"projects/{P}/locations/europe-west1/functions/legacy-hook"
    fn2 = f"projects/{P}/locations/europe-west1/functions/gen2-default"
    run_fn2 = f"projects/{P}/locations/europe-west1/services/gen2-default"
    for k in [k for k in c if k.startswith(("functions.iam:", "run.iam:", "appengine.versions:"))]:
        del c[k]
    c["functions.list"] = ok([
        {"name": fn1, "environment": "GEN_1", "url": "https://europe-west1-demo.cloudfunctions.net/legacy-hook",
         "buildConfig": {"runtime": "nodejs16", "environmentVariables": {"NPM_TOKEN": "npm_abcdefghijklmnopqrstuvwxyz0123456789"}},
         "serviceConfig": {"ingressSettings": "ALLOW_INTERNAL_AND_GCLB",
                           "environmentVariables": {"DB_PASSWORD": "Sup3rS3cret!", "EMPTY": None, "PORT": 8080}}},
        {"name": fn2, "environment": "GEN_2", "buildConfig": {"runtime": "go121"},
         "serviceConfig": {"service": run_fn2, "serviceAccountEmail": CE_SA}},
        {"name": f"projects/{P}/locations/europe-west1/functions/bare"}])
    c[f"functions.iam:{fn1}"] = ok({"bindings": [{"role": "roles/cloudfunctions.invoker", "members": ["allUsers"]}]})
    c[f"functions.iam:{fn2}"] = denied()
    c[f"run.iam:{run_fn2}"] = ok({"bindings": [{"role": "roles/run.invoker", "members": ["allAuthenticatedUsers"]}]})
    s_open = f"projects/{P}/locations/europe-west1/services/open-svc"
    s_int = f"projects/{P}/locations/europe-west4/services/int-svc"
    s_unr = f"projects/{P}/locations/europe-west1/services/unread-svc"
    c["run.services"] = ok([
        {"name": run_fn2, "labels": {"goog-managed-by": "cloudfunctions"}},
        {"name": s_open, "invokerIamDisabled": True, "uri": "https://open-svc.a.run.app", "template": {"containers": [
            {"env": [{"name": "API_KEY", "value": "AIza" + "B" * 35}, {"name": "SHORT_PASS", "value": "Abc123"},
                     {"name": "FROM_SECRET", "valueSource": {"secretKeyRef": {"secret": "s"}}}, {"value": "x"}]},
            {"image": "sidecar"}]}},
        {"name": s_int, "ingress": "INGRESS_TRAFFIC_INTERNAL_ONLY", "template": {"serviceAccount": CE_SA}},
        {"name": s_unr, "template": {"serviceAccount": APP_SA}}],
        failed_locations=[{"location": "asia-east1", "status": "denied", "http": 403, "error": "denied"}])
    c[f"run.iam:{s_open}"] = ok({})
    c[f"run.iam:{s_int}"] = ok({"bindings": [{"role": "roles/run.invoker", "members": ["allUsers"]}]})
    c[f"run.iam:{s_unr}"] = denied()
    c["appengine.firewall"] = ok([{"priority": 1000, "action": "ALLOW", "sourceRange": "0.0.0.0/0", "description": "open"},
                                  {"priority": "2147483647", "action": "DENY", "sourceRange": "*"}])
    c["appengine.services"] = ok([{"id": "default"}, {"id": "worker"}, {"id": "broken"}])
    c["appengine.versions:default"] = ok([{"id": "v1", "servingStatus": "SERVING", "runtime": "python27",
                                           "handlers": [{"urlRegex": "/admin/.*", "securityLevel": "SECURE_ALWAYS"},
                                                        {"urlRegex": "/.*"}, {"securityLevel": "SECURE_NEVER"}],
                                           "envVariables": {"SECRET_TOKEN": "tok_abcdef123456"}}])
    c["appengine.versions:worker"] = ok([{"id": "w1", "servingStatus": "SERVING", "env": "standard", "runtime": "php81",
                                          "handlers": []}, {"id": "w0", "servingStatus": "STOPPED", "runtime": "php55"}])
    c["appengine.versions:broken"] = denied()
    c["cloudbuild.default_sa"] = denied()
    c["cloudbuild.triggers"] = ok([
        {"id": "t-noname", "github": {"owner": "example", "name": "shop", "pullRequest": {"branch": "^main$"}},
         "substitutions": {"_TOKEN": "glpat-" "AbCdEfGhIjKlMnOpQrSt12", "_DB_PASS": "Passw0rd!x", "_REGION": "eu"},
         "build": {"steps": [{"name": "bash", "env": ["AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEY",
                                                      "PLAIN=hello", "NOEQUALS"],
                              "args": ["-c", "sshpass -p Hunter22 ssh host"],
                              "script": "export GITHUB_TOKEN=ghp_" "abcdefghijklmnopqrstuvwxyz0123456789"},
                             {"name": "noargs"}]}},
        {"name": "privileged", "serviceAccount": f"projects/{P}/serviceAccounts/{APP_SA}", "disabled": True,
         "bitbucketServerTriggerConfig": {"pullRequest": {"branch": ".*"}}},
        {"name": "gitlab-pr", "repositoryEventConfig": {"pullRequest": {"branch": "dev", "commentControl": "COMMENTS_DISABLED"}}}])
    repo1 = f"projects/{P}/locations/europe-west1/repositories/images"
    repo2 = f"projects/{P}/locations/europe-west1/repositories/npm"
    repo3 = f"projects/{P}/locations/us/repositories/legacy"
    for k in [k for k in c if k.startswith("artifactregistry.iam:")]:
        del c[k]
    c["artifactregistry.repos"] = ok([{"name": repo1, "format": "DOCKER"}, {"name": repo2, "format": "NPM"},
                                      {"name": repo3, "format": "DOCKER",
                                       "vulnerabilityScanningConfig": {"enablementState": "SCANNING_DISABLED"}}])
    c[f"artifactregistry.iam:{repo1}"] = ok({"bindings": [{"role": "roles/artifactregistry.reader", "members": ["allUsers"]}]})
    c[f"artifactregistry.iam:{repo2}"] = denied()
    c[f"artifactregistry.iam:{repo3}"] = ok({})
    t1, t2 = f"projects/{P}/topics/public", f"projects/{P}/topics/unread"
    sp1, sp2 = f"projects/{P}/subscriptions/push-noauth", f"projects/{P}/subscriptions/push-oidc"
    for k in [k for k in c if k.startswith("pubsub.iam:")]:
        del c[k]
    c["pubsub.topics"] = ok([{"name": t1}, {"name": t2}])
    c["pubsub.subscriptions"] = ok([{"name": sp1, "pushConfig": {"pushEndpoint": "https://hook.partner.io/x"}},
                                    {"name": sp2, "pushConfig": {"pushEndpoint": "https://hook.example.com/y",
                                                                 "oidcToken": {"serviceAccountEmail": APP_SA}}}])
    c[f"pubsub.iam:{t1}"] = ok({"bindings": [{"role": "roles/pubsub.publisher", "members": ["allUsers"]}]})
    c[f"pubsub.iam:{t2}"] = denied()
    c[f"pubsub.iam:{sp1}"] = ok({"bindings": [{"role": "roles/pubsub.subscriber", "members": ["allAuthenticatedUsers"]}]})
    c[f"pubsub.iam:{sp2}"] = ok({})
    c["dataproc.clusters"] = ok([
        {"clusterName": "public-etl", "labels": {"goog-dataproc-location": "europe-west1"}, "config": {"gceClusterConfig": {}}},
        {"clusterName": "explicit-default", "config": {"gceClusterConfig": {"internalIpOnly": True, "serviceAccount": CE_SA},
                                                       "encryptionConfig": {}}},
        {"clusterName": "noconfig"}])
    c["notebooks.instances"] = ok([
        {"name": f"projects/{P}/locations/europe-west1-b/instances/nb-public", "state": "ACTIVE",
         "gceSetup": {"metadata": {"notebook-disable-root": "TRUE", "notebook-disable-terminal": "false"}}},
        {"name": f"projects/{P}/locations/europe-west1-b/instances/nb-root", "gceSetup": {
            "disablePublicIp": True, "serviceAccounts": [{"email": NB_SA}],
            "metadata": {"notebook-disable-downloads": "True", "notebook-upgrade-schedule": "0 1 * * *"}}},
        {"name": f"projects/{P}/locations/europe-west1-b/instances/nb-nosetup"}])
    c["apikeys.keys"] = ok([
        {"name": f"projects/{N}/locations/global/keys/k-open", "uid": "aaaa-bbbb-cccc-dddd-eeee", "createTime": "2024-01-01"},
        {"name": f"projects/{N}/locations/global/keys/k-gem", "displayName": "Gemini", "createTime": "invalid",
         "restrictions": {"serverKeyRestrictions": {"allowedIps": ["198.51.100.1"]},
                          "apiTargets": [{"service": "generativelanguage.googleapis.com"}, {"service": "x.googleapis.com"}]}},
        {"name": f"projects/{N}/locations/global/keys/k-ios", "createTime": "2026-11-25T00:00:00Z",
         "restrictions": {"iosKeyRestrictions": {"allowedBundleIds": ["com.example.app"]}, "apiTargets": []}},
        {"name": f"projects/{N}/locations/global/keys/k-android",
         "restrictions": {"androidKeyRestrictions": {"allowedApplications": [{"packageName": "com.x"}]},
                          "apiTargets": [{"service": "maps-backend.googleapis.com"}]}}])
    return raw


# ===================================================================== base « hors organisation »
def build_horsorg() -> dict:
    """Projet sans organisation : pas d'ancêtres, de contraintes ni de n° de projet en méta."""
    raw = copy.deepcopy(build_conforme())
    raw["meta"] = {k: v for k, v in raw["meta"].items() if k != "project_number"}
    raw["meta"]["project_name"] = "Demo Shop (hors organisation)"
    c = raw["calls"]
    for k in [k for k in c if k.startswith(("orgpolicy:", "crm.iam.folder:", "crm.iam.org:", "logging.sinks.folder:",
                                            "logging.sinks.organization:", "acm.", "crm.org", "bigquery.table:"))]:
        del c[k]
    c["crm.project"] = ok({"projectId": P, "projectNumber": N, "name": "Demo Shop", "lifecycleState": "ACTIVE"})
    c["crm.ancestry"] = ok({"ancestor": [{"resourceId": {"type": "project", "id": P}}]})
    c["crm.iam"] = ok({"bindings": [
        {"role": "roles/owner", "members": ["user:founder@gmail.com", "user:cto@startup.io"]},
        {"role": "roles/editor", "members": ["user:dev@startup.io", "group:team@startup.io"]},
        {"role": "roles/logging.logWriter", "members": [f"serviceAccount:{APP_SA}"]}]})
    c["contacts.computed"] = denied()
    c["contacts.project"] = ok([{"name": f"projects/{N}/contacts/1", "email": "founder@gmail.com",
                                 "notificationCategorySubscriptions": ["SECURITY", "TECHNICAL", "LEGAL", "SUSPENSION"]}])
    c["accessapproval.settings"] = ok({"enrolledServices": [{"cloudProduct": "all"}]})
    c["cloudidentity.members:team@startup.io"] = ok([{"preferredMemberKey": {"id": "intern@gmail.com"}, "type": "USER"}])
    c["compute.instances"] = ok([inst("lone-vm", "4001", nics=[nic("prod-vpc", nat="34.99.0.1")], tags=["web"])])
    del c["compute.eff_fw_scope"]
    c["compute.firewalls"]["data"].append(fwr("ghost-net-rule", "ghost-vpc", allowed=[tcp("80")]))
    c["gke.clusters"] = ok([])
    c["bigquery.tables_scope"] = ok({"tables": 0, "read": 0, "datasets_unreadable": 0})
    c["pubsub.topics"] = ok([])
    c["pubsub.subscriptions"] = ok([])
    for k in ("policyanalyzer.serviceAccountKeyLastAuthentication", "policyanalyzer.serviceAccountLastAuthentication"):
        c[k] = off("policyanalyzer.googleapis.com")
    c["dns.policies"] = off("dns.googleapis.com")
    c["monitoring.alert_policies"] = off("monitoring.googleapis.com")
    c["storage.buckets"]["data"] = [dict(b, logging={}) for b in c["storage.buckets"]["data"]]
    return raw


# ===================================================================== base « unicode »
def build_unicode() -> dict:
    """Base conforme + valeurs non ASCII réalistes (espaces insécables copiées-collées, accents, emoji) : sémantique
    Unicode de \\s, \\w, \\b et des longueurs en caractères (Python) à reproduire en Go. Pas de mutations : un
    écart n'y fait échouer que quelques cas."""
    raw = copy.deepcopy(build_conforme())
    raw["meta"]["project_name"] = "Démo « Unicode »"
    c = raw["calls"]
    app = c["compute.instances"]["data"][0]
    app["metadata"]["items"] += [{"key": k, "value": v} for k, v in (
        ("deploy-note", "TOKEN:\u00a0Xy7Secret99"),
        ("deploy-note-2", "PASSWORD\u202f=\u202fS3cr3t-Value"),
        ("maps-api-key", "AIza" + "C" * 35 + "\u00e9"),
        ("ssl-config", "PRIVATE_KEY_FILE=/etc/ssl/privée/clé.pem\nCLIENT_SECRET_PATH=données/secret.json"),
        ("db-config", "DB_PASSWORD=Pässwörd2024"),
        ("note", "token=\U0001f511Secret99!"),
        ("run-cmd", "sshpass -p\u00a0Hidden99 ssh h"))]
    c["asset.resources"]["data"].append(
        {"name": f"//compute.googleapis.com/projects/{P}/zones/z/instances/srv-2", "assetType": "compute.googleapis.com/Instance",
         "displayName": "Serveur test\u00a0n°2", "labels": {"owner": "équipe-recette", "app": "boutique"}})
    c["contacts.computed"]["data"].append({"name": f"projects/{N}/contacts/12", "email": "élodie.martin@example.com",
                                           "notificationCategorySubscriptions": ["SECURITY"]})
    return raw


BASES = {"conforme": build_conforme, "limites": build_limites, "horsorg": build_horsorg, "unicode": build_unicode}
NO_MUTATIONS = {"unicode"}

# mutations multiples ciblées : (nom, base, mutations, secrets, domaines)
ORG_KEYS = [f"orgpolicy:{k}" for k, _ in BASELINE]
INVENTORY_KEYS = ["asset.resources", "compute.instances", "compute.disks", "storage.buckets", "sql.instances",
                  "gke.clusters", "functions.list", "run.services", "pubsub.topics", "compute.images",
                  "compute.snapshots", "secretmanager.secrets"]
TARGETED = [
    ("conforme:multi:orgpolicies-illisibles", "conforme", [[k, "denied"] for k in ORG_KEYS], False, ["example.com"]),
    ("conforme:multi:orgpolicies-api-off", "conforme", [[k, "api_off"] for k in ORG_KEYS], False, ["example.com"]),
    ("limites:multi:orgpolicies-illisibles", "limites",
     [[k, "notfound"] for k in ORG_KEYS if k != "orgpolicy:compute.disableNestedVirtualization"], False, ["example.com"]),
    ("conforme:multi:inventaire-illisible", "conforme", [[k, "denied"] for k in INVENTORY_KEYS], False, ["example.com"]),
    ("conforme:multi:pubsub-vide", "conforme", [["pubsub.topics", "empty"], ["pubsub.subscriptions", "empty"]],
     False, ["example.com"]),
    ("conforme:multi:serverless-illisible", "conforme", [["functions.list", "denied"], ["run.services", "denied"]],
     False, ["example.com"]),
    ("conforme:multi:serverless-api-off", "conforme",
     [["functions.list", "api_off"], ["run.services", "api_off"], ["appengine.app", "notfound"]], False, ["example.com"]),
    ("conforme:multi:contacts-hierarchie", "conforme",
     [["contacts.computed", "denied"], ["crm.ancestry", "denied"], ["contacts.project", "empty"]], False, ["example.com"]),
    ("conforme:multi:heritage-illisible", "conforme",
     [[f"crm.iam.folder:{FOLDER}", "denied"], [f"crm.iam.org:{ORG}", "denied"],
      [f"logging.sinks.folder:{FOLDER}", "denied"], [f"logging.sinks.organization:{ORG}", "denied"]], False, ["example.com"]),
    ("limites:multi:heritage-illisible", "limites",
     [[f"crm.iam.folder:{FOLDER}", "denied"], [f"crm.iam.org:{ORG}", "notfound"],
      [f"logging.sinks.organization:{ORG}", "denied"], ["crm.org", "denied"]], False, []),
    ("limites:multi:pare-feu-effectif-illisible", "limites",
     [[f"compute.eff_fw:europe-west1-b/{n}", "denied"] for n in ("win-1/nic0", "lin-blk/nic0", "multi-nic/nic1",
                                                                 "all-open/nic0", "many-ports/nic0")] +
     [["compute.eff_fw_scope", "denied"]], False, ["example.com"]),
    ("limites:multi:iam-sa-illisible", "limites",
     [[f"iam.sa_iam:{e}", "denied"] for e in (APP_SA, CI_SA, OLD_SA, BUILD_SA)] +
     [[f"iam.sa_keys:{e}", "denied"] for e in (APP_SA, CI_SA, OLD_SA, BUILD_SA)], False, ["example.com"]),
    ("limites:multi:roles-illisibles", "limites",
     [[k, "denied"] for k in ["iam.custom_roles"] + [f"iam.role:{r}" for r in list(ROLES) +
                                                     ["roles/iam.serviceAccountKeyAdmin", "roles/iam.workloadIdentityUser"]]],
     False, ["example.com"]),
    ("limites:multi:groupes-illisibles", "limites",
     [[k, "denied"] for k in ("cloudidentity.members:gcp-admins@example.com", "cloudidentity.members:sa-admins@example.com",
                              "cloudidentity.members:all-staff@example.com", "cloudidentity.members:devs@example.com",
                              "cloudidentity.members:sre@example.com")], False, ["example.com"]),
    ("limites:multi:ressources-illisibles", "limites",
     [[f"storage.iam:{b}", "denied"] for b in ("lim-public-acl", "lim-pap-public", f"artifacts.{P}.appspot.com")] +
     [[f"kms.keys:projects/{P}/locations/europe-west1/keyRings/shop", "denied"]] +
     [[f"bigquery.dataset:{d}", "denied"] for d in ("analytics", "ml")] +
     [["bigquery.table:analytics.events", "denied"], ["bigquery.table:ml.model", "denied"]] +
     [[f"functions.iam:projects/{P}/locations/europe-west1/functions/legacy-hook", "denied"],
      [f"run.iam:projects/{P}/locations/europe-west1/services/open-svc", "denied"],
      [f"run.iam:projects/{P}/locations/europe-west4/services/int-svc", "denied"]] +
     [[f"compute.image_iam:{i}", "denied"] for i in ("img-public", "img-private")], False, ["example.com"]),
    ("horsorg:multi:sans-projet", "horsorg", [["crm.project", "denied"], ["serviceusage.enabled", "denied"]],
     True, []),
]

# corrections 2.3.2 : collectes minimales partagées avec tests/test_engine.py (tests/cases_232.py)
sys.path.insert(0, os.path.join(PYSRC, "tests"))
import cases_232  # noqa: E402

for _n in cases_232.CASES:
    BASES[f"fix-{_n}"] = (lambda n=_n: cases_232.build(n))
    NO_MUTATIONS.add(f"fix-{_n}")
TARGETED += [(f"fix-{n}:domaines", f"fix-{n}", [], False, d) for n, d in cases_232.DOMAINS.items()]

# accès aux comptes de service (gcpaudit 2.6, sareach.py) : collecte partagée avec tests/test_engine.py
import cases_sareach  # noqa: E402

BASES["sareach"] = cases_sareach.build
BASES.update(cases_sareach.VARIANTS)  # branches complémentaires, sans mutations (mêmes chemins que sareach)
NO_MUTATIONS |= {"sareach-b", "sareach-sans-numero", "sareach-cond"}
_SAR = cases_sareach.build()["calls"]
TARGETED += [
    ("sareach:multi:cloud-asset-illisible", "sareach", [[k, "denied"] for k in _SAR if k.startswith("asset.sa_iam")],
     False, ["example.com"]),
    ("sareach:multi:sa-etrangers-illisibles", "sareach",
     [[k, "denied"] for k in _SAR if k.startswith("iam.ext_sa_iam:")], False, ["example.com"]),
    ("sareach:multi:contraintes-illisibles", "sareach", [[k, "denied"] for k in _SAR if k.startswith("orgpolicy:")],
     False, ["example.com"]),
    ("sareach:multi:politiques-sa-illisibles", "sareach",
     [[k, "denied"] for k in _SAR if k.startswith(("iam.sa_iam:", "iam.ext_sa_iam:"))], False, ["example.com"]),
    ("sareach:multi:charges-illisibles", "sareach",
     [[k, "denied"] for k in ("compute.instances", "gke.clusters", "run.services", "functions.list",
                              "dataproc.clusters", "cloudbuild.triggers", "appengine.app") if k in _SAR],
     False, ["example.com"]),
    ("sareach:multi:charges-absentes", "sareach",
     [[k, "api_off"] for k in ("compute.instances", "gke.clusters", "run.services", "functions.list",
                               "dataproc.clusters", "cloudbuild.triggers", "appengine.app", "cloudbuild.default_sa",
                               "serviceusage.enabled") if k in _SAR], False, ["example.com"]),
    ("sareach:multi:definitions-illisibles", "sareach",
     [[k, "denied"] for k in _SAR if k.startswith(("iam.role:", "iam.custom_roles"))], False, ["example.com"]),
    ("sareach:multi:heritage-illisible", "sareach",
     [[k, "denied"] for k in _SAR if k.startswith(("crm.iam.folder:", "crm.iam.org:"))], False, ["example.com"]),
]


# fonction des comptes de service (gcpaudit 2.7, profiles.py) : collecte partagée avec tests/test_profiles.py
import cases_profiles as cpr  # noqa: E402

BASES["profiles"] = cpr.build
BASES.update(cpr.VARIANTS)  # mêmes chemins que profiles : sans mutations
NO_MUTATIONS |= set(cpr.VARIANTS)
# domaine déduit du nom des comptes Terraform (gcpaudit 2.8.1) : fondations de référence de Google, sans mutations
import cases_domains as cdo  # noqa: E402

_DOM = {f"profiles-{k}": f for k, f in cdo.VARIANTS.items()}
BASES.update(_DOM)
NO_MUTATIONS |= set(_DOM)
_PRO = cpr.build()["calls"]
TARGETED += [
    ("profiles:multi:politiques-sa-illisibles", "profiles",
     [[k, "denied"] for k in _PRO if k.startswith(("iam.sa_iam:", "iam.ext_sa_iam:"))], False, ["example.com"]),
    ("profiles:multi:cloud-asset-illisible", "profiles",
     [[k, "denied"] for k in _PRO if k.startswith("asset.sa_iam")], False, ["example.com"]),
    ("profiles:multi:definitions-illisibles", "profiles",
     [[k, "denied"] for k in _PRO if k.startswith(("iam.role:", "iam.custom_roles"))], False, ["example.com"]),
    ("profiles:multi:charges-absentes", "profiles",
     [[k, "api_off"] for k in ("compute.instances", "gke.clusters", "run.services", "functions.list",
                               "dataproc.clusters", "cloudbuild.triggers", "appengine.app") if k in _PRO],
     False, ["example.com"]),
    ("profiles:multi:heritage-illisible", "profiles",
     [[k, "denied"] for k in _PRO if k.startswith(("crm.iam.folder:", "crm.iam.org:"))], False, ["example.com"]),
]
# déclarations de la fiche de mission (identity_profiles) : celles des tests, puis tous les profils, motifs et
# restrictions (roles, projects, act_as, access), adresses avec préfixe, casse et espaces
DECLARED_MORE = {
    f"serviceAccount:{cpr.BUILD.upper()}": {"profile": "personnalise", "why": "pipeline de l'interface",
                                             "roles": ["roles/run.*", "roles/iam.serviceAccountUser"],
                                             "act_as": [cpr.RUNTIME]},
    cpr.DEPLOY: {"profile": "cicd-app", "why": "pipeline de livraison", "projects": ["app-*"],
                 "access": ["group:devops@example.com"]},
    cpr.MED: {"profile": "inventaire-securite", "why": "outil d'inventaire"},
    cpr.LOW: {"profile": "break-glass", "why": "compte d'urgence", "_indices": "proposition"},
    cpr.CONFLICT: {"profile": "cicd-app", "why": "runner CI", "access": ["VM *"]},
    cpr.RUNTIME: {"profile": "runtime", "why": "API", "act_as": [cpr.UI_RT]},
    f"  {cpr.TFPROJ}  ": {"profile": "iac-projet", "why": "  Terraform du projet  ", "projects": ["other-project"]},
    cpr.TF: {"profile": "iac-fondation", "why": "amorçage", "access": [cpr.WIF_INFRA, "user:*"]},
}
PROFILED = [  # (nom, base, mutations, déclarations)
    ("profiles:declarees", "profiles", [], cpr.DECLARED),
    ("profiles:declarees-toutes", "profiles", [], DECLARED_MORE),
    ("profiles-access:declarees", "profiles-access", [], cpr.DECLARED),
    ("profiles-access:declarees-toutes", "profiles-access", [], DECLARED_MORE),
    ("profiles-approval:declarees-toutes", "profiles-approval", [], DECLARED_MORE),
    ("profiles:declarees:charges-illisibles", "profiles",
     [[k, "denied"] for k in ("compute.instances", "run.services", "cloudbuild.triggers") if k in _PRO],
     cpr.DECLARED),
    ("profiles:declarees:politiques-sa-illisibles", "profiles",
     [[k, "denied"] for k in _PRO if k.startswith(("iam.sa_iam:", "iam.ext_sa_iam:"))], DECLARED_MORE),
    ("sareach:declarees", "sareach", [], {"*": {"profile": "break-glass", "why": "tous les comptes"}}),
    ("conforme:declarees", "conforme", [], DECLARED_MORE),
    ("profiles-entities:declarees", "profiles-entities", [], cpr.DECLARED_ENTITIES),
]
# environnement des projets déclaré dans la fiche de mission (environments) : production déclarée sur un projet de
# recette, recette déclarée sur un projet de production, valeur non reconnue, autre projet seulement
ENVIRONED = [  # (nom, base, environnements)
    ("profiles-perimeter-uat:environnement-prod", "profiles-perimeter-uat", {cpr.P: " Production "}),
    ("profiles-entities:environnement-recette", "profiles-entities", {cpr.P: "recette"}),
    ("profiles-entities:environnement-inconnu", "profiles-entities", {cpr.P: "xyz"}),
    ("profiles-entities:environnement-autre-projet", "profiles-entities", {"other-project": "dev"}),
]


def cases():
    bases = {b: f() for b, f in BASES.items()}
    out = [{"name": b, "base": b, "muts": [], "show": False, "domains": ["example.com"]} for b in bases]
    for b in bases:
        out.append({"name": f"{b}-secrets", "base": b, "muts": [], "show": True, "domains": ["example.com"]})
        if b in NO_MUTATIONS:
            continue
        out.append({"name": f"{b}-sans-domaine", "base": b, "muts": [], "show": False, "domains": []})
        out.append({"name": f"{b}-domaines", "base": b, "muts": [], "show": False,
                    "domains": ["@Partner.io", "startup.io", "", "googlemail.com"]})
    for b, raw in bases.items():
        if b in NO_MUTATIONS:
            continue
        for key in raw["calls"]:
            st = raw["calls"][key].get("status")
            for kind in KINDS:
                if kind == st or (kind == "empty" and st != "ok"):
                    continue
                out.append({"name": f"{b}:{kind}:{key}", "base": b, "muts": [[key, kind]], "show": False,
                            "domains": ["example.com"]})
    for name, b, muts, show, domains in TARGETED:
        out.append({"name": name, "base": b, "muts": muts, "show": show, "domains": domains})
    for name, b, muts, decl in PROFILED:
        out.append({"name": name, "base": b, "muts": muts, "show": False, "domains": ["example.com"],
                    "profiles": decl})
    for name, b, envs in ENVIRONED:
        out.append({"name": name, "base": b, "muts": [], "show": False, "domains": ["example.com"],
                    "environments": envs})
    return bases, out


def expected_only(path):
    bases, cs = cases()
    res = {c["name"]: outcome(mutate(bases[c["base"]], c["muts"]), c["show"], c["domains"], c.get("profiles"),
                              c.get("environments"))
           for c in cs}
    with open(path, "w", encoding="utf-8") as f:
        json.dump(res, f, ensure_ascii=False)


def gen():
    bases, cs = cases()
    names = [c["name"] for c in cs]
    assert len(names) == len(set(names)), "noms de cas dupliqués"
    with open(os.path.join(TESTDATA, "parity.json"), encoding="utf-8") as f:
        taken = {c["name"] for c in json.load(f)["cases"]}
    assert not taken & set(names), f"noms déjà utilisés dans parity.json : {sorted(taken & set(names))[:5]}"
    runs = []
    with tempfile.TemporaryDirectory() as tmp:
        for seed in ("0", "1", "2"):
            p = os.path.join(tmp, f"exp{seed}.json")
            subprocess.run([sys.executable, __file__, "--expected-only", p], check=True,
                           env={**os.environ, "PYTHONHASHSEED": seed})
            with open(p, encoding="utf-8") as f:
                runs.append(json.load(f))
    exp0 = runs[0]
    bugs = [(n, cid, o) for n, e in exp0.items() for cid, o in e.items() if o.get("status") == "bug"]
    if bugs:
        for n, cid, _ in bugs[:20]:
            print(f"BUG moteur Python : cas {n}, contrôle {cid}", file=sys.stderr)
        sys.exit(f"{len(bugs)} statut(s) « bug » : données invalides ou défaut Python")
    unstable = 0
    for name in exp0:
        for cid, o in exp0[name].items():
            if any(r[name].get(cid) != o for r in runs[1:]):
                o["unstable"] = True
                unstable += 1
    out_cases = []
    for c in cs:
        e = exp0[c["name"]]
        if c["name"] == c["base"]:
            c["expected"] = e
        else:
            ref = exp0[c["base"]]
            c["diff"] = {k: v for k, v in e.items() if ref.get(k) != v}
            c["diff_from"] = c["base"]
            missing = [k for k in ref if k not in e]
            if missing:
                c["absent"] = missing
        out_cases.append(c)
    for b, raw in bases.items():
        with open(os.path.join(TESTDATA, f"raw_{b}.json"), "w", encoding="utf-8") as f:
            json.dump(raw, f, ensure_ascii=False, indent=1)
    path = os.path.join(TESTDATA, "parity_extra.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump({"cases": out_cases}, f, ensure_ascii=False)
    changed = sum(1 for c in out_cases if c.get("diff") or c.get("absent"))
    print(f"parité complémentaire : {len(out_cases)} cas ({len(bases)} bases, {changed} cas divergeant de leur base), "
          f"{unstable} résultat(s) instable(s), {os.path.getsize(path) / 1e6:.1f} Mo")


# ===================================================================== couverture (coverage.py)
COV_FILES = ("checks/*.py", "model.py", "fweff.py", "secrets.py", "privesc.py", "sareach.py", "profiles.py")


def replay(files):
    """Rejoue les cas des fichiers testdata (exécuté sous coverage)."""
    from gcpaudit.model import run_checks
    raws = {}
    bugs = 0
    for fn in files:
        with open(os.path.join(TESTDATA, fn), encoding="utf-8") as f:
            cs = json.load(f)["cases"]
        for c in cs:
            if c["base"] not in raws:
                with open(os.path.join(TESTDATA, f"raw_{c['base']}.json"), encoding="utf-8") as f:
                    raws[c["base"]] = json.load(f)
            _, _, cov = run_checks(mutate(raws[c["base"]], c["muts"]), show_secrets=c["show"], domains=c["domains"],
                                   profiles=c.get("profiles"), environments=c.get("environments"))
            bugs += sum(1 for x in cov if x["status"] == "bug")
    if bugs:
        sys.exit(f"{bugs} statut(s) « bug »")


def coverage_report():
    inc = ",".join(os.path.join(PYSRC, "gcpaudit", x) for x in COV_FILES)
    totals = {}
    with tempfile.TemporaryDirectory() as tmp:
        for label, files in (("avant", ["parity.json"]), ("après", ["parity.json", "parity_extra.json"])):
            data, js = os.path.join(tmp, f"cov.{label}"), os.path.join(tmp, f"cov.{label}.json")
            subprocess.run([sys.executable, "-m", "coverage", "run", "--branch", f"--data-file={data}", f"--include={inc}",
                            __file__, "--replay", *files], check=True, cwd=PYSRC)
            subprocess.run([sys.executable, "-m", "coverage", "json", f"--data-file={data}", "-o", js, "-q"],
                           check=True, cwd=PYSRC)
            with open(js, encoding="utf-8") as f:
                totals[label] = json.load(f)
    print(f"{'fichier':32} {'branches avant':>16} {'branches après':>16} {'lignes avant':>14} {'lignes après':>14}")

    def fmt(s, a, b):
        return f"{s[a]}/{s[b]} ({100 * s[a] / s[b]:.1f} %)" if s[b] else "-"
    for fn in sorted(totals["après"]["files"]):
        sa, sp = totals["avant"]["files"][fn]["summary"], totals["après"]["files"][fn]["summary"]
        print(f"{fn:32} {fmt(sa, 'covered_branches', 'num_branches'):>16} "
              f"{fmt(sp, 'covered_branches', 'num_branches'):>16} {fmt(sa, 'covered_lines', 'num_statements'):>14} "
              f"{fmt(sp, 'covered_lines', 'num_statements'):>14}")
    ta, tp = totals["avant"]["totals"], totals["après"]["totals"]
    print(f"{'TOTAL':32} {fmt(ta, 'covered_branches', 'num_branches'):>16} {fmt(tp, 'covered_branches', 'num_branches'):>16} "
          f"{fmt(ta, 'covered_lines', 'num_statements'):>14} {fmt(tp, 'covered_lines', 'num_statements'):>14}")
    print("\nNon couvert après :")
    for fn, v in sorted(totals["après"]["files"].items()):
        if v["missing_lines"] or v["missing_branches"]:
            print(f"  {fn} : lignes {v['missing_lines']} ; branches {v['missing_branches']}")


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--expected-only":
        expected_only(sys.argv[2])
    elif len(sys.argv) >= 3 and sys.argv[1] == "--replay":
        replay(sys.argv[2:])
    else:
        gen()
        if "--coverage" in sys.argv[1:]:
            coverage_report()
