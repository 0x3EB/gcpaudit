#!/usr/bin/env python3
"""Cas de parité complémentaires du paquet iam (branches non exercées par testdata/parity.json).

Chaque cas part d'une collecte de référence (testdata/raw_<base>.json), remplace/supprime des clés de
« calls » et de « meta », puis enregistre le résultat du moteur Python (référence) pour les contrôles de
gcpaudit/checks/iam.py. Le test Go (extra_test.go) rejoue les mêmes cas.

Usage (depuis gcpaudit/go) : python3 internal/checks/iam/testdata/gen_extra.py
"""
from __future__ import annotations

import copy
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
GO = os.path.abspath(os.path.join(HERE, "..", "..", "..", ".."))
sys.path.insert(0, os.path.dirname(GO))

from gcpaudit import checks  # noqa: E402,F401
from gcpaudit.model import CHECKS, run_checks  # noqa: E402

IDS = {c.id for c in CHECKS if c.fn.__module__ == "gcpaudit.checks.iam"}
BASES = {b: json.load(open(os.path.join(GO, "testdata", f"raw_{b}.json"), encoding="utf-8")) for b in ("prod", "dev")}
P, N = "demo-shop-prod", "123456789012"
CE_SA = f"{N}-compute@developer.gserviceaccount.com"


def ok(data, **kw):
    return {"status": "ok", "data": data, **kw}


def denied():
    return {"status": "denied", "http": 403, "error": "refusé (test)"}


def prod_iam():
    return copy.deepcopy(BASES["prod"]["calls"]["crm.iam"])


def with_bindings(extra, base=None):
    r = base or prod_iam()
    r["data"]["bindings"] = r["data"]["bindings"] + extra
    return r


CASES = []


def case(name, set_=None, delete=(), meta=None, meta_del=(), domains=("example.com",), base="prod", show=False):
    CASES.append({"name": name, "base": base, "set": set_ or {}, "del": list(delete), "meta": meta or {},
                  "meta_del": list(meta_del), "domains": list(domains), "show": show})


# ------------------------------------------------------------------ GOV-001 / GOV-003 / GOV-004 / GOV-005
case("contacts-all", {"contacts.computed": ok([{"name": "organizations/1/contacts/2", "email": "secops@example.com",
                                                "notificationCategorySubscriptions": ["ALL"]}])})
case("contacts-complet", {"contacts.computed": ok([
    {"name": "projects/p/contacts/1", "email": "a@example.com", "notificationCategorySubscriptions": ["SECURITY", "LEGAL"]},
    {"email": "b@example.com", "notificationCategorySubscriptions": ["TECHNICAL", "SUSPENSION", "BILLING"]}])})
su = copy.deepcopy(BASES["prod"]["calls"]["serviceusage.enabled"])
su["data"].append({"name": f"projects/{N}/services/cloudasset.googleapis.com", "config": {"name": "cloudasset.googleapis.com"}})
case("asset-active", {"serviceusage.enabled": su})
case("access-approval-herite", {"accessapproval.settings": ok({"enrolledServices": [{"cloudProduct": "all"},
                                                                                    {"cloudProduct": "GCS"}],
                                                               "enrolledAncestor": True})})
case("access-approval-projet", {"accessapproval.settings": ok({"enrolledServices": [{"cloudProduct": "BigQuery"}]})})
case("access-approval-vide", {"accessapproval.settings": ok({})})
case("access-approval-null", {"accessapproval.settings": ok(None)})
pr = copy.deepcopy(BASES["prod"]["calls"]["crm.project"])
del pr["data"]["parent"]
case("projet-sans-parent", {"crm.project": pr})
case("projet-hierarchie-illisible", {"crm.ancestry": denied(), "crm.org": denied()})

# ------------------------------------------------------------------ GOV-002
v2 = lambda rules: ok({"spec": {"rules": rules}}, api="v2")  # noqa: E731
case("orgpol-valeurs", {
    "orgpolicy:gcp.resourceLocations": v2([{"values": {"allowedValues": [f"in:eu-locations-{i}" for i in range(7)]}}]),
    "orgpolicy:compute.trustedImageProjects": ok({"listPolicy": {"allowedValues": ["projects/debian-cloud"],
                                                                 "deniedValues": ["projects/évil"]}}, api="v1"),
    "orgpolicy:compute.vmExternalIpAccess": ok({"listPolicy": {"allValues": "DENY"}}, api="v1"),
    "orgpolicy:run.allowedIngress": ok({"listPolicy": {}}, api="v1"),
    "orgpolicy:appengine.disableCodeDownload": ok({"booleanPolicy": {"enforced": True}}, api="v1"),
    "orgpolicy:compute.requireOsConfig": ok({}, api="v1"),
    "orgpolicy:compute.disableNestedVirtualization": v2([{"condition": {"expression": "x"}, "enforce": True}]),
    "orgpolicy:compute.disableGuestAttributesAccess": v2([{"denyAll": True}]),
    "orgpolicy:storage.secureHttpTransport": denied(),
})
allon = {}
for k in list(BASES["prod"]["calls"]):
    if k.startswith("orgpolicy:"):
        allon[k] = v2([{"enforce": True}])
case("orgpol-toutes-appliquees", allon)
case("orgpol-aucune", delete=[k for k in BASES["prod"]["calls"] if k.startswith("orgpolicy:")])
case("orgpol-refusees", {k: denied() for k in allon} | {"orgpolicy:iam.disableServiceAccountKeyCreation": denied()})

# ------------------------------------------------------------------ GOV-006 / GOV-007 / GOV-008
sevs = ["LOW", "CRITICAL", "__absent__", "HIGH", "MEDIUM", None, "WEIRD", "HIGH"]
rns = ["//compute.googleapis.com/projects/p/global/firewalls/fw-{i}", "a/b/", "__absent__", "sans-barre-{i}"]
evts = ["2026-01-0{d}T00:00:00Z", "__absent__", None, ""]
findings = []
for i in range(305):
    f = {"category": f"CAT_{i % 5}", "findingClass": "MISCONFIGURATION" if i % 3 else "VULNERABILITY"}
    s, rn, et = sevs[i % len(sevs)], rns[i % len(rns)], evts[i % len(evts)]
    if s != "__absent__":
        f["severity"] = s
    if rn != "__absent__":
        f["resourceName"] = rn.format(i=i)
    if et != "__absent__":
        f["eventTime"] = et.format(d=1 + i % 9) if et else et
    findings.append({"finding": f})
findings.append({})
case("scc-nombreux", {"scc.findings": ok(findings)})
case("scc-quelques", {"scc.findings": ok(findings[:9])})

case("assets-publics", {"asset.public_iam": ok([
    {"resource": "//storage.googleapis.com/b", "assetType": "storage.googleapis.com/Bucket",
     "policy": {"bindings": [{"role": "roles/storage.objectViewer", "members": ["allUsers"]}]}},
    {"resource": "//cloudfunctions.googleapis.com/projects/p/locations/l/functions/f",
     "assetType": "cloudfunctions.googleapis.com/CloudFunction",
     "policy": {"bindings": [{"role": "roles/cloudfunctions.invoker", "members": ["allUsers"]}]}},
    {"resource": "//compute.googleapis.com/projects/p/global/images/img", "assetType": "compute.googleapis.com/Image",
     "policy": {"bindings": [{"role": "roles/compute.imageUser", "members": ["allUsers", "user:x@example.com",
                                                                            "allAuthenticatedUsers"]}]}},
    {"resource": "//dataproc.googleapis.com/projects/p/regions/r/clusters/c", "assetType": "dataproc.googleapis.com/Cluster",
     "policy": {"bindings": [{"role": "roles/dataproc.viewer", "members": ["allUsers"]},
                             {"role": "roles/dataproc.editor", "members": ["allAuthenticatedUsers"]}]}},
    {"resource": "//x//y", "policy": {"bindings": [{"role": "roles/viewer", "members": ["allUsers"]}]}},
    {"resource": "//aiplatform.googleapis.com/z", "assetType": "aiplatform.googleapis.com/Endpoint", "policy": None},
])})
res = ([{"assetType": "compute.googleapis.com/Instance"}] * 3 + [{"assetType": "storage.googleapis.com/Bucket"}] * 5
       + [{"assetType": "compute.googleapis.com/Disk"}] * 3 + [{"assetType": None}] * 2)
case("inventaire-tronque", {"asset.resources": ok(res + [{}] * (20000 - len(res)))})
case("inventaire", {"asset.resources": ok(res + [{}] * 3)})

# ------------------------------------------------------------------ IAM-001 / IAM-002
org = copy.deepcopy(BASES["prod"]["calls"]["crm.iam.org:111111111111"])
org["data"]["bindings"].append({"role": "roles/browser", "members": ["allAuthenticatedUsers"]})
case("iam-public", {"crm.iam": with_bindings([{"role": "roles/viewer", "members": ["allUsers"]}]),
                    "crm.iam.org:111111111111": org})
case("iam-externes", {
    "crm.iam": with_bindings([
        {"role": "roles/viewer", "members": ["user:eve@eu.example.com", "user:Frank@EXAMPLE.COM", "domain:partner.com",
                                             "user:sans-arobase", "group:ext@example.com", "domain:example.com",
                                             "principal://iam.googleapis.com/x", "user:z@notexample.com"]},
        {"role": "roles/browser", "members": ["group:ext@example.com"]}]),
    "cloudidentity.members:ext@example.com": ok([
        {"preferredMemberKey": {"id": "perso@googlemail.com"}, "type": "USER"},
        {"preferredMemberKey": {}, "type": "USER"},
        {"type": "GROUP"},
        {"preferredMemberKey": {"id": "x@sub.example.com"}},
        {"preferredMemberKey": {"id": "Y@Other.org"}, "type": "USER"}]),
})
case("iam-externes-sans-scope", {"cloudidentity.scope": denied()})
empty_pol = ok({"bindings": []})
case("iam-sans-domaine-perso", {
    "crm.org": {"status": "notfound", "http": 404, "error": "x"},
    "crm.iam": ok({"bindings": [{"role": "roles/owner", "members": ["user:a@gmail.com", f"serviceAccount:{CE_SA}"]}]}),
    "crm.iam.folder:222222222222": empty_pol, "crm.iam.org:111111111111": empty_pol}, domains=())
case("iam-sans-domaine-pass", {
    "crm.org": {"status": "notfound", "http": 404, "error": "x"},
    "crm.iam": ok({"bindings": [{"role": "roles/owner", "members": [f"serviceAccount:{CE_SA}"]}]}),
    "crm.iam.folder:222222222222": empty_pol, "crm.iam.org:111111111111": empty_pol}, domains=())
case("iam-domaines-multiples", {}, domains=("@Example.com", "partner-agency.fr", "gmail.com"))

# ------------------------------------------------------------------ IAM-003 / IAM-006 / IAM-009 / PE-004
case("iam-owners", {"crm.iam": ok({"bindings": [
    {"role": "roles/owner", "members": [f"user:o{i}@example.com" for i in range(4)]},
    {"role": "roles/owner", "members": ["user:o0@example.com"], "condition": {"expression": "request.time < x"}}]})})
case("iam-owners-3", {"crm.iam": ok({"bindings": [
    {"role": "roles/owner", "members": [f"user:o{i}@example.com" for i in range(3)]},
    {"role": "roles/editor", "members": [f"serviceAccount:{P}@appspot.gserviceaccount.com"]},
    {"role": "roles/cloudbuild.builds.builder", "members": [f"serviceAccount:{N}@cloudbuild.gserviceaccount.com"]}]})})
case("sa-defaut-sans-prefixe", {"crm.iam": with_bindings([{"role": "roles/editor", "members": [CE_SA]}])})
case("sa-defaut-prefixe-autre", {"crm.iam": ok({"bindings": [
    {"role": "roles/compute.admin", "members": [f"user:{CE_SA}", f"serviceAccount:{P}@appspot.gserviceaccount.com"]},
    {"role": "roles/viewer", "members": [f"serviceAccount:{CE_SA}"]}]})})
pr2 = copy.deepcopy(BASES["prod"]["calls"]["crm.project"])
del pr2["data"]["projectNumber"]
case("sans-numero", {"crm.project": pr2}, meta_del=["project_number"])
case("sans-numero-illisible", {"crm.project": denied()}, meta_del=["project_number"])

# ------------------------------------------------------------------ IAM-004 / IAM-005
sas = copy.deepcopy(BASES["prod"]["calls"]["iam.service_accounts"])
sas["data"] += [{"email": f"extra{i}@{P}.iam.gserviceaccount.com"} for i in range(11)]
keys = copy.deepcopy(BASES["prod"]["calls"]["iam.sa_keys:app-backend@demo-shop-prod.iam.gserviceaccount.com"])
kp = f"projects/{P}/serviceAccounts/app-backend@{P}.iam.gserviceaccount.com/keys/"
keys["data"]["keys"] += [
    {"name": kp + "0123456789abcdef0", "validAfterTime": "2025-01-01T00:00:00Z", "keyOrigin": "USER_PROVIDED"},
    {"name": kp + "bbbbbbbbbbbbbbbb", "validAfterTime": "2024-03-01T10:00:00Z", "validBeforeTime": "2027-01-01T00:00:00Z"},
    {"name": kp + "cccc", "validAfterTime": "2020-01-01T00:00:00Z", "disabled": True},
    {"name": kp + "dddd"},
    {"name": kp + "eeee", "validAfterTime": "2026-11-01T00:00:00Z"},
    {"name": kp + "ffff", "validAfterTime": "2026-09-03T09:00:00Z"},
    {"name": kp + "gggg", "validAfterTime": "pas une date"},
]
case("cles-nombreuses", {"iam.service_accounts": sas,
                         "iam.sa_keys:app-backend@demo-shop-prod.iam.gserviceaccount.com": keys})
case("cles-sans-auth", {"iam.sa_keys:app-backend@demo-shop-prod.iam.gserviceaccount.com": keys,
                        "policyanalyzer.serviceAccountKeyLastAuthentication": ok([])})
case("cles-auth-autres", {"policyanalyzer.serviceAccountKeyLastAuthentication": ok([
    {"activity": {"serviceAccountKey": {"fullResourceName": "//iam/keys/zzz"}, "lastAuthenticatedTime": None}},
    {"activity": {"serviceAccountKey": None}}])})
case("cles-toutes-illisibles", {"iam.service_accounts": ok([{"email": "a@x.iam.gserviceaccount.com"},
                                                            {"email": "b@x.iam.gserviceaccount.com"}]),
                                "iam.sa_keys:b@x.iam.gserviceaccount.com": denied()})
case("cles-desactivees", {"iam.sa_keys:app-backend@demo-shop-prod.iam.gserviceaccount.com":
                          ok({"keys": [{"name": kp + "x", "disabled": True}]}),
                          "iam.sa_keys:ci-deployer@demo-shop-prod.iam.gserviceaccount.com": ok({})})

# ------------------------------------------------------------------ IAM-011
pool = lambda n: {"name": f"projects/{N}/locations/global/workloadIdentityPools/{n}", "state": "ACTIVE"}  # noqa: E731
prov = lambda pl, n, **kw: {"name": f"projects/{N}/locations/global/workloadIdentityPools/{pl}/providers/{n}", **kw}  # noqa: E731
wif_key = lambda pl: f"iam.wif_providers:projects/{N}/locations/global/workloadIdentityPools/{pl}"  # noqa: E731
long_map = {f"attribute.a{i}": f"assertion.claim_{i}_é" for i in range(12)} | {"attribute.n": 3}
case("wif", {"iam.wif_pools": ok([pool("p1"), pool("p2"), pool("p3")]),
             wif_key("p1"): ok([prov("p1", "deleted", state="DELETED"),
                                prov("p1", "aws", aws={"accountId": "123456789012"}),
                                prov("p1", "aws-vide", aws={"x": 1}, attributeCondition=""),
                                prov("p1", "saml", saml={"idpMetadataXml": "<x/>"}, disabled=True),
                                prov("p1", "gitlab", oidc={"issuerUri": "https://gitlab.com"},
                                     attributeCondition="assertion.namespace_path=='acme'"),
                                prov("p1", "rien"),
                                prov("p1", "google", oidc={"issuerUri": "https://accounts.google.com"},
                                     attributeMapping=long_map),
                                prov("p1", "oidc-vide", oidc={"issuerUri": ""}, saml={"a": 1})]),
             wif_key("p3"): ok([])})
case("wif-pass", {wif_key("github"): ok([prov("github", "gh", oidc={"issuerUri": "https://token.actions.githubusercontent.com"},
                                              attributeCondition="assertion.repository_owner=='acme'")])})
case("wif-sans-fournisseur", {wif_key("github"): ok([prov("github", "gh", state="DELETED")])})

# ------------------------------------------------------------------ IAM-012 / IAM-013
case("recommandations", {"recommender.iam": ok([
    {"priority": "P2", "recommenderSubtype": "REMOVE_ROLE", "description": "Retirer le rôle « Éditeur » " * 12},
    {"stateInfo": {"state": "CLAIMED"}, "description": "x"},
    {"stateInfo": {}, "priority": "P4"},
    {"stateInfo": {"state": "ACTIVE"}, "description": "y"},
    {"stateInfo": None, "recommenderSubtype": "REPLACE_ROLE"}])})
case("recommandations-inactives", {"recommender.iam": ok([{"stateInfo": {"state": "DISMISSED"}}])})
case("hmac-inactives", {"storage.hmac_keys": ok([{"accessId": "GOOG1", "state": "INACTIVE"},
                                                 {"accessId": "GOOG2", "state": "DELETED", "timeCreated": None}, {}])})

# ------------------------------------------------------------------ PE-001 / PE-002 / PE-003
cr = copy.deepcopy(BASES["prod"]["calls"]["iam.custom_roles"])
cr["data"].append({"name": f"projects/{P}/roles/godmode", "includedPermissions": [
    "resourcemanager.projects.setIamPolicy", "iam.serviceAccounts.getAccessToken", "iam.serviceAccountKeys.create",
    "iam.roles.update", "orgpolicy.policy.set", "compute.instances.setMetadata", "storage.hmacKeys.create",
    "iam.serviceAccounts.actAs", "compute.instances.create", "run.jobs.create", "aiplatform.customJobs.create"]})
case("pe-nombreux", {"iam.custom_roles": cr, "crm.iam": with_bindings([
    {"role": f"projects/{P}/roles/godmode", "members": ["user:mallory@example.com", "allUsers"]},
    {"role": f"projects/{P}/roles/godmode", "members": ["user:cond@example.com"], "condition": {"title": "temp"}},
    {"role": "roles/owner", "members": ["user:mallory2@example.com"]},
    {"role": f"projects/{P}/roles/godmode", "members": ["user:mallory2@example.com"]}]
    + [{"role": f"roles/inconnu.r{i}", "members": ["user:dave@example.com"]} for i in range(10)])})
case("pe-roles-illisibles", {"crm.iam": ok({"bindings": [{"role": "roles/zeta", "members": ["user:a@example.com"]},
                                                         {"role": "roles/alpha", "members": ["user:b@example.com"]}]}),
                             "crm.iam.folder:222222222222": empty_pol, "crm.iam.org:111111111111": empty_pol})
plain = f"plain@{P}.iam.gserviceaccount.com"
case("pe-sa-info", {"iam.service_accounts": ok([{"email": plain}, {"email": "autre@x.iam.gserviceaccount.com"}]),
                    f"iam.sa_iam:{plain}": ok({"bindings": [
                        {"role": "roles/iam.serviceAccountTokenCreator",
                         "members": ["user:x@example.com", f"serviceAccount:{plain}",
                                     f"serviceAccount:service-{N}@gcp-sa-cloudbuild.iam.gserviceaccount.com"]},
                        {"role": "roles/viewer", "members": ["user:y@example.com"]},
                        {"members": ["user:z@example.com"]},
                        {"role": "roles/iam.workloadIdentityUser", "members": ["principalSet://x"]}]})})
case("pe-sa-pass", {"iam.service_accounts": ok([{"email": plain}]), f"iam.sa_iam:{plain}": ok({})})
case("pe-sa-illisibles", {"iam.service_accounts": ok([{"email": plain}])})
case("pe-sa-aucun", {"iam.service_accounts": ok([])})
inst = copy.deepcopy(BASES["prod"]["calls"]["compute.instances"])
inst["data"] += [
    {"name": "gke-node-1", "zone": "projects/p/zones/europe-west1-c", "labels": {"goog-gke-node": ""},
     "serviceAccounts": [{"email": CE_SA, "scopes": ["https://www.googleapis.com/auth/cloud-platform"]}],
     "networkInterfaces": [{"accessConfigs": [{"natIP": "1.2.3.4"}, {"name": "x"}]}, {"accessConfigs": [{"natIP": "5.6.7.8"}]},
                           {}]},
    {"name": "interne", "zone": "z/europe-west1-d",
     "serviceAccounts": [{"email": "ci-deployer@demo-shop-prod.iam.gserviceaccount.com",
                          "scopes": ["https://www.googleapis.com/auth/devstorage.read_only",
                                     "https://www.googleapis.com/auth/cloud-platform"]},
                         {"scopes": ["https://www.googleapis.com/auth/cloud-platform"]},
                         {"email": plain, "scopes": ["https://www.googleapis.com/auth/cloud-platform"]},
                         {"email": CE_SA, "scopes": ["https://www.googleapis.com/auth/devstorage.read_only"]}]},
    {"name": "meta-gke", "metadata": {"items": [{"key": "cluster-name", "value": "c"}]},
     "serviceAccounts": [{"email": CE_SA, "scopes": ["https://www.googleapis.com/auth/cloud-platform"]}]},
]
case("pe-vm", {"compute.instances": inst})

# ------------------------------------------------------------------ hiérarchie partielle (inherited_note)
case("heritage-illisible", {"crm.iam.folder:222222222222": denied(), "crm.ancestry": ok({"ancestor": [
    {"resourceId": {"type": "project", "id": P}}, {"resourceId": {"type": "folder", "id": "222222222222"}},
    {"resourceId": {"type": "folder", "id": "333"}}, {"resourceId": {"type": "organization", "id": "111111111111"}}]})})


def outcome(raw, show, domains):
    _, results, coverage = run_checks(raw, show_secrets=show, domains=domains)
    out = {}
    for r in results:
        if r["id"] in IDS:
            out[r["id"]] = {"kind": "result", "status": r["status"], "observed": r["observed"],
                            "evidence": r["evidence"], "notes": r["notes"], "proof": r["proof"]}
            if "details" in r:  # lignes de détail (2.8.0) : seulement si présentes
                out[r["id"]]["details"] = r["details"]
    for c in coverage:
        if c["id"] in IDS:
            out[c["id"]] = {"kind": "coverage", "status": c["status"], "key": c["key"],
                            "error": c["error"] if c["status"] != "bug" else ""}
    return json.loads(json.dumps(out, ensure_ascii=False))


def build(cs):
    raw = copy.deepcopy(BASES[cs["base"]])
    for k in cs["del"]:
        raw["calls"].pop(k, None)
    raw["calls"].update(copy.deepcopy(cs["set"]))
    for k in cs["meta_del"]:
        raw["meta"].pop(k, None)
    raw["meta"].update(cs["meta"])
    return raw


def main():
    for cs in CASES:
        cs["expected"] = outcome(build(cs), cs["show"], cs["domains"])
    path = os.path.join(HERE, "extra_cases.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump({"cases": CASES}, f, ensure_ascii=False)
    print(f"{len(CASES)} cas -> {path}")


if __name__ == "__main__":
    main()
