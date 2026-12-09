#!/usr/bin/env python3
"""Cas faits main pour les branches de checks/platform.py que le jeu de parité n'exerce pas.

Chaque cas remplace des clés de la collecte raw_prod.json ; le résultat attendu est celui du moteur Python
(référence), restreint aux contrôles de platform.py. Sortie : branches.json (lu par branches_test.go).

Usage (depuis gcpaudit/go) : <python du venv> internal/checks/platform/testdata/gen_branches.py
"""
from __future__ import annotations

import copy
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
GO = os.path.abspath(os.path.join(HERE, "..", "..", "..", ".."))
sys.path.insert(0, os.path.dirname(GO))

from gcpaudit.model import run_checks  # noqa: E402

IDS = [f"LOG-00{i}" for i in range(1, 8)] + [f"GKE-0{i:02d}" for i in range(1, 15)] + \
      [f"SRV-00{i}" for i in range(1, 6)] + [f"KEY-00{i}" for i in range(1, 4)]

P = "projects/demo-shop-prod/locations/europe-west1"
CESA = "123456789012-compute@developer.gserviceaccount.com"
AESA = "demo-shop-prod@appspot.gserviceaccount.com"


def ok(data, **kw):
    return {"status": "ok", "data": data, **kw}


DENIED = {"status": "denied", "http": 403, "error": "Permission denied"}
OFF = {"status": "api_off", "api": "x.googleapis.com"}


def outcome(raw, show):
    _, results, coverage = run_checks(raw, show_secrets=show, domains=["example.com"])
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


AC = lambda *lt, ex=(): [{"logType": t, **({"exemptedMembers": list(ex)} if ex else {})} for t in lt]  # noqa: E731

CASES = []


def add(name, calls, show=False):
    CASES.append({"name": name, "show": show, "set": calls})


# ------------------------------------------------------------------ LOG-001
add("log001-pass", {"crm.iam.org:111111111111": ok({"auditConfigs": [
    {"service": "allServices", "auditLogConfigs": AC("ADMIN_READ", "DATA_WRITE", "DATA_READ")}]})})
add("log001-exempt", {"crm.iam.org:111111111111": ok({"auditConfigs": [
    {"service": "allServices", "auditLogConfigs": AC("ADMIN_READ", "DATA_WRITE", "DATA_READ", ex=["user:z@x.com", "user:a@x.com"])},
    {"service": "storage.googleapis.com", "auditLogConfigs": AC("DATA_READ", ex=["user:q@x.com"])}]})})
add("log001-missing-and-exempt", {"crm.iam.org:111111111111": ok({"auditConfigs": [
    {"service": "allServices", "auditLogConfigs": AC("ADMIN_READ", ex=["user:a@x.com"])}]})})
add("log001-unread", {"crm.iam.folder:222222222222": DENIED})
add("log001-null-policy", {"crm.iam.folder:222222222222": ok(None)})
add("log001-no-logtype", {"crm.iam.org:111111111111": ok({"auditConfigs": [
    {"service": "allServices", "auditLogConfigs": [{"exemptedMembers": ["user:a@x.com"]}]}]})})
add("log001-ancestry-denied", {"crm.ancestry": DENIED})

# ------------------------------------------------------------------ LOG-002 / LOG-003 / LOG-007
SINKS = [
    {"name": "_Required", "destination": "logging.googleapis.com/projects/demo-shop-prod/locations/global/buckets/_Required"},
    {"name": "_Default", "destination": "logging.googleapis.com/projects/demo-shop-prod/locations/global/buckets/_Default",
     "exclusions": [{"name": "e1", "filter": "resource.type=gce_instance"}, {"name": "e2", "filter": "x", "disabled": True}]},
    {"name": "gcs-locked", "destination": "storage.googleapis.com/b-locked", "filter": "severity>=ERROR"},
    {"name": "gcs-unlocked", "destination": "storage.googleapis.com/b-unlocked"},
    {"name": "gcs-none", "destination": "storage.googleapis.com/b-none"},
    {"name": "gcs-foreign", "destination": "storage.googleapis.com/other-bucket"},
    {"name": "lb-locked", "destination": "logging.googleapis.com/projects/demo-shop-prod/locations/global/buckets/locked"},
    {"name": "lb-open", "destination": "logging.googleapis.com/projects/demo-shop-prod/locations/global/buckets/open"},
    {"name": "lb-foreign", "destination": "logging.googleapis.com/projects/other/locations/global/buckets/x"},
    {"name": "lb-def", "destination": "logging.googleapis.com/projects/other/locations/global/buckets/_Default"},
    {"name": "bq", "destination": "bigquery.googleapis.com/projects/p/datasets/d"},
    {"name": "off", "destination": None, "disabled": True},
]
BKS = [{"name": "b-locked", "retentionPolicy": {"isLocked": True, "retentionPeriod": "86400"}},
       {"name": "b-unlocked", "retentionPolicy": {"retentionPeriod": "86400"}},
       {"name": "b-none"}, {"name": 5}, {"name": None}]
LBS = [{"name": "projects/demo-shop-prod/locations/global/buckets/locked", "locked": True, "retentionDays": 400},
       {"name": "projects/demo-shop-prod/locations/global/buckets/open", "retentionDays": 30},
       {"name": "projects/demo-shop-prod/locations/global/buckets/_Default"}]
add("sinks-mixed", {"logging.sinks": ok(SINKS), "storage.buckets": ok(BKS), "logging.buckets": ok(LBS)})
add("sinks-all-locked", {"logging.sinks": ok([SINKS[2], SINKS[5], SINKS[6]]), "storage.buckets": ok(BKS),
                         "logging.buckets": ok(LBS)})
add("sinks-none", {"logging.sinks": ok([SINKS[0], SINKS[10]])})
add("sinks-dest-null", {"logging.sinks": ok([{"name": "x", "destination": None}])})
add("sinks-bucket-noname", {"storage.buckets": ok([{"id": "x"}])})
add("sinks-bucket-listname", {"storage.buckets": ok([{"name": ["x"]}])})
add("sinks-inherited", {"logging.sinks.folder:222222222222": ok([
    {"name": "agg", "destination": "pubsub.googleapis.com/x", "includeChildren": True},
    {"name": "local", "destination": "pubsub.googleapis.com/y"}]),
    "logging.sinks.organization:111111111111": ok([])})
add("sinks-inherited-filtered", {"logging.sinks": ok([SINKS[1], SINKS[2]]),
                                 "logging.sinks.folder:222222222222": ok([
                                     {"name": "agg", "destination": "x", "filter": "a" * 200, "includeChildren": True}]),
                                 "logging.sinks.organization:111111111111": ok([])})
add("sinks-filter-list", {"logging.sinks": ok([{"name": "l", "destination": "x", "filter": ["a", "b"]},
                                               {"name": "m", "destination": "y", "filter": list(range(130))}])})
add("sinks-anc-null", {"logging.sinks.folder:222222222222": ok(None)})
add("log007-absent", {"logging.sinks": ok([SINKS[0]])})
add("log007-disabled", {"logging.sinks": ok([{**SINKS[1], "disabled": True}]), "logging.buckets": ok(LBS)})
add("log007-audit-excl", {"logging.sinks": ok([{**SINKS[1], "exclusions": [
    {"name": "a", "filter": "LOG_ID(\"CLOUDAUDIT.googleapis.com/data_access\")"},
    {"name": "b", "filter": "logName:cloudaudİt"}]}]),
    "logging.buckets": ok([{"name": "x/_Default", "retentionDays": 90}])})
add("log007-no-excl", {"logging.sinks": ok([{"name": "_Default", "destination": "x"}]), "logging.buckets": DENIED})
add("log007-excl-null-filter", {"logging.sinks": ok([{"name": "_Default", "exclusions": [{"name": "a", "filter": None}]}])})
add("log007-bucket-null-name", {"logging.buckets": ok([{"name": None}])})
add("log007-bucket-after", {"logging.buckets": ok([{"name": "p/_Default"}, {"name": None}])})

# ------------------------------------------------------------------ LOG-004
FILTERS = {
    "own": 'protoPayload.serviceData.policyDelta.bindingDeltas.action="ADD" AND (ProjectOwnership OR projectOwnerInvitee) AND "roles/owner"',
    "audit": "protoPayload.methodName=SetIamPolicy AND protoPayload.serviceData.policyDelta.auditConfigDeltas:*",
    "role": 'resource.type="iam_role" AND protoPayload.methodName="google.iam.admin.v1.UpdateRole"',
    "fw": 'resource.type="gce_firewall_rule"',
    "route": 'resource.type="gce_route"',
    "net": 'resource.type=gce_network AND protoPayload.methodName:"compute.networks.insert"',
    "gcs": 'resource.type="gcs_bucket" AND protoPayload.methodName="storage.setIamPermissions"',
    "sql": 'protoPayload.methodName="cloudsql.instances.update"',
    "vm": 'resource.type="gce_instance" AND protoPayload.methodName:"compute.instances."',
}
METS = [{"name": k, "filter": v} for k, v in FILTERS.items()]
ALERTS = [{"enabled": True, "conditions": [{"conditionThreshold": {
    "filter": f'metric.type="logging.googleapis.com/user/{k}"'}} for k in FILTERS]}]
add("log004-pass", {"logging.metrics": ok(METS), "monitoring.alert_policies": ok(ALERTS)})
add("log004-alerts-denied-all", {"logging.metrics": ok(METS), "monitoring.alert_policies": DENIED})
add("log004-alerts-denied-some", {"monitoring.alert_policies": DENIED})
add("log004-alerts-null-all", {"logging.metrics": ok(METS), "monitoring.alert_policies": ok(None)})
add("log004-alerts-off", {"logging.metrics": ok(METS), "monitoring.alert_policies": OFF})
add("log004-alerts-disabled", {"logging.metrics": ok(METS), "monitoring.alert_policies": ok(
    [{**ALERTS[0], "enabled": False}, {"conditions": ['logging.googleapis.com/user/fw', None, 3]}])})
add("log004-unicode", {"logging.metrics": ok([
    {"name": "r1", "filter": "İAM_ROLE updaterole"},
    {"name": "r2", "filter": "gce _route"},
    {"name": "r3", "filter": "gce_net\x1cwork\vcompute.net works"},
    {"name": "r4", "filter": None},
    {"name": "r5"},
    {"name": "r6", "filter": "GCE_FIREWALL_RULE"}]),
    "monitoring.alert_policies": ok([{"conditions": [{"f": "logging.googleapis.com/user/R6"},
                                                     {"f": "logging.googleapis.com/user/r2\n"}]}])})
add("log004-filter-num", {"logging.metrics": ok([{"name": "x", "filter": 5}])})
add("log004-name-missing", {"logging.metrics": ok([{"filter": "gce_route"}])})

# ------------------------------------------------------------------ LOG-005 / LOG-006
NETS = [{"name": "default"}, {"name": "vpc-a"}, {"name": "vpc-b"}]
add("log005-pass", {"compute.networks": ok(NETS), "dns.policies": ok([
    {"enableLogging": True, "networks": [{"networkUrl": "https://x/global/networks/default/"},
                                         {"networkUrl": "projects/p/global/networks/vpc-a"}, {"networkUrl": None}]},
    {"enableLogging": True, "networks": [{"networkUrl": "vpc-b"}]}])})
add("log005-partial", {"compute.networks": ok(NETS), "dns.policies": ok([
    {"enableLogging": False, "networks": [{"networkUrl": "vpc-b"}]},
    {"enableLogging": True, "networks": [{"networkUrl": "vpc-a"}]}])})
add("log005-off", {"compute.networks": ok(NETS), "dns.policies": OFF})
add("log005-nets-dict", {"compute.networks": ok({"a": 1})})
add("log005-nets-nullname", {"compute.networks": ok([{"name": None}]), "dns.policies": ok([
    {"enableLogging": True, "networks": [{"networkUrl": None}]}])})
add("log006-pass", {"compute.backend_services": ok([
    {"name": "a", "loadBalancingScheme": "EXTERNAL", "logConfig": {"enable": True, "sampleRate": 1}},
    {"name": "b", "loadBalancingScheme": "INTERNAL_MANAGED"},
    {"name": "c", "loadBalancingScheme": "EXTERNAL", "protocol": "TCP"}])})
add("log006-fail", {"compute.backend_services": ok([
    {"name": "a", "loadBalancingScheme": "EXTERNAL", "protocol": "HTTP2", "logConfig": {"enable": False, "sampleRate": 0.5}},
    {"name": "b", "loadBalancingScheme": "EXTERNAL_MANAGED", "protocol": "HTTPS"},
    {"name": "c", "loadBalancingScheme": "EXTERNAL", "logConfig": None, "protocol": None}])})
add("log006-na", {"compute.backend_services": ok([{"name": "b", "loadBalancingScheme": "INTERNAL"}])})
add("log006-null", {"compute.backend_services": ok(None)})
add("log006-str", {"compute.backend_services": ok("abc")})
add("log006-emptydict", {"compute.backend_services": ok({})})

# ------------------------------------------------------------------ GKE
POOL_OK = {"name": "ok", "config": {"serviceAccount": "nodes@demo-shop-prod.iam.gserviceaccount.com", "imageType": "COS_CONTAINERD",
                                    "workloadMetadataConfig": {"mode": "GKE_METADATA"},
                                    "shieldedInstanceConfig": {"enableSecureBoot": True}},
           "networkConfig": {"enablePrivateNodes": True}, "management": {"autoUpgrade": True, "autoRepair": True}}
GOOD = {"name": "good", "location": "europe-west1", "endpoint": "10.0.0.2",
        "privateClusterConfig": {"enablePrivateEndpoint": True, "enablePrivateNodes": True},
        "legacyAbac": {}, "masterAuth": {}, "workloadIdentityConfig": {"workloadPool": "demo-shop-prod.svc.id.goog"},
        "releaseChannel": {"channel": "STABLE"}, "shieldedNodes": {"enabled": True}, "networkPolicy": {"enabled": True},
        "binaryAuthorization": {"evaluationMode": "PROJECT_SINGLETON_POLICY_ENFORCE"},
        "databaseEncryption": {"state": "ENCRYPTED"}, "addonsConfig": {"kubernetesDashboard": {"disabled": True}},
        "nodePools": [POOL_OK]}
CLS = [
    GOOD,
    {"name": "pub-off", "location": "eu", "endpoint": "1.2.3.4", "masterAuthorizedNetworksConfig": {"enabled": False},
     "legacyAbac": {"enabled": True}, "masterAuth": {"username": "admin"}, "releaseChannel": {"channel": ""},
     "shieldedNodes": {}, "binaryAuthorization": {"enabled": True}, "addonsConfig": {"kubernetesDashboard": {}},
     "enableKubernetesAlpha": True, "loggingService": "none", "monitoringService": "none",
     "nodePools": [{"name": "p1", "config": {"serviceAccount": "default", "oauthScopes": ["x", "https://www.googleapis.com/auth/cloud-platform"],
                                             "imageType": "UBUNTU_CONTAINERD"}},
                   {"name": "p2", "config": {"serviceAccount": CESA, "imageType": None}, "management": {"autoUpgrade": True}},
                   {"name": "p3"}]},
    {"name": "pub-any", "endpoint": "1.2.3.5",
     "controlPlaneEndpointsConfig": {"ipEndpointsConfig": {"authorizedNetworksConfig": {
         "enabled": True, "cidrBlocks": [{"cidrBlock": "10.0.0.0/8"}, {"cidrBlock": "0.0.0.0/0"}]}}},
     "masterAuth": {"clientCertificate": "LS0t"}, "workloadIdentityConfig": {"workloadPool": "p.svc.id.goog"},
     "releaseChannel": {"channel": "UNSPECIFIED"}, "shieldedNodes": {"enabled": True},
     "networkConfig": {"datapathProvider": "ADVANCED_DATAPATH", "defaultEnablePrivateNodes": True},
     "binaryAuthorization": {"evaluationMode": None}, "loggingConfig": {"componentConfig": {"enableComponents": []}},
     "nodePools": [{"name": "w1", "config": {"workloadMetadataConfig": {"mode": "GCE_METADATA"}, "serviceAccount": "",
                                             "imageType": "coßx"}},
                   {"name": "w2", "config": {"imageType": "cos"}},
                   {"name": "w3", "config": {"imageType": "coﬅ"}}, {"name": "w4", "config": {"imageType": "coﬆ"}},
                   {"name": "w5", "config": {"imageType": "coſ"}}, {"name": "w6", "config": {"imageType": "co"}}]},
    {"name": "pub-gcp", "endpoint": "1.2.3.6", "masterAuthorizedNetworksConfig": {
        "enabled": True, "gcpPublicCidrsAccessEnabled": True, "cidrBlocks": [{"cidrBlock": "10.0.0.0/8"}]},
     "masterAuth": {"clientCertificateConfig": {"issueClientCertificate": True}},
     "binaryAuthorization": {"evaluationMode": "DISABLED"}, "loggingConfig": {"componentConfig": {"enableComponents": ["SYSTEM_COMPONENTS"]}},
     "monitoringService": "none", "addonsConfig": {"kubernetesDashboard": None}},
    {"name": "pub-restricted", "masterAuthorizedNetworksConfig": {"enabled": True, "cidrBlocks": [{"cidrBlock": "10.0.0.0/8"}]},
     "controlPlaneEndpointsConfig": {"ipEndpointsConfig": {"enablePublicEndpoint": True}}},
    {"name": "ipe-private", "controlPlaneEndpointsConfig": {"ipEndpointsConfig": {"enablePublicEndpoint": False}}},
    {"name": "autopilot", "location": "us", "autopilot": {"enabled": True}, "shieldedNodes": {"enabled": True},
     "nodePools": [{"name": "ap", "config": {"imageType": "UBUNTU"}}]},
]
add("gke-mixed", {"gke.clusters": ok(CLS)})
add("gke-good", {"gke.clusters": ok([GOOD])})
add("gke-none", {"gke.clusters": ok([])})
add("gke-cidr-null", {"gke.clusters": ok([{"name": "x", "masterAuthorizedNetworksConfig": {
    "enabled": True, "cidrBlocks": [{}, {"cidrBlock": "0.0.0.0/0"}]}}])})
add("gke-scope-null", {"gke.clusters": ok([{"name": "x", "nodePools": [
    {"name": "p", "config": {"oauthScopes": [None, "y/cloud-platform"]}}]}])})
add("gke-pool-noname", {"gke.clusters": ok([{"name": "x", "nodePools": [{"config": {}}]}])})
add("gke-cl-noname", {"gke.clusters": ok([{"location": "x"}])})
add("gke-pool-numname", {"gke.clusters": ok([{"name": "x", "workloadIdentityConfig": {"workloadPool": "w"},
                                              "nodePools": [{"name": 7}]}])})

# ------------------------------------------------------------------ SERVERLESS
FN1 = {"name": f"{P}/functions/f1", "environment": "GEN_1", "url": "https://f1.cloudfunctions.net",
       "buildConfig": {"runtime": "nodejs8\n", "environmentVariables": {"GH": "ghp_" + "a" * 36}},
       "serviceConfig": {"ingressSettings": "ALLOW_INTERNAL_ONLY", "serviceAccountEmail": AESA,
                         "environmentVariables": {"DB_PASSWORD": "S3cr3t!pw", "N": None, "PORT": 8080}}}
FN2 = {"name": f"{P}/functions/f2", "environment": "GEN_2", "buildConfig": {},
       "serviceConfig": {"service": f"{P}/services/f2", "serviceAccountEmail": "dedicated@demo-shop-prod.iam.gserviceaccount.com"}}
FN3 = {"name": f"{P}/functions/f3", "buildConfig": {"runtime": "python312"}, "serviceConfig": {"serviceAccountEmail": CESA}}
FNIAM = {f"functions.iam:{P}/functions/f1": ok({"bindings": [{"members": ["allUsers"]},
                                                              {"role": "roles/cloudfunctions.viewer", "members": ["allAuthenticatedUsers", "user:a@x"]}]}),
         f"functions.iam:{P}/functions/f2": DENIED,
         f"run.iam:{P}/services/f2": ok({"bindings": [{"role": "roles/run.invoker", "members": ["allUsers"]}]}),
         f"functions.iam:{P}/functions/f3": ok({})}
add("srv-fns", {"functions.list": ok([FN1, FN2, FN3]), **FNIAM})
add("srv-fns-show", {"functions.list": ok([FN1, FN2, FN3]), **FNIAM}, show=True)
add("srv-fns-none-public", {"functions.list": ok([FN3]), f"functions.iam:{P}/functions/f3": ok({})})
add("srv-fns-iam-denied", {"functions.list": ok([FN3, FN2]), f"functions.iam:{P}/functions/f3": DENIED,
                           f"functions.iam:{P}/functions/f2": OFF})
add("srv-fns-runtime-null", {"functions.list": ok([{**FN3, "buildConfig": {"runtime": None}}])})
add("srv-fns-runtime-missing", {"functions.list": ok([FN2, FN3]), f"functions.iam:{P}/functions/f3": ok({})})
add("srv-fns-empty", {"functions.list": ok([])})
RUN = [{"name": f"{P}/services/f2", "labels": {"goog-managed-by": "cloudfunctions"}},
       {"name": f"{P}/services/r1", "invokerIamDisabled": True, "ingress": "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER",
        "template": {"containers": [{"env": [{"name": "API_KEY", "value": "AIza" + "B" * 35},
                                             {"name": "FROM_SM", "valueSource": {"secretKeyRef": {}}},
                                             {"value": "postgres://u:hunter22@db/x"},
                                             {"name": "TOKEN", "value": None}]}, {}]}},
       {"name": f"{P}/services/r2", "uri": "https://r2", "template": {"serviceAccount": CESA}},
       {"name": f"{P}/services/r3", "template": {"serviceAccount": "x@y.iam.gserviceaccount.com"}}]
RUNIAM = {f"run.iam:{P}/services/r1": DENIED, f"run.iam:{P}/services/r2": ok({"bindings": [{"role": None, "members": ["allUsers"]}]}),
          f"run.iam:{P}/services/r3": ok({})}
add("srv-run", {"run.services": ok(RUN, failed_locations=["asia-east1", "us-west2"]), **RUNIAM})
add("srv-run-private", {"run.services": ok([RUN[3]]), f"run.iam:{P}/services/r3": ok({})})
add("srv-run-iam-denied", {"run.services": ok([RUN[3]]), f"run.iam:{P}/services/r3": DENIED})
add("srv-run-only-fn", {"run.services": ok([RUN[0]])})
add("srv-run-badname", {"run.services": ok([{"name": "services/x", "invokerIamDisabled": True}])})
add("srv-both-denied", {"functions.list": DENIED, "run.services": DENIED})
add("srv-both-null", {"functions.list": ok(None), "run.services": ok(None),
                      "appengine.versions:default": DENIED})
add("srv-fn-denied", {"functions.list": DENIED, "appengine.versions:default": ok([{"id": "v1"}])})
add("srv-run-denied", {"run.services": DENIED, "functions.list": ok([FN2])})
add("srv-empty", {"functions.list": ok([]), "run.services": ok([]), "appengine.versions:default": DENIED})
add("srv-ae-only", {"functions.list": ok([]), "run.services": ok([]), "appengine.versions:default": ok([
    {"id": None, "envVariables": {"A": "1"}}, {"id": "v2"}])})

# ------------------------------------------------------------------ KEYS
KEYS = [{"name": "projects/1/locations/global/keys/k1", "uid": "0123456789abcdefXYZ", "createTime": "2026-01-01T00:00:00Z",
         "restrictions": {"serverKeyRestrictions": {"allowedIps": ["1.2.3.4"]}, "apiTargets": [{"service": "x"}]}},
        {"name": "projects/1/locations/global/keys/k2/", "displayName": "", "createTime": "2026-11-30T00:00:00Z"},
        {"name": "projects/1/locations/global/keys/k3", "displayName": "old", "uid": "u3", "createTime": "2026-09-03T09:00:01Z",
         "restrictions": {"androidKeyRestrictions": {}}},
        {"name": "projects/1/locations/global/keys/k4", "deleteTime": "2026-01-01T00:00:00Z"},
        {"name": "projects/1/locations/global/keys/k5", "createTime": "bad", "restrictions": {"iosKeyRestrictions": {"a": 1}}}]
add("keys-mixed", {"apikeys.keys": ok(KEYS)})
add("keys-good", {"apikeys.keys": ok([KEYS[0]])})
add("keys-deleted", {"apikeys.keys": ok([KEYS[3]])})
add("keys-uid-null", {"apikeys.keys": ok([{"name": "k", "uid": None}])})
add("keys-ctime-num", {"apikeys.keys": ok([{"name": "k", "createTime": 5}])})
add("keys-noname", {"apikeys.keys": ok([{"createTime": None}])})


def main():
    base = json.load(open(os.path.join(GO, "testdata", "raw_prod.json"), encoding="utf-8"))
    out = []
    for c in CASES:
        raw = copy.deepcopy(base)
        raw["calls"].update(copy.deepcopy(c["set"]))
        out.append({**c, "expected": outcome(raw, c["show"])})
    with open(os.path.join(HERE, "branches.json"), "w", encoding="utf-8") as f:
        json.dump({"cases": out}, f, ensure_ascii=False, indent=1)
    print(f"{len(out)} cas écrits dans branches.json")


if __name__ == "__main__":
    main()
