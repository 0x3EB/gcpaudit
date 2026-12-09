#!/usr/bin/env python3
"""Cas faits main des corrections du 2026-12-04 (LOG-003 : listes de buckets non lues ; LOG-004 : références exactes
aux métriques dans les politiques d'alerte, MQL et PromQL ; SRV-003 : services porteurs de fonctions gen2 ; SRV-005 :
calendrier des runtimes), résultats du moteur Python de référence.

Chaque cas part d'une collecte de référence (testdata/raw_<base>.json), remplace (set) ou supprime (del) des clés de
« calls », complète « meta », et enregistre le résultat Python des contrôles listés (ids). Le test Go
(corrections_test.go) rejoue les mêmes cas.

Usage (depuis gcpaudit/go) : python3 internal/checks/platform/testdata/gen_corrections.py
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
from gcpaudit.model import run_checks  # noqa: E402

BASES = {b: json.load(open(os.path.join(GO, "testdata", f"raw_{b}.json"), encoding="utf-8")) for b in ("prod",)}
CASES = []


def ok(data, **kw):
    return {"status": "ok", "data": data, **kw}


def denied():
    return {"status": "denied", "http": 403, "error": "refusé (test)"}


def case(name, ids, set_=None, delete=(), meta=None, base="prod", domains=("example.com",)):
    CASES.append({"name": name, "base": base, "ids": list(ids), "set": set_ or {}, "del": list(delete),
                  "meta": meta or {}, "domains": list(domains)})


# ------------------------------------------------------------------ LOG-003
SINK_GCS = {"name": "to-archive", "destination": "storage.googleapis.com/demo-shop-logs", "filter": ""}
SINK_LB = {"name": "to-custom", "destination": "logging.googleapis.com/projects/demo-shop-prod/locations/eu/buckets/custom"}
SINK_LB_OTHER = {"name": "to-other", "destination": "logging.googleapis.com/projects/other/locations/eu/buckets/x"}
LB_UNLOCKED = ok([{"name": "projects/demo-shop-prod/locations/eu/buckets/custom", "retentionDays": 30}])
LB_LOCKED = ok([{"name": "projects/demo-shop-prod/locations/eu/buckets/custom", "retentionDays": 400, "locked": True}])
GCS_LOCKED = ok([{"name": "demo-shop-logs", "retentionPolicy": {"retentionPeriod": "1", "isLocked": True}}])
L3 = ["LOG-003"]
case("log3-buckets-illisibles-fail", L3, {"storage.buckets": denied(), "logging.sinks": ok([SINK_GCS, SINK_LB]),
                                          "logging.buckets": LB_UNLOCKED})
case("log3-buckets-illisibles-missing", L3, {"storage.buckets": denied(), "logging.sinks": ok([SINK_GCS, SINK_LB]),
                                             "logging.buckets": LB_LOCKED})
case("log3-logbuckets-illisibles", L3, {"logging.buckets": denied(), "logging.sinks": ok([SINK_GCS, SINK_LB]),
                                        "storage.buckets": GCS_LOCKED})
case("log3-logbuckets-illisibles-fail", L3, {"logging.buckets": denied(), "logging.sinks": ok([SINK_GCS, SINK_LB]),
                                             "storage.buckets": ok([{"name": "demo-shop-logs"}])})
case("log3-deux-illisibles", L3, {"logging.buckets": denied(), "storage.buckets": denied(),
                                  "logging.sinks": ok([SINK_GCS, SINK_LB])})
case("log3-api-off", L3, {"storage.buckets": {"status": "api_off", "api": "storage.googleapis.com"},
                          "logging.sinks": ok([SINK_GCS])})
case("log3-buckets-absents", L3, {"logging.sinks": ok([SINK_GCS, SINK_LB_OTHER])}, ["storage.buckets"])
case("log3-buckets-null", L3, {"storage.buckets": ok(None), "logging.sinks": ok([SINK_GCS, SINK_LB_OTHER])})
case("log3-verrouille", L3, {"storage.buckets": GCS_LOCKED, "logging.buckets": LB_LOCKED,
                             "logging.sinks": ok([SINK_GCS, SINK_LB])})

# ------------------------------------------------------------------ LOG-004
L4 = ["LOG-004"]
METRICS = ok([
    {"name": "owner-changes", "filter": "(protoPayload.serviceName=\"cloudresourcemanager.googleapis.com\") AND "
                                        "(ProjectOwnership OR projectOwnerInvitee) OR (protoPayload.serviceData.policyDelta"
                                        ".bindingDeltas.role=\"roles/owner\")"},
    {"name": "audit-config", "filter": "protoPayload.serviceData.policyDelta.auditConfigDeltas:*"},
    {"name": "custom.roles", "filter": "resource.type=\"iam_role\" AND protoPayload.methodName=\"google.iam.admin.v1.UpdateRole\""},
    {"name": "fw-changes", "filter": "resource.type=\"gce_firewall_rule\""},
    {"name": "Route-Changes", "filter": "resource.type=\"gce_route\""},
    {"name": "net", "filter": "resource.type=\"gce_network\" AND protoPayload.methodName:\"compute.networks.insert\""},
    {"name": "gcs/iam", "filter": "resource.type=\"gcs_bucket\" AND protoPayload.methodName=\"storage.setIamPermissions\""},
    {"name": "sql-upd", "filter": "protoPayload.methodName=\"cloudsql.instances.update\""},
    {"name": "vm changes", "filter": "resource.type=\"gce_instance\" AND protoPayload.methodName:\"compute.instances.insert\""},
])


def thr(f):
    return {"conditionThreshold": {"filter": f}}


ALERTS = ok([
    {"enabled": True, "conditions": [
        thr("metric.type=\"logging.googleapis.com/user/owner-changes\" AND resource.type=\"global\""),
        {"conditionAbsent": {"filter": "metric.type=\"logging.googleapis.com/user/audit-config\""}}]},
    {"enabled": False, "conditions": [thr("metric.type=\"logging.googleapis.com/user/custom.roles\"")]},
    {"conditions": [
        thr("metric.type = 'logging.googleapis.com/user/fw-changes'"),
        thr("metric.type=\"logging.googleapis.com/user/route-changes\""),
        {"conditionMonitoringQueryLanguage": {"query": "fetch global\n| metric 'logging.googleapis.com/user/sql-upd'\n"
                                                       "| every 1m"}},
        {"conditionPrometheusQueryLanguage": {"query": "sum(rate(logging_googleapis_com:user_gcs_iam[5m])) > 0 or "
                                                       "logging_googleapis_com:user_vm_changes > 0"}},
        thr("metric.type=\"logging.googleapis.com/user/net-changes\""),
        thr(12345), {"conditionThreshold": None}, {"conditionAbsent": {"filter": None}},
        {"conditionMonitoringQueryLanguage": {}}]},
    {"enabled": True, "conditions": None},
    {"enabled": None, "conditions": [thr("logging.googleapis.com/user/net")]},
])
case("log4-references", L4, {"logging.metrics": METRICS, "monitoring.alert_policies": ALERTS})
case("log4-filtre-liste", L4, {"logging.metrics": METRICS, "monitoring.alert_policies": ok([{"conditions": [
    thr(["logging.googleapis.com/user/net", {"k": "logging.googleapis.com/user/custom.roles"}])]}])})
case("log4-blancs-unicode", L4, {"logging.metrics": METRICS, "monitoring.alert_policies": ok([{"conditions": [
    thr("metric.type=logging.googleapis.com/user/fw-changes x"), thr("logging.googleapis.com/user/sql-upd​"),
    thr("logging.googleapis.com/user/net　y"), thr("logging.googleapis.com/user/audit-config\x1cz"),
    thr("logging.googleapis.com/user/owner-changes\x85"), thr("logging.googleapis.com/user/gcs/iam|x"),
    thr("(logging.googleapis.com/user/Route-Changes)"),
    thr("logging.googleapis.com/user/custom.roles,logging.googleapis.com/user/vm changes")]}])})
case("log4-promql-casse", L4, {"logging.metrics": METRICS, "monitoring.alert_policies": ok([{"conditions": [
    {"conditionPrometheusQueryLanguage": {"query": "logging_googleapis_com:user_Route_Changes + "
                                                   "logging_googleapis_com:user_custom_roles + "
                                                   "logging_googleapis_com:user_owner-changes"}}]}])})
case("log4-conditions-dict", L4, {"logging.metrics": METRICS, "monitoring.alert_policies": ok([{"conditions": {"a": 1}}])})
case("log4-condition-chaine", L4, {"logging.metrics": METRICS, "monitoring.alert_policies": ok([{"conditions": ["x"]}])})
case("log4-cle-non-dict", L4, {"logging.metrics": METRICS,
                               "monitoring.alert_policies": ok([{"conditions": [{"conditionThreshold": "abc"}]}])})
case("log4-cle-fausses", L4, {"logging.metrics": METRICS, "monitoring.alert_policies": ok([{"conditions": [
    {"conditionThreshold": "", "conditionAbsent": 0, "conditionMonitoringQueryLanguage": [],
     "conditionPrometheusQueryLanguage": {}}]}])})
case("log4-alertes-dict", L4, {"logging.metrics": METRICS, "monitoring.alert_policies": ok({"x": 1})})
case("log4-alertes-dict-vide", L4, {"logging.metrics": METRICS, "monitoring.alert_policies": ok({})})
case("log4-alerte-non-dict", L4, {"logging.metrics": METRICS, "monitoring.alert_policies": ok(["policy"])})
case("log4-alertes-nombre", L4, {"logging.metrics": METRICS, "monitoring.alert_policies": ok(5)})
case("log4-alertes-null", L4, {"logging.metrics": METRICS, "monitoring.alert_policies": ok(None)})
case("log4-alertes-api-off", L4, {"logging.metrics": METRICS, "monitoring.alert_policies":
                                  {"status": "api_off", "api": "monitoring.googleapis.com"}})
case("log4-alertes-illisibles-tout-present", L4, {"logging.metrics": METRICS, "monitoring.alert_policies": denied()})
case("log4-metrique-nom-null", L4, {"logging.metrics": ok([{"name": None, "filter": "resource.type=gce_route"}])})
case("log4-metrique-nom-nombre-hors-jeu", L4, {"logging.metrics": ok([{"name": 5, "filter": "x"}])})
case("log4-metrics-dict", L4, {"logging.metrics": ok({"a": 1})})
case("log4-metrics-dict-vide", L4, {"logging.metrics": ok({})})
case("log4-metrique-non-dict", L4, {"logging.metrics": ok(["abc"])})
case("log4-metrique-filtre-nombre", L4, {"logging.metrics": ok([{"name": "n", "filter": 5}])})

# ------------------------------------------------------------------ SRV-003
S3 = ["SRV-003"]
SVC = "projects/demo-shop-prod/locations/europe-west1/services"
RUN = ok([{"name": f"{SVC}/order-webhook", "labels": {"goog-managed-by": "cloudfunctions"},
           "template": {"containers": [{"env": [{"name": "API_KEY", "value": "AIza" "SyA1234567890abcdefghijklmnopqrstuv"}]}]}},
          {"name": f"{SVC}/shop-front", "template": {"containers": [{"env": [{"name": "NODE_ENV", "value": "production"}]}]}}])
FN = ok([{"name": "projects/demo-shop-prod/locations/europe-west1/functions/order-webhook", "buildConfig": {"runtime": "python312"},
          "serviceConfig": {"environmentVariables": {"LOG_LEVEL": "info"}}}])
NO_AE = {"appengine.versions:default": ok([])}
case("srv3-gen2-ignore", S3, {"run.services": RUN, "functions.list": FN, **NO_AE})
case("srv3-fonctions-illisibles", S3, {"run.services": RUN, "functions.list": denied(), **NO_AE})
case("srv3-fonctions-null", S3, {"run.services": RUN, "functions.list": ok(None), **NO_AE})
case("srv3-fonctions-vides", S3, {"run.services": RUN, "functions.list": ok([]), **NO_AE})
case("srv3-labels-chaine", S3, {"run.services": ok([{"name": f"{SVC}/x", "labels": "x"}]), "functions.list": FN, **NO_AE})
case("srv3-labels-chaine-fonctions-illisibles", S3, {"run.services": ok([{"name": f"{SVC}/x", "labels": "x"}]),
                                                     "functions.list": denied(), **NO_AE})
case("srv3-labels-null", S3, {"run.services": ok([{"name": f"{SVC}/x", "labels": None}]), "functions.list": FN, **NO_AE})
case("srv3-tout-gen2", S3, {"run.services": ok([RUN["data"][0]]), "functions.list": ok([]), **NO_AE})


# ------------------------------------------------------------------ SRV-005
def fns(*rts):
    out = []
    for i, rt in enumerate(rts):
        f = {"name": f"projects/demo-shop-prod/locations/europe-west1/functions/f{i}"}
        if rt == "<sans buildConfig>":
            pass
        elif rt == "<buildConfig null>":
            f["buildConfig"] = None
        elif rt == "<sans runtime>":
            f["buildConfig"] = {}
        else:
            f["buildConfig"] = {"runtime": rt}
        out.append(f)
    return {"functions.list": ok(out)}


S5 = ["SRV-005"]
case("srv5-calendrier", S5, fns("nodejs20", "go125", "dotnet8", "php82", "php82", "go126", "java17", "python313",
                                "custom1", None, "<sans buildConfig>", "<buildConfig null>", "<sans runtime>"))
case("srv5-pass", S5, fns("java17", "python312", "php82", "go126", "<sans buildConfig>", "<sans runtime>"))
case("srv5-pass-loin", S5, fns("python313", "nodejs24"))
case("srv5-pass-null", S5, fns("java17", None))
case("srv5-liste", S5, fns(["x"], "nodejs20"))
case("srv5-dict", S5, fns({"a": 1}, "nodejs20"))
case("srv5-nombre-fail", S5, fns(5, True, "nodejs20"))
case("srv5-echeance-jour", S5, fns("nodejs20", "nodejs22"), meta={"collected_at": "2026-04-30T12:00:00Z"})
case("srv5-aucune", S5, {"functions.list": ok([])})


def outcome(raw, ids, domains):
    _, results, coverage = run_checks(raw, show_secrets=False, domains=domains)
    out = {}
    for r in results:
        if r["id"] in ids:
            out[r["id"]] = {"kind": "result", "status": r["status"], "observed": r["observed"],
                            "evidence": r["evidence"], "notes": r["notes"], "proof": r["proof"]}
            if "details" in r:  # lignes de détail (2.8.0) : seulement si présentes
                out[r["id"]]["details"] = r["details"]
    for c in coverage:
        if c["id"] in ids:
            out[c["id"]] = {"kind": "coverage", "status": c["status"], "key": c["key"],
                            "error": c["error"] if c["status"] != "bug" else ""}
    return json.loads(json.dumps(out, ensure_ascii=False))


def build(cs):
    raw = copy.deepcopy(BASES[cs["base"]])
    for k in cs["del"]:
        raw["calls"].pop(k, None)
    raw["calls"].update(copy.deepcopy(cs["set"]))
    raw["meta"].update(cs["meta"])
    return raw


def main():
    for cs in CASES:
        cs["expected"] = outcome(build(cs), set(cs["ids"]), cs["domains"])
    path = os.path.join(HERE, "corrections.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump({"cases": CASES}, f, ensure_ascii=False, indent=1)
    print(f"{len(CASES)} cas -> {path}")


if __name__ == "__main__":
    main()
