#!/usr/bin/env python3
"""Cas faits main des corrections du 2026-12-04 (GCS-001 : contrainte storage.publicAccessPrevention et ACL par
défaut ; SQL-008 : calendrier Cloud SQL ; KMS-001 : politiques illisibles), résultats du moteur Python de référence.

Chaque cas part d'une collecte de référence (testdata/raw_<base>.json), remplace (set) ou supprime (del) des clés de
« calls », complète « meta », et enregistre le résultat Python des contrôles listés (ids). Le test Go
(corrections_test.go) rejoue les mêmes cas.

Usage (depuis gcpaudit/go) : python3 internal/checks/data/testdata/gen_corrections.py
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


# ------------------------------------------------------------------ GCS-001
PAP_ON = ok({"spec": {"rules": [{"enforce": True}]}}, api="v2")
PAP_OFF = ok({"spec": {"rules": [{"enforce": False}]}}, api="v2")
PUB = ok({"bindings": [{"role": "roles/storage.objectViewer", "members": ["allUsers", "user:a@example.com"]}]})
PUB_AUTH = ok({"bindings": [{"role": "roles/storage.objectAdmin", "members": ["allAuthenticatedUsers"]}]})
NOPUB = ok({"bindings": [{"role": "roles/storage.objectViewer", "members": ["user:a@example.com"]}]})
ACL_PUB = ok({"items": [{"entity": "allUsers", "role": "READER"}, {"entity": "project-owners-1", "role": "OWNER"}]})
ACL_AUTH = ok({"items": [{"entity": "allAuthenticatedUsers", "role": "OWNER"}]})


def bucket(name, pap="<absent>"):
    b = {"name": name, "location": "EU"}
    if pap != "<absent>":
        b["iamConfiguration"] = {"publicAccessPrevention": pap}
    return b


def buckets(*specs):
    """specs : (nom, pap, politique IAM ou None, ACL par défaut ou None)."""
    s = {"storage.buckets": ok([bucket(n, p) for n, p, _, _ in specs])}
    for n, _, pol, acl in specs:
        if pol is not None:
            s[f"storage.iam:{n}"] = pol
        if acl is not None:
            s[f"storage.default_acl:{n}"] = acl
    return s


DEL_ACL = ["storage.default_acl:demo-shop-backups"]
case("gcs-pap-org-appliquee", ["GCS-001"], {"orgpolicy:storage.publicAccessPrevention": PAP_ON, **buckets(
    ("b-inherited", "inherited", PUB, None), ("b-unspecified", "unspecified", PUB, denied()),
    ("b-enforced", "enforced", PUB_AUTH, ACL_AUTH), ("b-absent", "<absent>", PUB, ACL_PUB),
    ("b-autre", "foo", PUB, ACL_PUB), ("b-vide", "", NOPUB, ACL_PUB))}, DEL_ACL)
case("gcs-pap-org-tout-bloque", ["GCS-001"], {"orgpolicy:storage.publicAccessPrevention": PAP_ON, **buckets(
    ("b-inherited", "inherited", PUB, ACL_PUB), ("b-enforced", "enforced", PUB, ACL_AUTH))}, DEL_ACL)
case("gcs-pap-org-non-appliquee", ["GCS-001"], {"orgpolicy:storage.publicAccessPrevention": PAP_OFF, **buckets(
    ("b-inherited", "inherited", PUB, ACL_PUB), ("b-enforced", "enforced", PUB, ACL_PUB),
    ("b-absent", "<absent>", NOPUB, ACL_PUB))}, DEL_ACL)
case("gcs-pap-org-illisible", ["GCS-001"], {"orgpolicy:storage.publicAccessPrevention": denied(), **buckets(
    ("b-inherited", "inherited", PUB, None), ("b-enforced", "enforced", PUB, ok(None)))}, DEL_ACL)
case("gcs-pap-org-illisible-bloque", ["GCS-001"], {"orgpolicy:storage.publicAccessPrevention": denied(), **buckets(
    ("b-enforced", "enforced", PUB, ACL_AUTH), ("b-prive", "inherited", NOPUB, denied()))}, DEL_ACL)
case("gcs-pap-org-absente", ["GCS-001"], {**buckets(("b-inherited", "inherited", PUB, None))},
     DEL_ACL + ["orgpolicy:storage.publicAccessPrevention"])
case("gcs-pap-org-v1", ["GCS-001"], {"orgpolicy:storage.publicAccessPrevention":
                                     ok({"booleanPolicy": {"enforced": True}}, api="v1"),
                                     **buckets(("b-unspecified", "unspecified", PUB, ACL_PUB))}, DEL_ACL)
case("gcs-acl-illisibles", ["GCS-001"], {**buckets(
    ("b1", "enforced", NOPUB, denied()), ("b2", "enforced", NOPUB, {"status": "notfound", "http": 404, "error": "x"}),
    ("b3", "enforced", NOPUB, None))}, DEL_ACL)
case("gcs-pap-null-public", ["GCS-001"], {**buckets(("b-null", None, PUB, None))}, DEL_ACL)
case("gcs-pap-nombre-public-org", ["GCS-001"], {"orgpolicy:storage.publicAccessPrevention": PAP_ON,
                                                **buckets(("b-num", 5, PUB, None))}, DEL_ACL)
case("gcs-pap-nombre-sans-public", ["GCS-001"], {**buckets(("b-num", 5, NOPUB, ACL_PUB))}, DEL_ACL)
case("gcs-pap-liste-acl-org", ["GCS-001"], {"orgpolicy:storage.publicAccessPrevention": PAP_ON,
                                            **buckets(("b-list", ["x"], NOPUB, ACL_PUB))}, DEL_ACL)

# ------------------------------------------------------------------ SQL-008
def sql(*versions):
    out = []
    for i, v in enumerate(versions):
        inst = {"name": f"i{i}", "region": "europe-west1", "settings": {}}
        if v != "<absent>":
            inst["databaseVersion"] = v
        out.append(inst)
    return {"sql.instances": ok(out)}


case("sql-calendrier", ["SQL-008"], sql("POSTGRES_13", "MYSQL_8_0", "MYSQL_8_0", "POSTGRES_14", "SQLSERVER_2019_STANDARD",
                                        "POSTGRES_18", "MYSQL_5_6", "<absent>", "SQLSERVER_2017", "POSTGRES_9_6"))
case("sql-supportees", ["SQL-008"], sql("POSTGRES_16", "MYSQL_8_0", "SQLSERVER_2022_EXPRESS", "POSTGRES_17"))
case("sql-supportees-loin", ["SQL-008"], sql("POSTGRES_17", "SQLSERVER_2025_ENTERPRISE"))
case("sql-version-null", ["SQL-008"], sql("POSTGRES_16", None))
case("sql-version-nombre", ["SQL-008"], sql(13))
case("sql-echeance-jour", ["SQL-008"], sql("MYSQL_5_7", "POSTGRES_13", "MYSQL_8_0"),
     meta={"collected_at": "2025-02-01T00:00:00Z"})
case("sql-veille-echeance", ["SQL-008"], sql("MYSQL_5_7", "POSTGRES_13"), meta={"collected_at": "2025-01-31T23:59:59Z"})
case("sql-date-seule", ["SQL-008"], sql("POSTGRES_13", "POSTGRES_14"), meta={"collected_at": "2026-08-05"})
case("sql-vide", ["SQL-008"], {"sql.instances": ok([])})

# ------------------------------------------------------------------ KMS-001
RING = "projects/demo-shop-prod/locations/europe-west1/keyRings/shop"
K_APP, K_DB = f"{RING}/cryptoKeys/app", f"{RING}/cryptoKeys/db"
KPUB = ok({"bindings": [{"role": "roles/cloudkms.cryptoKeyDecrypter", "members": ["allUsers"]}]})
case("kms-iam-illisibles", ["KMS-001"], {f"kms.ring_iam:{RING}": denied(), f"kms.key_iam:{K_APP}": denied()},
     [f"kms.key_iam:{K_DB}"])
case("kms-iam-partiel-public", ["KMS-001"], {f"kms.ring_iam:{RING}": denied(), f"kms.key_iam:{K_APP}": KPUB})
case("kms-iam-partiel", ["KMS-001"], {}, [f"kms.key_iam:{K_DB}"])
case("kms-iam-null", ["KMS-001"], {f"kms.ring_iam:{RING}": ok(None), f"kms.key_iam:{K_DB}": KPUB})
case("kms-iam-cles-illisibles", ["KMS-001"], {f"kms.keys:{RING}": denied()})
case("kms-iam-cles-illisibles-anneau-illisible", ["KMS-001"], {f"kms.keys:{RING}": denied(),
                                                               f"kms.ring_iam:{RING}": denied()})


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
