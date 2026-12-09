#!/usr/bin/env python3
"""Cas limites des contrôles de checks/data.py (branches non exercées par testdata/parity.json) :
collectes construites à la main + résultats attendus du moteur Python de référence -> edge.json.

Usage (depuis n'importe où, avec le Python du moteur de référence) :
    python3 gcpaudit/go/internal/checks/data/testdata/gen_edge.py
"""
from __future__ import annotations

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PYSRC = os.path.abspath(os.path.join(HERE, "..", "..", "..", "..", ".."))
sys.path.insert(0, PYSRC)

from gcpaudit.model import run_checks  # noqa: E402

IDS = ["GCS-001", "GCS-002", "GCS-003", "GCS-004", "SQL-001", "SQL-002", "SQL-003", "SQL-004", "SQL-005", "SQL-006",
       "SQL-007", "SQL-008", "BQ-001", "BQ-002", "KMS-001", "KMS-002", "KMS-003", "SM-001", "SM-002", "SM-003"]

META = {"tool": "gcpaudit", "version": "edge", "project": "edge-proj", "project_number": "42",
        "collected_at": "2026-12-02T09:00:00Z"}


def ok(data, **extra):
    return {"status": "ok", "data": data, **extra}


DENIED = {"status": "denied", "http": 403, "error": "refusé"}


def pap(enforce):
    return ok({"spec": {"rules": [{"enforce": enforce}]}}, api="v2")


def base():
    return {
        "crm.project": ok({"projectId": "edge-proj", "projectNumber": "42"}),
        "crm.iam": ok({"bindings": [
            {"role": "roles/cloudkms.admin", "members": ["user:a@example.com", "serviceAccount:service-42@gcp-sa-x.iam.gserviceaccount.com"]},
            {"role": "roles/cloudkms.cryptoKeyDecrypter", "members": ["user:a@example.com", "serviceAccount:service-42@gcp-sa-x.iam.gserviceaccount.com"]},
            {"role": "roles/secretmanager.secretAccessor", "members": ["user:b@example.com"]},
        ]}),
    }


B_OK = {"iamConfiguration": {"uniformBucketLevelAccess": {"enabled": True}, "publicAccessPrevention": "enforced"},
        "versioning": {"enabled": True}}

PG_OK_FLAGS = [{"name": "log_connections", "value": "on"}, {"name": "log_disconnections", "value": "ON"},
               {"name": "log_statement", "value": "ddl"}, {"name": "cloudsql.enable_pgaudit", "value": "true"}]
MS_OK_FLAGS = [{"name": "remote access", "value": "off"}, {"name": "3625", "value": "on"}]


def sql(name, ver, ipc=None, flags=None, backup=True, **kw):
    s = {"ipConfiguration": ipc if ipc is not None else {"ipv4Enabled": False, "sslMode": "ENCRYPTED_ONLY"},
         "backupConfiguration": {"enabled": backup}}
    if flags is not None:
        s["databaseFlags"] = flags
    return {"name": name, "databaseVersion": ver, "region": "europe-west1", "settings": s, **kw}


CASES = {
    # ------------------------------------------------------------------ Cloud Storage
    "gcs-contrainte-appliquee": {
        "storage.buckets": ok([{"name": "b1", **B_OK}, {"name": "b2", **B_OK, "retentionPolicy": {"retentionPeriod": "86400"}},
                               {"name": "b3", "iamConfiguration": {"uniformBucketLevelAccess": {"enabled": True}}, "versioning": {"enabled": True}}]),
        "storage.iam:b1": ok({"bindings": [{"role": "roles/storage.objectViewer", "members": ["allUsers"]}]}),
        "storage.iam:b2": ok({"bindings": [{"role": None, "members": ["allAuthenticatedUsers", "user:x@example.com"]}]}),
        "storage.iam:b3": ok({}),
        "storage.default_acl:b2": ok({"items": [{"entity": "allUsers", "role": "READER"}, {"entity": "allAuthenticatedUsers"},
                                                {"entity": "project-owners-42", "role": "OWNER"}]}),
        "orgpolicy:storage.publicAccessPrevention": pap(True),
    },
    "gcs-pap-buckets-seulement": {
        "storage.buckets": ok([{"name": "b1", **B_OK}, {"name": "b2", **B_OK, "versioning": {"enabled": False},
                                                         "retentionPolicy": {"retentionPeriod": "86400"}},
                               {"name": "b3", **B_OK, "versioning": None, "retentionPolicy": None}]),
        "storage.iam:b1": ok({"bindings": [{"role": "roles/storage.objectViewer", "members": ["allUsers"]}]}),
        "storage.iam:b2": DENIED,
        "storage.iam:b3": ok(None),
        "orgpolicy:storage.publicAccessPrevention": pap(False),
    },
    "gcs-contrainte-illisible-protege": {
        "storage.buckets": ok([{"name": "b1", **B_OK}]),
        "storage.iam:b1": ok({"bindings": []}),
        "orgpolicy:storage.publicAccessPrevention": DENIED,
    },
    "gcs-contrainte-illisible-non-protege": {
        "storage.buckets": ok([{"name": 7, "iamConfiguration": None}, {"name": 7.0, "iamConfiguration": {}}]),
        "storage.iam:7": ok({"bindings": [{"role": "r", "members": ["allUsers"]}]}),
        "storage.iam:7.0": ok({"bindings": [{"role": "r", "members": {"allUsers": 1}}]}),
    },
    "gcs-noms-booleens": {
        "storage.buckets": ok([{"name": True}, {"name": 1}, {"name": False}]),
        "storage.iam:True": ok({"bindings": [{"role": "r", "members": ["allUsers"]}]}),
        "storage.iam:1": ok({"bindings": [{"role": "r", "members": ["allUsers"]}]}),
        "storage.iam:False": ok({"bindings": [{"role": "r", "members": ["allUsers"]}]}),
    },
    "gcs-ubla-null": {
        "storage.buckets": ok([{"name": "b1", "iamConfiguration": {"uniformBucketLevelAccess": None}}]),
        "storage.iam:b1": ok({}),
    },
    "gcs-buckets-null": {"storage.buckets": ok(None)},
    "gcs-buckets-dict": {"storage.buckets": ok({"b1": {"name": "b1"}})},
    "gcs-buckets-str": {"storage.buckets": ok("b1")},
    "gcs-buckets-zero": {"storage.buckets": ok(0)},
    "gcs-buckets-nombre": {"storage.buckets": ok(3)},
    "gcs-acl-mal-formee": {
        "storage.buckets": ok([{"name": "b1", **B_OK}]),
        "storage.iam:b1": ok({}),
        "storage.default_acl:b1": ok({"items": [{"role": "READER", "entity": "allUsers"}, "x"]}),
    },
    "gcs-politique-liste": {
        "storage.buckets": ok([{"name": "b1", **B_OK}]),
        "storage.iam:b1": ok(["x"]),
    },
    # ------------------------------------------------------------------ Cloud SQL
    "sql-conforme": {
        "sql.instances": ok([
            sql("pg", "POSTGRES_15", {"ipv4Enabled": False, "requireSsl": True}, PG_OK_FLAGS),
            sql("my", "MYSQL_8_0", None, [{"name": "skip_show_database", "value": True}]),
            sql("ms", "SQLSERVER_2019_STANDARD", {"ipv4Enabled": False, "sslMode": "ENCRYPTED_ONLY",
                                                   "authorizedNetworks": [{"value": "10.0.0.0/8", "name": "corp"},
                                                                          {"value": "192.168.1.1"}]},
                MS_OK_FLAGS + [{"name": "user options", "value": ""}, {"name": "user connections", "value": 0}]),
            sql("ms2", "SQLSERVER_2022_ENTERPRISE", {"ipv4Enabled": False, "sslMode": "ENCRYPTED_ONLY"}, MS_OK_FLAGS + [{"name": "user options"}]),
            sql("ms3", "SQLSERVER_2022_ENTERPRISE", None, MS_OK_FLAGS),
            sql("rep", "POSTGRES_16", None, PG_OK_FLAGS + [{"name": "log_min_duration_statement", "value": -1}], backup=False,
                instanceType="READ_REPLICA_INSTANCE"),
        ]),
    },
    "sql-non-conforme": {
        "sql.instances": ok([
            sql("my5", "MYSQL_5_7", {"ipv4Enabled": True, "authorizedNetworks": [
                {"value": "1.2.3.4/7", "name": "large"}, {"value": "::/0"}, {"value": "10.0.0.0/ 8 "}, {"value": "1.0.0.0/0_7"},
                {"value": "x/-1", "name": "neg"}, {"value": "1.2.3.4"}, {"value": "1.2.3.0/２４"}]},
                [{"name": "skip_show_database", "value": "off"}, {"name": "skip_show_database", "value": 1}],
                ipAddresses=[{"type": "PRIVATE", "ipAddress": "10.1.1.1"}, {"type": "PRIMARY", "ipAddress": "34.1.1.1"},
                             {"type": "PRIMARY", "ipAddress": "34.1.1.2"}]),
            sql("my56", "MYSQL_5_6", {"ipv4Enabled": True, "requireSsl": False}, None),
            sql("pg12", "POSTGRES_12\n", {"ipv4Enabled": False}, [
                {"name": "log_min_messages", "value": "PANİC"}, {"name": "log_connections"}, {"name": None, "value": "x"},
                {"name": "log_min_duration_statement", "value": -1.0}, {"name": "log_statement", "value": ["ddl"]},
                {"name": "log_error_verbosity", "value": "TERSE"}], backup=False),
            sql("ms", "SQLSERVER_2017_STANDARD", {"requireSsl": True, "sslMode": "ALLOW_UNENCRYPTED_AND_ENCRYPTED"}, [
                {"name": "user options", "value": "x"}, {"name": "user connections", "value": 0.0},
                {"name": "remote access", "value": False}, {"name": "3625", "value": 1}]),
            {"name": "nu", "settings": {}},
        ]),
    },
    "sql-null": {"sql.instances": ok(None)},
    "sql-version-null": {"sql.instances": ok([sql("x", None)])},
    "sql-settings-null": {"sql.instances": ok([{"name": "x", "databaseVersion": "MYSQL_8_0", "settings": None}])},
    "sql-ip-null": {"sql.instances": ok([sql("x", "MYSQL_8_0", {"ipv4Enabled": True}, ipAddresses=[{"type": "PRIMARY"}])])},
    "sql-reseau-null": {"sql.instances": ok([sql("x", "MYSQL_8_0", {"authorizedNetworks": [{"value": None}]})])},
    "sql-reseau-invalide": {"sql.instances": ok([sql("x", "MYSQL_8_0", {"authorizedNetworks": [{"value": "a/b"}]})])},
    "sql-reseau-liste": {"sql.instances": ok([sql("x", "MYSQL_8_0", {"authorizedNetworks": [{"value": ["0.0.0.0/0"]}]})])},
    "sql-flag-nom-liste": {"sql.instances": ok([sql("x", "MYSQL_8_0", None, [{"name": ["a"], "value": 1}])])},
    "sql-instances-dict": {"sql.instances": ok({"x": 1})},
    # ------------------------------------------------------------------ BigQuery
    "bq-public-partiel": {
        "bigquery.datasets": ok([{"datasetReference": {"datasetId": "a"}}, {"datasetReference": {"datasetId": "b"}},
                                 {"datasetReference": {"datasetId": "c"}}]),
        "bigquery.dataset:a": ok({"access": [{"role": "READER", "iamMember": "allUsers"}, {"specialGroup": "projectReaders"},
                                             {"specialGroup": "", "iamMember": "allAuthenticatedUsers"}],
                                  "defaultEncryptionConfiguration": {"kmsKeyName": "k"}}),
        "bigquery.dataset:b": DENIED,
        "bigquery.dataset:c": ok({"access": None, "defaultEncryptionConfiguration": None}),
    },
    "bq-null": {"bigquery.datasets": ok(None)},
    "bq-ref-mal-formee": {"bigquery.datasets": ok([{"datasetReference": None}])},
    # ------------------------------------------------------------------ KMS
    "kms-complet": {
        "kms.keyrings": ok([{"name": "projects/p/locations/l/keyRings/r1"}, {"name": "projects/p/locations/l/keyRings/r2"}],
                           failed_locations=["us-east1", "asia-east1"]),
        "kms.keys:projects/p/locations/l/keyRings/r1": ok([
            {"name": "projects/p/locations/l/keyRings/r1/cryptoKeys/k90", "purpose": "ENCRYPT_DECRYPT", "primary": {"state": "ENABLED"},
             "rotationPeriod": "7776000s"},
            {"name": "projects/p/locations/l/keyRings/r1/cryptoKeys/k91", "purpose": "ENCRYPT_DECRYPT", "primary": {"state": "ENABLED"},
             "rotationPeriod": "7776001.5s", "versionTemplate": {"protectionLevel": "HSM"}},
            {"name": "projects/p/locations/l/keyRings/r1/cryptoKeys/k365", "purpose": "ENCRYPT_DECRYPT", "primary": {"state": "ENABLED"},
             "rotationPeriod": "31536000ss", "versionTemplate": {}},
            {"name": "k0", "purpose": "ENCRYPT_DECRYPT", "primary": {"state": "ENABLED"}, "rotationPeriod": "0s"},
            {"name": "a/b", "purpose": "ENCRYPT_DECRYPT", "primary": {"state": "ENABLED"}, "versionTemplate": None},
            {"name": "x/y/z", "purpose": "ENCRYPT_DECRYPT", "primary": {"state": "ENABLED"}, "rotationPeriod": "99999999999999999999999s"},
            {"name": "souligne", "purpose": "ENCRYPT_DECRYPT", "primary": {"state": "ENABLED"}, "rotationPeriod": "1_000_000_000s"},
            {"name": "espace", "purpose": "ENCRYPT_DECRYPT", "primary": {"state": "ENABLED"}, "rotationPeriod": "+86400 s"},
            {"name": "sign", "purpose": "ASYMMETRIC_SIGN", "primary": None},
            {"name": "off", "purpose": "ENCRYPT_DECRYPT", "primary": {"state": "DISABLED"}},
        ]),
        "kms.keys:projects/p/locations/l/keyRings/r2": DENIED,
        "kms.ring_iam:projects/p/locations/l/keyRings/r1": ok({"bindings": [{"role": "roles/cloudkms.viewer", "members": ["allUsers"]}]}),
        "kms.key_iam:k0": ok({"bindings": [{"members": ["allAuthenticatedUsers"]}]}),
    },
    "kms-rotation-conforme": {
        "kms.keyrings": ok([{"name": "r1"}], failed_locations={"l": 1}),
        "kms.keys:r1": ok([{"name": "r1/k", "purpose": "ENCRYPT_DECRYPT", "primary": {"state": "ENABLED"}, "rotationPeriod": "86400s"}]),
    },
    "kms-cles-null": {
        "kms.keyrings": ok([{"name": "r1"}]),
        "kms.keys:r1": ok(None),
    },
    "kms-trousseaux-vides": {"kms.keyrings": ok([])},
    "kms-trousseaux-null": {"kms.keyrings": ok(None)},
    "kms-tous-illisibles": {"kms.keyrings": ok([{"name": "r1"}, {"name": "r2"}]), "kms.keys:r1": DENIED},
    "kms-regions-nombre": {"kms.keyrings": ok([{"name": "r1"}], failed_locations=3), "kms.keys:r1": ok([])},
    "kms-rotation-invalide": {
        "kms.keyrings": ok([{"name": "r1"}]),
        "kms.keys:r1": ok([{"name": "r1/k", "purpose": "ENCRYPT_DECRYPT", "primary": {"state": "ENABLED"}, "rotationPeriod": "abc"}]),
    },
    **{f"kms-rotation-{n}": {
        "kms.keyrings": ok([{"name": "r1"}]),
        "kms.keys:r1": ok([{"name": "r1/k", "purpose": "ENCRYPT_DECRYPT", "primary": {"state": "ENABLED"}, "rotationPeriod": rp}]),
    } for n, rp in (("souligne-double", "1__0s"), ("souligne-initial", "_10s"), ("souligne-final", "10_s"),
                    ("signe-seul", "-s"), ("trop-long", "1" * 4301 + "s"), ("limite-longueur", "9" * 4300 + "s"))},
    # ------------------------------------------------------------------ Secret Manager
    "sm-complet": {
        "secretmanager.secrets": ok([
            {"name": "projects/1/secrets/s1", "rotation": {"rotationPeriod": "100s"}},
            {"name": "projects/1/secrets/s2/", "createTime": "2025-01-10T00:00:00Z"},
            {"name": "projects/2/secrets/s1", "createTime": "2024-03-01T00:00:00Z"},
            {"name": "projects/1/secrets/s3", "createTime": ["a", "b"], "rotation": None},
            {"name": "", "createTime": "court"},
        ]),
        "secretmanager.iam:projects/1/secrets/s1": ok({"bindings": [{"role": "roles/secretmanager.secretAccessor",
                                                                      "members": ["allUsers", "allAuthenticatedUsers"]}]}),
        "secretmanager.iam:projects/1/secrets/s2/": DENIED,
    },
    "sm-null": {"secretmanager.secrets": ok(None)},
    "sm-date-null": {"secretmanager.secrets": ok([{"name": "s", "createTime": None}]), "secretmanager.iam:s": ok({})},
    "sm-nom-nombre": {"secretmanager.secrets": ok([{"name": 5, "rotation": {"rotationPeriod": "1s"}}]),
                      "secretmanager.iam:5": ok({"bindings": [{"role": "r", "members": ["allUsers"]}]})},
}


def outcome(raw):
    _, results, coverage = run_checks(raw, show_secrets=False, domains=["example.com"])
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
    return out


def main():
    cases = []
    for name, calls in CASES.items():
        raw = json.loads(json.dumps({"meta": META, "calls": {**base(), **calls}}, ensure_ascii=False))
        cases.append({"name": name, "raw": raw, "expected": json.loads(json.dumps(outcome(raw), ensure_ascii=False))})
    with open(os.path.join(HERE, "edge.json"), "w", encoding="utf-8") as f:
        json.dump({"cases": cases}, f, ensure_ascii=False, indent=1)
    print(f"{len(cases)} cas écrits dans edge.json")


if __name__ == "__main__":
    main()
