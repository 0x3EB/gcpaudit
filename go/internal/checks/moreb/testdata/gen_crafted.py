#!/usr/bin/env python3
"""Collectes construites à la main pour exercer les branches de moreb (seconde partie de checks/more.py) que les
cas de testdata/parity.json n'atteignent pas ; écrit crafted.json (collecte + résultat attendu du moteur Python).

Usage (depuis n'importe où) : <python du venv de référence> internal/checks/moreb/testdata/gen_crafted.py
"""
from __future__ import annotations

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PYSRC = os.path.abspath(os.path.join(HERE, "..", "..", "..", "..", ".."))
sys.path.insert(0, PYSRC)

from gcpaudit.model import run_checks  # noqa: E402

IDS = ["CE-013", "CE-014", "CE-015", "CE-016", "CE-017", "CE-018", "CE-019", "CE-020", "CE-021", "CE-022", "CE-023",
       "CE-024", "CE-025", "GCS-005", "GCS-006", "GCS-007", "GCS-008", "SQL-009", "SQL-010", "SQL-011", "SQL-012",
       "SQL-013", "BQ-003", "LOG-008", "LOG-009", "GKE-015", "GKE-016", "GKE-017", "SRV-008", "SRV-009", "SRV-010",
       "AR-004", "NB-003", "KEY-004", "KEY-005"]

META = {"project": "p-test", "project_number": "42", "collected_at": "2026-12-02T09:00:00Z"}
Z = "https://www.googleapis.com/compute/v1/projects/p-test/zones/europe-west1-b"


def ok(data, **kw):
    return {"status": "ok", "data": data, **kw}


def inst(name, iid, **kw):
    return {"name": name, "id": iid, "zone": Z, **kw}


def win_disk():
    return {"deviceName": "boot", "autoDelete": False, "licenses": ["projects/windows-cloud/global/licenses/w"]}


def vuln(sev=None, score=None, cve=None):
    d = {}
    if sev is not None:
        d["severity"] = sev
    if score is not None:
        d["cvssV3"] = {"baseScore": score}
    if cve is not None:
        d["cve"] = cve
    return {"details": d}


def occ(uri, sev=None, eff=None, fix=None, sd=None, note=None):
    v = {}
    for k, x in (("severity", sev), ("effectiveSeverity", eff), ("fixAvailable", fix), ("shortDescription", sd)):
        if x is not None:
            v[k] = x
    o = {"vulnerability": v}
    if uri is not None:
        o["resourceUri"] = uri
    if note is not None:
        o["noteName"] = note
    return o


CASES = {}

# ---------------------------------------------------------------- Compute : cas variés (FAIL / INFO / notes)
CASES["compute-fail"] = {
    "compute.instances": ok([
        inst("vm-a", "1", deletionProtection=True, disks=[{"deviceName": "boot", "autoDelete": False}],
             networkInterfaces=[{"network": "global/networks/a"}, {"network": "global/networks/b/"}],
             scheduling={"automaticRestart": False, "onHostMaintenance": "TERMINATE"}, status="RUNNING",
             metadata={"items": [{"key": "enable-oslogin-2fa", "value": "TRUE"}]}),
        inst("vm-b", 2, deletionProtection=False, disks=[{"autoDelete": True}, {"deviceName": "data"}],
             networkInterfaces=[{"network": "n", "accessConfigs": [{"natIP": "1.2.3.4"}]}],
             scheduling={"provisioningModel": "SPOT"}, status="TERMINATED", lastStopTimestamp="2026-01-01T00:00:00Z"),
        inst("vm-c", "3", disks=[win_disk()], scheduling={"preemptible": True}, status="SUSPENDED"),
        inst("vm-d", "1", status="STOPPED", lastSuspendedTimestamp="2026-11-30T00:00:00Z", deletionProtection=True,
             disks=[]),
        inst("vm-e", "5", status="TERMINATED", lastStopTimestamp="garbage", disks=[{"deviceName": "", "autoDelete": 1}]),
        inst("gke-node", "6", labels={"goog-gke-node": ""}, status="TERMINATED"),
        inst("vm-f", "7", deletionProtection=True, disks=[{"deviceName": "auto"}], status="RUNNING"),
    ]),
    "compute.project": ok({"commonInstanceMetadata": {"items": [{"key": "enable-oslogin-2fa", "value": "false"}]}}),
    "compute.images": ok([{"name": "img1"}, {"name": "img2"}]),
    "compute.image_iam:img1": ok({"bindings": [{"role": "roles/compute.imageUser", "members": ["allUsers", "user:x@y"]},
                                               {"members": ["allAuthenticatedUsers"]}]}),
    "compute.migs": ok([
        {"name": "gke-x"},
        {"name": "mig-r", "region": "regions/europe-west1", "distributionPolicy": {"zones": [{"zone": "a"}, {"zone": "b"}]},
         "autoHealingPolicies": [{}], "instanceGroup": "x/instanceGroups/mig-r"},
        {"name": "mig-z", "zone": "zones/z1", "instanceGroup": "x/instanceGroups/mig-z", "autoHealingPolicies": []},
        {"name": None, "region": "regions/r2", "distributionPolicy": {"zones": [{"zone": "a"}]}},
    ]),
    "compute.backend_services": ok([{"backends": [{"group": "x/instanceGroups/mig-r"}, {}]}, {}]),
    "compute.disks": ok([
        {"name": "boot-a", "zone": Z, "users": [Z + "/instances/vm-a"],
         "sourceImage": "https://www.googleapis.com/compute/v1/projects/debian-cloud/global/images/debian-10-buster-v2023"},
        {"name": "boot-b", "zone": Z, "users": [Z + "/instances/vm-b"],
         "sourceImage": "https://x/projects/evil-proj/global/images/cos-stable-105-xyz"},
        {"name": "boot-c", "zone": Z, "users": [Z + "/instances/vm-c"],
         "sourceImage": "projects/p-test/global/images/windows-server-2012-r2"},
        {"name": "boot-d", "zone": Z, "users": [Z + "/instances/vm-d"], "sourceImage": "global/images/debian-10é"},
        {"name": "boot-e", "zone": Z, "users": [Z + "/instances/vm-e", Z + "/instances/vm-a"],
         "sourceImage": "projects/x/global/images/cos-6٣-foo"},
        {"name": "orphan", "region": "regions/r1", "sizeGb": "10", "lastDetachTimestamp": "2026-01-02T03:04:05Z",
         "creationTimestamp": "2025-01-01T00:00:00Z"},
        {"name": "orphan2", "zone": Z, "users": [], "sizeGb": 20},
        {"name": "no-image", "users": ["x/instances/vm-z"]},
        {"name": "ubu", "users": ["x/instances/vm-u"], "sourceImage": "projects/ubuntu-os-cloud/global/images/ubuntu-1804-x"},
        {"name": "rhel", "users": ["x/instances/vm-r"], "sourceImage": "projects/rhel-cloud/global/images/rhel-7-v1"},
        {"name": "sles", "users": ["x/instances/vm-s"], "sourceImage": "projects/suse-cloud/global/images/sles-12"},
        {"name": "cent", "users": ["x/instances/vm-ce"], "sourceImage": "projects/centos-cloud/global/images/centos-stream-8-v"},
        {"name": "deb9", "users": ["x/instances/vm-9"], "sourceImage": "projects/debian-cloud/global/images/debian-9a"},
    ]),
    "osconfig.vulns": ok([
        {"name": "projects/p/locations/z/instances/1/vulnerabilityReport", "vulnerabilities": [
            vuln("critical", 9.8, "CVE-1"), vuln("HIGH", 9.8, "CVE-0"), vuln("HIGH", 7, "CVE-2"), vuln("HIGH", 7.0, "CVE-2"),
            {"details": {}}, vuln("LOW", None, ""), vuln("MEDIUM", 5, "CVE-5"), vuln("HIGH", 0, "CVE-9"), {}]},
        {"name": "bogus"},
        {"name": "projects/p/locations/z/instances/2/x", "vulnerabilities": [vuln("MEDIUM")]},
        {"name": "projects/p/locations/z/instances/77/x", "vulnerabilities": [vuln("CRITICAL", 10, "CVE-X")]},
    ], failed_locations=["z1", "z2"]),
    "osconfig.patch_deployments": ok([
        {"name": "projects/p/patchDeployments/pd1", "recurringSchedule": {"frequency": "WEEKLY"},
         "lastExecuteTime": "2026-11-01T00:00:00Z"},
        {"name": "pd2", "recurringSchedule": None},
    ]),
    "osconfig.inventories": ok([{"name": "projects/p/locations/z/instances/1/inventory"}, {"name": "noinst"}]),
    "compute.snapshots": ok([
        {"name": "s1", "sourceDisk": "x/disks/boot-a", "creationTimestamp": "2026-01-01T00:00:00Z", "autoCreated": True},
        {"name": "s2", "creationTimestamp": "bad"},
        {"name": "s3", "creationTimestamp": "2026-11-01"},
        {"name": "s4", "creationTimestamp": "2020-02-29"},
    ]),
}

# ---------------------------------------------------------------- Compute : tout conforme
CASES["compute-pass"] = {
    "compute.instances": ok([
        inst("ok-1", "10", deletionProtection=True, disks=[{"deviceName": "boot", "autoDelete": False}],
             networkInterfaces=[{"network": "global/networks/a"}], scheduling={}, status="RUNNING",
             metadata={"items": [{"key": "enable-oslogin-2fa", "value": "yes"}]}),
    ]),
    "compute.images": ok([{"name": "i1"}]),
    "compute.image_iam:i1": ok({"bindings": [{"role": "roles/viewer", "members": ["user:a@b"]}]}),
    "compute.migs": ok([{"name": "mig", "region": "regions/r", "autoHealingPolicies": [{"healthCheck": "h"}],
                         "distributionPolicy": {"zones": [{}, {}]}, "instanceGroup": "x/instanceGroups/mig"}]),
    "compute.backend_services": ok([{"backends": [{"group": "y/instanceGroups/mig"}]}]),
    "compute.disks": ok([{"name": "boot", "users": ["x/instances/ok-1"],
                          "sourceImage": "https://x/projects/debian-cloud/global/images/debian-12-bookworm"},
                         {"name": "own", "users": ["x/instances/ok-2"],
                          "sourceImage": "https://x/projects/p-test/global/images/golden-2026"}]),
    "osconfig.vulns": ok([{"name": "projects/p/locations/z/instances/10/r", "vulnerabilities": [vuln("MEDIUM", 5, "CVE-M")]}]),
    "osconfig.patch_deployments": ok([{"name": "pd", "recurringSchedule": {}, "lastExecuteTime": ""}]),
    "osconfig.inventories": ok([{"name": "projects/p/locations/z/instances/10"}]),
    "compute.snapshots": ok([{"name": "recent", "creationTimestamp": "2026-11-20T00:00:00Z"}]),
}

# ---------------------------------------------------------------- Compute : vides / non applicables
CASES["compute-empty"] = {
    "compute.instances": ok([]),
    "compute.images": ok([]),
    "compute.migs": ok([{"name": "gke-only"}]),
    "compute.disks": ok([]),
    "osconfig.vulns": ok([]),
    "osconfig.patch_deployments": {"status": "api_off", "api": "osconfig.googleapis.com"},
    "compute.snapshots": ok([]),
}

# ---------------------------------------------------------------- Compute : erreurs de type, IAM illisible, API off
CASES["compute-errors"] = {
    "compute.instances": ok([
        inst("w", "1", disks=[win_disk(), {"deviceName": 5, "autoDelete": True}], status="RUNNING"),
    ]),
    "compute.images": ok([{"name": "a"}, {"name": "b"}]),
    "compute.image_iam:a": {"status": "denied", "http": 403, "error": "refusé"},
    "compute.migs": ok(None),
    "compute.disks": ok([{"name": "x", "users": ["i/instances/w"], "sourceImage": 12}]),
    "osconfig.vulns": ok([{"name": "a/instances/1/r", "vulnerabilities": [
        vuln("HIGH", "7.5", "A"), vuln("HIGH", "10.0", "B"), vuln("LOW", "7.5", "A")]}]),
    "osconfig.patch_deployments": {"status": "api_off", "api": "osconfig.googleapis.com"},
    "compute.snapshots": ok([{"creationTimestamp": "2020-01-01"}]),
}

CASES["compute-errors-2"] = {
    "compute.instances": ok([inst("v", "1", status="RUNNING", disks=[])] +
                            [inst(f"vm{n:02d}", str(100 + n), status="RUNNING", disks=[]) for n in range(35)]),
    "compute.disks": ok([{"name": "x", "users": ["i/instances/v"], "sourceImage": "projects/debian-cloud/global/images/d"},
                         {"users": []}]),
    "osconfig.vulns": ok([{"name": "a/instances/1/r", "vulnerabilities": [vuln("HIGH", "7.5", "A"), vuln("HIGH", 9, "B")]}]),
    "osconfig.patch_deployments": ok([]),
    "compute.images": ok([{"name": "z"}]),
    "compute.image_iam:z": ok(None),
}

CASES["compute-errors-3"] = {
    "compute.instances": ok([inst("v", "1", status="RUNNING", disks=[])]),
    "osconfig.vulns": ok([{"name": None}]),
    "osconfig.patch_deployments": ok([]),
    "osconfig.inventories": ok([{"name": None}]),
    "compute.disks": ok([{"name": "x", "users": [5], "sourceImage": "projects/a/global/images/b"}]),
    "compute.migs": ok([{"name": "m", "instanceGroup": 7}]),
}

# ---------------------------------------------------------------- données : FAIL / INFO
GEN = "generativelanguage.googleapis.com"
CASES["data-fail"] = {
    "storage.buckets": ok([
        {"name": "b1", "logging": {"logBucket": "l"}, "lifecycle": {"rule": [{}]},
         "encryption": {"defaultKmsKeyName": "k"}, "softDeletePolicy": {}},
        {"name": "b2", "softDeletePolicy": {"retentionDurationSeconds": "86400"}},
        {"name": "b3", "softDeletePolicy": {"retentionDurationSeconds": "0"}},
        {"name": "b4", "softDeletePolicy": {"retentionDurationSeconds": -5}},
        {"name": "b5", "softDeletePolicy": {"retentionDurationSeconds": 691200.0}},
        {"name": "b6", "softDeletePolicy": {"retentionDurationSeconds": True}},
        {"name": "b7", "softDeletePolicy": {"retentionDurationSeconds": None}},
        {"name": "b8", "softDeletePolicy": {"other": 1}},
        {"name": "b9", "softDeletePolicy": {"retentionDurationSeconds": " 3600 "}, "logging": {}},
        {"name": "b10", "softDeletePolicy": {"retentionDurationSeconds": 100000.7}},
    ]),
    "sql.instances": ok([
        {"name": "s1", "databaseVersion": "MYSQL_8_0"},
        {"name": "s2", "databaseVersion": "POSTGRES_15", "diskEncryptionConfiguration": {"kmsKeyName": "k"},
         "settings": {"deletionProtectionEnabled": True, "availabilityType": "REGIONAL",
                      "ipConfiguration": {"privateNetwork": "n"},
                      "databaseFlags": [{"name": "x", "value": "on"}, {"name": "cloudsql.iam_authentication", "value": "ON"}]}},
        {"name": "s3", "databaseVersion": "SQLSERVER_2019", "instanceType": "READ_REPLICA_INSTANCE",
         "settings": {"passwordValidationPolicy": {"enablePasswordPolicy": True}}},
        {"name": "s4", "settings": {"availabilityType": None,
                                    "databaseFlags": [{"name": "cloudsql_iam_authentication", "value": True}]}},
    ]),
    "bigquery.datasets": ok([{}]),
    "bigquery.tables_scope": ok({"tables": 5, "read": 2}),
    "bigquery.table:ds.t1": ok({"encryptionConfiguration": {"kmsKeyName": "k"}}),
    "bigquery.table:ds.t2": ok(None),
    "bigquery.table:ds.t3": {"status": "denied", "http": 403, "error": "x"},
    "logging.buckets": ok([{"name": "projects/p/locations/global/buckets/_Required"},
                           {"name": "projects/p/locations/global/buckets/_Default", "retentionDays": 30}]),
    "logging.sinks": ok([{"name": "_Default"}, {"name": "s-filtered", "filter": "x"}, {"name": "s-dis", "disabled": True},
                         {"name": "full-sink"}, {"name": "second"}]),
    "monitoring.alert_policies": ok([{"name": "projects/p/alertPolicies/123", "enabled": False},
                                     {"displayName": "A", "notificationChannels": ["c"]}, {"displayName": "B"},
                                     {"displayName": "", "name": "x/y/"}]),
    "gke.clusters": ok([
        {"name": "c1", "securityPostureConfig": {"mode": "BASIC", "vulnerabilityMode": "VULNERABILITY_ENTERPRISE"},
         "authenticatorGroupsConfig": {"enabled": True}, "currentMasterVersion": "1.30.1",
         "nodePools": [{"version": "1.29"}, {"version": "1.30"}, {}, {"version": "1.29"}],
         "releaseChannel": {"channel": "REGULAR"}},
        {"name": "c2", "securityPostureConfig": {"mode": "DISABLED", "vulnerabilityMode": "VULNERABILITY_BASIC"},
         "currentMasterVersion": "1.28.0", "releaseChannel": {}},
        {"name": "c3", "securityPostureConfig": {"vulnerabilityMode": "VULNERABILITY_MODE_UNSPECIFIED"}},
        {"name": "c4", "currentMasterVersion": "1.28.0"},
    ]),
    "functions.list": ok([
        {"name": "projects/p/locations/l/functions/f1", "environment": "GEN_1"},
        {"name": "projects/p/locations/l/functions/f2", "environment": "GEN_2", "serviceConfig": {"vpcConnector": "c"}},
    ]),
    "appengine.app": ok({"id": "p"}),
    "appengine.versions:default": ok([
        {"id": "v1", "servingStatus": "SERVING", "runtime": "python27\n"},
        {"id": "v2", "servingStatus": "STOPPED", "runtime": "php55"},
        {"id": "v3", "servingStatus": "SERVING", "runtime": "python312"},
        {"id": "v4", "servingStatus": "SERVING", "runtime": "go118"},
    ]),
    "appengine.versions:api": {"status": "denied", "http": 403, "error": "x"},
    "appengine.versions:worker": ok([{"id": "w1", "servingStatus": "SERVING", "runtime": "nodejs16"}]),
    "containeranalysis.vulns": ok(
        [occ("https://eu.gcr.io/p/a@sha256:1", sev="HIGH", fix=True, sd=f"CVE-2024-{n}") for n in range(7)] +
        [occ("https://eu.gcr.io/p/a@sha256:2", eff="critical", sev="LOW", fix=False, sd="CVE-2024-0")] +
        [occ("https://eu.gcr.io/p/b@sha256:1", sev="MEDIUM"), occ("https://eu.gcr.io/p/b", sev="MEDIUM")] +
        [occ("https://eu.gcr.io/p/c", sev="CRITICAL", note="projects/goog-vulnz/notes/CVE-2023-9", fix=True)] +
        [occ(None, sev="HIGH", sd="CVE-Q"), occ("https://eu.gcr.io/p/d"), {}]
    ),
    "notebooks.instances": ok([
        {"name": "projects/p/locations/l/instances/nb1",
         "gceSetup": {"metadata": {"notebook-upgrade-schedule": "0 0 * * 0", "notebook-disable-downloads": True,
                                   "notebook-disable-terminal": "TRUE"}}},
        {"name": "projects/p/locations/l/instances/nb2"},
        {"name": "nb3", "gceSetup": {"metadata": {"notebook-disable-downloads": "false", "notebook-disable-terminal": None}}},
    ]),
    "apikeys.keys": ok([
        {"name": "projects/p/locations/global/keys/k1", "displayName": "Maps", "createTime": "2025-01-01T00:00:00Z"},
        {"name": "projects/p/locations/global/keys/k2", "restrictions": {"apiTargets": [{"service": GEN}]}},
        {"name": "projects/p/locations/global/keys/k3", "restrictions": {"apiTargets": [{"service": "maps.googleapis.com"}]}},
        {"name": "k4", "deleteTime": "x"},
        {"name": "k5", "restrictions": {"apiTargets": [{}]}},
    ]),
    "serviceusage.enabled": ok([{"config": {"name": GEN}}, {"name": "projects/1/services/x.googleapis.com"}]),
}

# ---------------------------------------------------------------- données : conformes
CASES["data-pass"] = {
    "storage.buckets": ok([{"name": "b1", "logging": {"logBucket": "l"}, "lifecycle": {"rule": [{}]},
                            "encryption": {"defaultKmsKeyName": "k"}}]),
    "sql.instances": ok([{"name": "s2", "databaseVersion": "POSTGRES_15", "diskEncryptionConfiguration": {"kmsKeyName": "k"},
                          "settings": {"deletionProtectionEnabled": True, "availabilityType": "REGIONAL",
                                       "ipConfiguration": {"privateNetwork": "n"},
                                       "databaseFlags": [{"name": "cloudsql.iam_authentication", "value": "on"}]}}]),
    "bigquery.datasets": ok([{}]),
    "bigquery.tables_scope": ok({"tables": 1, "read": 1}),
    "bigquery.table:ds.t": ok({"encryptionConfiguration": {"kmsKeyName": "k"}}),
    "logging.buckets": ok([{"name": "projects/p/locations/global/buckets/_Default", "retentionDays": 400}]),
    "monitoring.alert_policies": ok([{"displayName": "A", "notificationChannels": ["c"]}]),
    "gke.clusters": ok([{"name": "c1", "securityPostureConfig": {"vulnerabilityMode": "VULNERABILITY_BASIC"},
                         "authenticatorGroupsConfig": {"enabled": True}, "currentMasterVersion": "1.30.1"}]),
    "functions.list": ok([{"name": "f", "environment": "GEN_2", "serviceConfig": {"vpcConnector": "c"}}]),
    "appengine.app": ok({}),
    "appengine.versions:default": ok([{"id": "v3", "servingStatus": "SERVING", "runtime": "python312"},
                                      {"id": "v4", "servingStatus": "SERVING"}]),
    "containeranalysis.vulns": ok([occ("https://eu.gcr.io/p/b@sha256:1", sev="medium"), occ("u", sev="LOW")]),
    "notebooks.instances": ok([{"name": "x/nb1", "gceSetup": {"metadata": {
        "notebook-upgrade-schedule": "c", "notebook-disable-downloads": "True", "notebook-disable-terminal": True}}}]),
    "apikeys.keys": ok([{"name": "k3", "restrictions": {"apiTargets": [{"service": "maps.googleapis.com"}]},
                         "createTime": list("abcdefghijkl")}]),
    "serviceusage.enabled": ok([{"config": {"name": GEN}}]),
}

# ---------------------------------------------------------------- données : non applicables
CASES["data-empty"] = {
    "storage.buckets": ok([]),
    "sql.instances": ok([{"name": "rep", "databaseVersion": "SQLSERVER_2019", "instanceType": "READ_REPLICA_INSTANCE"}]),
    "bigquery.datasets": ok([]),
    "logging.buckets": ok([{"name": "projects/p/locations/global/buckets/other"}]),
    "monitoring.alert_policies": ok([]),
    "gke.clusters": ok([]),
    "functions.list": ok([]),
    "appengine.app": {"status": "notfound", "http": 404, "error": "x"},
    "containeranalysis.vulns": {"status": "api_off", "api": "containeranalysis.googleapis.com"},
    "notebooks.instances": ok([]),
    "apikeys.keys": ok([{"name": "k", "deleteTime": "2026-01-01"}]),
}

CASES["data-misc"] = {
    "storage.buckets": ok(None),
    "sql.instances": ok([{"name": "only", "databaseVersion": "MYSQL_8_0",
                          "settings": {"passwordValidationPolicy": {"enablePasswordPolicy": True}}}]),
    "bigquery.datasets": ok([{}]),
    "bigquery.tables_scope": ok({"tables": 0}),
    "logging.buckets": ok([{"name": "x/_Default"}]),
    "appengine.app": ok(None),
    "containeranalysis.vulns": ok([]),
    "apikeys.keys": ok([{"name": "projects/p/locations/global/keys/k"}]),
    "serviceusage.enabled": ok([{"name": "projects/1/services/" + GEN}]),
    "gke.clusters": ok(None),
}

CASES["data-misc-2"] = {
    "bigquery.datasets": ok([{}]),
    "bigquery.tables_scope": ok({"tables": 3}),
    "appengine.app": ok({}),
    "appengine.versions:default": ok([{"id": "v", "servingStatus": "STOPPED"}]),
    "appengine.versions:x": ok(None),
    "logging.buckets": ok([{"name": "x/_Default", "retentionDays": 89}]),
    "logging.sinks": ok([{"name": "f", "filter": ""}]),
    "containeranalysis.vulns": ok(
        [occ(f"img-{n}", sev="HIGH" if n % 2 else "MEDIUM", sd=f"CVE-{n}") for n in range(305)] +
        [{} for _ in range(9700)]),
    "apikeys.keys": ok([{"name": "k", "restrictions": {}}]),
    "serviceusage.enabled": {"status": "denied", "http": 403, "error": "x"},
}

CASES["data-big"] = {
    "bigquery.datasets": ok([{}]),
    "bigquery.tables_scope": ok({"tables": 502, "read": 502}),
    **{f"bigquery.table:ds.t{n:03d}": ok({"encryptionConfiguration": {}}) for n in range(502)},
}

# ---------------------------------------------------------------- erreurs de type (bug des deux côtés)
CASES["data-errors"] = {
    "storage.buckets": ok([{"name": "b", "softDeletePolicy": {"retentionDurationSeconds": [1]}}]),
    "sql.instances": ok([{"name": "n", "databaseVersion": None}]),
    "bigquery.datasets": ok([{}]),
    "bigquery.tables_scope": ok({"tables": None}),
    "bigquery.table:a": ok({}),
    "logging.buckets": ok([{"name": "x/_Default", "retentionDays": "30"}]),
    "gke.clusters": ok([{"name": "c", "currentMasterVersion": None}]),
    "appengine.app": ok({}),
    "appengine.versions:default": ok([{"id": "v", "servingStatus": "SERVING", "runtime": None}]),
    "containeranalysis.vulns": ok([occ("u", sev="HIGH", sd=5)]),
    "notebooks.instances": ok([{"gceSetup": {}}]),
    "apikeys.keys": ok([{"createTime": 5}]),
    "functions.list": ok([{"environment": "GEN_1"}]),
    "monitoring.alert_policies": ok([{"name": 7}]),
}

CASES["data-errors-2"] = {
    "storage.buckets": ok([{"name": "b", "softDeletePolicy": {"retentionDurationSeconds": "7d"}}]),
    "logging.buckets": ok([{"name": None}]),
    "gke.clusters": ok([{"name": "c", "nodePools": [{"version": None}]}]),
    "containeranalysis.vulns": ok([occ(5, sev="HIGH")]),
    "apikeys.keys": ok([{"displayName": "d", "createTime": ["x"]}]),
    "functions.list": ok([{"environment": "GEN_2"}]),
    "sql.instances": ok([{"databaseVersion": "MYSQL"}]),
}

CASES["data-errors-3"] = {
    "containeranalysis.vulns": ok([occ("u", sev=5)]),
    "logging.buckets": ok([{"name": "x/_Default", "retentionDays": True}]),
    "logging.sinks": ok([{"filter": ""}]),
    "gke.clusters": ok([{"currentMasterVersion": "1"}]),
}

# ---------------------------------------------------------------- Missing : métadonnées projet absentes
CASES["compute-missing"] = {
    "compute.instances": ok([inst("v", "1", status="RUNNING", disks=[])]),
}


def outcome(raw):
    _, results, coverage = run_checks(raw)
    out = {}
    for r in results:
        if r["id"] in IDS:
            out[r["id"]] = {"kind": "result", "status": r["status"], "observed": r["observed"],
                            "evidence": r["evidence"], "notes": r["notes"], "proof": r["proof"]}
    for c in coverage:
        if c["id"] in IDS:
            out[c["id"]] = {"kind": "coverage", "status": c["status"], "key": c["key"],
                            "error": c["error"] if c["status"] != "bug" else ""}
    return json.loads(json.dumps(out, ensure_ascii=False))


def main():
    cases = []
    for name, calls in CASES.items():
        raw = {"meta": dict(META), "calls": calls}
        raw = json.loads(json.dumps(raw, ensure_ascii=False))
        cases.append({"name": name, "raw": raw, "expected": outcome(raw)})
    with open(os.path.join(HERE, "crafted.json"), "w", encoding="utf-8") as f:
        json.dump({"cases": cases}, f, ensure_ascii=False, separators=(",", ":"))
    for c in cases:
        bugs = sorted(k for k, v in c["expected"].items() if v["status"] == "bug")
        print(f"{c['name']}: {len(c['expected'])} résultat(s), bugs : {', '.join(bugs) or '—'}")


if __name__ == "__main__":
    main()
