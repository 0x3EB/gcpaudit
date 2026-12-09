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


# ---------------------------------------------------------------- CVE retenues (2.8.0) : CE-020 / AR-004
NET, LOC = "ATTACK_VECTOR_NETWORK", "ATTACK_VECTOR_LOCAL"


def osv(cve, sev=None, score=None, vector=None, items=None, inst_ids=None, avail_ids=None):
    """Vulnérabilité d'un rapport OS Config."""
    d = {"cve": cve}
    if sev is not None:
        d["severity"] = sev
    if score is not None or vector is not None:
        d["cvssV3"] = {k: x for k, x in (("baseScore", score), ("attackVector", vector)) if x is not None}
    v = {"details": d}
    for k, x in (("items", items), ("installedInventoryItemIds", inst_ids), ("availableInventoryItemIds", avail_ids)):
        if x is not None:
            v[k] = x
    return v


def item(installed=None, available=None):
    it = {}
    if installed is not None:
        it["installedInventoryItemId"] = installed
    if available is not None:
        it["availableInventoryItemId"] = available
    return it


def report(iid, vulns, **kw):
    return {"name": f"projects/42/locations/europe-west1-b/instances/{iid}/vulnerabilityReport",
            "vulnerabilities": vulns, **kw}


CASES["cve-vm-fail"] = {
    "compute.instances": ok([
        inst("web", "1", status="RUNNING", networkInterfaces=[{"accessConfigs": [{"natIP": "1.2.3.4"}]}]),
        inst("db", "2", status="RUNNING", networkInterfaces=[{"accessConfigs": []}]),
        inst("old", "3", status="TERMINATED"), inst("idle", "4", status="STOPPED"), inst("srv", "5", status="RUNNING"),
        inst("noreport", "6", status="RUNNING"), inst("susp", "8", status="SUSPENDED")]),
    "osconfig.vulns": ok([
        report("1", [
            osv("CVE-2023-38408", "CRITICAL", 9.8, NET, items=[item("installedPackage-openssh-server:1:7.9p1-10",
                                                                    "availablePackage-openssh-server:1:7.9p1-11")]),
            osv("CVE-2021-4034", "HIGH", 7.8, LOC, items=[item("installedPackage-policykit-1:0.105-25")]),  # KEV
            osv("CVE-2024-45492", "CRITICAL", 9.8, NET, items=[item("installedPackage-libexpat1:2.2.6-2")]),  # sans fix
            osv("CVE-2024-0001", "HIGH", 7, None, items=[item("installedPackage-a:1", "availablePackage-a:2")]),
            osv("CVE-2024-0001", "CRITICAL", 9.1, NET, items=[item("installedPackage-b:1", "availablePackage-b:2"),
                                                             item("installedPackage-a:1", "availablePackage-a:2")]),
            osv("CVE-2024-0002", "Important", 7.0, "ATTACK_VECTOR_UNSPECIFIED", items=[item(None, "availablePackage-c:2")]),
            osv("CVE-2024-0003", None, 9.0, "ATTACK_VECTOR_PHYSICAL", items=[item("installedPackage-d:1", "availablePackage-d:2")]),
            osv("CVE-2023-27535", "MEDIUM", 5.9, NET, items=[item("installedPackage-curl:1", "availablePackage-curl:2")]),
            osv("CVE-2024-0004", "HIGH", True, NET, items=[item("installedPackage-e:1", "availablePackage-e:2")]),
            {"details": {"cve": "CVE-2024-0005", "severity": "HIGH", "cvssV3": "x"},
             "items": [5, item("installedPackage-f:1", "availablePackage-f:2"), item()]},
            {"details": None, "items": []},
            {"details": {"cve": 5, "severity": "HIGH"}, "items": [item(5, "availablePackage-g:2")]}],
            updateTime="2026-11-30T00:00:00Z"),
        report("2", [  # champs dépréciés (listes)
            osv("CVE-2024-1000", "HIGH", 8.8, "ATTACK_VECTOR_ADJACENT",
                inst_ids=["installedPackage-g:1", 5, "installedPackage-", ""], avail_ids=["availablePackage-g:2"]),
            osv("CVE-2024-1001", "CRITICAL", 9.8, NET, inst_ids=["installedPackage-h:1"], avail_ids=[]),
            osv("CVE-2021-3156", "HIGH", 7.8, LOC, inst_ids=[], avail_ids=["availablePackage-sudo:2"])]),
        report("3", [osv("CVE-2024-2000", "CRITICAL", 9.8, NET, items=[item("installedPackage-i:1", "availablePackage-i:2")])]),
        report("4", [osv("CVE-2024-2001", "CRITICAL", 9.8, NET, items=[item("installedPackage-j:1")])]),
        report("5", [osv("CVE-2024-2002", "CRITICAL", 9.8, NET), osv("CVE-2021-44228", "CRITICAL", 10.0, NET)],
               updateTime="2026-09-01T00:00:00Z", highestUpgradableCveSeverity="NONE"),
        report("8", [osv("CVE-2024-2003", "HIGH", 7.5, NET)]),
        report("99", [osv("CVE-2024-2004", "HIGH", 7.5, NET)]),
        report("11", None),
        {"name": "sans-instance", "vulnerabilities": [osv("CVE-2024-2005", "HIGH", 7.5, NET)]}],
        failed_locations=["us-central1-a"]),
}
CASES["cve-vm-unread"] = {
    "compute.instances": {"status": "denied", "error": "403"},
    "osconfig.vulns": ok([report("7", [osv("CVE-2024-3000", "HIGH", 7.5, NET,
                                           items=[item("installedPackage-k:1", "availablePackage-k:2")])])]),
}
CASES["cve-vm-stopped"] = {
    "compute.instances": ok([inst("off", "1", status="TERMINATED")]),
    "osconfig.vulns": ok([report("1", [osv("CVE-2024-3001", "CRITICAL", 9.8, NET,
                                           items=[item("installedPackage-l:1", "availablePackage-l:2")])])]),
}
CASES["cve-vm-pass"] = {
    "compute.instances": ok([inst("a", "1", status="RUNNING")]),
    "osconfig.vulns": ok([report("1", [osv("CVE-2024-3002", "CRITICAL", 9.8, NET)], highestUpgradableCveSeverity="NONE")]),
}
CASES["cve-vm-bug-name"] = {  # VM arrêtée au nom non textuel : TypeError (join)
    "compute.instances": ok([inst(5, "1", status="TERMINATED")]),
    "osconfig.vulns": ok([report("1", [osv("CVE-2024-3003", "HIGH", 7.5, NET)])]),
}
CASES["cve-vm-bug-vuln"] = {"osconfig.vulns": ok([report("1", [5])])}  # vulnérabilité non objet
CASES["cve-vm-bug-ts"] = {"osconfig.vulns": ok([report("1", [], updateTime="2026-13-45T00:00:00Z")])}  # date invalide

AR = "europe-west1-docker.pkg.dev/p-test"
REPO = "projects/p-test/locations/europe-west1/repositories"
F1, F2, F3 = ("sha256:" + x * 32 for x in ("a1", "a2", "a3"))
B1, B2 = ("sha256:" + x * 32 for x in ("b1", "b2"))
C1, C2 = ("sha256:" + x * 32 for x in ("c1", "c2"))
G1, G2 = ("sha256:" + x * 32 for x in ("f1", "f2"))
E1, E2 = ("sha256:" + x * 32 for x in ("e1", "e2"))


def img(path, digest, tags=None, up=None, upd=None):
    """Version d'image du registre (dockerImages)."""
    x = {"uri": f"{AR}/{path}@{digest}"}
    for k, v in (("tags", tags), ("uploadTime", up), ("updateTime", upd)):
        if v is not None:
            x[k] = v
    return x


def aocc(ref, cve, sev, pkgs=(("openssl", "OS", "3.0.1", "3.0.2"),), score=None, vector=None, created=None,
         scheme="https://", **v):
    """Occurrence Artifact Analysis ; pkgs : (paquet, type, version installée, version corrigée ou None : aucune)."""
    issues = []
    for name, ptype, inst_v, fixed in pkgs:
        pi = {}
        if name is not None:
            pi["affectedPackage"] = name
        if ptype is not None:
            pi["packageType"] = ptype
        if inst_v is not None:
            pi["affectedVersion"] = {"fullName": inst_v} if isinstance(inst_v, str) else inst_v
        pi["fixedVersion"] = {"fullName": fixed, "kind": "NORMAL"} if isinstance(fixed, str) else {"kind": "MAXIMUM"}
        issues.append(pi)
    vul = {"effectiveSeverity": sev, "shortDescription": cve, "packageIssue": issues, **v}
    if score is not None or vector is not None:
        vul["cvssv3"] = {k: x for k, x in (("baseScore", score), ("attackVector", vector)) if x is not None}
    o = {"resourceUri": scheme + ref, "vulnerability": vul}
    if created is not None:
        o["createTime"] = created
    return o


CASES["cve-img-fail"] = {
    "artifactregistry.repos": ok([
        {"name": f"{REPO}/apps", "format": "DOCKER"}, {"name": f"{REPO}/big", "format": "DOCKER"},
        {"name": f"{REPO}/cache", "format": "DOCKER", "mode": "REMOTE_REPOSITORY"},
        {"name": "projets/mal/formé", "mode": "REMOTE_REPOSITORY"}, 5]),
    f"artifactregistry.images:{REPO}/apps": ok([
        img("apps/front", F1, ["v1"], up="2026-08-01T00:00:00Z"),
        img("apps/front", F2, ["v2", "latest", 5], up="2026-11-01T00:00:00Z"),
        img("apps/front", F3, None, upd="2026-10-01T00:00:00Z"),
        img("apps/api", B1, ["v5"], up="2026-11-02T00:00:00Z"),
        img("apps/api", B2, ["v6"], up="2026-11-02T00:00:00.123Z"),
        img("apps/batch", C1), img("apps/batch", C2),
        {"uri": f"{AR}/apps/notag"}, {"uri": 5}, 5]),
    f"artifactregistry.images:{REPO}/big": ok([img("big/svc", G1, ["v1"], up="2026-11-01T00:00:00Z")], truncated=True),
    f"artifactregistry.images:{REPO}/denied": {"status": "denied", "error": "403"},
    "run.services": ok([
        {"name": "projects/p-test/locations/europe-west1/services/front", "template": {"containers": [
            {"image": f"{AR}/apps/front:v1"}, {"image": f"https://{AR}/apps/front:v1"}]}},
        {"name": "projects/p-test/locations/europe-west1/services/canary",
         "template": {"containers": [{"image": f"{AR}/apps/front"}]}},
        {"name": "projects/p-test/locations/europe-west1/services/fn", "labels": {"goog-managed-by": "cloudfunctions"},
         "template": {"containers": [{"image": f"{AR}/apps/api:v5@{B1}"}]}},
        {"name": "projects/p-test/locations/europe-west1/services/other", "labels": {"goog-managed-by": 5},
         "template": {"containers": [{"image": f"{AR}/apps/front:v9"}, {"image": "docker.io/library/nginx:1.25"},
                                     {"image": 5}, 5]}},
        5]),
    "containeranalysis.vulns": ok([
        aocc(f"{AR}/apps/front@{F1}", "CVE-2021-44228", "CRITICAL", pkgs=(("log4j-core", "MAVEN", "2.14.1", None),),
             score=10.0, vector=NET),
        aocc(f"{AR}/apps/front@{F1}", "CVE-2024-45492", "CRITICAL",
             pkgs=(("libexpat1", "OS", {"name": "2.5.0", "revision": "1"}, "2.5.0-1+deb12u1"),), score=9.8, vector=NET),
        aocc(f"{AR}/apps/front@{F1}", "CVE-2024-1086", "HIGH", pkgs=(("linux-libc-dev", "OS", "6.1.76-1", "6.1.82-1"),),
             score=7.8, vector=LOC),
        aocc(f"{AR}/apps/front@{F1}", "CVE-2024-1087", "HIGH", pkgs=(("linux-libc-dev", "os", "6.1.76-1", "6.1.82-1"),)),
        aocc(f"{AR}/apps/front@{F1}", "CVE-2024-1087", "HIGH", pkgs=(("busybox", "OS", "1.35", "1.36"),)),
        aocc(f"{AR}/apps/front@{F1}", "CVE-2024-1088", "HIGH", pkgs=(("linux-headers-6.1", "OS", "1", "2"),
                                                                    ("libc6", "OS", "1", "2"))),
        aocc(f"{AR}/apps/front@{F1}", "CVE-2024-9999", "HIGH", vexAssessment={"state": "NOT_AFFECTED"}),
        aocc(f"{AR}/apps/front@{F1}", "CVE-2024-9998", "HIGH", vexAssessment={"state": "FIXED"}),
        aocc(f"{AR}/apps/front@{F1}", "CVE-2024-9997", "HIGH", vexAssessment={"state": "AFFECTED"}),
        aocc(f"{AR}/apps/front@{F1}", "CVE-2024-1086", "HIGH", vexAssessment={"state": "NOT_AFFECTED"}),
        aocc(f"{AR}/apps/front@{F1}", "CVE-2024-0100", "CRITICAL", pkgs=(("zlib1g", "OS", "1.2.13", None),)),
        aocc(f"{AR}/apps/front@{F1}", "CVE-2024-0101", "HIGH", pkgs=(("x", "OS", "1", None),),
             risk={"cisaKev": {"knownRansomwareCampaignUse": "Known"}}),
        aocc(f"{AR}/apps/front@{F1}", "CVE-2024-0102", "MEDIUM"),
        # même CVE citée deux fois : d'abord sans correctif ni score, puis corrigeable, critique, notée
        aocc(f"{AR}/apps/front@{F1}", "CVE-2024-0110", "HIGH", pkgs=(("p", "OS", "1", None),)),
        aocc(f"{AR}/apps/front@{F1}", "CVE-2024-0110", "CRITICAL", pkgs=(("q", "OS", "1", "2"), ("p", "OS", "1", None)),
             score=9.0, vector=NET),
        aocc(f"{AR}/apps/front@{F1}", "CVE-2024-0103", "high", pkgs=(("y", None, None, None),), fixAvailable=True,
             cvssScore=8.1),
        aocc(f"{AR}/apps/front@{F1}", "CVE-2024-0105", "HIGH", pkgs=(("kernel", "OS", "1", None),), risk={"cisaKev": 5}),
        {"resourceUri": f"https://{AR}/apps/front@{F1}", "noteName": "projects/goog-vulnz/notes/CVE-2024-0104",
         "vulnerability": {"severity": "critical", "effectiveSeverity": "", "packageIssue": [
             {"affectedPackage": "z", "fixAvailable": True}, 5]}},
        {"resourceUri": f"https://{AR}/apps/front@{F1}", "vulnerability": 5},
        aocc(f"{AR}/apps/front@{F2}", "CVE-2023-44487", "HIGH", pkgs=(("nghttp2", "OS", "1.52.0-1", "1.52.0-1+deb12u1"),),
             score=7.5, vector=NET),
        aocc(f"{AR}/apps/front@{F3}", "CVE-2023-38545", "CRITICAL", score=9.8),
        aocc(f"{AR}/apps/api@{B1}", "CVE-2022-24999", "HIGH", pkgs=(("qs", "NPM", "6.5.2", "6.5.3"),), score=7.5, vector=NET),
        aocc(f"{AR}/apps/api@{B2}", "CVE-2024-0200", "HIGH"),
        aocc(f"{AR}/apps/batch@{C1}", "CVE-2024-0300", "CRITICAL", score=9.1, vector="ATTACK_VECTOR_ADJACENT"),
        aocc(f"{AR}/apps/batch@{C2}", "CVE-2024-0301", "HIGH", pkgs=(("w", "OS", "1", None),)),
        aocc(f"{AR}/cache/nginx@sha256:{'d1' * 32}", "CVE-2024-0400", "CRITICAL"),
        aocc(f"{AR}/big/svc@{G1}", "CVE-2024-0500", "HIGH", created="2026-10-01T00:00:00Z"),
        aocc(f"{AR}/big/svc@{G2}", "CVE-2024-0501", "HIGH", created="2026-11-01T00:00:00Z"),
        aocc(f"{AR}/big/svc@{G2}", "CVE-2024-0502", "HIGH", created="2026-09-01T00:00:00Z"),
        aocc(f"eu.gcr.io/p-test/legacy@{E1}", "CVE-2024-0600", "CRITICAL", created="2026-01-01T00:00:00Z",
             scheme="http://"),
        aocc(f"eu.gcr.io/p-test/legacy@{E2}", "CVE-2024-0601", "CRITICAL", created="2026-06-01T00:00:00Z"),
        aocc(f"eu.gcr.io/p-test/legacy@{E2}", "CVE-2024-0602", "CRITICAL", created=5),
        {"vulnerability": {"effectiveSeverity": "HIGH", "shortDescription": "CVE-2024-0700", "fixAvailable": True}}]),
}
CASES["cve-img-pass"] = {
    "artifactregistry.repos": ok([{"name": f"{REPO}/apps", "format": "DOCKER"}]),
    f"artifactregistry.images:{REPO}/apps": ok([img("apps/front", F1, ["v1"], up="2026-08-01T00:00:00Z"),
                                                 img("apps/front", F2, ["v2"], up="2026-11-01T00:00:00Z")]),
    "run.services": {"status": "denied", "error": "403"},
    "containeranalysis.vulns": ok([aocc(f"{AR}/apps/front@{F1}", "CVE-2024-0800", "CRITICAL"),
                                   aocc(f"{AR}/apps/front@{F2}", "CVE-2024-0801", "CRITICAL",
                                        pkgs=(("v", "OS", "1", None),))]),
}
CASES["cve-img-remote"] = {
    "artifactregistry.repos": ok([{"name": f"{REPO}/cache", "format": "DOCKER", "mode": "REMOTE_REPOSITORY"}]),
    "containeranalysis.vulns": ok([aocc(f"{AR}/cache/nginx@{F1}", "CVE-2024-0900", "CRITICAL")]),
}
CASES["cve-img-bug-ts"] = {  # date de publication invalide
    "artifactregistry.repos": ok([{"name": f"{REPO}/apps", "format": "DOCKER"}]),
    f"artifactregistry.images:{REPO}/apps": ok([img("apps/front", F1, ["v1"], up="2026-13-01T00:00:00Z")]),
    "containeranalysis.vulns": ok([aocc(f"{AR}/apps/front@{F1}", "CVE-2024-1000", "CRITICAL")]),
}
CASES["cve-img-bug-occ"] = {"containeranalysis.vulns": ok([5])}  # occurrence non objet
CASES["cve-img-bug-created"] = {  # date de première analyse invalide
    "containeranalysis.vulns": ok([aocc(f"{AR}/x/y@{F1}", "CVE-2024-1001", "HIGH", created="2026-02-30T00:00:00Z")])}

def outcome(raw):
    _, results, coverage = run_checks(raw)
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
