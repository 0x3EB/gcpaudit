#!/usr/bin/env python3
"""Cas synthétiques de parité pour internal/checks/morea (branches non exercées par testdata/parity.json).

Chaque cas part d'une collecte de référence (go/testdata/raw_<base>.json) et remplace des clés de « calls »
(valeur None : clé supprimée) ; l'attendu est calculé par le moteur Python de référence, limité aux contrôles
du paquet. Sortie : extra.json (lu par extra_test.go).

Usage (depuis n'importe où) : <python du venv gcpaudit> go/internal/checks/morea/testdata/gen_extra.py
"""
from __future__ import annotations

import copy
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
GO = os.path.abspath(os.path.join(HERE, "..", "..", "..", ".."))
sys.path.insert(0, os.path.dirname(GO))

from gcpaudit import checks  # noqa: E402,F401
from gcpaudit.model import run_checks  # noqa: E402

IDS = ["GOV-009", "GOV-010", "GOV-011", "GOV-012", "GOV-013", "IAM-016", "IAM-017", "IAM-018", "IAM-019",
       "NET-014", "NET-015", "NET-016", "NET-017", "NET-018", "NET-019", "NET-020", "NET-021", "NET-022"]

NET = "https://www.googleapis.com/compute/v1/projects/demo-shop-prod/global/networks/"
SUB = "https://www.googleapis.com/compute/v1/projects/demo-shop-prod/regions/europe-west1/subnetworks/"
REG = "https://www.googleapis.com/compute/v1/projects/demo-shop-prod/regions/"
SA = "//iam.googleapis.com/projects/demo-shop-prod/serviceAccounts/"


def ok(data):
    return {"status": "ok", "data": data}


DENIED = {"status": "denied", "http": 403, "error": "Permission denied"}
API_OFF = {"status": "api_off", "api": "policyanalyzer.googleapis.com"}
NOTFOUND = {"status": "notfound", "http": 404, "error": "not found"}


def contact(email, cats, where="organizations/111111111111"):
    return {"name": f"{where}/contacts/{sum(map(ord, email)) % 1000}", "email": email,
            "notificationCategorySubscriptions": cats}


def contact_cases():
    yield "contacts-mixtes", {
        "contacts.computed": ok(None),
        "contacts.project": ok([
            {"name": "projects/123456789012/contacts/1", "email": "secops@example.com",
             "notificationCategorySubscriptions": ["SECURITY"]},
            {"name": "projects/123456789012/contacts/2", "email": "ıt@example.com",
             "notificationCategorySubscriptions": ["TECHNICAL"]},
            {"name": "projects/123456789012/contacts/3", "email": "jean.dupont@example.com",
             "notificationCategorySubscriptions": ["ALL"]},
            {"name": "projects/123456789012/contacts/4", "email": "x9@example.com",
             "notificationCategorySubscriptions": None},
            {"name": "projects/123456789012/contacts/5", "email": "noreply-alerts@example.com"},
            {"email": "İnfra@example.com", "notificationCategorySubscriptions": ["LEGAL"]},
            {"name": "projects/123456789012/contacts/7", "email": "j.martin@example.com",
             "notificationCategorySubscriptions": ["SUSPENSION"]},
        ]),
        "cloudidentity.lookup:secops@example.com": ok({"name": "groups/abc"}),
        "cloudidentity.lookup:noreply-alerts@example.com": NOTFOUND,
    }
    yield "contacts-vides", {"contacts.computed": ok([])}
    yield "contacts-tous-nominatifs", {
        "contacts.computed": ok([contact("jean.dupont@example.com", ["SECURITY"]),
                                 contact("marie-curie2@example.com", ["SECURITY", "LEGAL"])]),
        "cloudidentity.lookup:jean.dupont@example.com": None,
    }
    yield "contacts-conformes", {
        "contacts.computed": ok([contact("secops@example.com", ["SECURITY"]), contact("soc@example.com", ["ALL"])]),
        "cloudidentity.lookup:jean.dupont@example.com": None,
        "cloudidentity.lookup:secops@example.com": ok({"name": "groups/abc"}),
    }
    yield "contact-unique-accentue", {
        "contacts.computed": ok([contact("élodie.durand@example.com", ["ALL"]),
                                 contact("élodie.durand@example.com", ["SECURITY"], "folders/2")]),
    }
    yield "contacts-security-insuffisant", {
        "contacts.computed": ok([contact("cert@example.com", ["SECURITY"]), contact("abc_def@example.com", ["TECHNICAL"]),
                                 contact("ab@example.com", ["LEGAL"])]),
    }
    yield "contacts-computed-refuse", {"contacts.computed": DENIED, "contacts.project": DENIED}
    # champs null : None formaté « None » dans les clés, plantage Python sur None.split
    yield "contacts-email-nul-groupe", {
        "contacts.computed": ok([{"name": "folders/2/contacts/9", "email": None, "notificationCategorySubscriptions": ["ALL"]},
                                 contact("soc@example.com", ["SECURITY"])]),
        "cloudidentity.lookup:None": ok({"name": "groups/none"}),
    }
    yield "contacts-email-nul", {"contacts.computed": ok([{"email": None, "notificationCategorySubscriptions": []}])}
    yield "contacts-nom-nul", {"contacts.computed": ok([{"name": None, "email": "soc@example.com"}])}


def vpcsc_cases():
    yield "vpcsc-hors-organisation", {
        "crm.ancestry": ok({"ancestor": [{"resourceId": {"type": "project", "id": "demo-shop-prod"}},
                                         {"resourceId": {"type": "folder", "id": "222222222222"}}]})}
    yield "vpcsc-applique-et-dryrun", {"acm.perimeters": ok([
        {"name": "accessPolicies/1/servicePerimeters/enf", "title": "prod-perimeter",
         "status": {"resources": ["projects/123456789012"], "restrictedServices": ["a", "b", "c"]}},
        {"name": "accessPolicies/1/servicePerimeters/dry/", "spec": {"resources": ["projects/123456789012"]}},
        {"name": "accessPolicies/1/servicePerimeters/other", "status": None, "spec": None},
    ])}
    yield "vpcsc-dryrun-seul", {"acm.perimeters": ok([
        {"name": "accessPolicies/1/servicePerimeters/dry", "title": "",
         "spec": {"resources": ["projects/999", "projects/123456789012"]},
         "status": {"resources": [], "restrictedServices": ["x"]}},
    ])}
    yield "vpcsc-donnees-nulles", {"acm.perimeters": ok(None)}


def asset(name, typ, labels=None, display=None):
    r = {"name": name}
    if typ is not None:
        r["assetType"] = typ
    if labels is not None:
        r["labels"] = labels
    if display is not None:
        r["displayName"] = display
    return r


def resource_cases():
    inst = "compute.googleapis.com/Instance"
    items = [
        asset("//compute.googleapis.com/projects/p/zones/z/instances/web-1", inst,
              {"env": "Staging\n", "tİer": "dev", "owner": "teſt-team", "cost": 12, "stage": "prod"}),
        asset("//compute.googleapis.com/projects/p/zones/z/instances/i2", inst, {}, display="app-testıng-1"),
        asset("//storage.googleapis.com/old2", "storage.googleapis.com/Bucket", None),
        asset("//x/tmp٣", None, {"usage": "QA"}),
        asset("//x/tmp x", "pubsub.googleapis.com/Topic", {"a": None}),
        asset("//x/sandbox\x0b", "run.googleapis.com/Service", {"Lifecycle": "int"}),
        asset("//x/latest", "secretmanager.googleapis.com/Secret", {"app": "latest", "TYPE": "temp"}),
        asset("//x/tests1", "bigquery.googleapis.com/Dataset", {"draft": "x"}),
        asset("//x/prod-db/", "sqladmin.googleapis.com/Instance", {"env": "pre-prod"}),
        asset("//x/my test", "container.googleapis.com/Cluster", {"env": "testing\n\n"}),
        asset("//x/fn", "cloudfunctions.googleapis.com/Function", {"k": "v"}, display=""),
    ]
    # > 20 clés de labels (égalités de comptes) et > 30 ressources sans label
    for i in range(24):
        items.append(asset(f"//x/lab-{i}", inst, {f"k{j}": "v" for j in range(i % 7, 25 - i % 5)}))
    for i in range(33):
        items.append(asset(f"//x/nolab-{i:02d}", "compute.googleapis.com/Disk", None))
    yield "assets-labels", {
        "asset.resources": ok(items),
        "crm.project": ok({"projectId": "demo-shop-prod", "projectNumber": "123456789012",
                           "labels": {"owner": "x", "Env": "prod", "tier": "gold"}}),
    }
    yield "assets-type-nul-signale", {"asset.resources": ok([asset("//x/tmp-x", None, {"a": "b"}) | {"assetType": None}])}
    yield "assets-type-nul-non-signale", {"asset.resources": ok([asset("//x/prod", None) | {"assetType": None}])}
    yield "fallback-nom-nul", {"asset.resources": DENIED, "compute.disks": ok([{"name": None}])}
    yield "assets-non-etiquetables", {
        "asset.resources": ok([asset("//iam/sa1", "iam.googleapis.com/ServiceAccount", {"env": "dev"}),
                               asset("//x/y", None)]),
        "crm.project": DENIED,
    }
    nulls: dict = {k: ok(None) for k in ("compute.instances", "compute.disks", "storage.buckets", "sql.instances")}
    nulls.update({k: DENIED for k in ("gke.clusters", "functions.list", "run.services", "pubsub.topics")})
    nulls.update({k: None for k in ("compute.images", "compute.snapshots", "secretmanager.secrets")})
    yield "assets-rien-de-lisible", {"asset.resources": DENIED, **nulls}
    yield "assets-rien-de-lisible-absent", {"asset.resources": None, **nulls}
    yield "fallback-sql-gke", {
        "asset.resources": ok([]),
        "sql.instances": ok([{"name": "projects/p/instances/db-poc", "settings": {"userLabels": {"env": "dev"}}},
                             {"name": "db2", "settings": None, "labels": {}}]),
        "gke.clusters": ok([{"name": "poc-cluster", "resourceLabels": {"usage": "sandbox"}},
                            {"name": "a/b/", "resourceLabels": {}}]),
        "storage.buckets": ok({}),
        "compute.disks": None,
        "crm.project": ok({"labels": None}),
    }


def gemini_cases():
    base = [{"name": "projects/1/services/compute.googleapis.com", "config": {"name": "compute.googleapis.com"}}]
    yield "gemini-actives", {"serviceusage.enabled": ok(base + [
        {"name": "projects/1/services/generativelanguage.googleapis.com"},
        {"name": "projects/1/services/x", "config": {"name": "cloudaicompanion.googleapis.com"}}])}
    yield "gemini-donnees-nulles", {"serviceusage.enabled": ok(None)}
    yield "gemini-dict-vide", {"serviceusage.enabled": ok({})}
    yield "gemini-config-nul", {"serviceusage.enabled": ok(base + [{"name": "projects/1/services/x", "config": None}])}


def key(sa, kid, **kw):
    return {"name": f"projects/demo-shop-prod/serviceAccounts/{sa}/keys/{kid}", **kw}


def iam_cases():
    a = "a-app@demo-shop-prod.iam.gserviceaccount.com"
    b = "b-batch@demo-shop-prod.iam.gserviceaccount.com"
    c = "c-old@demo-shop-prod.iam.gserviceaccount.com"
    d = "d-disabled@demo-shop-prod.iam.gserviceaccount.com"
    e = "e-disabled@demo-shop-prod.iam.gserviceaccount.com"
    f = "f-new@demo-shop-prod.iam.gserviceaccount.com"
    g = "g-uid@demo-shop-prod.iam.gserviceaccount.com"
    sas = [{"email": a, "uniqueId": "111", "createTime": "2024-01-01T00:00:00Z"},
           {"email": b, "createTime": "2020-01-01T00:00:00Z"},
           {"email": c, "uniqueId": None},
           {"email": d, "disabled": True},
           {"email": e, "disabled": True},
           {"email": f, "createTime": "2026-11-20T10:00:00Z"},
           {"email": g, "uniqueId": "777", "createTime": "bad"}]
    calls = {
        "iam.service_accounts": ok(sas),
        f"iam.sa_keys:{a}": ok({"keys": [key(a, "k1recent0000000000", validAfterTime="2024-01-01T00:00:00Z"),
                                         key(a, "k2old", validAfterTime=None),
                                         key(a, "k3dis", disabled=True)]}),
        f"iam.sa_keys:{b}": ok({"keys": [key(b, "k4never"), key(b, "k5bad", validAfterTime="2025-05-05")]}),
        f"iam.sa_keys:{c}": DENIED,
        f"iam.sa_keys:{d}": ok({"keys": [key(d, "kd")]}),
        f"iam.sa_keys:{e}": ok({"keys": None}),
        f"iam.sa_keys:{f}": ok(None),
        f"iam.sa_keys:{g}": ok({}),
        "policyanalyzer.serviceAccountKeyLastAuthentication": ok([
            {"activity": {"serviceAccountKey": {"fullResourceName": SA + a + "/keys/k1recent0000000000"},
                          "lastAuthenticatedTime": "2026-11-30T00:00:00Z"}},
            {"activity": {"serviceAccountKey": {"fullResourceName": SA + a + "/keys/k2old/"},
                          "lastAuthenticatedTime": "2025-01-01T00:00:00Z"}},
            {"activity": {"serviceAccountKey": {"fullResourceName": SA + b + "/keys/k5bad"},
                          "lastAuthenticatedTime": "illisible"}},
            {"other": 1},
        ]),
        "policyanalyzer.serviceAccountLastAuthentication": ok([
            {"activity": {"serviceAccount": {"fullResourceName": SA + a}, "lastAuthenticatedTime": "2023-06-01T00:00:00Z"}},
            {"activity": {"serviceAccount": {"fullResourceName": SA + "777"}, "lastAuthenticatedTime": "2026-12-01T00:00:00Z"}},
            {"activity": {"serviceAccountKey": {"fullResourceName": ""}, "lastAuthenticatedTime": "2026-12-01T00:00:00Z"}},
            {"activity": {}},
        ]),
    }
    pol = {"version": 1, "bindings": [
        {"role": "roles/viewer", "members": [f"serviceAccount:{a}", f"serviceAccount:{d}", "user:zed@example.com"]},
        {"role": "roles/storage.admin", "members": [f"serviceAccount:{a}", "user:amy@example.com", "user:zed@example.com"]},
        {"role": "roles/browser", "members": ["user:zed@example.com"], "condition": {"expression": "true"}},
    ]}
    yield "iam-activite", {**calls, "crm.iam": ok(pol)}
    yield "iam-activite-iam-refuse", {**calls, "crm.iam": DENIED}
    yield "iam-policyanalyzer-off", {**calls, "policyanalyzer.serviceAccountKeyLastAuthentication": API_OFF,
                                     "policyanalyzer.serviceAccountLastAuthentication": API_OFF}
    yield "iam-policyanalyzer-refuse", {**calls, "policyanalyzer.serviceAccountKeyLastAuthentication": DENIED,
                                        "policyanalyzer.serviceAccountLastAuthentication": ok(None)}
    # dates limites de parse_ts : « AAAA-MM-JJ\n », année 1, futur lointain ; ValueError sur date invalide
    dates = {
        "iam.service_accounts": ok([{"email": a, "createTime": "2026-11-30\n"}, {"email": b, "createTime": "0001-01-01T00:00:00Z"},
                                    {"email": f, "createTime": "9999-12-31T23:59:59Z"}]),
        f"iam.sa_keys:{a}": ok({"keys": [key(a, "kold")]}), f"iam.sa_keys:{b}": ok({"keys": [key(b, "kfut")]}),
        f"iam.sa_keys:{f}": ok({}),
        "policyanalyzer.serviceAccountKeyLastAuthentication": ok([
            {"activity": {"serviceAccountKey": {"fullResourceName": SA + a + "/keys/kold"},
                          "lastAuthenticatedTime": "0001-01-01T00:00:00Z"}},
            {"activity": {"serviceAccountKey": {"fullResourceName": SA + b + "/keys/kfut"},
                          "lastAuthenticatedTime": "9999-12-31 23:59:59"}}]),
        "policyanalyzer.serviceAccountLastAuthentication": ok([]),
    }
    yield "iam-dates-limites", dates
    yield "iam-date-invalide", {**dates, "policyanalyzer.serviceAccountKeyLastAuthentication": ok([
        {"activity": {"serviceAccountKey": {"fullResourceName": SA + a + "/keys/kold"},
                      "lastAuthenticatedTime": "2024-02-30T00:00:00Z"}}]),
        "iam.service_accounts": ok([{"email": a, "createTime": "２０２６-11-30T00:00:00Z"}])}
    yield "iam-annee-zero", {**dates, "iam.service_accounts": ok([{"email": a, "createTime": "0000-01-01"}]),
                             "policyanalyzer.serviceAccountKeyLastAuthentication": ok([
        {"activity": {"serviceAccountKey": {"fullResourceName": SA + a + "/keys/kold"},
                      "lastAuthenticatedTime": "2024-13-01"}}])}
    yield "iam-heure-invalide", {**dates, "iam.service_accounts": ok([{"email": a, "createTime": "2024-01-01T24:00:00"}])}
    yield "iam-cles-illisibles", {
        "iam.service_accounts": ok([{"email": a}, {"email": b}]),
        f"iam.sa_keys:{a}": NOTFOUND, f"iam.sa_keys:{b}": DENIED}
    yield "iam-sa-nuls", {"iam.service_accounts": ok(None)}
    yield "iam-email-nul", {
        "iam.service_accounts": ok([{"email": None, "createTime": "2020-01-01T00:00:00Z"}, {"email": a, "disabled": True}]),
        "iam.sa_keys:None": ok({"keys": [key("x", "knull")]}), f"iam.sa_keys:{a}": ok({"keys": [key(a, "kz")]}),
        "policyanalyzer.serviceAccountKeyLastAuthentication": ok([]),
        "policyanalyzer.serviceAccountLastAuthentication": ok([]),
        "crm.iam": ok({"bindings": [{"role": "roles/viewer", "members": ["serviceAccount:None"]}]})}
    yield "iam-email-nul-illisible", {
        "iam.service_accounts": ok([{"email": None, "disabled": True}, {"email": a}]),
        f"iam.sa_keys:{a}": ok({"keys": [key(a, "kz")]}),
        "policyanalyzer.serviceAccountKeyLastAuthentication": ok([])}
    yield "iam-activite-nulle", {
        **calls, "crm.iam": ok(pol),
        "policyanalyzer.serviceAccountKeyLastAuthentication": ok([{"activity": None}]),
        "policyanalyzer.serviceAccountLastAuthentication": ok([{"activity": {"serviceAccount": {"fullResourceName": None}}}])}
    yield "iam-sa-vides", {"iam.service_accounts": ok([])}
    recent = {
        "iam.service_accounts": ok([{"email": a}, {"email": b, "disabled": False}, {"email": d, "disabled": True}]),
        f"iam.sa_keys:{a}": ok({"keys": [key(a, "ka", validAfterTime="2026-01-01T00:00:00Z")]}),
        f"iam.sa_keys:{b}": DENIED,
        f"iam.sa_keys:{d}": ok({"keys": []}),
        "policyanalyzer.serviceAccountKeyLastAuthentication": ok([
            {"activity": {"serviceAccountKey": {"fullResourceName": SA + a + "/keys/ka"},
                          "lastAuthenticatedTime": "2026-10-01T00:00:00Z"}}]),
        "policyanalyzer.serviceAccountLastAuthentication": ok([
            {"activity": {"serviceAccount": {"fullResourceName": SA + a}, "lastAuthenticatedTime": "2026-10-01T00:00:00Z"}},
            {"activity": {"serviceAccount": {"fullResourceName": SA + b}, "lastAuthenticatedTime": "2026-09-30"}}]),
        "crm.iam": ok({"bindings": [{"role": "roles/viewer", "members": ["group:g@example.com"]}]}),
    }
    yield "iam-tout-recent", recent
    yield "iam-cles-desactivees", {**recent, f"iam.sa_keys:{a}": ok({"keys": [key(a, "ka", disabled=True)]})}


def fw(name, net: str | None = "default", **kw):
    r = {"name": name, "network": NET + net if net else net, "direction": "INGRESS", "priority": 1000}
    r.update(kw)
    return r


def net_cases():
    insts = [
        {"name": "vm1", "tags": {"items": ["web"]}, "serviceAccounts": [{"email": "vm@x"}, {}],
         "networkInterfaces": [{"network": NET + "default", "subnetwork": SUB + "default"}, {"subnetwork": None}]},
        {"name": "vm2", "tags": None, "networkInterfaces": None},
    ]
    tpl = [{"name": "t1", "properties": {"tags": {"items": ["tpl-tag"]}, "serviceAccounts": [{"email": "tpl@x"}]}},
           {"name": "t2"}]
    rules = [
        fw("r-disabled", disabled=True),
        fw("r-gke", targetTags=["gke-prod-123-node"], sourceRanges=["10.0.0.0/8"], allowed=[{"IPProtocol": "all"}]),
        fw("r-ghost", targetTags=["ghost", "other"], sourceRanges=["0.0.0.0/0"], allowed=[{"IPProtocol": "tcp"}]),
        fw("r-tpl", targetTags=["tpl-tag"], sourceRanges=["10.1.0.0/16"],
           allowed=[{"IPProtocol": "tcp", "ports": ["0-65535"]}], logConfig={"enable": True}),
        fw("r-sa", targetServiceAccounts=["nobody@x"], sourceRanges=["::/0"], allowed=[{"IPProtocol": "udp"}]),
        fw("r-sa-ok", targetServiceAccounts=["tpl@x"], sourceRanges=["10.0.0.0/20"], allowed=[{"IPProtocol": "all"}]),
        fw("r-net", net="vide", sourceRanges=["192.168.0.0/16", "10.0.0.0", "0.0.0.0/0"],
           allowed=[{"IPProtocol": "6"}]),
        fw("r-nonet", net=None, direction=None, allowed=[{"IPProtocol": "all"}], sourceRanges=["10.0.0.0/8"]),
        fw("r-egress", direction="EGRESS", allowed=[{"IPProtocol": "all"}], sourceRanges=["10.0.0.0/8"]),
        fw("r-deny", denied=[{"IPProtocol": "all"}], sourceRanges=["10.0.0.0/8"]),
        fw("r-icmp", sourceRanges=["10.0.0.0/8"], allowed=[{"IPProtocol": "icmp"}], targetTags=["web"]),
    ]
    nets = [{"name": "default", "autoCreateSubnetworks": True, "subnetworks": ["a", "b"]},
            {"name": "vide", "peerings": [{"name": "p"}], "subnetworks": None},
            {"name": "gke-net"}, {"name": "sql-net", "autoCreateSubnetworks": False}]
    subs = [{"name": "default", "region": REG + "europe-west1", "network": NET + "default", "ipCidrRange": "10.132.0.0/20",
             "privateIpGoogleAccess": True},
            {"name": "orphan", "region": REG + "europe-west4", "network": NET + "default", "purpose": "PRIVATE_RFC_1918"},
            {"name": "in-empty", "region": "us-east1", "network": NET + "vide", "ipCidrRange": "10.9.0.0/24"},
            {"name": "proxy", "region": "us-east1", "network": NET + "default", "purpose": "REGIONAL_MANAGED_PROXY"},
            {"name": "nullp", "network": NET + "default", "purpose": None},
            {"name": "gke-sub", "region": "europe-west1", "network": NET + "gke-net"}]
    routers = [{"name": "r-nat", "region": REG + "europe-west1",
                "nats": [{"name": "nat-a", "logConfig": {"enable": True}}, {"name": "nat-b", "logConfig": None}, {}]},
               {"name": "r-bgp", "bgpPeers": [{"name": "x"}]}, {"name": "r-if", "interfaces": [{"name": "i"}]},
               {"name": "r-empty", "nats": [], "region": None}]
    tunnels = [{"name": "t-up", "status": "ESTABLISHED", "vpnGateway": REG + "europe-west1/vpnGateways/gw1"},
               {"name": "t-none", "region": REG + "us-east1"},
               {"name": "t-long", "status": "FAILED", "detailedStatus": "x" * 200, "vpnGateway": "gw2/"}]
    gws = [{"name": "gw1"}, {"name": "gw2", "region": REG + "europe-west1"}, {"name": "gw3"}]
    addrs = [{"name": "a1", "status": "RESERVED"},
             {"name": "a2", "status": "RESERVED", "address": "10.0.0.5", "addressType": "INTERNAL",
              "region": REG + "europe-west1", "creationTimestamp": "2024-02-03T04:05:06.789-07:00"},
             {"name": "a3", "status": "IN_USE"}, {"name": "a4", "status": None}]
    full = {
        "compute.instances": ok(insts), "compute.instance_templates": ok(tpl), "compute.firewalls": ok(rules),
        "compute.networks": ok(nets), "compute.subnetworks": ok(subs), "compute.routers": ok(routers),
        "compute.vpn_tunnels": ok(tunnels), "compute.vpn_gateways": ok(gws), "compute.addresses": ok(addrs),
        "gke.clusters": ok([{"name": "c1", "network": "gke-net", "subnetwork": "gke-sub"}, {"name": "c2"}]),
        "sql.instances": ok([{"name": "s1", "settings": {"ipConfiguration": {"privateNetwork": NET + "sql-net"}}},
                             {"name": "s2", "settings": {}}]),
    }
    yield "reseau-complet", full
    yield "reseau-sans-gke", {**full, "gke.clusters": ok([]), "sql.instances": DENIED,
                              "compute.instance_templates": DENIED}
    yield "reseau-gke-refuse", {**full, "gke.clusters": DENIED, "compute.instances": ok([])}
    yield "reseau-conforme", {
        "compute.instances": ok([{"name": "vm", "tags": {"items": ["web"]},
                                  "networkInterfaces": [{"network": NET + "custom", "subnetwork": SUB + "s1"}]}]),
        "compute.firewalls": ok([fw("ok-web", net="custom", targetTags=["web"], sourceRanges=["0.0.0.0/0"],
                                    allowed=[{"IPProtocol": "tcp", "ports": ["443"]}], logConfig={"enable": True}),
                                 fw("ok-int", net="custom", sourceRanges=["10.0.0.0/8"],
                                    allowed=[{"IPProtocol": "tcp", "ports": ["22"]}])]),
        "compute.networks": ok([{"name": "custom", "autoCreateSubnetworks": False}]),
        "compute.subnetworks": ok([{"name": "s1", "network": NET + "custom", "region": "r", "privateIpGoogleAccess": True}]),
        "compute.routers": ok([{"name": "r", "nats": [{"name": "n", "logConfig": {"enable": True}}]}]),
        "compute.vpn_tunnels": ok([{"name": "t", "status": "ESTABLISHED", "vpnGateway": "gw"}]),
        "compute.vpn_gateways": ok([{"name": "gw"}]),
        "compute.addresses": ok([{"name": "a", "status": "IN_USE"}]),
        "gke.clusters": ok([]), "sql.instances": ok([]),
    }
    yield "reseau-vide", {
        "compute.firewalls": ok([]), "compute.networks": ok([]), "compute.subnetworks": ok([]),
        "compute.routers": ok([]), "compute.vpn_tunnels": DENIED, "compute.vpn_gateways": None,
        "compute.addresses": ok([]),
    }
    yield "reseau-nul", {
        "compute.firewalls": ok(None), "compute.networks": ok(None), "compute.subnetworks": ok(None),
        "compute.routers": ok(None), "compute.vpn_tunnels": ok(None), "compute.vpn_gateways": ok(None),
        "compute.addresses": ok(None), "compute.instances": ok(None),
    }
    yield "reseau-vide-sous-reseaux-refuses", {"compute.networks": ok([]), "compute.subnetworks": DENIED}
    yield "reseau-sans-internet", {"compute.firewalls": ok([fw("int", sourceRanges=["10.0.0.0/8"],
                                                               allowed=[{"IPProtocol": "tcp", "ports": ["1-65535"]}])]),
                                   "compute.routers": ok([{"name": "r", "nats": [{"name": "n"}]}])}
    yield "reseau-plage-invalide", {"compute.firewalls": ok([fw("bad", sourceRanges=["10.0.0.0/x"],
                                                                allowed=[{"IPProtocol": "all"}])])}
    yield "reseau-ports-invalides", {"compute.firewalls": ok([fw("badp", sourceRanges=["10.0.0.0/8"],
                                                                 allowed=[{"IPProtocol": "tcp", "ports": ["a-b"]}])])}


def build(base, sets):
    raw = copy.deepcopy(base)
    for k, v in sets.items():
        if v is None:
            raw["calls"].pop(k, None)
        else:
            raw["calls"][k] = v
    return raw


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


def all_cases():
    for gen in (contact_cases, vpcsc_cases, resource_cases, gemini_cases, iam_cases, net_cases):
        yield from gen()


def compute():
    bases = {b: json.load(open(os.path.join(GO, "testdata", f"raw_{b}.json"), encoding="utf-8")) for b in ("prod", "dev")}
    out = []
    for name, sets in all_cases():
        for b in ("prod", "dev"):
            exp = outcome(build(bases[b], sets), False, ["example.com"])
            out.append({"name": f"{b}:{name}", "base": b, "set": sets, "expected": exp})
    return out


if __name__ == "__main__":
    if len(sys.argv) == 2 and sys.argv[1] == "--stdout":
        json.dump(compute(), sys.stdout, ensure_ascii=False)
        sys.exit(0)
    runs = [json.loads(subprocess.run([sys.executable, __file__, "--stdout"], check=True, capture_output=True,
                                      env={**os.environ, "PYTHONHASHSEED": s}).stdout) for s in ("0", "1", "2")]
    if any(r != runs[0] for r in runs[1:]):
        sys.exit("résultats Python instables selon PYTHONHASHSEED : à corriger avant d'écrire extra.json")
    with open(os.path.join(HERE, "extra.json"), "w", encoding="utf-8") as f:
        json.dump({"cases": runs[0]}, f, ensure_ascii=False, indent=0)
    print(f"{len(runs[0])} cas écrits dans extra.json")
