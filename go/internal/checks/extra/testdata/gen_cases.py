#!/usr/bin/env python3
"""Cas faits main pour les branches de checks/extra.py que les collectes de démonstration n'exercent pas.

Chaque cas part d'une base (go/testdata/raw_<base>.json), remplace des clés de « calls » (None = supprimer la
clé ; « prefix:* » supprime toutes les clés « prefix:... ») et enregistre le résultat du moteur Python pour les
contrôles d'extra.py, ainsi que evaluator_for(...).open_ports(SENSITIVE) pour chaque interface interrogée.

Usage (depuis n'importe où) : python3 gen_cases.py   ->   cases.json (à côté de ce script)
"""
from __future__ import annotations

import copy
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
GO = os.path.abspath(os.path.join(HERE, "..", "..", "..", ".."))
sys.path.insert(0, os.path.dirname(GO))

from gcpaudit.checks.compute import SENSITIVE  # noqa: E402
from gcpaudit.checks.extra import eff_entries, evaluator_for  # noqa: E402
from gcpaudit.model import Ctx, last, run_checks  # noqa: E402

IDS = ["IAM-014", "IAM-015", "NET-013", "SRV-006", "SRV-007", "CB-001", "CB-002", "CB-003", "AR-001", "AR-002",
       "AR-003", "PS-001", "PS-002", "DP-001", "DP-002", "DP-003", "NB-001", "NB-002"]

P = "demo-shop-prod"
CE = "123456789012-compute@developer.gserviceaccount.com"
NET = f"https://www.googleapis.com/compute/v1/projects/{P}/global/networks/default"
ZONE = f"https://www.googleapis.com/compute/v1/projects/{P}/zones/europe-west1-b"


def ok(data, **kw):
    return {"status": "ok", "data": data, **kw}


DENIED = {"status": "denied", "http": 403, "error": "refusé"}


def apply(raw, sets):
    raw = copy.deepcopy(raw)
    calls = raw["calls"]
    for k, v in sets.items():
        if k.endswith(":*"):
            for x in [x for x in calls if x.startswith(k[:-1])]:
                del calls[x]
            continue
        if v is None:
            calls.pop(k, None)
        else:
            calls[k] = v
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
    return out


def evaluators(raw):
    """[(zone, nom, nic, ouverts, tous-ports)] pour chaque interface interrogée dont l'instance est connue."""
    c = Ctx(raw)
    out = []
    try:
        effs = eff_entries(c)
        insts = c.opt("compute.instances") or []
    except Exception:  # noqa: BLE001
        return out
    for zone, name, nic, eff in effs:
        inst = next((i for i in insts if i.get("name") == name and last(i.get("zone")) == zone), None)
        if inst is None:
            continue
        opened, everything = evaluator_for(c, inst, nic, eff).open_ports(SENSITIVE)
        out.append({"zone": zone, "name": name, "nic": nic, "open": [list(x) for x in opened], "all": everything})
    return out


# --------------------------------------------------------------------- données
def inst(name, nics, sas=(), zone=ZONE):
    return {"name": name, "zone": zone, "networkInterfaces": nics, "serviceAccounts": [{"email": s} for s in sas]}


def nic(name: str | None = "nic0", network=NET, nat=True):
    n = {"network": network, "accessConfigs": [{"natIP": "34.1.2.3"}] if nat else []}
    if name is not None:
        n["name"] = name
    return n


POL_VARIETY = [
    {"name": "9", "type": "HIERARCHY", "displayName": "org-pol", "rules": [
        {"priority": 10, "direction": "INGRESS", "action": "allow", "ruleName": "ok-v6",
         "match": {"srcIpRanges": ["::/0"], "srcRegionCodes": ["FR"], "srcFqdns": ["x.example"],
                   "layer4Configs": [{"ipProtocol": "tcp"}, {"ipProtocol": "udp", "ports": ["53", "123-124"]}]}},
        {"priority": 11, "direction": "INGRESS", "action": "allow", "disabled": True,
         "match": {"srcIpRanges": ["0.0.0.0/0"], "layer4Configs": [{"ipProtocol": "all"}]}},
        {"priority": 12, "direction": "EGRESS", "action": "allow",
         "match": {"srcIpRanges": ["0.0.0.0/0"], "layer4Configs": [{"ipProtocol": "all"}]}},
        {"priority": 13, "direction": None, "action": "allow",
         "match": {"srcIpRanges": ["0.0.0.0/0"], "layer4Configs": [{"ipProtocol": "all"}]}},
        {"priority": 14, "action": "goto_next",
         "match": {"srcIpRanges": ["0.0.0.0/0"], "layer4Configs": [{"ipProtocol": "all"}]}},
        {"priority": 15, "action": "allow", "match": {"srcIpRanges": ["10.0.0.0/8"], "layer4Configs": [{"ipProtocol": "all"}]}},
        {"action": "allow", "match": {"srcIpRanges": ["0.0.0.0/0"], "srcThreatIntelligences": ["iplist-tor"],
                                      "layer4Configs": [{"ports": ["8080"]}]}},
        {"priority": 1000.0, "action": "allow", "ruleName": "float-prio",
         "match": {"srcIpRanges": ["0.0.0.0/0"], "layer4Configs": [{"ipProtocol": "tcp", "ports": ["8443"]}]}},
        {"priority": 1000, "action": "allow", "ruleName": "dup-prio",
         "match": {"srcIpRanges": ["0.0.0.0/0"], "layer4Configs": [{"ipProtocol": "tcp", "ports": ["9443"]}]}},
        {"priority": 20, "action": "allow", "match": None},
    ]},
    {"name": "net-pol-id", "type": "NETWORK", "shortName": "short-net", "rules": [
        {"priority": 500, "action": "allow", "ruleName": "",
         "match": {"srcIpRanges": ["0.0.0.0/0", "::/0"], "layer4Configs": []}},
        {"priority": 501, "action": "deny", "match": {"srcIpRanges": ["0.0.0.0/0"], "layer4Configs": [{"ipProtocol": "all"}]}},
    ]},
    {"name": None, "type": "NETWORK_REGIONAL", "rules": [
        {"priority": 7, "action": "allow", "match": {"srcIpRanges": ["0.0.0.0/0"],
                                                       "layer4Configs": [{"ipProtocol": "tcp", "ports": ["22"]}]}},
    ]},
    {"name": "no-type-pol", "rules": None},
]

EVAL_FWS = [
    {"name": "vpc-all", "direction": "INGRESS", "priority": 900, "sourceRanges": ["0.0.0.0/0"], "allowed": [{"IPProtocol": "all"}]},
    {"name": "vpc-ssh", "priority": 1000, "sourceRanges": ["0.0.0.0/0"], "allowed": [{"IPProtocol": "6", "ports": ["22", "2000-2005"]}]},
    {"name": "vpc-deny-tags", "priority": 100, "sourceRanges": ["0.0.0.0/0"], "sourceTags": ["x"], "denied": [{"IPProtocol": "tcp"}]},
]

EVAL_POLS = [
    {"name": "h", "type": "HIERARCHY", "displayName": "org", "rules": [
        {"priority": 1, "action": "deny", "match": {"srcIpRanges": ["0.0.0.0/0"], "layer4Configs": [{"ipProtocol": "tcp", "ports": ["3389"]}]}},
        {"priority": 2, "action": "allow", "targetServiceAccounts": ["web@demo-shop-prod.iam.gserviceaccount.com"],
         "match": {"srcIpRanges": ["0.0.0.0/0"], "layer4Configs": [{"ipProtocol": "tcp", "ports": ["6379"]}]}},
        {"priority": 3, "action": "goto_next", "match": {"srcIpRanges": ["0.0.0.0/0"], "layer4Configs": [{"ipProtocol": "all"}]}},
    ]},
    {"name": "n", "type": "NETWORK", "displayName": "netpol", "rules": [
        {"priority": 10, "action": "allow", "targetResources": [NET],
         "match": {"srcIpRanges": ["0.0.0.0/0"], "layer4Configs": [{"ipProtocol": "tcp", "ports": ["5432"]}]}},
        {"priority": 11, "action": "allow", "targetResources": ["https://x/other"],
         "match": {"srcIpRanges": ["0.0.0.0/0"], "layer4Configs": [{"ipProtocol": "tcp", "ports": ["27017"]}]}},
        {"priority": 12, "action": "deny", "match": {"srcIpRanges": ["0.0.0.0/0"], "layer4Configs": [{"ipProtocol": "tcp", "ports": ["22"]}]}},
    ]},
]

GROUP_BIG = [{"preferredMemberKey": {"id": f"user{i:02d}@example.com"}, "type": "USER"} for i in range(43)]
GROUP_BIG[3] = {"preferredMemberKey": {"id": "sub-team@example.com"}, "type": "GROUP"}
GROUP_BIG[5] = {"preferredMemberKey": {"id": None}}
GROUP_BIG[6] = {"preferredMemberKey": None, "type": "USER"}
GROUP_BIG[7] = {"type": None}


def iam_policy(bindings):
    return ok({"version": 1, "bindings": bindings})


CASES = []


def case(name, sets, base="prod", show=False, domains=("example.com",)):
    CASES.append({"name": name, "base": base, "set": sets, "show": show, "domains": list(domains)})


# ---- IAM-014 / IAM-015
case("iam-limite", {
    "crm.iam": iam_policy([
        {"role": "roles/viewer", "members": ["serviceAccount:runner@other-proj.iam.gserviceaccount.com",
                                             "serviceAccount:u@v:w.iam.gserviceaccount.com",
                                             "serviceAccount:999-compute@developer.gserviceaccount.com",
                                             "serviceAccount:demo-shop-prod@appspot.gserviceaccount.com",
                                             "serviceAccount:service-123@gcp-sa-foo.iam.gserviceaccount.com"]},
        {"role": "roles/browser", "members": ["serviceAccount:runner@other-proj.iam.gserviceaccount.com",
                                              "serviceAccount:Other-App@appspot.gserviceaccount.com"]},
    ]),
    "iam.sa_iam:*": None,
    "iam.sa_iam:a@demo-shop-prod.iam.gserviceaccount.com": ok({"bindings": [
        {"role": "roles/iam.serviceAccountUser", "members": ["serviceAccount:zed@third.iam.gserviceaccount.com", "user:x@example.com"]},
        {"members": ["user:y@example.com"]}]}),
    "iam.sa_iam:b@demo-shop-prod.iam.gserviceaccount.com": DENIED,
    "iam.sa_iam:c@demo-shop-prod.iam.gserviceaccount.com": ok(None),
})
case("iam-limite-sans-heritage", {
    "crm.iam": iam_policy([{"role": "roles/viewer", "members": ["serviceAccount:runner@other-proj.iam.gserviceaccount.com"]}]),
    "iam.sa_iam:*": None, "crm.iam.folder:222222222222": DENIED, "crm.iam.org:111111111111": None,
})
case("iam-aucun", {
    "crm.iam": iam_policy([{"role": "roles/owner", "members": ["user:alice@example.com",
                                                             f"serviceAccount:{CE}"]}]),
    "iam.sa_iam:*": None,
})
case("iam-sans-ancetres", {
    "crm.iam": iam_policy([{"role": "roles/viewer", "members": ["serviceAccount:r@o.iam.gserviceaccount.com"]}]),
    "iam.sa_iam:*": None, "crm.ancestry": DENIED,
})
case("iam-elevation", {
    "crm.iam": iam_policy([{"role": "projects/demo-shop-prod/roles/deployer",
                            "members": ["serviceAccount:r@o.iam.gserviceaccount.com"]},
                           {"role": "roles/viewer", "members": ["serviceAccount:r@o.iam.gserviceaccount.com"]}]),
    "iam.sa_iam:*": None,
    "iam.custom_roles": ok([{"name": "projects/demo-shop-prod/roles/deployer",
                             "includedPermissions": ["iam.serviceAccounts.actAs", "compute.instances.create"]}]),
})
case("iam-sa-role-admin", {
    "crm.iam": iam_policy([{"role": "roles/viewer", "members": ["user:a@example.com"]}]),
    "iam.sa_iam:*": None,
    "iam.sa_iam:a@demo-shop-prod.iam.gserviceaccount.com": ok({"bindings": [
        {"role": "roles/iam.serviceAccountTokenCreator", "members": ["serviceAccount:zed@third.iam.gserviceaccount.com"]}]}),
    "iam.sa_iam:d@demo-shop-prod.iam.gserviceaccount.com": ok({"bindings": [
        {"members": ["serviceAccount:zed@third.iam.gserviceaccount.com"]}]}),
})
case("groupes-gros", {
    "crm.iam": iam_policy([
        {"role": "roles/owner", "members": ["group:big@example.com", "group:unread@example.com"]},
        {"role": "roles/viewer", "members": ["group:viewers@example.com"]},
        {"role": "roles/iam.serviceAccountAdmin", "members": ["group:big@example.com"]},
        {"role": "roles/storage.admin", "members": ["group:empty@example.com"]},
        {"role": "roles/viewer", "members": ["group:aaa@example.com"]},
        {"role": "projects/demo-shop-prod/roles/deployer", "members": ["group:aaa@example.com"]},
    ]),
    "cloudidentity.members:big@example.com": ok(GROUP_BIG),
    "cloudidentity.members:empty@example.com": ok([]),
    "cloudidentity.members:aaa@example.com": ok([{"preferredMemberKey": {"id": "x@example.com"}}]),
    "cloudidentity.members:unread@example.com": DENIED,
    "iam.custom_roles": ok([{"name": "projects/demo-shop-prod/roles/deployer",
                             "includedPermissions": ["iam.serviceAccounts.actAs", "compute.instances.create"]}]),
})
case("groupes-illisibles", {
    "crm.iam": iam_policy([{"role": "roles/owner", "members": ["group:zz@example.com", "group:aa@example.com"]}]),
    "cloudidentity.members:aa@example.com": ok(None),
    "cloudidentity.members:zz@example.com": DENIED,
})
case("groupes-aucun", {"crm.iam": iam_policy([{"role": "roles/viewer", "members": ["group:v@example.com"]}])})

# ---- NET-013
NOPUB = ok([inst("a", [nic(nat=False)]), inst("b", [{"accessConfigs": [{"natIP": ""}]}]), inst("c", [])])
case("net-na", {"compute.eff_fw:*": None, "compute.eff_fw_scope": ok({"queried": 0, "skipped": 0}), "compute.instances": NOPUB})
case("net-na-sans-scope", {"compute.eff_fw:*": None, "compute.eff_fw_scope": None, "compute.instances": NOPUB})
case("net-instances-null", {"compute.eff_fw:*": None, "compute.eff_fw_scope": DENIED, "compute.instances": ok(None)})
case("net-instances-null-queried", {"compute.eff_fw:*": None, "compute.eff_fw_scope": ok({"queried": 1}),
                                    "compute.instances": ok(None)})
case("net-non-collecte", {"compute.eff_fw:*": None})
case("net-natip-sans-scope", {"compute.eff_fw:*": None, "compute.eff_fw_scope": ok({})})
case("net-cles-python", {"compute.eff_fw:*": None, "compute.eff_fw:europe-west1-b/web-1/nic0": ok({"firewallPolicys": [
    {"type": "NETWORK", "displayName": 42, "rules": [
        {"priority": True, "action": "allow", "match": {"srcIpRanges": ["0.0.0.0/0"], "layer4Configs": [{"ipProtocol": "all"}]}},
        {"priority": 1, "action": "allow", "match": {"srcIpRanges": ["0.0.0.0/0"], "layer4Configs": [{"ipProtocol": "udp"}]}},
        {"priority": 1.0, "action": "allow", "match": {"srcIpRanges": ["0.0.0.0/0"], "layer4Configs": [{"ipProtocol": "tcp"}]}},
        {"priority": False, "action": "allow", "match": {"srcIpRanges": ["0.0.0.0/0"], "layer4Configs": [{"ipProtocol": "esp"}]}},
        {"priority": 0, "action": "allow", "match": {"srcIpRanges": ["0.0.0.0/0"], "layer4Configs": [{"ipProtocol": "ah"}]}}]},
    {"type": "NETWORK", "displayName": "42", "rules": [
        {"priority": 1, "action": "allow", "match": {"srcIpRanges": ["0.0.0.0/0"], "layer4Configs": [{"ipProtocol": "icmp"}]}}]},
    {"type": "NETWORK", "displayName": 42.0, "rules": [
        {"priority": 1, "action": "allow", "match": {"srcIpRanges": ["0.0.0.0/0"], "layer4Configs": [{"ipProtocol": "gre"}]}}]}]})})
case("net-illisible", {"compute.eff_fw:*": None, "compute.eff_fw:z/a/nic0": DENIED,
                       "compute.eff_fw:z/b/nic0": {"status": "notfound", "error": "nf"}})
case("net-illisible-vide", {"compute.eff_fw:*": None, "compute.eff_fw:z/a/nic0": {}})
case("net-api-off", {"compute.eff_fw:*": None, "compute.eff_fw:z/a/nic0": {"status": "api_off", "api": "compute.googleapis.com"}})
case("net-cle-invalide", {"compute.eff_fw:z/a": ok({})})
case("net-cle-invalide-longue", {"compute.eff_fw:z/a/b/c": ok({})})
case("net-sans-politique", {"compute.eff_fw:*": None, "compute.eff_fw:europe-west1-b/web-1/nic0": ok({"firewalls": EVAL_FWS}),
                            "compute.eff_fw:europe-west1-b/x/nic0": ok(None),
                            "compute.eff_fw_scope": ok({"queried": 2, "skipped": 3})})
case("net-politique-fermee", {"compute.eff_fw:*": None, "compute.eff_fw:europe-west1-b/web-1/nic0": ok(
    {"firewallPolicies": [{"type": "HIERARCHY", "name": "p", "rules": [
        {"priority": 1, "action": "deny", "match": {"srcIpRanges": ["0.0.0.0/0"]}}]}]}),
    "compute.eff_fw_scope": ok({"queried": 1, "skipped": "2"})})
case("net-variete", {
    "compute.eff_fw:*": None,
    "compute.eff_fw:europe-west1-b/web-1/nic0": ok({"firewallPolicys": POL_VARIETY, "firewalls": EVAL_FWS}),
    "compute.eff_fw:europe-west1-b/bastion/nic0": ok({"firewallPolicys": [], "firewallPolicies": POL_VARIETY[:2]}),
    "compute.eff_fw:europe-west1-b/ghost/nic1": ok({"firewallPolicys": POL_VARIETY[2:]}),
})
case("net-nom-liste", {"compute.eff_fw:*": None, "compute.eff_fw:europe-west1-b/web-1/nic0": ok({"firewallPolicys": [
    {"type": "NETWORK", "displayName": ["x"], "rules": [
        {"priority": 1, "action": "allow", "match": {"srcIpRanges": ["0.0.0.0/0"]}}]}]})})
case("net-priorite-dict", {"compute.eff_fw:*": None, "compute.eff_fw:europe-west1-b/web-1/nic0": ok({"firewallPolicys": [
    {"type": "NETWORK", "displayName": "p", "rules": [
        {"priority": {"a": 1}, "action": "allow", "match": {"srcIpRanges": ["0.0.0.0/0"]}}]}]})})
case("net-port-entier", {"compute.eff_fw:*": None, "compute.eff_fw:europe-west1-b/web-1/nic0": ok(
    {"firewallPolicys": [{"type": "NETWORK", "name": "p", "rules": [
        {"priority": 1, "action": "allow", "match": {"srcIpRanges": ["0.0.0.0/0"],
                                                       "layer4Configs": [{"ipProtocol": "tcp", "ports": [80]}]}}]}]})})

# ---- évaluateur (pare-feu effectif d'une interface)
case("eval", {
    "compute.eff_fw:*": None,
    "compute.instances": ok([
        inst("web", [nic(), nic("nic1", network="https://x/other")], sas=["web@demo-shop-prod.iam.gserviceaccount.com"]),
        inst("db", [nic(name=None)], sas=[CE]),
        inst("nosa", [{"name": "nic0", "network": None}]),
        {"name": "bare", "zone": ZONE},
    ]),
    "compute.networks": ok([{"selfLink": NET, "networkFirewallPolicyEnforcementOrder": "AFTER_CLASSIC_FIREWALL"},
                            {"selfLink": NET, "networkFirewallPolicyEnforcementOrder": "BEFORE_CLASSIC_FIREWALL"},
                            {"name": "sans-selflink", "networkFirewallPolicyEnforcementOrder": "BEFORE_CLASSIC_FIREWALL"}]),
    "compute.eff_fw:europe-west1-b/web/nic0": ok({"firewallPolicys": EVAL_POLS, "firewalls": EVAL_FWS}),
    "compute.eff_fw:europe-west1-b/web/nic1": ok({"firewallPolicys": EVAL_POLS, "firewalls": EVAL_FWS[1:]}),
    "compute.eff_fw:europe-west1-b/web/nic9": ok({"firewalls": EVAL_FWS[1:]}),
    "compute.eff_fw:europe-west1-b/db/nic0": ok({"firewallPolicys": EVAL_POLS, "firewalls": EVAL_FWS[1:]}),
    "compute.eff_fw:europe-west1-b/nosa/nic0": ok({"firewallPolicys": EVAL_POLS, "firewalls": EVAL_FWS}),
    "compute.eff_fw:europe-west1-b/bare/nic0": ok({"firewalls": EVAL_FWS[:1]}),
})
case("eval-reseaux-illisibles", {
    "compute.eff_fw:*": None, "compute.networks": DENIED,
    "compute.instances": ok([inst("web", [nic()], sas=["web@demo-shop-prod.iam.gserviceaccount.com"])]),
    "compute.eff_fw:europe-west1-b/web/nic0": ok({"firewallPolicys": EVAL_POLS, "firewalls": EVAL_FWS}),
})

# ---- App Engine
case("ae-refus", {"appengine.firewall": ok([
    {"priority": 1000, "action": "ALLOW", "sourceRange": "10.0.0.0/8"},
    {"priority": "2147483647", "action": "DENY", "sourceRange": "*", "description": "default"}])})
case("ae-sans-defaut", {"appengine.firewall": ok([{"priority": 100, "action": "ALLOW", "sourceRange": "0.0.0.0/0"}])})
case("ae-refus-allow-tout", {"appengine.firewall": ok([
    {"priority": 100, "action": "ALLOW", "sourceRange": "*"},
    {"priority": 2147483647, "action": "DENY", "sourceRange": "*"}])})
case("ae-refus-allow-null", {"appengine.firewall": ok([
    {"priority": 100, "action": "ALLOW", "sourceRange": None},
    {"priority": 2147483647.0, "action": "DENY"},
    {"priority": 2147483647, "action": "DENY"}])})
case("ae-vide", {"appengine.firewall": ok([])})
case("ae-app-null", {"appengine.app": ok(None)})
case("ae-app-vide", {"appengine.app": ok({}), "appengine.firewall": ok(None)})
case("ae-versions", {
    "appengine.services": ok([{"id": "default"}, {"id": "api"}, {"id": "admin"}, {"id": 7}]),
    "appengine.versions:default": ok([
        {"id": "v1", "servingStatus": "SERVING", "handlers": [{"urlRegex": "/.*", "securityLevel": "SECURE_ALWAYS"}]},
        {"id": "v2", "servingStatus": "STOPPED"},
        {"id": "v3", "servingStatus": "SERVING", "env": "flexible"},
        {"id": "v4", "servingStatus": "SERVING", "env": None, "handlers": None}]),
    "appengine.versions:api": ok([
        {"id": "a1", "servingStatus": "SERVING", "env": "standard", "handlers": [
            {"urlRegex": "/" + "x" * 150, "securityLevel": "SECURE_OPTIONAL"},
            {"securityLevel": "SECURE_DEFAULT"},
            {"urlRegex": "/" + "y" * 80}]}]),
    "appengine.versions:admin": DENIED,
    "appengine.versions:7": ok([{"id": "n", "servingStatus": "SERVING", "handlers": [{"urlRegex": "/n", "securityLevel": "SECURE_ALWAYS"}]}]),
})
case("ae-versions-ok", {
    "appengine.services": ok([{"id": "default"}]),
    "appengine.versions:default": ok([{"id": "v1", "servingStatus": "SERVING", "handlers": [
        {"urlRegex": "/.*", "securityLevel": "SECURE_ALWAYS"}]}])})
case("ae-versions-flex", {
    "appengine.services": ok([{"id": "default"}]),
    "appengine.versions:default": ok([{"id": "v1", "servingStatus": "SERVING", "env": "flexible"}])})
case("ae-versions-handler-null", {
    "appengine.versions:default": ok([{"id": "v1", "servingStatus": "SERVING", "handlers": [{"urlRegex": None}]}])})
case("ae-service-sans-id", {"appengine.services": ok([{"name": "x"}])})

# ---- Cloud Build
TRIG_RICH = [
    {"name": "deploy", "id": "t1", "disabled": True,
     "serviceAccount": "projects/demo-shop-prod/serviceAccounts/ci-deployer@demo-shop-prod.iam.gserviceaccount.com",
     "substitutions": {"_DB_PASSWORD": "S3cr3t!Value9", "_N": 5, "": "AKIA" "ABCDEFGHIJKLMNOP", "_FLAG": True,
                       "_NUL": None},
     "repositoryEventConfig": {"pullRequest": {"branch": "main", "commentControl": "COMMENTS_ENABLED"}},
     "build": {"steps": [
         {"env": ["API_KEY=abcd1234efgh", "NOEQUALS", "=ghp_" "abcdefghijklmnopqrstuvwxyz0123456789", "SAFE=1"],
          "args": ["--password=Hunter2xyz", "-c", "echo"],
          "script": "export TOKEN=abcdef123456\nmysql -u root -pS3cr3tpw db"},
         {"args": None, "script": ""},
         {"env": None, "args": ["curl https://user:Pa55word@example.org/x"]}]}},
    {"id": "t2", "bitbucketServerTriggerConfig": {"pullRequest": {"branch": "x"}},
     "approvalConfig": {"approvalRequired": False}},
    {"name": "pr-approved", "github": {"pullRequest": {"commentControl": "COMMENTS_DISABLED"}},
     "approvalConfig": {"approvalRequired": True}, "serviceAccount": ""},
    {"name": "pr-null-cc", "github": {"pullRequest": {"commentControl": None}}, "serviceAccount": "nobody@x.iam.gserviceaccount.com"},
    {"name": "push", "github": {"push": {"branch": "main"}}, "serviceAccount": "a/b/"},
]
case("cb-riche", {"cloudbuild.triggers": ok(TRIG_RICH)})
case("cb-riche-secrets", {"cloudbuild.triggers": ok(TRIG_RICH)}, show=True)
case("cb-sa-defaut-illisible", {"cloudbuild.triggers": ok(TRIG_RICH), "cloudbuild.default_sa": DENIED})
case("cb-sa-defaut-vide", {"cloudbuild.triggers": ok(TRIG_RICH), "cloudbuild.default_sa": ok({"serviceAccountEmail": ""}),
                           "crm.project": DENIED})
case("cb-sa-defaut-prive", {"cloudbuild.triggers": ok([{"id": "t"}]), "cloudbuild.default_sa": ok(
    {"serviceAccountEmail": "app-backend@demo-shop-prod.iam.gserviceaccount.com"})})
case("cb-propre", {"cloudbuild.triggers": ok([
    {"name": "ok", "serviceAccount": "nobody@demo-shop-prod.iam.gserviceaccount.com",
     "github": {"pullRequest": {"commentControl": "COMMENTS_ENABLED_FOR_EXTERNAL_CONTRIBUTORS_ONLY"}},
     "substitutions": {"_REGION": "europe-west1"}, "build": {"steps": [{"args": ["build", "."], "env": ["A=b"]}]}}])})
case("cb-env-entier", {"cloudbuild.triggers": ok([{"name": "x", "build": {"steps": [{"env": [5]}]}}])})
case("cb-script-liste", {"cloudbuild.triggers": ok([{"name": "x", "build": {"steps": [{"script": ["a"]}]}}])})
case("cb-args-entier", {"cloudbuild.triggers": ok([{"name": "x", "build": {"steps": [{"args": ["a", 1]}]}}])})
case("cb-iam-illisible", {"cloudbuild.triggers": ok([{"name": "x"}]), "crm.iam": DENIED})

# ---- Artifact Registry
REPO = "projects/demo-shop-prod/locations/europe-west1/repositories/"
SVC = lambda *n: ok([{"config": {"name": s}} for s in n] + [{"name": "projects/1/services/run.googleapis.com"}])  # noqa: E731
case("ar-propre", {
    "artifactregistry.repos": ok([{"name": REPO + "a", "format": "DOCKER",
                                   "vulnerabilityScanningConfig": {"enablementState": "SCANNING_ACTIVE"}},
                                  {"name": REPO + "b", "format": "MAVEN"},
                                  {"name": REPO + "c", "format": "DOCKER", "vulnerabilityScanningConfig": None}]),
    "artifactregistry.iam:" + REPO + "a": ok({"bindings": [{"role": "roles/artifactregistry.reader", "members": ["user:a@example.com"]}]}),
    "artifactregistry.iam:" + REPO + "b": DENIED,
    "artifactregistry.iam:" + REPO + "c": ok(None),
    "serviceusage.enabled": SVC("containerscanning.googleapis.com", "containerregistry.googleapis.com"),
    "storage.buckets": ok([{"name": "eu.artifacts.demo-shop-prod.appspot.com"}, {"name": "artifacts.demo-shop-prod.appspot.com"},
                           {"name": "other"}]),
})
case("ar-analyse-partielle", {
    "artifactregistry.repos": ok([{"name": REPO + "a", "format": "DOCKER",
                                   "vulnerabilityScanningConfig": {"enablementState": "SCANNING_DISABLED"}},
                                  {"name": REPO + "c", "format": "DOCKER", "vulnerabilityScanningConfig": {"enablementState": None}}]),
    "serviceusage.enabled": SVC("containerscanning.googleapis.com"),
    "storage.buckets": ok([]),
})
case("ar-sans-api", {
    "artifactregistry.repos": ok([{"name": REPO + "c", "format": "DOCKER"}]),
    "serviceusage.enabled": SVC("compute.googleapis.com"), "storage.buckets": DENIED,
})
case("ar-services-null", {"serviceusage.enabled": ok(None)})
case("ar-services-illisibles", {"serviceusage.enabled": DENIED})
case("ar-public", {
    "artifactregistry.repos": ok([{"name": REPO + "a", "format": "NPM"}, {"name": REPO + "b"}, {"name": "short/b"}]),
    "artifactregistry.iam:" + REPO + "a": ok({"bindings": [
        {"role": "roles/artifactregistry.reader", "members": ["allUsers", "allAuthenticatedUsers"]},
        {"role": "roles/artifactregistry.writer", "members": ["allUsers"]}]}),
    "artifactregistry.iam:" + REPO + "b": ok({"bindings": [{"members": ["allUsers"]}]}),
    "artifactregistry.iam:short/b": ok({"bindings": [{"role": "r", "members": ["user:a@example.com"]}]}),
})
case("ar-nom-court", {
    "artifactregistry.repos": ok([{"name": "short/b", "format": "DOCKER"}]),
    "artifactregistry.iam:short/b": ok({"bindings": [{"role": "r", "members": ["allUsers"]}]}),
})
case("ar-tout-illisible", {"artifactregistry.repos": ok([{"name": REPO + "z"}])})

# ---- Pub/Sub
case("ps-propre", {
    "pubsub.topics": ok([{"name": "projects/demo-shop-prod/topics/t1"}, {"name": "projects/demo-shop-prod/topics/t2/"}]),
    "pubsub.subscriptions": ok([
        {"name": "projects/demo-shop-prod/subscriptions/s1", "pushConfig": {"pushEndpoint": "https://a", "oidcToken": {"serviceAccountEmail": "x"}}},
        {"name": "projects/demo-shop-prod/subscriptions/s2", "pushConfig": {}},
        {"name": "projects/demo-shop-prod/subscriptions/s3"}]),
    "pubsub.iam:projects/demo-shop-prod/topics/t1": ok({}),
    "pubsub.iam:projects/demo-shop-prod/topics/t2/": ok({"bindings": [{"role": "roles/pubsub.publisher", "members": ["allAuthenticatedUsers"]}]}),
    "pubsub.iam:projects/demo-shop-prod/subscriptions/s1": DENIED,
    "pubsub.iam:projects/demo-shop-prod/subscriptions/s2": ok({}),
})
case("ps-sans-public", {
    "pubsub.topics": ok([{"name": "t1"}]), "pubsub.subscriptions": DENIED,
    "pubsub.iam:t1": ok({"bindings": [{"role": "r", "members": ["user:a@example.com"]}]}),
})
case("ps-vide", {"pubsub.topics": ok([]), "pubsub.subscriptions": ok([])})
case("ps-push-oidc", {"pubsub.subscriptions": ok([
    {"name": "s1", "pushConfig": {"pushEndpoint": "https://a", "oidcToken": {"serviceAccountEmail": "x"}}}])})
case("ps-push-sans-nom", {"pubsub.subscriptions": ok([{"pushConfig": {"pushEndpoint": "https://a"}}])})

# ---- Dataproc / Workbench
DPC = [
    {"clusterName": "a"},
    {"clusterName": "b", "labels": {"goog-dataproc-location": "europe-west1"},
     "config": {"gceClusterConfig": {"internalIpOnly": True, "serviceAccount": CE},
                "encryptionConfig": {"gcePdKmsKeyName": "projects/p/locations/l/keyRings/k/cryptoKeys/c"}}},
    {"clusterName": "c", "labels": None, "config": {"gceClusterConfig": {"internalIpOnly": True, "serviceAccount": "dp@demo-shop-prod.iam.gserviceaccount.com"},
                                                    "encryptionConfig": {"gcePdKmsKeyName": "k"}}},
    {"clusterName": "d", "config": {"gceClusterConfig": {"serviceAccount": ""}, "encryptionConfig": None}},
]
case("dp-mixte", {"dataproc.clusters": ok(DPC)})
case("dp-propre", {"dataproc.clusters": ok([DPC[2]])})
case("dp-vide", {"dataproc.clusters": ok([])})
case("dp-sans-nom", {"dataproc.clusters": ok([{"labels": {}}])})
case("dp-numero-inconnu", {"dataproc.clusters": ok(DPC), "crm.project": DENIED})
NBI = [
    {"name": "projects/p/locations/z/instances/n1", "state": "ACTIVE",
     "gceSetup": {"disablePublicIp": True, "serviceAccounts": [{"email": "nb@demo-shop-prod.iam.gserviceaccount.com"}],
                  "metadata": {"notebook-disable-root": "TRUE"}}},
    {"name": "projects/p/locations/z/instances/n2",
     "gceSetup": {"serviceAccounts": [{"email": CE}, {"email": "other@x"}], "metadata": {"notebook-disable-root": True}}},
    {"name": "projects/p/locations/z/instances/n3/", "state": None},
    {"name": "projects/p/locations/z/instances/n4", "gceSetup": {"disablePublicIp": True, "serviceAccounts": [],
                                                                 "metadata": {"notebook-disable-root": None}}},
]
case("nb-mixte", {"notebooks.instances": ok(NBI)})
case("nb-propre", {"notebooks.instances": ok([NBI[0]])})
case("nb-email-null", {"notebooks.instances": ok([{"name": "x", "gceSetup": {"serviceAccounts": [{"email": None}]}}])})
case("nb-email-null-ok", {"notebooks.instances": ok([{"name": "x", "gceSetup": {
    "disablePublicIp": True, "serviceAccounts": [{"email": None}], "metadata": {"notebook-disable-root": "true"}}}])})
case("nb-sans-nom", {"notebooks.instances": ok([{"gceSetup": {"disablePublicIp": True}}])})

# toutes les bases telles quelles (pour l'évaluateur)
case("prod-brut", {})
case("dev-brut", {}, base="dev")


def main():
    bases = {}
    out = []
    for cs in CASES:
        if cs["base"] not in bases:
            with open(os.path.join(GO, "testdata", f"raw_{cs['base']}.json"), encoding="utf-8") as f:
                bases[cs["base"]] = json.load(f)
        raw = apply(bases[cs["base"]], cs["set"])
        out.append({**cs, "expected": outcome(raw, cs["show"], cs["domains"]), "evaluators": evaluators(raw)})
    with open(os.path.join(HERE, "cases.json"), "w", encoding="utf-8") as f:
        json.dump({"cases": out}, f, ensure_ascii=False)
    print(f"{len(out)} cas écrits")


if __name__ == "__main__":
    main()
