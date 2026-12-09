#!/usr/bin/env python3
"""Cas limites Shared VPC et familles d'adresses (IPv4 / IPv6) de checks/compute.py : projet de service sans réseau
propre (NA), note Shared VPC, deny à priorité égale, deny d'une seule famille, exposition NET-011 par famille (règles
VPC seules et pare-feu effectif). Collectes dérivées de testdata/raw_prod.json, passées au moteur Python de
référence ; résultats attendus -> vpcfam.json (même format que edge.json).

Usage (depuis gcpaudit/go) : <python du venv> internal/checks/compute/testdata/gen_vpcfam.py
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

IDS = [f"NET-{i:03d}" for i in range(1, 13)] + [f"CE-{i:03d}" for i in range(1, 13)]
PROJ = "https://www.googleapis.com/compute/v1/projects/"
NET = PROJ + "demo-shop-prod/global/networks/"
HOST = PROJ + "host-net/global/networks/shared"
HOST2 = PROJ + "host-b/global/networks/x"
ZONE = PROJ + "demo-shop-prod/zones/europe-west1-b"
V4, V6 = "0.0.0.0/0", "::/0"


def ok(data):
    return {"status": "ok", "data": data}


def fw(name, net="n1", prio=None, src=(V4,), allowed=None, denied=None):
    r = {"name": name, "network": NET + net if "/" not in net else net, "direction": "INGRESS",
         "sourceRanges": list(src)}
    if prio is not None:
        r["priority"] = prio
    if allowed is not None:
        r["allowed"] = allowed
    if denied is not None:
        r["denied"] = denied
    return r


def tcp(*ports):
    return {"IPProtocol": "tcp", "ports": list(ports)} if ports else {"IPProtocol": "tcp"}


def vm(name, network, ip4=(), ip6=()):
    nic = {"name": "nic0", "network": network}
    if ip4:
        nic["accessConfigs"] = [{"natIP": x} for x in ip4]
    if ip6:
        nic["ipv6AccessConfigs"] = [{"externalIpv6": x} for x in ip6]
    return {"name": name, "zone": ZONE, "status": "RUNNING", "networkInterfaces": [nic], "metadata": {"items": []}}


def eff(*firewalls):
    return ok({"firewalls": list(firewalls)})


def base():
    with open(os.path.join(GO, "testdata", "raw_prod.json"), encoding="utf-8") as f:
        return json.load(f)


CASES = []


def C(name, sets, drop_eff=True):
    CASES.append({"name": name, "show": False, "drop_eff": drop_eff, "set": sets})


NETS = [{"name": "n1", "selfLink": NET + "n1"}, {"name": "n2", "selfLink": NET + "n2"}]

# projet de service : aucun réseau propre, VM sur des Shared VPC (hôtes host-b, host-net) -> NA réseau
C("svpc-service", {"compute.networks": ok([]), "compute.firewalls": ok([]),
                   "compute.instances": ok([vm("svc-a", HOST, ip4=("34.0.0.1",)), vm("svc-b", HOST2),
                                            vm("svc-c", NET + "n1", ip4=("34.0.0.2",))])})
# idem avec des règles d'un réseau propre non listé : le constat FAIL prime sur le NA
C("svpc-service-regles", {"compute.networks": ok([]),
                          "compute.firewalls": ok([fw("allow-ssh", allowed=[tcp("22")])]),
                          "compute.instances": ok([vm("svc-a", HOST, ip4=("34.0.0.1",))])})
# réseau propre + VM sur Shared VPC : note dans les constats, deny IPv4 seul ne masque pas l'allow IPv6
C("svpc-mixte", {"compute.networks": ok(NETS[:1]),
                 "compute.network_fw_policies": ok([{"name": "p1"}]),
                 "compute.firewalls": ok([fw("allow-ssh-v6", src=(V6,), allowed=[tcp("22")]),
                                          fw("deny-ssh-v4", prio=100, denied=[tcp("22")])]),
                 "compute.instances": ok([vm("svc-a", HOST, ip4=("34.0.0.1",)),
                                          vm("own-a", NET + "n1", ip4=("34.0.0.3",))])})

# familles d'adresses et masquage sur les règles VPC seules
FAM_FW = [
    fw("allow-all-tcp", prio=1000, src=(V4, V6), allowed=[tcp()]),
    fw("deny-ssh-v4", prio=900, denied=[tcp("22")]),
    fw("allow-v6-web", prio=1000, src=(V6,), allowed=[tcp("80")]),
    fw("allow-db", net="n2", prio=500, allowed=[tcp("5432")]),
    fw("deny-db-meme-prio", net="n2", prio=500, denied=[tcp("5432")]),
    fw("allow-mix", net="n2", prio=1000, allowed=[tcp("20-25"), {"IPProtocol": "udp", "ports": ["53"]},
                                                 {"IPProtocol": "icmp"}]),
    fw("deny-20-53", net="n2", prio=900, denied=[tcp("20", "53")]),
    fw("allow-tout-v4v6", net="n2", prio=1000, src=(V4, V6), allowed=[{"IPProtocol": "all"}]),
    fw("deny-tout-v6", net="n2", prio=10, src=(V6,), denied=[{"IPProtocol": "all"}]),
    fw("allow-v4v6-range", net="n2", prio=1000, src=(V4, V6), allowed=[tcp("20-25")]),
    fw("deny-24-v4", net="n2", prio=900, denied=[tcp("24")]),
    fw("deny-22-v6", net="n2", prio=900, src=(V6,), denied=[tcp("22")]),
]
FAM_VMS = [
    vm("dual", NET + "n1", ip4=("34.0.1.1",), ip6=("2001:db8::1",)),
    vm("v4only", NET + "n1", ip4=("34.0.1.2",)),
    vm("v6only", NET + "n1", ip6=("2001:db8::2",)),
    vm("n2-dual", NET + "n2", ip4=("34.0.2.1",), ip6=("2001:db8::3",)),
    vm("n2-v6", NET + "n2", ip6=("2001:db8::4",)),
]
C("fam-vpc-seules", {"compute.networks": ok(NETS), "compute.firewalls": ok(FAM_FW),
                     "compute.instances": ok(FAM_VMS)})

# pare-feu effectif évalué par famille d'adresses
E = "compute.eff_fw:europe-west1-b/"
C("fam-effectif", {"compute.networks": ok(NETS), "compute.firewalls": ok(FAM_FW), "compute.instances": ok(FAM_VMS),
                   E + "dual/nic0": eff(fw("a4-ssh", allowed=[tcp("22")]),
                                        fw("a6-https", src=(V6,), allowed=[tcp("443")])),
                   E + "v4only/nic0": eff(fw("a6-tout", src=(V6,), allowed=[{"IPProtocol": "all"}]),
                                          fw("a4-ssh", allowed=[tcp("22")])),
                   E + "v6only/nic0": eff(fw("a4-tout", allowed=[{"IPProtocol": "all"}]),
                                          fw("a6-https", src=(V6,), allowed=[tcp("443")])),
                   E + "n2-dual/nic0": eff(fw("a6-tout", net="n2", src=(V6,), allowed=[{"IPProtocol": "all"}]),
                                           fw("d6-ssh", net="n2", prio=10, src=(V6,), denied=[tcp("22")]),
                                           fw("a4-ssh", net="n2", allowed=[tcp("22")])),
                   E + "n2-v6/nic0": eff(fw("a46-tout", net="n2", src=(V4, V6), allowed=[{"IPProtocol": "all"}]))},
  drop_eff=True)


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


def main():
    out = []
    for cs in CASES:
        raw = copy.deepcopy(base())
        if cs["drop_eff"]:
            for k in [k for k in raw["calls"] if k.startswith("compute.eff_fw:")]:
                del raw["calls"][k]
        for k, v in cs["set"].items():
            raw["calls"][k] = v
        out.append({"name": cs["name"], "show": cs["show"], "drop_eff": cs["drop_eff"], "set": cs["set"],
                    "expected": outcome(raw, cs["show"])})
    with open(os.path.join(HERE, "vpcfam.json"), "w", encoding="utf-8") as f:
        json.dump({"cases": out}, f, ensure_ascii=False, indent=1)
    print(f"{len(out)} cas")


if __name__ == "__main__":
    main()
