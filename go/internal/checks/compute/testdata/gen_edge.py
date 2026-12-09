#!/usr/bin/env python3
"""Cas limites de checks/compute.py (branches non exercées par testdata/parity.json) : collectes synthétiques
dérivées de testdata/raw_prod.json, passées au moteur Python de référence ; résultats attendus -> edge.json.

Usage (depuis gcpaudit/go) : <python du venv> internal/checks/compute/testdata/gen_edge.py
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
NET = "https://www.googleapis.com/compute/v1/projects/demo-shop-prod/global/networks/"
ZONE = "https://www.googleapis.com/compute/v1/projects/demo-shop-prod/zones/europe-west1-b"
SP = "https://www.googleapis.com/compute/v1/projects/demo-shop-prod/global/sslPolicies/"
DEF_SA = "123456789012-compute@developer.gserviceaccount.com"


def ok(data, **kw):
    return {"status": "ok", "data": data, **kw}


def fw(name, net="n1", prio=None, src=("0.0.0.0/0",), allowed=None, denied=None, **kw):
    r = {"name": name, "network": NET + net, "direction": "INGRESS", "sourceRanges": list(src)}
    if prio is not None:
        r["priority"] = prio
    if allowed is not None:
        r["allowed"] = allowed
    if denied is not None:
        r["denied"] = denied
    r.update(kw)
    return r


def tcp(*ports):
    return {"IPProtocol": "tcp", "ports": list(ports)} if ports else {"IPProtocol": "tcp"}


def vm(name, net="n1", ips=("34.1.1.1",), **kw):
    i = {"name": name, "zone": ZONE, "status": "RUNNING",
         "networkInterfaces": [{"name": "nic0", "network": NET + net, "accessConfigs": [{"natIP": x} for x in ips]}],
         "metadata": {"items": []}}
    i.update(kw)
    return i


FIREWALLS = [
    fw("allow-web", prio=1000, allowed=[tcp("22", "80-90"), {"IPProtocol": "icmp"}], targetTags=["web"]),
    fw("deny-22", prio=500, denied=[tcp("22")]),
    fw("deny-other-net", net="n2", prio=10, denied=[{"IPProtocol": "all"}]),
    fw("deny-late", prio=2000, denied=[tcp("80")]),
    fw("deny-tagged", prio=1, denied=[tcp("80-90")], targetTags=["web"]),
    fw("allow-sens", prio=1000, src=("::/0", "10.0.0.0/8"),
       allowed=[tcp("3306", "5432-5433", "6379"), {"IPProtocol": "udp"}, {"IPProtocol": "17", "ports": [53]}],
       logConfig={"enable": True}, targetServiceAccounts=["app@demo-shop-prod.iam.gserviceaccount.com"]),
    fw("deny-3306", prio=900, src=("::/0",), denied=[tcp("3306")]),
    fw("allow-all", prio=1000, allowed=[{"IPProtocol": "all"}], logConfig={"enable": True}),
    fw("allow-tcp-all", net="n2", allowed=[tcp()]),
    fw("allow-num-proto", net="n2", prio=100, allowed=[{"IPProtocol": "6", "ports": ["8080", "3389"]}]),
    fw("deny-noprio", net="n2", denied=[tcp("8080")]),
    fw("allow-disabled", allowed=[tcp("22")], disabled=True),
    fw("allow-egress", allowed=[tcp("22")], direction="EGRESS"),
    fw("allow-private", src=("10.0.0.0/8",), allowed=[tcp("22")]),
    fw("allow-default", net="default", prio=1000, allowed=[tcp("23", "445", "1-5")]),
]

INSTANCES = [
    vm("web-a", tags={"items": ["web"]},
       serviceAccounts=[{"email": DEF_SA, "scopes": ["https://www.googleapis.com/auth/cloud-platform",
                                                      "https://www.googleapis.com/auth/devstorage.read_only"]}],
       metadata={"items": [{"key": "serial-port-enable", "value": "TRUE"}, {"key": "enable-oslogin", "value": " true "}]},
       canIpForward=True, shieldedInstanceConfig={"enableVtpm": True},
       confidentialInstanceConfig={"enableConfidentialCompute": True}),
    vm("app-b", serviceAccounts=[{"email": "app@demo-shop-prod.iam.gserviceaccount.com"}, {"scopes": []}],
       networkInterfaces=[{"name": "nic0", "network": NET + "n1", "accessConfigs": [{}],
                           "ipv6AccessConfigs": [{"externalIpv6": "2001:db8::1"}]},
                          {"name": "nic1", "network": NET + "n2", "accessConfigs": [{"natIP": "34.2.2.2"}]}],
       metadata={"items": [{"key": "block-project-ssh-keys", "value": "true"}, {"key": "enable-oslogin", "value": "0"}]},
       confidentialInstanceConfig={"confidentialInstanceType": "SEV"}),
    vm("win-c", ips=(), disks=[{"licenses": ["https://www.googleapis.com/compute/v1/projects/windows-cloud/global/licenses/x"]}],
       networkInterfaces=[{"name": "nic0", "network": NET + "n1", "ipv6AccessConfigs": [{}]}]),
    vm("win-d", disks=[{"guestOsFeatures": [{"type": "WINDOWS"}]}], status=None),
    vm("gke-e", labels={"goog-gke-node": ""}),
    vm("nostatus-f", net="default", serviceAccounts=[{"email": DEF_SA, "scopes": ["x/devstorage.read_only"]}],
       shieldedInstanceConfig={"enableVtpm": True, "enableIntegrityMonitoring": True, "enableSecureBoot": True}),
    vm("noip-g", ips=()),
]


def base():
    with open(os.path.join(GO, "testdata", "raw_prod.json"), encoding="utf-8") as f:
        return json.load(f)


def big_eff(order_net):
    return ok({"firewalls": [fw("big", net=order_net, allowed=[tcp("1-30000")]),
                             fw("udp-dns", net=order_net, allowed=[{"IPProtocol": "udp", "ports": ["53"]}])],
               "firewallPolicys": [{"name": "p1", "type": "NETWORK", "rules": [
                   {"priority": 10, "direction": "INGRESS", "action": "deny",
                    "match": {"srcIpRanges": ["0.0.0.0/0"], "layer4Configs": [{"ipProtocol": "tcp", "ports": ["22"]}]},
                    "targetServiceAccounts": ["app@demo-shop-prod.iam.gserviceaccount.com"]}]}]})


def no_eff(calls):
    for k in [k for k in calls if k.startswith("compute.eff_fw:")]:
        del calls[k]


CASES = []


def C(name, sets, show=False, drop_eff=False):
    CASES.append({"name": name, "show": show, "drop_eff": drop_eff, "set": sets})


NETS = [{"name": "n1", "selfLink": NET + "n1"},
        {"name": "n2", "selfLink": NET + "n2", "networkFirewallPolicyEnforcementOrder": "BEFORE_CLASSIC_FIREWALL"},
        {"name": "default", "selfLink": NET + "default"}]

# pare-feu : masquage, formats de ports, cibles, réseaux ; exposition sur règles VPC seules
C("fw-vpc-seules", {"compute.firewalls": ok(FIREWALLS), "compute.instances": ok(INSTANCES), "compute.networks": ok(NETS),
                    "compute.network_fw_policies": ok([{"name": "p1"}, {"name": "p2"}])}, drop_eff=True)
# même chose, pare-feu effectif lu pour certaines interfaces (ordre BEFORE_CLASSIC_FIREWALL, > 15 ports, SA None)
C("fw-effectif", {"compute.firewalls": ok(FIREWALLS), "compute.instances": ok(INSTANCES), "compute.networks": ok(NETS),
                  "compute.eff_fw:europe-west1-b/app-b/nic1": big_eff("n2"),
                  "compute.eff_fw:europe-west1-b/app-b/nic0": big_eff("n1"),
                  "compute.eff_fw:europe-west1-b/web-a/nic0": ok({"firewalls": [fw("everything", allowed=[{"IPProtocol": "all"}])]}),
                  "compute.eff_fw:europe-west1-b/gke-e/nic0": ok(None),
                  "compute.eff_fw:europe-west1-b/noip-g/nic0": {"status": "denied", "error": "x"}}, drop_eff=True)
C("fw-cle-eff-invalide", {"compute.eff_fw:europe-west1-b/web-1": ok({})})
C("fw-priorite-texte", {"compute.firewalls": ok([fw("a", prio="1000", allowed=[tcp("22")]), fw("d", prio=10, denied=[tcp("22")])])})
C("fw-priorites-textes", {"compute.firewalls": ok([fw("a", prio="1000", allowed=[tcp("22"), {"IPProtocol": "icmp"},
                                                                                   {"IPProtocol": "esp"}]),
                                                  fw("d", prio="900", denied=[tcp("22")])])})
C("fw-aucune", {"compute.firewalls": ok([fw("private", src=("10.0.0.0/8",), allowed=[tcp("22")])]),
                "compute.instances": ok([vm("solo")])}, drop_eff=True)

# réseaux
C("reseaux-default-custom", {"compute.networks": ok([{"name": "default", "autoCreateSubnetworks": False},
                                                     {"name": "leg", "IPv4Range": "10.0.0.0/16"}]),
                             "compute.firewalls": ok([fw(f"rule-{i:02d}-" + "x" * 20, net="default", allowed=[tcp("1")])
                                                      for i in range(15)] + [fw("other", allowed=[tcp("2")])])})
C("reseaux-propres", {"compute.networks": ok([{"name": "n1"}, {"name": "n2"}])})
C("reseaux-default-sans-fw", {"compute.networks": ok([{"name": "default", "autoCreateSubnetworks": True}]),
                              "compute.firewalls": {"status": "denied", "error": "x"}})

# flow logs
SUBS = [
    {"name": "strict", "region": "r/europe-west1", "network": NET + "n1", "purpose": "PRIVATE",
     "logConfig": {"enable": True, "aggregationInterval": "INTERVAL_5_SEC", "flowSampling": 1.0, "metadata": "INCLUDE_ALL_METADATA"}},
    {"name": "filtre", "logConfig": {"enable": True, "aggregationInterval": "INTERVAL_5_SEC", "flowSampling": 1,
                                     "metadata": "INCLUDE_ALL_METADATA", "filterExpr": "true"}},
    {"name": "texte", "logConfig": {"enable": True, "aggregationInterval": "INTERVAL_5_SEC", "flowSampling": " 1.0 ",
                                    "metadata": "INCLUDE_ALL_METADATA"}},
    {"name": "demi", "logConfig": {"enable": True, "aggregationInterval": "INTERVAL_5_SEC", "flowSampling": 0.5,
                                   "metadata": "INCLUDE_ALL_METADATA"}},
    {"name": "sans-taux", "logConfig": {"enable": True, "aggregationInterval": "INTERVAL_5_SEC", "metadata": "INCLUDE_ALL_METADATA"}},
    {"name": "legacy", "enableFlowLogs": True, "purpose": "PRIVATE_RFC_1918"},
    {"name": "proxy", "purpose": "REGIONAL_MANAGED_PROXY"},
]
C("flowlogs-actifs", {"compute.subnetworks": ok(SUBS)})
C("flowlogs-off", {"compute.subnetworks": ok(SUBS + [{"name": "off", "ipCidrRange": "10.9.0.0/24", "logConfig": {"enable": False}}])})
C("flowlogs-strict", {"compute.subnetworks": ok(SUBS[:1])})
C("flowlogs-taux-invalide", {"compute.subnetworks": ok([dict(SUBS[0], logConfig=dict(SUBS[0]["logConfig"], flowSampling="abc"))])})
C("flowlogs-taux-booleen", {"compute.subnetworks": ok([dict(SUBS[0], logConfig=dict(SUBS[0]["logConfig"], flowSampling=True)),
                                                      dict(SUBS[0], logConfig=dict(SUBS[0]["logConfig"], flowSampling=False))])})
C("flowlogs-taux-null", {"compute.subnetworks": ok([dict(SUBS[0], logConfig=dict(SUBS[0]["logConfig"], flowSampling=None))])})
C("flowlogs-aucun", {"compute.subnetworks": ok([SUBS[-1]])})

# TLS
POLS = [{"selfLink": SP + "compat", "profile": "COMPATIBLE", "minTlsVersion": "TLS_1_2"},
        {"selfLink": SP + "modern10", "profile": "MODERN", "minTlsVersion": "TLS_1_0"},
        {"selfLink": SP + "weak", "profile": "CUSTOM", "minTlsVersion": "TLS_1_2",
         "enabledFeatures": ["TLS_RSA_WITH_AES_128_GCM_SHA256", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
                             "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA"]},
        {"selfLink": SP + "custom-ok", "profile": "CUSTOM", "minTlsVersion": "TLS_1_2",
         "enabledFeatures": ["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"]},
        {"selfLink": SP + "restricted", "profile": "RESTRICTED", "minTlsVersion": "TLS_1_2"},
        {"selfLink": SP + "defaut"},
        {"selfLink": SP + "nullprof", "profile": None, "minTlsVersion": "TLS_1_1"},
        {"selfLink": SP + "nullprof2", "profile": None, "minTlsVersion": "TLS_1_3"}]
PX = [{"name": "p-none"}] + [{"name": f"p-{p['selfLink'].rsplit('/', 1)[1]}", "sslPolicy": p["selfLink"]} for p in POLS] + \
     [{"name": "p-inconnue", "sslPolicy": SP + "inconnue"}, {"name": "p-vide", "sslPolicy": ""}]
C("tls-mixte", {"compute.target_https_proxies": ok(PX[:6]), "compute.target_ssl_proxies": ok(PX[6:]),
                "compute.ssl_policies": ok(POLS)})
C("tls-ok", {"compute.target_https_proxies": ok([PX[4], PX[5]]), "compute.target_ssl_proxies": ok([PX[-2], PX[8]]),
             "compute.ssl_policies": ok(POLS)})
C("tls-politiques-illisibles", {"compute.target_https_proxies": ok(PX), "compute.ssl_policies": {"status": "denied", "error": "x"}})
C("tls-ssl-illisible", {"compute.target_ssl_proxies": {"status": "denied", "error": "y"},
                        "compute.target_https_proxies": {"status": "denied", "error": "x"}})

# DNS
ZONES = [{"name": "pub-off", "dnsName": "a.example.com."},
         {"name": "pub-sha1", "dnsName": "b.example.com.", "visibility": "public",
          "dnssecConfig": {"state": "on", "defaultKeySpecs": [{"keyType": "keySigning", "algorithm": "rsasha1"},
                                                              {"keyType": "zoneSigning", "algorithm": "RSASHA1"}]}},
         {"name": "pub-256", "dnsName": "c.example.com.",
          "dnssecConfig": {"state": "on", "defaultKeySpecs": [{"keyType": "keySigning", "algorithm": "rsasha256"}]}},
         {"name": "priv-sha1", "visibility": "private",
          "dnssecConfig": {"state": "on", "defaultKeySpecs": [{"keyType": "zoneSigning", "algorithm": "rsasha1"}, {}]}},
         {"name": "pub-null", "dnssecConfig": None},
         {"name": "pub-transfer", "dnssecConfig": {"state": "transfer"}}]
C("dns-mixte", {"dns.zones": ok(ZONES)})
C("dns-ok", {"dns.zones": ok([ZONES[2], dict(ZONES[2], name="pub-ec", dnssecConfig={"state": "on"})])})
C("dns-prive", {"dns.zones": ok([{"name": "priv", "visibility": "private"}])})

# Cloud Armor
BS = [{"name": "ext-sans", "loadBalancingScheme": "EXTERNAL_MANAGED", "protocol": "HTTPS"},
      {"name": "ext-avec", "loadBalancingScheme": "EXTERNAL", "protocol": "HTTP2", "securityPolicy": "x"},
      {"name": "int", "loadBalancingScheme": "INTERNAL_MANAGED", "protocol": "HTTP"},
      {"name": "ext-tcp", "loadBalancingScheme": "EXTERNAL", "protocol": "TCP"},
      {"name": "ext-defaut", "loadBalancingScheme": "EXTERNAL"}]
C("armor-mixte", {"compute.backend_services": ok(BS)})
C("armor-ok", {"compute.backend_services": ok([BS[1]])})

# Compute : instances variées, contraintes d'organisation
C("vm-mixte", {"compute.instances": ok(INSTANCES)})
C("vm-orgpol-v2", {"compute.instances": ok(INSTANCES),
                   "orgpolicy:compute.requireOsLogin": ok({"spec": {"rules": [{"enforce": True}]}}, api="v2"),
                   "orgpolicy:compute.disableSerialPortAccess": ok({"spec": {"rules": [{"enforce": True}]}}, api="v2")})
C("vm-orgpol-v1", {"compute.instances": ok(INSTANCES),
                   "orgpolicy:compute.requireOsLogin": ok({"booleanPolicy": {"enforced": True}}, api="v1"),
                   "orgpolicy:compute.disableSerialPortAccess": ok({"booleanPolicy": {}}, api="v1")})
C("vm-projet-oslogin", {"compute.instances": ok(INSTANCES[1:2] + INSTANCES[5:]),
                        "compute.project": ok({"commonInstanceMetadata": {"items": [
                            {"key": "enable-oslogin", "value": "TRUE"}, {"key": "serial-port-enable", "value": "yes"}]}})})
C("vm-projet-illisible", {"compute.instances": ok(INSTANCES[5:]), "compute.project": {"status": "denied", "error": "p"}})
C("vm-windows-seules", {"compute.instances": ok(INSTANCES[2:4])})
C("vm-sans-nom", {"compute.instances": ok([{"zone": ZONE, "canIpForward": True}])})
C("disques", {"compute.disks": ok([{"name": "a", "diskEncryptionKey": {"kmsKeyName": "k"}},
                                   {"name": "b", "diskEncryptionKey": {"sha256": "h"}},
                                   {"name": "c"}, {"name": "d", "diskEncryptionKey": {"rsaEncryptedKey": "r"}},
                                   {"name": "e", "diskEncryptionKey": {}}])})

# métadonnées : doublons, clé absente, valeurs non textuelles
META = [{"key": "custom-token", "value": "premier"},
        {"value": "-----BEGIN RSA PRIVATE KEY-----\nMIIE"},
        {"key": "api_key", "value": "Zq8xLm3Np7Rt"},
        {"key": "custom-token", "value": "Kx9mQ2vL7pRw"},
        {"key": "nombre", "value": 42},
        {"key": "db_password", "value": None},
        {"key": "windows-keys", "value": "password=Secr3tValue!"},
        {"key": "startup-script", "value": "export API_TOKEN=Abc123Def456Ghi\n"},
        {"key": "kube-env"}]
C("meta-mixte", {"compute.project": ok({"commonInstanceMetadata": {"items": META}}),
                 "compute.instances": ok([vm("m1", metadata={"items": [{"key": 7, "value": "AKIA" "ABCDEFGHIJKLMNOP"}]}),
                                          vm("m2", metadata=None, commonInstanceMetadata={"items": META[2:4]})]),
                 "compute.instance_templates": ok([{"name": "t1", "properties": {"metadata": {"items": META[7:8]}}},
                                                   {"name": "t2"}])})
C("meta-mixte-secrets", {"compute.project": ok({"commonInstanceMetadata": {"items": META}})}, show=True)
C("meta-script-non-texte", {"compute.project": ok({"commonInstanceMetadata": {"items": [{"key": "user-data", "value": 5}]}})})
C("meta-cle-non-texte", {"compute.project": ok({"commonInstanceMetadata": {"items": [{"key": 5, "value": "rien"}]}})})
C("meta-templates-vides", {"compute.project": ok({}), "compute.instance_templates": ok(None)})

# clés SSH projet
KEYS = ("alice:ssh-rsa AAAAB3 alice@host et un commentaire suffisamment long pour dépasser quatre-vingts caractères, "
        "vraiment très long\r\n  \r\nligne-sans-deux-points\n bob:ssh-ed25519\tKEYB\x0bcarol:ecdsa-sha2 KEYC c\x1c\x1d\n"
        "dave: eve:  ssh-rsa  KEYE  a  b  ")
C("ssh-cles", {"compute.project": ok({"commonInstanceMetadata": {"items": [{"key": "ssh-keys", "value": KEYS},
                                                                          {"key": "sshKeys", "value": "frank:rsa K f"}]}})})
C("ssh-cles-legacy-seules", {"compute.project": ok({"commonInstanceMetadata": {"items": [{"key": "sshKeys", "value": "g:x"},
                                                                                        {"key": "ssh-keys", "value": ""}]}})})
C("ssh-cles-non-texte", {"compute.project": ok({"commonInstanceMetadata": {"items": [{"key": "ssh-keys", "value": 5}]}})})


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
            no_eff(raw["calls"])
        for k, v in cs["set"].items():
            raw["calls"][k] = v
        out.append({"name": cs["name"], "show": cs["show"], "drop_eff": cs["drop_eff"], "set": cs["set"],
                    "expected": outcome(raw, cs["show"])})
    with open(os.path.join(HERE, "edge.json"), "w", encoding="utf-8") as f:
        json.dump({"cases": out}, f, ensure_ascii=False, indent=1)
    print(f"{len(out)} cas")


if __name__ == "__main__":
    main()
