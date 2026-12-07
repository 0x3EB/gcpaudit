"""Évaluation du pare-feu EFFECTIF d'une interface de VM depuis Internet.

Entrée : réponse de compute instances.getEffectiveFirewalls (règles VPC applicables +
politiques de pare-feu hiérarchiques / réseau). Ordre d'évaluation GCP :
  1. politiques hiérarchiques (organisation puis dossiers) : allow / deny / goto_next
  2. règles VPC et politiques réseau (ordre selon networkFirewallPolicyEnforcementOrder,
     défaut AFTER_CLASSIC_FIREWALL : VPC puis politique réseau globale puis régionale)
  3. refus implicite en entrée.

Hypothèses prudentes (signalées dans le rapport) : une règle deny n'est retenue que si elle
couvre tout Internet (0.0.0.0/0) sans autre critère restrictif ; une règle allow ciblant
des secure tags est supposée s'appliquer.
"""
from __future__ import annotations

INTERNET = {"0.0.0.0/0", "::/0"}
FAMILY = {"0.0.0.0/0": "v4", "::/0": "v6"}


def _fams(src):
    return {FAMILY[x] for x in src if x in FAMILY}
PROTO = {"6": "tcp", "17": "udp", "132": "sctp"}
HIGH_PROBES = (1, 8443, 31337, 50000, 65535)
UDP_PROBES = (53, 123, 161, 500, 1194, 1900, 11211, 51820)


def _ranges(l4):
    out = []
    for a in l4 or []:
        p = str(a.get("IPProtocol") or a.get("ipProtocol") or "").lower()
        p = PROTO.get(p, p)
        if p == "all":
            out.append(("all", 0, 65535))
        elif p in ("tcp", "udp", "sctp"):
            ports = a.get("ports") or []
            if not ports:
                out.append((p, 0, 65535))
            for x in ports:
                lo, _, hi = str(x).partition("-")
                out.append((p, int(lo), int(hi or lo)))
        else:
            out.append((p, None, None))
    return out


def _covers(ranges, proto, port):
    return any(p == "all" or (p == proto and lo is not None and lo <= port <= hi) for p, lo, hi in ranges)


class Rule:
    __slots__ = ("label", "priority", "action", "ranges", "internet", "restricted", "targets_ok", "fams")

    def __init__(self, label, priority, action, ranges, fams, restricted, targets_ok=True):
        self.label, self.priority, self.action = label, priority, action
        self.ranges, self.restricted, self.targets_ok = ranges, restricted, targets_ok
        self.fams = fams  # familles d'adresses Internet de la source : {"v4", "v6"}
        self.internet = bool(fams)

    def matches(self, proto, port, fam=None):
        if not self.targets_ok or not self.internet or not _covers(self.ranges, proto, port):
            return False
        if fam is not None and fam not in self.fams:
            return False
        if self.action == "deny" and self.restricted:
            return False  # deny partiel (géo, FQDN, tags...) : ne bloque pas tout Internet
        return True


def _vpc_rules(fws):
    out = []
    for r in fws or []:
        if r.get("disabled") or r.get("direction", "INGRESS") != "INGRESS":
            continue
        act = "allow" if r.get("allowed") else "deny"
        src = set(r.get("sourceRanges", []) or [])
        out.append(Rule(f"VPC {r.get('name')}", r.get("priority", 1000), act,
                        _ranges(r.get("allowed") or r.get("denied")), _fams(src),
                        bool(r.get("sourceTags") or r.get("sourceServiceAccounts")) and act == "deny"))
    return out


def policy_rule_label(pol, r) -> str:
    """Libellé d'une règle de politique de pare-feu (celui que renvoie Evaluator.decide)."""
    kind = {"HIERARCHY": "hiérarchique", "NETWORK": "réseau", "NETWORK_REGIONAL": "réseau régionale"}.get(
        pol.get("type", ""), pol.get("type", "").lower())
    pname = pol.get("displayName") or pol.get("shortName") or pol.get("name", "")
    name = r.get("ruleName") or f"prio {r.get('priority')}"
    return f"politique {kind} {pname} / {name}"


def _policy_rules(pol, sas, network):
    out = []
    for r in pol.get("rules", []) or []:
        if r.get("disabled") or r.get("direction", "INGRESS") != "INGRESS":
            continue
        m = r.get("match") or {}
        src = set(m.get("srcIpRanges", []) or [])
        restricted = any(m.get(k) for k in ("srcFqdns", "srcRegionCodes", "srcThreatIntelligences",
                                             "srcAddressGroups", "srcSecureTags"))
        ok = True
        if r.get("targetServiceAccounts") and not sas & set(r["targetServiceAccounts"]):
            ok = False
        if r.get("targetResources") and network and network not in r["targetResources"]:
            ok = False
        act = r.get("action", "allow")
        if act == "apply_security_profile_group":
            act = "allow"
        out.append(Rule(policy_rule_label(pol, r), r.get("priority", 0), act,
                        _ranges(m.get("layer4Configs")), _fams(src), restricted, ok))
    out.sort(key=lambda x: (x.priority, 0 if x.action == "deny" else 1))
    return out


class Evaluator:
    def __init__(self, eff: dict, instance_sas=(), network: str = "", order: str = "AFTER_CLASSIC_FIREWALL"):
        sas = set(instance_sas)
        pols = eff.get("firewallPolicys") or eff.get("firewallPolicies") or []
        self.hier = [_policy_rules(p, sas, network) for p in pols if p.get("type") == "HIERARCHY"]
        net_g = [r for p in pols if p.get("type") == "NETWORK" for r in _policy_rules(p, sas, network)]
        net_r = [r for p in pols if p.get("type") == "NETWORK_REGIONAL" for r in _policy_rules(p, sas, network)]
        vpc = sorted(_vpc_rules(eff.get("firewalls")), key=lambda x: (x.priority, 0 if x.action == "deny" else 1))
        self.tail = [net_g, net_r, vpc] if order == "BEFORE_CLASSIC_FIREWALL" else [vpc, net_g, net_r]
        self.all_rules = [r for lvl in self.hier for r in lvl] + [r for lvl in self.tail for r in lvl]

    def decide(self, proto: str, port: int, fam=None):
        """('open'|'closed', libellé de la règle décisive) ; fam : famille d'adresses de la source (v4 / v6),
        None = Internet sans distinction."""
        for level in self.hier + self.tail:
            for r in level:
                if r.matches(proto, port, fam):
                    if r.action == "allow":
                        return "open", r.label
                    if r.action == "deny":
                        return "closed", r.label
                    break  # goto_next : niveau suivant
        return "closed", "refus implicite"

    def open_ports(self, extra_ports=(), fams=None):
        """[(proto, port, règle)] ouverts depuis Internet, + indicateur « tous ports ». fams : familles d'adresses
        des IP publiques de l'interface ({"v4"}, {"v6"} ou les deux) ; None = sans distinction."""
        cand = set(extra_ports) | {22, 80, 443, 3389}
        for r in self.all_rules:
            if r.action == "allow" and r.internet:
                for p, lo, hi in r.ranges:
                    if lo is not None and not (lo == 0 and hi == 65535):
                        cand |= {lo, hi}
        passes = [None] if fams is None else sorted(fams)
        every_lab = None
        for f in passes:
            everything = [self.decide("tcp", p, f) for p in HIGH_PROBES]
            if all(st == "open" for st, _ in everything) and len({lab for _, lab in everything}) == 1:
                every_lab = everything[0][1]
                break
        res = []
        for proto, ports in (("tcp", sorted(cand)), ("udp", UDP_PROBES)):
            for port in ports:
                for f in passes:
                    st, lab = self.decide(proto, port, f)
                    if st == "open":
                        res.append((proto, port, lab))
                        break
        return res, every_lab
