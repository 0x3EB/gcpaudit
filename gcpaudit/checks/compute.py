"""Réseau VPC, exposition Internet, Compute Engine."""
from __future__ import annotations

import collections
import re

from ..model import FAIL, INFO, NA, PASS, check, last, parse_bool
from ..secrets import scan_kv, scan_text

INTERNET = {"0.0.0.0/0", "::/0"}
PROTO = {"6": "tcp", "17": "udp", "132": "sctp"}
SENSITIVE = {
    21: "FTP", 23: "Telnet", 111: "RPCbind", 135: "MS-RPC", 139: "NetBIOS", 445: "SMB", 1433: "MSSQL",
    1521: "Oracle", 2049: "NFS", 2375: "Docker API", 2376: "Docker API TLS", 2379: "etcd", 3306: "MySQL",
    5432: "PostgreSQL", 5601: "Kibana", 5900: "VNC", 5985: "WinRM", 5986: "WinRM HTTPS", 6379: "Redis",
    6443: "Kubernetes API", 7001: "WebLogic", 8500: "Consul", 9042: "Cassandra", 9200: "Elasticsearch",
    9300: "Elasticsearch", 10250: "Kubelet", 11211: "Memcached", 15672: "RabbitMQ", 27017: "MongoDB",
}
HIER_NOTE = ("Les politiques de pare-feu hiérarchiques (organisation/dossier) ne sont pas évaluées : "
             "contrôle manuel (gcloud compute firewall-policies list --organization=<ORG>).")
FW_REMED = ("Restreindre sourceRanges aux plages d'administration ou à la plage IAP 35.235.240.0/20 (IAP TCP "
            "forwarding) : gcloud compute firewall-rules update <RÈGLE> --source-ranges=35.235.240.0/20 ; "
            "ou supprimer la règle.")


# ----------------------------------------------------------------- helpers pare-feu
def port_ranges(rule):
    out = []
    for a in rule.get("allowed", []) or rule.get("denied", []) or []:
        p = str(a.get("IPProtocol", "")).lower()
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


def covers(rule, port, proto="tcp"):
    return any(p == "all" or (p == proto and lo is not None and lo <= port <= hi) for p, lo, hi in port_ranges(rule))


def all_open(rule):
    # 1-65535 vaut « tous les ports » : le port TCP 0 est réservé (forme fréquente dans Terraform)
    return any(p == "all" or (p == "tcp" and lo in (0, 1) and hi == 65535) for p, lo, hi in port_ranges(rule))


def fmt_ports(rule):
    parts = []
    for p, lo, hi in port_ranges(rule):
        if p == "all":
            parts.append("tout")
        elif lo is None:
            parts.append(p)
        elif lo == 0 and hi == 65535:
            parts.append(f"{p}:tout")
        else:
            parts.append(f"{p}:{lo}" if lo == hi else f"{p}:{lo}-{hi}")
    return ", ".join(parts)


def targets(rule):
    if rule.get("targetTags"):
        return "tags " + ", ".join(rule["targetTags"])
    if rule.get("targetServiceAccounts"):
        return "SA " + ", ".join(rule["targetServiceAccounts"])
    return "toutes les instances"


def internet_allow(c):
    fw = c.get("compute.firewalls")
    allow = [r for r in fw if r.get("direction", "INGRESS") == "INGRESS" and not r.get("disabled")
             and r.get("allowed") and INTERNET & set(r.get("sourceRanges", []) or [])]
    deny = [r for r in fw if r.get("direction", "INGRESS") == "INGRESS" and not r.get("disabled")
            and r.get("denied") and INTERNET & set(r.get("sourceRanges", []) or [])
            and not r.get("targetTags") and not r.get("targetServiceAccounts")]
    return allow, deny


def fams_of(rule):
    """Familles d'adresses Internet d'une règle : v4 (0.0.0.0/0), v6 (::/0)."""
    src = rule.get("sourceRanges", []) or []
    return {f for f, x in (("v4", "0.0.0.0/0"), ("v6", "::/0")) if x in src}


def _blocks(deny, rule, fam):
    """Règles deny Internet (toutes instances, même réseau, famille fam) prioritaires sur la règle allow : priorité
    numérique inférieure ou égale (à priorité égale, le refus l'emporte)."""
    pr = rule.get("priority", 1000)
    return [d for d in deny if d.get("network") == rule.get("network") and d.get("priority", 1000) <= pr
            and fam in fams_of(d)]


def shadowed(rule, deny, port, proto="tcp"):
    """Vrai si des règles deny Internet prioritaires bloquent ce port pour toutes les familles d'adresses Internet
    (IPv4, IPv6) ouvertes par la règle allow."""
    fams = fams_of(rule)
    return bool(fams) and all(any(covers(d, port, proto) for d in _blocks(deny, rule, f)) for f in sorted(fams))


def _subtract(lo, hi, cuts):
    segs = [(lo, hi)]
    for clo, chi in cuts:
        nxt = []
        for a, b in segs:
            if chi < a or clo > b:
                nxt.append((a, b))
                continue
            if a < clo:
                nxt.append((a, clo - 1))
            if chi < b:
                nxt.append((chi + 1, b))
        segs = nxt
    return segs


def open_ranges(rule, deny, fams):
    """[(proto, lo, hi)] ouverts par la règle allow pour au moins une famille de fams, après retrait des plages
    bloquées par des deny Internet prioritaires (même protocole, ou « all »)."""
    out = []
    for p, lo, hi in port_ranges(rule):
        segs = set()
        for fam in sorted(fams):
            ds = _blocks(deny, rule, fam)
            dr = [x for d in ds for x in port_ranges(d)]
            if any(dp == "all" for dp, _, _ in dr):
                continue
            if p == "all" or lo is None:
                if not any(dp == p for dp, _, _ in dr):
                    segs.add((lo, hi))
                continue
            segs |= set(_subtract(lo, hi, sorted((dlo, dhi) for dp, dlo, dhi in dr if dp == p and dlo is not None)))
        out += [(p, a, b) for a, b in _merge(segs)]
    return out


def _merge(segs):
    """Union des plages ouvertes sur les différentes familles : plages triées, fusionnées si elles se chevauchent ou
    se touchent ; (None, None) pour un protocole sans ports."""
    if any(a is None for a, _ in segs):
        return [(None, None)]
    out = []
    for a, b in sorted(segs):
        if out and a <= out[-1][1] + 1:
            out[-1] = (out[-1][0], max(out[-1][1], b))
        else:
            out.append((a, b))
    return out


def shared_vpc_hosts(c):
    """Projets hôtes Shared VPC des interfaces des VM (réseaux d'un autre projet)."""
    hosts = set()
    for i in c.opt("compute.instances") or []:
        for n in i.get("networkInterfaces", []) or []:
            m = re.search(r"/projects/([^/]+)/global/networks/", n.get("network") or "")
            if m and m.group(1) != c.p:
                hosts.add(m.group(1))
    return sorted(hosts)


def shared_vpc_na(c):
    """NA si le projet n'a aucun réseau propre mais des VM sur un Shared VPC (pare-feu dans le projet hôte)."""
    hosts = shared_vpc_hosts(c)
    if hosts and not (c.opt("compute.networks") or []):
        return NA(f"Projet de service Shared VPC (hôte : {', '.join(hosts)}) : les règles de pare-feu sont dans le "
                  "projet hôte, à auditer avec lui")
    return None


def fw_row(r, extra=None):
    row = {"règle": r.get("name"), "réseau": last(r.get("network")), "ports": fmt_ports(r),
           "source": ", ".join(sorted(INTERNET & set(r.get("sourceRanges", [])))), "cibles": targets(r),
           "priorité": r.get("priority", 1000), "journalisation": "oui" if (r.get("logConfig") or {}).get("enable") else "non"}
    if extra:
        row.update(extra)
    return row


def exposed_vms(c, rule):
    """VM à IP publique visées par une règle Internet (réseau, tags ou comptes de service cibles, famille d'adresses
    de la règle), nœuds GKE compris ; None si l'inventaire est incomplet : instances illisibles ou lues en partie,
    projet hôte Shared VPC (VM des projets de service invisibles d'ici) ou statut du projet illisible."""
    inst = c.res("compute.instances")
    if inst.get("status") != "ok" or inst.get("truncated") or inst.get("unreachable") or inst.get("failed_locations"):
        return None
    if c.st("compute.project") != "ok" or (c.opt("compute.project") or {}).get("xpnProjectStatus") == "HOST":
        return None
    fams, out = fams_of(rule), []
    for i in c.instances(include_gke=True):
        tags = set((i.get("tags") or {}).get("items", []) or [])
        sas = {s.get("email") for s in i.get("serviceAccounts", []) or []}
        for nic in i.get("networkInterfaces", []) or []:
            if rule.get("network") != nic.get("network"):
                continue
            if rule.get("targetTags") and not tags & set(rule["targetTags"]):
                continue
            if rule.get("targetServiceAccounts") and not sas & set(rule["targetServiceAccounts"]):
                continue
            ip4 = any(ac.get("natIP") for ac in nic.get("accessConfigs", []) or [])
            ip6 = any(ac.get("externalIpv6") for ac in nic.get("ipv6AccessConfigs", []) or [])
            if ("v4" in fams and ip4) or ("v6" in fams and ip6):
                out.append(i["name"])
                break
    return out


def exposed_label(c, rule) -> str:
    """Colonne « VM exposées » : noms, « aucune », ou « inconnu » (inventaire incomplet)."""
    vms = exposed_vms(c, rule)
    if vms is None:
        return "inconnu"
    return ", ".join(sorted(set(vms))) or "aucune"


def fw_notes(c):
    n = ["Contrôle au niveau des règles VPC ; politiques hiérarchiques et réseau : voir NET-013, exposition effective : NET-011."
         if any(True for _ in c.sub("compute.eff_fw")) else HIER_NOTE]
    hosts = shared_vpc_hosts(c)
    if hosts:
        n.append(f"VM rattachées au Shared VPC de {', '.join(hosts)} : leurs règles de pare-feu sont dans le projet "
                 "hôte et ne sont pas évaluées ici.")
    pols = c.opt("compute.network_fw_policies") or []
    if pols:
        n.append(f"{len(pols)} politique(s) de pare-feu réseau (firewallPolicies) présentes, non évaluées.")
    return n


def _port_check(c, port, name):
    allow, deny = internet_allow(c)
    ev = [fw_row(r, {"VM exposées": exposed_label(c, r)}) for r in allow if covers(r, port)
          and not shadowed(r, deny, port)]
    if ev:
        return FAIL(f"{len(ev)} règle(s) autorisant {name} ({port}/tcp) depuis Internet", ev, fw_notes(c))
    return shared_vpc_na(c) or PASS(f"Aucune règle VPC n'autorise {name} depuis 0.0.0.0/0", notes=fw_notes(c))


# ----------------------------------------------------------------- RÉSEAU
@check("NET-001", "network", "Absence du réseau VPC « default »", "medium", ["CIS 3.1"],
       rationale="Le réseau default est créé avec des sous-réseaux dans toutes les régions et des règles "
                 "default-allow-ssh / default-allow-rdp / default-allow-icmp ouvertes à Internet.",
       remediation="Migrer les ressources puis gcloud compute networks delete default ; appliquer "
                   "compute.skipDefaultNetworkCreation.")
def net_default(c):
    nets = c.get("compute.networks")
    d = [n for n in nets if n.get("name") == "default"]
    if d:
        fw = c.opt("compute.firewalls") or []
        rules = [r["name"] for r in fw if r.get("network", "").endswith("/default")]
        return FAIL("Réseau default présent", [{"réseau": "default", "mode": "auto" if d[0].get("autoCreateSubnetworks") else "custom",
                                                 "règles associées": ", ".join(rules)}])
    return PASS(f"{len(nets)} réseau(x), aucun nommé default") if nets else NA("Aucun réseau VPC")


@check("NET-002", "network", "Absence de réseaux legacy", "medium", ["CIS 3.2"],
       rationale="Les réseaux legacy n'ont pas de sous-réseaux : impossible de segmenter, d'activer les flow logs "
                 "ou Private Google Access.",
       remediation="Recréer le réseau en mode custom et migrer les ressources.")
def net_legacy(c):
    nets = c.get("compute.networks")
    ev = [{"réseau": n["name"], "plage": n.get("IPv4Range")} for n in nets if n.get("IPv4Range")]
    if ev:
        return FAIL(f"{len(ev)} réseau(x) legacy", ev)
    return PASS("Aucun réseau legacy") if nets else NA("Aucun réseau VPC")


@check("NET-003", "network", "SSH (22/tcp) non exposé à Internet", "medium", ["CIS 3.6"],
       rationale="SSH ouvert à 0.0.0.0/0 expose les VM au brute force, à l'exploitation de vulnérabilités sshd et à la "
                 "réutilisation de clés volées.", remediation=FW_REMED)
def net_ssh(c):
    return _port_check(c, 22, "SSH")


@check("NET-004", "network", "RDP (3389/tcp) non exposé à Internet", "high", ["CIS 3.7"],
       rationale="RDP exposé est l'un des premiers vecteurs d'accès initial (brute force, BlueKeep-like).",
       remediation=FW_REMED)
def net_rdp(c):
    return _port_check(c, 3389, "RDP")


@check("NET-005", "network", "Ports d'administration / bases de données non exposés à Internet", "high",
       ["CIS 3.6/3.7 (extension)"],
       rationale="Les services de données et d'administration (SMB, WinRM, bases de données, Docker, Kubelet, "
                 "Redis, Elasticsearch...) ne doivent jamais être joignables depuis Internet.", remediation=FW_REMED)
def net_sensitive(c):
    allow, deny = internet_allow(c)
    ev = []
    for r in allow:
        hit = [f"{p}/{n}" for p, n in SENSITIVE.items() if covers(r, p) and not shadowed(r, deny, p)]
        if hit and not all_open(r):
            ev.append(fw_row(r, {"services": ", ".join(hit), "VM exposées": exposed_label(c, r)}))
    if ev:
        return FAIL(f"{len(ev)} règle(s) exposant des ports sensibles", ev, fw_notes(c) +
                    ["Les règles « tout trafic » sont traitées par NET-006."])
    return shared_vpc_na(c) or PASS("Aucun port sensible exposé par une règle à ports explicites", notes=fw_notes(c))


@check("NET-006", "network", "Aucune règle autorisant tous les ports / protocoles depuis Internet", "high",
       ["CIS 3.6/3.7 (extension)"],
       rationale="Une règle « allow all » depuis 0.0.0.0/0 expose l'intégralité des services des instances ciblées.",
       remediation=FW_REMED)
def net_any(c):
    allow, deny = internet_allow(c)
    every = [r for r in allow if all_open(r)]
    # règle entièrement masquée par des deny Internet prioritaires (toutes instances, toutes ses familles) : sans effet
    ev = [fw_row(r, {"VM exposées": exposed_label(c, r)}) for r in every if open_ranges(r, deny, fams_of(r))]
    notes = fw_notes(c)
    if len(ev) < len(every):
        notes = notes + [f"{len(every) - len(ev)} règle(s) « tout trafic » entièrement bloquée(s) par des règles deny "
                         "prioritaires : sans effet, non retenue(s)."]
    if ev:
        return FAIL(f"{len(ev)} règle(s) ouvrant tous les ports depuis Internet", ev, notes)
    return shared_vpc_na(c) or PASS("Aucune règle « tout trafic » depuis Internet", notes=notes)


@check("NET-007", "network", "VPC Flow Logs activés sur les sous-réseaux", "low", ["CIS 3.8"],
       rationale="Les flow logs sont la seule trace réseau disponible pour détecter un mouvement latéral ou une "
                 "exfiltration.",
       remediation="gcloud compute networks subnets update <SUBNET> --region=<R> --enable-flow-logs "
                   "--logging-aggregation-interval=interval-5-sec --logging-flow-sampling=1 "
                   "--logging-metadata=include-all")
def net_flow(c):
    subs = [s for s in c.get("compute.subnetworks") if s.get("purpose", "PRIVATE") in ("PRIVATE", "PRIVATE_RFC_1918")]
    if not subs:
        return NA("Aucun sous-réseau")
    off, strict = [], 0
    for s in subs:
        lc = s.get("logConfig") or {}
        on = lc.get("enable") or s.get("enableFlowLogs")
        if not on:
            off.append({"sous-réseau": s["name"], "région": last(s.get("region")), "réseau": last(s.get("network")),
                        "plage": s.get("ipCidrRange")})
        elif lc.get("aggregationInterval") == "INTERVAL_5_SEC" and float(lc.get("flowSampling", 0)) == 1.0 \
                and lc.get("metadata") == "INCLUDE_ALL_METADATA" and not lc.get("filterExpr"):
            strict += 1
    notes = [f"{len(subs) - len(off) - strict} sous-réseau(x) avec flow logs actifs mais paramétrage différent du "
             f"CIS strict (5 s, échantillonnage 1, toutes métadonnées)"] if len(subs) - len(off) - strict else []
    if off:
        return FAIL(f"{len(off)}/{len(subs)} sous-réseau(x) sans flow logs", off, notes)
    return PASS(f"Flow logs actifs sur les {len(subs)} sous-réseau(x)", notes=notes)


@check("NET-008", "network", "Politiques TLS robustes sur les load balancers HTTPS / SSL", "medium", ["CIS 3.9"],
       rationale="Sans politique SSL, le load balancer accepte TLS 1.0 et des suites faibles (profil COMPATIBLE).",
       remediation="gcloud compute ssl-policies create tls12-modern --profile=MODERN --min-tls-version=1.2 ; "
                   "gcloud compute target-https-proxies update <PROXY> --ssl-policy=tls12-modern")
def net_ssl(c):
    proxies = (c.get("compute.target_https_proxies") or []) + (c.get("compute.target_ssl_proxies") or [])
    if not proxies:
        return NA("Aucun proxy HTTPS / SSL")
    pols = {p.get("selfLink"): p for p in c.get("compute.ssl_policies") or []}
    ev, ok = [], 0
    for px in proxies:
        sp = px.get("sslPolicy")
        pol = pols.get(sp) if sp else None
        if not sp:
            why = "aucune politique (défaut : COMPATIBLE, TLS 1.0)"
        elif pol is None:
            why = None  # politique non lisible : pas de conclusion
        else:
            prof, mtls = pol.get("profile", "COMPATIBLE"), pol.get("minTlsVersion", "TLS_1_0")
            weak = [f for f in pol.get("enabledFeatures", []) or [] if f.startswith("TLS_RSA_") or "3DES" in f]
            if prof == "COMPATIBLE" or mtls in ("TLS_1_0", "TLS_1_1"):
                why = f"profil {prof}, TLS min {mtls}"
            elif prof == "CUSTOM" and weak:
                why = "suites faibles : " + ", ".join(weak)
            else:
                why = ""
        if why:
            ev.append({"proxy": px["name"], "politique": last(sp) or "—", "problème": why})
        elif why == "":
            ok += 1
    if ev:
        return FAIL(f"{len(ev)}/{len(proxies)} proxy(s) avec TLS faible", ev)
    return PASS(f"{ok} proxy(s) avec politique TLS robuste")


@check("NET-009", "network", "DNSSEC activé sur les zones Cloud DNS publiques", "low", ["CIS 3.3"],
       rationale="DNSSEC protège les zones publiques contre l'empoisonnement de cache et le détournement.",
       remediation="gcloud dns managed-zones update <ZONE> --dnssec-state on")
def net_dnssec(c):
    zones = [z for z in c.get("dns.zones") if z.get("visibility", "public") == "public"]
    if not zones:
        return NA("Aucune zone DNS publique")
    ev = [{"zone": z["name"], "domaine": z.get("dnsName")} for z in zones
          if (z.get("dnssecConfig") or {}).get("state", "off") != "on"]
    if ev:
        return FAIL(f"{len(ev)}/{len(zones)} zone(s) publique(s) sans DNSSEC", ev)
    return PASS(f"DNSSEC actif sur les {len(zones)} zone(s) publique(s)")


@check("NET-010", "network", "DNSSEC sans algorithme RSASHA1", "low", ["CIS 3.4", "CIS 3.5"],
       rationale="RSASHA1 (clé KSK ou ZSK) est déprécié et vulnérable aux collisions SHA-1.",
       remediation="Désactiver DNSSEC, mettre à jour les defaultKeySpecs (rsasha256 / ecdsap256sha256) puis réactiver.")
def net_rsasha1(c):
    zones = [z for z in c.get("dns.zones") if (z.get("dnssecConfig") or {}).get("state") == "on"]
    if not zones:
        return NA("Aucune zone avec DNSSEC actif")
    ev = []
    for z in zones:
        for ks in (z.get("dnssecConfig") or {}).get("defaultKeySpecs", []) or []:
            if str(ks.get("algorithm", "")).lower() == "rsasha1":
                ev.append({"zone": z["name"], "type de clé": ks.get("keyType"), "algorithme": "rsasha1"})
    if ev:
        return FAIL(f"{len({e['zone'] for e in ev})} zone(s) utilisant RSASHA1", ev)
    return PASS("Aucune zone DNSSEC en RSASHA1")


@check("NET-011", "network", "Cartographie de l'exposition Internet des VM", "info", ["Analyse offensive"],
       rationale="Croisement IP publique × règles de pare-feu VPC autorisant 0.0.0.0/0 (tags, SA cibles, réseau) : "
                 "liste des services effectivement joignables depuis Internet, point d'entrée d'un attaquant.",
       remediation="Supprimer les IP publiques inutiles (voir CE-008) et restreindre les règles (NET-003 à NET-006).")
def net_exposure(c):
    from .extra import eff_entries, evaluator_for
    allow, deny = internet_allow(c)
    effs = {(z, n, nic): e for z, n, nic, e in eff_entries(c)}
    ev, n_eff = [], 0
    for i in c.instances(include_gke=True):
        tags = set((i.get("tags") or {}).get("items", []) or [])
        sas = {s.get("email") for s in i.get("serviceAccounts", []) or []}
        for nic in i.get("networkInterfaces", []) or []:
            ip4 = [ac.get("natIP") for ac in nic.get("accessConfigs", []) or [] if ac.get("natIP")]
            ip6 = [ac.get("externalIpv6") for ac in nic.get("ipv6AccessConfigs", []) or [] if ac.get("externalIpv6")]
            ips = ip4 + ip6
            if not ips:
                continue
            fams = ({"v4"} if ip4 else set()) | ({"v6"} if ip6 else set())
            eff = effs.get((last(i.get("zone")), i["name"], nic.get("name", "nic0")))
            if eff is not None:
                n_eff += 1
                opened, everything = evaluator_for(c, i, nic.get("name", "nic0"), eff).open_ports(SENSITIVE, fams)
                if everything:
                    open_ = [f"TOUS PORTS ({everything})"]
                else:
                    by = {}
                    for proto, port, lab in opened:
                        by.setdefault(lab, []).append(f"{proto}:{port}")
                    open_ = [f"{', '.join(v)} ({k})" for k, v in by.items()]
                src = "effectif"
            else:
                open_ = []
                for r in allow:
                    if r.get("network") != nic.get("network"):
                        continue
                    if r.get("targetTags") and not tags & set(r["targetTags"]):
                        continue
                    if r.get("targetServiceAccounts") and not sas & set(r["targetServiceAccounts"]):
                        continue
                    rf = fams_of(r) & fams
                    if not rf:
                        continue  # règle Internet d'une autre famille d'adresses que les IP de l'interface
                    rem = open_ranges(r, deny, rf)
                    if all_open(r) and rem == port_ranges(r):
                        open_.append(f"TOUT ({r['name']})")
                    else:
                        ports = [("tout" if p == "all" else f"{p}:{lo}" + (f"-{hi}" if hi != lo else ""))
                                 if lo is not None or p == "all" else p for p, lo, hi in rem]
                        if ports:
                            open_.append(f"{', '.join(ports)} ({r['name']})")
                src = "règles VPC seules"
            ev.append({"instance": i["name"], "zone": last(i.get("zone")), "état": i.get("status"),
                       "IP publique": ", ".join(ips), "ports ouverts depuis Internet": " ; ".join(open_) or "aucun",
                       "évaluation": src, "nœud GKE": "oui" if c.is_gke_node(i) else "non"})
    if not ev:
        return INFO("Aucune VM avec IP publique")
    reach = sum(1 for e in ev if e["ports ouverts depuis Internet"] != "aucun")
    notes = []
    if n_eff < len(ev):
        notes = [f"{len(ev) - n_eff} interface(s) évaluée(s) sur les seules règles VPC (pare-feu effectif non lu) : "
                 + HIER_NOTE]
    if n_eff:
        notes.append("Pare-feu effectif : politiques hiérarchiques → règles VPC → politiques réseau ; ports testés : "
                     "ports des règles allow, ports sensibles, 22/80/443/3389, échantillon de ports hauts et UDP courants.")
    return INFO(f"{len(ev)} interface(s) à IP publique, dont {reach} joignable(s) sur au moins un port", ev, notes)


@check("NET-012", "network", "Cloud Armor sur les services backend exposés", "low", ["Bonne pratique Cloud Armor"],
       rationale="Les load balancers HTTP(S) externes sans politique Cloud Armor n'ont ni WAF, ni limitation de débit, "
                 "ni filtrage géographique / IP.",
       remediation="gcloud compute backend-services update <BS> --security-policy=<POLICY> --global")
def net_armor(c):
    bs = [b for b in c.get("compute.backend_services") if b.get("loadBalancingScheme") in ("EXTERNAL", "EXTERNAL_MANAGED")
          and b.get("protocol", "HTTP") in ("HTTP", "HTTPS", "HTTP2")]
    if not bs:
        return NA("Aucun backend HTTP(S) externe")
    ev = [{"backend": b["name"], "schéma": b.get("loadBalancingScheme"), "protocole": b.get("protocol")}
          for b in bs if not b.get("securityPolicy")]
    if ev:
        return FAIL(f"{len(ev)}/{len(bs)} backend(s) externe(s) sans Cloud Armor", ev)
    return PASS(f"Cloud Armor présent sur les {len(bs)} backend(s) externe(s)")


# ----------------------------------------------------------------- COMPUTE
def is_windows(i):
    for d in i.get("disks", []) or []:
        if any("windows-cloud" in l for l in d.get("licenses", []) or []):
            return True
        if any(f.get("type") == "WINDOWS" for f in d.get("guestOsFeatures", []) or []):
            return True
    return False


def inst_row(i, **kw):
    return {"instance": i["name"], "zone": last(i.get("zone")), "état": i.get("status", ""), **kw}


def os_login(c, i):
    """OS Login effectif d'une VM : métadonnée enable-oslogin (instance > projet), seule lue par l'agent invité. La
    contrainte compute.requireOsLogin pose enable-oslogin=TRUE sur les nouveaux projets et interdit ensuite de le
    désactiver, mais ne modifie pas les valeurs déjà posées ni les projets existants."""
    return c.eff_meta_bool(i, "enable-oslogin")


def oslogin_constraint_note(c):
    if c.orgpol("compute.requireOsLogin") is True:
        return ["Contrainte compute.requireOsLogin appliquée : elle active OS Login sur les nouveaux projets et "
                "empêche de le désactiver, mais ne corrige pas les valeurs enable-oslogin=FALSE déjà posées ni les "
                "projets existants sans métadonnée."]
    return []


def vms(c):
    v = c.instances()
    return v


@check("CE-001", "compute", "Les VM n'utilisent pas le compte de service Compute par défaut", "medium", ["CIS 4.1"],
       rationale="Le SA par défaut est partagé par toutes les VM et dispose souvent du rôle Editor sur le projet.",
       remediation="gcloud compute instances set-service-account <VM> --zone=<Z> --service-account=<SA dédié> "
                   "--scopes=cloud-platform (VM arrêtée)")
def ce_default_sa(c):
    v = vms(c)
    if not v:
        return NA("Aucune VM (hors nœuds GKE)")
    ev = [inst_row(i, **{"compte de service": s.get("email")}) for i in v for s in i.get("serviceAccounts", []) or []
          if s.get("email") == c.default_ce_sa]
    if ev:
        return FAIL(f"{len(ev)}/{len(v)} VM avec le SA par défaut", ev)
    return PASS(f"Aucune des {len(v)} VM n'utilise le SA par défaut")


@check("CE-002", "compute", "Pas de SA par défaut avec accès complet aux API (scope cloud-platform)", "high", ["CIS 4.2"],
       rationale="SA par défaut + scope cloud-platform : le jeton récupérable via le serveur de métadonnées donne "
                 "tous les droits IAM du SA (souvent Editor) sur toutes les API.",
       remediation="Utiliser un SA dédié ; à défaut restreindre les scopes (--scopes=...) de la VM.")
def ce_default_full(c):
    v = vms(c)
    if not v:
        return NA("Aucune VM (hors nœuds GKE)")
    roles = "?"  # politique IAM du projet illisible : rôles inconnus, pas d'ajustement
    if c.st("crm.iam") == "ok":
        roles = ", ".join(sorted({b["role"] for b in c.member_roles(f"serviceAccount:{c.default_ce_sa}")
                                  if not b["condition"]})) or "aucun"
    ev = [inst_row(i, **{"compte de service": s.get("email"), "scopes": ", ".join(last(x) for x in s.get("scopes", [])),
                         "rôles du SA": roles})
          for i in v for s in i.get("serviceAccounts", []) or []
          if s.get("email") == c.default_ce_sa and any(x.endswith("/cloud-platform") for x in s.get("scopes", []) or [])]
    if ev:
        notes = ([] if roles != "aucun" else
                 ["Le compte de service par défaut n'a aucun rôle sur le projet ni sur ses dossiers / organisation "
                  "lisibles : risque limité tant qu'aucun rôle ne lui est accordé."])
        return FAIL(f"{len(ev)} VM avec SA par défaut + cloud-platform", ev, notes)
    return PASS("Aucune VM avec SA par défaut et scope complet")


@check("CE-003", "compute", "Clés SSH projet bloquées sur les VM (block-project-ssh-keys)", "medium", ["CIS 4.3"],
       rationale="Une clé SSH ajoutée aux métadonnées projet donne accès à toutes les VM qui ne la bloquent pas.",
       remediation="gcloud compute instances add-metadata <VM> --metadata=block-project-ssh-keys=TRUE "
                   "(sans objet si OS Login est effectif)")
def ce_block_keys(c):
    v = [i for i in vms(c) if not is_windows(i)]
    if not v:
        return NA("Aucune VM Linux (hors nœuds GKE)")
    ev = []
    for i in v:
        osl, _ = os_login(c, i)
        if osl:
            continue
        # block-project-ssh-keys n'est lu par l'agent invité qu'au niveau de l'instance
        im = c.meta_items(i)
        blk = parse_bool(im.get("block-project-ssh-keys")) if "block-project-ssh-keys" in im else None
        if not blk:
            ev.append(inst_row(i, **{"block-project-ssh-keys": "non (instance)" if blk is False else "non (non défini)",
                                     "OS Login": "non"}))
    notes = []
    if "block-project-ssh-keys" in c.project_meta():
        notes.append("block-project-ssh-keys est posé au niveau du projet : sans effet, l'agent invité ne lit cette "
                     "valeur qu'au niveau de chaque VM.")
    if ev:
        return FAIL(f"{len(ev)}/{len(v)} VM acceptant les clés SSH projet", ev, notes)
    return PASS(f"{len(v)} VM Linux : clés projet bloquées ou OS Login effectif", notes=notes)


@check("CE-004", "compute", "OS Login activé (état effectif)", "medium", ["CIS 4.4"],
       rationale="OS Login rattache l'accès SSH aux identités IAM (révocation immédiate, MFA possible, journalisation) "
                 "au lieu de clés statiques dans les métadonnées.",
       remediation="gcloud compute project-info add-metadata --metadata=enable-oslogin=TRUE ; appliquer "
                   "compute.requireOsLogin ; supprimer les surcharges enable-oslogin=FALSE au niveau VM.")
def ce_oslogin(c):
    v = [i for i in vms(c) if not is_windows(i)]
    if not v:
        return NA("Aucune VM Linux (hors nœuds GKE)")
    ev, src_ok = [], collections.Counter()
    for i in v:
        osl, src = os_login(c, i)
        if osl:
            src_ok[src] += 1
        else:
            ev.append(inst_row(i, **{"enable-oslogin": f"non ({src})"}))
    if ev:
        return FAIL(f"{len(ev)}/{len(v)} VM sans OS Login effectif", ev, oslogin_constraint_note(c))
    return PASS(f"OS Login effectif sur les {len(v)} VM ({', '.join(f'{k}: {n}' for k, n in src_ok.items())})")


@check("CE-005", "compute", "Accès au port série désactivé", "medium", ["CIS 4.5"],
       rationale="La console série interactive est accessible hors pare-feu VPC (ssh-serialport.googleapis.com) et "
                 "contourne les restrictions réseau.",
       remediation="gcloud compute instances add-metadata <VM> --metadata=serial-port-enable=FALSE ; appliquer "
                   "compute.disableSerialPortAccess.")
def ce_serial(c):
    v = vms(c)
    if not v:
        return NA("Aucune VM (hors nœuds GKE)")
    if c.orgpol("compute.disableSerialPortAccess") is True:
        return PASS("Contrainte compute.disableSerialPortAccess appliquée")
    ev = []
    for i in v:
        on, src = c.eff_meta_bool(i, "serial-port-enable")
        if on:
            ev.append(inst_row(i, **{"serial-port-enable": f"oui ({src})"}))
    if ev:
        return FAIL(f"{len(ev)}/{len(v)} VM avec port série activé", ev)
    return PASS(f"Port série désactivé sur les {len(v)} VM (valeur par défaut ou explicite)")


@check("CE-006", "compute", "IP forwarding désactivé sur les VM", "low", ["CIS 4.6"],
       rationale="Une VM avec canIpForward peut router / usurper du trafic d'autres adresses (pivot, MITM).",
       remediation="Recréer la VM sans --can-ip-forward (non modifiable à chaud) ; appliquer compute.vmCanIpForward.")
def ce_ipfwd(c):
    v = vms(c)
    if not v:
        return NA("Aucune VM (hors nœuds GKE)")
    ev = [inst_row(i) for i in v if i.get("canIpForward")]
    if ev:
        return FAIL(f"{len(ev)}/{len(v)} VM avec IP forwarding", ev, ["Légitime pour des appliances NAT / pare-feu : à valider."])
    return PASS(f"IP forwarding désactivé sur les {len(v)} VM")


@check("CE-007", "compute", "Shielded VM (vTPM + surveillance d'intégrité, Secure Boot)", "low", ["CIS 4.8"],
       rationale="Shielded VM protège contre les rootkits / bootkits (mesure du démarrage, vTPM, Secure Boot).",
       remediation="gcloud compute instances update <VM> --shielded-vtpm --shielded-learn-integrity-policy "
                   "--shielded-secure-boot (VM arrêtée) ; appliquer compute.requireShieldedVm.")
def ce_shielded(c):
    v = vms(c)
    if not v:
        return NA("Aucune VM (hors nœuds GKE)")
    ev, nosb = [], 0
    for i in v:
        s = i.get("shieldedInstanceConfig") or {}
        vtpm, integ, sb = s.get("enableVtpm"), s.get("enableIntegrityMonitoring"), s.get("enableSecureBoot")
        if not sb:
            nosb += 1
        if not (vtpm and integ):
            ev.append(inst_row(i, vTPM="oui" if vtpm else "non", intégrité="oui" if integ else "non",
                               **{"Secure Boot": "oui" if sb else "non"}))
    notes = [f"Secure Boot désactivé sur {nosb}/{len(v)} VM"] if nosb else []
    if ev:
        return FAIL(f"{len(ev)}/{len(v)} VM sans vTPM / surveillance d'intégrité", ev, notes)
    return PASS(f"vTPM et intégrité actifs sur les {len(v)} VM", notes=notes)


@check("CE-008", "compute", "Pas d'IP publique sur les VM", "medium", ["CIS 4.9"],
       rationale="Chaque IP publique est un point d'entrée direct ; l'accès doit passer par un load balancer, IAP ou "
                 "Cloud NAT pour la sortie.",
       remediation="gcloud compute instances delete-access-config <VM> --access-config-name=\"external-nat\" ; "
                   "appliquer compute.vmExternalIpAccess.")
def ce_public_ip(c):
    v = vms(c)
    if not v:
        return NA("Aucune VM (hors nœuds GKE)")
    ev = []
    for i in v:
        ips = [ac.get("natIP") or "(éphémère)" for n in i.get("networkInterfaces", []) or []
               for ac in n.get("accessConfigs", []) or []]
        ips += [ac.get("externalIpv6") or "(IPv6)" for n in i.get("networkInterfaces", []) or []
                for ac in n.get("ipv6AccessConfigs", []) or []]
        if ips:
            ev.append(inst_row(i, **{"IP publique": ", ".join(ips)}))
    if ev:
        return FAIL(f"{len(ev)}/{len(v)} VM avec IP publique", ev, ["Voir NET-011 pour les ports joignables."])
    return PASS(f"Aucune des {len(v)} VM n'a d'IP publique")


@check("CE-009", "compute", "Confidential Computing", "info", ["CIS 4.11"],
       rationale="Confidential VM chiffre la mémoire en cours d'utilisation (AMD SEV / Intel TDX).",
       remediation="Pour les charges sensibles : recréer la VM avec --confidential-compute-type=SEV (types N2D/C2D/C3).")
def ce_confidential(c):
    v = vms(c)
    if not v:
        return NA("Aucune VM (hors nœuds GKE)")
    on = [i["name"] for i in v if (i.get("confidentialInstanceConfig") or {}).get("enableConfidentialCompute")
          or (i.get("confidentialInstanceConfig") or {}).get("confidentialInstanceType")]
    return INFO(f"{len(on)}/{len(v)} VM confidentielle(s)", [{"instance": n} for n in on])


@check("CE-010", "compute", "Chiffrement des disques (CMEK / CSEK)", "info", ["CIS 4.7"],
       rationale="Par défaut les disques sont chiffrés par des clés gérées par Google ; CMEK / CSEK donne au client "
                 "la maîtrise (révocation, rotation, journalisation de l'usage des clés).",
       remediation="Pour les données sensibles : créer les disques avec --kms-key (CMEK) ou --csek-key-file.")
def ce_disk_enc(c):
    d = c.get("compute.disks")
    if not d:
        return NA("Aucun disque")
    cnt = collections.Counter()
    for x in d:
        k = x.get("diskEncryptionKey") or {}
        cnt["CMEK" if k.get("kmsKeyName") else "CSEK" if k.get("sha256") or k.get("rsaEncryptedKey") else "Google"] += 1
    return INFO(", ".join(f"{k} : {n}" for k, n in cnt.most_common()), [{"type de clé": k, "disques": n} for k, n in cnt.items()])


SKIP_META = {"ssh-keys", "sshKeys", "windows-keys", "enable-oslogin", "block-project-ssh-keys", "serial-port-enable",
             "google-logging-enabled", "google-monitoring-enabled", "enable-guest-attributes"}


# Métadonnées d'amorçage que GKE pose sur ses nœuds et sur les modèles de ses pools (kubelet, cloud-init) : les
# affectations génériques y sont des empreintes de binaires, des numéros de version ou du YAML (« authentication: »
# suivi à la ligne de « anonymous: »), pas des secrets du client. Seuls les motifs typés (clé privée, jetons au format
# connu) y sont retenus ; l'exposition de ces métadonnées aux pods relève de GKE-004.
GKE_META = {"kube-env", "kubelet-config", "kubeconfig", "configure-sh", "user-data"}
GENERIC_HITS = ("Affectation ", "Variable au nom sensible")


def _meta_scan(c, label, items: dict, gke=False):
    out = []
    for k, v in items.items():
        if k in SKIP_META:
            continue
        hits = scan_text(v) if k in ("startup-script", "shutdown-script", "user-data", "kube-env",
                                     "windows-startup-script-ps1", "windows-startup-script-cmd",
                                     "sysprep-specialize-script-ps1", "configure-sh") else scan_kv(k, v)
        if gke and k in GKE_META:
            hits = [h for h in hits if not h[0].startswith(GENERIC_HITS)]
        for kind, val in hits:
            out.append({"source": label, "clé": k, "type": kind, "extrait": c.redact(val)})
    return out


@check("CE-011", "compute", "Pas de secrets en clair dans les métadonnées (projet, VM, templates)", "high",
       ["CIS 1.18 (esprit)", "MITRE ATT&CK T1552.005"],
       rationale="Les métadonnées (startup-script, user-data, clés personnalisées) sont lisibles par tout processus "
                 "de la VM via 169.254.169.254 et par tout détenteur de compute.instances.get.",
       remediation="Stocker les secrets dans Secret Manager et les lire au démarrage via le SA de la VM ; purger "
                   "et faire tourner les secrets exposés.")
def ce_secrets(c):
    ev = _meta_scan(c, "projet", c.project_meta())
    for i in c.instances(include_gke=True):
        ev += _meta_scan(c, f"VM {i['name']}", c.meta_items(i), gke=c.is_gke_node(i))
    tpl = c.opt("compute.instance_templates")
    for t in tpl or []:
        props = t.get("properties") or {}
        ev += _meta_scan(c, f"template {t['name']}", c.meta_items(props), gke=c.is_gke_node(props))
    notes = [] if tpl is not None else ["Templates d'instance non lus."]
    if ev:
        return FAIL(f"{len(ev)} secret(s) potentiel(s) dans les métadonnées", ev, notes)
    return PASS("Aucun secret détecté dans les métadonnées", notes=notes)


@check("CE-012", "compute", "Pas de clés SSH au niveau projet", "low", ["CIS 4.3 (complément)"],
       rationale="Les clés SSH projet donnent accès à toutes les VM qui ne bloquent pas les clés projet et n'ont pas "
                 "OS Login ; elles sont rarement revues ni révoquées.",
       remediation="Supprimer les clés de la métadonnée projet ssh-keys et passer à OS Login.")
def ce_project_keys(c):
    pm = c.project_meta()
    raw = (pm.get("ssh-keys") or "") + "\n" + (pm.get("sshKeys") or "")
    ev = []
    for line in raw.splitlines():
        line = line.strip()
        if not line or ":" not in line:
            continue
        user, _, key = line.partition(":")
        parts = key.split()
        ev.append({"utilisateur": user, "type": parts[0] if parts else "", "commentaire": " ".join(parts[2:])})
    if ev:
        return FAIL(f"{len(ev)} clé(s) SSH projet", ev)
    return PASS("Aucune clé SSH dans les métadonnées projet")
