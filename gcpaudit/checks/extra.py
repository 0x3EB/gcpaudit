"""Identités inter-projets, groupes, pare-feu effectif, App Engine, Cloud Build, Artifact Registry,
Pub/Sub, Dataproc, Vertex AI Workbench."""
from __future__ import annotations

import collections
import re

from .. import profiles
from ..fweff import Evaluator, policy_rule_label
from ..model import (FAIL, INFO, NA, PASS, PRIMITIVE, TIER_BASIC, TIER_GUARD, TIER_IAM, TIER_LOCKOUT, TIER_OBS,
                     TIER_SERVICE, Missing, check, is_admin_role, last, public_bindings)
from ..privesc import capability, techniques
from ..sareach import trigger_event
from ..secrets import scan_kv, scan_text
from .compute import SENSITIVE
from .data import per_resource


def eff_entries(c):
    """[(instance, nic, réponse effective)] pour les interfaces interrogées."""
    out = []
    for key, r in c.sub("compute.eff_fw"):
        if r.get("status") != "ok":
            continue
        zone, name, nic = key.split("/")
        out.append((zone, name, nic, r.get("data") or {}))
    return out


def evaluator_for(c, inst, nic_name, eff):
    nic = next((n for n in inst.get("networkInterfaces", []) or [] if n.get("name", "nic0") == nic_name), {})
    nets = {n.get("selfLink"): n for n in c.opt("compute.networks") or []}
    order = (nets.get(nic.get("network")) or {}).get("networkFirewallPolicyEnforcementOrder", "AFTER_CLASSIC_FIREWALL")
    sas = [s.get("email") for s in inst.get("serviceAccounts", []) or []]
    return Evaluator(eff, sas, nic.get("network", ""), order)


# ===================================================================== IAM inter-projets / groupes
@check("IAM-014", "iam", "Identités d'autres projets disposant de droits sur ce projet", "medium",
       ["Mouvement latéral inter-projets"],
       rationale="Un compte de service d'un autre projet (souvent moins protégé : dev, sandbox, CI) qui détient des "
                 "rôles ici permet de rebondir d'un projet compromis vers celui-ci.",
       remediation="Vérifier la légitimité de chaque liaison, réduire les rôles au strict nécessaire, préférer "
                   "l'impersonation contrôlée d'un SA local.")
def iam_foreign(c):
    # droits de chaque compte d'un autre projet, par endroit (projet, dossier, organisation, compte de service) et par
    # verdict au regard de sa fonction : {(compte, portée, (niveau de retrait, verdict)): rôles}
    grants = collections.defaultdict(set)
    for b in c.bindings():
        if c.is_foreign_sa(b["member"]):
            v = profiles.verdict(c, b["member"], b["role"], b["scope"])
            grants[(b["member"].split(":", 1)[1], b["scope"], v)].add(b["role"])
    for e, r in c.sub("iam.sa_iam"):
        for b in (r.get("data") or {}).get("bindings", []) or [] if r.get("status") == "ok" else []:
            for m in b.get("members", []) or []:
                if c.is_foreign_sa(m):
                    v = profiles.verdict(c, m, b["role"], "", e)
                    grants[(m.split(":", 1)[1], f"compte de service {e}", v)].add(b["role"])
    # techniques d'élévation de chaque compte, tous ses droits ici réunis (ex. actAs sur un compte + création d'une
    # ressource dans le projet) ; la seule modification des politiques d'organisation (garde-fous) n'en est pas une
    perms = collections.defaultdict(set)
    for (sa, _, _), roles in grants.items():
        for r in roles:
            perms[sa] |= c.role_perms(r) or set()
    techs = {sa: [t for t, _ in techniques(ps) if capability(t) != "garde-fous"] for sa, ps in perms.items()}
    ev, levels = [], []
    for (sa, scope, v), roles in sorted(grants.items(), key=lambda kv: (kv[0][0], _scope_rank(kv[0][1]), kv[0][1],
                                                                       kv[0][2][1])):
        own = set()
        for r in roles:
            own |= c.role_perms(r) or set()
        proj_roles = [] if scope.startswith("compte de service ") else sorted(roles)
        kinds = {c.role_kind(r) for r in proj_roles}
        admin = bool(kinds & {TIER_BASIC, TIER_IAM, TIER_SERVICE})
        # droit qui sert une technique d'élévation du compte (seul ou avec ses autres droits ici)
        tech = any(set(t.split(" + ")) & own for t in techs[sa])
        level = ("administration" if admin else "élévation possible" if tech else
                 "plan de contrôle" if kinds & {TIER_LOCKOUT, TIER_OBS, TIER_GUARD} else "limité")
        ev.append({"compte de service": sa, "projet d'origine": c.home_project(sa), "portée": scope,
                   "rôles": ", ".join(sorted(roles)), "niveau": level, "types de rôle": c.role_kinds(proj_roles) or "—"})
        levels.append(v)
    if not ev:
        return PASS("Aucun compte de service d'un autre projet", notes=_inh(c))
    lv = {id(e): x for e, x in zip(ev, levels)}
    removed = len({e["compte de service"] for e in ev})
    ev, counted, med, n = profiles.sift(ev, lambda e: lv[id(e)][0])
    # compte à privilèges légitimes (Terraform, CI/CD, outils) : ses droits sont jugés au regard de sa fonction par
    # PE-006, qui compte ses écarts ; ses lignes restent listées ici, sans être comptées une seconde fois
    judged = {e["compte de service"] for e in ev if profiles.has_function(c, f"serviceAccount:{e['compte de service']}")}
    cnt = profiles.counted_of(ev, med, lambda e: e["compte de service"] not in judged)
    rows = [profiles.with_function(c, e, "compte de service", verdict=lv[id(e)][1]) for e in ev]
    notes = _inh(c) + profiles.relief_notes(n, [e["compte de service"] for e in med])
    gaps = [e for e in ev if e["compte de service"] in judged and not any(e is m for m in med)]
    left = sorted({e["compte de service"] for e in gaps})
    if left:
        notes.append(f"Droits de comptes à privilèges légitimes (Terraform, CI/CD, outils) au-delà de leur fonction, "
                     f"jugés et comptés par PE-006 ; listés ici sans être comptés : {', '.join(left[:6])}"
                     + (f" (+{len(left) - 6})" if len(left) > 6 else "") + ".")
    if not rows:
        return PASS(f"{removed} SA externe(s), aux droits attendus pour leur fonction (Terraform, CI/CD, outils)",
                    notes=notes)
    sas = len({e["compte de service"] for e in ev})
    bad = {ev[i]["compte de service"] for i in cnt if ev[i]["niveau"] != "limité"}
    if bad:
        return FAIL(f"{sas} SA externe(s), dont {len(bad)} avec droits élevés", rows, notes,
                    counted=[rows[i] for i in cnt])
    med_high = {e["compte de service"] for e in med if e["niveau"] != "limité"}
    if med_high:
        return INFO(f"{sas} SA externe(s), dont {len(med_high)} avec droits élevés probablement attendus pour leur "
                    "fonction (à confirmer)", rows, notes)
    left_high = {e["compte de service"] for e in gaps if e["niveau"] != "limité"}
    if left_high:
        return INFO(f"{sas} SA externe(s), dont {len(left_high)} compte(s) à privilèges légitimes dont les droits "
                    "élevés sont jugés par PE-006", rows, notes)
    return INFO(f"{sas} SA externe(s) aux droits limités", rows, notes)


def _scope_rank(scope: str) -> int:
    """Ordre des endroits d'un compte : projet, compte de service, dossiers, organisation."""
    return {"projet": 0, "compte": 1, "dossier": 2, "organisation": 3}.get(scope.split(" ", 1)[0], 4)


def _inh(c):
    miss = c.unread_scopes()
    return [f"Politiques héritées non lues : {', '.join(miss)}"] if miss else []


@check("IAM-015", "iam", "Composition des groupes disposant de rôles élevés", "info", ["Revue des accès"],
       rationale="Les groupes Google masquent les personnes réellement habilitées : la revue des accès doit porter "
                 "sur leurs membres.",
       remediation="Revoir périodiquement les membres des groupes privilégiés ; limiter l'imbrication de groupes.")
def iam_groups(c):
    priv = collections.defaultdict(set)
    for b in c.bindings():
        if b["member"].startswith("group:"):
            perms = c.role_perms(b["role"]) or set()
            if b["role"] in PRIMITIVE or is_admin_role(b["role"]) or techniques(perms):
                priv[b["member"].split(":", 1)[1]].add(b["role"])
    if not priv:
        return NA("Aucun groupe avec rôle élevé")
    ev, unread = [], []
    for g, roles in sorted(priv.items()):
        mem = c.group_members(g)
        if mem is None:
            unread.append(g)
            continue
        ev.append({"groupe": g, "rôles": ", ".join(sorted(roles)), "membres": len(mem),
                   "détail": ", ".join(f"{m}{' (groupe)' if t == 'GROUP' else ''}" for m, t in mem)})
    if not ev:
        k = f"cloudidentity.members:{unread[0]}"
        raise Missing(k, c.st(k), c.res(k).get("error", ""))
    notes = [f"Membres non lisibles pour {len(unread)} groupe(s) : {', '.join(unread)}"] if unread else []
    return INFO(f"{len(ev)} groupe(s) privilégié(s), {sum(e['membres'] for e in ev)} membre(s) directs", ev, notes)


# ===================================================================== pare-feu effectif
@check("NET-013", "network", "Politiques de pare-feu (hiérarchiques / réseau) autorisant Internet", "high",
       ["CIS 3.6/3.7 (extension)", "Hierarchical firewall policies"],
       rationale="Les politiques hiérarchiques (organisation, dossiers) et réseau s'appliquent avant ou en plus des "
                 "règles VPC : une règle allow 0.0.0.0/0 y expose les VM même si les règles VPC sont propres.",
       remediation="Remplacer l'action allow par goto_next ou restreindre srcIpRanges : "
                   "gcloud compute firewall-policies rules update <PRIO> --firewall-policy=<POL> --src-ip-ranges=...")
def net_policies(c):
    effs = eff_entries(c)
    scope = c.opt("compute.eff_fw_scope") or {}
    if not effs:
        insts = c.get("compute.instances")
        if not scope.get("queried") and not any(ac.get("natIP") for i in insts for n in i.get("networkInterfaces", []) or []
                                                 for ac in n.get("accessConfigs", []) or []):
            return NA("Aucune VM avec IP publique : pare-feu effectif non interrogé")
        keys = [k for k, _ in c.sub("compute.eff_fw")]
        if keys:
            k = f"compute.eff_fw:{keys[0]}"
            raise Missing(k, c.st(k), c.res(k).get("error", ""))
        raise Missing("compute.eff_fw:*", "absent", "pare-feu effectif non collecté (--max-effective-fw 0 ?)")
    exposing = _exposing_rules(c, effs)
    seen, ev, pols, other = set(), [], set(), []
    for _, _, _, eff in effs:
        for pol in eff.get("firewallPolicys") or eff.get("firewallPolicies") or []:
            pname = pol.get("displayName") or pol.get("shortName") or pol.get("name", "")
            pols.add(f"{pol.get('type', '')}:{pname}")
            for r in pol.get("rules", []) or []:
                m = r.get("match") or {}
                if r.get("disabled") or r.get("direction", "INGRESS") != "INGRESS" or r.get("action") != "allow":
                    continue
                if not set(m.get("srcIpRanges", []) or []) & {"0.0.0.0/0", "::/0"}:
                    continue
                key = (pname, r.get("priority"))
                if key in seen:
                    continue
                seen.add(key)
                if policy_rule_label(pol, r) not in exposing:
                    other.append(f"{pname} / {r.get('ruleName') or r.get('priority')}")
                    continue
                ports = ", ".join(f"{x.get('ipProtocol')}:{','.join(x.get('ports', []) or ['tout'])}"
                                  for x in m.get("layer4Configs", []) or [])
                ev.append({"politique": pname, "type": pol.get("type", ""), "priorité": r.get("priority"),
                           "règle": r.get("ruleName", ""), "ports": ports,
                           "restrictions": ", ".join(k for k in ("srcRegionCodes", "srcFqdns", "srcThreatIntelligences")
                                                     if m.get(k)) or "aucune"})
    notes = [f"{len(effs)} interface(s) à IP publique analysée(s) ; {len(pols)} politique(s) vue(s)"]
    if scope.get("skipped"):
        notes.append(f"{scope['skipped']} interface(s) non interrogée(s) (plafond --max-effective-fw)")
    unread = sum(1 for _, r in c.sub("compute.eff_fw") if r.get("status") != "ok")
    if unread:
        notes.append(f"{unread} interface(s) dont le pare-feu effectif n'a pas pu être lu : verdict partiel")
    if other:
        notes.append(f"{len(other)} autre(s) règle(s) de politique autorisant Internet sans ouvrir de port "
                     "d'administration ou de données sur les interfaces analysées (ports applicatifs comme 443, ou "
                     "règle masquée par une règle prioritaire) : " + ", ".join(sorted(other)[:10])
                     + (" …" if len(other) > 10 else ""))
    if ev:
        return FAIL(f"{len(ev)} règle(s) de politique exposant des services d'administration ou de données à Internet",
                    ev, notes)
    if other:
        return PASS("Aucune règle de politique de pare-feu n'expose de service d'administration ou de données à "
                    "Internet", notes=notes)
    return PASS("Aucune règle de politique de pare-feu n'autorise Internet" if pols else
                "Aucune politique de pare-feu hiérarchique ou réseau appliquée", notes=notes)


ADMIN_PORTS = {22: "SSH", 3389: "RDP", **SENSITIVE}


def _exposing_rules(c, effs):
    """Libellés des règles décisives qui ouvrent depuis Internet un port d'administration ou de données (ou tous les
    ports) sur au moins une interface analysée : une règle masquée par une règle prioritaire n'en fait pas partie."""
    insts = {(last(i.get("zone")), i.get("name")): i for i in c.opt("compute.instances") or []}
    labels = set()
    for zone, name, nic_name, eff in effs:
        inst = insts.get((zone, name))
        if inst is None:
            evaluator, fams = Evaluator(eff), None
        else:
            nic = next((n for n in inst.get("networkInterfaces", []) or [] if n.get("name", "nic0") == nic_name), {})
            fams = (({"v4"} if any(ac.get("natIP") for ac in nic.get("accessConfigs", []) or []) else set())
                    | ({"v6"} if any(ac.get("externalIpv6") for ac in nic.get("ipv6AccessConfigs", []) or []) else set()))
            evaluator = evaluator_for(c, inst, nic_name, eff)
        opened, everything = evaluator.open_ports(SENSITIVE, fams or None)
        if everything:
            labels.add(everything)
        labels |= {lab for proto, port, lab in opened if proto == "tcp" and port in ADMIN_PORTS}
    return labels


# ===================================================================== App Engine
def _ae(c):
    st = c.st("appengine.app")
    if st == "notfound":
        return None
    return c.get("appengine.app")


@check("SRV-006", "serverless", "Pare-feu App Engine restrictif", "low", ["Bonne pratique App Engine"],
       rationale="Par défaut le pare-feu App Engine autorise tout Internet ; pour des applications internes il doit "
                 "refuser par défaut.",
       remediation="gcloud app firewall-rules update default --action=deny ; puis autoriser les plages nécessaires.")
def ae_firewall(c):
    if _ae(c) is None:
        return NA("Aucune application App Engine")
    rules = c.get("appengine.firewall") or []
    default = next((r for r in rules if str(r.get("priority")) == "2147483647"), {"action": "ALLOW", "sourceRange": "*"})
    allow_all = [r for r in rules if r.get("action") == "ALLOW" and r.get("sourceRange") in ("*", "0.0.0.0/0")]
    ev = [{"priorité": r.get("priority"), "action": r.get("action"), "source": r.get("sourceRange"),
           "description": r.get("description", "")} for r in rules]
    if default.get("action") == "ALLOW" or allow_all:
        return FAIL("Trafic Internet autorisé (règle par défaut ALLOW ou allow *)", ev,
                    ["À valider : légitime pour une application publique."])
    return PASS("Refus par défaut", ev)


@check("SRV-007", "serverless", "HTTPS imposé sur les handlers App Engine", "medium", ["CIS 4.10"],
       rationale="Sans secure: always, les requêtes HTTP en clair sont acceptées (vol de session, MITM).",
       remediation="Dans app.yaml : handlers: - url: /.* secure: always ; redéployer.")
def ae_https(c):
    if _ae(c) is None:
        return NA("Aucune application App Engine")
    svcs = c.get("appengine.services") or []
    ev, n = [], 0
    unread = [f"appengine.versions:{sv['id']}" for sv in svcs if c.st(f"appengine.versions:{sv['id']}") != "ok"]
    for sv in svcs:
        for v in c.opt(f"appengine.versions:{sv['id']}") or []:
            if v.get("servingStatus") != "SERVING" or v.get("env", "standard") == "flexible":
                continue
            n += 1
            bad = [h.get("urlRegex", "") for h in v.get("handlers", []) or []
                   if h.get("securityLevel") not in ("SECURE_ALWAYS",)]
            if bad:
                ev.append({"service": sv["id"], "version": v.get("id"), "handlers non forcés": ", ".join(bad)})
    if ev:
        return FAIL(f"{len(ev)}/{n} version(s) acceptant HTTP", ev,
                    [f"Versions illisibles pour {len(unread)} service(s)."] if unread else [])
    if unread:
        raise c.missing_from(unread)
    if not n:
        return NA("Aucune version standard en service")
    return PASS(f"HTTPS imposé sur les {n} version(s)")


# ===================================================================== Cloud Build
def _triggers(c):
    return c.get("cloudbuild.triggers") or []


def _trigger_texts(t):
    """[(emplacement, texte)] à analyser dans un trigger."""
    out = [(f"substitution {k}", f"{k}={v}") for k, v in (t.get("substitutions") or {}).items()]
    b = t.get("build") or {}
    for i, st in enumerate(b.get("steps", []) or []):
        out += [(f"étape {i} env", e) for e in st.get("env", []) or []]
        out.append((f"étape {i} args", " ".join(st.get("args", []) or [])))
        if st.get("script"):
            out.append((f"étape {i} script", st["script"]))
    return out


@check("CB-001", "cicd", "Pas de secrets en clair dans les déclencheurs Cloud Build", "high", ["CIS 1.18 (esprit)"],
       rationale="Substitutions et configurations inline sont lisibles par tout détenteur de cloudbuild.builds.get / "
                 "triggers.get et copiées dans chaque build.",
       remediation="Utiliser availableSecrets / secretEnv (Secret Manager) dans cloudbuild.yaml ; faire tourner les "
                   "secrets exposés.")
def cb_secrets(c):
    ts = _triggers(c)
    if not ts:
        return NA("Aucun déclencheur Cloud Build")
    ev = []
    for t in ts:
        for where, txt in _trigger_texts(t):
            k, _, v = txt.partition("=") if where.startswith("substitution") or "env" in where else ("", "", txt)
            hits = scan_kv(k, v) if k else scan_text(txt)
            for kind, val in hits:
                ev.append({"déclencheur": t.get("name") or t.get("id"), "emplacement": where, "type": kind,
                           "extrait": c.redact(val)})
    if ev:
        return FAIL(f"{len(ev)} secret(s) potentiel(s)", ev, ["Les fichiers cloudbuild.yaml des dépôts ne sont pas analysés."])
    return PASS(f"Aucun secret dans {len(ts)} déclencheur(s)", notes=["Les fichiers cloudbuild.yaml des dépôts ne sont pas analysés."])


@check("CB-002", "cicd", "Déclencheurs Cloud Build sans compte de service privilégié", "high",
       ["Cloud Build service account best practices"],
       rationale="Quiconque peut pousser du code sur la branche (ou ouvrir une PR) qui déclenche un build exécute du "
                 "code avec le SA du build : un SA privilégié en fait un chemin d'élévation.",
       remediation="Attribuer à chaque déclencheur un SA dédié minimal (serviceAccount du trigger).")
def cb_sa(c):
    ts = _triggers(c)
    if not ts:
        return NA("Aucun déclencheur Cloud Build")
    dflt = ((c.opt("cloudbuild.default_sa") or {}).get("serviceAccountEmail") or
            f"{c.number}@cloudbuild.gserviceaccount.com").split("/")[-1]
    ev = []
    for t in ts:
        sa = (t.get("serviceAccount") or "").split("/")[-1] or dflt
        priv = c.sa_privilege(sa)
        if priv:
            ev.append({"déclencheur": t.get("name") or t.get("id"), "déclenchement": trigger_event(t),
                       "compte de service": sa, "privilège": priv, "désactivé": "oui" if t.get("disabled") else "non"})
    ev, counted, med, n = profiles.sift(ev, lambda e: profiles.account_expectation(c, e["compte de service"]))
    cnt = profiles.counted_of(ev, med)
    ev = [profiles.with_function(c, e, "compte de service", verdict=profiles.account_verdict(c, e["compte de service"]))
          for e in ev]
    notes = profiles.relief_notes(n, [e["compte de service"] for e in med])
    if counted:
        return FAIL(f"{len(counted)}/{len(ts)} déclencheur(s) avec SA privilégié", ev, notes,
                    counted=[ev[i] for i in cnt])
    if med:
        return INFO(f"{len(med)}/{len(ts)} déclencheur(s) avec SA privilégié, privilèges probablement attendus pour sa "
                    "fonction (à confirmer)", ev, notes)
    if n:
        return PASS(f"{n}/{len(ts)} déclencheur(s) avec SA privilégié, aux privilèges attendus pour sa fonction "
                    "(Terraform, déploiement : voir PE-006 et PE-007)", notes=notes)
    return PASS(f"SA non privilégiés sur les {len(ts)} déclencheur(s)")


@check("CB-003", "cicd", "Builds sur pull request soumis à approbation", "medium", ["Poisoned pipeline execution"],
       rationale="Un déclencheur sur pull request sans contrôle des commentaires ni approbation exécute le code "
                 "d'un contributeur externe (fork) avec le SA du build.",
       remediation="Activer commentControl=COMMENTS_ENABLED_FOR_EXTERNAL_CONTRIBUTORS_ONLY et/ou "
                   "approvalConfig.approvalRequired sur les déclencheurs PR.")
def cb_pr(c):
    ts = [t for t in _triggers(c) if (t.get("github") or {}).get("pullRequest") or
          (t.get("repositoryEventConfig") or {}).get("pullRequest") or (t.get("bitbucketServerTriggerConfig") or {}).get("pullRequest")]
    if not ts:
        return NA("Aucun déclencheur sur pull request")
    ev = []
    for t in ts:
        pr = ((t.get("github") or {}).get("pullRequest") or (t.get("repositoryEventConfig") or {}).get("pullRequest")
              or (t.get("bitbucketServerTriggerConfig") or {}).get("pullRequest") or {})
        cc = pr.get("commentControl", "COMMENTS_DISABLED")
        appr = (t.get("approvalConfig") or {}).get("approvalRequired")
        if cc == "COMMENTS_DISABLED" and not appr:
            ev.append({"déclencheur": t.get("name") or t.get("id"), "branche": pr.get("branch", ""),
                       "commentControl": cc, "approbation": "non"})
    if ev:
        return FAIL(f"{len(ev)}/{len(ts)} déclencheur(s) PR exécutés sans contrôle", ev)
    return PASS(f"Contrôle des PR actif sur les {len(ts)} déclencheur(s)")


# ===================================================================== Artifact Registry
@check("AR-001", "cicd", "Aucun dépôt Artifact Registry public", "high", ["Bonne pratique Artifact Registry"],
       rationale="Un dépôt public expose images et paquets (code, secrets embarqués dans les couches, dépendances "
                 "internes réutilisables pour du dependency confusion).",
       remediation="gcloud artifacts repositories remove-iam-policy-binding <REPO> --location=<L> --member=allUsers "
                   "--role=roles/artifactregistry.reader")
def ar_public(c):
    repos = c.get("artifactregistry.repos") or []
    if not repos:
        return NA("Aucun dépôt")
    ok, notes = per_resource(c, repos, lambda r: f"artifactregistry.iam:{r['name']}", "Politique IAM")
    ev = [{"dépôt": r["name"].split("/repositories/")[-1], "emplacement": r["name"].split("/")[3],
           "format": r.get("format", ""), "rôle": role, "membre": m} for r, pol in ok for role, m in public_bindings(pol)]
    if ev:
        return FAIL(f"{len({e['dépôt'] for e in ev})} dépôt(s) public(s)", ev, notes)
    return PASS(f"Aucun dépôt public sur {len(repos)}", notes=notes)


@check("AR-002", "cicd", "Analyse de vulnérabilités des images activée", "low", ["Artifact Analysis"],
       rationale="Sans analyse automatique, les images déployées peuvent embarquer des CVE critiques sans détection.",
       remediation="gcloud services enable containerscanning.googleapis.com --project=<PROJET>")
def ar_scan(c):
    repos = [r for r in c.get("artifactregistry.repos") or [] if r.get("format") == "DOCKER"]
    if not repos:
        return NA("Aucun dépôt Docker")
    en = c.enabled_services()
    if en is None:
        c.get("serviceusage.enabled")
    api = "containerscanning.googleapis.com" in en
    ev = [{"dépôt": r["name"].split("/repositories/")[-1],
           "état": (r.get("vulnerabilityScanningConfig") or {}).get("enablementState", "inconnu")} for r in repos]
    off = [e for e in ev if e["état"] in ("SCANNING_DISABLED",) or (not api and e["état"] == "inconnu")]
    if not api or off:
        return FAIL(("API containerscanning non activée" if not api else f"{len(off)} dépôt(s) sans analyse"), ev)
    return PASS(f"Analyse active ({len(repos)} dépôt(s) Docker)", ev)


@check("AR-003", "cicd", "Container Registry (gcr.io) legacy", "info", ["Dépréciation Container Registry"],
       rationale="Container Registry est déprécié ; ses images sont stockées dans des buckets artifacts.* dont les "
                 "droits suivent l'IAM Cloud Storage.",
       remediation="Migrer vers Artifact Registry (gcloud artifacts docker upgrade migrate).")
def ar_gcr(c):
    en = c.enabled_services()
    if en is None:
        c.get("serviceusage.enabled")
    bk = [b["name"] for b in c.opt("storage.buckets") or [] if b["name"].endswith(f"artifacts.{c.p}.appspot.com")]
    if "containerregistry.googleapis.com" in en or bk:
        return INFO("Container Registry activé" + (f" (buckets : {', '.join(bk)})" if bk else ""))
    return INFO("Container Registry non utilisé")


# ===================================================================== Pub/Sub
@check("PS-001", "pubsub", "Aucun topic ni abonnement Pub/Sub public", "high", ["Bonne pratique Pub/Sub"],
       rationale="Un topic public permet à n'importe qui d'injecter des messages (déclenchement de traitements) ; un "
                 "abonnement public permet de lire le flux de données.",
       remediation="gcloud pubsub topics remove-iam-policy-binding <T> --member=allUsers --role=<rôle>")
def ps_public(c):
    items = [("topic", t) for t in c.get("pubsub.topics") or []] + \
            [("abonnement", s) for s in c.opt("pubsub.subscriptions") or []]
    if not items:
        return NA("Aucun topic ni abonnement")
    ok, notes = per_resource(c, items, lambda x: f"pubsub.iam:{x[1]['name']}", "Politique IAM")
    ev = [{"type": k, "ressource": last(x["name"]), "rôle": role, "membre": m}
          for (k, x), pol in ok for role, m in public_bindings(pol)]
    if ev:
        return FAIL(f"{len(ev)} liaison(s) publique(s)", ev, notes)
    return PASS(f"Aucun accès public ({len(items)} ressource(s))", notes=notes)


def _push_url(c, url):
    """URL push sans sa chaîne de requête (souvent ?token=… : un secret partagé), masquée comme un secret."""
    base, sep, query = str(url).partition("?")
    return f"{base}?{c.redact(query)}" if sep and not c.show_secrets else url


@check("PS-002", "pubsub", "Abonnements push authentifiés", "low", ["Bonne pratique Pub/Sub"],
       rationale="Sans jeton OIDC, l'endpoint push ne peut pas vérifier que les messages viennent de Pub/Sub "
                 "(injection de faux messages sur l'URL).",
       remediation="gcloud pubsub subscriptions update <S> --push-auth-service-account=<SA>")
def ps_push(c):
    subs = [s for s in c.get("pubsub.subscriptions") or [] if (s.get("pushConfig") or {}).get("pushEndpoint")]
    if not subs:
        return NA("Aucun abonnement push")
    ev = [{"abonnement": last(s["name"]), "endpoint": _push_url(c, s["pushConfig"]["pushEndpoint"])} for s in subs
          if not (s["pushConfig"].get("oidcToken"))]
    if ev:
        return FAIL(f"{len(ev)}/{len(subs)} abonnement(s) push sans OIDC", ev)
    return PASS(f"OIDC sur les {len(subs)} abonnement(s) push")


# ===================================================================== Dataproc / Workbench
def _dp(c):
    return c.get("dataproc.clusters") or []


@check("DP-001", "analytics", "Clusters Dataproc sans IP publique", "medium", ["Bonne pratique Dataproc"],
       rationale="Les nœuds Dataproc exposent de nombreux services (YARN, HDFS, Jupyter, Spark UI) historiquement "
                 "exploités pour de l'exécution de code non authentifiée.",
       remediation="Recréer le cluster avec --no-address (internalIpOnly) et Private Google Access.")
def dp_public(c):
    cl = _dp(c)
    if not cl:
        return NA("Aucun cluster Dataproc")
    ev = [{"cluster": x["clusterName"], "région": (x.get("labels") or {}).get("goog-dataproc-location", ""),
           "image": ((x.get("config") or {}).get("softwareConfig") or {}).get("imageVersion", "")}
          for x in cl if not _dp_internal_only(x)]
    if ev:
        return FAIL(f"{len(ev)}/{len(cl)} cluster(s) avec IP publique", ev)
    return PASS(f"IP internes uniquement sur les {len(cl)} cluster(s)")


def _dp_internal_only(x) -> bool:
    """internalIpOnly effectif : valeur explicite, sinon défaut de l'image (vrai à partir des images 2.2)."""
    cfg = x.get("config") or {}
    v = (cfg.get("gceClusterConfig") or {}).get("internalIpOnly")
    if v is not None:
        return bool(v)
    m = re.match(r"([0-9]+)\.([0-9]+)", str((cfg.get("softwareConfig") or {}).get("imageVersion") or ""))
    return bool(m) and (int(m.group(1)), int(m.group(2))) >= (2, 2)


@check("DP-002", "analytics", "Clusters Dataproc chiffrés par CMEK", "info", ["CIS 8.1"],
       rationale="CMEK donne au client la maîtrise du chiffrement des disques des clusters.",
       remediation="Recréer le cluster avec --gce-pd-kms-key=<KEY>")
def dp_cmek(c):
    cl = _dp(c)
    if not cl:
        return NA("Aucun cluster Dataproc")
    ev = [{"cluster": x["clusterName"]} for x in cl
          if not ((x.get("config") or {}).get("encryptionConfig") or {}).get("gcePdKmsKeyName")]
    from .more import CMEK_NOTE
    return INFO(f"{len(cl) - len(ev)}/{len(cl)} cluster(s) en CMEK", ev, [CMEK_NOTE])


@check("DP-003", "analytics", "Clusters Dataproc sans le compte de service par défaut", "medium", ["CIS 4.1 (esprit)"],
       rationale="Les nœuds Dataproc utilisent par défaut le SA Compute (souvent Editor).",
       remediation="Recréer le cluster avec --service-account=<SA dédié>")
def dp_sa(c):
    cl = _dp(c)
    if not cl:
        return NA("Aucun cluster Dataproc")
    ev = [{"cluster": x["clusterName"], "compte de service": ((x.get("config") or {}).get("gceClusterConfig") or {}).get("serviceAccount") or "défaut"}
          for x in cl if (((x.get("config") or {}).get("gceClusterConfig") or {}).get("serviceAccount") or c.default_ce_sa) == c.default_ce_sa]
    if ev:
        return FAIL(f"{len(ev)}/{len(cl)} cluster(s) avec le SA par défaut", ev)
    return PASS(f"SA dédiés sur les {len(cl)} cluster(s)")


def _nb(c):
    return c.get("notebooks.instances") or []


@check("NB-001", "analytics", "Instances Vertex AI Workbench sans IP publique", "medium", ["Bonne pratique Vertex AI"],
       rationale="Un notebook exposé (Jupyter) est un environnement d'exécution de code avec le SA de l'instance.",
       remediation="Recréer l'instance avec --disable-public-ip")
def nb_public(c):
    nb = _nb(c)
    if not nb:
        return NA("Aucune instance Workbench")
    ev = [{"instance": last(x["name"]), "état": x.get("state", "")} for x in nb
          if not (x.get("gceSetup") or {}).get("disablePublicIp")]
    if ev:
        return FAIL(f"{len(ev)}/{len(nb)} instance(s) avec IP publique", ev)
    return PASS(f"Aucune IP publique sur les {len(nb)} instance(s)")


@check("NB-002", "analytics", "Instances Workbench sans compte de service par défaut ni accès root", "medium",
       ["Bonne pratique Vertex AI"],
       rationale="Le SA par défaut et l'accès root donnent à tout utilisateur du notebook les droits du SA (souvent "
                 "Editor) et le contrôle de l'instance.",
       remediation="Recréer avec --service-account=<SA dédié> et --metadata=notebook-disable-root=true")
def nb_sa(c):
    nb = _nb(c)
    if not nb:
        return NA("Aucune instance Workbench")
    ev = []
    for x in nb:
        g = x.get("gceSetup") or {}
        sas = [s.get("email") for s in g.get("serviceAccounts", []) or []] or [c.default_ce_sa]
        root = str((g.get("metadata") or {}).get("notebook-disable-root", "false")).lower() != "true"
        if c.default_ce_sa in sas or root:
            ev.append({"instance": last(x["name"]), "compte de service": ", ".join(sas), "root": "oui" if root else "non"})
    if ev:
        return FAIL(f"{len(ev)}/{len(nb)} instance(s) concernée(s)", ev)
    return PASS(f"SA dédié et root désactivé sur les {len(nb)} instance(s)")
