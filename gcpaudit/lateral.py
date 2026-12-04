"""Mouvements latéraux entre projets audités dans une même session.

Arête = un compte de service du projet SOURCE détient des droits dans le projet CIBLE
(politique IAM du projet ou d'un SA de la cible). L'« exposition » du SA dans son projet
d'origine (VM à IP publique, fonction / service public, clés, déclencheurs de build,
droits d'impersonation) indique la facilité à le compromettre.
"""
from __future__ import annotations

import collections

from .model import PRIMITIVE, Missing, is_admin_role, public_bindings
from .privesc import techniques


def _resolve(by_num, h):
    if h and h.startswith("n°"):
        return by_num.get(h[2:], h)
    return h


def sa_exposure(c, email: str) -> list[str]:
    out = []
    for i in c.opt("compute.instances") or []:
        if any(s.get("email") == email for s in i.get("serviceAccounts", []) or []):
            pub = any(ac.get("natIP") for n in i.get("networkInterfaces", []) or [] for ac in n.get("accessConfigs", []) or [])
            out.append(f"VM {i['name']}{' (IP publique)' if pub else ''}")
    for f in c.opt("functions.list") or []:
        sc = f.get("serviceConfig") or {}
        if sc.get("serviceAccountEmail") == email:
            pub = public_bindings(c.opt(f"functions.iam:{f['name']}")) or public_bindings(c.opt(f"run.iam:{sc.get('service', '')}"))
            out.append(f"fonction {f['name'].rsplit('/', 1)[-1]}{' (publique)' if pub else ''}")
    for s in c.opt("run.services") or []:
        if (s.get("template") or {}).get("serviceAccount") == email:
            pub = public_bindings(c.opt(f"run.iam:{s['name']}"))
            out.append(f"Cloud Run {s['name'].rsplit('/', 1)[-1]}{' (public)' if pub else ''}")
    for cl in c.opt("gke.clusters") or []:
        for p in cl.get("nodePools", []) or []:
            if (p.get("config") or {}).get("serviceAccount") == email:
                out.append(f"nœuds GKE {cl['name']}/{p['name']}")
    for t in c.opt("cloudbuild.triggers") or []:
        if (t.get("serviceAccount") or "").endswith(email):
            out.append(f"déclencheur Cloud Build {t.get('name')}")
    keys = c.opt(f"iam.sa_keys:{email}")
    if keys and keys.get("keys"):
        out.append(f"{len(keys['keys'])} clé(s) JSON")
    pol = c.opt(f"iam.sa_iam:{email}") or {}
    imp = [m for b in pol.get("bindings", []) or [] if b.get("role") in (
        "roles/iam.serviceAccountTokenCreator", "roles/iam.serviceAccountUser", "roles/iam.serviceAccountKeyAdmin")
        for m in b.get("members", []) or []]
    if imp:
        out.append(f"impersonable par {', '.join(imp[:5])}{'…' if len(imp) > 5 else ''}")
    return out


def lateral(ctxs) -> list[dict]:
    by_id = {c.p: c for c in ctxs}
    by_num = {c.number: c.p for c in ctxs if c.number}
    edges = []
    for tgt in ctxs:
        try:
            binds = [b for b in tgt.bindings(inherited=False)]
        except Missing:
            continue
        foreign = collections.defaultdict(set)
        for b in binds:
            if tgt.is_foreign_sa(b["member"]):
                foreign[b["member"].split(":", 1)[1]].add(b["role"])
        for sa_t, r in tgt.sub("iam.sa_iam"):
            if r.get("status") != "ok":
                continue
            for b in (r.get("data") or {}).get("bindings", []) or []:
                for m in b.get("members", []) or []:
                    if tgt.is_foreign_sa(m):
                        priv = tgt.sa_privilege(sa_t)
                        foreign[m.split(":", 1)[1]].add(f"{b['role']} sur {sa_t}" + (f" [{priv}]" if priv else ""))
        for sa, roles in foreign.items():
            src = _resolve(by_num, tgt.home_project(sa))
            perms = set()
            for r in roles:
                perms |= tgt.role_perms(r.split(" sur ")[0]) or set()
            admin = any(r in PRIMITIVE or is_admin_role(r) for r in roles) or any(" [" in r for r in roles)
            tech = techniques(perms)
            level = "administration" if admin else ("élévation possible" if tech else "limité")
            if src in by_id:
                expo = sa_exposure(by_id[src], sa)
                expo_txt = "; ".join(expo) or "aucune ressource ni clé connue"
            else:
                expo, expo_txt = [], "projet source non audité"
            risk = ("élevé" if level != "limité" and expo else "moyen" if level != "limité" else "faible")
            edges.append({"risque": risk, "projet source": src or "?", "compte de service": sa,
                          "projet cible": tgt.p, "droits dans la cible": ", ".join(sorted(roles))[:300],
                          "niveau": level, "exposition du SA dans la source": expo_txt})
    order = {"élevé": 0, "moyen": 1, "faible": 2}
    return sorted(edges, key=lambda e: (order[e["risque"]], e["projet cible"], e["compte de service"]))
