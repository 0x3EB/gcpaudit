"""Sélection contextuelle des vulnérabilités (VLN) du rapport Word.

1. Les contrôles non conformes sont regroupés par thème (cause racine, voir themes.py).
2. Chaque thème reçoit un risque : le CVSS le plus élevé de ses contrôles (version choisie : 3.1 par défaut, 4.0,
   ou 3.0), environnemental lorsque le contexte en définit un (projet hors production, joignabilité effective,
   privilèges déjà détenus, exigences et surcharges de la fiche de mission), de base sinon ; à défaut de score, la
   sévérité de l'outil. C'est le risque affiché. Le score de classement part de ce risque, corrigé par le contexte
   collecté :
     * exposition Internet des ressources concernées (pare-feu effectif, services et ressources publics) ;
     * chaînage : ressource liée à un compte de service privilégié, à un chemin d'élévation de privilèges ou à un
       mouvement latéral vers un autre projet audité ;
     * environnement : production (+) ; hors production (-) pour un risque issu de la sévérité seulement (le score
       CVSS environnemental en tient déjà compte) ;
     * données hébergées (bases, buckets, datasets, secrets) pour les thèmes portant sur les données, et ampleur
       (ressources et projets touchés) ; un périmètre VPC Service Controls atténue les thèmes de données.
   Le score de classement sert seulement à l'ordre, à la sélection et à la priorité.
3. Les thèmes au-dessus du seuil deviennent des VLN ; les autres sont des VLN informatives. Une limite max_vln
   (0 = aucune) relègue les suivants en informatif, mais leur risque reste affiché (capped).
Tout est déterministe et explicable (facteurs conservés pour la section « Contexte » et --explain).
"""
from __future__ import annotations

import math

from . import cvss as C
from .cvss_map import (ENV_KEYS, NONPROD_TOKENS, PROD_TOKENS, assess, classify_env, detect_env,  # noqa: F401
                       mission_requirements, overrides_for, requirements, trusted_for)
from .i18n import Tr
from .model import SEV_ORDER
from .themes import THEME_BY_ID, THEME_OF, THEMES

SEV_BASE = {"critical": 9.0, "high": 7.0, "medium": 5.0, "low": 3.0, "info": 1.0}
# versions CVSS du rapport Word : 3.0 reprend les métriques et les équations de base de 3.1 (seuls le libellé et le
# préfixe du vecteur changent)
CVSS_VERSIONS = ("3.0", "3.1", "4.0")
DEFAULT_CVSS = "3.1"
DEFAULT_THRESHOLD = 5.0
DEFAULT_MAX_VLN = 0  # aucune limite : un thème au-dessus du seuil est toujours retenu

# colonnes de preuve qui nomment une ressource ou une identité
RES_KEYS = ("instance", "bucket", "cluster", "service", "fonction", "dataset", "dépôt", "image", "compte de service",
            "principal", "membre", "SA cible", "MIG", "backend", "abonnement", "table", "disque", "topic", "secret")
NO_IP = ("", "non", "—", "-", "?", "None")


DATA_STORES = (("sql.instances", "instance Cloud SQL", "instances Cloud SQL"), ("storage.buckets", "bucket", "buckets"),
               ("bigquery.datasets", "dataset BigQuery", "datasets BigQuery"),
               ("secretmanager.secrets", "secret", "secrets"))


def norm(v) -> str:
    s = str(v or "").strip()
    if ":" in s and s.split(":", 1)[0] in ("serviceAccount", "user", "group", "principal", "principalSet", "domain"):
        s = s.split(":", 1)[1]
    return s.lower()


def res_names(row) -> list[str]:
    return [norm(row[k]) for k in RES_KEYS if k in row and norm(row[k])]


PROD_VALUES = ("prod", "production", "prd", "live")
NONPROD_VALUES = ("nonprod", "non-prod", "non prod", "non-production", "non production", "hors-prod", "hors prod",
                  "horsprod", "hors-production", "hors production", "preprod", "pre-prod", "préprod", "pré-prod",
                  "preproduction", "pre-production", "préproduction", "pré-production")


def env_value(v):
    """Environnement indiqué dans la fiche de mission : prod / nonprod (synonymes et jetons usuels : dev, test,
    recette...), None si non reconnu."""
    f = str(v).strip().lower()
    if f in PROD_VALUES:
        return "prod"
    if f in NONPROD_VALUES:
        return "nonprod"
    return classify_env(f)


def project_env(ctx, mission) -> tuple[str, str]:
    """(prod | nonprod | unknown, source) : mission.json, puis labels du projet, puis ID et nom du projet."""
    forced = (mission.get("environments") or {}).get(ctx.p)
    if forced:
        e = env_value(forced)
        return (e, "mission") if e else ("unknown", f"mission (valeur « {forced} » non reconnue)")
    proj = ctx.opt("crm.project")
    return detect_env(ctx.p, ctx.meta.get("project_name") or "", proj.get("labels") if isinstance(proj, dict) else None)


def contextualize(entries, mission) -> None:
    """Recalcule le score environnemental de chaque non-conformité scorée selon la fiche de mission : environnement
    forcé (« environments »), exigences de sécurité (« security_requirements », par projet ou « * »), surcharges
    justifiées (« cvss_overrides ») et identités de confiance (« trusted_identities »). Sans ces clés, le résultat
    est celui de l'analyse."""
    mission = mission or {}
    ov = mission.get("cvss_overrides") or []
    for e in entries:
        ctx = e["ctx"]
        env, src = project_env(ctx, mission)
        req = mission_requirements(mission, ctx.p) or requirements(env, "fiche de mission" if src == "mission" else src)
        for r in e["results"]:
            if r["status"] == "FAIL" and (r.get("cvss") or {}).get("applicable"):
                # surcharges et identités de confiance : par ligne, pour un contrôle noté ligne par ligne
                r["cvss"] = assess(r["id"], r, req, lambda x, r=r, p=ctx.p: (overrides_for(ov, p, r["id"], x)
                                                                             + trusted_for(mission, r["id"], x)))


def _add(d, name, src):
    if name:
        d.setdefault(name, set()).add(src)


def project_signals(entry, edges):
    """Ressources exposées et ressources liées à un chemin de privilèges d'un projet : {nom: {contrôles sources}}."""
    ctx, res = entry["ctx"], {r["id"]: r for r in entry["results"]}
    exposed, chain = {}, {}
    net = res.get("NET-011")
    if net:
        for row in net["evidence"]:
            if str(row.get("ports ouverts depuis Internet") or "").strip() not in NO_IP:
                _add(exposed, norm(row.get("instance")), "NET-011")
    for r in entry["results"]:
        if r["status"] != "FAIL":
            continue
        t = THEME_BY_ID[THEME_OF[r["id"]]]
        for row in r["evidence"]:
            if t.exposure:
                for n in res_names(row):
                    if not n.endswith(".gserviceaccount.com"):
                        _add(exposed, n, r["id"])
            if net is None and str(row.get("IP publique") or "").strip() not in NO_IP:
                _add(exposed, norm(row.get("instance")), r["id"])
    for cid, keys in (("PE-003", ("instance", "compte de service")), ("PE-001", ("principal",)),
                      ("PE-002", ("SA cible", "principal")), ("PE-005", ("compte de service", "principal")),
                      ("PE-006", ("compte",)), ("PE-007", ("compte",)),
                      ("IAM-006", ("compte de service",)),
                      ("IAM-009", ("compte de service",))):
        r = res.get(cid)
        if r and r["status"] == "FAIL":
            for row in r["evidence"]:
                for k in keys:
                    _add(chain, norm(row.get(k)), cid)
    lat = [e for e in edges if e["projet source"] == ctx.p and e["niveau"] != "limité"]
    for e in lat:
        _add(chain, norm(e["compte de service"]), "lateral")
    stores = []
    for key, one, many in DATA_STORES:
        n = len(ctx.opt(key) or [])
        if n:
            stores.append((n, (one, many)))
    vpcsc = (res.get("GOV-010") or {}).get("status") == "PASS"
    return {"exposed": exposed, "chain": chain, "lateral": lat, "stores": stores, "vpcsc": vpcsc}


def cvss_label(version=DEFAULT_CVSS, env=False) -> str:
    """Nom du score dans le rapport ; CVSS-B / CVSS-BE : nomenclature FIRST d'un score 4.0 de base seul, ou avec
    métriques environnementales."""
    if version == "4.0":
        return "CVSS 4.0 (CVSS-BE)" if env else "CVSS 4.0 (CVSS-B)"
    return f"CVSS {version}"


def cvss_of(r, version=DEFAULT_CVSS, base=False):
    """Score CVSS du constat dans la version demandée : environnemental s'il existe (risque affiché), de base sinon
    ou si base=True ; None s'il n'est pas scoré. En 3.0, le score environnemental est recalculé avec les équations
    de la version 3.0 (elles diffèrent de 3.1 quand la portée est modifiée)."""
    c = r.get("cvss") or {}
    if not c.get("applicable"):
        return None
    env = c.get("env") if not base else None
    v = (env or c).get("v4.0" if version == "4.0" else "v3.1")
    if not v:
        return None
    if version == "3.0" and v["vector"].startswith("CVSS:3.1/"):
        v = {**v, "vector": "CVSS:3.0/" + v["vector"][len("CVSS:3.1/"):]}
        if env:
            s = C.score30_env(C.parse(v["vector"]))
            v = {**v, "score": s, "rating": C.rating(s)}
    return v


# colonne de criticité des lignes d'un contrôle noté ligne par ligne (tableaux du rapport Word, classeur annexe)
CRIT_COL = "criticité"
NOT_COUNTED = "non comptée"


def row_score(x, version=DEFAULT_CVSS):
    """Score affiché d'une ligne (élément de cvss["rows"]) dans la version demandée ; None pour une ligne non comptée.
    En 3.0, un score environnemental est recalculé avec les équations de la version 3.0."""
    if x is None:
        return None
    v = x["v4.0" if version == "4.0" else "v3.1"]
    if version == "3.0":
        m = C.parse("CVSS:3.0/" + v["vector"][len("CVSS:3.1/"):])
        if C.has_env(m, "3.1"):
            return C.score30_env(m)
    return float(v["score"])


def crit_of(label) -> float:
    """Valeur de tri d'une criticité de ligne (« 7.5 (Élevée) ») : son score ; -1 pour une ligne non comptée ou un
    contrôle noté globalement (pas de criticité)."""
    if not label or label == NOT_COUNTED:
        return -1.0
    return float(label.split(" ", 1)[0])


def with_criticality(r, version=DEFAULT_CVSS):
    """Résultat dont chaque ligne de preuve porte sa criticité en première colonne (« 7.5 (Élevée) », « non
    comptée »), lignes de la plus grave à la moins grave, non comptées en dernier : contrôle noté ligne par ligne
    (cvss["rows"]) ; sinon le résultat tel quel."""
    rows = (r.get("cvss") or {}).get("rows")
    if not rows:
        return r
    out = []
    for row, x in zip(r.get("evidence") or [], rows):
        if not isinstance(row, dict):
            out.append((None, row))
            continue
        s = row_score(x, version)
        label = NOT_COUNTED if s is None else f"{s:.1f} ({C.RATING_LABEL[C.rating(s)]})"
        out.append((s, {CRIT_COL: label, **row}))
    out.sort(key=lambda t: (t[0] is None, -(t[0] or 0.0)))
    return {**r, "evidence": [row for _, row in out]}


def base_of(r, cvss=DEFAULT_CVSS) -> float:
    """Risque d'un constat (score affiché) : CVSS environnemental ou de base, sinon sévérité de l'outil."""
    v = cvss_of(r, cvss)
    return float(v["score"]) if v else SEV_BASE[r["severity"]]


def display_risk(r, cvss=DEFAULT_CVSS) -> dict:
    """Risque affiché : CVSS de la version choisie (environnemental s'il existe, avec le score de base et les facteurs
    de contexte), sinon sévérité de l'outil."""
    v = cvss_of(r, cvss)
    if v:
        b = cvss_of(r, cvss, base=True)
        env = (r.get("cvss") or {}).get("env")
        return {"rating": v["rating"], "score": float(v["score"]), "vector": v["vector"], "source": "cvss",
                "env": bool(env), "base_score": float(b["score"]), "base_vector": b["vector"],
                "factors": list(env["factors"]) if env else []}
    return {"rating": r["severity"], "score": None, "vector": "", "source": "severity", "env": False,
            "base_score": None, "base_vector": "", "factors": []}


def plural(n, one, many) -> str:
    return f"{n} {one if n <= 1 else many}"


def _short(names, n=4) -> str:
    names = sorted(names)
    return ", ".join(names[:n]) + (f" (+{len(names) - n})" if len(names) > n else "")


def build(entries, mission=None, edges=(), threshold=DEFAULT_THRESHOLD, max_vln=DEFAULT_MAX_VLN, tr=None,
          cvss=DEFAULT_CVSS):
    """entries : [{"ctx", "results"}] (un par projet). Retourne la liste ordonnée des VLN (dict). tr : langue des
    titres et des phrases de contexte (français par défaut) ; cvss : version du score (classement, risque). Les
    blocs « cvss » des résultats sont recalculés selon la fiche de mission (contextualize)."""
    mission = mission or {}
    tr = tr or Tr("fr")
    contextualize(entries, mission)  # score environnemental selon la fiche de mission (risque affiché)
    excl = set(mission.get("exclude_checks") or [])
    over = mission.get("themes") or {}
    envs = {e["ctx"].p: project_env(e["ctx"], mission) for e in entries}
    sig = {e["ctx"].p: project_signals(e, edges) for e in entries}
    vlns = []
    for t in THEMES:
        items = [(e["ctx"].p, r) for e in entries for r in e["results"]
                 if r["status"] == "FAIL" and THEME_OF.get(r["id"]) == t.id and r["id"] not in excl]
        if not items:
            continue
        o = over.get(t.id) or {}
        if o.get("decision") == "exclude":
            continue
        by_check = {}
        for p, r in items:
            by_check.setdefault(r["id"], []).append((p, r))
        checks = sorted(by_check.values(), key=lambda lst: (-max(base_of(r, cvss) for _, r in lst),
                                                            min(SEV_ORDER[r["severity"]] for _, r in lst), lst[0][1]["id"]))
        rep = max(items, key=lambda x: (base_of(x[1], cvss), -SEV_ORDER[x[1]["severity"]]))[1]
        base = base_of(rep, cvss)
        projects = sorted({p for p, _ in items})
        factors = []
        failed = [c[0][1]["id"] for c in checks]

        def hits(kind):
            out = set()
            for p, r in items:
                d = sig[p][kind]
                for row in r["evidence"]:
                    for n in res_names(row) + ([norm(row.get("instance"))] if row.get("instance") else []):
                        if n in d and d[n] - set(t.checks):
                            out.add(n)
            return out

        if "exposure" in t.amplify:
            ex = hits("exposed")
            if ex:
                factors.append(("exposition", 1.0, tr("Certaines ressources concernées sont **joignables depuis "
                                                      "Internet** ({names}).", names=_short(ex))))
        if "chain" in t.amplify:
            ch = hits("chain")
            if ch:
                factors.append(("chaînage", 1.0, tr("Certaines ressources concernées sont liées à un **compte de "
                                                    "service privilégié ou à un chemin d'élévation de privilèges** "
                                                    "({names}).", names=_short(ch))))
        names = set()
        for p, r in items:
            for row in r["evidence"]:
                names.update(res_names(row))
        lat = [e for p in projects for e in sig[p]["lateral"] if norm(e["compte de service"]) in names]
        if lat:
            txt = tr(" ; ").join(tr("{sa}, du projet {src}, dispose de droits de niveau « {level} » dans {dst}",
                                    sa=e["compte de service"], src=e["projet source"], level=tr(e["niveau"]),
                                    dst=e["projet cible"]) for e in lat[:3])
            factors.append(("latéral", 0.5 if any(f[0] == "chaînage" for f in factors) else 1.0,
                            tr("Un **mouvement latéral vers un autre projet audité** serait possible ({txt}).",
                               txt=txt)))
        pe = [envs[p][0] for p in projects]
        prod = [p for p in projects if envs[p][0] == "prod"]
        if prod:
            factors.append(("environnement", 0.5, tr("Les projets concernés comprennent des **environnements de "
                                                     "production** ({names}).", names=_short(prod))))
        elif pe and all(x == "nonprod" for x in pe):
            if display_risk(rep, cvss)["source"] == "cvss":
                factors.append(("environnement", 0.0, tr("Les projets concernés sont **hors production** ({names}) : "
                                                         "le score CVSS environnemental en tient compte.",
                                                         names=_short(projects))))
            else:
                factors.append(("environnement", -1.0, tr("Les projets concernés sont **hors production** ({names}), "
                                                          "ce qui limite l'impact.", names=_short(projects))))
        if t.data:
            tot = {}
            for p in projects:
                for n, lab in sig[p]["stores"]:
                    tot[lab] = tot.get(lab, 0) + n
            if tot:
                factors.append(("données", 0.5, tr("Les projets concernés **hébergent des données** ({stores}).",
                                                   stores=", ".join(tr.plural(n, *lab) for lab, n in tot.items()))))
            if projects and all(sig[p]["vpcsc"] for p in projects):
                factors.append(("VPC-SC", -0.5, tr("Les projets concernés sont inclus dans un **périmètre VPC Service "
                                                   "Controls**, qui limite l'exfiltration de données.")))
        n_res = sum(max(1, len(r["evidence"])) for _, r in items)
        breadth = round(min(0.75, 0.15 * math.log2(1 + n_res)) + (0.25 if len(projects) > 1 else 0.0), 2)
        factors.append(("ampleur", breadth, tr("Le constat porte sur **{items}** dans {projects}.",
                                               items=tr.plural(n_res, "élément", "éléments"),
                                               projects=tr.plural(len(projects), "projet", "projets"))))
        # ressources exposées ou liées à un chemin de privilèges : mises en tête des tableaux de preuves
        hot = {n for p, r in items for row in r["evidence"] for n in res_names(row)
               if n in sig[p]["exposed"] or n in sig[p]["chain"]}
        score = round(max(0.0, base + sum(f[1] for f in factors)), 1)  # classement seulement : pas de plafond
        vlns.append({"theme": t, "title": o.get("title") or tr.theme_title(t, failed),
                     "rec_title": o.get("rec") or tr.theme(t)["rec"],
                     "checks": checks, "failed": failed, "hot": hot, "capped": False, "projects": projects,
                     "n_items": n_res, "rep": rep, "risk": display_risk(rep, cvss), "base": base,
                     "factors": factors, "score": score, "forced": o.get("decision"),
                     "effort": tuple(o.get("effort") or t.effort), "priority": o.get("priority"),
                     "only_info": all(r["severity"] == "info" for _, r in items)})
    order = {t.id: i for i, t in enumerate(THEMES)}
    vlns.sort(key=lambda v: (-v["score"], -v["base"], order[v["theme"].id]))
    n = 0
    for v in vlns:
        if v["forced"] in ("vln", "info"):
            v["decision"] = v["forced"]
        elif v["score"] >= threshold and not v["only_info"]:
            v["decision"] = "vln" if not max_vln or n < max_vln else "info"
            v["capped"] = v["decision"] == "info"
        else:
            v["decision"] = "info"
        n += v["decision"] == "vln"
    vlns.sort(key=lambda v: (v["decision"] != "vln", -v["score"], -v["base"], order[v["theme"].id]))
    rec = 0
    for i, v in enumerate(vlns, 1):
        v["ref"] = f"VLN{i:02d}"
        if v["decision"] == "vln":
            rec += 1
            v["rec_ref"] = f"REC{rec:02d}"
            v["priority"] = v["priority"] or ("+++" if v["score"] >= 8 else "++" if v["score"] >= 6.5 else "+")
        else:
            v["rec_ref"] = None
    return vlns, envs


UNEVALUATED_MAX = 0.25  # au-delà, un niveau favorable (Correct, Satisfaisant) n'est pas démontré


AMPLIFIERS = ("exposition", "chaînage", "latéral")


def risk_score(v) -> float:
    """Risque affiché d'une VLN, en nombre : score CVSS, sinon valeur de la sévérité de l'outil."""
    r = v["risk"]
    return float(r["score"]) if r["score"] is not None else SEV_BASE.get(r["rating"], 0.0)


def nonprod_only(v, envs) -> bool:
    """Vrai si tous les projets concernés par la VLN sont hors production."""
    ps = v.get("projects") or []
    return bool(ps) and all((envs.get(p) or ("unknown", ""))[0] == "nonprod" for p in ps)


def aggravated(v) -> bool:
    return any(f[0] in AMPLIFIERS for f in v["factors"])


def level_basis(vlns, envs=None):
    """(règle, VLN déterminantes) du niveau global d'après le risque affiché des VLN retenues, pondéré par le
    contexte :
      critical        une vulnérabilité critique (≥ 9.0)                                       -> Insuffisant
      high_context    une vulnérabilité élevée (≥ 7.0) aggravée par l'exposition, le chaînage ou un mouvement
                      latéral, sur au moins un projet de production ou d'environnement non déterminé -> Insuffisant
      high            une vulnérabilité élevée (non aggravée, ou ne concernant que des projets hors production)
                                                                                               -> Faible
      medium_context  au moins trois vulnérabilités moyennes (≥ 4.0) aggravées par le contexte  -> Faible
      medium          d'autres vulnérabilités retenues                                         -> Correct
      none            aucune vulnérabilité retenue                                             -> Satisfaisant"""
    envs = envs or {}
    kept = [v for v in vlns if v["decision"] == "vln"]
    crit = [v for v in kept if risk_score(v) >= 9.0]
    if crit:
        return "critical", crit
    hctx = [v for v in kept if risk_score(v) >= 7.0 and aggravated(v) and not nonprod_only(v, envs)]
    if hctx:
        return "high_context", hctx
    high = [v for v in kept if risk_score(v) >= 7.0]
    if high:
        return "high", high
    mctx = [v for v in kept if risk_score(v) >= 4.0 and aggravated(v)]
    if len(mctx) >= 3:
        return "medium_context", mctx
    return ("medium", kept) if kept else ("none", [])


LEVEL_OF = {"critical": "Insuffisant", "high_context": "Insuffisant", "high": "Faible", "medium_context": "Faible",
            "medium": "Correct", "none": "Satisfaisant"}


def global_level(vlns, mission=None, unevaluated=0.0, envs=None) -> str:
    """Satisfaisant / Correct / Faible / Insuffisant d'après le risque affiché des VLN retenues, pondéré par le
    contexte (voir level_basis).

    unevaluated : part des points de contrôle (projet × contrôle) non évalués faute de données. Un constat négatif
    reste établi quelle que soit la couverture ; un niveau favorable exige une couverture suffisante, sinon le niveau
    est « Non déterminé »."""
    forced = (mission or {}).get("global_level")
    if forced:
        return forced
    level = LEVEL_OF[level_basis(vlns, envs)[0]]
    if level in ("Correct", "Satisfaisant") and unevaluated > UNEVALUATED_MAX:
        return "Non déterminé"
    return level
