"""Sélection contextuelle des vulnérabilités (VLN) du rapport Word.

1. Les contrôles non conformes sont regroupés par thème (cause racine, voir themes.py).
2. Chaque thème reçoit un score de classement : base = CVSS le plus élevé de ses contrôles (version choisie : 3.1
   par défaut, 4.0, ou 3.0 ; à défaut la sévérité de l'outil), corrigée par le contexte collecté :
     * exposition Internet des ressources concernées (pare-feu effectif, services et ressources publics) ;
     * chaînage : ressource liée à un compte de service privilégié, à un chemin d'élévation de privilèges ou à un
       mouvement latéral vers un autre projet audité ;
     * environnement : production (+), hors production (-) ;
     * données hébergées (bases, buckets, datasets, secrets) pour les thèmes portant sur les données, et ampleur
       (ressources et projets touchés) ; un périmètre VPC Service Controls atténue les thèmes de données.
   Le score sert seulement au classement et à la sélection : le risque affiché reste le CVSS de base de la version
   choisie (à défaut la sévérité de l'outil).
3. Les thèmes au-dessus du seuil deviennent des VLN ; les autres sont des VLN informatives. Une limite max_vln
   (0 = aucune) relègue les suivants en informatif, mais leur risque reste affiché (capped).
Tout est déterministe et explicable (facteurs conservés pour la section « Contexte » et --explain).
"""
from __future__ import annotations

import math
import re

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

ENV_KEYS = ("env", "environment", "environnement", "stage", "tier", "lifecycle", "type", "usage")
PROD_TOKENS = {"prod", "prd", "production", "live", "prod1", "prod2"}
NONPROD_TOKENS = {"dev", "develop", "development", "test", "tests", "testing", "qa", "uat", "staging", "stage",
                  "sandbox", "sbx", "poc", "demo", "tmp", "temp", "rec", "recette", "preprod", "pprod", "int",
                  "integration", "hml", "homol", "homologation", "lab", "nonprod", "np", "qualif", "qualification"}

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


def _tokens(s: str) -> list[str]:
    s = re.sub(r"pre[-_.]prod", "preprod", (s or "").lower())
    return [t for t in re.split(r"[-_.\s/]+", s) if t]


def classify_env(value: str):
    toks = _tokens(value)
    if any(t in PROD_TOKENS for t in toks):
        return "prod"
    if any(t in NONPROD_TOKENS for t in toks):
        return "nonprod"
    return None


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
    labels = (ctx.opt("crm.project") or {}).get("labels") or {}
    for k, v in labels.items():
        if k.lower() in ENV_KEYS:
            e = classify_env(str(v))
            if e:
                return e, f"label {k}={v}"
    for src in (ctx.p, ctx.meta.get("project_name") or ""):
        e = classify_env(src)
        if e:
            return e, "nom du projet"
    return "unknown", ""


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
                      ("PE-002", ("SA cible", "principal")), ("IAM-006", ("compte de service",)),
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


def cvss_label(version=DEFAULT_CVSS) -> str:
    """Nom du score dans le rapport ; CVSS-B : nomenclature FIRST d'un score 4.0 de base seul."""
    return "CVSS 4.0 (CVSS-B)" if version == "4.0" else f"CVSS {version}"


def cvss_of(r, version=DEFAULT_CVSS):
    """Score CVSS de base du constat dans la version demandée, None s'il n'est pas scoré."""
    c = r.get("cvss") or {}
    v = c.get("v4.0" if version == "4.0" else "v3.1") if c.get("applicable") else None
    if not v:
        return None
    if version == "3.0" and v["vector"].startswith("CVSS:3.1/"):
        v = {**v, "vector": "CVSS:3.0/" + v["vector"][len("CVSS:3.1/"):]}
    return v


def base_of(r, cvss=DEFAULT_CVSS) -> float:
    v = cvss_of(r, cvss)
    return float(v["score"]) if v else SEV_BASE[r["severity"]]


def display_risk(r, cvss=DEFAULT_CVSS) -> dict:
    """Risque affiché : CVSS de base de la version choisie s'il existe, sinon sévérité de l'outil."""
    v = cvss_of(r, cvss)
    if v:
        return {"rating": v["rating"], "score": float(v["score"]), "vector": v["vector"], "source": "cvss"}
    return {"rating": r["severity"], "score": None, "vector": "", "source": "severity"}


def plural(n, one, many) -> str:
    return f"{n} {one if n <= 1 else many}"


def _short(names, n=4) -> str:
    names = sorted(names)
    return ", ".join(names[:n]) + (f" (+{len(names) - n})" if len(names) > n else "")


def build(entries, mission=None, edges=(), threshold=DEFAULT_THRESHOLD, max_vln=DEFAULT_MAX_VLN, tr=None,
          cvss=DEFAULT_CVSS):
    """entries : [{"ctx", "results"}] (un par projet). Retourne la liste ordonnée des VLN (dict). tr : langue des
    titres et des phrases de contexte (français par défaut) ; cvss : version du score de base (classement, risque)."""
    mission = mission or {}
    tr = tr or Tr("fr")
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
            factors.append(("environnement", -1.0, tr("Les projets concernés sont **hors production** ({names}), ce "
                                                      "qui limite l'impact.", names=_short(projects))))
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


def global_level(vlns, mission=None, unevaluated=0.0) -> str:
    """Satisfaisant / Correct / Faible / Insuffisant d'après le score de classement des VLN retenues.

    unevaluated : part des points de contrôle (projet × contrôle) non évalués faute de données. Un constat négatif
    reste établi quelle que soit la couverture ; un niveau favorable exige une couverture suffisante, sinon le niveau
    est « Non déterminé »."""
    forced = (mission or {}).get("global_level")
    if forced:
        return forced
    top = max((v["score"] for v in vlns if v["decision"] == "vln"), default=0.0)
    if top >= 10:
        return "Insuffisant"
    if top >= 7.5:
        return "Faible"
    if unevaluated > UNEVALUATED_MAX:
        return "Non déterminé"
    return "Correct" if top > 0 else "Satisfaisant"
