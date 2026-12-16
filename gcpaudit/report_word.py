"""Rapport Word (sous-commande report) : styles, page de garde et pieds de page du modèle, contenu produit à partir
des collectes (sélection contextuelle des vulnérabilités : vln.py, thèmes : themes.py).

Règles de rédaction : l'outil n'est jamais nommé dans le rapport ; un point de contrôle non évalué ne produit aucun
constat ; chaque domaine audité figure dans les observations, avec ce qui est bien fait ; ton factuel, scénarios
d'attaque au conditionnel.
"""
from __future__ import annotations

import datetime as dt
import json
import os
import re

from . import constats, docx, plain, profiles, vln
from .cvss_map import (TRUSTED_CHECKS, check_overrides, check_trusted, mission_requirements, overrides_for,
                       scored_parts, trusted_match)
from .docx import ACCENT, Doc, Template
from .i18n import Tr
from .model import SECTION_NAME, SECTIONS
from .report import COV_LABEL, partial_calls
from .themes import PASS_TITLES, STRENGTHS, THEME_BY_ID

RISK_LABEL = {"critical": "Critique", "high": "Élevé", "medium": "Moyen", "low": "Faible", "info": "Info", "none": "Aucun"}
RISK_FILL = {"critical": ("000000", "FFFFFF"), "high": ("FF0000", "FFFFFF"), "medium": ("FFC000", "000000"),
             "low": ("92D050", "000000"), "info": ("BFBFBF", "000000"), "none": ("BFBFBF", "000000")}
PRIO_COLOR = {"+++": "FF0000", "++": "FFC000", "+": "451DC7"}
EFFORT = {1: "¢££", 2: "¢¢£", 3: "¢¢¢"}
LEVEL_COLOR = {"Satisfaisant": "04F06A", "Correct": "92D050", "Faible": "FFC000", "Insuffisant": "FF2A49",
               "Non déterminé": "D9D9D9"}
STATUS = {"ok": ("Satisfaisant", "CAFEE0"), "partial": ("Partiellement satisfaisant", "FFF2CC"),
          "ko": ("Non satisfaisant", "FFC7CE"), "obs": ("Observations", "DDEBF7"),
          "pe": ("Évaluation partielle", "EDEDED"), "ne": ("Non évalué", "D9D9D9"),
          "na": ("Non applicable", "E7E6E6")}
SECTION_ORDER = {sid: i for i, (sid, _) in enumerate(SECTIONS)}
ENV_LABEL = {"prod": "Production", "nonprod": "Hors production", "unknown": "Non déterminé"}
MONTHS = ("janvier", "février", "mars", "avril", "mai", "juin", "juillet", "août", "septembre", "octobre",
          "novembre", "décembre")
# lignes montrées par tableau de constats (--max-rows ; 0 : toutes), les plus graves d'abord ; au-delà, classeur annexe
MAX_ROWS = 10
# colonnes d'un tableau de constats du rapport Word (qui, quoi, où, jugement) ; les autres : classeur annexe
WORD_COLS = 4
# fond de la ligne qui nomme les projets des lignes suivantes d'un tableau de constats
PROJECTS_FILL = "F2F2F2"
# taille du texte des tableaux de constats (demi-points)
TABLE_SZ = 18
# dispositions du support de restitution intermédiaire nommées par la fiche de mission (deck_layouts, report --pptx)
DECK_ROLES = ("cover", "agenda", "divider", "context", "content", "contacts", "end")
# classeurs annexes (export.py) : « <rapport>-VLN03.xlsx » à côté du rapport Word, nommés d'après lui
ANNEX_PREFIX = "rapport-audit-gcp"

MISSION_SKELETON = {
    "client": "", "scope": "", "auditor_company": "", "title": "", "report_date": "", "start": "", "end": "",
    "version": "1.0", "authors": [{"name": "", "role": "", "email": ""}],
    "versions": [], "distribution": [{"company": "", "name": "", "purpose": "Diffusion"}],
    "context": [], "workstation": "", "source_ip": "", "identity": "", "limits": [],
    "environments": {}, "security_requirements": {}, "trusted_identities": {}, "identity_profiles": {},
    "cvss_overrides": [],
    "exclude_checks": [], "themes": {},
    "global_level": "", "cover": {}, "cover_images": {},
}


def fr_date(d) -> str:
    if isinstance(d, str):
        try:
            d = dt.date.fromisoformat(d[:10])
        except ValueError:
            return d
    return f"{'1er' if d.day == 1 else d.day} {MONTHS[d.month - 1]} {d.year}"


def annex_prefix(path) -> str:
    """Préfixe des classeurs annexes : nom du rapport Word, sans dossier ni extension .docx."""
    name = os.path.basename(path)
    return name[:-5] if name.lower().endswith(".docx") else name


def txt(r, k) -> str:
    """Valeur textuelle d'un champ de la fiche de mission (null -> vide)."""
    v = r.get(k)
    return "" if v is None else str(v)


def plural(n, one, many) -> str:
    return f"{n} {one if n <= 1 else many}"


def lcfirst(s: str) -> str:
    return s[:1].lower() + s[1:] if s and not s[:2].isupper() else s


def ucfirst(s: str) -> str:
    return s[:1].upper() + s[1:]


def text_width(sect: str, default=9000) -> int:
    w = re.search(r'<w:pgSz w:w="(\d+)"', sect or "")
    m = re.search(r'<w:pgMar [^>]*w:right="(\d+)"[^>]*w:left="(\d+)"', sect or "")
    if not w or not m:
        return default
    return int(w.group(1)) - int(m.group(1)) - int(m.group(2))


def cut(v, n=240) -> str:
    s = "" if v is None else str(v)
    return s if len(s) <= n else s[:n - 1].rstrip() + "…"


def col_widths(total, cols, rows, char=88, pad=180) -> list[int]:
    """Largeurs (twips, police 8 pt) : un mot entier tient sur une ligne, le reste au prorata du volume de texte."""
    need, weight = [], []
    for c in cols:
        vals = [str(r.get(c, "")) for r in rows]
        tok = max([len(x) for v in vals + [c] for x in v.split()] or [4])
        need.append(min(tok, 18) * char + pad)
        weight.append(max(len(c), sum(len(v) for v in vals) / max(1, len(vals))))
    if sum(need) >= total:
        return [int(total * n / sum(need)) for n in need]
    rest = total - sum(need)
    w = [n + int(rest * x / sum(weight)) for n, x in zip(need, weight)]
    w[-1] += total - sum(w)
    return w


def decode_text(data: bytes, path) -> str:
    """Texte d'une fiche de mission : UTF-8 (avec ou sans BOM, comme l'enregistre le Bloc-notes) ou UTF-16 avec BOM
    (redirection « > » et Out-File de PowerShell 5.1) ; tout autre encodage est refusé avec un message clair."""
    if data[:3] == b"\xef\xbb\xbf":
        data = data[3:]
    elif data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        try:
            return data.decode("utf-16")
        except UnicodeDecodeError:
            raise ValueError(f"{path} : UTF-16 invalide (enregistrer le fichier en UTF-8)") from None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError(f"{path} : encodage non UTF-8 (enregistrer le fichier en UTF-8)") from None


ISO_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")


def iso_date(v) -> bool:
    """AAAA-MM-JJ, éventuellement suivi d'une heure (« T » ou espace)."""
    if not isinstance(v, str) or not ISO_DATE.fullmatch(v[:10]):
        return False
    if len(v) > 10 and v[10] not in ("T", " "):
        return False
    try:
        dt.date(int(v[0:4]), int(v[5:7]), int(v[8:10]))
    except ValueError:
        return False
    return True


def check_mission(m: dict, path) -> None:
    """Valeurs de la fiche de mission qui produiraient un document invalide ou une erreur au milieu du rapport."""
    def bad(msg):
        raise ValueError(f"{path} : {msg}")
    for k in ("report_date", "start", "end"):
        v = m.get(k)
        if v not in (None, "") and not iso_date(v):
            bad(f"« {k} » : date attendue au format AAAA-MM-JJ (valeur : {json.dumps(v, ensure_ascii=False)})")
    for k in ("authors", "versions", "distribution"):
        v = m.get(k)
        if v is not None and not (isinstance(v, list) and all(isinstance(x, dict) for x in v)):
            bad(f"« {k} » : liste d'objets attendue")
    for k in ("environments", "security_requirements", "trusted_identities", "identity_profiles", "themes", "cover",
              "cover_images"):
        v = m.get(k)
        if v is not None and not isinstance(v, dict):
            bad(f"« {k} » : objet attendu")
    for p, v in (m.get("security_requirements") or {}).items():
        try:
            mission_requirements({"security_requirements": {p: v}}, p)
        except ValueError as e:
            bad(f"« security_requirements » / {p} : {e}")
        if not v:
            bad(f"« security_requirements » / {p} : exigences attendues (ex. CR:H/IR:M/AR:L)")
    if m.get("trusted_identities") is not None:
        errs = check_trusted(m["trusted_identities"])
        if errs:
            bad(" ; ".join(errs))
    if m.get("identity_profiles") is not None:
        errs = profiles.check_profiles(m["identity_profiles"])
        if errs:
            bad(" ; ".join(errs))
    if m.get("cvss_overrides") is not None:
        errs = check_overrides(m["cvss_overrides"])
        if errs:
            bad(" ; ".join(errs))
    lay = m.get("deck_layouts")
    if lay is not None:
        if not isinstance(lay, dict):
            bad("« deck_layouts » : objet attendu")
        for k, v in lay.items():
            if k not in DECK_ROLES:
                bad(f"« deck_layouts » / {k} : rôle attendu parmi {', '.join(DECK_ROLES)}")
            if not isinstance(v, str):
                bad(f"« deck_layouts » / {k} : nom de disposition attendu")
    for tid, o in (m.get("themes") or {}).items():
        if not isinstance(o, dict):
            bad(f"« themes » / {tid} : objet attendu")
        dec, eff, prio = o.get("decision"), o.get("effort"), o.get("priority")
        if dec not in (None, "", "vln", "info", "exclude"):
            bad(f"« themes » / {tid} / decision : vln, info ou exclude attendu")
        if eff is not None and not (isinstance(eff, list) and len(eff) == 3 and
                                    all(isinstance(x, int) and not isinstance(x, bool) and 1 <= x <= 3 for x in eff)):
            bad(f"« themes » / {tid} / effort : trois entiers de 1 à 3 attendus (complexité, charge, coût)")
        if prio not in (None, "", "+", "++", "+++"):
            bad(f"« themes » / {tid} / priority : +, ++ ou +++ attendu")


def load_mission(path) -> dict:
    if not path:
        return {}
    with open(path, "rb") as f:
        text = decode_text(f.read(), path)
    try:
        m = json.loads(text)
    except json.JSONDecodeError as e:
        raise ValueError(f"{path} : JSON illisible ({e})") from None
    if not isinstance(m, dict):
        raise ValueError(f"{path} : objet JSON attendu")
    check_mission(m, path)
    # images de la page de garde : chemin relatif à la fiche de mission (sinon au répertoire courant)
    base = os.path.dirname(os.path.abspath(path))
    imgs = m.get("cover_images") or {}
    for part, new in list(imgs.items()):
        if isinstance(new, str) and new not in ("", part, "garder", "keep") and not os.path.isabs(new):
            cand = os.path.join(base, new)
            if os.path.exists(cand):
                imgs[part] = cand
    return m


def init_mission(path, template=None, proposals=None) -> dict:
    """Fiche de mission à compléter ; proposals : fonctions des comptes de service à confirmer (identity_profiles)."""
    m = json.loads(json.dumps(MISSION_SKELETON))
    if proposals:
        m["identity_profiles"] = proposals
    if template:
        tpl = Template(template)
        m["cover"] = {t: t for t in tpl.cover_texts()}
        m["cover_images"] = {i: i for i in tpl.cover_images()}
    with open(path, "w", encoding="utf-8") as f:
        json.dump(m, f, ensure_ascii=False, indent=2)
        f.write("\n")
    return m


COV_CAUSE = {k: v[:1].upper() + v[1:] for k, v in COV_LABEL.items()}


def join_fr(items) -> str:
    items = list(items)
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + " et " + items[-1] if items else ""


def aggregate(entries, cvss=vln.DEFAULT_CVSS) -> dict:
    """Statut de chaque point de contrôle sur l'ensemble du périmètre.

    fail : en écart dans au moins un projet ; info : observation à examiner ; partial : non évalué dans une partie
    des projets ; ne : non évalué ; pass : conforme partout où il s'applique ; na : sans objet partout."""
    agg = {}

    def slot(x):
        return agg.setdefault(x["id"], {"id": x["id"], "section": x["section"], "title": x["title"], "st": {},
                                        "missing": {}, "results": []})
    for e in entries:
        p = e["ctx"].p
        for r in e["results"]:
            a = slot(r)
            a["st"][p] = r["status"]
            a["results"].append((p, r))
        for c in e.get("coverage") or []:
            slot(c)["missing"][p] = c["status"]
    for a in agg.values():
        sts = set(a["st"].values())
        a["status"] = ("fail" if "FAIL" in sts else "info" if "INFO" in sts else
                       ("partial" if sts else "ne") if a["missing"] else "pass" if "PASS" in sts else "na")
        fails = [r for _, r in a["results"] if r["status"] == "FAIL"]
        a["rating"] = (vln.display_risk(max(fails, key=lambda r: vln.base_of(r, cvss)), cvss)["rating"]
                       if fails else None)
    return agg


LEAD_MAX = 3  # écarts cités dans le paragraphe d'ouverture d'une vulnérabilité
EXAMPLES_LEAD = 2  # éléments cités en exemple pour chacun
EXAMPLES_REC = 3  # éléments à traiter en premier, par mesure recommandée
# synthèse managériale (une page, sans puce ni référence) : points forts cités, thèmes des vulnérabilités les plus
# graves, mesures à faible effort citées en plus des mesures prioritaires
EXEC_STRENGTHS = 5
EXEC_AXES = 3
EXEC_QUICK = 2
# premier mot d'une phrase qui peut passer en minuscule après un mot de liaison (« En effet, le compte… ») :
# déterminant, mot outil ou nom commun ; un autre premier mot (nom de produit, de rôle, sigle) garde sa capitale
DETERMINERS = frozenset((
    "Le", "La", "Les", "L", "Un", "Une", "Des", "Du", "De", "D", "Ce", "Cet", "Cette", "Ces", "Chaque", "Tout", "Toute",
    "Tous", "Toutes", "Aucun", "Aucune", "Sans", "Si", "Il", "Elle", "Ils", "Elles", "Seul", "Seuls", "Seule", "Seules",
    "Leur", "Leurs", "Son", "Sa", "Ses", "Plusieurs", "En", "Dans", "Pour", "Par", "Avec", "Lorsque", "Quand",
    "Certains", "Certaines", "Même", "Sur", "À", "Au", "Aux", "Attribués", "Croisement", "Désactiver", "Mises", "Mot",
    "Quiconque", "Rapports", "Reprise", "Règles", "Réseaux", "Substitutions", "Versions", "Volumétrie",
    "The", "A", "An", "This", "These", "That", "Those", "Each", "Every", "Any", "All", "No", "Without", "If", "When",
    "Its", "Their", "Some", "Only", "In", "On", "For", "With", "By", "Even", "Several", "Once", "At", "To", "Of",
    "Alerts", "Anyone", "Control", "Cross", "Data", "Default", "Direct", "Disabled", "Disabling", "Empty", "Encrypting",
    "Environment", "Exposed", "External", "Flow", "Hierarchical", "Labels", "Legacy", "Lifecycle", "Load", "Metadata",
    "Missing", "Nodes", "Old", "Organization", "Personal", "Project", "Resource", "Resources", "Rotation", "Scheduled",
    "Soft", "Summary", "Table", "Usage", "Versioning", "Vulnerability", "Workload", "Resources", "Services",
    "Application", "Identities", "Accounts", "Workloads", "Service", "Secrets", "Virtual", "Components", "Logging",
    "Encryption", "Traffic", "Unused"))


def lower_det(s: str) -> str:
    """Phrase placée après un mot de liaison : première lettre en minuscule si le premier mot est un déterminant, un
    mot outil ou un nom commun (DETERMINERS), sinon inchangée (nom de produit, de rôle, sigle)."""
    i = 0
    while i < len(s) and s[i].isalpha():
        i += 1
    return s[:1].lower() + s[1:] if s[:i] in DETERMINERS else s


class Report:
    def __init__(self, entries, edges, mission, template=None, threshold=vln.DEFAULT_THRESHOLD,
                 max_vln=vln.DEFAULT_MAX_VLN, max_rows=MAX_ROWS, lang="fr", cvss=vln.DEFAULT_CVSS, annex=None):
        self.m = mission or {}
        self.tr = Tr(lang)
        # contrôles et thèmes exclus par la fiche de mission : retirés de tout le rapport (hors périmètre ou faux
        # positif), y compris des points forts, des observations et de la couverture
        excl = set(self.m.get("exclude_checks") or [])
        for tid, o in (self.m.get("themes") or {}).items():
            if (o or {}).get("decision") == "exclude" and tid in THEME_BY_ID:
                excl.update(THEME_BY_ID[tid].checks)
        self.entries = [{**e, "results": [r for r in e["results"] if r["id"] not in excl],
                         "coverage": [c for c in e.get("coverage") or [] if c["id"] not in excl]} for e in entries]
        self.edges = edges
        # numéro -> identifiant des projets audités : « projet 123456789012 » écrit « projet demo-shop-prod »
        self.names = {str(e["ctx"].number): e["ctx"].p for e in self.entries if e["ctx"].number}
        self.audited = [e["ctx"].p for e in self.entries]
        self._tables = {}  # constats montrés de chaque vulnérabilité (tables)
        self._off = {}  # lignes laissées au classeur annexe, par nature, de chaque vulnérabilité (tables, off_rows)
        self.tpl = Template(template)
        self.d = Doc(self.tpl)
        self.d.typo_fr = self.tr.fr  # espaces insécables de la typographie française
        self.d.body_jc = "both"  # texte justifié, quel que soit le style Normal du modèle
        self.max_rows = max_rows
        self.annex = annex or ANNEX_PREFIX  # préfixe des classeurs annexes (annex_prefix du rapport Word)
        self.cvss = cvss
        self.vlns, self.envs = vln.build(self.entries, self.m, edges, threshold, max_vln, tr=self.tr, cvss=cvss)
        self.agg = aggregate(self.entries, cvss)
        n_res = sum(len(e["results"]) for e in self.entries)
        n_cov = sum(len(e["coverage"]) for e in self.entries)
        self.unevaluated = n_cov / (n_res + n_cov) if n_res + n_cov else 1.0
        self.missing = sorted((a for a in self.agg.values() if a["missing"]), key=self._order)
        self.n_evaluated = sum(a["status"] != "ne" for a in self.agg.values())
        self.observations_info = sorted((a for a in self.agg.values() if a["status"] == "info"), key=self._order)
        self.basis = vln.level_basis(self.vlns, self.envs)
        self.level = vln.global_level(self.vlns, self.m, self.unevaluated, self.envs)
        T = self.tr
        self.client = self.m.get("client") or T("le client")
        self.scope = self.m.get("scope") or T("l'environnement Google Cloud")
        self.company = self.m.get("auditor_company") or ""
        dates = sorted(str(e["ctx"].meta.get("collected_at") or "")[:10] for e in self.entries
                       if e["ctx"].meta.get("collected_at"))
        self.start = self.m.get("start") or (dates[0] if dates else "")
        self.end = self.m.get("end") or (dates[-1] if dates else "")
        self.date = self.m.get("report_date") or dt.date.today().isoformat()
        self.portrait = docx.plain_sect(self.tpl.final_sect)
        self.landscape = docx.plain_sect(self.tpl.landscape_sect) if self.tpl.landscape_sect \
            else docx.landscape_of(self.portrait)
        self.wp = text_width(self.portrait)
        self.wl = text_width(self.landscape, 14000)
        self.n_tab = 0
        # chapitres présents (numérotation automatique des titres 1) : référencés dans le texte
        chapters = ["intro", "exec", "summary"] + (["vulns"] if self.vlns else []) + ["obs"]
        if self.missing or self.observations_info:
            chapters.append("annex")
        self.chap = {c: i for i, c in enumerate(chapters, 1)}

    @staticmethod
    def _order(a):
        return SECTION_ORDER.get(a["section"], 99), a["id"]

    # ------------------------------------------------------------- aides
    def caption(self, text):
        self.n_tab += 1
        d, T = self.d, self.tr
        d.p([d.run(T("Tableau") + " "), f'<w:fldSimple w:instr=" SEQ {T("Tableau")} \\* ARABIC "><w:r><w:t>'
             f"{self.n_tab}</w:t></w:r></w:fldSimple>", d.run(T(" : {text}", text=text))], "caption", jc="center",
            ind0=True)

    def cols(self, total, ratios):
        s = sum(ratios)
        w = [int(total * r / s) for r in ratios]
        w[-1] += total - sum(w)
        return w

    def risk_label(self, v) -> str:
        r = v["risk"]
        lab = self.tr(RISK_LABEL[r["rating"]])
        return f"{r['score']:.1f} {lab}" if r["score"] is not None else lab

    def adjustments(self, v) -> list:
        """Ajustements du score de base du contrôle qui porte le risque affiché (scoré, risque montré)."""
        if v["risk"]["source"] != "cvss" or not self.shows_risk(v):
            return []
        return list((v["rep"].get("cvss") or {}).get("adjustments") or [])

    @staticmethod
    def shows_risk(v) -> bool:
        """Risque affiché : VLN retenue, ou thème relégué en informatif par la seule limite --max-vln."""
        return v["decision"] == "vln" or v["capped"]

    def tag(self, v) -> str:
        T = self.tr
        if v["decision"] == "vln":
            return self.risk_label(v)
        return T("INFORMATIF, {risk}", risk=self.risk_label(v)) if v["capped"] else T("INFORMATIF")

    def projects_label(self, projects) -> str:
        if len(projects) <= 3 and not self.all_audited(projects):
            return ", ".join(projects)
        T = self.tr
        k = sum(self.envs[p][0] == "prod" for p in projects)
        head = self.listing(projects) if self.all_audited(projects) else T("{n} projets", n=len(projects))
        return head + (T(" (dont {k} en production)", k=k) if k else "")

    def all_audited(self, projects) -> bool:
        """Liste qui couvre tous les projets audités (plus d'un)."""
        return len(self.audited) > 1 and set(projects) == set(self.audited)

    def listing(self, projects) -> str:
        """Projets d'une vulnérabilité ou d'un constat : « les N projets audités » s'ils le sont tous, sinon leur
        liste."""
        if self.all_audited(projects):
            return self.tr("les {n} projets audités", n=len(projects))
        return ", ".join(projects)

    def pass_title(self, a):
        """Titre d'un contrôle conforme, formulé positivement quand le titre du contrôle décrit l'écart."""
        fr = PASS_TITLES.get(a["id"])
        return self.ck(a, "title") if fr is None else self.tr.pass_title(a["id"], fr)

    def ck(self, a, field):
        """Titre (ou justification, remédiation) d'un contrôle dans la langue du rapport."""
        return self.tr.check(a["id"], field, a.get(field) or "")

    # ------------------------------------------------------------- sections
    def doc_control(self):
        d, T = self.d, self.tr
        d.h(1, T("Suivi du document"), numbered=False)
        d.h(2, T("Versions"), numbered=False)
        authors = ", ".join(txt(a, "name") for a in self.m.get("authors") or [] if a.get("name"))
        rows = self.m.get("versions") or [{"version": self.m.get("version") or "1.0", "date": self.date,
                                            "author": authors, "change": T("Création du document")}]
        w = self.cols(self.wp, (1.1, 2.2, 3, 3.3))
        t = [[d.hcell(T(x), w[i]) for i, x in enumerate(("Version", "Date", "Auteur", "Modification"))]]
        for r in rows:
            t.append([d.cell(txt(r, "version"), w[0], jc="center"),
                      d.cell(T.date(txt(r, "date")), w[1], jc="center"),
                      d.cell(txt(r, "author"), w[2]), d.cell(txt(r, "change"), w[3])])
        d.table(w, t)
        d.h(2, T("Liste de diffusion"), numbered=False)
        w = self.cols(self.wp, (3, 3, 2.5))
        t = [[d.hcell(T(x), w[i]) for i, x in enumerate(("Société / Direction", "Nom", "Objet"))]]
        for r in self.m.get("distribution") or [{}]:
            t.append([d.cell(txt(r, "company"), w[0]), d.cell(txt(r, "name"), w[1]),
                      d.cell(txt(r, "purpose"), w[2])])
        d.table(w, t)

    def introduction(self):
        d, T = self.d, self.tr
        d.h(1, T("Introduction"), page_break=True)
        d.h(2, T("Contexte et périmètre"))
        review = T("revue de configuration de sécurité de {scope}", scope=self.scope)
        if self.company:
            d.p([d.run(T("{client} a mandaté {company} pour réaliser une ",
                         client=self.client[:1].upper() + self.client[1:], company=self.company)),
                 d.emph(review), d.run(T(", hébergé sur Google Cloud."))])
        else:
            d.p([d.run(T("Ce document présente la ")), d.emph(review),
                 d.run(T(", hébergé sur Google Cloud, réalisée pour {client}.", client=self.client))])
        ctx = self.m.get("context") or []
        for para in [ctx] if isinstance(ctx, str) else ctx:
            if para:
                d.p(para)
        n = len(self.entries)
        d.p(T("Le périmètre comprend {projects} :",
              projects=T.plural(n, "projet Google Cloud", "projets Google Cloud")), keep_next=True)
        w = self.cols(self.wp, (3, 3, 1.9, 2.1))
        t = [[d.hcell(T(x), w[i]) for i, x in enumerate(("Projet", "Nom", "Environnement", "Date de collecte"))]]
        for e in self.entries:
            c = e["ctx"]
            t.append([d.cell(c.p, w[0]), d.cell(c.meta.get("project_name") or "", w[1]),
                      d.cell(T(ENV_LABEL[self.envs[c.p][0]]), w[2], jc="center"),
                      d.cell(T.date(str(c.meta.get("collected_at") or "")[:10]), w[3], jc="center")])
        d.table(w, t, keep=len(t) <= 12)
        self.caption(T("Projets audités"))

        d.h(2, T("Organisation du document"))
        parts = {"intro": T("la présente introduction"), "exec": T("la synthèse managériale"),
                 "summary": T("la synthèse des vulnérabilités et des recommandations"),
                 "vulns": T("le détail des vulnérabilités"),
                 "obs": T("les observations par domaine, y compris les points conformes"),
                 "annex": T("les annexes : {items}", items=T(" et ").join(
                     T(x) for x, ok in (("points de contrôle non évalués", self.missing),
                                        ("observations complémentaires", self.observations_info)) if ok))}
        words = {3: "trois", 4: "quatre", 5: "cinq", 6: "six"}
        nw = T(words[len(self.chap)]) if len(self.chap) in words else len(self.chap)
        d.p(T("Ce document est organisé en {n} parties :", n=nw), keep_next=True)
        for i, (c, n_) in enumerate(self.chap.items()):
            d.bullet(T("Chapitre {n} : {part}", n=n_, part=parts[c]) + (T(" ;") if i < len(self.chap) - 1 else "."))

        d.h(2, T("Moyens d'intervention"))
        d.h(3, T("Logistique"))
        when = (T("du {start} au {end}", start=T.date(self.start), end=T.date(self.end))
                if self.start and self.end and self.start != self.end
                else T("le {start}", start=T.date(self.start)) if self.start else "")
        where = T(", depuis {where}", where=self.m["workstation"]) if self.m.get("workstation") else ""
        if when:
            d.p(T("Les travaux ont été menés {when}{where}.", when=when, where=where))
        if self.m.get("source_ip"):
            d.p(T("Les requêtes vers les API Google Cloud ont été émises depuis l'adresse IP publique {ip}.",
                  ip=self.m["source_ip"]))
        d.h(3, T("Compte utilisé"))
        ids = [self.m["identity"]] if self.m.get("identity") else sorted(
            {str(e["ctx"].meta.get("identity")) for e in self.entries if e["ctx"].meta.get("identity")})
        if ids:
            d.p(T("La configuration a été lue avec l'identité suivante, dotée de droits en lecture seule :")
                if len(ids) == 1 else T("La configuration a été lue avec les identités suivantes, dotées de droits en "
                                        "lecture seule :"), keep_next=True)
            for i in ids:
                d.bullet(i)
        d.h(3, T("Méthodologie"))
        d.p(T("La revue repose sur la lecture de la configuration des projets au moyen des API Google Cloud, **sans "
              "modification de l'environnement**. Les points de contrôle couvrent le référentiel **CIS Google Cloud "
              "Platform Foundations Benchmark**, complété par des contrôles issus de retours d'audit : chemins "
              "d'élévation de privilèges, exposition effective à Internet, mouvements latéraux entre projets et "
              "ressources inutilisées."))
        d.p(T("L'appréciation porte sur **l'état effectif** : droits hérités des dossiers et de l'organisation, "
              "contraintes d'organisation et valeurs par défaut de Google Cloud. Un point de contrôle dont les données "
              "n'ont pas pu être lues n'est pas jugé."))
        d.p(T("Les constats sont **regroupés par cause racine**. L'ordre des vulnérabilités tient compte du **contexte "
              "relevé pendant l'audit** : exposition à Internet, enchaînement avec d'autres faiblesses, environnement de "
              "production, données hébergées et nombre de ressources concernées. Le risque affiché correspond au score "
              "de base {cvss} lorsque le constat repose sur un scénario d'exploitation, et à la sévérité du point de "
              "contrôle dans les autres cas. Lorsque le contexte le justifie, il correspond au **score "
              "environnemental** : projet hors production, absence d'exposition effective à Internet, privilèges déjà "
              "détenus par les identités concernées, exigences de sécurité ou appréciation de l'auditeur ; le score de "
              "base et la raison de chaque écart sont alors indiqués.",
              cvss=vln.cvss_label(self.cvss)))
        d.p(T("Pour les droits et les comptes (élévation de privilèges, comptes de service, identités externes), le "
              "**score CVSS de la vulnérabilité** est celui du droit le plus grave relevé. Il tient compte de **qui "
              "détient le droit** : un compte de service n'agit que si ce qui l'utilise (pipeline, charge de travail, "
              "clé) est compromis, une personne à volonté ; et de **ce que le droit atteint** : la seule modification "
              "des garde-fous de l'organisation ou des clés d'API pèse moins qu'un droit d'administration. Un droit "
              "probablement attendu pour la fonction du compte, sous condition IAM ou à vérifier n'est pas compté."))
        if self.max_rows:
            cap = T("Les tableaux de ce rapport ne montrent que les **écarts avérés**, au plus {n} par point de "
                    "contrôle, les plus graves d'abord, avec leurs colonnes essentielles.", n=T.number(self.max_rows))
        else:
            cap = T("Les tableaux de ce rapport ne montrent que les **écarts avérés**, les plus graves d'abord, avec "
                    "leurs colonnes essentielles.")
        if any(self.annexed(v) for v in self.vlns):
            cap += " " + T("Le **classeur annexe** de chaque vulnérabilité donne la liste complète : toutes les "
                           "colonnes, les constats à vérifier et les lignes de contexte (droits attendus pour la "
                           "fonction du compte ou non sensibles), les adresses exactes des comptes et les commandes "
                           "qui permettent de vérifier chaque constat, en lecture seule.")
        d.p(cap)
        d.h(3, T("Limites"))
        d.p(T("**Aucun test intrusif** n'a été réalisé : les constats reposent sur la configuration lue pendant "
              "l'audit, sans tentative d'exploitation."))
        if self.missing:
            d.p(T("**{n}** sur tout ou partie du périmètre (droits insuffisants, API inaccessible ou données non "
                  "collectées). Ils ne donnent lieu à **aucun constat** et sont listés en annexe (chapitre {chap}).",
                  n=self.missing_phrase(), chap=self.chap["annex"]))
        cut_short = [e["ctx"].p for e in self.entries
                     if e["ctx"].meta.get("interrupted") or e["ctx"].meta.get("auth_failed")]
        if cut_short:
            d.p(T("La collecte a été **interrompue avant son terme** pour {projects} (interruption ou session "
                  "expirée) : les données qui n'ont pas pu être lues relèvent des points de contrôle non évalués.",
                  projects=T.join(cut_short)))
        partial = [e["ctx"].p for e in self.entries if partial_calls(e["ctx"].calls)]
        if partial:
            d.p(T("Pour {projects}, certaines listes de ressources n'ont pu être lues **qu'en partie** (plafond de "
                  "pages, régions ou zones injoignables) : les verdicts qui en dépendent portent sur des données "
                  "partielles.", projects=T.join(partial)))
        for x in self.m.get("limits") or []:
            d.bullet(x)

    def missing_phrase(self):
        return self.tr.plural(len(self.missing), "point de contrôle n'a pas pu être évalué",
                              "points de contrôle n'ont pas pu être évalués")

    def strengths(self):
        """Points forts : chaque contrôle concerné conforme ou sans objet partout, et évalué partout."""
        out = []
        for ids, phrase in STRENGTHS:
            sts = [self.agg[i]["status"] for i in ids if i in self.agg]
            if "pass" in sts and all(s in ("pass", "na") for s in sts):
                out.append(self.tr.strength(phrase))
        return out

    def domain_ok(self, sid) -> bool:
        """Domaine évalué partout, avec au moins un point conforme et sans écart ni observation."""
        sts = [a["status"] for a in self.agg.values() if a["section"] == sid]
        return "pass" in sts and all(x in ("pass", "na") for x in sts)

    def coverage_sentence(self) -> str:
        if not self.missing:
            return ""
        return self.tr(" Par ailleurs, **{n}** sur tout ou partie du périmètre, faute de droits ou de données, si bien "
                       "que l'appréciation ne porte que sur les points évalués.", n=self.missing_phrase())

    def executive_summary(self):
        """Structure du modèle (introduction, points forts, axes d'amélioration, niveau de sécurité global), rédigée en
        phrases de haut niveau, sans puce ni référence de vulnérabilité, sur une page : points forts en une phrase,
        message des thèmes des vulnérabilités les plus graves, mesures prioritaires et mesures à faible effort."""
        d, T = self.d, self.tr
        d.h(1, T("Synthèse managériale"), page_break=True)
        retained = [v for v in self.vlns if v["decision"] == "vln"]
        info = [v for v in self.vlns if v["decision"] != "vln"]
        by = {}
        for v in retained:
            by[v["risk"]["rating"]] = by.get(v["risk"]["rating"], 0) + 1
        detail = [T.plural(by[k], lab, lab_pl) for k, lab, lab_pl in
                  (("critical", "critique", "critiques"), ("high", "de risque élevé", "de risque élevé"),
                   ("medium", "de risque moyen", "de risque moyen"), ("low", "de risque faible", "de risque faible"))
                  if by.get(k)]
        s = T("Ce document présente les résultats de la revue de configuration de sécurité de {scope} ({projects}). ",
              scope=self.scope, projects=self.projects_phrase())
        signaled = T.plural(len(info), "point est signalé", "points sont signalés")
        if retained:
            s += (T("Au total, ") + "**" + T.plural(len(retained), "vulnérabilité a été retenue",
                                                     "vulnérabilités ont été retenues")
                  + "**" + (f" ({T.join(detail)})" if detail else "")
                  + (T(", et {signaled} à titre informatif.", signaled=signaled) if info else "."))
        elif info:
            s += T("Aucune vulnérabilité significative n'a été retenue, mais {signaled} à titre informatif.",
                   signaled=signaled)
        elif not self.n_evaluated:
            s += T("**Aucun point de contrôle n'a pu être évalué**, faute de droits de lecture ou de données, si bien "
                   "que ce document ne formule aucun constat.")
        else:
            s += T("Aucun écart n'a été relevé sur les points de contrôle évalués.")
        if self.n_evaluated:
            s += self.coverage_sentence() + T(" Les points forts et axes d'amélioration suivants ont été relevés :")
        d.p(s, keep_next=True if self.n_evaluated else None)
        if self.level == "Non déterminé" and self.n_evaluated:
            d.p(T("Plus d'un quart des points de contrôle n'ayant pas pu être évalué, le niveau de sécurité global **ne "
                  "peut pas être déterminé** à partir des seules données collectées. Les droits de lecture manquants "
                  "sont listés en annexe."))
        d.h(2, T("Points forts"))
        st = self.strengths()[:EXEC_STRENGTHS]
        if st:
            text = ucfirst(T.join(st[:3])) + "."
            if st[3:]:
                text += " " + T("Par ailleurs, ") + T.join(st[3:]) + "."
            d.p(text)
        else:
            clean = [T.typo("« " + T.section(sid, name) + " »") for sid, name in SECTIONS if self.domain_ok(sid)]
            text = (T("Le domaine {items} n'appelle pas de remarque. ", items=clean[0]) if len(clean) == 1
                    else T("Les domaines {items} n'appellent pas de remarque. ", items=T.join(clean)) if clean
                    else T("Aucun point fort n'a été relevé sur l'ensemble du périmètre. "))
            d.p(text + T("Le détail des points conformes, domaine par domaine, figure au chapitre {chap}.",
                         chap=self.chap["obs"]))
        d.h(2, T("Axes d'amélioration"))
        if retained:
            top = retained[:EXEC_AXES]
            links = (T("En premier lieu, "), T("Par ailleurs, "), T("Enfin, ") if len(top) == 3 else "")
            parts = ([T.message(top[0]["theme"])] if len(top) == 1 else
                     [links[i] + lower_det(T.message(v["theme"])) for i, v in enumerate(top)])
            others = len(retained) - len(top)
            if others == 1:
                parts.append(T("Une autre vulnérabilité retenue est détaillée au chapitre {chap}.",
                               chap=self.chap["vulns"]))
            elif others > 1:
                parts.append(T("Les {n} autres vulnérabilités retenues sont détaillées au chapitre {chap}.",
                               n=T.number(others), chap=self.chap["vulns"]))
            d.p(" ".join(parts))
            text = T.de(T("Il est recommandé en priorité de "),
                        T.infinitives([lcfirst(v["rec_title"]) for v in top], "de")) + "."
            quick = [lcfirst(v["rec_title"]) for v in retained[len(top):]
                     if sum(int(x) for x in v["effort"]) <= 5 and v["priority"] in ("+++", "++")][:EXEC_QUICK]
            if len(quick) == 1:
                text += " " + T("Une autre mesure, qui vise à {item}, demande un effort limité pour un gain important "
                                "et peut être engagée rapidement.", item=quick[0])
            elif quick:
                text += " " + T("D'autres mesures, qui visent à {items}, demandent un effort limité pour un gain "
                                "important et peuvent être engagées rapidement.", items=T.infinitives(quick, "à"))
            d.p(text)
        elif info:
            d.p(T("Les points signalés à titre informatif (chapitre {chap}) peuvent être traités lors des évolutions "
                  "courantes de l'environnement.", chap=self.chap["vulns"]))
        elif self.n_evaluated:
            d.p(T("Aucun axe d'amélioration n'est à signaler sur les points de contrôle évalués.")
                + (T(" Les observations complémentaires présentées en annexe peuvent être examinées.")
                   if self.observations_info else ""))
        if self.level == "Non déterminé":
            d.p(T("**Accorder les droits de lecture manquants** (annexe) puis renouveler la collecte permettrait de "
                  "compléter l'évaluation."))
        w = self.wp
        col = LEVEL_COLOR.get(self.level, "FFFFFF")
        verb = T("est ") if self.level == "Non déterminé" else T("est jugé ")
        reason = self.level_reason()
        runs = [d.run(T("Le niveau de sécurité global ") + verb, color="FFFFFF", font=docx.FONT),
                d.run(T.level(self.level).lower() if self.level in LEVEL_COLOR else self.level, b=True, color=col,
                      font=docx.FONT),
                d.footnote_ref(T("Échelle : Satisfaisant, Correct, Faible, Insuffisant. Le niveau est insuffisant lorsqu'une "
                                 "vulnérabilité retenue est critique, ou élevée et aggravée par le contexte (exposition "
                                 "à Internet, enchaînement avec d'autres faiblesses, mouvement latéral) sur un "
                                 "environnement de production ou non déterminé ; faible lorsqu'une vulnérabilité "
                                 "retenue est élevée, ou qu'au moins trois vulnérabilités de risque moyen sont aggravées "
                                 "par le contexte ; correct sinon.") + (
                    T(" Le niveau est « non déterminé » lorsque plus d'un quart des points de contrôle n'a pas pu être "
                      "évalué et qu'aucune vulnérabilité majeure n'a été relevée.") if self.level == "Non déterminé"
                    else "") + (" " + reason if reason else "")),
                d.run(".", color="FFFFFF", font=docx.FONT)]
        box = d.para(runs, jc="center", ind0=True, spacing=(160, 160), keep_next=False)
        d.table([w], [[d.cell(None, w, fill=docx.HEADER_FILL, paras=[box])]])

    def projects_phrase(self) -> str:
        """« 2 projets », ou leur répartition par environnement quand l'environnement d'au moins un projet est connu."""
        T = self.tr
        envs = [e[0] for e in self.envs.values()]
        if not envs or all(k == "unknown" for k in envs):
            return T.plural(len(self.entries), "projet", "projets")
        return T.join([T.plural(envs.count(k), one, many) for k, one, many in
                       (("prod", "projet de production", "projets de production"),
                        ("nonprod", "projet hors production", "projets hors production"),
                        ("unknown", "projet d'environnement non déterminé", "projets d'environnement non déterminé"))
                       if envs.count(k)])

    def level_reason(self) -> str:
        """Justification du niveau global (note de bas de page de l'encadré) : nombre et nature des vulnérabilités
        déterminantes, sans leur référence (synthèse managériale de haut niveau)."""
        T = self.tr
        if self.m.get("global_level"):
            return T("Ce niveau a été fixé par l'auditeur.")
        if self.level == "Non déterminé":
            return ""
        rule, dec = self.basis

        def basis(one, many):
            return T(one) if len(dec) == 1 else T(many, n=T.number(len(dec)))
        if rule == "critical":
            s = basis("Niveau retenu au vu d'une vulnérabilité de risque critique.",
                      "Niveau retenu au vu de {n} vulnérabilités de risque critique.")
        elif rule == "high_context":
            s = basis("Niveau retenu au vu d'une vulnérabilité de risque élevé aggravée par le contexte sur un "
                      "environnement de production ou non déterminé.",
                      "Niveau retenu au vu de {n} vulnérabilités de risque élevé aggravées par le contexte sur un "
                      "environnement de production ou non déterminé.")
        elif rule == "high":
            s = basis("Niveau retenu au vu d'une vulnérabilité de risque élevé, sans facteur aggravant, sur un "
                      "environnement de production.",
                      "Niveau retenu au vu de {n} vulnérabilités de risque élevé, sans facteur aggravant, sur un "
                      "environnement de production.")
        elif rule == "medium_context":
            s = basis("Niveau retenu au vu d'une vulnérabilité de risque moyen aggravée par le contexte.",
                      "Niveau retenu au vu de {n} vulnérabilités de risque moyen aggravées par le contexte.")
        elif rule == "medium":
            s = T("Les vulnérabilités retenues sont de risque moyen ou faible, sans cumul de facteurs aggravants "
                  "justifiant un niveau inférieur.")
        else:
            return ""
        if rule in ("high", "medium_context", "medium"):
            if any(v["decision"] == "vln" and vln.risk_score(v) >= 7.0 and vln.aggravated(v)
                   and vln.nonprod_only(v, self.envs) for v in self.vlns):
                s += T(" Les vulnérabilités élevées et aggravées qui ne concernent que des projets hors production ne "
                       "suffisent pas, seules, à rendre le niveau insuffisant.")
        return s

    def summary_tables(self):
        d, T = self.d, self.tr
        if not self.vlns:
            d.h(1, T("Synthèse des observations"), page_break=True)
            d.p(T("Aucune vulnérabilité n'a été relevée sur les points de contrôle évalués. Les points conformes sont "
                  "détaillés au chapitre {chap}.", chap=self.chap["obs"]))
            return
        d.section(self.portrait)
        d.h(1, T("Synthèse des observations"))
        d.h(2, T("Synthèse des vulnérabilités"))
        w = self.cols(self.wl, (1.1, 6, 4, 1.4, 1))
        t = [[d.hcell(T(x), w[i]) for i, x in enumerate(("Réf.", "Vulnérabilité", "Projets concernés", "Risque",
                                                         "CVSS"))]]
        for v in self.vlns:
            shown = self.shows_risk(v)
            r = v["risk"]
            fill, fg = RISK_FILL[r["rating"] if shown else "info"]
            t.append([d.cell(v["ref"], w[0], b=True, jc="center"), d.cell(v["title"], w[1]),
                      d.cell(self.listing(v["projects"]), w[2]),
                      d.cell(T(RISK_LABEL[r["rating"]]) if shown else T("Info"), w[3], fill=fill, color=fg, b=True,
                             jc="center"),
                      d.cell(f"{r['score']:.1f}" if shown and r["score"] is not None else "N/A", w[4], b=True,
                             jc="center")])
        d.table(w, t)
        self.caption(T("Synthèse des vulnérabilités"))
        retained = [v for v in self.vlns if v["decision"] == "vln"]
        if retained:
            d.h(2, T("Synthèse des recommandations"), page_break=True)
            w = self.cols(self.wl, (1.1, 6.2, 1.6, 1.5, 1.2, 1.2, 1.2))
            t = [[d.hcell(T(x), w[i]) for i, x in enumerate(("Réf.", "Recommandation", "Vulnérabilité", "Complexité",
                                                             "Charge", "Coût", "Priorité"))]]
            for v in retained:
                eff = [EFFORT.get(int(x), "¢¢£") for x in v["effort"]]
                t.append([d.cell(v["rec_ref"], w[0], b=True, jc="center"), d.cell(v["rec_title"], w[1]),
                          d.cell(v["ref"], w[2], jc="center")]
                         + [d.cell([[d.run(e, font="Wingdings 2")]], w[3 + i], jc="center") for i, e in enumerate(eff)]
                         + [d.cell(v["priority"], w[6], b=True, color=PRIO_COLOR.get(v["priority"]), jc="center")])
            d.table(w, t)
            self.caption(T("Synthèse des recommandations"))
            sz = 18
            d.p([d.run(T("Complexité, charge et coût : "), sz=sz), d.run("¢££", font="Wingdings 2", sz=sz),
                 d.run(T(" faible, "), sz=sz), d.run("¢¢£", font="Wingdings 2", sz=sz), d.run(T(" moyen, "), sz=sz),
                 d.run("¢¢¢", font="Wingdings 2", sz=sz), d.run(T(" élevé. Priorité : "), sz=sz),
                 d.run("+++", b=True, color=PRIO_COLOR["+++"], sz=sz), d.run(T(" à traiter en priorité, "), sz=sz),
                 d.run("++", b=True, color=PRIO_COLOR["++"], sz=sz), d.run(T(" à planifier, "), sz=sz),
                 d.run("+", b=True, color=PRIO_COLOR["+"], sz=sz),
                 d.run(T(" selon les ressources disponibles."), sz=sz)])
        d.section(self.landscape)

    def constats_of(self, group, hot, key="evidence"):
        """Constats d'un point de contrôle : lignes de preuve (ou de détail) regroupées en blocs exacts, une cause par
        ligne, projets audités nommés (constats.py) ; contrôle noté ligne par ligne : les plus graves d'abord, lignes
        non comptées en dernier (vln.with_criticality : colonne de tri, jamais affichée comme score ; « non comptée »
        marque une ligne de contexte)."""
        if key == "evidence":
            group = [(p, vln.with_criticality(r, self.cvss)) for p, r in group]
        cs = constats.of_check(group, hot, key, self.names)
        if key == "evidence":
            # les plus graves d'abord ; à égalité (et sans criticité), ordre d'apparition ; ligne comptée sans
            # jugement d'un point de contrôle qui juge : « non justifié » (constats.judged)
            cs.sort(key=lambda c: -vln.crit_of(dict(c["cause"]).get(vln.CRIT_COL)))
            constats.judged(cs)
        return cs

    def pick_constats(self, group, cs):
        """Constats affichés (--max-rows ; 0 : tous) : répartis entre les projets (production d'abord) selon le premier
        projet de chacun, les plus graves (criticité) puis ressources exposées ou liées à un chemin de privilèges en
        tête ; restitués dans l'ordre de constats_of. -> (constats, masqués, projets absents)"""
        per = {}
        for i, c in enumerate(cs):
            per.setdefault(c["projects"][0], []).append(i)
        firsts = list(per)
        order = sorted(range(len(firsts)), key=lambda k: (self.envs[firsts[k]][0] != "prod", k))
        limit = min(self.max_rows, len(cs)) if self.max_rows else len(cs)
        idx, picked = [0] * len(firsts), []
        while len(picked) < limit:
            for k in order:
                if idx[k] < len(per[firsts[k]]) and len(picked) < limit:
                    picked.append(per[firsts[k]][idx[k]])
                    idx[k] += 1
        shown = [cs[i] for i in sorted(picked)]
        seen = {p for c in shown for p in c["projects"]}
        unseen = [p for p, r in group if r.get("evidence") and p not in seen]
        return shown, len(cs) - len(shown), unseen

    def constat_cells(self, c, multi):
        """Cellules d'une ligne du tableau du rapport (for_word) : éléments un par ligne de texte, tous, écrits court,
        sans les attributs des comptes (constats.word_cell) ; textes entiers ; colonne des projets si multi. ->
        ({colonne: lignes}, {"names" : adresse raccourcie, ("attr", attribut) : attribut d'un compte omis, écrit dans
        le classeur annexe})"""
        T = self.tr
        cells, flags = {}, set()
        if multi:
            ps = c["projects"]
            cells["projets"] = [self.listing(ps)] if self.all_audited(ps) else [T.value(p) for p in ps]
        for k in c["cols"]:
            if plain.technical(c["id"], k) or k == vln.CRIT_COL:
                continue
            lines, short, dropped = constats.word_cell(T, c, k, self.names)
            if short:
                flags.add("names")
            flags.update(("attr", a) for a in dropped)
            cells[k] = lines
        return cells, flags

    @staticmethod
    def technical_cols(group) -> list:
        """Colonnes techniques d'un point de contrôle (plain.TECHNICAL) présentes dans ses lignes de preuve : classeur
        annexe seulement (sauf la fonction d'un compte, écrite nulle part : plain.annex_col)."""
        cid = group[0][1]["id"]
        out = []
        for _, r in group:
            for row in r.get("evidence") or []:
                if isinstance(row, dict):
                    out += [k for k in row if plain.technical(cid, k) and plain.annex_col(cid, k) and k not in out]
        return out

    def tables(self, v) -> list:
        """Lignes montrées de chaque point de contrôle d'une vulnérabilité, dans l'ordre du rapport : [(montrées,
        nombre masqué (--max-rows), projets absents, {point de contrôle précédent: constats non repris})]. Un constat
        dont chaque droit précis (même compte, même droit, même endroit) est déjà montré par un point de contrôle
        précédent, avec une criticité au moins égale, n'est pas repris (constats.repeat_of) ; seuls les écarts avérés
        (constats.word_kind) sont des lignes du rapport (constats.for_word), les lignes à vérifier ou de contexte
        restent au classeur annexe (off_rows)."""
        if id(v) in self._tables:
            return self._tables[id(v)]
        order = [g[0][1]["id"] for g in v["checks"]]
        seen, out, offs = {}, [], []
        for group in v["checks"]:
            kept, rep = [], {}
            for c in self.constats_of(group, v["hot"]):
                by = constats.repeat_of(c, seen, order)
                if by is not None:
                    rep[by] = rep.get(by, 0) + 1
                else:
                    kept.append(c)
            rows, off = [], {"check": 0, "context": 0}
            for c in constats.for_word(kept):
                kind = constats.word_kind(c)
                if kind == "risk":
                    rows.append(c)
                else:
                    off[kind] += 1
            shown, hidden, unseen = self.pick_constats(group, rows)
            constats.remember([b for c in shown for b in c["members"]], seen)
            out.append((shown, hidden, unseen, rep))
            offs.append(off)
        self._tables[id(v)] = out
        self._off[id(v)] = offs
        return out

    def off_rows(self, v) -> list:
        """Lignes de chaque point de contrôle d'une vulnérabilité laissées au classeur annexe :
        [{"check": à vérifier, "context": de contexte}] (tables)."""
        self.tables(v)
        return self._off[id(v)]

    def table_of(self, v, group):
        """Constats montrés d'un point de contrôle de la vulnérabilité (tables)."""
        return self.tables(v)[next(i for i, g in enumerate(v["checks"]) if g is group)]

    def truncated(self, group, v, multi) -> bool:
        """Tableau de constats incomplet (--max-rows, lignes réunies, comptes écrits court ou sans leurs attributs,
        colonnes du classeur annexe seulement) : preuve complète dans le classeur annexe."""
        shown, hidden, _, _ = self.table_of(v, group)
        off = self.off_rows(v)[next(i for i, g in enumerate(v["checks"]) if g is group)]
        by_row = self.by_row(shown, multi)
        return (bool(hidden) or bool(off["check"] or off["context"]) or bool(self.technical_cols(group))
                or any(len(c["members"]) > 1 for c in shown)
                or any(self.constat_cells(c, by_row)[1] for c in shown))

    @staticmethod
    def by_row(shown, multi) -> bool:
        """Projets écrits ligne par ligne (colonne « projets ») : rapport multi-projets dont les lignes du tableau
        n'ont pas toutes les mêmes projets."""
        return multi and len({tuple(c["projects"]) for c in shown}) > 1

    @staticmethod
    def detailed(group) -> int:
        """Lignes de détail d'un point de contrôle (ex. une par CVE retenue) : classeur annexe seulement."""
        return sum(len(r.get("details") or []) for _, r in group)

    @staticmethod
    def condensed(group, multi) -> bool:
        """Constats des projets résumés en une ligne (plus de deux constats différents) : le tableau des constats suit,
        une cause par ligne avec ses projets."""
        return multi and len({r["observed"] for _, r in group}) > 2 and any(r.get("evidence") for _, r in group)

    def annexed(self, v) -> bool:
        """Vulnérabilité dotée d'un classeur annexe (export.write_annexes) : commandes de vérification, tableau de
        constats incomplet ou détail."""
        multi = len(v["projects"]) > 1
        return any(self.truncated(g, v, multi) or self.detailed(g) or any(r.get("proof") for _, r in g)
                   for g in v["checks"])

    def details_sheet(self, group) -> str:
        """Feuille du détail d'un point de contrôle dans le classeur annexe."""
        return self.tr("{id} détail", id=group[0][1]["id"])

    def annex_file(self, v) -> str:
        """Nom du classeur annexe d'une vulnérabilité (export.write_annexes)."""
        return f"{self.annex}-{v['ref']}.xlsx"

    @staticmethod
    def word_cols(shown, cells) -> tuple:
        """Colonnes d'un tableau de constats du rapport Word : celles des lignes montrées, hors colonnes techniques
        (plain.TECHNICAL) et colonnes vides, au plus WORD_COLS (le jugement gardé, puis les premières dans l'ordre de
        la preuve). -> (colonnes, vrai si d'autres sont laissées au classeur annexe)"""
        cols = []
        for c in shown:
            cols += [k for k in c["cols"] if k not in cols and k != vln.CRIT_COL and not plain.technical(c["id"], k)]
        # colonne vide sur toutes les lignes (condition absente...) : omise
        cols = [k for k in cols if any(x for m, _ in cells for x in m.get(k) or ())]
        if len(cols) <= WORD_COLS:
            return cols, False
        judge = [k for k in cols if k in constats.JUDGE_KEYS]
        keep = set([k for k in cols if k not in judge][:WORD_COLS - len(judge)] + judge)
        return [k for k in cols if k in keep], True

    def evidence_table(self, group, multi, v, notes):
        """Tableau des constats d'un point de contrôle : ses écarts avérés seulement (tables), au plus --max-rows
        lignes, les plus graves d'abord, WORD_COLS colonnes essentielles (word_cols), comptes écrits court, listes à
        puces entières, sans score par ligne (le CVSS est celui de la vulnérabilité) ; jugement sur fond coloré
        (constats.tone) ; projets nommés au-dessus du tableau, ou sur une ligne qui précède les leurs quand ils
        diffèrent d'une ligne à l'autre. Le classeur annexe garde chaque bloc, toutes ses colonnes, valeurs exactes :
        la phrase qui le cite suit les constats de la vulnérabilité (annex_note) ; notes (ensemble complété) : notes
        de lecture déjà écrites pour la vulnérabilité."""
        d, T = self.d, self.tr
        shown, hidden, unseen, rep = self.table_of(v, group)
        if not shown:
            off = self.off_rows(v)[next(i for i, g in enumerate(v["checks"]) if g is group)]
            if off["check"] or off["context"]:
                d.p([d.run(T("Ces constats restent à vérifier ou relèvent du contexte : ils figurent dans le classeur "
                             "annexe {file} (feuille {sheet}).", file=self.annex_file(v), sheet=group[0][1]["id"]),
                           i=True, sz=18)])
            self.repeated_note(v, rep)
            return
        by_row = self.by_row(shown, multi)
        if multi and not by_row and set(shown[0]["projects"]) != {p for p, _ in group}:
            ps = shown[0]["projects"]
            d.p([d.run(T("Ce tableau porte sur {projects}.", projects=self.projects_prose(ps, True)), i=True, sz=18)],
                keep_next=True)
        cells = [self.constat_cells(c, False) for c in shown]
        cols, _ = self.word_cols(shown, cells)
        heads = [T.column(c) for c in cols]
        empty = [T.value("")]
        w = col_widths(self.wp - 300, heads, [{h: "\n".join(m.get(c) or empty) for h, c in zip(heads, cols)}
                                              for m, _ in cells])
        t = [[d.cell(h, w[i], fill=docx.HEADER_FILL, color="FFFFFF", b=True, sz=TABLE_SZ)
              for i, h in enumerate(heads)]]
        rows = list(zip(shown, cells))
        if by_row:
            # lignes de mêmes projets réunies, dans l'ordre de la première de chacun, sous la ligne qui les nomme
            at = {}
            for c, m in rows:
                at.setdefault(tuple(c["projects"]), []).append((c, m))
            rows = [x for xs in at.values() for x in xs]
        prev = None
        for c, (m, _) in rows:
            if by_row and tuple(c["projects"]) != prev:
                prev = tuple(c["projects"])
                t.append([d.cell(ucfirst(self.projects_prose(c["projects"], True)), sum(w), fill=PROJECTS_FILL,
                                 b=True, sz=TABLE_SZ, span=len(cols))])
            row = []
            for i, k in enumerate(cols):
                tone = constats.tone(c, k)
                fill, color = constats.TONE_COLORS[tone] if tone else (None, None)
                row.append(d.cell(m.get(k) or empty, w[i], fill=fill, color=color, b=bool(tone), sz=TABLE_SZ,
                                  valign="top", bullets=True))
            t.append(row)
        d.table(w, t)
        if "marks" not in notes and any(constats.PROJECT_ID in x or constats.PROJECT_NUMBER in x
                                        for m, _ in cells for ls in m.values() for x in ls):
            notes.update(("marks", "items"))
            d.p([d.run(T("PROJECT_ID et PROJECT_NUMBER désignent l'identifiant et le numéro de chaque projet de la ligne "
                         "(notation de la documentation Google Cloud), et un élément suivi de ses projets n'est relevé "
                         "que dans ceux-ci."), i=True, sz=18)])
        elif "items" not in notes and any(dict(it[1]).get(constats.ITEM_PROJECTS) for c in shown
                                          for it in c["whos"] + c["whats"]):
            notes.add("items")
            d.p([d.run(T("Un élément suivi de ses projets n'est relevé que dans ceux-ci."), i=True, sz=18)])
        self.repeated_note(v, rep)

    def annex_note(self, v):
        """Phrase unique qui cite le classeur annexe d'une vulnérabilité, après ses constats, avec ce que ses tableaux
        ne reprennent pas : constats au-delà de --max-rows, à vérifier, lignes de contexte, liste détaillée (le
        contenu commun des classeurs annexes est décrit une fois, dans la méthodologie)."""
        d, T = self.d, self.tr
        if not self.annexed(v):
            return
        hidden = check = context = detailed = 0
        for group, t, off in zip(v["checks"], self.tables(v), self.off_rows(v)):
            hidden += t[1]
            check += off["check"]
            context += off["context"]
            detailed += self.detailed(group)

        def count(n, one, many):
            return T(one) if n == 1 else f"{T.number(n)} {T(many)}"
        parts = []
        if hidden:
            parts.append(count(hidden, "un autre constat", "autres constats"))
        if check:
            parts.append(count(check, "un constat à vérifier", "constats à vérifier"))
        if context:
            parts.append(count(context, "une ligne de contexte", "lignes de contexte"))
        if detailed:
            parts.append(T("la liste détaillée ({rows})", rows=T.plural(detailed, "ligne", "lignes")))
        txt = (T("Le classeur annexe {file} donne le détail complet de ces constats, dont {parts} que les tableaux ne "
                 "reprennent pas.", file=self.annex_file(v), parts=T.join(parts)) if parts else
               T("Le classeur annexe {file} donne le détail complet de ces constats.", file=self.annex_file(v)))
        d.p([d.run(txt, i=True, sz=18)])

    def repeated_note(self, v, rep):
        """Constats non repris : déjà montrés par un point de contrôle précédent de la vulnérabilité (tables)."""
        d, T = self.d, self.tr
        for cid, n in rep.items():
            g = next(g for g in v["checks"] if g[0][1]["id"] == cid)
            title = T.typo(f"« {self.gap_label(v, g[0][1])} »")
            if n == 1:
                txt = T("Un constat de ce point de contrôle figure déjà dans le tableau {title} (même compte, même "
                        "droit, même endroit) et n'est donc pas repris ici.", title=title)
            else:
                txt = T("{n} constats de ce point de contrôle figurent déjà dans le tableau {title} (mêmes comptes, "
                        "mêmes droits, mêmes endroits) et ne sont donc pas repris ici.", n=n, title=title)
            d.p([d.run(txt, i=True, sz=18)])

    # ------------------------------------------------- vulnérabilité détaillée
    def gap_label(self, v, r0) -> str:
        """Écart d'un point de contrôle en clair (libellé du thème, capitale initiale) ; à défaut, son titre."""
        lab = self.tr.theme(v["theme"])["gaps"].get(r0["id"])
        return lab[:1].upper() + lab[1:] if lab else self.ck(r0, "title")

    def gap_clause(self, r0) -> str:
        """Écart d'un point de contrôle rédigé en proposition (« des VM s'exécutent avec… »), à placer après un mot de
        liaison (themes.PROSE) ; à défaut, le contrôle conforme cité."""
        p = self.tr.prose(r0["id"])
        if p:
            return p[0]
        return self.tr.typo(self.tr("le point de contrôle « {title} » n'est pas respecté", title=self.pass_title(r0)))

    def expected_sentence(self, r0) -> str:
        """Situation attendue d'un point de contrôle, en phrase (themes.PROSE) ; à défaut, le titre du contrôle
        conforme."""
        p = self.tr.prose(r0["id"])
        x = p[1] if p else self.pass_title(r0)
        return x if x.endswith((".", "!", "?")) else x + "."

    def projects_prose(self, ps, full=False) -> str:
        """Projets d'un constat dans une phrase : « le projet p », « les projets p et q », « les N projets audités »,
        « N projets » au-delà de trois, sauf liste complète demandée (full : note d'un tableau)."""
        T = self.tr
        if self.all_audited(ps):
            return T("les {n} projets audités", n=len(ps))
        if len(ps) == 1:
            return T("le projet {project}", project=ps[0])
        if len(ps) > 3 and not full:
            return T("{n} projets", n=len(ps))
        return T("les projets {projects}", projects=T.join(ps))

    def prose_name(self, it, c) -> str:
        """Élément d'un constat écrit court et précédé de son article, pour une phrase : « le groupe g », « le compte
        Compute Engine par défaut », « les identités du pool p… » ; un autre élément tel quel."""
        T = self.tr
        raw = it[0]
        head, sep, body = raw.partition(":")
        if sep and head in constats.NAMED_HEADS and body:
            return T("le " + constats.NAMED_HEADS[head], name=body)
        x = constats.short_name(T, raw, constats.item_projects(it, c), self.names)[0]
        if any(x == T(name) for _, _, name in constats.DEFAULT_ACCOUNTS):
            return T("le compte {name}", name=x)
        if head == "principalSet" and not x.startswith(T("toutes les identités du pool {pool}", pool="")):
            return T("les {name}", name=x) if x != raw else x
        if head == "principal" and x != raw:
            return T("l'{name}", name=x)
        return x

    def example(self, c) -> tuple:
        """Ligne d'un tableau de constats écrite dans une phrase : « le groupe g sur c » (le premier élément de chaque
        côté), sinon chacun de ses éléments -> (textes, vrai si un côté en a d'autres)."""
        T = self.tr
        if c["whos"] and c["whats"]:
            x = T("{who} sur {what}", who=self.prose_name(c["whos"][0], c), what=self.prose_name(c["whats"][0], c))
            return [x], len(c["whos"]) > 1 or len(c["whats"]) > 1
        return [self.prose_name(it, c) for it in c["whos"] or c["whats"]], False

    def examples(self, v, group, n, seen) -> tuple:
        """Éléments des écarts avérés (constats.word_kind : lignes des tableaux du rapport) des constats d'un point de
        contrôle, de la plus grave à la moins grave, écrits dans une phrase (example) : les n premiers, distincts, hors
        ceux déjà cités pour la même vulnérabilité (seen, complété) -> (éléments, vrai s'il y en a d'autres)."""
        out, more = [], False
        for c in constats.for_word(self.constats_of(group, v["hot"])):
            if constats.word_kind(c) != "risk":
                continue
            xs, cut = self.example(c)
            more = more or cut
            for x in xs:
                if x in seen:
                    more = True
                elif x not in out:
                    out.append(x)
        more = more or len(out) > n
        seen.extend(out[:n])
        return out[:n], more

    def examples_note(self, v, group, n, seen) -> str:
        """Exemples d'un point de contrôle entre parenthèses, après son écart : « (web-1 et db-legacy) », « (par
        exemple, le groupe g sur c) » quand il y en a d'autres ; vide sans élément."""
        T = self.tr
        xs, more = self.examples(v, group, n, seen)
        if not xs:
            return ""
        return " (" + (T("par exemple, ") if more else "") + T.join(xs) + ")"

    def lead(self, v):
        """Paragraphe d'ouverture d'une vulnérabilité : le message du thème, en gras, puis les écarts des points de
        contrôle les plus graves (LEAD_MAX) avec des exemples tirés des tableaux, le nombre des autres et le risque,
        en phrases liées."""
        d, T = self.d, self.tr
        links = (T("En particulier, "), T("Par ailleurs, "), T("De plus, "))
        seen = []
        parts = [links[i] + self.gap_clause(group[0][1]) + self.examples_note(v, group, EXAMPLES_LEAD, seen) + "."
                 for i, group in enumerate(v["checks"][:LEAD_MAX])]
        others = len(v["checks"]) - LEAD_MAX
        if others == 1:
            parts.append(T("Un autre écart est détaillé plus bas."))
        elif others > 1:
            parts.append(T("Les {n} autres écarts sont détaillés plus bas.", n=T.number(others)))
        parts.append(T.theme(v["theme"])["risk"].replace("**", ""))
        d.p([d.run(T.message(v["theme"]), b=True), d.run(" " + " ".join(parts))])

    def finding(self, group, multi, v):
        """Constat d'un point de contrôle en phrases : situation attendue, « Or, » l'écart relevé avec son constat (par
        projet : les projets au constat identique regroupés ; au-delà de deux constats différents, un tableau par
        projet, ou le nombre de constats distincts quand le tableau des constats les montre), puis sa raison."""
        d, T = self.d, self.tr
        r0 = group[0][1]
        gap = self.gap_clause(r0)

        def obs(x):
            x = T.observed(x)
            return f" ({x})" if x else ""
        table = None
        if not multi:
            found = T("Or, {gap}", gap=gap) + obs(r0["observed"]) + "."
        else:
            same = {}
            for p, r in group:
                same.setdefault(r["observed"], []).append(p)
            ps = [p for p, _ in group]
            if self.condensed(group, multi):
                shown, hidden, _, _ = self.table_of(v, group)
                n = len(shown) + hidden or len(self.constats_of(group, v["hot"]))
                found = T("Or, dans {projects}, {gap} ({constats}, présentés dans le tableau ci-dessous).",
                          projects=self.projects_prose(ps), gap=gap,
                          constats=T.plural(n, "constat distinct", "constats distincts"))
            elif len(same) == 1:
                found = T("Or, dans {projects}, {gap}", projects=self.projects_prose(ps), gap=gap) + obs(
                    r0["observed"]) + "."
            elif len(same) == 2:
                (o1, p1), (o2, p2) = same.items()
                found = T("Or, {gap} dans {first} et dans {second}.", gap=gap,
                          first=self.projects_prose(p1) + obs(o1), second=self.projects_prose(p2) + obs(o2))
            else:
                found = T("Or, {gap} dans plusieurs projets, avec un constat propre à chacun, présenté ci-dessous.",
                          gap=gap)
                table = same
        text = self.expected_sentence(r0) + " " + found
        if r0.get("rationale"):
            text += " " + T("En effet, ") + lower_det(self.ck(r0, "rationale"))
        d.p(text, keep_next=True)
        if table:
            w = self.cols(self.wp - 300, (3, 7))
            t = [[d.cell(T(x), w[i], fill=docx.HEADER_FILL, color="FFFFFF", b=True, sz=16) for i, x in
                  enumerate(("Projet", "Constat"))]]
            for o, ps in table.items():
                t.append([d.cell(ps, w[0], sz=16, valign="top"), d.cell(T.observed(o), w[1], sz=16, valign="top")])
            d.table(w, t)

    def observation(self, v):
        """Observation : paragraphe d'ouverture (lead), fonctionnement normal, contexte du score, puis le constat de
        chaque point de contrôle (écart en titre court, constat rédigé, tableau des constats), enfin la phrase qui
        cite le classeur annexe (annex_note)."""
        d, T = self.d, self.tr
        self.lead(v)
        for x in T.normal(v["theme"], v["failed"]):
            d.p(d.rich(x))
        ctx = [f[2] for f in v["factors"]]
        if ctx:
            d.p(d.rich(" ".join(ctx)))
        r = v["risk"]
        adj = self.adjustments(v)
        if adj:
            d.p(d.rich(T("Le score de base ({id}) a été ajusté pour tenir compte des éléments suivants : {factors}.",
                         id=v["rep"]["id"], factors=T(" ; ").join(T.cvss_factor(a) for a in adj))))
        if r["env"] and self.shows_risk(v):
            d.p(d.rich(T("Le score CVSS environnemental s'établit à {score}, pour un score de base de {base}, compte "
                         "tenu des éléments de contexte suivants : {factors}.", score=f"{r['score']:.1f}",
                         base=f"{r['base_score']:.1f}",
                         factors=T(" ; ").join(T.cvss_factor(f) for f in r["factors"]))))
        multi = len(v["projects"]) > 1
        d.p([d.emph(T("Constats détaillés"))], keep_next=True, spacing=(240, 0))
        notes = set()
        for group in v["checks"]:
            d.p([d.run(self.gap_label(v, group[0][1]), b=True)], keep_next=True, spacing=(200, 60))
            self.finding(group, multi, v)
            self.evidence_table(group, multi, v, notes)
        self.annex_note(v)

    def proof_sheet(self) -> str:
        """Feuille des commandes de vérification du classeur annexe d'une vulnérabilité."""
        return self.tr("Vérification")

    def recommendation(self, v, info):
        """Recommandation en phrases impersonnelles : une mesure par point de contrôle, du plus grave au moins grave,
        avec les éléments à traiter en premier, chacun cité une fois (« Il est recommandé en priorité de…, en commençant
        par… », « Il convient ensuite de… », « Enfin, … ») ; sans mesure propre aux points de contrôle, le modèle cible
        du thème. Vulnérabilité informative : mesures envisageables, sans élément."""
        d, T = self.d, self.tr
        acts = [(g, self.tr.prose(g[0][1]["id"])) for g in v["checks"]]
        acts = [(g, p[2]) for g, p in acts if p]
        n, seen = len(acts), []
        middles = (T("Il convient ensuite de "), T("Il est également recommandé de "), T("Par ailleurs, il convient de "),
                   T("Il est en outre recommandé de "), T("Il convient aussi de "))
        for i, (group, action) in enumerate(acts):
            if info:
                lead = (T("Ce point est signalé à titre informatif. Il peut toutefois être envisagé de ") if i == 0
                        else T("Enfin, il peut être envisagé de ") if i == n - 1
                        else T("Il peut également être envisagé de "))
                xs = []
            else:
                lead = (T("Il est recommandé en priorité de ") if i == 0
                        else T("Enfin, il est recommandé de ") if i == n - 1
                        else middles[(i - 1) % len(middles)])
                xs = self.examples(v, group, EXAMPLES_REC, seen)[0]
            d.p(T.de(lead, action) + (T(", en commençant par {items}", items=T.join(xs)) if xs else "") + ".")
        if not acts and not info:
            rec = T.theme(v["theme"])["rec_text"]
            rec = "**" + lcfirst(rec[2:]) if rec.startswith("**") else lcfirst(rec)
            d.p(d.rich(T.de(T("Il est recommandé de "), rec)))

    def vulnerabilities(self):
        d, T = self.d, self.tr
        if not self.vlns:
            return
        d.h(1, T("Vulnérabilités détaillées"))
        for v in self.vlns:
            info = v["decision"] != "vln"
            d.h(2, f"{v['ref']} [{self.tag(v)}]{T(' : ')}{v['title']}", page_break=v is not self.vlns[0])
            d.h(3, T("Observation"))
            self.observation(v)
            d.h(3, T("Recommandation"))
            self.recommendation(v, info)
            d.h(3, T("Synthèse de la vulnérabilité"))
            self.mapping(v, info)

    def mapping(self, v, info):
        d, T = self.d, self.tr
        w = self.cols(self.wp - 300, (5.1, 4))
        r = v["risk"]
        if not self.shows_risk(v):
            cv = d.cell(T("N/A (INFO)"), w[1], fill=RISK_FILL["info"][0], jc="center")
        else:
            fill, fg = RISK_FILL[r["rating"]]
            lines = ([f"{r['score']:.1f} ({T(RISK_LABEL[r['rating']])})", r["vector"]] if r["score"] is not None
                     else [T("N/A (sévérité {level})", level=T(RISK_LABEL[r["rating"]]).lower())])
            if r["env"]:
                lines.append(T("score de base : {score}", score=f"{r['base_score']:.1f}"))
            cv = d.cell(lines, w[1], fill=fill, color=fg, jc="center")
        rec = d.cell("N/A" if info else f"{v['rec_ref']}{T(' : ')}{v['rec_title']}", w[0])
        prio = d.cell("N/A" if info else v["priority"], w[1], b=not info, jc="center",
                      color=None if info else PRIO_COLOR.get(v["priority"]))
        ps = v["projects"]
        # liste complète : un projet par ligne, au-delà à la suite ; tous les projets audités : leur nombre
        scope = self.listing(ps) if self.all_audited(ps) else ps if len(ps) <= 8 else ", ".join(ps)
        rows = [[d.hcell(f"{v['ref']}{T(' : ')}{v['title']}", sum(w), span=2)],
                [d.hcell(T("Périmètre"), w[0]), d.hcell("CVSS", w[1])],
                [d.cell(scope, w[0]), cv],
                [d.hcell(T("Recommandation"), w[0]), d.hcell(T("Priorité"), w[1])],
                [rec, prio]]
        d.table(w, rows, keep=True)

    def observations(self):
        d, T = self.d, self.tr
        d.h(1, T("Observations par domaine"), page_break=True)
        d.p(T("Cette section présente, pour chaque domaine audité, les points de contrôle conformes et l'appréciation "
              "d'ensemble, y compris lorsque aucune vulnérabilité n'a été relevée. Un point de contrôle n'est jugé "
              "conforme que s'il l'est sur l'ensemble des projets où il s'applique.")
            + (T(" Les annexes (chapitre {chap}) détaillent les points de contrôle non évalués et les observations "
                 "complémentaires.", chap=self.chap["annex"]) if "annex" in self.chap else ""))
        vref = {}
        for v in self.vlns:
            for group in v["checks"]:
                vref.setdefault(group[0][1]["id"], v)
        w = self.cols(self.wp, (2.4, 6, 1.8))
        t = [[d.hcell(T(x), w[i]) for i, x in enumerate(("Domaine", "Observation", "Statut"))]]
        for sid, name in SECTIONS:
            items = sorted((a for a in self.agg.values() if a["section"] == sid), key=lambda a: a["id"])
            ok = [a for a in items if a["status"] == "pass"]
            ko = [a for a in items if a["status"] == "fail"]
            obs = [a for a in items if a["status"] == "info"]
            miss = [a for a in items if a["missing"]]
            n_eval = len(ok) + len(ko)
            if not n_eval and not obs:
                if miss:
                    status, text = "ne", T("Les données de ce domaine n'ont pas pu être lues (voir annexe) ; aucun "
                                           "constat n'est formulé.")
                else:
                    status, text = "na", T("Aucune ressource de ce domaine sur le périmètre.")
            else:
                hi = [a for a in ko if a["rating"] in ("critical", "high") and vref.get(a["id"]) and
                      vref[a["id"]]["decision"] == "vln"]
                status = "ko" if hi else "partial" if ko else "pe" if miss else "ok" if n_eval else "obs"
                parts = []
                if n_eval:
                    conf = (T.plural(len(ok), "point de contrôle conforme", "points de contrôle conformes") if ok
                            else T("Aucun point de contrôle conforme"))
                    parts.append(T("{conf} sur {n}.", conf=conf, n=n_eval))
                if ok:
                    titles = [self.pass_title(a) for a in ok]
                    parts.append(T("Conformes : {items}.", items=T(" ; ").join(titles[:6])
                                   + (T(" ; …") if len(titles) > 6 else "")))
                if ko:
                    refs = sorted({vref[a["id"]]["ref"] for a in ko if a["id"] in vref})
                    if refs:
                        parts.append(T("Écarts : voir {refs}.", refs=", ".join(refs)))
                if obs:
                    parts.append(T("{obs} en annexe.", obs=T.plural(len(obs), "observation complémentaire",
                                                                    "observations complémentaires")))
                if miss:
                    parts.append(T("{miss} sur tout ou partie du périmètre (voir annexe).",
                                   miss=T.plural(len(miss), "point de contrôle non évalué",
                                                 "points de contrôle non évalués")))
                text = " ".join(parts)
            lab, fill = STATUS[status]
            t.append([d.cell(T.section(sid, name), w[0], b=True, color=ACCENT, font=docx.FONT), d.cell(text, w[1]),
                      d.cell(T(lab), w[2], fill=fill, jc="center", b=True, font=docx.FONT)])
        d.table(w, t)
        self.caption(T("Observations par domaine"))

    def project_lines(self, pairs) -> list[str]:
        """[(projet, texte)] -> lignes « projet : texte », projets au texte identique regroupés."""
        if len(self.entries) == 1:
            return [t for _, t in pairs]
        same = {}
        for p, txt in pairs:
            same.setdefault(txt, []).append(p)
        return [f"{', '.join(ps)}{self.tr(' : ')}{txt}" for txt, ps in same.items()]

    def annexes(self):
        if "annex" not in self.chap:
            return
        d, T = self.d, self.tr
        d.h(1, T("Annexes"), page_break=True)
        if self.missing:
            d.h(2, T("Points de contrôle non évalués"))
            d.p(T("Les points de contrôle suivants n'ont pas pu être évalués, faute de droits de lecture ou de données. "
                  "Ils ne donnent lieu à **aucun constat**, ni conforme ni en écart. Leur évaluation nécessite les "
                  "droits de lecture ou l'activation des API indiquées dans la colonne « Cause »."))
            w = self.cols(self.wp, (2.3, 4.2, 2.6, 2.2))
            t = [[d.hcell(T(x), w[i]) for i, x in enumerate(("Domaine", "Point de contrôle", "Projets", "Cause"))]]
            for sid, name in SECTIONS:
                rows = [a for a in self.missing if a["section"] == sid]
                if not rows:
                    continue
                all_sec = [a for a in self.agg.values() if a["section"] == sid]
                same = {(tuple(sorted(a["missing"])), tuple(sorted(set(a["missing"].values())))) for a in rows}
                if len(rows) > 3 and len(rows) == len(all_sec) and len(same) == 1 and \
                        all(a["status"] == "ne" for a in rows):
                    # domaine entièrement non évalué, pour les mêmes projets et la même cause : une seule ligne
                    rows = [{"title": T("Ensemble du domaine ({n} points de contrôle)", n=len(rows)),
                             "missing": rows[0]["missing"]}]
                for i, a in enumerate(rows):
                    causes = sorted({T(COV_CAUSE.get(x, x)) for x in a["missing"].values()})
                    t.append([d.cell(T.section(sid, name), w[0], b=True, color=ACCENT, font=docx.FONT, valign="top",
                                     vmerge=("restart" if i == 0 else "continue") if len(rows) > 1 else None),
                              d.cell(self.ck(a, "title") if "id" in a else a["title"], w[1]),
                              d.cell(self.projects_label(sorted(a["missing"])), w[2]), d.cell(", ".join(causes), w[3])])
            d.table(w, t)
            self.caption(T("Points de contrôle non évalués"))
        if self.observations_info:
            d.h(2, T("Observations complémentaires"), page_break=bool(self.missing))
            d.p(T("Les points suivants ne constituent pas des écarts. Ils décrivent des éléments relevés pendant "
                  "l'audit, **à examiner par les équipes** : inventaires, findings d'outils de sécurité, éléments dont "
                  "l'appréciation dépend du contexte."))
            w = self.cols(self.wp, (2.3, 3.6, 5.4))
            t = [[d.hcell(T(x), w[i]) for i, x in enumerate(("Domaine", "Point de contrôle", "Observation"))]]
            prev = None
            for i, a in enumerate(self.observations_info):
                lines = self.project_lines([(p, T.observed(r["observed"])) for p, r in a["results"]
                                            if r["status"] == "INFO"])
                nxt = self.observations_info[i + 1]["section"] if i + 1 < len(self.observations_info) else None
                vm = None if a["section"] not in (prev, nxt) else "continue" if a["section"] == prev else "restart"
                t.append([d.cell(T.section(a["section"], SECTION_NAME.get(a["section"], a["section"])), w[0], b=True,
                                 color=ACCENT, font=docx.FONT, valign="top", vmerge=vm),
                          d.cell(self.ck(a, "title"), w[1]), d.cell(lines, w[2])])
                prev = a["section"]
            d.table(w, t)
            self.caption(T("Observations complémentaires"))

    # ------------------------------------------------------------- assemblage
    def cover_fallback(self):
        d, T = self.d, self.tr
        title = self.m.get("title") or T("Rapport d'audit")
        out = [d.para([d.run(title)], "title"),
               d.para([d.run(T("Revue de configuration de sécurité de {scope}", scope=self.scope), sz=32)]),
               d.para([d.run(self.client[:1].upper() + self.client[1:], b=True)]),
               d.para([d.run(T.date(self.date))])]
        for a in self.m.get("authors") or []:
            if a.get("name"):
                out.append(d.para([d.run(" – ".join(x for x in (a.get("name"), a.get("role"), a.get("email")) if x))]))
        out.append('<w:p><w:r><w:br w:type="page"/></w:r></w:p>')
        return out

    def build(self):
        T = self.tr
        self.doc_control()
        self.d.section(self.tpl.first_sect)
        self.d.toc(T("Sommaire"), T("Sommaire à mettre à jour : clic droit, puis « Mettre à jour les champs »."))
        self.introduction()
        self.executive_summary()
        self.summary_tables()
        self.vulnerabilities()
        self.observations()
        self.annexes()
        repl = {k: v for k, v in (self.m.get("cover") or {}).items() if isinstance(v, str)}
        tokens = {"[APPNAME]": self.scope, "[APP NAME]": self.scope, "[CLIENT]": self.client,
                  docx.DATE_TOKEN: T.date(self.date)}
        core = self.tpl.parts.get("docProps/core.xml", b"").decode("utf-8")
        cur = re.search(r"<dc:title>(.*?)</dc:title>", core, re.S)
        title = self.m.get("title") or (docx.replace_plain(docx.replace_plain(cur.group(1), repl), tokens)
                                        if cur else "")
        authors = ", ".join(txt(a, "name") for a in self.m.get("authors") or [] if a.get("name"))
        props = {"title": docx.unesc(title or "") or T("Rapport d'audit"), "author": authors or None,
                 "subject": T("Revue de configuration de sécurité de {scope}", scope=self.scope),
                 "date": f"{self.date[:10]}T00:00:00Z", "publish": f"{self.date[:10]}T00:00:00"}
        return self.d.build(repl, props, cover_extra=self.cover_fallback(), images=self.m.get("cover_images") or {},
                            tokens=tokens)

    def warnings(self) -> list[str]:
        """Points à vérifier avant diffusion : couverture, limite --max-vln, page de garde du modèle."""
        out = []
        if self.missing:
            out.append(f"{len(self.missing)} point(s) de contrôle non évalué(s) faute de droits ou de données "
                       f"({self.unevaluated:.0%} des évaluations) : listés en annexe du rapport")
        if self.level == "Non déterminé":
            out.append("niveau global non déterminé : plus d'un quart des points de contrôle n'a pas pu être évalué")
        capped = [v["ref"] for v in self.vlns if v["capped"]]
        if capped:
            out.append(f"--max-vln : {len(capped)} thème(s) au-dessus du seuil relégué(s) en informatif, risque "
                       "conservé : " + ", ".join(capped))
        imgs = self.m.get("cover_images") or {}
        kept = [i for i in self.tpl.cover_images() if i not in imgs or imgs[i] == i]  # « garder » : choix explicite
        if kept:
            out.append("page de garde : image(s) du modèle conservée(s), à vérifier (logo client ?) : "
                       + ", ".join(kept) + " ; dans « cover_images » de mission.json : chemin d'une autre image, "
                       "\"\" pour la retirer ou \"garder\"")
        labels = self.tpl.labels()
        if labels:
            names = [x for x in labels if x]
            out.append("étiquette de sensibilité du modèle conservée" + (f" (« {' », « '.join(names)} »)" if names
                                                                        else "")
                       + " : la changer dans Word (Accueil > Confidentialité) si elle ne correspond pas au client")
        cov = self.m.get("cover") or {}
        same = [t for t in self.tpl.cover_texts() if cov.get(t, t) == t]
        if same:
            where = ("dans « cover »" if cov else "(aucune clé « cover » dans la fiche de mission : "
                     "gcpaudit report --init-mission <fiche> -t <modèle>)")
            out.append(f"page de garde : {len(same)} texte(s) du modèle laissé(s) tel(s) quel(s) {where} : "
                       + " | ".join(same[:6]) + (" | …" if len(same) > 6 else ""))
        for i, o in enumerate(self.m.get("cvss_overrides") or [], 1):
            hit = any(r["status"] == "FAIL" and any(overrides_for([o], e["ctx"].p, r["id"], x)
                                                    for _, x in scored_parts(r["id"], r) or [(0, r)])
                      for e in self.entries for r in e["results"])
            if not hit:
                out.append(f"cvss_overrides n°{i} ({o.get('check')}) : aucun constat concerné (contrôle conforme, "
                           "autre projet ou ressource non couverte par « resources ») ; surcharge sans effet")
        for k in self.m.get("trusted_identities") or {}:
            hit = any(r["status"] == "FAIL" and any(trusted_match(k, row.get(c)) for row in r["evidence"]
                                                    if isinstance(row, dict) for c in TRUSTED_CHECKS[r["id"]])
                      for e in self.entries for r in e["results"] if r["id"] in TRUSTED_CHECKS)
            if not hit:
                out.append(f"trusted_identities : {k} ne correspond à aucune identité externe ni à aucun compte de "
                           "service d'un autre projet relevé ; déclaration sans effet")
        for k in profiles.pending_profiles(self.m.get("identity_profiles")):
            out.append(f"identity_profiles : {k} sans justification (« why ») : déclaration ignorée")
        for k in profiles.valid_profiles(self.m.get("identity_profiles")):
            if self.entries and all(k in profiles.unmatched(e["ctx"]) for e in self.entries):
                out.append(f"identity_profiles : {k} ne correspond à aucun compte de service des collectes ; "
                           "déclaration sans effet")
        for p in self.m.get("security_requirements") or {}:
            if p != "*" and p not in self.envs:
                out.append(f"security_requirements : projet {p} absent des collectes ; exigences sans effet")
        for p, (env, src) in self.envs.items():
            if src.startswith("mission (valeur"):
                out.append(f"environnement de {p} : {src} ; valeurs reconnues : prod, nonprod et leurs synonymes "
                           "(production, dev, test, recette, preprod, hors production...)")
        for e in self.entries:
            c = e["ctx"]
            if c.meta.get("interrupted") or c.meta.get("auth_failed"):
                out.append(f"{c.p} : collecte interrompue (Ctrl+C ou session expirée) : données partielles, "
                           "signalées dans les limites du rapport")
            pc = partial_calls(c.calls)
            if pc:
                out.append(f"{c.p} : {len(pc)} jeu(x) de données lu(s) en partie : " + ", ".join(pc[:5])
                           + (" …" if len(pc) > 5 else ""))
        if self.tr.missing:
            out.append(f"traduction ({self.tr.lang}) : {len(self.tr.missing)} texte(s) laissé(s) en français : "
                       + " | ".join(sorted(self.tr.missing)[:4]) + (" | …" if len(self.tr.missing) > 4 else ""))
        return out

    def write(self, path):
        parts = self.build()
        docx.write(path, parts, self.tpl.order)
        return path

    def explain(self) -> list[str]:
        out = []
        for v in self.vlns:
            dec = "VLN " if v["decision"] == "vln" else "CAP " if v["capped"] else "INFO"
            out.append(f"{v['ref']} {dec} {v['theme'].id:<8} score {v['score']:>5.1f} (risque {v['base']:.1f}"
                       + (f", CVSS de base {v['risk']['base_score']:.1f}" if v["risk"]["env"] else "")
                       + f") {v['title']}")
            for name, delta, _ in v["factors"]:
                out.append(f"        {delta:+.2f} {name}")
            out.append("        contrôles : " + ", ".join(
                f"{g[0][1]['id']}×{len(g)}" if len(g) > 1 else g[0][1]["id"] for g in v["checks"]))
        return out
