"""Export tabulaire des vulnérabilités du rapport Word : CSV et classeur Excel (.xlsx).

Une ligne par vulnérabilité (VLN), dans l'ordre du rapport : référence, titre, statut, périmètre, nombre d'éléments
concernés et risque affiché (même règle que le rapport : score CVSS de la version choisie avec --cvss, environnemental
lorsque le contexte en définit un, de base sinon, à défaut la sévérité du point de contrôle ; aucun risque pour une
vulnérabilité informative), le score de base, les ajustements du score de base et les raisons du score
environnemental, puis le vecteur CVSS décomposé (une colonne par métrique de base, valeur effective : la valeur
modifiée par le contexte est notée « (MAV:A) » ; 8 en 3.0 et 3.1, 11 en 4.0 ; puis les exigences de sécurité CR, IR,
AR), le contrôle qui porte le score, les contrôles concernés, la recommandation et sa priorité. Les textes suivent la langue du rapport (--lang).

CSV : UTF-8 avec BOM et fins de ligne CRLF ; séparateur « ; » et virgule décimale en français (ouverture directe dans
un Excel français), « , » et point décimal en anglais ; une cellule qui commence par = + - @ est préfixée d'une
apostrophe (injection de formule), sauf une priorité faite des seuls « + ». Classeur : une feuille, en-tête figé avec
filtre automatique, score numérique,
couleurs du risque et de la priorité du rapport Word. Sorties reproductibles (dates fixes dans l'archive).

Classeurs annexes (écrits à chaque rapport Word) : un par vulnérabilité dont un tableau de constats est incomplet
(--max-rows, listes ou textes coupés) ou dont un point de contrôle a un détail, « <rapport>-VLN03.xlsx » à côté du
rapport ; une feuille par point de contrôle (nom : identifiant du contrôle, cité par la note du tableau), une ligne par
cause comme dans le rapport (constats.py : éléments et projets listés, chaque combinaison vérifiée dans chaque projet de
la ligne), projets en première colonne, valeurs complètes et traduites comme dans le rapport, colonne « aussi dans »
(autres points de contrôle de la vulnérabilité qui relèvent un même fait) ; titre en ligne 1, en-tête figé avec filtre
automatique.
"""
from __future__ import annotations

import os
import re

from . import constats, cvss as C
from .docx import esc, write as write_zip
from .report_word import PRIO_COLOR, RISK_FILL, RISK_LABEL, cut
from .vln import CRIT_COL, NOT_COUNTED, cvss_label

# colonnes fixes (avant et après les métriques CVSS) : (en-tête, largeur Excel, style de cellule)
HEAD = (("Réf.", 8, "center"), ("Vulnérabilité", 48, "text"), ("Statut", 12, "center"), ("Périmètre", 28, "text"),
        ("Éléments concernés", 11, "center"), ("Risque", 10, "risk"), ("Origine du risque", 16, "text"),
        ("Version CVSS", 13, "center"), ("Score CVSS", 8, "score"), ("Vecteur CVSS", 46, "text"),
        ("Score de base", 8, "score"), ("Ajustements CVSS", 48, "text"), ("Contexte CVSS", 48, "text"))
TAIL = (("Contrôle de référence", 12, "center"), ("Contrôles concernés", 24, "text"), ("Recommandation", 48, "text"),
        ("Priorité", 9, "prio"))
METRIC_WIDTH = 16
FORMULA_START = ("=", "+", "-", "@", "\t", "\r")


def metrics_of(version: str) -> tuple:
    """Métriques décomposées : métriques de base de la version, puis exigences de sécurité."""
    return (C.ORDER40 if version == "4.0" else C.ORDER31) + C.REQS


def columns(rep) -> list:
    """[(en-tête, largeur, style)] dans la langue du rapport, métriques de la version CVSS choisie."""
    T = rep.tr
    return ([(T(h), w, s) for h, w, s in HEAD]
            + [(f"{m}{T(' : ')}{T(C.METRIC_LABEL[m])}", METRIC_WIDTH, "center") for m in metrics_of(rep.cvss)]
            + [(T(h), w, s) for h, w, s in TAIL])


def metric_cell(T, m: dict, k: str) -> str:
    """Valeur effective d'une métrique : « Réseau (N) », valeur modifiée par le contexte « Adjacent (MAV:A) »,
    exigence « Basse (L) » ; vide si la métrique n'est pas définie."""
    mod = m.get("M" + k, "X")
    if mod != "X":
        return f"{T(C.value_label(k, mod))} (M{k}:{mod})"
    v = m.get(k, "X")
    return "" if v == "X" else f"{T(C.value_label(k, v))} ({v})"


def rows(rep) -> list:
    """Une ligne par vulnérabilité : (cellules, niveau de risque affiché, priorité). Cellules : texte, entier (éléments
    concernés), flottant (score) ou "" (vide)."""
    T, order = rep.tr, metrics_of(rep.cvss)
    out = []
    for v in rep.vlns:
        retained = v["decision"] == "vln"
        shown = rep.shows_risk(v)
        r = v["risk"]
        scored = shown and r["score"] is not None
        m = C.parse(r["vector"]) if scored else {}
        env = scored and r["env"]
        cells = [v["ref"], v["title"], T("Retenue") if retained else T("Informative"), ", ".join(v["projects"]),
                 v["n_items"], T(RISK_LABEL[r["rating"]]) if shown else T("Info"),
                 ((T("CVSS environnemental") if env else T("CVSS")) if scored else T("Sévérité du point de contrôle"))
                 if shown else "",
                 cvss_label(rep.cvss, env) if scored else "", float(r["score"]) if scored else "",
                 r["vector"] if scored else "", float(r["base_score"]) if scored else "",
                 T(" ; ").join(T.cvss_factor(a) for a in rep.adjustments(v)),
                 T(" ; ").join(T.cvss_factor(f) for f in r["factors"]) if env else ""]
        cells += [metric_cell(T, m, k) for k in order]
        cells += [v["rep"]["id"] if shown else "", ", ".join(v["failed"]),
                  f"{v['rec_ref']}{T(' : ')}{v['rec_title']}" if retained else "",
                  v["priority"] if retained else ""]
        out.append((cells, r["rating"] if shown else "info", v["priority"] if retained else ""))
    return out


# ----------------------------------------------------------------- CSV
def csv_cell(x, sep: str, decimal: str) -> str:
    if isinstance(x, float):
        s = f"{x:.1f}".replace(".", decimal)
    elif isinstance(x, int):
        s = str(x)
    else:
        s = str(x)
        if s.startswith(FORMULA_START) and s.strip("+"):  # « +++ » (priorité) ne forme aucune formule
            s = "'" + s
    if sep in s or '"' in s or "\r" in s or "\n" in s:
        s = '"' + s.replace('"', '""') + '"'
    return s


def csv_bytes(rep) -> bytes:
    fr = rep.tr.fr
    sep, decimal = (";", ",") if fr else (",", ".")
    lines = [sep.join(csv_cell(h, sep, decimal) for h, _, _ in columns(rep))]
    lines += [sep.join(csv_cell(x, sep, decimal) for x in cells) for cells, _, _ in rows(rep)]
    return ("\ufeff" + "\r\n".join(lines) + "\r\n").encode("utf-8")


def write_csv(rep, path) -> None:
    with open(path, "wb") as f:
        f.write(csv_bytes(rep))


# ----------------------------------------------------------------- classeur Excel
XML_HEAD = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
NS_MAIN = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
NS_REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
NS_PKG = "http://schemas.openxmlformats.org/package/2006/relationships"
FONT = '<sz val="11"/>{color}<name val="Aptos Narrow"/><family val="2"/>'
RATINGS = ("critical", "high", "medium", "low", "info", "none")
PRIOS = ("+++", "++", "+")
# styles de cellule (index cellXfs) : 0 défaut, 1 en-tête, 2 texte, 3 centré, 4 score, 5.. risque, puis priorité
STYLE = {"header": 1, "text": 2, "center": 3, "score": 4}
STYLE.update({f"risk:{r}": 5 + i for i, r in enumerate(RATINGS)})
STYLE.update({f"prio:{p}": 5 + len(RATINGS) + i for i, p in enumerate(PRIOS)})
STYLE["title"] = 5 + len(RATINGS) + len(PRIOS)  # titre d'une feuille annexe (classeurs annexes seulement)
# jugement coloré (verdict, écart) d'une feuille annexe : constats.TONES
TONES = ("risk", "check", "ok")
STYLE.update({f"tone:{t}": STYLE["title"] + 1 + i for i, t in enumerate(TONES)})


def col_letter(i: int) -> str:
    """0 -> A, 25 -> Z, 26 -> AA."""
    s = ""
    i += 1
    while i:
        i, r = divmod(i - 1, 26)
        s = chr(65 + r) + s
    return s


def styles_xml(title=False) -> str:
    fonts = [FONT.format(color=""), "<b/>" + FONT.format(color='<color rgb="FFFFFFFF"/>'),
             "<b/>" + FONT.format(color='<color rgb="FF000000"/>')]
    fonts += ["<b/>" + FONT.format(color=f'<color rgb="FF{PRIO_COLOR[p]}"/>') for p in PRIOS]
    fills = ['<patternFill patternType="none"/>', '<patternFill patternType="gray125"/>',
             '<patternFill patternType="solid"><fgColor rgb="FF451DC7"/><bgColor indexed="64"/></patternFill>']
    fills += [f'<patternFill patternType="solid"><fgColor rgb="FF{RISK_FILL[r][0]}"/><bgColor indexed="64"/>'
              '</patternFill>' for r in RATINGS]
    side = '<{0} style="thin"><color rgb="FFBFBFBF"/></{0}>'
    border = "".join(side.format(s) for s in ("left", "right", "top", "bottom")) + "<diagonal/>"
    top, center = '<alignment vertical="top" wrapText="1"/>', '<alignment horizontal="center" vertical="top"/>'
    xfs = ['<xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>',
           '<xf numFmtId="0" fontId="1" fillId="2" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" '
           'applyAlignment="1"><alignment horizontal="center" vertical="center" wrapText="1"/></xf>',
           f'<xf numFmtId="0" fontId="0" fillId="0" borderId="1" xfId="0" applyBorder="1" applyAlignment="1">{top}</xf>',
           f'<xf numFmtId="0" fontId="0" fillId="0" borderId="1" xfId="0" applyBorder="1" applyAlignment="1">{center}</xf>',
           f'<xf numFmtId="164" fontId="2" fillId="0" borderId="1" xfId="0" applyNumberFormat="1" applyFont="1" '
           f'applyBorder="1" applyAlignment="1">{center}</xf>']
    for i, r in enumerate(RATINGS):
        font = 1 if RISK_FILL[r][1] == "FFFFFF" else 2
        xfs.append(f'<xf numFmtId="0" fontId="{font}" fillId="{3 + i}" borderId="1" xfId="0" applyFont="1" '
                   f'applyFill="1" applyBorder="1" applyAlignment="1">{center}</xf>')
    for i, _ in enumerate(PRIOS):
        xfs.append(f'<xf numFmtId="0" fontId="{3 + i}" fillId="0" borderId="1" xfId="0" applyFont="1" applyBorder="1" '
                   f'applyAlignment="1">{center}</xf>')
    if title:
        xfs.append('<xf numFmtId="0" fontId="2" fillId="0" borderId="0" xfId="0" applyFont="1"/>')
        for t in TONES:
            fill, color = constats.TONE_COLORS[t]
            fonts.append("<b/>" + FONT.format(color=f'<color rgb="FF{color}"/>'))
            fills.append(f'<patternFill patternType="solid"><fgColor rgb="FF{fill}"/><bgColor indexed="64"/>'
                         '</patternFill>')
            xfs.append(f'<xf numFmtId="0" fontId="{len(fonts) - 1}" fillId="{len(fills) - 1}" borderId="1" xfId="0" '
                       f'applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1">{top}</xf>')
    return (XML_HEAD + f'<styleSheet xmlns="{NS_MAIN}"><numFmts count="1"><numFmt numFmtId="164" formatCode="0.0"/>'
            f'</numFmts><fonts count="{len(fonts)}">' + "".join(f"<font>{x}</font>" for x in fonts)
            + f'</fonts><fills count="{len(fills)}">' + "".join(f"<fill>{x}</fill>" for x in fills)
            + '</fills><borders count="2"><border><left/><right/><top/><bottom/><diagonal/></border>'
            f'<border>{border}</border></borders><cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" '
            f'borderId="0"/></cellStyleXfs><cellXfs count="{len(xfs)}">' + "".join(xfs)
            + '</cellXfs><cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles>'
            "</styleSheet>")


def cell_xml(ref: str, x, style: int) -> str:
    if x == "":
        return f'<c r="{ref}" s="{style}"/>'
    if isinstance(x, float):
        return f'<c r="{ref}" s="{style}"><v>{x:.1f}</v></c>'
    if isinstance(x, int):
        return f'<c r="{ref}" s="{style}"><v>{x}</v></c>'
    return f'<c r="{ref}" s="{style}" t="inlineStr"><is><t xml:space="preserve">{esc(x)}</t></is></c>'


def sheet_xml(rep) -> tuple[str, str]:
    """(feuille, plage absolue du filtre automatique)."""
    cols = columns(rep)
    data = rows(rep)
    last, n = col_letter(len(cols) - 1), len(data) + 1
    span = f"A1:{last}{n}"
    out = [XML_HEAD, f'<worksheet xmlns="{NS_MAIN}" xmlns:r="{NS_REL}"><sheetPr><pageSetUpPr fitToPage="1"/>'
           f'</sheetPr><dimension ref="{span}"/><sheetViews>'
           '<sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/>'
           '</sheetView></sheetViews><sheetFormatPr defaultRowHeight="15"/><cols>']
    out += [f'<col min="{i}" max="{i}" width="{w}" customWidth="1"/>' for i, (_, w, _) in enumerate(cols, 1)]
    out.append('</cols><sheetData><row r="1">')
    out += [cell_xml(f"{col_letter(i)}1", h, STYLE["header"]) for i, (h, _, _) in enumerate(cols)]
    out.append("</row>")
    for rn, (cells, rating, prio) in enumerate(data, 2):
        out.append(f'<row r="{rn}">')
        for i, (x, (_, _, kind)) in enumerate(zip(cells, cols)):
            if kind == "risk":
                style = STYLE[f"risk:{rating}"]
            elif kind == "prio":
                style = STYLE[f"prio:{prio}"] if prio in PRIOS else STYLE["center"]
            else:
                style = STYLE[kind]
            out.append(cell_xml(f"{col_letter(i)}{rn}", x, style))
        out.append("</row>")
    # impression : A4 paysage, toutes les colonnes sur la largeur de la page
    out.append(f'</sheetData><autoFilter ref="{span}"/><pageMargins left="0.4" right="0.4" top="0.5" bottom="0.5" '
               'header="0.3" footer="0.3"/><pageSetup paperSize="9" orientation="landscape" fitToWidth="1" '
               'fitToHeight="0"/></worksheet>')
    return "".join(out), f"$A$1:${last}${n}"


def book_parts(sheets, styles: str) -> tuple[dict, list]:
    """Parties d'un classeur et leur ordre dans l'archive. sheets : [(nom, feuille, plage absolue du filtre)]."""
    n = len(sheets)
    parts = {
        "[Content_Types].xml": XML_HEAD + '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/xl/workbook.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
        + "".join(f'<Override PartName="/xl/worksheets/sheet{i}.xml" '
                  'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
                  for i in range(1, n + 1))
        + '<Override PartName="/xl/styles.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/></Types>',
        "_rels/.rels": XML_HEAD + f'<Relationships xmlns="{NS_PKG}"><Relationship Id="rId1" '
        f'Type="{NS_REL}/officeDocument" Target="xl/workbook.xml"/></Relationships>',
        "xl/workbook.xml": XML_HEAD + f'<workbook xmlns="{NS_MAIN}" xmlns:r="{NS_REL}"><bookViews><workbookView/>'
        "</bookViews><sheets>"
        + "".join(f'<sheet name="{esc(name)}" sheetId="{i}" r:id="rId{i}"/>' for i, (name, _, _) in enumerate(sheets, 1))
        + "</sheets><definedNames>"
        + "".join(f'<definedName name="_xlnm._FilterDatabase" localSheetId="{i}" hidden="1">'
                  f"{esc(chr(39) + name.replace(chr(39), chr(39) * 2) + chr(39))}!{absolute}</definedName>"
                  for i, (name, _, absolute) in enumerate(sheets))
        + "</definedNames></workbook>",
        "xl/_rels/workbook.xml.rels": XML_HEAD + f'<Relationships xmlns="{NS_PKG}">'
        + "".join(f'<Relationship Id="rId{i}" Type="{NS_REL}/worksheet" Target="worksheets/sheet{i}.xml"/>'
                  for i in range(1, n + 1))
        + f'<Relationship Id="rId{n + 1}" Type="{NS_REL}/styles" Target="styles.xml"/></Relationships>',
    }
    for i, (_, sheet, _) in enumerate(sheets, 1):
        parts[f"xl/worksheets/sheet{i}.xml"] = sheet
    parts["xl/styles.xml"] = styles
    return {k: v.encode("utf-8") for k, v in parts.items()}, list(parts)


def xlsx_parts(rep) -> tuple[dict, list]:
    """Parties du classeur et leur ordre dans l'archive."""
    return book_parts([(rep.tr("Vulnérabilités"), *sheet_xml(rep))], styles_xml())


def write_xlsx(rep, path) -> None:
    parts, order = xlsx_parts(rep)
    write_zip(path, parts, order)


# ----------------------------------------------------------------- classeurs annexes (preuves complètes)
ANNEX_CELL_MAX = 32767     # caractères d'une cellule Excel
ANNEX_WIDTH = (10, 60)     # largeur d'une colonne : minimale, maximale (texte renvoyé à la ligne au-delà)


def annex_vlns(rep) -> list:
    """Vulnérabilités dont un tableau de constats du rapport Word est incomplet (--max-rows, listes ou textes coupés)
    ou dont un point de contrôle a un détail (ex. une ligne par CVE retenue) : un classeur annexe chacune, cité par le
    rapport."""
    return [v for v in rep.vlns if rep.annexed(v)]


# colonne d'une feuille qui marque les lignes de contexte (non comptées)
COUNTED = "prise en compte"


def context_of(blocks) -> bool:
    """Feuille qui a une ligne de contexte (non comptée)."""
    return any(dict(b["cause"]).get(CRIT_COL) == NOT_COUNTED for b in blocks)


def merge_cols(cols: list, new: list) -> None:
    """Ajoute à cols les colonnes de new qui n'y sont pas, chacune juste après celle qui la précède dans new."""
    for i, k in enumerate(new):
        if k not in cols:
            cols.insert(cols.index(new[i - 1]) + 1 if i else 0, k)


def annex_table(T, blocks, also=None) -> tuple[list, list]:
    """En-têtes et cellules d'une feuille : projets, colonnes de la preuve (constats.annex_cols : attributs d'un compte
    juste après lui) dans l'ordre d'apparition, traduites comme dans le rapport, puis « aussi dans » si un bloc en a ;
    une ligne par bloc (constats.of_check), une liste à puces par cellule de plusieurs éléments (projets, comptes…),
    jugement coloré (cellule (texte, ton)), sans troncature."""
    cols = []
    for b in blocks:
        merge_cols(cols, constats.annex_cols(b))
    # criticité d'une ligne : jamais affichée (le CVSS est celui de la vulnérabilité) ; « prise en compte » : non pour
    # une ligne de contexte (non comptée), colonne présente si la feuille en a une
    if CRIT_COL in cols and not context_of(blocks):
        cols.remove(CRIT_COL)
    extra = also is not None and any(also)
    heads = [T.column(COUNTED if c == CRIT_COL else c) for c in ["projets"] + cols + (["aussi dans"] if extra else [])]
    data = []
    for i, b in enumerate(blocks):
        row = [cut("\n".join(constats.bulleted([T.value(p) for p in b["projects"]])), ANNEX_CELL_MAX)]
        for k in cols:
            if k == CRIT_COL:
                row.append(T.value("non" if dict(b["cause"]).get(k) == NOT_COUNTED else "oui"))
                continue
            x = cut("\n".join(constats.bulleted(constats.cell(T, b, k))), ANNEX_CELL_MAX)
            t = constats.tone(b, k)
            row.append((x, t) if t else x)
        if extra:
            row.append(", ".join(also[i]))
        data.append(row)
    return heads, data


def annex_sheets(rep, v) -> list:
    """Feuilles du classeur annexe d'une vulnérabilité : une par point de contrôle ayant des lignes de preuve, dans
    l'ordre du rapport, suivie de celle de son détail s'il en a un ; une ligne par cause (blocs exacts de
    constats.of_check : chaque combinaison des éléments listés vérifiée dans chaque projet de la ligne), ressources
    exposées ou liées à un chemin de privilèges en tête ; colonnes et valeurs traduites comme dans le rapport, sans
    troncature. -> [(nom de la feuille, titre, en-têtes, lignes)]"""
    T = rep.tr
    note = T(" — une ligne par cause : chaque combinaison des éléments listés est vérifiée dans chaque projet de la "
             "ligne (un élément suivi de ses projets : dans chacun de ceux-ci).")
    marks = T(" PROJECT_ID, PROJECT_NUMBER : identifiant et numéro de chaque projet de la ligne.")
    crit = T(" « prise en compte » : « non » pour une ligne listée pour le contexte (droit probablement attendu pour "
             "la fonction du compte, accordé sous condition IAM ou à vérifier), sans effet sur le risque.")
    per = [(g[0][1]["id"], rep.constats_of(g, v["hot"])) for g in v["checks"]]
    out = []
    for group, (cid, blocks), also in zip(v["checks"], per, constats.also_in(per)):
        title = cid + T(" : ") + rep.ck(group[0][1], "title")
        if blocks:
            out.append((cid, title + note + (marks if any(map(constats.uses_placeholder, blocks)) else "")
                        + (crit if context_of(blocks) else ""), *annex_table(T, blocks, also)))
        details = rep.constats_of(group, v["hot"], "details")
        if details:
            out.append((rep.details_sheet(group), title + T(" (liste détaillée)") + note
                        + (marks if any(map(constats.uses_placeholder, details)) else ""), *annex_table(T, details)))
    proofs = proof_table(rep, v)
    if proofs[1]:
        out.append((rep.proof_sheet(), T("{ref} : commandes de vérification de chaque point de contrôle, en lecture "
                                         "seule (valeurs entre chevrons à remplacer).", ref=v["ref"]), *proofs))
    return out


def proof_table(rep, v) -> tuple[list, list]:
    """Feuille des commandes de vérification d'une vulnérabilité : une ligne par point de contrôle et commande
    distincte (projets qui la partagent), une commande par ligne de la cellule."""
    T = rep.tr
    heads = [T.column(k) for k in ("point de contrôle", "titre", "projets", "commandes")]
    data = []
    for group in v["checks"]:
        r0 = group[0][1]
        by = {}
        for p, r in group:
            if r.get("proof"):
                by.setdefault(r["proof"], []).append(p)
        for proof, ps in by.items():
            data.append([r0["id"], rep.ck(r0, "title"), "\n".join(constats.bulleted([T.value(p) for p in ps])),
                         cut("\n".join(proof.split(" ; ")), ANNEX_CELL_MAX)])
    return heads, data


def annex_width(texts) -> int:
    """Largeur d'une colonne : texte le plus long (sa ligne la plus longue s'il en a plusieurs), bornée."""
    lo, hi = ANNEX_WIDTH
    return min(hi, max(lo, max(len(x) for t in texts for x in str(t[0] if isinstance(t, tuple) else t).split("\n"))
                       + 2))


def annex_sheet_xml(title: str, heads: list, data: list) -> tuple[str, str]:
    """Feuille d'un point de contrôle : titre (ligne 1), en-tête figé avec filtre automatique (ligne 2), une ligne
    par élément. -> (feuille, plage absolue du filtre)"""
    last, n = col_letter(len(heads) - 1), len(data) + 2
    out = [XML_HEAD, f'<worksheet xmlns="{NS_MAIN}" xmlns:r="{NS_REL}"><sheetPr><pageSetUpPr fitToPage="1"/>'
           f'</sheetPr><dimension ref="A1:{last}{n}"/><sheetViews><sheetView workbookViewId="0">'
           '<pane ySplit="2" topLeftCell="A3" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews>'
           '<sheetFormatPr defaultRowHeight="15"/><cols>']
    out += [f'<col min="{i}" max="{i}" width="{annex_width([h] + [row[i - 1] for row in data])}" customWidth="1"/>'
            for i, h in enumerate(heads, 1)]
    out.append(f'</cols><sheetData><row r="1">{cell_xml("A1", title, STYLE["title"])}</row><row r="2">')
    out += [cell_xml(f"{col_letter(i)}2", h, STYLE["header"]) for i, h in enumerate(heads)]
    out.append("</row>")
    for rn, row in enumerate(data, 3):
        out.append(f'<row r="{rn}">')
        out += [cell_xml(f"{col_letter(i)}{rn}", x[0], STYLE[f"tone:{x[1]}"]) if isinstance(x, tuple) else
                cell_xml(f"{col_letter(i)}{rn}", x, STYLE["text"]) for i, x in enumerate(row)]
        out.append("</row>")
    # impression : A4 paysage, toutes les colonnes sur la largeur de la page
    out.append(f'</sheetData><autoFilter ref="A2:{last}{n}"/><pageMargins left="0.4" right="0.4" top="0.5" '
               'bottom="0.5" header="0.3" footer="0.3"/><pageSetup paperSize="9" orientation="landscape" '
               'fitToWidth="1" fitToHeight="0"/></worksheet>')
    return "".join(out), f"$A$2:${last}${n}"


def annex_parts(rep, v) -> tuple[dict, list]:
    """Parties du classeur annexe d'une vulnérabilité et leur ordre dans l'archive."""
    sheets = [(name, *annex_sheet_xml(title, heads, data)) for name, title, heads, data in annex_sheets(rep, v)]
    return book_parts(sheets, styles_xml(title=True))


def write_annexes(rep, folder: str) -> list:
    """Écrit les classeurs annexes dans le dossier du rapport Word. -> [(vulnérabilité, chemin)]"""
    out = []
    for v in annex_vlns(rep):
        path = os.path.join(folder, rep.annex_file(v))
        parts, order = annex_parts(rep, v)
        write_zip(path, parts, order)
        out.append((v, path))
    return out


def stale_annexes(rep, folder: str, written: list) -> list:
    """Classeurs annexes laissés par un rapport précédent du même nom et non cités par celui-ci (numérotation des
    vulnérabilités changée) : signalés, jamais supprimés."""
    pat = re.compile(re.escape(rep.annex) + r"-VLN[0-9]+\.xlsx")
    names = {os.path.basename(p) for _, p in written}
    try:
        files = os.listdir(folder or ".")
    except OSError:
        return []
    return sorted(f for f in files if pat.fullmatch(f) and f not in names)
