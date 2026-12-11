"""Écriture d'une présentation PowerPoint (OOXML) sans dépendance externe.

Le modèle facultatif (.pptx, .potx, .potm) fournit le masque, les dispositions, le thème (couleurs, polices) et les
propriétés du document ; ses diapositives d'exemple et ce qu'elles seules utilisent (notes, graphiques, images) sont
retirées, les macros aussi. Les diapositives produites reposent sur ses dispositions, reconnues par leur nom ou leur
type (couverture, sommaire, intercalaire, titre seul, page de fin) et remplissent leurs espaces réservés ; le reste
est dessiné (formes, tableaux) dans la zone de contenu du masque. Sans modèle, un modèle neutre intégré est utilisé.
Les parties XML sont traitées comme du texte, comme pour le rapport Word.
"""
from __future__ import annotations

import posixpath
import re
import zipfile

from .docx import core_props, esc, strip_docid_props, strip_sharepoint_ids, unesc

EMU = 914400  # par pouce
PT = 12700  # EMU par point
CHAR = 66  # largeur moyenne d'un caractère, en EMU par centième de point (0,52 em)
SLIDE_W, SLIDE_H = 12192000, 6858000  # 16:9
REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/"
PKG_REL = "http://schemas.openxmlformats.org/package/2006/relationships"
NS = ('xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" '
      'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" '
      'xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"')
HEAD = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
PRES_MAIN = "application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"
SLIDE_CT = "application/vnd.openxmlformats-officedocument.presentationml.slide+xml"
APP_CT = "application/vnd.openxmlformats-officedocument.extended-properties+xml"
SECTIONS_EXT = "{521415D9-36F7-43E2-AB2F-B90AF26B5E84}"  # sections (p14:sectionLst) : diapositives retirées
FONT, FONT_HEAD = "Aptos", "Aptos SemiBold"
SYMBOL = "Wingdings 2"  # symboles de l'effort (¢ plein, £ vide), comme dans le rapport Word
HEX = re.compile(r"[0-9A-Fa-f]{6}")
# rôles des dispositions : mots du nom (minuscules, sans accents ni ponctuation) par ordre de préférence, et type
ROLE_WORDS = {
    "cover": ("cover", "couverture", "title slide", "diapositive de titre", "page de garde"),
    "agenda": ("agenda", "sommaire", "table of contents", "contents", "ordre du jour"),
    "divider": ("chapter", "chapitre", "section header", "en tete de section", "divider", "intercalaire", "section"),
    "content": ("headline only", "title only", "titre seul", "titre uniquement"),
    "end": ("end page", "page de fin", "closing", "thank you", "merci", "end"),
    "context": ("context stakes", "contexte enjeux", "context", "contexte"),
    "contacts": ("contacts", "contact"),
}
ROLE_TYPES = {"cover": "title", "divider": "secHead", "content": "titleOnly"}
FOLD = str.maketrans("àâäéèêëîïôöùûüçœæ", "aaaeeeeiioouuucoa")


def words(name: str) -> str:
    """Nom d'une disposition ramené à ses mots : « Cover full blue – without picture » -> « cover full blue without
    picture »."""
    s = name.lower().translate(FOLD)
    return " ".join(re.findall(r"[a-z0-9]+", s))


def attr(tag: str, name: str, default="") -> str:
    m = re.search(rf'\b{name}="([^"]*)"', tag)
    return unesc(m.group(1)) if m else default


class Placeholder:
    def __init__(self, tag: str, name: str, frame):
        self.type = attr(tag, "type", "obj")
        self.idx = attr(tag, "idx", "0")
        self.name = name
        # espace réservé d'une diapositive : type, orientation, taille et index de celui de la disposition
        keep = [f'{k}="{attr(tag, k)}"' for k in ("type", "orient", "sz", "idx") if re.search(rf'\b{k}="', tag)]
        self.attrs = (" " + " ".join(keep)) if keep else ""
        self.frame = frame  # (x, y, cx, cy) en EMU, ou None : celui du masque

    def text_like(self) -> bool:
        return self.type in ("body", "obj", "subTitle", "title", "ctrTitle")


FRAME = re.compile(r'<a:off x="(-?\d+)" y="(-?\d+)"\s*/>\s*<a:ext cx="(\d+)" cy="(\d+)"\s*/>')


def placeholders(xml: str) -> list[Placeholder]:
    out = []
    for m in re.finditer(r"<p:sp\b[^>]*>(.*?)</p:sp>", xml, re.S):
        body = m.group(1)
        ph = re.search(r"<p:ph\b[^>]*>", body)
        if not ph:
            continue
        name = re.search(r'<p:cNvPr\b[^>]*\bname="([^"]*)"', body)
        sp = re.search(r"<p:spPr\b[^>]*>(.*?)</p:spPr>", body, re.S)
        f = FRAME.search(sp.group(1)) if sp else None
        out.append(Placeholder(ph.group(0), unesc(name.group(1)) if name else "",
                               tuple(int(v) for v in f.groups()) if f else None))
    return out


class Layout:
    def __init__(self, path: str, xml: str, master: list[Placeholder]):
        self.path = path
        cs = re.search(r'<p:cSld\b[^>]*\bname="([^"]*)"', xml)
        self.name = unesc(cs.group(1)) if cs else ""
        root = re.search(r"<p:sldLayout\b[^>]*>", xml)
        self.type = attr(root.group(0), "type") if root else ""
        self.phs = placeholders(xml)
        for p in self.phs:  # position héritée du masque (titre, corps)
            if p.frame is None:
                kind = "title" if p.type in ("title", "ctrTitle") else "body"
                src = next((q for q in master if (q.type in ("title", "ctrTitle")) == (kind == "title")
                            and q.frame), None)
                p.frame = src.frame if src else (0, 0, 0, 0)
        self.pics = sum(p.type == "pic" for p in self.phs)

    def title(self):
        return next((p for p in self.phs if p.type in ("title", "ctrTitle")), None)

    def texts(self) -> list[Placeholder]:
        """Espaces réservés de texte autres que le titre, de haut en bas puis de gauche à droite."""
        return sorted((p for p in self.phs if p.text_like() and p.type not in ("title", "ctrTitle")),
                      key=lambda p: (p.frame[1], p.frame[0]))


class Template:
    def __init__(self, path=None):
        self.parts: dict[str, bytes] = {}
        self.order: list[str] = []
        if path:
            with zipfile.ZipFile(path) as z:
                for info in z.infolist():
                    if info.filename.endswith("/"):
                        continue
                    self.order.append(info.filename)
                    self.parts[info.filename] = z.read(info.filename)
        else:
            for name, data in builtin_parts().items():
                self.order.append(name)
                self.parts[name] = data.encode("utf-8")
        for name in ("ppt/presentation.xml", "[Content_Types].xml"):
            if name not in self.parts:
                raise ValueError(f"modèle PowerPoint invalide : {name} absent")
        self._as_presentation()
        self._drop_slides()
        pres = self.text("ppt/presentation.xml")
        m = re.search(r"<p:sldSz\b[^>]*>", pres)
        self.cx = int(attr(m.group(0), "cx") or SLIDE_W) if m else SLIDE_W
        self.cy = int(attr(m.group(0), "cy") or SLIDE_H) if m else SLIDE_H
        prels = self.rels("ppt/presentation.xml")
        mid = re.search(r'<p:sldMasterId\b[^>]*\br:id="([^"]+)"', pres)
        if not mid or mid.group(1) not in prels or prels[mid.group(1)][0] not in self.parts:
            raise ValueError("modèle PowerPoint invalide : masque des diapositives introuvable")
        self.master = prels[mid.group(1)][0]
        mx = self.text(self.master)
        self.master_phs = placeholders(mx)
        mrels = self.rels(self.master)
        self.layouts = [Layout(mrels[rid][0], self.text(mrels[rid][0]), self.master_phs)
                        for rid in re.findall(r'<p:sldLayoutId\b[^>]*\br:id="([^"]+)"', mx)
                        if rid in mrels and mrels[rid][0] in self.parts]
        if not self.layouts:
            raise ValueError("modèle PowerPoint invalide : aucune disposition")
        body = next((p for p in self.master_phs if p.type in ("body", "obj") and p.frame), None)
        w = self.cx // 24
        self.frame = body.frame if body else (w, self.cy // 5, self.cx - 2 * w, self.cy * 7 // 10)

    def text(self, name) -> str:
        return self.parts[name].decode("utf-8")

    def rels(self, part) -> dict:
        """Relations d'une partie : {rId: (partie visée, type)} (cibles internes)."""
        d, b = posixpath.split(part)
        rk = f"{d}/_rels/{b}.rels"
        out = {}
        if rk not in self.parts:
            return out
        for r in re.findall(r"<Relationship\b[^>]*>", self.text(rk)):
            if 'TargetMode="External"' in r:
                continue
            t = attr(r, "Target")
            out[attr(r, "Id")] = (t.lstrip("/") if t.startswith("/") else posixpath.normpath(posixpath.join(d, t)),
                                  attr(r, "Type").rsplit("/", 1)[-1])
        return out

    def _as_presentation(self):
        """Modèle .potx / .potm, présentation .pptm : présentation .pptx sans macro (sinon PowerPoint refuse le
        fichier, dont le type de contenu ne correspond pas à l'extension)."""
        ct = self.text("[Content_Types].xml")
        ct = re.sub(r'(<Override\b[^>]*\bPartName="/ppt/presentation\.xml"[^>]*\bContentType=")[^"]*(")',
                    lambda m: m.group(1) + PRES_MAIN + m.group(2), ct)
        vba = [n for n in self.parts if re.match(r"ppt/(vbaProject\.bin|vbaData\.xml|_rels/vbaProject\.bin\.rels)$", n)]
        for n in vba:
            del self.parts[n]
        ct = re.sub(r'<Override\b[^>]*\bPartName="/ppt/vba(?:Project\.bin|Data\.xml)"[^>]*/>', "", ct)
        ct = re.sub(r'<Default\b[^>]*\bContentType="application/vnd\.ms-office\.vbaProject"[^>]*/>', "", ct)
        self.parts["[Content_Types].xml"] = ct.encode("utf-8")
        rk = "ppt/_rels/presentation.xml.rels"
        if rk in self.parts:
            x = re.sub(r'<Relationship\b[^>]*\bType="[^"]*/vbaProject"[^>]*/>', "", self.text(rk))
            self.parts[rk] = x.encode("utf-8")
        self.order = [n for n in self.order if n in self.parts]

    def _drop_slides(self):
        """Diapositives d'exemple du modèle retirées, avec leurs sections et diaporamas personnalisés, puis ce
        qu'elles seules utilisaient (notes, graphiques, images, étiquettes)."""
        rk = "ppt/_rels/presentation.xml.rels"
        rels = self.text(rk) if rk in self.parts else ""
        rels = re.sub(r'<Relationship\b[^>]*\bType="[^"]*/relationships/slide"[^>]*/>', "", rels)
        if rk in self.parts:
            self.parts[rk] = rels.encode("utf-8")
        pres = self.text("ppt/presentation.xml")
        pres = re.sub(r"<p:sldIdLst\s*/>|<p:sldIdLst>.*?</p:sldIdLst>", "", pres, flags=re.S)
        pres = re.sub(r"<p:custShowLst\s*/>|<p:custShowLst>.*?</p:custShowLst>", "", pres, flags=re.S)
        pres = re.sub(r'<p:ext uri="' + re.escape(SECTIONS_EXT) + r'">.*?</p:ext>', "", pres, flags=re.S)
        pres = re.sub(r"<p:extLst>\s*</p:extLst>", "", pres)
        self.parts["ppt/presentation.xml"] = pres.encode("utf-8")
        for n in list(self.parts):
            if re.match(r"ppt/slides/(_rels/)?slide\d+\.xml(\.rels)?$", n):
                del self.parts[n]
        drop_unreachable(self.parts)
        self.order = [n for n in self.order if n in self.parts]

    def role(self, role: str, forced: dict, cover=None):
        """Disposition d'un rôle : nommée par la fiche de mission (deck_layouts), sinon reconnue par son nom ou son
        type ; parmi plusieurs, la moins chargée d'images, et pour la page de fin celle qui partage le plus de mots
        avec la couverture (même déclinaison de couleur)."""
        if forced.get(role):
            want = forced[role]
            hit = next((lay for lay in self.layouts if lay.name == want), None)
            if hit is None:
                raise ValueError(f"fiche de mission, « deck_layouts » / {role} : disposition « {want} » absente du "
                                 f"modèle (parmi : {', '.join(lay.name for lay in self.layouts)})")
            return hit
        cands = []
        for i, lay in enumerate(self.layouts):
            w = f" {words(lay.name)} "
            rank = next((k for k, kw in enumerate(ROLE_WORDS[role]) if f" {kw} " in w), None)
            if rank is None and ROLE_TYPES.get(role) and lay.type == ROLE_TYPES[role]:
                rank = len(ROLE_WORDS[role])
            if rank is None:
                continue
            if role in ("cover", "divider", "content", "agenda", "context") and lay.title() is None:
                continue
            if (role == "context" and len(lay.texts()) < 4) or (role == "contacts" and len(lay.texts()) < 2):
                continue
            if role == "cover" and lay.type == "titleOnly":
                continue
            shared = 0
            if role in ("end", "contacts") and cover is not None:
                cw = set(words(cover.name).split())
                shared = -len(cw & set(words(lay.name).split()))
            cands.append((rank, lay.pics, shared, len(lay.phs) if role == "content" else 0, i, lay))
        if not cands:
            if role == "content":  # disposition avec un titre et le moins d'autres espaces réservés
                withtitle = [(len(lay.phs), i, lay) for i, lay in enumerate(self.layouts) if lay.title()]
                return min(withtitle)[2] if withtitle else self.layouts[0]
            return None
        return min(cands, key=lambda c: c[:5])[5]


def drop_unreachable(parts):
    """Parties que plus aucune relation ne vise, depuis la racine du paquet (_rels/.rels), et types de contenu des
    parties retirées."""
    seen, todo = set(), ["_rels/.rels"]
    while todo:
        rk = todo.pop()
        if rk in seen or rk not in parts:
            continue
        seen.add(rk)
        m = re.match(r"(.*?)_rels/([^/]*)\.rels$", rk)
        src_dir = m.group(1).rstrip("/")
        for r in re.findall(r"<Relationship\b[^>]*>", parts[rk].decode("utf-8")):
            if 'TargetMode="External"' in r:
                continue
            t = attr(r, "Target")
            p = t.lstrip("/") if t.startswith("/") else posixpath.normpath(posixpath.join(src_dir, t))
            if p in parts and p not in seen:
                seen.add(p)
                d, b = posixpath.split(p)
                todo.append(f"{d}/_rels/{b}.rels" if d else f"_rels/{b}.rels")
    for n in list(parts):
        if n == "[Content_Types].xml" or n in seen:
            continue
        del parts[n]
    ct = parts["[Content_Types].xml"].decode("utf-8")
    ct = re.sub(r'<Override\b[^>]*\bPartName="/([^"]+)"[^>]*/>', lambda m: m.group(0) if m.group(1) in parts else "", ct)
    parts["[Content_Types].xml"] = ct.encode("utf-8")


# ----------------------------------------------------------------- texte
def lines(text: str, width: int, sz: int) -> int:
    """Lignes estimées d'un texte (sauts de ligne compris) dans une largeur (EMU) à une taille (centièmes de point)."""
    cpl = max(1, width // (sz * CHAR))
    n = 0
    for line in text.split("\n"):
        n += wrap(line, cpl)
    return n


def wrap(line: str, cpl: int) -> int:
    count, cur = 1, 0
    for w in line.split(" "):
        k = len(w)
        if cur and cur + 1 + k <= cpl:
            cur += 1 + k
            continue
        if cur:
            count += 1
        count += (k - 1) // cpl if k > cpl else 0
        cur = k % cpl if k > cpl and k % cpl else min(k, cpl)
    return count


def line_h(sz: int) -> int:
    """Hauteur d'une ligne (interligne simple) en EMU."""
    return sz * PT * 6 // 500


def height(text: str, width: int, sz: int) -> int:
    return lines(text, width, sz) * line_h(sz)


def clr(color: str) -> str:
    """Couleur : « RRGGBB », ou couleur du thème du modèle (« bg2 », « accent3 »...), éventuellement éclaircie :
    « bg2:20:80 » (luminosité ramenée à 20 %, plus 80 %)."""
    if HEX.fullmatch(color):
        return f'<a:srgbClr val="{color}"/>'
    name, *mods = color.split(":")
    if not mods:
        return f'<a:schemeClr val="{name}"/>'
    return (f'<a:schemeClr val="{name}"><a:lumMod val="{int(mods[0]) * 1000}"/><a:lumOff val="{int(mods[1]) * 1000}"/>'
            "</a:schemeClr>")


def font_tag(font) -> str:
    """Police d'un run : « +mj-lt » (titres du thème), « +mn-lt » (texte du thème) ou police à symboles."""
    if font == SYMBOL:
        return f'<a:latin typeface="{SYMBOL}" panose="05020102010507070707" pitchFamily="18" charset="2"/>'
    return f'<a:latin typeface="{font}"/>' if font else ""


def run(text, sz=None, b=False, i=False, color=None, lang="fr-FR", font=None) -> str:
    a = f' lang="{lang}"' + (f' sz="{sz}"' if sz else "") + (' b="1"' if b else "") + (' i="1"' if i else "")
    fl = f"<a:solidFill>{clr(color)}</a:solidFill>" if color else ""
    return f'<a:r><a:rPr{a} dirty="0">{fl}{font_tag(font)}</a:rPr><a:t>{esc(text)}</a:t></a:r>'


def rich(text, sz=None, color=None, lang="fr-FR", b=False, bold_color=None) -> str:
    """Runs d'un texte rédigé par l'outil : les passages **entre doubles astérisques** en gras (dans la couleur
    bold_color, s'il y en a une)."""
    return "".join(run(part, sz=sz, b=b or i % 2 == 1, color=(bold_color or color) if i % 2 else color, lang=lang)
                   for i, part in enumerate(re.split(r"\*\*(.+?)\*\*", str(text))) if part)


def para(runs: str, algn=None, after=None, before=None, bullet=None) -> str:
    """Paragraphe : alignement (l, ctr, r, just), espacements avant et après (centièmes de point), puce (couleur de
    la puce)."""
    a = f' algn="{algn}"' if algn else ""
    if bullet:
        a = ' marL="228600" indent="-228600"' + a
    sp = (f'<a:spcBef><a:spcPts val="{before}"/></a:spcBef>' if before else "") + (
        f'<a:spcAft><a:spcPts val="{after}"/></a:spcAft>' if after else "")
    bu = (f'<a:buClr>{clr(bullet)}</a:buClr><a:buFont typeface="Arial"/><a:buChar char="•"/>' if bullet else "")
    ppr = f"<a:pPr{a}>{sp}{bu}</a:pPr>" if a or sp else ""
    return f"<a:p>{ppr}{runs}</a:p>"


def fill(color) -> str:
    return f"<a:solidFill>{clr(color)}</a:solidFill>" if color else "<a:noFill/>"


def line(color, w=12700) -> str:
    return f'<a:ln w="{w}">{fill(color)}</a:ln>' if color else "<a:ln><a:noFill/></a:ln>"


SHADOW = ('<a:effectLst><a:outerShdw blurRad="177800" dist="127000" dir="5400000" algn="t" rotWithShape="0">'
          '<a:srgbClr val="000000"><a:alpha val="15000"/></a:srgbClr></a:outerShdw></a:effectLst>')


BORDER = "C0C0C0"  # bordures des tableaux
CELL_MAR = (72000, 36000)  # marges des cellules : gauche et droite, haut et bas (EMU)


class Slide:
    def __init__(self, layout: Layout):
        self.layout = layout
        self.shapes: list[str] = []
        self.next = 2

    def _id(self) -> int:
        i = self.next
        self.next += 1
        return i

    def placeholder(self, ph: Placeholder, paras: str, frame=None):
        """Espace réservé de la disposition, à sa place ou à une autre (frame : x, y, largeur, hauteur)."""
        i = self._id()
        sp = (f'<p:spPr><a:xfrm><a:off x="{frame[0]}" y="{frame[1]}"/><a:ext cx="{frame[2]}" cy="{frame[3]}"/>'
              "</a:xfrm></p:spPr>" if frame else "<p:spPr/>")
        self.shapes.append(
            f'<p:sp><p:nvSpPr><p:cNvPr id="{i}" name="{esc(ph.name or "Placeholder")} {i}"/><p:cNvSpPr>'
            f'<a:spLocks noGrp="1"/></p:cNvSpPr><p:nvPr><p:ph{ph.attrs}/></p:nvPr></p:nvSpPr>{sp}'
            f"<p:txBody><a:bodyPr/><a:lstStyle/>{paras}</p:txBody></p:sp>")

    def shape(self, x, y, w, h, paras="", bg=None, ln=None, geom="rect", anchor="t", ins=(91440, 45720, 91440, 45720),
              name="Shape", adj="", vert="", fx="", lw=12700):
        """Forme (rectangle, rectangle arrondi, ellipse, pentagone...) ou zone de texte (sans fond ni trait)."""
        i = self._id()
        box = bg is None and ln is None and geom == "rect"
        nv = '<p:cNvSpPr txBox="1"/>' if box else "<p:cNvSpPr/>"
        v = f' vert="{vert}"' if vert else ""
        body = (f'<a:bodyPr{v} wrap="square" lIns="{ins[0]}" tIns="{ins[1]}" rIns="{ins[2]}" bIns="{ins[3]}" '
                f'rtlCol="0" anchor="{anchor}"><a:noAutofit/></a:bodyPr><a:lstStyle/>{paras or "<a:p/>"}')
        self.shapes.append(
            f'<p:sp><p:nvSpPr><p:cNvPr id="{i}" name="{esc(name)} {i}"/>{nv}<p:nvPr/></p:nvSpPr><p:spPr>'
            f'<a:xfrm><a:off x="{x}" y="{y}"/><a:ext cx="{w}" cy="{h}"/></a:xfrm><a:prstGeom prst="{geom}">'
            f"<a:avLst>{adj}</a:avLst></a:prstGeom>{fill(bg)}{line(ln, lw)}{fx}</p:spPr><p:txBody>{body}</p:txBody>"
            "</p:sp>")

    def table(self, x, y, widths, rows, heights, name="Table"):
        """Tableau : rows = [[(paragraphes, fond)]], heights : hauteur de chaque ligne (EMU). Bordures fines grises,
        texte centré verticalement, sans style de tableau (fonds explicites)."""
        i = self._id()
        border = "".join(f'<a:{s} w="12700">{fill(BORDER)}</a:{s}>' for s in ("lnL", "lnR", "lnT", "lnB"))
        grid = "".join(f'<a:gridCol w="{w}"/>' for w in widths)
        trs = []
        for row, h in zip(rows, heights):
            tcs = "".join(f'<a:tc><a:txBody><a:bodyPr/><a:lstStyle/>{p}</a:txBody><a:tcPr marL="{CELL_MAR[0]}" '
                          f'marR="{CELL_MAR[0]}" marT="{CELL_MAR[1]}" marB="{CELL_MAR[1]}" anchor="ctr">{border}'
                          f'{fill(bg)}</a:tcPr></a:tc>' for p, bg in row)
            trs.append(f'<a:tr h="{h}">{tcs}</a:tr>')
        self.shapes.append(
            f'<p:graphicFrame><p:nvGraphicFramePr><p:cNvPr id="{i}" name="{esc(name)} {i}"/><p:cNvGraphicFramePr>'
            f'<a:graphicFrameLocks noGrp="1"/></p:cNvGraphicFramePr><p:nvPr/></p:nvGraphicFramePr><p:xfrm>'
            f'<a:off x="{x}" y="{y}"/><a:ext cx="{sum(widths)}" cy="{sum(heights)}"/></p:xfrm><a:graphic>'
            f'<a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/table"><a:tbl>'
            f'<a:tblPr firstRow="1"><a:effectLst/></a:tblPr><a:tblGrid>{grid}</a:tblGrid>{"".join(trs)}</a:tbl></a:graphicData></a:graphic>'
            f"</p:graphicFrame>")

    def xml(self) -> str:
        return (f"{HEAD}<p:sld {NS}><p:cSld><p:spTree><p:nvGrpSpPr><p:cNvPr id=\"1\" name=\"\"/><p:cNvGrpSpPr/>"
                f"<p:nvPr/></p:nvGrpSpPr><p:grpSpPr><a:xfrm><a:off x=\"0\" y=\"0\"/><a:ext cx=\"0\" cy=\"0\"/>"
                f"<a:chOff x=\"0\" y=\"0\"/><a:chExt cx=\"0\" cy=\"0\"/></a:xfrm></p:grpSpPr>{''.join(self.shapes)}"
                f"</p:spTree></p:cSld><p:clrMapOvr><a:masterClrMapping/></p:clrMapOvr></p:sld>")


def build(t: Template, slides: list[Slide], props: dict) -> tuple[dict[str, bytes], list[str]]:
    """Paquet de la présentation : parties du modèle (sans ses diapositives) et diapositives produites, et l'ordre
    des parties dans l'archive."""
    parts = dict(t.parts)
    order = list(t.order)
    ct = parts["[Content_Types].xml"].decode("utf-8")
    rk = "ppt/_rels/presentation.xml.rels"
    prels = parts[rk].decode("utf-8") if rk in parts else (
        f'{HEAD}<Relationships xmlns="{PKG_REL}"></Relationships>')
    used = [int(n) for n in re.findall(r'\bId="rId(\d+)"', prels)]
    nxt = max(used, default=0) + 1
    ids, rels = [], []
    for k, s in enumerate(slides, 1):
        name = f"ppt/slides/slide{k}.xml"
        parts[name] = s.xml().encode("utf-8")
        target = posixpath.relpath(s.layout.path, "ppt/slides")
        order += [name, f"ppt/slides/_rels/slide{k}.xml.rels"]
        parts[f"ppt/slides/_rels/slide{k}.xml.rels"] = (
            f'{HEAD}<Relationships xmlns="{PKG_REL}"><Relationship Id="rId1" Type="{REL}slideLayout" '
            f'Target="{target}"/></Relationships>').encode("utf-8")
        ct = ct.replace("</Types>", f'<Override PartName="/{name}" ContentType="{SLIDE_CT}"/></Types>')
        rid = f"rId{nxt + k - 1}"
        rels.append(f'<Relationship Id="{rid}" Type="{REL}slide" Target="slides/slide{k}.xml"/>')
        ids.append(f'<p:sldId id="{255 + k}" r:id="{rid}"/>')
    parts[rk] = prels.replace("</Relationships>", "".join(rels) + "</Relationships>").encode("utf-8")
    pres = parts["ppt/presentation.xml"].decode("utf-8")
    lst = f"<p:sldIdLst>{''.join(ids)}</p:sldIdLst>" if ids else ""
    pres = pres.replace("<p:sldSz", lst + "<p:sldSz", 1)
    parts["ppt/presentation.xml"] = pres.encode("utf-8")
    parts["docProps/app.xml"] = (
        f'{HEAD}<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties" '
        f'xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes"><TotalTime>0</TotalTime>'
        f"<Application>Microsoft Office PowerPoint</Application><PresentationFormat>{esc(props.get('format') or '')}"
        f"</PresentationFormat><Slides>{len(slides)}</Slides><Notes>0</Notes><HiddenSlides>0</HiddenSlides>"
        f"<Company>{esc(props.get('company') or '')}</Company><AppVersion>16.0000</AppVersion></Properties>"
    ).encode("utf-8")
    if "docProps/app.xml" not in order:
        order.append("docProps/app.xml")
    if 'PartName="/docProps/app.xml"' not in ct:
        ct = ct.replace("</Types>", f'<Override PartName="/docProps/app.xml" ContentType="{APP_CT}"/></Types>')
        if "docProps/app.xml" not in t.order:
            root = parts["_rels/.rels"].decode("utf-8")
            if "docProps/app.xml" not in root:
                n = max([int(x) for x in re.findall(r'\bId="rId(\d+)"', root)], default=0) + 1
                root = root.replace("</Relationships>", f'<Relationship Id="rId{n}" Type="{REL}extended-properties" '
                                                        f'Target="docProps/app.xml"/></Relationships>')
                parts["_rels/.rels"] = root.encode("utf-8")
    parts["[Content_Types].xml"] = ct.encode("utf-8")
    if "docProps/core.xml" in parts:
        parts["docProps/core.xml"] = core_props(parts["docProps/core.xml"].decode("utf-8"), props).encode("utf-8")
    for name in t.order:
        if re.match(r"customXml/item\d+\.xml$", name) and b"_dlc_DocId" in parts.get(name, b""):
            parts[name] = strip_sharepoint_ids(parts[name].decode("utf-8")).encode("utf-8")
    if "docProps/custom.xml" in parts:
        parts["docProps/custom.xml"] = strip_docid_props(parts["docProps/custom.xml"].decode("utf-8")).encode("utf-8")
    return parts, order


# ----------------------------------------------------------------- modèle neutre intégré
def builtin_parts() -> dict:
    """Modèle neutre : couverture, intercalaire et « titre seul » (fil d'Ariane et titre), aux couleurs du thème :
    bg2 (couleur d'accent principale), accent3 (foncée), accent1 (vive), accent6 (gris clair)."""
    E = EMU
    ct = (f'{HEAD}<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
          '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
          '<Default Extension="xml" ContentType="application/xml"/>'
          f'<Override PartName="/ppt/presentation.xml" ContentType="{PRES_MAIN}"/>'
          '<Override PartName="/ppt/slideMasters/slideMaster1.xml" ContentType="application/vnd.openxmlformats-'
          'officedocument.presentationml.slideMaster+xml"/>'
          + "".join(f'<Override PartName="/ppt/slideLayouts/slideLayout{i}.xml" ContentType="application/vnd.'
                    'openxmlformats-officedocument.presentationml.slideLayout+xml"/>' for i in (1, 2, 3))
          + '<Override PartName="/ppt/theme/theme1.xml" ContentType="application/vnd.openxmlformats-officedocument.'
          'theme+xml"/><Override PartName="/ppt/presProps.xml" ContentType="application/vnd.openxmlformats-'
          'officedocument.presentationml.presProps+xml"/><Override PartName="/ppt/viewProps.xml" ContentType="'
          'application/vnd.openxmlformats-officedocument.presentationml.viewProps+xml"/><Override PartName="/ppt/'
          'tableStyles.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.tableStyles+xml"'
          '/><Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-'
          f'properties+xml"/><Override PartName="/docProps/app.xml" ContentType="{APP_CT}"/></Types>')
    root = (f'{HEAD}<Relationships xmlns="{PKG_REL}"><Relationship Id="rId1" Type="{REL}officeDocument" '
            'Target="ppt/presentation.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/'
            '2006/relationships/metadata/core-properties" Target="docProps/core.xml"/><Relationship Id="rId3" '
            f'Type="{REL}extended-properties" Target="docProps/app.xml"/></Relationships>')
    lvl = "".join(f'<a:lvl{k}pPr marL="{(k - 1) * 457200}" algn="l" defTabSz="914400" rtl="0" eaLnBrk="1" '
                  f'latinLnBrk="0" hangingPunct="1"><a:defRPr sz="1800" kern="1200"><a:solidFill><a:schemeClr '
                  'val="tx1"/></a:solidFill><a:latin typeface="+mn-lt"/><a:ea typeface="+mn-ea"/><a:cs '
                  f'typeface="+mn-cs"/></a:defRPr></a:lvl{k}pPr>' for k in range(1, 10))
    pres = (f'{HEAD}<p:presentation {NS} saveSubsetFonts="1"><p:sldMasterIdLst><p:sldMasterId id="2147483648" '
            f'r:id="rId1"/></p:sldMasterIdLst><p:sldSz cx="{SLIDE_W}" cy="{SLIDE_H}"/><p:notesSz cx="6858000" '
            f'cy="9144000"/><p:defaultTextStyle><a:defPPr><a:defRPr lang="fr-FR"/></a:defPPr>{lvl}'
            "</p:defaultTextStyle></p:presentation>")
    prels = (f'{HEAD}<Relationships xmlns="{PKG_REL}"><Relationship Id="rId1" Type="{REL}slideMaster" '
             f'Target="slideMasters/slideMaster1.xml"/><Relationship Id="rId2" Type="{REL}presProps" '
             f'Target="presProps.xml"/><Relationship Id="rId3" Type="{REL}viewProps" Target="viewProps.xml"/>'
             f'<Relationship Id="rId4" Type="{REL}theme" Target="theme/theme1.xml"/><Relationship Id="rId5" '
             f'Type="{REL}tableStyles" Target="tableStyles.xml"/></Relationships>')
    clrs = (("dk1", "000000"), ("lt1", "FFFFFF"), ("dk2", "FFFFFF"), ("lt2", "451DC7"), ("accent1", "04F06A"),
            ("accent2", "CAFEE0"), ("accent3", "250F6B"), ("accent4", "4682B4"), ("accent5", "8F00FF"),
            ("accent6", "F6F6F6"), ("hlink", "451DC7"), ("folHlink", "451DC7"))
    scheme = "".join(f'<a:{k}><a:srgbClr val="{v}"/></a:{k}>' for k, v in clrs)
    solid = '<a:solidFill><a:schemeClr val="phClr"/></a:solidFill>'
    ln = "".join(f'<a:ln w="{w}" cap="flat" cmpd="sng" algn="ctr">{solid}<a:prstDash val="solid"/><a:miter lim='
                 f'"800000"/></a:ln>' for w in (6350, 12700, 19050))
    theme = (f'{HEAD}<a:theme xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" name="gcpaudit">'
             f'<a:themeElements><a:clrScheme name="gcpaudit">{scheme}</a:clrScheme><a:fontScheme name="gcpaudit">'
             f'<a:majorFont><a:latin typeface="{FONT_HEAD}"/><a:ea typeface=""/><a:cs typeface=""/></a:majorFont>'
             f'<a:minorFont><a:latin typeface="{FONT}"/><a:ea typeface=""/><a:cs typeface=""/></a:minorFont>'
             f'</a:fontScheme><a:fmtScheme name="gcpaudit"><a:fillStyleLst>{solid * 3}</a:fillStyleLst>'
             f'<a:lnStyleLst>{ln}</a:lnStyleLst><a:effectStyleLst>'
             + "<a:effectStyle><a:effectLst/></a:effectStyle>" * 3
             + f"</a:effectStyleLst><a:bgFillStyleLst>{solid * 3}</a:bgFillStyleLst></a:fmtScheme>"
             "</a:themeElements><a:objectDefaults/><a:extraClrSchemeLst/></a:theme>")

    def color(name):
        return f'<a:solidFill><a:schemeClr val="{name}"/></a:solidFill>'

    def ph_sp(i, name, ph, x, y, w, h, prompt, body="", style=""):
        lst = f"<a:lstStyle><a:lvl1pPr>{style}</a:lvl1pPr></a:lstStyle>" if style else "<a:lstStyle/>"
        return (f'<p:sp><p:nvSpPr><p:cNvPr id="{i}" name="{name}"/><p:cNvSpPr><a:spLocks noGrp="1"/></p:cNvSpPr>'
                f'<p:nvPr><p:ph {ph}/></p:nvPr></p:nvSpPr><p:spPr><a:xfrm><a:off x="{x}" y="{y}"/><a:ext cx="{w}" '
                f'cy="{h}"/></a:xfrm></p:spPr><p:txBody><a:bodyPr{body}/>{lst}<a:p><a:r><a:rPr '
                f'lang="fr-FR"/><a:t>{prompt}</a:t></a:r></a:p></p:txBody></p:sp>')

    def tree(shapes):
        return ('<p:cSld><p:spTree><p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr>'
                '<p:grpSpPr/>' + shapes + "</p:spTree></p:cSld>")

    def rpr(sz, col, b=False, head=False):
        return (f'<a:defRPr sz="{sz}"' + (' b="1"' if b else "") + f">{color(col)}"
                + ('<a:latin typeface="+mj-lt"/>' if head else "") + "</a:defRPr>")
    m = E * 46 // 100
    cw = SLIDE_W - 2 * m
    title_frame = (m, E * 44 // 100, cw, E * 102 // 100)
    body_frame = (m, E * 147 // 100, cw, E * 535 // 100)
    tstyle = ('<a:lvl1pPr algn="l" defTabSz="914400" rtl="0" eaLnBrk="1" latinLnBrk="0" hangingPunct="1"><a:lnSpc>'
              '<a:spcPct val="100000"/></a:lnSpc><a:spcBef><a:spcPct val="0"/></a:spcBef><a:buNone/><a:defRPr '
              'sz="2400" kern="1200"><a:solidFill><a:schemeClr val="bg2"/></a:solidFill><a:latin '
              'typeface="+mj-lt"/><a:ea typeface="+mj-ea"/><a:cs typeface="+mj-cs"/></a:defRPr></a:lvl1pPr>')
    bstyle = "".join(f'<a:lvl{k}pPr marL="{(k - 1) * 228600}" indent="0" algn="l" defTabSz="914400" rtl="0" '
                     'eaLnBrk="1" latinLnBrk="0" hangingPunct="1"><a:spcBef><a:spcPts val="600"/></a:spcBef>'
                     '<a:buNone/><a:defRPr sz="1600" kern="1200"><a:solidFill><a:schemeClr val="tx1"/></a:solidFill>'
                     '<a:latin typeface="+mn-lt"/><a:ea typeface="+mn-ea"/><a:cs typeface="+mn-cs"/></a:defRPr>'
                     f"</a:lvl{k}pPr>" for k in range(1, 10))
    master = (f'{HEAD}<p:sldMaster {NS}>'
              + tree(ph_sp(2, "Title Placeholder 1", 'type="title"', *title_frame, "Titre")
                     + ph_sp(3, "Text Placeholder 2", 'type="body" idx="1"', *body_frame, "Texte"))
              + '<p:clrMap bg1="lt1" tx1="dk1" bg2="lt2" tx2="dk2" accent1="accent1" accent2="accent2" '
              'accent3="accent3" accent4="accent4" accent5="accent5" accent6="accent6" hlink="hlink" '
              'folHlink="folHlink"/><p:sldLayoutIdLst>'
              + "".join(f'<p:sldLayoutId id="{2147483648 + i}" r:id="rId{i}"/>' for i in (1, 2, 3))
              + f"</p:sldLayoutIdLst><p:txStyles><p:titleStyle>{tstyle}</p:titleStyle><p:bodyStyle>{bstyle}"
              f'</p:bodyStyle><p:otherStyle><a:defPPr><a:defRPr lang="fr-FR"/></a:defPPr>{lvl}</p:otherStyle>'
              "</p:txStyles></p:sldMaster>")
    mrels = (f'{HEAD}<Relationships xmlns="{PKG_REL}">'
             + "".join(f'<Relationship Id="rId{i}" Type="{REL}slideLayout" Target="../slideLayouts/slideLayout{i}'
                       '.xml"/>' for i in (1, 2, 3))
             + f'<Relationship Id="rId4" Type="{REL}theme" Target="../theme/theme1.xml"/></Relationships>')
    lrels = (f'{HEAD}<Relationships xmlns="{PKG_REL}"><Relationship Id="rId1" Type="{REL}slideMaster" '
             'Target="../slideMasters/slideMaster1.xml"/></Relationships>')
    solid_bg = '<p:bg><p:bgPr><a:solidFill><a:schemeClr val="bg2"/></a:solidFill><a:effectLst/></p:bgPr></p:bg>'
    grad_bg = ('<p:bg><p:bgPr><a:gradFill rotWithShape="1"><a:gsLst><a:gs pos="0"><a:schemeClr val="accent3"/></a:gs>'
               '<a:gs pos="100000"><a:schemeClr val="bg2"/></a:gs></a:gsLst><a:lin ang="2700000" scaled="0"/>'
               '</a:gradFill><a:effectLst/></p:bgPr></p:bg>')

    def layout(name, typ, shapes, bg=""):
        cs = tree(shapes).replace("<p:cSld>", f'<p:cSld name="{name}">' + bg, 1)
        return (f'{HEAD}<p:sldLayout {NS} type="{typ}" preserve="1">{cs}<p:clrMapOvr><a:masterClrMapping/>'
                "</p:clrMapOvr></p:sldLayout>")
    tw = cw
    cover = layout("Title Slide", "title", (
        ph_sp(2, "Title 1", 'type="title"', m, E * 44 // 100, tw, E * 186 // 100, "Titre", ' anchor="b"',
              rpr(4000, "bg1", head=True))
        + ph_sp(3, "Subtitle 2", 'type="body" sz="quarter" idx="15"', m, E * 231 // 100, tw, E * 54 // 100,
                "Sous-titre", "", rpr(2000, "bg1"))
        + ph_sp(4, "Date 3", 'type="body" sz="quarter" idx="18"', m, E * 286 // 100, tw, E * 53 // 100, "Date", "",
                rpr(1400, "bg1"))), solid_bg)
    divider = layout("Section Header", "secHead", (
        ph_sp(2, "Number 1", 'type="body" sz="quarter" idx="38"', m, E * 2, cw, E * 12 // 10, "1.", ' anchor="b"',
              rpr(6000, "accent1", b=True, head=True))
        + ph_sp(3, "Title 2", 'type="title"', m, E * 33 // 10, cw, E * 12 // 10, "Chapitre", ' anchor="t"',
                rpr(3600, "bg1", head=True))), grad_bg)
    only = layout("Title Only", "titleOnly", (
        ph_sp(2, "Top title 1", 'type="body" sz="quarter" idx="13"', m, E * 16 // 100, E * 852 // 100,
              E * 28 // 100, "Fil d'Ariane", ' tIns="0" bIns="0" anchor="b"', rpr(1200, "tx1"))
        + ph_sp(3, "Title 2", 'type="title"', *title_frame, "Titre", ' anchor="t"')))
    core = (f'{HEAD}<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-'
            'properties" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/" '
            'xmlns:dcmitype="http://purl.org/dc/dcmitype/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">'
            "<dc:title></dc:title><dc:creator></dc:creator></cp:coreProperties>")
    return {
        "[Content_Types].xml": ct, "_rels/.rels": root, "docProps/core.xml": core, "docProps/app.xml": "",
        "ppt/presentation.xml": pres, "ppt/_rels/presentation.xml.rels": prels,
        "ppt/slideMasters/slideMaster1.xml": master, "ppt/slideMasters/_rels/slideMaster1.xml.rels": mrels,
        "ppt/slideLayouts/slideLayout1.xml": cover, "ppt/slideLayouts/_rels/slideLayout1.xml.rels": lrels,
        "ppt/slideLayouts/slideLayout2.xml": divider, "ppt/slideLayouts/_rels/slideLayout2.xml.rels": lrels,
        "ppt/slideLayouts/slideLayout3.xml": only, "ppt/slideLayouts/_rels/slideLayout3.xml.rels": lrels,
        "ppt/theme/theme1.xml": theme, "ppt/presProps.xml": f"{HEAD}<p:presentationPr {NS}/>",
        "ppt/viewProps.xml": f"{HEAD}<p:viewPr {NS}/>",
        "ppt/tableStyles.xml": f'{HEAD}<a:tblStyleLst xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" '
                               'def="{5C22544A-7EE6-4342-B048-85BDC9FD1C3A}"/>',
    }
