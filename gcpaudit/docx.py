"""Écriture d'un document Word (OOXML) sans dépendance externe.

Le modèle .docx facultatif fournit les styles, la page de garde (éléments placés avant le premier titre de niveau 1),
les en-têtes et pieds de page et les propriétés du document ; tout le reste du corps est produit par le code.
Sans modèle, un modèle neutre intégré est utilisé. Les parties XML sont traitées comme du texte (jamais
réécrites par un analyseur XML) pour conserver intacts les espaces de noms et les extensions de Word.
"""
from __future__ import annotations

import posixpath
import re
import zipfile

W_NS = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
TAG = re.compile(r"<(/?)([\w:.-]+)((?:[^>\"']|\"[^\"]*\"|'[^']*')*?)(/?)>")

HEADER_FILL = "451DC7"
# liste à puces d'une cellule de tableau : puce, retrait négatif (twips)
BULLET, BULLET_HANG = "•", 170
ACCENT = "451DC7"  # couleur d'accent : mises en valeur, titres et en-têtes de tableau
BOX_FILL = "EFEBFC"  # fond de l'encadré (message clé d'une vulnérabilité) : teinte claire de la couleur d'accent
BOX_BAR = 24  # épaisseur du filet gauche de l'encadré (huitièmes de point)
FONT, FONT_LIGHT, FONT_MONO = "Aptos", "Aptos Light", "Aptos Mono"
SEMI = '<w:rFonts w:ascii="Aptos SemiBold" w:hAnsi="Aptos SemiBold" w:cs="Aptos SemiBold"/>'  # titres
EMPH = {"b": True, "color": ACCENT, "font": FONT}  # mise en valeur : Aptos gras, couleur d'accent
DATE_TOKEN = "[DATE]"
# noms de style par ordre de préférence (minuscules) ; « nom* » : premier style de paragraphe dont le nom, sans les
# espaces, commence par ce préfixe (styles de liste ou de légende propres à un modèle d'entreprise)
STYLE_NAMES = {
    "normal": ("normal",), "title": ("title",), "h1": ("heading 1",), "h2": ("heading 2",), "h3": ("heading 3",),
    "h4": ("heading 4",), "bullet": ("bulleted list*", "liste à puces*", "list bullet"), "code": ("code", "plain text"),
    "cell": ("table text",), "caption": ("titre tableau*", "table title*", "caption"), "toch": ("toc heading",),
    "grid": ("table grid",), "fn_text": ("footnote text",), "fn_ref": ("footnote reference",),
}


_XML_BAD = re.compile("[^\t\n\r\x20-\ud7ff\ue000-\ufffd\U00010000-\U0010ffff]")


def esc(s) -> str:
    """Texte -> XML : caractères interdits en XML 1.0 retirés (contrôles C0 -> espace : saut de ligne manuel copié
    depuis Word, séquence ANSI...), puis échappement. Sans ce filtre, Word refuse d'ouvrir le document."""
    s = _XML_BAD.sub(lambda m: " " if m.group() < " " else "", str(s))
    return (s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;"))


def unesc(s: str) -> str:
    s = re.sub(r"&#x([0-9a-fA-F]+);", lambda m: chr(int(m.group(1), 16)), s)
    s = re.sub(r"&#([0-9]+);", lambda m: chr(int(m.group(1))), s)
    return s.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", '"').replace("&apos;", "'").replace("&amp;", "&")


# ----------------------------------------------------------------- analyse textuelle du XML
def top_level(body: str) -> list[str]:
    """Éléments de premier niveau d'un fragment XML (le texte entre éléments est ignoré)."""
    out, depth, start = [], 0, None
    for m in TAG.finditer(body):
        close, _, _, selfc = m.groups()
        if close:
            depth -= 1
            if depth == 0:
                out.append(body[start:m.end()])
        elif selfc:
            if depth == 0:
                out.append(body[m.start():m.end()])
        else:
            if depth == 0:
                start = m.start()
            depth += 1
    return out


def p_style(el: str) -> str:
    m = re.match(r"<w:p\b[^>]*>(?:\s*)<w:pPr>(.*?)</w:pPr>", el, re.S)
    if not m:
        return ""
    s = re.search(r'<w:pStyle w:val="([^"]+)"', m.group(1))
    return s.group(1) if s else ""


def _text_nodes(xml: str):
    """[(ligne, début balise, début texte, fin texte)] pour chaque w:t visible ; ligne = (paragraphe le plus proche,
    n° de ligne dans ce paragraphe, un saut de ligne w:br / w:cr séparant deux lignes). Les résultats de champs
    (date, numéro de page...) sont exclus : ils sont recalculés par Word."""
    stack, out, cur, fld, lines = [], [], None, [], {}
    for m in TAG.finditer(xml):
        close, name, attrs, selfc = m.groups()
        para = next((pos for n, pos in reversed(stack) if n == "w:p"), -1)
        if name == "w:fldChar":
            t = re.search(r'w:fldCharType="(\w+)"', attrs)
            t = t.group(1) if t else ""
            if t == "begin":
                fld.append(False)
            elif t == "separate" and fld:
                fld[-1] = True
            elif t == "end" and fld:
                fld.pop()
        elif name in ("w:br", "w:cr") and selfc:
            lines[para] = lines.get(para, 0) + 1
        elif name == "w:t" and not close and not selfc:
            cur = None if any(fld) else ((para, lines.get(para, 0)), m.start(), m.end())
        elif name == "w:t" and close and cur:
            out.append((cur[0], cur[1], cur[2], m.start()))
            cur = None
        if selfc:
            continue
        if close:
            while stack:
                n, _ = stack.pop()
                if n == name:
                    break
        else:
            stack.append((name, m.start()))
    return out


def replace_text(xml: str, mapping) -> str:
    """Remplace des chaînes du texte visible, y compris réparties sur plusieurs runs ; le reste est conservé."""
    keys = [(k, v) for k, v in sorted(mapping.items(), key=lambda kv: -len(kv[0])) if k and k != v]
    if not keys:
        return xml
    nodes = _text_nodes(xml)
    groups = {}
    for n in nodes:
        groups.setdefault(n[0], []).append(n)
    edits = {}
    for grp in groups.values():
        texts = [unesc(xml[s:e]) for _, _, s, e in grp]
        changed = set()
        for old, new in keys:
            pos = 0
            while True:
                joined = "".join(texts)
                i = joined.find(old, pos)
                if i < 0:
                    break
                bounds, acc = [], 0
                for t in texts:
                    bounds.append((acc, acc + len(t)))
                    acc += len(t)
                j = i + len(old)
                i0 = next(k for k, (a, b) in enumerate(bounds) if a <= i < b)
                i1 = next(k for k, (a, b) in enumerate(bounds) if a < j <= b)
                off0, off1 = i - bounds[i0][0], j - bounds[i1][0]
                if i0 == i1:
                    texts[i0] = texts[i0][:off0] + new + texts[i0][off1:]
                else:
                    texts[i0] = texts[i0][:off0] + new
                    for k in range(i0 + 1, i1):
                        texts[k] = ""
                    texts[i1] = texts[i1][off1:]
                changed.update(range(i0, i1 + 1))
                pos = i + len(new)
        for k in changed:
            edits[grp[k][1]] = (grp[k][3], texts[k])
    out, last = [], 0
    for tag_start in sorted(edits):
        end, text = edits[tag_start]
        r0 = max(last, xml.rfind("<w:r>", 0, tag_start), xml.rfind("<w:r ", 0, tag_start))
        out.append(xml[last:r0])
        out.append(re.sub(r'<w:highlight w:val="[^"]*"/>', "", xml[r0:tag_start]))  # marqueur du modèle surligné
        out.append(f'<w:t xml:space="preserve">{esc(text)}')
        last = end
    out.append(xml[last:])
    return "".join(out)


def remove_enclosing(xml: str, marker: str, tag: str = "w:r") -> str:
    """Supprime le plus externe des éléments <tag> qui contiennent chaque occurrence de marker."""
    while True:
        i = xml.find(marker)
        if i < 0:
            return xml
        stack, outer = [], None
        for m in TAG.finditer(xml):
            if m.start() >= i:
                break
            close, name, _, selfc = m.groups()
            if selfc:
                continue
            if close:
                while stack:
                    if stack.pop()[0] == name:
                        break
            else:
                stack.append((name, m.start()))
        outer = next((pos for n, pos in stack if n == tag), None)
        if outer is None:
            return xml
        depth = 0
        for m in TAG.finditer(xml, outer):
            close, name, _, selfc = m.groups()
            if name != tag or selfc:
                continue
            depth += -1 if close else 1
            if depth == 0:
                xml = xml[:outer] + xml[m.end():]
                break
        else:
            return xml


def freeze_date_fields(xml: str, text: str) -> str:
    """Remplace les champs DATE / TIME (date du jour à chaque ouverture) par la date du rapport, en texte fixe."""
    xml = re.sub(r'<w:fldSimple w:instr="\s*(?:DATE|TIME)\b[^"]*"[^>]*>.*?</w:fldSimple>',
                 lambda _: f'<w:r><w:t xml:space="preserve">{esc(text)}</w:t></w:r>', xml, flags=re.S)
    pos = 0
    while True:
        b = xml.find('w:fldCharType="begin"', pos)
        if b < 0:
            return xml
        depth, e = 0, -1
        for m in re.finditer(r'w:fldCharType="(begin|end)"', xml[b:]):
            depth += 1 if m.group(1) == "begin" else -1
            if depth == 0:
                e = b + m.start()
                break
        if e < 0:
            return xml
        instr = "".join(re.findall(r"<w:instrText[^>]*>([^<]*)</w:instrText>", xml[b:e]))
        rs = max(xml.rfind("<w:r>", 0, b), xml.rfind("<w:r ", 0, b))
        re_ = xml.find("</w:r>", e)
        if not re.match(r"\s*(DATE|TIME)\b", instr) or rs < 0 or re_ < 0:
            pos = e + 1
            continue
        rpr = re.search(r"<w:rPr>.*?</w:rPr>", xml[rs:b], re.S)
        new = f'<w:r>{rpr.group(0) if rpr else ""}<w:t xml:space="preserve">{esc(text)}</w:t></w:r>'
        xml = xml[:rs] + new + xml[re_ + len("</w:r>"):]
        pos = rs + len(new)


def text_of(xml: str) -> str:
    return "".join(unesc(xml[s:e]) for _, _, s, e in _text_nodes(xml))


# ----------------------------------------------------------------- modèle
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
        if "word/document.xml" not in self.parts:
            raise ValueError("modèle .docx invalide : word/document.xml absent")
        self._as_document()
        doc = self.text("word/document.xml")
        b0 = re.search(r"<w:body>", doc)
        b1 = doc.rfind("</w:body>")
        if b0 is None or b1 < 0:
            raise ValueError("modèle .docx invalide : corps du document introuvable")
        self.head, self.tail = doc[:b0.end()], doc[b1:]
        els = top_level(doc[b0.end():b1])
        self.styles = self._styles()
        self.final_sect = next((e for e in reversed(els) if e.startswith("<w:sectPr")), "")
        sect_paras = [m.group(0) for e in els if e.startswith("<w:p") and "<w:sectPr" in e
                      for m in [re.search(r"<w:sectPr\b.*?</w:sectPr>", e, re.S)] if m]
        self.first_sect = sect_paras[0] if sect_paras else self.final_sect
        self.landscape_sect = next((s for s in sect_paras if 'w:orient="landscape"' in s), "")
        h1 = self.styles.get("h1")
        cover = []
        for e in els:
            if e.startswith("<w:sectPr") or (h1 and e.startswith("<w:p") and p_style(e) == h1):
                break
            if e.startswith("<w:p") and "<w:sectPr" in e:
                break
            cover.append(e)
        self.cover = cover if h1 and any(e.startswith("<w:p") and p_style(e) == h1 for e in els) else []

    def text(self, name) -> str:
        return self.parts[name].decode("utf-8")

    def _as_document(self):
        """Modèle .dotx / .dotm : le document produit est un .docx sans macro (sinon Word refuse le fichier, dont le
        type de contenu ne correspond pas à l'extension)."""
        ct = self.parts.get("[Content_Types].xml", b"").decode("utf-8")
        new = re.sub(r'(<Override\b[^>]*\bPartName="/word/document\.xml"[^>]*\bContentType=")[^"]*(")',
                     lambda m: m.group(1) + DOC_MAIN + m.group(2), ct)
        macros = [n for n in self.parts if n in ("word/vbaProject.bin", "word/vbaData.xml", "word/_rels/vbaProject.bin.rels")]
        if not macros and new == ct:
            return
        for n in macros:
            del self.parts[n]
        self.order = [n for n in self.order if n in self.parts]
        new = re.sub(r'<Override\b[^>]*\bPartName="/word/vba(?:Project\.bin|Data\.xml)"[^>]*/>', "", new)
        new = re.sub(r'<Default\b[^>]*\bContentType="application/vnd\.ms-office\.vbaProject"[^>]*/>', "", new)
        self.parts["[Content_Types].xml"] = new.encode("utf-8")
        rk = "word/_rels/document.xml.rels"
        if rk in self.parts:
            x = self.parts[rk].decode("utf-8")
            x = re.sub(r'<Relationship\b[^>]*\bType="[^"]*/vbaProject"[^>]*/>', "", x)
            self.parts[rk] = x.encode("utf-8")

    def _styles(self) -> dict:
        xml = self.text("word/styles.xml") if "word/styles.xml" in self.parts else ""
        by_name, paras = {}, []
        for m in re.finditer(r"<w:style\b([^>]*)>(.*?)</w:style>", xml, re.S):
            sid = re.search(r'w:styleId="([^"]+)"', m.group(1))
            nm = re.search(r'<w:name w:val="([^"]+)"', m.group(2))
            if sid and nm:
                by_name.setdefault(nm.group(1).lower(), sid.group(1))
                if 'w:type="paragraph"' in m.group(1):
                    paras.append((nm.group(1).lower().replace(" ", ""), sid.group(1)))

        def find(n):
            if n.endswith("*"):
                pre = n[:-1].replace(" ", "")
                return next((sid for name, sid in paras if name.startswith(pre)), None)
            return by_name.get(n)
        return {k: next((x for x in map(find, names) if x), None) for k, names in STYLE_NAMES.items()}

    def rels(self) -> dict:
        """rId -> partie cible (chemin complet dans le paquet) des relations de word/document.xml."""
        x = self.parts.get("word/_rels/document.xml.rels", b"").decode("utf-8")
        out = {}
        for m in re.finditer(r"<Relationship\b[^>]*/?>", x):
            rid = re.search(r'\bId="([^"]+)"', m.group(0))
            tgt = re.search(r'\bTarget="([^"]+)"', m.group(0))
            if rid and tgt and 'TargetMode="External"' not in m.group(0):
                t = tgt.group(1)
                out[rid.group(1)] = t.lstrip("/") if t.startswith("/") else "word/" + t
        return out

    def cover_images(self) -> list[str]:
        """Images de la page de garde (logos) : parties word/media/... référencées par la page de garde."""
        rels, out = self.rels(), []
        for el in self.cover:
            for rid in re.findall(r'r:(?:embed|id)="([^"]+)"', el):
                t = rels.get(rid, "")
                if t.startswith("word/media/") and t not in out:
                    out.append(t)
        return out

    def labels(self) -> list[str]:
        """Étiquette de sensibilité du modèle, conservée dans le rapport : textes de ses marquages."""
        return label_texts(self.text("docProps/custom.xml")) if "docProps/custom.xml" in self.parts else []

    def cover_texts(self) -> list[str]:
        """Textes de la page de garde, des en-têtes / pieds de page et des propriétés liées (pour --init-mission)."""
        seen, out = set(), []

        def add(t):
            t = t.strip()
            if len(t) >= 3 and t not in seen:
                seen.add(t)
                out.append(t)
        for el in self.cover:
            for grp in _paragraph_texts(el):
                add(grp)
        for name in self.order:
            if re.match(r"word/(header|footer)\d*\.xml$", name):
                x = remove_classification(self.text(name))
                for grp in _paragraph_texts(x):
                    add(grp)
        return out


def _paragraph_texts(xml: str) -> list[str]:
    xml = freeze_date_fields(xml, DATE_TOKEN)
    groups = {}
    for para, _, s, e in _text_nodes(xml):
        groups.setdefault(para, []).append(unesc(xml[s:e]))
    return ["".join(v) for v in groups.values()]


def remove_classification(xml: str) -> str:
    """Retire les marquages de classification (étiquettes de sensibilité) d'un en-tête ou pied de page."""
    return remove_enclosing(xml, "classificationOutcomeType", "w:r")


# ----------------------------------------------------------------- construction du corps
class Doc:
    def __init__(self, tpl: Template):
        self.t = tpl
        self.s = tpl.styles
        self.body: list[str] = []
        self.footnotes: list[tuple[int, str]] = []
        self._fn = 100
        self.typo_fr = False  # espaces insécables de la typographie française dans le texte produit

    # -- runs et paragraphes
    @staticmethod
    def run(text, b=False, i=False, color=None, font=None, sz=None, sup=False, highlight=None) -> str:
        rpr = ""
        if font:
            rpr += f'<w:rFonts w:ascii="{font}" w:hAnsi="{font}" w:cs="{font}"/>'
        if b:
            rpr += "<w:b/><w:bCs/>"
        if i:
            rpr += "<w:i/><w:iCs/>"
        if color:
            rpr += f'<w:color w:val="{color}"/>'
        if sz:
            rpr += f'<w:sz w:val="{sz}"/><w:szCs w:val="{sz}"/>'
        if highlight:
            rpr += f'<w:highlight w:val="{highlight}"/>'
        if sup:
            rpr += '<w:vertAlign w:val="superscript"/>'
        rpr = f"<w:rPr>{rpr}</w:rPr>" if rpr else ""
        parts = str(text).split("\n")
        inner = "<w:br/>".join(f'<w:t xml:space="preserve">{esc(p)}</w:t>' for p in parts)
        return f"<w:r>{rpr}{inner}</w:r>"

    def ppr(self, style=None, jc=None, keep_next=None, ind0=False, spacing=None, page_break_before=False,
            keep_lines=False, extra="", hang=0) -> str:
        """keep_next : True / False explicite (False neutralise un « paragraphe solidaire » hérité du style) ; hang :
        retrait négatif de première ligne (twips, puce suivie d'une tabulation) à la place de ind0."""
        x = ""
        sid = self.s.get(style) if style else None
        if sid:
            x += f'<w:pStyle w:val="{sid}"/>'
        if keep_next is not None:
            x += "<w:keepNext/>" if keep_next else '<w:keepNext w:val="0"/>'

        if keep_lines:
            x += "<w:keepLines/>"
        if page_break_before:
            x += "<w:pageBreakBefore/>"
        x += extra
        if spacing:
            x += f'<w:spacing w:before="{spacing[0]}" w:after="{spacing[1]}"/>'
        if hang:
            x += f'<w:ind w:left="{hang}" w:hanging="{hang}"/>'
        elif ind0:
            x += '<w:ind w:left="0" w:firstLine="0"/>'
        if jc:
            x += f'<w:jc w:val="{jc}"/>'
        return f"<w:pPr>{x}</w:pPr>" if x else ""

    def rich(self, text, **kw) -> list[str]:
        """Runs d'un texte rédigé par l'outil : les passages **entre doubles astérisques** sont mis en valeur."""
        out = []
        for i, part in enumerate(re.split(r"\*\*(.+?)\*\*", str(text))):
            if part:
                out.append(self.run(part, **({**kw, **EMPH} if i % 2 else kw)))
        return out

    def emph(self, text) -> str:
        return self.run(text, **EMPH)

    def para(self, content: "str | list" = "", style=None, **kw) -> str:
        """content : liste de runs, ou texte de l'outil (balisage **...** interprété)."""
        runs = content if isinstance(content, list) else (self.rich(content) if content != "" else [])
        return f"<w:p>{self.ppr(style, **kw)}{''.join(runs)}</w:p>"

    def add(self, *els):
        self.body.extend(els)

    def h(self, level, text, page_break=False, numbered=True):
        nonum = "" if numbered else '<w:numPr><w:ilvl w:val="0"/><w:numId w:val="0"/></w:numPr>'
        self.add(self.para([self.run(text)], f"h{level}", page_break_before=page_break, extra=nonum))

    def p(self, content: "str | list", style=None, **kw):
        self.add(self.para(content, style, **kw))

    def bullet(self, content: "str | list"):
        if self.s.get("bullet"):
            self.add(self.para(content, "bullet"))
        else:
            runs = content if isinstance(content, list) else self.rich(content)
            self.add(self.para([self.run("• ")] + runs))

    def code(self, text):
        mono = {"font": FONT_MONO, "sz": 17}  # le style Code d'un modèle peut imposer une autre police
        runs = []
        for i, ln in enumerate(str(text).split("\n")):
            if i:
                runs.append("<w:r><w:br/></w:r>")
            runs.append(self.run(ln, **mono))
        self.add(self.para(runs, "code", keep_lines=True, jc="left"))

    def page_break(self):
        self.add('<w:p><w:r><w:br w:type="page"/></w:r></w:p>')

    def section(self, sect_xml: str):
        """Termine la section courante avec les propriétés données (sectPr)."""
        self.add(f"<w:p><w:pPr>{sect_xml}</w:pPr></w:p>")

    def toc(self, title, placeholder):
        if title:
            self.add(self.para([self.run(title)], "toch" if self.s.get("toch") else "title"))
        self.add("<w:p>"
                 '<w:r><w:fldChar w:fldCharType="begin" w:dirty="true"/></w:r>'
                 '<w:r><w:instrText xml:space="preserve"> TOC \\o "1-3" \\h \\z \\u </w:instrText></w:r>'
                 '<w:r><w:fldChar w:fldCharType="separate"/></w:r>'
                 f"{self.run(placeholder, i=True)}"
                 '<w:r><w:fldChar w:fldCharType="end"/></w:r></w:p>')

    def footnote_ref(self, text) -> str:
        """Run d'appel de note de bas de page (ou chaîne vide si le modèle n'a pas de notes)."""
        if "word/footnotes.xml" not in self.t.parts:
            return ""
        self._fn += 1
        self.footnotes.append((self._fn, text))
        st = self.s.get("fn_ref")
        rpr = f'<w:rStyle w:val="{st}"/>' if st else '<w:vertAlign w:val="superscript"/>'
        return f'<w:r><w:rPr>{rpr}</w:rPr><w:footnoteReference w:id="{self._fn}"/></w:r>'

    # -- tableaux
    def cell(self, content, width, fill=None, color=None, b=False, jc=None, span=1, sz=None, valign="center",
             paras=None, font=None, vmerge=None, bullets=False) -> str:
        """Cellule : texte brut (jamais de balisage, les valeurs collectées pouvant contenir « ** »), liste de
        textes (un paragraphe chacun) ou de listes de runs. vmerge : « restart » (première cellule d'une fusion
        verticale) ou « continue » (cellules suivantes, contenu ignoré). bullets : une liste de deux textes ou plus
        devient une liste à puces (puce, tabulation, retrait négatif BULLET_HANG)."""
        tcpr = f'<w:tcW w:w="{width}" w:type="dxa"/>'
        if span > 1:
            tcpr += f'<w:gridSpan w:val="{span}"/>'
        if vmerge:
            tcpr += '<w:vMerge w:val="restart"/>' if vmerge == "restart" else "<w:vMerge/>"
            if vmerge != "restart":
                content, paras = "", None
        if fill:
            tcpr += f'<w:shd w:val="clear" w:color="auto" w:fill="{fill}"/>'
        if valign:
            tcpr += f'<w:vAlign w:val="{valign}"/>'
        if paras is None:
            items = content if isinstance(content, list) else [content]
            hang = BULLET_HANG if bullets and len(items) > 1 else 0
            paras = []
            for it in items:
                runs = it if isinstance(it, list) else [self.run(it, b=b, color=color, sz=sz, font=font)]
                if hang:
                    # puce puis tabulation : le texte s'aligne sur le retrait, lignes suivantes comprises
                    runs = [self.run(BULLET, b=b, color=color, sz=sz, font=font)[:-6] + "<w:tab/></w:r>"] + runs
                paras.append(self.para(runs, "cell", jc=jc or "left", ind0=True, spacing=(40, 40), keep_next=False,
                                       hang=hang))
        return (f"<w:tc><w:tcPr>{tcpr}</w:tcPr>"
                f"{''.join(paras) or self.para('', 'cell', ind0=True, keep_next=False)}</w:tc>")

    def table(self, widths, rows, header_rows=1, jc="center", keep=False):
        """rows : liste de listes de cellules XML (Doc.cell) ; les lignes d'en-tête se répètent sur chaque page."""
        grid = "".join(f'<w:gridCol w:w="{w}"/>' for w in widths)
        st = self.s.get("grid")
        tblpr = (f'<w:tblStyle w:val="{st}"/>' if st else "") + f'<w:tblW w:w="{sum(widths)}" w:type="dxa"/>'
        tblpr += f'<w:jc w:val="{jc}"/>' + ('' if st else
                                           '<w:tblBorders>' + "".join(
                                               f'<w:{s} w:val="single" w:sz="4" w:space="0" w:color="808080"/>'
                                               for s in ("top", "left", "bottom", "right", "insideH", "insideV"))
                                           + '</w:tblBorders>')
        tblpr += '<w:tblLayout w:type="fixed"/><w:tblLook w:val="04A0" w:firstRow="1" w:lastRow="0" ' \
                 'w:firstColumn="0" w:lastColumn="0" w:noHBand="0" w:noVBand="1"/>'
        trs = []
        for i, r in enumerate(rows):
            trpr = "<w:cantSplit/>" + ("<w:tblHeader/>" if i < header_rows else "")
            cells = "".join(r)
            if keep and i < len(rows) - 1:
                cells = cells.replace('<w:keepNext w:val="0"/>', "<w:keepNext/>")
            trs.append(f"<w:tr><w:trPr>{trpr}</w:trPr>{cells}</w:tr>")
        self.add(f"<w:tbl><w:tblPr>{tblpr}</w:tblPr><w:tblGrid>{grid}</w:tblGrid>{''.join(trs)}</w:tbl>")
        self.add(self.para("", spacing=(0, 120)))

    def box_para(self, runs, hang=0, spacing=(40, 40)) -> str:
        """Paragraphe d'un encadré (box) : sans style ni retrait hérités, aligné à gauche ; hang : puce suivie d'une
        tabulation (BULLET_HANG)."""
        if hang:
            runs = [self.run(BULLET)[:-6] + "<w:tab/></w:r>"] + runs
        return self.para(runs, ind0=True, spacing=spacing, keep_next=True, jc="left", hang=hang)

    def box(self, paras, width):
        """Encadré d'une seule cellule (message clé d'une vulnérabilité) : fond clair, filet épais de la couleur
        d'accent à gauche, sans autre bordure ; sans style de tableau (le style du modèle mettrait la ligne en
        en-tête). paras : paragraphes XML (box_para)."""
        nil = "".join(f'<w:{e} w:val="nil"/>' for e in ("top", "left", "bottom", "right", "insideH", "insideV"))
        tblpr = (f'<w:tblW w:w="{width}" w:type="dxa"/><w:jc w:val="center"/><w:tblBorders>{nil}</w:tblBorders>'
                 '<w:tblLayout w:type="fixed"/><w:tblLook w:val="0000" w:firstRow="0" w:lastRow="0" '
                 'w:firstColumn="0" w:lastColumn="0" w:noHBand="1" w:noVBand="1"/>')
        borders = (f'<w:tcBorders><w:top w:val="nil"/><w:left w:val="single" w:sz="{BOX_BAR}" w:space="0" '
                   f'w:color="{ACCENT}"/><w:bottom w:val="nil"/><w:right w:val="nil"/></w:tcBorders>')
        tcpr = (f'<w:tcW w:w="{width}" w:type="dxa"/>{borders}<w:shd w:val="clear" w:color="auto" w:fill="{BOX_FILL}"/>'
                '<w:tcMar><w:top w:w="100" w:type="dxa"/><w:left w:w="220" w:type="dxa"/><w:bottom w:w="100" '
                'w:type="dxa"/><w:right w:w="160" w:type="dxa"/></w:tcMar>')
        self.add(f'<w:tbl><w:tblPr>{tblpr}</w:tblPr><w:tblGrid><w:gridCol w:w="{width}"/></w:tblGrid>'
                 f'<w:tr><w:tc><w:tcPr>{tcpr}</w:tcPr>{"".join(paras)}</w:tc></w:tr></w:tbl>')
        self.add(self.para("", spacing=(0, 120)))

    def hcell(self, text, width, span=1, jc="center", sz=None):
        return self.cell(text, width, fill=HEADER_FILL, color="FFFFFF", b=True, jc=jc, span=span, font=FONT, sz=sz)

    # -- sortie
    def build(self, replacements, props, cover_extra=(), images=None, tokens=None) -> dict[str, bytes]:
        """replacements : textes du modèle -> textes voulus ; tokens : jetons ([APPNAME], [DATE]...) remplacés ensuite,
        y compris dans les textes de remplacement. Les champs DATE deviennent le jeton [DATE] (date du rapport)."""
        tokens = tokens or {}

        def fix(x):
            return replace_text(replace_text(freeze_date_fields(x, DATE_TOKEN), replacements), tokens)
        t = self.t
        parts = dict(t.parts)
        cover = list(t.cover)
        rels = t.rels()
        for part, new in (images or {}).items():
            rids = [rid for rid, tg in rels.items() if tg == part]
            if not rids or new in (part, "garder", "keep"):
                continue
            if not new:  # image retirée de la page de garde
                for rid in rids:
                    cover = [remove_enclosing(remove_enclosing(e, f'r:embed="{rid}"'), f'r:id="{rid}"') for e in cover]
                continue
            with open(new, "rb") as f:
                data = f.read()
            ext = new.rsplit(".", 1)[-1].lower()
            if ext == part.rsplit(".", 1)[-1].lower():
                parts[part] = data
            else:
                np_ = part.rsplit(".", 1)[0] + "." + ext
                parts[np_] = data
                rx = parts["word/_rels/document.xml.rels"].decode("utf-8")
                for rid in rids:
                    rx = re.sub(rf'(<Relationship\b[^>]*\bId="{rid}"[^>]*\bTarget=")[^"]+"',
                                lambda m: m.group(1) + np_[len("word/"):] + '"', rx)
                parts["word/_rels/document.xml.rels"] = rx.encode("utf-8")
                ctx = parts["[Content_Types].xml"].decode("utf-8")
                if f'Extension="{ext}"' not in ctx:
                    mime = {"jpg": "image/jpeg", "jpeg": "image/jpeg", "png": "image/png", "gif": "image/gif",
                            "emf": "image/x-emf", "svg": "image/svg+xml"}.get(ext, "application/octet-stream")
                    ctx = ctx.replace("<Default ", f'<Default Extension="{ext}" ContentType="{mime}"/><Default ', 1)
                    parts["[Content_Types].xml"] = ctx.encode("utf-8")
        cover = [unwrap_hyperlinks(fix(e)) for e in cover]
        produced = "".join(self.body)
        body = "".join(cover or cover_extra) + (fr_typo(produced) if self.typo_fr else produced) + t.final_sect
        parts["word/document.xml"] = (t.head + body + t.tail).encode("utf-8")
        for name in t.order:
            if re.match(r"word/(header|footer)\d*\.xml$", name):
                parts[name] = fix(t.text(name)).encode("utf-8")  # marquage de classification conservé
            elif re.match(r"customXml/item\d+\.xml$", name) and b"CoverPageProperties" in t.parts[name]:
                x = replace_plain(replace_plain(t.text(name), replacements), tokens)
                if props.get("publish"):  # date de publication de la page de garde : date du rapport
                    x = re.sub(r"<PublishDate\s*/>|<PublishDate>[^<]*</PublishDate>",
                               lambda _: f"<PublishDate>{props['publish']}</PublishDate>", x)
                parts[name] = x.encode("utf-8")
            elif re.match(r"customXml/item\d+\.xml$", name) and b"_dlc_DocId" in t.parts[name]:
                parts[name] = strip_sharepoint_ids(t.text(name)).encode("utf-8")
        if "docProps/custom.xml" in parts:
            parts["docProps/custom.xml"] = strip_docid_props(t.text("docProps/custom.xml")).encode("utf-8")
        if "docProps/core.xml" in parts:
            parts["docProps/core.xml"] = core_props(t.text("docProps/core.xml"), props).encode("utf-8")
        if "word/settings.xml" in parts:
            parts["word/settings.xml"] = settings_update_fields(t.text("word/settings.xml")).encode("utf-8")
            drop_attached_template(parts)
        drop_orphans(parts)
        if "word/footnotes.xml" in parts:
            parts["word/footnotes.xml"] = self._footnotes(t.text("word/footnotes.xml")).encode("utf-8")
        return parts

    def _footnotes(self, xml: str) -> str:
        notes = [n for n in top_level(xml[xml.index(">", xml.index("<w:footnotes")) + 1:xml.rindex("</w:footnotes>")])
                 if 'w:type="' in n.split(">", 1)[0]]
        head = xml[:xml.index(">", xml.index("<w:footnotes")) + 1]
        st, rst = self.s.get("fn_text"), self.s.get("fn_ref")
        ppr = f'<w:pPr><w:pStyle w:val="{st}"/></w:pPr>' if st else ""
        rpr = f'<w:rPr><w:rStyle w:val="{rst}"/></w:rPr>' if rst else '<w:rPr><w:vertAlign w:val="superscript"/></w:rPr>'
        mine = [f'<w:footnote w:id="{i}"><w:p>{ppr}<w:r>{rpr}<w:footnoteRef/></w:r>'
                f'{self.run(" " + text)}</w:p></w:footnote>' for i, text in self.footnotes]
        mine = "".join(mine)
        return head + "".join(notes) + (fr_typo(mine) if self.typo_fr else mine) + "</w:footnotes>"


def unwrap_hyperlinks(xml: str) -> str:
    return re.sub(r"</?w:hyperlink\b[^>]*>", "", xml)


def replace_plain(xml: str, mapping) -> str:
    for k, v in sorted(mapping.items(), key=lambda kv: -len(kv[0])):
        if k:
            xml = xml.replace(esc(k), esc(v))
    return xml


def strip_sharepoint_ids(xml: str) -> str:
    """Vide l'identifiant et le lien SharePoint du document d'origine du modèle (métadonnées de bibliothèque)."""
    xml = re.sub(r"(<_dlc_DocId\b[^>]*>)[^<]*(</_dlc_DocId>)", r"\1\2", xml)
    xml = re.sub(r"(<_dlc_DocIdPersistId\b[^>]*>)[^<]*(</_dlc_DocIdPersistId>)", r"\1\2", xml)
    return re.sub(r"(<_dlc_DocIdUrl\b[^>]*>.*?</_dlc_DocIdUrl>)",
                  lambda m: re.sub(r"(<(Url|Description)>)[^<]*(</\2>)", r"\1\3", m.group(1)), xml, flags=re.S)


def strip_docid_props(xml: str) -> str:
    """Retire l'identifiant SharePoint du document d'origine. L'étiquette de sensibilité (MSIP_Label_*,
    ClassificationContentMarking*) est conservée, comme Word le fait pour un document créé depuis un modèle étiqueté :
    le marquage visible des en-têtes et pieds de page reste cohérent avec elle et Word sait le remplacer."""
    return re.sub(r'<property [^>]*name="_dlc_DocIdItemGuid"[^>]*>.*?</property>', "", xml, flags=re.S)


def label_texts(xml: str) -> list[str]:
    """Textes des marquages de l'étiquette de sensibilité (ClassificationContentMarking*Text de docProps/custom.xml),
    ou « » si une étiquette est posée sans marquage."""
    out = []
    for m in re.finditer(r'<property [^>]*name="ClassificationContentMarking(?:Header|Footer|Watermark)Text"[^>]*>'
                         r'(.*?)</property>', xml, flags=re.S):
        t = unesc(re.sub(r"<[^>]+>", "", m.group(1))).strip()
        if t and t not in out:
            out.append(t)
    if not out and re.search(r'<property [^>]*name="MSIP_Label_[^"]*_Enabled"', xml):
        out.append("")
    return out


DOC_MAIN = "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"
# relations du corps du modèle sans objet une fois ce corps remplacé (images, liens, graphiques, objets incorporés)
DROPPABLE = ("image", "hyperlink", "chart", "oleObject", "package", "diagramData", "diagramLayout",
             "diagramQuickStyle", "diagramColors", "diagramDrawing", "video", "audio", "media")
ORPHAN_DIRS = ("word/media/", "word/charts/", "word/embeddings/", "word/diagrams/")


def _rel_targets(parts) -> set:
    """Parties visées par les relations internes de toutes les parties .rels du paquet."""
    out = set()
    for name, data in parts.items():
        m = re.match(r"(.*?)_rels/([^/]+)\.rels$", name)
        if not m:
            continue
        src_dir = m.group(1).rstrip("/")
        for rel in re.finditer(r"<Relationship\b[^>]*/?>", data.decode("utf-8")):
            r = rel.group(0)
            tg = re.search(r'\bTarget="([^"]+)"', r)
            if not tg or 'TargetMode="External"' in r:
                continue
            t = tg.group(1)
            out.add(t.lstrip("/") if t.startswith("/") else posixpath.normpath(posixpath.join(src_dir, t)))
    return out


def drop_orphans(parts):
    """Relations du document que plus rien ne référence (images, liens, graphiques du corps et de la page de garde du
    modèle : ancien logo client, adresse e-mail de l'auteur du modèle...) et parties qu'elles seules visaient."""
    rk = "word/_rels/document.xml.rels"
    if rk not in parts:
        return
    doc = parts["word/document.xml"].decode("utf-8")
    rels = parts[rk].decode("utf-8")

    def keep(m):
        r = m.group(0)
        rid = re.search(r'\bId="([^"]+)"', r)
        typ = re.search(r'\bType="[^"]*/([^"/]+)"', r)
        if rid and typ and typ.group(1) in DROPPABLE and f'"{rid.group(1)}"' not in doc:
            return ""
        return r
    parts[rk] = re.sub(r"<Relationship\b[^>]*/?>", keep, rels).encode("utf-8")
    while True:
        used = _rel_targets(parts)
        gone = [n for n in parts if n.startswith(ORPHAN_DIRS) and "/_rels/" not in n and n not in used]
        if not gone:
            break
        for n in gone:
            del parts[n]
            d, b = posixpath.split(n)
            parts.pop(f"{d}/_rels/{b}.rels", None)
    ct = parts["[Content_Types].xml"].decode("utf-8")
    ct = re.sub(r'<Override\b[^>]*\bPartName="/([^"]+)"[^>]*/>', lambda m: m.group(0) if m.group(1) in parts else "", ct)
    parts["[Content_Types].xml"] = ct.encode("utf-8")


def drop_attached_template(parts):
    """Modèle attaché du document d'origine (chemin local de son auteur : C:\\Users\\<nom>\\...) retiré."""
    st = parts["word/settings.xml"].decode("utf-8")
    m = re.search(r'<w:attachedTemplate\b[^>]*\br:id="([^"]+)"[^>]*/>', st)
    if not m:
        return
    parts["word/settings.xml"] = st.replace(m.group(0), "").encode("utf-8")
    rk = "word/_rels/settings.xml.rels"
    if rk in parts:
        x = parts[rk].decode("utf-8")
        x = re.sub(rf'<Relationship\b[^>]*\bId="{re.escape(m.group(1))}"[^>]*/>', "", x)
        parts[rk] = x.encode("utf-8")


_RUN = re.compile(r"<w:r>(<w:rPr>.*?</w:rPr>)?(.*?)</w:r>", re.S)
_T = re.compile(r"(<w:t(?: [^>]*)?>)([^<]*)(</w:t>)")


def fr_typo(xml: str) -> str:
    """Typographie française du texte produit : espace insécable avant « ; : ! ? » et à l'intérieur des guillemets
    (le signe ne se retrouve jamais seul en début de ligne) ; commandes (police à chasse fixe) inchangées."""
    def run(m):
        if FONT_MONO in (m.group(1) or ""):
            return m.group(0)
        return _T.sub(lambda t: t.group(1) + _nbsp(t.group(2)) + t.group(3), m.group(0))
    return _RUN.sub(run, xml)


def _nbsp(s: str) -> str:
    return re.sub(r" ([;:!?»])", "\u00a0\\1", s).replace("« ", "«\u00a0")


def core_props(xml: str, props) -> str:
    def put(tag, val, attrs=""):
        nonlocal xml
        if val is None:
            return
        pat = re.compile(rf"<{tag}\b[^>]*?(?:/>|>.*?</{tag}>)", re.S)
        new = f"<{tag}{attrs}>{esc(val)}</{tag}>"
        if pat.search(xml):
            xml = pat.sub(lambda _: new, xml, count=1)
        else:
            xml = xml.replace("</cp:coreProperties>", new + "</cp:coreProperties>")
    put("dc:title", props.get("title"))
    put("dc:creator", props.get("author"))
    put("cp:lastModifiedBy", props.get("author"))
    put("cp:revision", "1")
    put("dc:subject", props.get("subject"))
    if props.get("date"):
        put("dcterms:created", props["date"], ' xsi:type="dcterms:W3CDTF"')
        put("dcterms:modified", props["date"], ' xsi:type="dcterms:W3CDTF"')
    xml = re.sub(r"<cp:lastPrinted>.*?</cp:lastPrinted>", "", xml)
    return xml


SETTINGS_AFTER = ("w:hdrShapeDefaults", "w:footnotePr", "w:endnotePr", "w:compat", "w:docVars", "w:rsids",
                  "m:mathPr", "w:attachedSchema", "w:themeFontLang", "w:clrSchemeMapping", "w:doNotIncludeSubdocsInStats",
                  "w:doNotAutoCompressPictures", "w:forceUpgrade", "w:captions", "w:readModeInkLockDown",
                  "w:smartTagType", "sl:schemaLibrary", "w:shapeDefaults", "w:doNotEmbedSmartTags", "w:decimalSymbol",
                  "w:listSeparator")


def settings_update_fields(xml: str) -> str:
    """Demande à Word de mettre à jour les champs (sommaire) à l'ouverture."""
    if "<w:updateFields" in xml:
        return re.sub(r'<w:updateFields\b[^>]*/>', '<w:updateFields w:val="true"/>', xml)
    for tag in SETTINGS_AFTER:
        i = xml.find(f"<{tag}")
        if i >= 0:
            return xml[:i] + '<w:updateFields w:val="true"/>' + xml[i:]
    return xml.replace("</w:settings>", '<w:updateFields w:val="true"/></w:settings>')


def landscape_of(sect: str) -> str:
    m = re.search(r'<w:pgSz w:w="(\d+)" w:h="(\d+)"', sect)
    if not m:
        return sect
    w, h = m.groups()
    return re.sub(r"<w:pgSz\b[^>]*/>", f'<w:pgSz w:w="{h}" w:h="{w}" w:orient="landscape"/>', sect, count=1)


def plain_sect(sect: str) -> str:
    """Propriétés de section sans renvoi d'en-tête / pied (hérités) ni première page distincte."""
    sect = re.sub(r"<w:(header|footer)Reference\b[^>]*/>", "", sect)
    sect = sect.replace("<w:titlePg/>", "")
    return re.sub(r'<w:type w:val="[^"]*"/>', "", sect)


def write(path, parts: dict, order: list):
    names = [n for n in order if n in parts] + [n for n in parts if n not in order]
    names.sort(key=lambda n: n != "[Content_Types].xml")
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        for n in names:
            zi = zipfile.ZipInfo(n, date_time=(1980, 1, 1, 0, 0, 0))
            zi.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(zi, parts[n])


# ----------------------------------------------------------------- modèle neutre intégré
def builtin_parts() -> dict:
    ct = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
          '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
          '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
          '<Default Extension="xml" ContentType="application/xml"/>'
          '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.'
          'wordprocessingml.document.main+xml"/>'
          '<Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.'
          'wordprocessingml.styles+xml"/>'
          '<Override PartName="/word/numbering.xml" ContentType="application/vnd.openxmlformats-officedocument.'
          'wordprocessingml.numbering+xml"/>'
          '<Override PartName="/word/settings.xml" ContentType="application/vnd.openxmlformats-officedocument.'
          'wordprocessingml.settings+xml"/>'
          '<Override PartName="/word/footnotes.xml" ContentType="application/vnd.openxmlformats-officedocument.'
          'wordprocessingml.footnotes+xml"/>'
          '<Override PartName="/word/footer1.xml" ContentType="application/vnd.openxmlformats-officedocument.'
          'wordprocessingml.footer+xml"/>'
          '<Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.'
          'core-properties+xml"/>'
          '<Override PartName="/docProps/app.xml" ContentType="application/vnd.openxmlformats-officedocument.'
          'extended-properties+xml"/></Types>')
    rels = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/'
            'officeDocument" Target="word/document.xml"/>'
            '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/'
            'core-properties" Target="docProps/core.xml"/>'
            '<Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/'
            'extended-properties" Target="docProps/app.xml"/></Relationships>')
    R = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/"
    drels = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
             '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
             f'<Relationship Id="rId1" Type="{R}styles" Target="styles.xml"/>'
             f'<Relationship Id="rId2" Type="{R}numbering" Target="numbering.xml"/>'
             f'<Relationship Id="rId3" Type="{R}settings" Target="settings.xml"/>'
             f'<Relationship Id="rId4" Type="{R}footnotes" Target="footnotes.xml"/>'
             f'<Relationship Id="rId5" Type="{R}footer" Target="footer1.xml"/></Relationships>')
    ns = (f'xmlns:w="{W_NS}" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"')
    sect = ('<w:sectPr><w:footerReference w:type="default" r:id="rId5"/><w:pgSz w:w="11906" w:h="16838"/>'
            '<w:pgMar w:top="1418" w:right="1134" w:bottom="1134" w:left="1134" w:header="567" w:footer="425" '
            'w:gutter="0"/></w:sectPr>')
    document = (f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<w:document {ns}><w:body>{sect}'
                '</w:body></w:document>')
    footer = (f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<w:ftr {ns}><w:p><w:pPr><w:jc w:val="center"/>'
              '</w:pPr><w:r><w:rPr><w:sz w:val="16"/></w:rPr><w:t xml:space="preserve">[APPNAME] – </w:t></w:r>'
              '<w:r><w:fldChar w:fldCharType="begin"/></w:r><w:r><w:instrText xml:space="preserve"> PAGE </w:instrText>'
              '</w:r><w:r><w:fldChar w:fldCharType="separate"/></w:r><w:r><w:rPr><w:sz w:val="16"/></w:rPr><w:t>1</w:t>'
              '</w:r><w:r><w:fldChar w:fldCharType="end"/></w:r></w:p></w:ftr>')
    color = HEADER_FILL

    def pstyle(sid, name, ppr="", rpr="", based="Normal", nxt="Normal"):
        return (f'<w:style w:type="paragraph" w:styleId="{sid}"><w:name w:val="{name}"/>'
                + (f'<w:basedOn w:val="{based}"/>' if based else "") + f'<w:next w:val="{nxt}"/><w:qFormat/>'
                f'<w:pPr>{ppr}</w:pPr><w:rPr>{rpr}</w:rPr></w:style>')
    styles = (f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<w:styles {ns}>'
              f'<w:docDefaults><w:rPrDefault><w:rPr><w:rFonts w:ascii="{FONT_LIGHT}" w:hAnsi="{FONT_LIGHT}" '
              f'w:cs="{FONT_LIGHT}" w:eastAsia="{FONT_LIGHT}"/><w:sz w:val="21"/><w:szCs w:val="21"/>'
              '<w:lang w:val="fr-FR"/></w:rPr>'
              '</w:rPrDefault><w:pPrDefault><w:pPr><w:spacing w:before="60" w:after="120" w:line="264" '
              'w:lineRule="auto"/><w:jc w:val="both"/></w:pPr></w:pPrDefault></w:docDefaults>'
              '<w:style w:type="paragraph" w:default="1" w:styleId="Normal"><w:name w:val="Normal"/><w:qFormat/>'
              '</w:style>'
              + pstyle("Title", "Title", '<w:spacing w:before="2400" w:after="240"/><w:jc w:val="left"/>',
                       f'{SEMI}<w:color w:val="{color}"/><w:sz w:val="56"/>')
              + pstyle("Subtitle", "Subtitle", '<w:jc w:val="left"/>', '<w:color w:val="595959"/><w:sz w:val="32"/>')
              + pstyle("Heading1", "heading 1", '<w:keepNext/><w:keepLines/><w:pageBreakBefore/><w:numPr><w:numId '
                       'w:val="1"/></w:numPr><w:spacing w:before="240" w:after="240"/><w:jc w:val="left"/>'
                       '<w:outlineLvl w:val="0"/>', f'{SEMI}<w:color w:val="{color}"/><w:sz w:val="36"/>')
              + pstyle("Heading2", "heading 2", '<w:keepNext/><w:keepLines/><w:numPr><w:ilvl w:val="1"/><w:numId '
                       'w:val="1"/></w:numPr><w:spacing w:before="240" w:after="120"/><w:jc w:val="left"/>'
                       '<w:outlineLvl w:val="1"/>', f'{SEMI}<w:color w:val="{color}"/><w:sz w:val="28"/>')
              + pstyle("Heading3", "heading 3", '<w:keepNext/><w:keepLines/><w:numPr><w:ilvl w:val="2"/><w:numId '
                       'w:val="1"/></w:numPr><w:spacing w:before="200" w:after="80"/><w:jc w:val="left"/>'
                       '<w:outlineLvl w:val="2"/>', f'{SEMI}<w:color w:val="{color}"/><w:sz w:val="24"/>')
              + pstyle("ListBullet", "List Bullet", '<w:numPr><w:numId w:val="2"/></w:numPr><w:spacing w:before="0" '
                       'w:after="60"/>')
              + pstyle("Code", "Code", '<w:shd w:val="clear" w:color="auto" w:fill="F2F2F2"/><w:spacing w:before="60" '
                       'w:after="120" w:line="240" w:lineRule="auto"/><w:jc w:val="left"/>',
                       f'<w:rFonts w:ascii="{FONT_MONO}" w:hAnsi="{FONT_MONO}" w:cs="{FONT_MONO}"/><w:sz w:val="17"/>')
              + pstyle("TableText", "Table Text", '<w:spacing w:before="20" w:after="20" w:line="240" '
                       'w:lineRule="auto"/><w:jc w:val="left"/>', '<w:sz w:val="18"/>')
              + pstyle("Caption", "caption", '<w:jc w:val="center"/>', '<w:i/><w:sz w:val="18"/>')
              + pstyle("TOCHeading", "TOC Heading", '<w:spacing w:before="240" w:after="240"/>',
                       f'{SEMI}<w:color w:val="{color}"/><w:sz w:val="32"/>')
              + pstyle("FootnoteText", "footnote text", '<w:spacing w:before="0" w:after="0"/>', '<w:sz w:val="16"/>')
              + '<w:style w:type="character" w:styleId="FootnoteReference"><w:name w:val="footnote reference"/>'
              '<w:rPr><w:vertAlign w:val="superscript"/></w:rPr></w:style>'
              '<w:style w:type="table" w:default="1" w:styleId="TableNormal"><w:name w:val="Normal Table"/>'
              '<w:tblPr><w:tblInd w:w="0" w:type="dxa"/><w:tblCellMar><w:top w:w="0" w:type="dxa"/><w:left w:w="108" '
              'w:type="dxa"/><w:bottom w:w="0" w:type="dxa"/><w:right w:w="108" w:type="dxa"/></w:tblCellMar>'
              '</w:tblPr></w:style>'
              '<w:style w:type="table" w:styleId="TableGrid"><w:name w:val="Table Grid"/><w:basedOn '
              'w:val="TableNormal"/><w:tblPr><w:tblBorders>'
              + "".join(f'<w:{s} w:val="single" w:sz="4" w:space="0" w:color="A6A6A6"/>'
                        for s in ("top", "left", "bottom", "right", "insideH", "insideV"))
              + '</w:tblBorders></w:tblPr></w:style></w:styles>')
    lvls = "".join(
        f'<w:lvl w:ilvl="{i}"><w:start w:val="1"/><w:numFmt w:val="decimal"/><w:pStyle w:val="Heading{i + 1}"/>'
        f'<w:lvlText w:val="{".".join(f"%{k + 1}" for k in range(i + 1))}"/><w:lvlJc w:val="left"/>'
        f'<w:pPr><w:ind w:left="{567 + 284 * i}" w:hanging="{567 + 284 * i}"/></w:pPr></w:lvl>' for i in range(3))
    numbering = (f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<w:numbering {ns}>'
                 f'<w:abstractNum w:abstractNumId="0"><w:multiLevelType w:val="multilevel"/>{lvls}</w:abstractNum>'
                 '<w:abstractNum w:abstractNumId="1"><w:multiLevelType w:val="singleLevel"/><w:lvl w:ilvl="0">'
                 '<w:start w:val="1"/><w:numFmt w:val="bullet"/><w:lvlText w:val="•"/><w:lvlJc w:val="left"/>'
                 '<w:pPr><w:ind w:left="567" w:hanging="283"/></w:pPr></w:lvl></w:abstractNum>'
                 '<w:num w:numId="1"><w:abstractNumId w:val="0"/></w:num>'
                 '<w:num w:numId="2"><w:abstractNumId w:val="1"/></w:num></w:numbering>')
    settings = (f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<w:settings {ns}>'
                '<w:defaultTabStop w:val="708"/><w:footnotePr><w:footnote w:id="-1"/><w:footnote w:id="0"/>'
                '</w:footnotePr><w:compat><w:compatSetting w:name="compatibilityMode" '
                'w:uri="http://schemas.microsoft.com/office/word" w:val="15"/></w:compat></w:settings>')
    footnotes = (f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<w:footnotes {ns}>'
                 '<w:footnote w:type="separator" w:id="-1"><w:p><w:pPr><w:spacing w:after="0"/></w:pPr><w:r>'
                 '<w:separator/></w:r></w:p></w:footnote><w:footnote w:type="continuationSeparator" w:id="0"><w:p>'
                 '<w:pPr><w:spacing w:after="0"/></w:pPr><w:r><w:continuationSeparator/></w:r></w:p></w:footnote>'
                 '</w:footnotes>')
    core = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<cp:coreProperties '
            'xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
            'xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/" '
            'xmlns:dcmitype="http://purl.org/dc/dcmitype/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">'
            '<dc:title></dc:title></cp:coreProperties>')
    app = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<Properties '
           'xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties"></Properties>')
    return {"[Content_Types].xml": ct, "_rels/.rels": rels, "word/document.xml": document,
            "word/_rels/document.xml.rels": drels, "word/styles.xml": styles, "word/numbering.xml": numbering,
            "word/settings.xml": settings, "word/footnotes.xml": footnotes, "word/footer1.xml": footer,
            "docProps/core.xml": core, "docProps/app.xml": app}
