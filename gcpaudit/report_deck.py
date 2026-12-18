"""Support de restitution intermédiaire (report --pptx) : une idée par diapositive, titre qui la porte, sur les
dispositions du modèle PowerPoint (couverture, agenda, intercalaires numérotés, contexte, « titre seul » avec fil
d'Ariane, contacts, page de fin).

Contexte et avancement (périmètre, objectifs ; démarche par phase et chiffres clés), premiers constats (niveau de
sécurité global provisoire, points forts et axes d'amélioration ; répartition des vulnérabilités par niveau de risque
et par environnement, puis leur liste ; une diapositive par vulnérabilité principale : constat, risque,
recommandation), plan d'action (matrice gain × coût, mesures à engager en premier), prochaines étapes (étapes jusqu'au
rapport final, points à confirmer), contacts, puis en annexe les preuves de chaque vulnérabilité retenue (les lignes
des tableaux du rapport Word). Les couleurs sont celles du thème du modèle (bg2 : couleur principale, accent3 :
foncée, accent1 : vive, accent6 : gris clair), sauf celles des niveaux de risque.
"""
from __future__ import annotations

from . import constats, plain, pptx, vln
from .docx import _nbsp, write as write_zip
from .pptx import EMU as IN, PT, height, line_h, para
from .profiles import proposals
from .report_word import (COV_CAUSE, ENV_LABEL, EXEC_AXES, LEVEL_COLOR, RISK_LABEL, col_widths, cut, lcfirst,
                          txt, ucfirst)

GAP = IN * 3 // 10  # entre deux blocs
BRAND, DARK, VIVID, GREY, TINT = "bg2", "accent3", "accent1", "accent6", "bg2:20:80"
INK, WHITE, MUTED, RULE = "tx1", "bg1", "595959", "C0C0C0"
HEAD_FONT = "+mj-lt"
# niveaux de risque, comme l'échelle de criticité des supports de restitution (critique, majeur, important, mineur)
RISK_COLOR = {"critical": "FF2A49", "high": "FFCA4A", "medium": "FFFF61", "low": "accent1", "info": "D9D9D9",
              "none": "D9D9D9"}
PRIO_COLOR = {"+++": "FF2A49", "++": "FFC000", "+": BRAND}
PRIO_ORDER = {"+++": 0, "++": 1, "+": 2}
SZ_TITLE, SZ_HEAD, SZ_TEXT, SZ_SMALL, SZ_NOTE, SZ_CELL = 2000, 1600, 1400, 1200, 1000, 1000
LISTED = 5  # éléments cités par rubrique du périmètre et des points à confirmer
CELL_LINES = 4  # lignes d'une cellule de preuve ; au-delà, leur nombre
LEVELS = ("critical", "high", "medium", "low")
ROUND = '<a:gd name="adj" fmla="val 8000"/>'
PAD = pptx.CELL_MAR[0] * 2  # marges horizontales d'une cellule


def effort_sum(v) -> int:
    return sum(int(x) for x in v["effort"])


def effort_word(v) -> str:
    """Effort d'une mesure (complexité + charge + coût, de 3 à 9) : limité, modéré ou important."""
    s = effort_sum(v)
    return "limité" if s <= 4 else "modéré" if s <= 6 else "important"


class Deck:
    def __init__(self, rep, template=None):
        self.r, self.T = rep, rep.tr
        self.t = pptx.Template(template)
        forced = rep.m.get("deck_layouts") or {}
        self.content = self.t.role("content", forced)
        self.cover = self.t.role("cover", forced) or self.content
        self.agenda = self.t.role("agenda", forced)
        self.divider = self.t.role("divider", forced)
        self.context_layout = self.t.role("context", forced)
        self.contacts = self.t.role("contacts", forced, self.cover)
        self.end = self.t.role("end", forced, self.cover)
        self.lang = "fr-FR" if self.T.fr else "en-US"
        x, y, w, h = self.t.frame
        if self.content.title() is None:
            raise ValueError("modèle PowerPoint : aucune disposition avec un titre")
        tf = self.content.title().frame
        top = max(y, tf[1] + tf[3] + IN // 20)
        self.X, self.Y, self.W, self.H = x, top, w, y + h - top
        self.slides: list[pptx.Slide] = []
        self.retained = [v for v in rep.vlns if v["decision"] == "vln"]
        self.info = [v for v in rep.vlns if v["decision"] != "vln"]
        # support exhaustif : vulnérabilités retenues puis informatives, chacune listée, détaillée et ses preuves
        self.vulns = self.retained + self.info

    # ------------------------------------------------------------- briques
    def run(self, text, **kw) -> str:
        return pptx.run(_nbsp(text) if self.T.fr else text, lang=self.lang, **kw)

    def rich(self, text, **kw) -> str:
        return pptx.rich(_nbsp(text) if self.T.fr else text, lang=self.lang, **kw)

    def slide(self, layout) -> pptx.Slide:
        s = pptx.Slide(layout)
        self.slides.append(s)
        return s

    @staticmethod
    def tops(layout, title) -> list:
        """Espaces réservés situés au-dessus du titre (fil d'Ariane, chapitre), de gauche à droite."""
        return sorted((p for p in layout.texts() if p.frame[1] + p.frame[3] <= title.frame[1] + IN // 20),
                      key=lambda p: p.frame[0])

    def content_slide(self, crumb, title, title_w=None) -> pptx.Slide:
        """Diapositive « titre seul » : fil d'Ariane (premier espace réservé au-dessus du titre) et titre, réduit à
        title_w pour laisser place à un repère en haut à droite."""
        s = self.slide(self.content)
        t = s.layout.title()
        frame = (t.frame[0], t.frame[1], title_w, t.frame[3]) if title_w else None
        s.placeholder(t, para(self.run(title)), frame)
        if crumb:
            for ph in self.tops(s.layout, t)[:1]:
                s.placeholder(ph, para(self.run(crumb)))
        return s

    def text(self, s, x, y, w, h, paras, anchor="t", name="Text"):
        s.shape(x, y, w, h, paras, anchor=anchor, ins=(0, 0, 0, 0), name=name)

    def heading(self, s, x, y, w, text) -> int:
        """Intertitre (police des titres, couleur principale) ; -> y sous l'intertitre."""
        h = line_h(SZ_HEAD) + IN // 20
        self.text(s, x, y, w, h, para(self.run(text, sz=SZ_HEAD, color=BRAND, font=HEAD_FONT)), name="Heading")
        return y + h

    def note(self, s, texts):
        """Note en bas de la zone de contenu (échelle, renvois au rapport)."""
        if not texts:
            return
        h = sum(height(t, self.W, SZ_NOTE) for t in texts)
        self.text(s, self.X, self.Y + self.H - h, self.W, h,
                  "".join(para(self.run(t, sz=SZ_NOTE, i=True, color=MUTED)) for t in texts), anchor="b", name="Note")

    def box(self, s, x, y, w, h, paras="", bg=GREY, anchor="ctr", name="Box", ln=None, fx="", vert=""):
        s.shape(x, y, w, h, paras, bg=bg, ln=ln, geom="roundRect", adj=ROUND, anchor=anchor,
                ins=(IN // 10, IN // 20, IN // 10, IN // 20), name=name, fx=fx, vert=vert)

    def bullets(self, texts, sz=SZ_SMALL, color=INK, after=300) -> str:
        return "".join(para(self.rich(t, sz=sz, color=color), after=after, bullet=BRAND) for t in texts)

    @staticmethod
    def fit(texts, w, sz, room, more) -> list:
        """Lignes qui tiennent dans room (EMU), la dernière remplacée au besoin par more(nombre de lignes omises)."""
        out, used = [], 0
        for t in texts:
            h = height(t.replace("**", ""), w, sz) + 300 * PT // 100
            if used + h > room:
                rest = len(texts) - len(out)
                if out and used + line_h(sz) > room:
                    out.pop()
                    rest += 1
                return out + [more(rest)]
            out.append(t)
            used += h
        return out

    def rail(self, s, y, glyph, head, items, bottom) -> int:
        """Rubrique jalonnée : pastille, intertitre, puces ; trait vertical sous la pastille, le long de la rubrique.
        -> y atteint."""
        d = IN * 45 // 100
        x = self.X + d + IN // 5
        w = self.X + self.W - x
        s.shape(self.X, y, d, d, para(self.run(glyph, sz=SZ_HEAD, b=True, color=WHITE), algn="ctr"), bg=BRAND,
                geom="ellipse", anchor="ctr", ins=(0, 0, 0, 0), name="Marker")
        self.text(s, x, y, w, d, para(self.run(head, sz=SZ_HEAD, color=BRAND, font=HEAD_FONT)), anchor="ctr",
                  name="Heading")
        top = y + d + IN // 10
        h = min(sum(height(t.replace("**", ""), w - IN // 4, SZ_HEAD) + 600 * PT // 100 for t in items), bottom - top)
        self.text(s, x, top, w, h, self.bullets(items, sz=SZ_HEAD, after=600))
        s.shape(self.X + d // 2 - IN // 100, y + d + IN // 20, IN // 50, max(h, IN // 10), bg=BRAND, name="Rail")
        return top + h + IN // 8

    def period(self) -> str:
        T, r = self.T, self.r
        if r.start and r.end and r.start != r.end:
            return T("du {start} au {end}", start=T.date(r.start), end=T.date(r.end))
        return T("le {date}", date=T.date(r.start or r.date))

    # ------------------------------------------------------------- diapositives
    def build(self):
        T = self.T
        annexed = [v for v in self.vulns if any(self.r.table_of(v, g)[0] for g in v["checks"])]
        chapters = [T("Contexte et avancement"), T("Premiers constats"), T("Plan d'action"), T("Prochaines étapes")]
        parts = [self.context, self.findings, self.action_plan, self.next_steps]
        if annexed:
            chapters.append(T("Annexes : preuves"))
            parts.append(lambda: self.evidence(annexed))
        self.cover_slide()
        agenda = self.slide(self.agenda) if self.agenda else self.content_slide("", T("Agenda"))
        for i, (chapter, part) in enumerate(zip(chapters, parts)):
            if annexed and i == len(chapters) - 1:
                self.contacts_slide()
            self.divider_slide(i + 1, chapter)
            part()
        if not annexed:
            self.contacts_slide()
        if self.end:
            self.slide(self.end)
        self.agenda_fill(agenda, chapters)

    def cover_slide(self):
        T, r = self.T, self.r
        s = self.slide(self.cover)
        t = s.layout.title()
        if t:
            client = txt(r.m, "client")
            s.placeholder(t, para(self.run(T("Audit de sécurité Google Cloud")))
                          + (para(self.run(client, color=VIVID)) if client else ""))
        for ph, text in zip(s.layout.texts(), (T("Restitution intermédiaire"),
                                               T.date(r.date) + " · " + T("Document provisoire"))):
            s.placeholder(ph, para(self.run(text)))

    @staticmethod
    def rows(phs) -> list:
        """Espaces réservés groupés par ligne (même hauteur, à une demi-hauteur près), dans l'ordre donné."""
        rows = []
        for p in phs:
            if rows and abs(p.frame[1] - rows[-1][0].frame[1]) < max(rows[-1][0].frame[3] // 2, 1):
                rows[-1].append(p)
            else:
                rows.append([p])
        return [sorted(row, key=lambda p: p.frame[0]) for row in rows]

    def agenda_fill(self, s, chapters):
        """Agenda : lignes de la disposition (numéro, chapitre), sinon dessinées."""
        if s.layout is self.agenda:
            if s.layout.title():
                s.placeholder(s.layout.title(), para(self.run("AGENDA")))
            for i, (row, chapter) in enumerate(zip(self.rows(s.layout.texts()), chapters)):
                texts = ([f"{i + 1:02d}"] if len(row) > 1 else []) + [chapter]
                for ph, text in zip(row, texts):
                    s.placeholder(ph, para(self.run(text)))
            return
        rh = min(IN * 8 // 10, self.H // len(chapters))
        nw = IN * 12 // 10
        for i, chapter in enumerate(chapters):
            y = self.Y + i * rh
            self.text(s, self.X, y, nw, rh, para(self.run(f"{i + 1:02d}", sz=2800, b=True, color=BRAND,
                                                          font=HEAD_FONT)), anchor="ctr")
            self.text(s, self.X + nw, y, self.W - nw, rh, para(self.run(chapter, sz=SZ_TITLE, color=INK)),
                      anchor="ctr")
            if i:
                s.shape(self.X, y, self.W, IN // 100, bg=RULE, name="Rule")

    def divider_slide(self, n, title):
        if not self.divider:
            return
        s = self.slide(self.divider)
        if s.layout.title():
            s.placeholder(s.layout.title(), para(self.run(title)))
        texts = s.layout.texts()
        if texts:
            s.placeholder(texts[0], para(self.run(f"{n}.")))

    # 1. contexte et avancement
    def context(self):
        """Périmètre (projets et leur environnement) et objectifs, sur la disposition « contexte, enjeux et
        objectifs » du modèle s'il en a une ; bandeau : résultats à confirmer."""
        T, r = self.T, self.r
        title = T("Une revue de la configuration de sécurité de {projects}, menée en lecture seule",
                  projects=r.projects_phrase())
        lead = T("{client} a souhaité faire évaluer la configuration de sécurité de {scope}.",
                 client=ucfirst(r.client), scope=r.scope)
        projects = [f"{p} · {T(ENV_LABEL[r.envs[p][0]])}" if p in r.envs else p for p in r.audited]
        if len(projects) > LISTED + 1:
            projects = projects[:LISTED] + [T("et {n} autres projets", n=len(projects) - LISTED)]
        goals = [T("Évaluer la configuration de sécurité au regard des bonnes pratiques de Google Cloud et du CIS "
                   "Benchmark"),
                 T("Identifier les vulnérabilités et apprécier leur risque dans le contexte de l'environnement"),
                 T("Proposer un plan d'action priorisé")]
        band = (T("{company} présente ici les premiers résultats de l'audit, à confirmer d'ici au rapport final.",
                  company=r.company) if r.company else
                T("Ce document présente les premiers résultats de l'audit, à confirmer d'ici au rapport final."))
        lay = self.context_layout
        if lay:
            s = self.slide(lay)
            t = lay.title()
            s.placeholder(t, para(self.run(title)))
            tops = self.tops(lay, t)
            for ph in tops[:1]:
                s.placeholder(ph, para(self.run(T("Contexte et avancement"))))
            rest = [p for p in lay.texts() if p not in tops]
            rows = self.rows(sorted(rest, key=lambda p: (p.frame[1], p.frame[0])))
            fills = [[para(self.run(T("Périmètre"))), para(self.run(T("Objectifs")))],
                     [para(self.rich(lead), after=600) + "".join(para(self.rich(x), after=300, bullet=BRAND)
                                                                 for x in projects),
                      "".join(para(self.rich(x), after=300, bullet=BRAND) for x in goals)], [para(self.run(band))]]
            for row, paras in zip(rows, fills):
                for ph, xml in zip(row, paras):
                    s.placeholder(ph, xml)
        else:
            s = self.content_slide(T("Contexte et avancement"), title)
            cw = (self.W - GAP) // 2
            bh = IN * 9 // 10
            ph = self.H - bh - GAP
            blocks = ((T("Périmètre"), para(self.rich(lead, sz=SZ_TEXT, color=INK), after=600)
                       + self.bullets(projects, sz=SZ_TEXT)),
                      (T("Objectifs"), self.bullets(goals, sz=SZ_TEXT)))
            for i, (head, paras) in enumerate(blocks):
                x = self.X + i * (cw + GAP)
                self.box(s, x, self.Y, cw, ph, name="Panel")
                y = self.heading(s, x + IN // 5, self.Y + IN // 5, cw - IN * 2 // 5, head)
                s.shape(x + IN // 5, y, cw - IN * 2 // 5, IN // 80, bg=BRAND, name="Rule")
                self.text(s, x + IN // 5, y + IN // 8, cw - IN * 2 // 5, self.Y + ph - y - IN // 4, paras)
            self.box(s, self.X, self.Y + self.H - bh, self.W, bh, para(self.run(band, sz=SZ_HEAD, color=WHITE)),
                     bg=BRAND, name="Band")
        self.progress()

    def phases(self, s, cols, bottom):
        """Phases côte à côte : (titre, [lignes], (chiffre, libellé)) : en-tête foncé, carte, chiffre clé en bas."""
        n = len(cols)
        weights = [3, 4, 3] if n == 3 else [1] * n
        avail = self.W - (n - 1) * GAP // 2
        hh, fh = IN * 6 // 10, IN * 13 // 10
        x = self.X
        for (head, lines, (big, label)), wt in zip(cols, weights):
            w = avail * wt // sum(weights)
            self.box(s, x, self.Y, w, hh, para(self.run(head, sz=SZ_TITLE, b=True, color=WHITE), algn="ctr"),
                     bg=DARK, name="Phase")
            top = self.Y + hh + IN // 8
            fy = bottom - fh
            self.box(s, x, top, w, fy - IN // 8 - top, self.bullets(lines, after=600), bg=WHITE, ln=RULE, anchor="t",
                     name="Card")
            self.box(s, x, fy, w, fh, para(self.run(big, sz=3600, b=True, color=BRAND, font=HEAD_FONT), algn="ctr")
                     + para(self.run(label, sz=SZ_SMALL, color=INK), algn="ctr"), bg=TINT, name="Figure")
            x += w + GAP // 2

    def progress(self):
        """Démarche par phase (collecte, analyse, restitution), chacune avec son chiffre clé : projets collectés,
        points de contrôle évalués, vulnérabilités retenues."""
        T, r = self.T, self.r
        total, missing = len(r.agg), len(r.missing)
        if not missing:
            title = T("Les {total} points de contrôle ont pu être évalués", total=total)
        elif r.n_evaluated < total:
            title = T("{n} points de contrôle sur {total} ont pu être évalués à ce stade", n=r.n_evaluated, total=total)
        else:
            title = T("Les {total} points de contrôle ont pu être évalués, {n} sur une partie du périmètre seulement",
                      total=total, n=missing)
        s = self.content_slide(T("Contexte et avancement"), title)
        collect = [T("Collecte des configurations en lecture seule, {period}", period=self.period())]
        if missing:
            collect.append(T("{n}, faute de droits de lecture ou de données", n=T.plural(
                missing, "point de contrôle non évalué sur tout ou partie du périmètre",
                "points de contrôle non évalués sur tout ou partie du périmètre")))
        analyse = [T("Analyse hors ligne de {n} points de contrôle", n=total),
                   T("Référentiels : bonnes pratiques de Google Cloud et CIS Benchmark"),
                   T("Risque apprécié selon le contexte : exposition, chaînage, environnement, données")]
        restit = [T("**Restitution intermédiaire** : premiers constats (ce document)"),
                  T("Rapport final : synthèse managériale, vulnérabilités, plan d'action priorisé"),
                  T("Classeurs de preuves, un par vulnérabilité")]
        n, ne = len(self.retained), len(r.entries)
        notes = [T("Les points non évalués tiennent à des droits de lecture ou à des API manquants ; les droits à "
                   "accorder figurent dans la partie « Prochaines étapes ».") if missing else
                 T("Tous les points de contrôle ont pu être évalués sur l'ensemble du périmètre.")]
        if r.level == "Non déterminé":
            notes.append(T("Plus d'un quart des points de contrôle n'ayant pas pu être évalué, le niveau de sécurité "
                           "global ne peut pas encore être déterminé."))
        bottom = self.Y + self.H - sum(height(t, self.W, SZ_NOTE) for t in notes) - IN // 8
        self.phases(s, [(T("Collecte"), collect,
                         (str(ne), T("projet collecté") if ne == 1 else T("projets collectés"))),
                        (T("Analyse"), analyse, (f"{r.n_evaluated}/{total}", T("points de contrôle évalués"))),
                        (T("Restitution"), restit,
                         (str(n), T("vulnérabilité retenue à ce stade") if n == 1 else
                          T("vulnérabilités retenues à ce stade")))], bottom)
        self.note(s, notes)

    # 2. premiers constats
    def findings(self):
        self.synthesis()
        self.distribution()
        for v in self.vulns:
            self.risk(v)

    def title_of(self, v) -> str:
        """Titre d'une vulnérabilité, marqué s'il est signalé à titre informatif."""
        return v["title"] + (self.T(" (à titre informatif)") if v["decision"] != "vln" else "")

    def level_tag(self, s, w):
        """Repère du niveau global, en haut à droite : étiquette, pastille de couleur, niveau."""
        T, r = self.T, self.r
        t = self.content.title().frame
        px, py, ph = self.X + self.W - w, t[1] - IN // 5, IN * 85 // 100
        self.box(s, px, py, w, ph, name="Level")
        tw = IN * 22 // 10
        self.box(s, px + IN // 8, py + IN // 8, tw, ph - IN // 4,
                 para(self.run(T("Niveau provisoire"), sz=SZ_HEAD, b=True, color=WHITE), algn="ctr"), bg=BRAND,
                 name="Tag")
        chip = IN * 22 // 100
        cx = px + IN // 8 + tw + IN // 5
        s.shape(cx, py + (ph - chip) // 2, chip, chip, bg=LEVEL_COLOR.get(r.level, "D9D9D9"), geom="ellipse",
                name="Chip")
        self.text(s, cx + chip + IN // 10, py, px + w - cx - chip - IN // 5, ph,
                  para(self.run(T.level(r.level) + "*", sz=SZ_TITLE, b=True, color=INK)), anchor="ctr")

    def synthesis(self):
        """Niveau global provisoire (repère en haut à droite), points forts et axes d'amélioration (les vulnérabilités
        les plus graves et leur risque), échelle en note."""
        T, r = self.T, self.r
        pw = IN * 5
        title = (T("À ce stade, le niveau de sécurité global ne peut pas être déterminé") if r.level == "Non déterminé"
                 else T("À ce stade, le niveau de sécurité global est jugé {level}", level=T.level(r.level).lower()))
        s = self.content_slide(T("Premiers constats"), title, title_w=self.W - pw - GAP)
        self.level_tag(s, pw)
        reason = r.level_reason()
        foot = ["*" + T("Échelle : Satisfaisant, Correct, Faible, Insuffisant.") + (" " + reason if reason else "")]
        bottom = self.Y + self.H - sum(height(f, self.W, SZ_NOTE) for f in foot) - IN // 10
        strengths = [ucfirst(x) for x in r.strengths()[:4]] or [T("Aucun point fort n'a été relevé à ce stade.")]
        axes = [f"**{v['title']}** (" + T("risque {risk}", risk=T(RISK_LABEL[v["risk"]["rating"]]).lower()) + ")"
                for v in self.retained[:EXEC_AXES]] or \
            [T("Aucune vulnérabilité significative n'a été retenue à ce stade.")]
        y = self.rail(s, self.Y + IN // 10, "+", T("Points forts"), strengths, bottom)
        self.rail(s, y + IN // 10, "!", T("Axes d'amélioration"), axes, bottom)
        self.note(s, foot)

    def bars(self, s, x, y, w, head, rows, top) -> int:
        """Intertitre et barres horizontales : (libellé, nombre, couleur) ; -> y atteint."""
        y = self.heading(s, x, y, w, head) + IN // 10
        lab, num = IN * 25 // 10, IN * 5 // 10
        bar = w - lab - num - IN // 10
        rh = IN * 36 // 100
        for label, n, color in rows:
            self.text(s, x, y, lab, rh, para(self.run(label, sz=SZ_SMALL, color=INK)), anchor="ctr")
            s.shape(x + lab, y + rh // 5, bar, rh * 3 // 5, bg=GREY, name="Track")
            bw = max(bar * n // top, IN // 20) if n else 0
            if n:
                s.shape(x + lab, y + rh // 5, bw, rh * 3 // 5, bg=color, name="Bar")
            self.text(s, x + lab + bar + IN // 10, y, num, rh, para(self.run(str(n), sz=SZ_SMALL, b=True, color=INK)),
                      anchor="ctr")
            y += rh + IN // 20
        return y

    def distribution(self):
        """Répartition de toutes les vulnérabilités, retenues et informatives, par niveau de risque et par environnement
        concerné (barres), puis leur liste entière (vuln_list), poursuivie au besoin sur d'autres diapositives."""
        T, r = self.T, self.r
        by = {}
        for v in self.vulns:
            k = "info" if v["risk"]["rating"] == "none" else v["risk"]["rating"]
            by[k] = by.get(k, 0) + 1
        detail = [T.plural(by[k], one, many) for k, one, many in
                  (("critical", "critique", "critiques"), ("high", "de risque élevé", "de risque élevé"),
                   ("medium", "de risque moyen", "de risque moyen"), ("low", "de risque faible", "de risque faible"))
                  if by.get(k)]
        kept = T.plural(len(self.retained), "vulnérabilité retenue", "vulnérabilités retenues")
        found = T.plural(len(self.vulns), "vulnérabilité relevée", "vulnérabilités relevées")
        title = (T("{found} à ce stade, dont {kept}", found=found,
                   kept=T.plural(len(self.retained), "retenue", "retenues")) if self.info and self.retained else
                 T("{found} à ce stade, à titre informatif", found=found) if self.info else
                 T("{kept} à ce stade, dont {top}", kept=kept, top=detail[0]) if len(detail) > 1 else
                 T("{kept} à ce stade", kept=kept) if self.retained else
                 T("Aucune vulnérabilité significative retenue à ce stade"))
        s = self.content_slide(T("Premiers constats"), title)
        if not self.vulns:
            self.text(s, self.X, self.Y, self.W, line_h(SZ_TEXT), para(self.run(
                T("Aucune vulnérabilité significative n'a été retenue à ce stade."), sz=SZ_TEXT, color=INK)))
            return
        envs = {"prod": 0, "nonprod": 0, "unknown": 0}
        for v in self.vulns:
            ks = {r.envs.get(p, ("unknown", ""))[0] for p in v["projects"]}
            envs["prod" if "prod" in ks else "unknown" if "unknown" in ks else "nonprod"] += 1
        levels = LEVELS + (("info",) if by.get("info") else ())
        groups = [(T("Par niveau de risque"), [(T(RISK_LABEL[k]), by.get(k, 0), RISK_COLOR[k]) for k in levels]),
                  (T("Par environnement concerné"), [(T("Production"), envs["prod"], DARK),
                                                     (T("Hors production uniquement"), envs["nonprod"], BRAND),
                                                     (T("Non déterminé"), envs["unknown"], "BFBFBF")])]
        top = max([n for _, rows in groups for _, n, _ in rows] + [1])
        gw = (self.W - GAP) // 2
        y = max(self.bars(s, self.X + i * (gw + GAP), self.Y, gw, head, rows, top)
                for i, (head, rows) in enumerate(groups)) + IN // 8
        notes = [T("Niveau de risque CVSS, apprécié dans le contexte de l'environnement.")]
        if self.info:
            notes.append(T("Les vulnérabilités signalées à titre informatif ne sont pas prises en compte dans le "
                           "niveau de sécurité global."))
        y = self.heading(s, self.X, y, self.W, T("Vulnérabilités relevées") if self.info else
                         T("Vulnérabilités retenues")) + IN // 20
        rest = self.vuln_list(s, y, self.Y + self.H - line_h(SZ_NOTE) - IN // 10, self.vulns)
        self.note(s, [" ".join(notes)])
        while rest:
            s = self.content_slide(T("Premiers constats"), T("{title} (suite)", title=title))
            rest = self.vuln_list(s, self.Y, self.Y + self.H, rest)

    def vuln_list(self, s, y, bottom, vs) -> list:
        """Liste des vulnérabilités vs (référence sur la couleur de son niveau de risque, titre) de y à bottom, sur une
        ou deux colonnes, en réduisant au besoin la taille du texte ; au-delà, colonnes remplies dans l'ordre ->
        vulnérabilités qui restent à lister (diapositive suivante)."""
        n = len(vs)
        cols = 1 if n <= 6 else 2
        tw = (self.W - (cols - 1) * GAP // 2) // cols
        widths = [IN * 9 // 10, tw - IN * 9 // 10]
        per = -(-n // cols)
        for sz in (SZ_SMALL, 1100, SZ_NOTE):
            hs = [max(height(self.title_of(v), widths[1] - PAD, sz), line_h(sz)) + pptx.CELL_MAR[1] * 2 for v in vs]
            if all(y + sum(hs[c * per:(c + 1) * per]) <= bottom for c in range(cols)):
                spans = [(c * per, min((c + 1) * per, n)) for c in range(cols)]
                break
        else:
            spans, i = [], 0
            for _ in range(cols):
                j, used = i, 0
                while j < n and (j == 0 or y + used + hs[j] <= bottom):
                    used += hs[j]
                    j += 1
                spans.append((i, j))
                i = j
        for c, (a, b) in enumerate(spans):
            if a >= b:
                continue
            s.table(self.X + c * (tw + GAP // 2), y, widths,
                    [[(para(self.run(v["ref"], sz=sz, b=True, color=INK), algn="ctr"), RISK_COLOR[v["risk"]["rating"]]),
                      (para(self.run(self.title_of(v), sz=sz, color=INK)), WHITE)] for v in vs[a:b]], hs[a:b],
                    name="Vulnerabilities")
        return vs[spans[-1][1]:]

    def risk(self, v):
        """Vulnérabilité principale : niveau de risque (repère en haut à droite), projets et éléments concernés,
        constat (message du thème et écarts relevés), risque, recommandation."""
        T, r = self.T, self.r
        tw, th = IN * 233 // 100, IN * 102 // 100
        s = self.content_slide(T("Premiers constats"), v["ref"] + T(" : ") + self.title_of(v),
                               title_w=self.W - tw - GAP)
        k = v["risk"]["rating"]
        score = v["risk"]["score"]
        t = self.content.title().frame
        self.box(s, self.X + self.W - tw, t[1] - IN // 7, tw, th,
                 para(self.run(T(RISK_LABEL[k]), sz=2400, b=True, color=INK), algn="ctr")
                 + (para(self.run(f"CVSS {score:.1f}", sz=SZ_SMALL, color=INK), algn="ctr") if score is not None
                    else ""), bg=RISK_COLOR[k], name="Criticality", fx=pptx.SHADOW)
        # projets et éléments concernés
        x, w = self.X + IN // 5, self.W - IN // 5
        chips = [cut(T.plural(len(v["projects"]), "projet concerné", "projets concernés") + T(" : ")
                     + r.listing(v["projects"]), 90),
                 T.plural(v["n_items"], "élément concerné", "éléments concernés")]
        cx, ch = x, IN * 36 // 100
        for text in chips:
            cw = len(text) * SZ_SMALL * pptx.CHAR + IN * 3 // 10
            self.box(s, cx, self.Y, cw, ch, para(self.run(text, sz=SZ_SMALL, b=True, color=INK), algn="ctr"),
                     name="Chip")
            cx += cw + IN // 8
        y = self.Y + ch + IN // 6
        notes = [T("Priorité des recommandations : +++ haute, ++ moyenne, + faible."),
                 T("Détail : rapport, chapitre {chap} ; preuves : annexe {ref}.", chap=r.chap["vulns"], ref=v["ref"])]
        # recommandation en bas, risque au-dessus, constat entre les deux
        tbw = [IN * 12 // 10, w - IN * 36 // 10, IN * 10 // 10, IN * 14 // 10]
        rh = max(height(v["rec_title"], tbw[1] - PAD, SZ_SMALL), line_h(SZ_SMALL)) + IN // 8
        rec_y = self.Y + self.H - sum(height(n, self.W, SZ_NOTE) for n in notes) - IN // 8 - rh - line_h(SZ_HEAD) \
            - IN // 20
        risk = T.theme(v["theme"])["risk"]
        risk_h = height(risk.replace("**", ""), w, SZ_TEXT)
        risk_y = rec_y - IN // 6 - risk_h - line_h(SZ_HEAD) - IN // 20
        y = self.heading(s, x, y, w, T("Constat"))
        msg = T.message(v["theme"])
        mh = height(msg.replace("**", ""), w, SZ_TEXT)
        self.text(s, x, y, w, mh, para(self.rich(msg, sz=SZ_TEXT, color=INK), algn="just"))
        y += mh + IN // 10
        items = [f"**{g[0][1]['id']}** – {r.gap_label(v, g[0][1])}" for g in v["checks"]]
        # tous les points de contrôle : texte réduit, puis sur deux colonnes ; en dernier recours, les derniers comptés
        room = risk_y - IN // 8 - y
        for cols, sz in [(1, z) for z in (SZ_SMALL, 1100, 1000)] + [(2, z) for z in (SZ_SMALL, 1100, 1000, 900, 800)]:
            cw = (w - (cols - 1) * GAP // 2) // cols
            per = -(-len(items) // cols)
            parts = [items[i * per:(i + 1) * per] for i in range(cols)]
            fitted = [self.fit(p, cw - IN // 4, sz, room, lambda n: T("et {n} autres points de contrôle", n=n)
                               if n > 1 else T("et un autre point de contrôle")) for p in parts]
            if fitted == parts:
                break
        for i, part in enumerate(fitted):
            if part:
                self.text(s, x + i * (cw + GAP // 2), y, cw, room, self.bullets(part, sz=sz))
        y = self.heading(s, x, risk_y, w, T("Risque"))
        self.text(s, x, y, w, risk_h, para(self.rich(risk, sz=SZ_TEXT, color=INK), algn="just"))
        info = v["decision"] != "vln"
        y = self.heading(s, x, rec_y, w, T("Mesure envisageable") if info else T("Recommandation"))
        prio = "—" if info else v["priority"] or "+"
        s.table(x, y, tbw, [[(para(self.run(v["rec_ref"] or "—", sz=SZ_SMALL, color=INK), algn="ctr"), GREY),
                             (para(self.run(v["rec_title"], sz=SZ_SMALL, color=INK)), WHITE),
                             (para(self.run(prio, sz=SZ_SMALL, b=True, color=PRIO_COLOR.get(prio, INK)), algn="ctr"),
                              WHITE),
                             (para(self.run(ucfirst(T("effort {e}", e=T(effort_word(v)))), sz=SZ_SMALL, color=INK),
                                   algn="ctr"), WHITE)]], [rh], name="Recommendation")
        self.note(s, notes)

    # 3. plan d'action
    def action_plan(self):
        self.rec_map()
        self.actions()

    def rec_map(self):
        """Matrice gain × coût des mesures, recommandées puis envisageables (vulnérabilités informatives, désignées par
        leur référence) : réduction du risque (priorité +++ : importante) et coût de mise en œuvre (complexité + charge
        + coût d'au plus 5 : faible)."""
        T = self.T
        recs = self.vulns
        quick = sum(1 for v in self.retained if v["priority"] == "+++" and effort_sum(v) <= 5)
        title = ucfirst(T.plural(len(self.retained), "mesure recommandée", "mesures recommandées"))
        if quick:
            title += T(", dont {quick}", quick=T.plural(quick, "gain rapide", "gains rapides"))
        if self.info:
            extra = T.plural(len(self.info), "mesure envisageable", "mesures envisageables")
            title = T("{title}, et {extra}", title=title, extra=extra) if self.retained else ucfirst(extra)
        s = self.content_slide(T("Plan d'action"), title if recs else T("Aucune mesure recommandée à ce stade"))
        if not recs:
            self.text(s, self.X, self.Y, self.W, line_h(SZ_TEXT), para(self.run(
                T("Aucune mesure n'est recommandée à ce stade."), sz=SZ_TEXT, color=INK)))
            return
        lw, bh, cap, g = IN // 2, IN * 45 // 100, line_h(1100) + IN // 20, IN // 10
        qx = self.X + lw + g
        qw = (self.X + self.W - qx - g) // 2
        qh = (self.H - bh - 2 * g - 2 * cap) // 2
        for cy, label in ((0, T("Réduction importante du risque")), (1, T("Réduction limitée du risque"))):
            self.box(s, self.X, self.Y + cy * (qh + cap + g), lw, qh, para(self.run(label, sz=1100, b=True,
                                                                                    color=INK), algn="ctr"),
                     name="Axis", vert="vert270")
        quads = (((0, 0), T("« Quick wins »"), "896BE9"), ((1, 0), T("Projets importants"), DARK),
                 ((0, 1), T("Actions mineures"), "B09DF1"), ((1, 1), T("Actions à considérer en dernier lieu"), BRAND))
        texts = [[f"{v['rec_ref'] or v['ref']} – {v['rec_title']}" for v in recs
                  if (effort_sum(v) > 5) == bool(cx) and (v["priority"] != "+++") == bool(cy)]
                 for (cx, cy), _, _ in quads]
        # toutes les mesures, en réduisant au besoin la taille du texte ; en dernier recours, les dernières comptées
        for sz in (1100, 1000, 900, 800):
            fitted = [self.fit(ts, qw - IN // 5, sz, qh - IN // 5,
                               lambda n: T("et {n} autres recommandations", n=n) if n > 1 else
                               T("et une autre recommandation")) for ts in texts]
            if fitted == texts:
                break
        for ((cx, cy), label, bg), lines in zip(quads, fitted):
            x, y = qx + cx * (qw + g), self.Y + cy * (qh + cap + g)
            self.box(s, x, y, qw, qh, "".join(para(self.run(t, sz=sz, b=True, color=WHITE), after=300)
                                               for t in lines), bg=bg, anchor="t", name="Quadrant")
            self.text(s, x, y + qh + IN // 40, qw, cap, para(self.run(label, sz=1100, color=INK), algn="ctr"))
        for cx, label in ((0, T("Faible coût de mise en œuvre")), (1, T("Coût de mise en œuvre important"))):
            self.box(s, qx + cx * (qw + g), self.Y + self.H - bh, qw, bh,
                     para(self.run(label, sz=1100, b=True, color=INK), algn="ctr"), name="Axis")

    def actions(self):
        """Toutes les mesures recommandées, les plus prioritaires d'abord (puis dans l'ordre des vulnérabilités),
        puis les mesures envisageables des vulnérabilités informatives (référence et priorité « — ») : mesure,
        vulnérabilité traitée, risque, priorité, effort ; tableau poursuivi au besoin sur d'autres diapositives."""
        T = self.T
        if not self.vulns:
            return
        recs = sorted(self.retained, key=lambda v: PRIO_ORDER.get(v["priority"] or "+", len(PRIO_ORDER))) + self.info
        n_prio = sum(1 for v in self.retained if v["priority"] == "+++")
        prio = T.plural(n_prio, "mesure prioritaire", "mesures prioritaires")
        title = (T("{prio} à engager en premier", prio=prio) if n_prio and n_prio == len(self.retained) else
                 T("{prio} à engager en premier, sur {total}", prio=prio,
                   total=T.plural(len(self.retained), "mesure recommandée", "mesures recommandées")) if n_prio else
                 T("Mesures recommandées") if self.retained else T("Mesures envisageables"))
        heads = [T("Réf."), T("Mesure"), T("Vulnérabilité traitée"), T("Risque"), T("Priorité"), T("Effort")]
        fixed = [IN * 9 // 10, IN * 12 // 10, IN * 10 // 10, IN * 11 // 10]
        flex = self.W - sum(fixed)
        widths = [fixed[0], flex * 55 // 100, flex - flex * 55 // 100] + fixed[1:]
        hh = line_h(1100) + IN // 10
        header = [(para(self.run(h, sz=1100, b=True, color=WHITE), algn="ctr"), DARK) for h in heads]
        pages = [([header], [hh])]
        bottom = self.H - line_h(SZ_NOTE) - IN // 8
        for v in recs:
            k = v["risk"]["rating"]
            prio = "—" if v["decision"] != "vln" else v["priority"] or "+"
            texts = [v["rec_ref"] or "—", v["rec_title"], f"{v['ref']} – {self.title_of(v)}", T(RISK_LABEL[k]), prio,
                     ucfirst(T(effort_word(v)))]
            h = max(max(height(t, w - PAD, SZ_SMALL), line_h(SZ_SMALL)) for t, w in zip(texts, widths)) + IN // 10
            rows, hs = pages[-1]
            if sum(hs) + h > bottom and len(rows) > 1:
                rows, hs = [header], [hh]
                pages.append((rows, hs))
            rows.append([(para(self.run(texts[0], sz=SZ_SMALL, b=True, color=DARK), algn="ctr"), TINT),
                         (para(self.run(texts[1], sz=SZ_SMALL, color=INK)), WHITE),
                         (para(self.run(texts[2], sz=SZ_SMALL, color=INK)), WHITE),
                         (para(self.run(texts[3], sz=SZ_SMALL, b=True, color=INK), algn="ctr"), RISK_COLOR[k]),
                         (para(self.run(prio, sz=SZ_SMALL, b=True, color=PRIO_COLOR.get(prio, INK)), algn="ctr"),
                          WHITE),
                         (para(self.run(texts[5], sz=SZ_SMALL, color=INK), algn="ctr"), WHITE)])
            hs.append(h)
        for i, (rows, hs) in enumerate(pages):
            s = self.content_slide(T("Plan d'action"), T("{title} (suite)", title=title) if i else title)
            s.table(self.X, self.Y, widths, rows, hs, name="Actions")
            self.note(s, [T("Priorité des recommandations : +++ haute, ++ moyenne, + faible.") +
                          (" " + T("« — » : mesure envisageable d'une vulnérabilité signalée à titre informatif.")
                           if self.info else "")])

    # 4. prochaines étapes
    def next_steps(self):
        """Étapes jusqu'au rapport final (flèches), puis points à confirmer avec les équipes (cartes)."""
        T, r = self.T, self.r
        sections = []
        if r.missing:
            xs = []
            for a in r.missing[:LISTED]:
                causes = sorted({T(COV_CAUSE.get(x, x)) for x in a["missing"].values()})
                xs.append(f"**{a['id']}** – {cut(r.ck(a, 'title'), 70)} ({lcfirst(', '.join(causes))})")
            if len(r.missing) > LISTED:
                xs.append(T("et {n} autres points de contrôle", n=len(r.missing) - LISTED))
            sections.append((T("Droits de lecture à accorder"), xs))
        props = list(proposals([e["ctx"] for e in r.entries]))
        if props:
            xs = [cut(p, 60) for p in props[:LISTED]]
            if len(props) > LISTED:
                xs.append(T("et {n} autres comptes", n=len(props) - LISTED))
            sections.append((T("Fonction de comptes de service, déduite de la configuration"), xs))
        envs = [p for p in r.audited if r.envs.get(p, ("unknown", ""))[1] != "mission"]
        if envs:
            xs = [p + T(" : ") + lcfirst(T(ENV_LABEL[r.envs.get(p, ("unknown", ""))[0]])) for p in envs[:LISTED]]
            if len(envs) > LISTED:
                xs.append(T("et {n} autres projets", n=len(envs) - LISTED))
            sections.append((T("Environnement des projets, déduit de la configuration"), xs))
        steps = []
        if r.missing:
            steps.append((T("Droits"), T("Rôles de lecture ou API à activer pour évaluer les {n} restants",
                                         n=T.plural(len(r.missing), "point", "points")) if len(r.missing) > 1 else
                          T("Rôle de lecture ou API à activer pour évaluer le point restant")))
        steps += [(T("Confirmation"), T("Fonction des comptes, environnement des projets et lignes à vérifier, avec "
                                        "les équipes")),
                  (T("Analyse complète"), T("Nouvelle collecte, puis consolidation des constats et des risques")),
                  (T("Rapport final"), T("Rapport détaillé, plan d'action priorisé et classeurs de preuves"))]
        s = self.content_slide(T("Prochaines étapes"),
                               T("Quelques points sont à confirmer pour finaliser l'analyse") if sections else
                               T("Prochaines étapes jusqu'au rapport final"))
        ah, tip = IN * 6 // 10, IN * 3 // 10
        aw = (self.W + (len(steps) - 1) * (tip - IN // 20)) // len(steps)
        th = max(height(t, aw - tip - IN // 5, SZ_SMALL) for _, t in steps)
        for i, (head, text) in enumerate(steps):
            x = self.X + i * (aw - tip + IN // 20)
            s.shape(x, self.Y, aw, ah, para(self.run(f"{i + 1}. {head}", sz=SZ_TEXT, b=True, color=WHITE), algn="ctr"),
                    bg=DARK, geom="homePlate" if i == 0 else "chevron", anchor="ctr",
                    ins=(tip if i else IN // 10, 0, tip, 0), name="Step")
            self.text(s, x + (tip if i else 0), self.Y + ah + IN // 10, aw - tip - IN // 10, th,
                      para(self.run(text, sz=SZ_SMALL, color=INK)))
        y = self.Y + ah + IN // 10 + th + GAP
        y = self.heading(s, self.X, y, self.W, T("Points à confirmer"))
        if not sections:
            self.text(s, self.X, y + IN // 20, self.W, line_h(SZ_TEXT), para(self.run(
                T("Les droits de lecture, la fonction des comptes de service et l'environnement des projets sont "
                  "établis."), sz=SZ_TEXT, color=INK)))
            return
        y += IN // 10
        cw = (self.W - (len(sections) - 1) * GAP // 2) // len(sections)
        hh = IN // 2
        for i, (head, xs) in enumerate(sections):
            x = self.X + i * (cw + GAP // 2)
            self.box(s, x, y, cw, hh, para(self.run(head, sz=SZ_SMALL, b=True, color=WHITE), algn="ctr"), bg=BRAND,
                     name="Topic")
            top = y + hh + IN // 16
            self.box(s, x, top, cw, self.Y + self.H - top, self.bullets(xs, after=600), bg=WHITE, ln=RULE,
                     anchor="t", name="Card")

    def contacts_slide(self):
        """Contacts (disposition du modèle) : nom, fonction et adresse des auteurs de la fiche de mission ; une
        personne par paire de lignes (nom et téléphone, fonction et adresse)."""
        authors = [a for a in self.r.m.get("authors") or [] if a.get("name")]
        if not self.contacts or not authors:
            return
        s = self.slide(self.contacts)
        rows = self.rows(sorted(s.layout.texts(), key=lambda p: (p.frame[1], p.frame[0])))
        for a, first, second in zip(authors, rows[::2], rows[1::2]):
            for ph, text in ((first[0], txt(a, "name")), (second[0], txt(a, "role")),
                             (second[-1] if len(second) > 1 else None, txt(a, "email"))):
                if ph is not None and text:
                    s.placeholder(ph, para(self.run(text)))

    # 5. annexes : preuves
    def evidence(self, annexed):
        for v in annexed:
            self.evidence_slide(v)

    def evidence_rows(self, v, group, shown, multi):
        """Tableau des constats d'un point de contrôle comme dans le rapport Word (colonnes essentielles, comptes
        écrits court, jugement sur fond coloré, contexte en gris) : (largeurs, [(cellules, hauteur)])."""
        T, r = self.T, self.r
        by_row = r.by_row(shown, multi)
        cols = ["projets"] if by_row else []
        for c in shown:
            cols += [k for k in c["cols"] if k not in cols and k != vln.CRIT_COL and not plain.technical(c["id"], k)]
        cells = [r.constat_cells(c, by_row) for c in shown]
        cols = [k for k in cols if any(x for m, _ in cells for x in m.get(k) or ())]
        if not cols:
            return [], []
        heads = [T.column(c) for c in cols]
        empty = [T.value("")]
        tw = col_widths(self.W // 635, heads, [{h: "\n".join(m.get(c) or empty) for h, c in zip(heads, cols)}
                                                for m, _ in cells])
        widths = [w * 635 for w in tw]
        widths[-1] += self.W - sum(widths)
        lh = IN // 10

        def row_h(texts):
            return max(sum(height(t, w - PAD, SZ_CELL) for t in ts) for ts, w in zip(texts, widths)) + lh
        rows = [([(para(self.run(h, sz=SZ_CELL, b=True, color=WHITE)), DARK) for h in heads],
                 row_h([[h] for h in heads]))]
        for c, (m, _) in zip(shown, cells):
            grey = constats.CONTEXT_COLOR if constats.is_context(c) else None
            out, texts = [], []
            for k in cols:
                ls = list(m.get(k) or empty)
                if len(ls) > CELL_LINES:
                    ls = ls[:CELL_LINES - 1] + [T("et {n} autres", n=len(ls) - CELL_LINES + 1)]
                ls = [cut(x, 160) for x in constats.bulleted(ls)]
                tone = constats.tone(c, k)
                bg, color = constats.TONE_COLORS[tone] if tone else (WHITE, grey or INK)
                out.append(("".join(para(self.run(x, sz=SZ_CELL, b=bool(tone), color=color)) for x in ls), bg))
                texts.append(ls)
            rows.append((out, row_h(texts)))
        return widths, rows

    def evidence_slide(self, v):
        """Preuves d'une vulnérabilité : pour chaque point de contrôle, son tableau des constats du rapport Word, en
        entier ; poursuivi au besoin sur d'autres diapositives « (suite) », l'en-tête du tableau répété."""
        T, r = self.T, self.r
        title = v["ref"] + T(" : ") + self.title_of(v)
        multi = len(v["projects"]) > 1
        bottom = self.Y + self.H - 2 * line_h(SZ_NOTE) - IN // 10
        cap = line_h(SZ_TEXT) + IN // 16
        full = (T("Liste complète : rapport, {ref}, et classeur annexe {file}.", ref=v["ref"], file=r.annex_file(v))
                if r.annexed(v) else T("Liste complète : rapport, {ref}.", ref=v["ref"]))
        slides = []  # [diapositive, lignes hors du rapport Word]

        def close():
            s, more = slides[-1]
            self.note(s, ([T("Une autre ligne n'est pas reprise ici.") if more == 1 else
                           T("{n} autres lignes ne sont pas reprises ici.", n=more)] if more else []) + [full])

        y = self.Y
        for group in v["checks"]:
            shown, hidden, _, _ = r.table_of(v, group)
            if not shown:
                continue
            widths, rows = self.evidence_rows(v, group, shown, multi)
            if not rows:
                continue
            label = f"{group[0][1]['id']} – {r.gap_label(v, group[0][1])}"
            head, body, part = rows[0], rows[1:], 0
            while body:
                # nouvelle diapositive si le titre du tableau, son en-tête et une ligne ne tiennent plus
                if not slides or y > self.Y and y + cap + head[1] + body[0][1] > bottom:
                    if slides:
                        close()
                    slides.append([self.content_slide(T("Annexes : preuves"), T("{title} (suite)", title=title)
                                                      if slides else title), 0])
                    y = self.Y
                s = slides[-1][0]
                if not part:
                    slides[-1][1] += hidden
                self.text(s, self.X, y, self.W, cap, para(self.run(
                    T("{title} (suite)", title=label) if part else label, sz=SZ_TEXT, color=BRAND, font=HEAD_FONT)))
                y += cap
                fit, used = [head, body[0]], head[1] + body[0][1]
                for row in body[1:]:
                    if y + used + row[1] > bottom:
                        break
                    fit.append(row)
                    used += row[1]
                s.table(self.X, y, widths, [c for c, _ in fit], [h for _, h in fit], name="Evidence")
                body, part = body[len(fit) - 1:], part + 1
                y += used + GAP // 2
        if slides:
            close()

    # ------------------------------------------------------------- écriture
    def parts(self) -> tuple[dict[str, bytes], list[str]]:
        """Parties du support et leur ordre dans l'archive."""
        T, r = self.T, self.r
        self.build()
        authors = ", ".join(txt(a, "name") for a in r.m.get("authors") or [] if a.get("name"))
        props = {"title": T("Audit de sécurité Google Cloud") + " · " + T("Restitution intermédiaire"),
                 "author": authors or None,
                 "subject": T("Revue de configuration de sécurité de {scope}", scope=r.scope),
                 "date": f"{r.date[:10]}T00:00:00Z", "company": r.company,
                 "format": T("Grand écran") if self.t.cx * 9 == self.t.cy * 16 else ""}
        return pptx.build(self.t, self.slides, props)

    def write(self, path):
        parts, order = self.parts()
        write_zip(path, parts, order)
