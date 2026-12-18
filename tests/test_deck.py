"""Support de restitution intermédiaire (report --pptx) : modèle intégré et modèle PowerPoint synthétique (dispositions
reconnues par leur nom, diapositives d'exemple et macros retirées), fiche de mission (deck_layouts), traduction."""
import importlib.util
import os
import re
import tempfile
import unittest
import xml.dom.minidom
import zipfile

from gcpaudit import pptx
from gcpaudit.demo import build_demo, build_demo_dev
from gcpaudit.report_deck import Deck
from gcpaudit.report_word import Report, check_mission

from tests.test_report import entries_of

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MISSION = {"client": "ACME", "scope": "la plateforme", "report_date": "2026-12-10", "start": "2026-12-01",
           "end": "2026-12-05", "auditor_company": "Cabinet X",
           "authors": [{"name": "Alice Martin", "role": "Auditrice", "email": "alice@example.com"}, {"name": ""}]}


def synthetic_template(path):
    """Modèle .potm synthétique des cas de parité Go (go/internal/wordreport/testdata/gen_wordreport.py)."""
    spec = importlib.util.spec_from_file_location(
        "gen_wordreport", os.path.join(ROOT, "go", "internal", "wordreport", "testdata", "gen_wordreport.py"))
    gen = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gen)
    parts, order = gen.pptx_template_parts()
    gen.write_template(path, parts, order)
    return path


def slides_of(path):
    """[(disposition, {espace réservé ou nom de forme: texte})] dans l'ordre de la présentation."""
    z = zipfile.ZipFile(path)
    pres = z.read("ppt/presentation.xml").decode()
    rels = z.read("ppt/_rels/presentation.xml.rels").decode()
    targets = dict(re.findall(r'Id="(rId\d+)"[^>]*Target="([^"]+)"', rels))
    out = []
    for rid in re.findall(r'<p:sldId id="\d+" r:id="(rId\d+)"', pres):
        name = "ppt/" + targets[rid]
        xml_ = z.read(name).decode()
        xml.dom.minidom.parseString(xml_)
        srels = z.read(name.replace("slides/", "slides/_rels/") + ".rels").decode()
        layout = re.search(r'Target="\.\./slideLayouts/([^"]+)"', srels).group(1)
        lname = re.search(r'<p:cSld name="([^"]*)"', z.read(f"ppt/slideLayouts/{layout}").decode()).group(1)
        texts = {}
        for sp in re.findall(r"<p:sp>(.*?)</p:sp>", xml_, re.S):
            ph = re.search(r"<p:ph\b[^>]*/>", sp)
            if ph is None:
                key = re.search(r'name="([^"]*)"', sp).group(1)
            elif 'type="title"' in ph.group(0):
                key = "title"
            else:
                key = "idx" + re.search(r'idx="(\d+)"', ph.group(0)).group(1)
            texts[key] = "\n".join("".join(re.findall(r"<a:t>([^<]*)</a:t>", p))
                                   for p in re.findall(r"<a:p>(.*?)</a:p>", sp, re.S))
        out.append((lname, texts))
    return out


def tables_of(path, name):
    """Texte des tableaux d'un nom donné (cadres graphiques), de toutes les diapositives."""
    z = zipfile.ZipFile(path)
    out = []
    for n in sorted(x for x in z.namelist() if re.fullmatch(r"ppt/slides/slide\d+\.xml", x)):
        for f in re.findall(r"<p:graphicFrame>(.*?)</p:graphicFrame>", z.read(n).decode(), re.S):
            if re.search(rf'<p:cNvPr id="\d+" name="{name}( \d+)?"', f):
                out.append(" ".join(re.findall(r"<a:t>([^<]*)</a:t>", f)))
    return "\n".join(out)


class DeckTest(unittest.TestCase):
    def report(self, mission=MISSION, lang="fr"):
        ent, edges = entries_of(build_demo(), build_demo_dev())
        rep = Report(ent, edges, mission, lang=lang)
        rep.build()
        return rep

    def test_builtin(self):
        rep = self.report()
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "d.pptx")
            Deck(rep).write(path)
            slides = slides_of(path)
            listed, measures = tables_of(path, "Vulnerabilities"), tables_of(path, "Actions")
            z = zipfile.ZipFile(path)
        texts = ["\n".join(t.values()) for _, t in slides]
        self.assertIn("Audit de sécurité Google Cloud", texts[0])
        self.assertIn("ACME", texts[0])
        self.assertIn("Document provisoire", texts[0])
        self.assertEqual(sum(lay == "Section Header" for lay, _ in slides), 5)
        for want in ("Une revue de la configuration de sécurité de ", "points de contrôle sur", "Niveau provisoire",
                     "À ce stade, le niveau de sécurité global est jugé ", "vulnérabilités retenues à ce stade",
                     "VLN01\u00a0: ", "mesures recommandées", "à engager en premier", "Points à confirmer",
                     "Annexes\u00a0: preuves"):
            self.assertTrue(any(want in t for t in texts), want)
        self.assertFalse(any("**" in t for t in texts))
        retained = [v for v in rep.vlns if v["decision"] == "vln"]
        info = [v for v in rep.vlns if v["decision"] != "vln"]
        self.assertTrue(retained and info)
        # support exhaustif : chaque vulnérabilité, retenue ou informative, détaillée, listée, sa mesure au tableau des
        # mesures et à la matrice (informative : désignée par sa référence, mesure envisageable) ; preuves en annexe
        self.assertEqual(sum("Détail\u00a0: rapport" in t for t in texts), len(rep.vlns))
        quads = "\n".join(x for _, t in slides for k, x in t.items() if k.startswith("Quadrant"))
        for v in rep.vlns:
            self.assertIn(v["ref"], listed)
            self.assertIn(f"{v['ref']} – ", measures)
            self.assertIn(f"{v['rec_ref'] or v['ref']} – ", quads)
        self.assertNotIn("autres recommandations", quads)
        self.assertTrue(any(f"{v['ref']}\u00a0: {v['title']} (à titre informatif)" in t.get("title", "")
                            for v in info for _, t in slides))
        self.assertTrue(any("Mesure envisageable" in x for x in texts))
        # preuves : chaque vulnérabilité qui a des lignes au rapport, tous ses points de contrôle et toutes ses lignes
        evid = {t["title"].split("\u00a0:")[0] for _, t in slides
                if "Annexes\u00a0: preuves" in t.values() and t.get("title", "").startswith("VLN")}
        self.assertEqual(evid, {v["ref"] for v in rep.vlns if any(rep.table_of(v, g)[0] for g in v["checks"])})
        self.assertFalse(any("Autres points de contrôle de cette vulnérabilité" in x or "autres points de contrôle" in x
                             for x in texts))
        self.assertTrue(any(t.get("title", "").startswith("VLN") and t["title"].endswith(" (suite)")
                            and "Annexes\u00a0: preuves" in t.values() for _, t in slides))
        # liste et tableau des mesures poursuivis sur une diapositive « (suite) »
        titles = [t.get("title", "") for _, t in slides]
        head = f"{len(rep.vlns)} vulnérabilités relevées à ce stade, dont {len(retained)} retenues"
        self.assertIn(head, titles)
        self.assertIn(head + " (suite)", titles)
        self.assertTrue(any(f"sur {len(retained)} mesures recommandées (suite)" in x for x in titles))
        app = z.read("docProps/app.xml").decode()
        self.assertIn(f"<Slides>{len(slides)}</Slides>", app)
        self.assertIn("<Company>Cabinet X</Company>", app)

    def test_template(self):
        rep = self.report()
        with tempfile.TemporaryDirectory() as d:
            tpl = synthetic_template(os.path.join(d, "t.potm"))
            deck = Deck(rep, tpl)
            roles = {k: getattr(deck, a).name for k, a in (
                ("cover", "cover"), ("agenda", "agenda"), ("divider", "divider"), ("content", "content"),
                ("context", "context_layout"), ("contacts", "contacts"), ("end", "end"))}
            self.assertEqual(roles, {"cover": "Cover full blue without picture", "agenda": "Agenda - 1 to 6 chapters",
                                     "divider": "Chapter gradient blue", "content": "Headline only",
                                     "context": "Context, Stakes & Objectives", "contacts": "Contacts blue",
                                     "end": "End page blue"})
            path = os.path.join(d, "d.pptx")
            deck.write(path)
            z = zipfile.ZipFile(path)
            names = z.namelist()
            ct = z.read("[Content_Types].xml").decode()
            slides = slides_of(path)
        # diapositive d'exemple, notes et macro retirées ; présentation .pptx
        self.assertFalse(any("notesSlide" in n or "vbaProject" in n for n in names))
        self.assertIn(pptx.PRES_MAIN, ct)
        self.assertNotIn("macroEnabled", ct)
        layouts = [lay for lay, _ in slides]
        self.assertEqual(layouts[:3], ["Cover full blue without picture", "Agenda - 1 to 6 chapters",
                                       "Chapter gradient blue"])
        self.assertEqual(layouts[-1], "End page blue")
        # agenda : numéros et chapitres sur les lignes de la disposition
        agenda = slides[1][1]
        self.assertEqual(agenda["title"], "AGENDA")
        self.assertEqual([agenda[f"idx{38 + k}"] for k in range(5)], [f"0{k + 1}" for k in range(5)])
        self.assertEqual(agenda["idx15"], "Contexte et avancement")
        self.assertEqual(agenda["idx23"], "Annexes\u00a0: preuves")
        self.assertNotIn("idx43", agenda)
        # rappel du contexte : textes placés selon la position des espaces réservés, pas selon leur ordre
        ctx = next(t for lay, t in slides if lay.startswith("Context"))
        self.assertTrue(ctx["idx55"].startswith("ACME a souhaité faire évaluer"), ctx["idx55"])
        self.assertTrue(ctx["idx56"].startswith("Évaluer la configuration"), ctx["idx56"])
        self.assertEqual((ctx["idx18"], ctx["idx19"]), ("Périmètre", "Objectifs"))
        self.assertIn("Cabinet X", ctx["idx27"])
        self.assertEqual(ctx["idx13"], "Contexte et avancement")
        self.assertTrue(ctx["title"].startswith("Une revue de la configuration de sécurité de "), ctx["title"])
        # contacts : une personne par paire de lignes, téléphone laissé vide
        contacts = next(t for lay, t in slides if lay == "Contacts blue")
        self.assertEqual(contacts, {"idx10": "Alice Martin", "idx12": "Auditrice", "idx13": "alice@example.com"})
        self.assertLess(layouts.index("Contacts blue"), len(layouts) - 1)

    def test_layouts_forced(self):
        rep = self.report({**MISSION, "deck_layouts": {"content": "Absente"}})
        with tempfile.TemporaryDirectory() as d:
            tpl = synthetic_template(os.path.join(d, "t.potm"))
            with self.assertRaisesRegex(ValueError, "disposition « Absente » absente du modèle .*Headline only"):
                Deck(rep, tpl)
        with self.assertRaisesRegex(ValueError, "deck_layouts.*rôle attendu"):
            check_mission({"deck_layouts": {"couverture": "Cover"}}, "m.json")
        with self.assertRaisesRegex(ValueError, "deck_layouts.*nom de disposition attendu"):
            check_mission({"deck_layouts": {"cover": 3}}, "m.json")
        check_mission({"deck_layouts": {"context": "A", "contacts": "B"}}, "m.json")

    def test_english(self):
        rep = self.report(lang="en")
        Deck(rep).parts()
        self.assertEqual(sorted(rep.tr.missing), [])

    def test_text_helpers(self):
        self.assertEqual(pptx.clr("bg2:20:80"),
                         '<a:schemeClr val="bg2"><a:lumMod val="20000"/><a:lumOff val="80000"/></a:schemeClr>')
        self.assertEqual(pptx.clr("C0C0C0"), '<a:srgbClr val="C0C0C0"/>')
        self.assertEqual(pptx.rich("a **b** c", bold_color="bg2").count('b="1"'), 1)
        self.assertIn('<a:buChar char="•"/>', pptx.para("", bullet="bg2"))
        self.assertEqual(Deck.fit(["un", "deux", "trois"], pptx.EMU * 5, 1200,
                                  2 * pptx.line_h(1200) + 300 * pptx.PT // 100,
                                  lambda n: f"+{n}"), ["un", "+2"])


if __name__ == "__main__":
    unittest.main()
