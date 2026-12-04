"""Tests hors ligne du rapport Word (thèmes, sélection contextuelle, OOXML) : python -m unittest discover -s tests"""
import collections
import json
import os
import re
import tempfile
import unittest
import xml.dom.minidom
import zipfile

from gcpaudit import docx, vln
from gcpaudit.cli import main
from gcpaudit.demo import build_demo, build_demo_dev
from gcpaudit.lateral import lateral
from gcpaudit.model import CHECKS, run_checks
from gcpaudit.report_word import Report, col_widths, init_mission
from gcpaudit.themes import STRENGTHS, THEMES


def entries_of(*raws):
    out = []
    for raw in raws:
        ctx, res, cov = run_checks(raw)
        out.append({"ctx": ctx, "results": res, "coverage": cov})
    return out, lateral([e["ctx"] for e in out])


def make_template(path, cover_xml, footer_text="Assessment – [APPNAME] | "):
    """Modèle de test : modèle neutre + page de garde (avant le premier titre 1) + pied de page à champs."""
    parts = docx.builtin_parts()
    doc = parts["word/document.xml"]
    body = cover_xml + '<w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr><w:r><w:t>Old chapter</w:t></w:r></w:p>' \
                       '<w:p><w:r><w:t>Old body text</w:t></w:r></w:p>'
    parts["word/document.xml"] = doc.replace("<w:body>", "<w:body>" + body)
    parts["word/footer1.xml"] = parts["word/footer1.xml"].replace(
        "[APPNAME] – ", footer_text).replace(
        "<w:p><w:pPr>", '<w:p><w:r><w:fldChar w:fldCharType="begin"/></w:r><w:r><w:instrText> DATE \\@ "d MMMM yyyy" '
                        '</w:instrText></w:r><w:r><w:fldChar w:fldCharType="separate"/></w:r><w:r><w:t>28 May 2026'
                        '</w:t></w:r><w:r><w:fldChar w:fldCharType="end"/></w:r><w:r><w:t xml:space="preserve"> | '
                        'Internal use</w:t></w:r></w:p><w:p><w:pPr>', 1)
    with zipfile.ZipFile(path, "w") as z:
        for n, data in parts.items():
            z.writestr(n, data)


def read_parts(path):
    with zipfile.ZipFile(path) as z:
        return {n: z.read(n) for n in z.namelist()}


class Themes(unittest.TestCase):
    def test_partition(self):
        cnt = collections.Counter(c for t in THEMES for c in t.checks)
        self.assertEqual(set(cnt), {c.id for c in CHECKS})
        self.assertEqual([k for k, v in cnt.items() if v > 1], [])

    def test_fields(self):
        for t in THEMES:
            self.assertTrue(t.title and t.risk and t.rec and t.rec_text, t.id)
            self.assertEqual(t.where, t.where.strip(), t.id)
            for ids, title in t.strong:
                self.assertTrue(title and set(ids) <= set(t.checks), t.id)
            for cid, lab in t.gaps:
                # libellé d'écart inséré après « : » ou en liste à puces : minuscule, sans ponctuation finale
                self.assertTrue(lab, cid)
                self.assertNotIn(lab.split()[0], ("Les", "Des", "Le", "La", "Un", "Une", "Aucun", "Aucune"), cid)
                self.assertNotIn("**", lab)
                self.assertFalse(lab.endswith((".", ";", ":")), (cid, lab))
            self.assertTrue(all(1 <= x <= 3 for x in t.effort) and len(t.effort) == 3, t.id)
            self.assertTrue(set(t.amplify) <= {"exposure", "chain"}, t.id)
            for txt in (t.risk, t.rec_text, t.where, t.title):
                self.assertNotIn("gcpaudit", txt.lower())
        ids = {c.id for c in CHECKS}
        for chk, _ in STRENGTHS:
            self.assertTrue(set(chk) <= ids, chk)


class Selection(unittest.TestCase):
    def test_env(self):
        self.assertEqual(vln.classify_env("shop-prod"), "prod")
        self.assertEqual(vln.classify_env("demo-shop-prod"), "prod")  # prod l'emporte
        self.assertEqual(vln.classify_env("shop-pre-prod"), "nonprod")
        self.assertEqual(vln.classify_env("shop-dev-01"), "nonprod")
        self.assertIsNone(vln.classify_env("product-catalog"))

    def test_demo_both(self):
        ent, edges = entries_of(build_demo(), build_demo_dev())
        vl, envs = vln.build(ent, {}, edges)
        self.assertEqual(envs["demo-shop-prod"][0], "prod")
        self.assertEqual(envs["demo-shop-dev"][0], "nonprod")
        retained = [v for v in vl if v["decision"] == "vln"]
        # sans limite par défaut : tout thème au-dessus du seuil est retenu
        self.assertEqual(vln.DEFAULT_MAX_VLN, 0)
        self.assertEqual(len(retained), sum(v["score"] >= vln.DEFAULT_THRESHOLD and not v["only_info"] for v in vl))
        self.assertFalse(any(v["capped"] for v in vl))
        self.assertEqual(vl[0]["theme"].id, "PRIVESC")
        self.assertEqual([v["ref"] for v in vl], [f"VLN{i:02d}" for i in range(1, len(vl) + 1)])
        self.assertEqual([v["rec_ref"] for v in retained], [f"REC{i:02d}" for i in range(1, len(retained) + 1)])
        self.assertTrue(all(v["rec_ref"] is None for v in vl if v["decision"] != "vln"))
        # retenues avant informatives, chacune triée par score décroissant
        self.assertEqual(vl[:len(retained)], retained)
        self.assertEqual([v["score"] for v in retained], sorted([v["score"] for v in retained], reverse=True))
        # risque affiché = CVSS 3.1 de base du contrôle représentatif (pas le score de contexte)
        v0 = vl[0]
        self.assertEqual(v0["risk"]["source"], "cvss")
        self.assertLessEqual(v0["risk"]["score"], 10.0)
        self.assertGreater(v0["score"], v0["risk"]["score"])
        # le contexte est expliqué
        names = {f[0] for f in v0["factors"]}
        self.assertIn("environnement", names)
        self.assertIn("ampleur", names)
        self.assertEqual(vln.global_level(vl), "Insuffisant")

    def test_nonprod_lowers(self):
        ent, edges = entries_of(build_demo_dev())
        vl, _ = vln.build(ent, {}, edges)
        for v in vl:
            self.assertIn(("environnement", -1.0), [(f[0], f[1]) for f in v["factors"]])
        forced, _ = vln.build(ent, {"environments": {"demo-shop-dev": "prod"}}, edges)
        self.assertGreater(forced[0]["score"], vl[0]["score"])

    def test_amplify_only_where_relevant(self):
        ent, edges = entries_of(build_demo(), build_demo_dev())
        vl, _ = vln.build(ent, {}, edges)
        for v in vl:
            names = {f[0] for f in v["factors"]}
            if "exposition" in names:
                self.assertIn("exposure", v["theme"].amplify, v["theme"].id)
            if "chaînage" in names:
                self.assertIn("chain", v["theme"].amplify, v["theme"].id)

    def test_mission_overrides(self):
        ent, edges = entries_of(build_demo(), build_demo_dev())
        m = {"themes": {"CONTACTS": {"decision": "vln", "title": "Contacts", "priority": "+++"},
                        "PRIVESC": {"decision": "exclude"}, "PATCH": {"decision": "info"}},
             "exclude_checks": ["GKE-001"]}
        vl, _ = vln.build(ent, m, edges)
        by = {v["theme"].id: v for v in vl}
        self.assertNotIn("PRIVESC", by)
        self.assertEqual(by["CONTACTS"]["decision"], "vln")
        self.assertEqual(by["CONTACTS"]["title"], "Contacts")
        self.assertEqual(by["CONTACTS"]["priority"], "+++")
        self.assertEqual(by["PATCH"]["decision"], "info")
        self.assertNotIn("GKE-001", {g[0][1]["id"] for v in vl for g in v["checks"]})

    def test_limits(self):
        ent, edges = entries_of(build_demo())
        vl, _ = vln.build(ent, {}, edges, max_vln=3)
        self.assertEqual(sum(v["decision"] == "vln" for v in vl), 3)
        capped = [v for v in vl if v["capped"]]
        self.assertTrue(capped)
        self.assertTrue(all(v["decision"] == "info" and v["score"] >= vln.DEFAULT_THRESHOLD for v in capped))
        vl, _ = vln.build(ent, {}, edges, threshold=99)
        self.assertEqual(sum(v["decision"] == "vln" for v in vl), 0)
        self.assertEqual(vln.global_level(vl), "Satisfaisant")


class Ooxml(unittest.TestCase):
    def test_replace_across_runs(self):
        x = ('<w:p><w:r><w:rPr><w:highlight w:val="yellow"/></w:rPr><w:t>Review of [APP</w:t></w:r>'
             '<w:r><w:t>NAME]</w:t></w:r><w:r><w:br/></w:r><w:r><w:t>Web Report</w:t></w:r></w:p>')
        y = docx.replace_text(x, {"Review of [APPNAME]": "Revue de X & Y"})
        self.assertEqual(docx._paragraph_texts(y), ["Revue de X & Y", "Web Report"])
        self.assertIn("&amp;", y)
        self.assertNotIn("highlight", y)
        self.assertIn("<w:br/>", y)  # le saut de ligne et la 2e ligne sont conservés

    def test_freeze_date_and_fields_excluded(self):
        x = ('<w:p><w:r><w:rPr><w:b/></w:rPr><w:fldChar w:fldCharType="begin"/></w:r><w:r><w:instrText> DATE '
             '</w:instrText></w:r><w:r><w:fldChar w:fldCharType="separate"/></w:r><w:r><w:t>28 May</w:t></w:r>'
             '<w:r><w:fldChar w:fldCharType="end"/></w:r><w:r><w:t> | p. </w:t></w:r><w:r><w:fldChar '
             'w:fldCharType="begin"/></w:r><w:r><w:instrText> PAGE </w:instrText></w:r><w:r><w:fldChar '
             'w:fldCharType="separate"/></w:r><w:r><w:t>2</w:t></w:r><w:r><w:fldChar w:fldCharType="end"/></w:r></w:p>')
        self.assertEqual(docx._paragraph_texts(x), ["[DATE] | p. "])
        y = docx.freeze_date_fields(x, "10 décembre 2026")
        self.assertIn("10 décembre 2026", y)
        self.assertNotIn("DATE", y)
        self.assertIn(" PAGE ", y)  # le numéro de page reste un champ
        self.assertIn("<w:b/>", y)

    def test_remove_classification(self):
        x = ('<w:ftr><w:p><w:r><mc:AlternateContent><mc:Choice><w:drawing><wp:docPr descr="X"><a:ext>'
             '<aclsh:classification classificationOutcomeType="ftr"/></a:ext></wp:docPr><w:txbxContent><w:p><w:r>'
             '<w:t>CLIENT_Internal use</w:t></w:r></w:p></w:txbxContent></w:drawing></mc:Choice></mc:AlternateContent>'
             '</w:r><w:r><w:t>keep</w:t></w:r></w:p></w:ftr>')
        y = docx.remove_classification(x)
        self.assertNotIn("LABEL_Internal", y)
        self.assertIn("keep", y)
        self.assertEqual(y, "<w:ftr><w:p><w:r><w:t>keep</w:t></w:r></w:p></w:ftr>")

    def test_props_cleanup(self):
        c = ('<Properties><property fmtid="x" pid="2" name="ContentTypeId"><vt:lpwstr>1</vt:lpwstr></property>'
             '<property fmtid="x" pid="3" name="MSIP_Label_abc_Enabled"><vt:lpwstr>true</vt:lpwstr></property>'
             '<property fmtid="x" pid="4" name="ClassificationContentMarkingFooterText"><vt:lpwstr>A</vt:lpwstr>'
             '</property></Properties>')
        self.assertEqual(docx.strip_label_props(c), '<Properties><property fmtid="x" pid="2" name="ContentTypeId">'
                                                    '<vt:lpwstr>1</vt:lpwstr></property></Properties>')
        sp = ('<p:properties><_dlc_DocId xmlns="a">ID-1</_dlc_DocId><_dlc_DocIdUrl xmlns="a"><Url>https://x/y</Url>'
              '<Description>ID-1</Description></_dlc_DocIdUrl></p:properties>')
        self.assertNotIn("ID-1", docx.strip_sharepoint_ids(sp))
        self.assertNotIn("https://x", docx.strip_sharepoint_ids(sp))

    def test_settings_order(self):
        s = '<w:settings><w:zoom/><w:defaultTabStop w:val="708"/><w:compat/><w:rsids/></w:settings>'
        self.assertEqual(docx.settings_update_fields(s), '<w:settings><w:zoom/><w:defaultTabStop w:val="708"/>'
                                                         '<w:updateFields w:val="true"/><w:compat/><w:rsids/>'
                                                         '</w:settings>')

    def test_col_widths(self):
        w = col_widths(9000, ["projet", "compte de service"], [{"projet": "p", "compte de service": "a" * 40}])
        self.assertEqual(sum(w), 9000)
        self.assertGreater(w[1], w[0])


class WordReport(unittest.TestCase):
    def check_docx(self, path):
        parts = read_parts(path)
        for n, data in parts.items():
            if n.endswith(".xml") or n.endswith(".rels"):
                xml.dom.minidom.parseString(data)  # XML bien formé
        names = list(parts)
        self.assertEqual(names[0], "[Content_Types].xml")
        doc = parts["word/document.xml"].decode("utf-8")
        allxml = "".join(d.decode("utf-8", "replace") for n, d in parts.items() if n.endswith(".xml"))
        self.assertNotIn("gcpaudit", allxml.lower())  # l'outil n'est jamais nommé
        self.assertNotIn("sk_live_51Habcdef", allxml)  # secrets masqués
        self.assertEqual(doc.count("<w:body>"), 1)
        self.assertTrue(doc.rstrip().endswith("</w:document>"))
        # chaque section se termine par un sectPr, la dernière est celle du corps
        self.assertRegex(doc, r"<w:sectPr\b[^>]*>(?:(?!</w:sectPr>).)*</w:sectPr></w:body>")
        return parts, doc

    def test_builtin(self):
        ent, edges = entries_of(build_demo(), build_demo_dev())
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "r.docx")
            Report(ent, edges, {"client": "ACME", "report_date": "2026-12-10"}).write(p)
            parts, doc = self.check_docx(p)
            self.assertIn("VLN01 [9.9 Critique] : Chemins d", doc)
            self.assertIn("[INFORMATIF]", doc)
            self.assertIn("Observations par domaine", doc)
            self.assertIn('w:orient="landscape"', doc)
            self.assertIn("Rapport d&apos;audit", doc.replace("'", "&apos;"))
            self.assertIn(b'<w:updateFields w:val="true"/>', parts["word/settings.xml"])
            self.assertIn(b"Satisfaisant, Correct, Faible, Insuffisant", parts["word/footnotes.xml"])
            # reproductible
            p2 = os.path.join(d, "r2.docx")
            Report(ent, edges, {"client": "ACME", "report_date": "2026-12-10"}).write(p2)
            self.assertEqual(read_parts(p), read_parts(p2))

    def test_fonts_and_emphasis(self):
        """Corps généré : polices Aptos uniquement (Wingdings 2 pour les pictogrammes d'effort), mises en valeur en
        Aptos gras dans la couleur d'accent, aucun balisage ** résiduel."""
        ent, edges = entries_of(build_demo(), build_demo_dev())
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "r.docx")
            Report(ent, edges, {"report_date": "2026-12-10"}).write(p)
            doc = read_parts(p)["word/document.xml"].decode("utf-8")
        fonts = set(re.findall(r'w:ascii="([^"]+)"', doc))
        self.assertTrue(fonts <= {"Aptos", "Aptos Light", "Aptos SemiBold", "Aptos Mono", "Wingdings 2"}, fonts)
        self.assertNotIn("**", doc)
        emph = re.findall(r'<w:r><w:rPr><w:rFonts w:ascii="Aptos" w:hAnsi="Aptos" w:cs="Aptos"/><w:b/><w:bCs/>'
                          r'<w:color w:val="451DC7"/></w:rPr><w:t xml:space="preserve">([^<]+)</w:t>', doc)
        self.assertIn("revue de configuration de sécurité de l'environnement Google Cloud", emph)
        self.assertIn("joignables depuis Internet", emph)  # contexte
        self.assertIn("Constat (demo-shop-prod) : ", emph)
        self.assertIn("Aucun test intrusif", emph)
        # balisage des thèmes : paires fermées, jamais vides
        for t in THEMES:
            for txt in (t.risk, t.rec_text):
                self.assertEqual(txt.count("**") % 2, 0, t.id)
                self.assertNotIn("****", txt, t.id)

    def test_template(self):
        cover = ('<w:p><w:r><w:t>Assessment report</w:t></w:r></w:p>'
                 '<w:p><w:hyperlink r:id="rId99"><w:r><w:t>john.doe@corp.example</w:t></w:r></w:hyperlink></w:p>')
        ent, edges = entries_of(build_demo())
        with tempfile.TemporaryDirectory() as d:
            t = os.path.join(d, "t.docx")
            make_template(t, cover)
            tpl = docx.Template(t)
            self.assertEqual(len(tpl.cover), 2)
            self.assertIn("Assessment report", tpl.cover_texts())
            self.assertIn("[DATE] | Internal use", tpl.cover_texts())
            m = {"scope": "Plateforme X", "report_date": "2026-12-10",
                 "cover": {"Assessment report": "Rapport d'audit", "john.doe@corp.example": "a.b@c.example",
                           "[DATE] | Internal use": "[DATE] | Usage interne",
                           "Assessment – [APPNAME] |": "Rapport – [APPNAME] |"}}
            p = os.path.join(d, "r.docx")
            r = Report(ent, edges, m, t)
            r.write(p)
            parts, doc = self.check_docx(p)
            self.assertNotIn("Old chapter", doc)
            self.assertNotIn("Old body text", doc)
            self.assertIn("Rapport d'audit", docx.text_of(doc))
            self.assertNotIn("john.doe", doc)
            self.assertNotIn("w:hyperlink", doc.split("Suivi du document")[0])
            foot = parts["word/footer1.xml"].decode("utf-8")
            self.assertIn("10 décembre 2026 | Usage interne", docx.text_of(foot))
            self.assertIn("Rapport – Plateforme X |", docx.text_of(foot))
            self.assertIn(" PAGE ", foot)
            self.assertNotIn("28 May", foot)

    def test_cli(self):
        with tempfile.TemporaryDirectory() as d:
            demo = os.path.join(d, "demo")
            self.assertEqual(main(["--no-color", "demo", "--out", demo]), 0)
            mpath = os.path.join(d, "mission.json")
            self.assertEqual(main(["--no-color", "report", "--init-mission", mpath]), 0)
            self.assertEqual(main(["--no-color", "report", "--init-mission", mpath]), 2)  # jamais écrasé
            with open(mpath, encoding="utf-8") as f:
                m = json.load(f)
            m.update({"client": "ACME", "scope": "la plateforme", "report_date": "2026-12-10"})
            with open(mpath, "w", encoding="utf-8") as f:
                json.dump(m, f)
            out = os.path.join(d, "r.docx")
            rc = main(["--no-color", "report", os.path.join(demo, "gcpaudit-*"), "-m", mpath, "-o", out,
                       "--max-vln", "4", "--explain"])
            self.assertEqual(rc, 0)
            _, doc = self.check_docx(out)
            self.assertEqual(len(re.findall(r"REC\d\d : ", doc)), 4)
            self.assertEqual(main(["--no-color", "report"]), 2)
            self.assertEqual(main(["--no-color", "report", demo, "--max-vln", "-1"]), 2)
            with self.assertRaises(SystemExit):
                main(["--no-color", "report", demo, "--lang", "de"])

    def test_init_mission_template(self):
        with tempfile.TemporaryDirectory() as d:
            t = os.path.join(d, "t.docx")
            make_template(t, '<w:p><w:r><w:t>Cover title</w:t></w:r></w:p>')
            m = init_mission(os.path.join(d, "m.json"), t)
            self.assertEqual(m["cover"]["Cover title"], "Cover title")
            self.assertEqual(m["cover_images"], {})


def paragraphs(doc: str) -> list[str]:
    return [docx.unesc(re.sub(r"<[^>]+>", "", p)) for p in re.findall(r"<w:p[ >].*?</w:p>", doc, re.S)]


def rename(raw, new):
    """Copie d'une collecte de démonstration sous un autre identifiant de projet."""
    return json.loads(json.dumps(raw).replace(raw["meta"]["project"], new))


def write_report(entries, edges, mission=None, **kw):
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "r.docx")
        r = Report(entries, edges, mission or {"report_date": "2026-12-10"}, **kw)
        r.write(p)
        return r, read_parts(p)["word/document.xml"].decode("utf-8")


class Content(unittest.TestCase):
    """Le texte suit exactement les données : rien d'affirmé sans constat, aucune donnée perdue ou masquée."""

    def test_theme_text_matches_failures(self):
        ent, edges = entries_of(build_demo())
        t = next(x for x in THEMES if x.id == "NETEXPO")
        self.assertEqual(t.title_for(["CE-008"]), t.title)  # une IP publique seule : pas de service exposé
        self.assertNotEqual(t.title_for(["CE-008", "NET-003"]), t.title)
        self.assertEqual(t.lead(1), "L'écart suivant a été relevé dans l'exposition réseau")
        r, doc = write_report(ent, edges)
        paras = paragraphs(doc)
        for v in r.vlns:
            labels = v["theme"].gap_labels(v["failed"])
            self.assertEqual(len(labels), len(v["checks"]))
            others = [lab for c, lab in v["theme"].gaps if c not in v["failed"]]
            i = paras.index("Observation", paras.index(next(p for p in paras if p.startswith(v["ref"] + " ["))))
            block = " ".join(paras[i + 1:i + 2 + len(labels) + 1])
            for lab in labels:
                self.assertIn(lab, block, (v["ref"], lab))
            for lab in others:
                self.assertNotIn(lab, block, (v["ref"], lab))
        self.assertNotIn("(s)", " ".join(f[2] for v in r.vlns for f in v["factors"]))

    def test_unevaluated(self):
        """Tous les droits refusés : ni « satisfaisant » ni « non applicable », mais « non déterminé » et l'annexe."""
        raw = build_demo()
        raw["calls"] = {k: (c if k == "crm.project" else {"status": "denied", "error": "403"})
                        for k, c in raw["calls"].items()}
        ent, edges = entries_of(raw)
        r, doc = write_report(ent, edges)
        self.assertEqual(r.level, "Non déterminé")
        self.assertGreater(r.unevaluated, 0.9)
        text = " ".join(paragraphs(doc))
        self.assertNotIn("jugé satisfaisant", text)
        self.assertIn("Le niveau de sécurité global est non déterminé", text)
        self.assertIn("Points de contrôle non évalués", text)
        self.assertIn("Ensemble du domaine", text)
        self.assertIn("Accès refusé", text)
        self.assertNotIn("Non applicable", text)
        self.assertIn("Non évalué", text)
        self.assertEqual(r.strengths(), [])
        self.assertTrue(any("non évalué" in w for w in r.warnings()))
        # un constat négatif reste établi malgré une couverture faible
        self.assertEqual(vln.global_level([{"decision": "vln", "score": 9.0}], {}, 0.9), "Faible")

    def test_aggregate_across_projects(self):
        """Conforme dans un projet et en écart dans l'autre : en écart, jamais cité comme conforme."""
        ent, edges = entries_of(build_demo(), build_demo_dev())
        r, doc = write_report(ent, edges)
        both = [cid for cid, a in r.agg.items() if set(a["st"].values()) == {"PASS", "FAIL"}]
        self.assertTrue(both)
        for cid in both:
            self.assertEqual(r.agg[cid]["status"], "fail")
        conformes = [p.split("Conformes : ", 1)[1] for p in paragraphs(doc) if "Conformes : " in p]
        self.assertTrue(conformes)
        for cid in both:
            title = r.agg[cid]["title"]
            self.assertFalse(any(title in c for c in conformes), title)
        # conforme dans un projet, non évalué dans l'autre : pas un point fort
        ent2 = [dict(e) for e in ent]
        ent2[1] = {**ent2[1], "results": [x for x in ent2[1]["results"] if x["id"] != "IAM-002"],
                   "coverage": ent2[1]["coverage"] + [{"id": "IAM-002", "section": "iam", "title": "t",
                                                       "severity": "high", "refs": [], "key": "crm.iam",
                                                       "status": "denied", "error": ""}]}
        ent2[0] = {**ent2[0], "results": [dict(x, status="PASS") if x["id"] == "IAM-002" else x
                                          for x in ent2[0]["results"]]}
        r2 = Report(ent2, edges, {})
        self.assertEqual(r2.agg["IAM-002"]["status"], "partial")
        self.assertNotIn("aucune identité extérieure à l'organisation ne dispose de droits", r2.strengths())

    def test_cap_keeps_risk(self):
        ent, edges = entries_of(build_demo(), build_demo_dev())
        r, doc = write_report(ent, edges, max_vln=3)
        capped = [v for v in r.vlns if v["capped"]]
        self.assertTrue(capped)
        v = capped[0]
        self.assertIn(f"{v['ref']} [INFORMATIF, {r.risk_label(v)}]", " ".join(paragraphs(doc)))
        self.assertTrue(any(w.startswith("--max-vln") for w in r.warnings()))

    def test_evidence_spread_over_projects(self):
        raws = [rename(build_demo() if i % 2 == 0 else build_demo_dev(), f"acme-{'prod' if i % 2 == 0 else 'dev'}-{i:02d}")
                for i in range(8)]
        ent, edges = entries_of(*raws)
        r = Report(ent, edges, {}, max_rows=10)
        v = next(x for x in r.vlns if x["theme"].id == "PRIVESC")
        group = next(g for g in v["checks"] if g[0][1]["id"] == "PE-001")
        rows, hidden, unseen = r.pick_rows(group, v["hot"])
        self.assertEqual(len(rows), 10)
        self.assertGreaterEqual(len({p for p, _ in rows}), 8)  # chaque projet est représenté
        self.assertEqual(unseen, [])
        self.assertEqual(hidden, sum(len(x["evidence"]) for _, x in group) - 10)
        # restitution groupée par projet, dans l'ordre des projets
        order = [p for p, _ in group]
        idx = [order.index(p) for p, _ in rows]
        self.assertEqual(idx, sorted(idx))
        # synthèse : au-delà de 3 projets, un décompte au lieu de la liste
        self.assertEqual(r.projects_label([p for p, _ in group]), "8 projets (dont 4 en production)")

    def test_multi_project_findings_condensed(self):
        raws = [rename(build_demo(), f"acme-prod-{i:02d}") for i in range(5)]
        ent, edges = entries_of(*raws)
        r, doc = write_report(ent, edges)
        paras = paragraphs(doc)
        # constats identiques dans les 5 projets : une seule ligne qui les nomme tous
        self.assertTrue(any(p.startswith("Constat (acme-prod-00, acme-prod-01, acme-prod-02, acme-prod-03, "
                                         "acme-prod-04) : ") for p in paras))
        self.assertFalse(any(p.startswith("Constat (acme-prod-00) : ") for p in paras))

    def test_info_observations_annex(self):
        ent, edges = entries_of(build_demo())
        r, doc = write_report(ent, edges)
        text = " ".join(paragraphs(doc))
        self.assertIn("Observations complémentaires", text)
        info_titles = {x["title"] for x in ent[0]["results"] if x["status"] == "INFO"}
        self.assertTrue(info_titles)
        for title in info_titles:
            self.assertIn(title, text)

    def test_no_findings(self):
        ent, edges = entries_of(build_demo())
        for x in ent[0]["results"]:
            if x["status"] in ("FAIL", "INFO"):
                x["status"] = "PASS"
        ent[0]["coverage"] = []
        r, doc = write_report(ent, edges)
        text = " ".join(paragraphs(doc))
        self.assertEqual(r.vlns, [])
        self.assertEqual(r.level, "Satisfaisant")
        self.assertIn("Aucun écart n'a été relevé sur les points de contrôle évalués.", text)
        self.assertNotIn("Vulnérabilités détaillées", text)
        self.assertNotIn("Annexes", text)
        self.assertNotIn("à titre informatif", text)
        self.assertNotIn('w:orient="landscape"', doc)
        self.assertIn("organisé en quatre parties", text)
        self.assertIn("Chapitre 4 : les observations par domaine", text)


class English(unittest.TestCase):
    """--lang en : catalogue complet (un contrôle ou un thème ajouté sans traduction fait échouer ce test) et rapport
    sans texte français généré par l'outil."""

    def test_catalogue_complete(self):
        import ast
        import glob
        from gcpaudit import i18n_en
        self.assertEqual(set(i18n_en.CHECKS), {c.id for c in CHECKS})
        self.assertEqual(set(i18n_en.THEMES), {t.id for t in THEMES})
        self.assertEqual(set(i18n_en.STRENGTHS), {p for _, p in STRENGTHS})
        for t in THEMES:
            x = i18n_en.THEMES[t.id]
            self.assertEqual(set(x["gaps"]), set(t.checks), t.id)
            self.assertEqual(len(x["strong"]), len(t.strong), t.id)
            for f in ("risk", "rec_text"):
                self.assertEqual(x[f].count("**"), getattr(t, f).count("**"), (t.id, f))
        # chaque constat littéral d'un contrôle (PASS / FAIL / INFO / NA) a son modèle anglais
        known = {fr for fr, _ in i18n_en.OBSERVED}
        root = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "gcpaudit")
        for f in glob.glob(os.path.join(root, "checks", "*.py")):
            for node in ast.walk(ast.parse(open(f, encoding="utf-8").read())):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and \
                        node.func.id in ("PASS", "FAIL", "INFO", "NA") and node.args:
                    a = node.args[0]
                    if isinstance(a, ast.Constant) and isinstance(a.value, str):
                        tpl = a.value.replace("{", "{{").replace("}", "}}")
                    elif isinstance(a, ast.JoinedStr):
                        parts, k = [], 0
                        for v in a.values:
                            if isinstance(v, ast.Constant):
                                parts.append(v.value.replace("{", "{{").replace("}", "}}"))
                            else:
                                parts.append("{%d}" % k)
                                k += 1
                        tpl = "".join(parts)
                    else:
                        continue
                    self.assertIn(tpl, known, f"{os.path.basename(f)}:{node.lineno} : constat sans traduction")
        for fr, en in i18n_en.OBSERVED:
            self.assertEqual(sorted(re.findall(r"\{\d+\}", fr)), sorted(re.findall(r"\{\d+\}", en)), fr)
        for k, v in i18n_en.REPORT.items():
            self.assertEqual(set(re.findall(r"\{\w+\}", k)), set(re.findall(r"\{\w+\}", v)), k)

    def test_translator(self):
        from gcpaudit.i18n import Tr
        en, fr = Tr("en"), Tr("fr")
        self.assertEqual(en.plural(0, "projet", "projets"), "0 projects")
        self.assertEqual(fr.plural(0, "projet", "projets"), "0 projet")
        self.assertEqual(en.plural(1, "projet", "projets"), "1 project")
        self.assertEqual(en.date("2026-12-10"), "10 December 2026")
        self.assertEqual(en.join(["a", "b", "c"]), "a, b and c")
        self.assertEqual(en.level("Faible"), "Weak")
        self.assertEqual(en("Faible"), "Low")
        # constat composé : un modèle commençant par {0} n'absorbe pas l'autre fragment
        self.assertEqual(en.observed("aucun déploiement de correctifs planifié ; 2/3 VM sans inventaire OS Config"),
                         en.observed("aucun déploiement de correctifs planifié") + "; "
                         + en.observed("2/3 VM sans inventaire OS Config"))
        self.assertNotIn("aucun", en.observed("aucun déploiement de correctifs planifié"))
        self.assertEqual(en.value("non (défaut)"), en.cat.VALUES["non (défaut)"])
        self.assertEqual(en.typo("a : b ; « c »"), "a: b; “c”")
        with self.assertRaises(ValueError):
            Tr("de")

    def test_english_report(self):
        ent, edges = entries_of(build_demo(), build_demo_dev())
        r, doc = write_report(ent, edges, {"report_date": "2026-12-10"}, lang="en")
        self.assertEqual(r.tr.missing, set())
        text = "\n".join(paragraphs(doc))
        for s in ("Executive summary", "Detailed vulnerabilities", "Observations by domain",
                  "The overall security level is rated insufficient", "VLN01 [9.9 Critical]: Privilege escalation paths",
                  "security configuration review of the Google Cloud environment"):
            self.assertIn(s, text)
        for s in ("Synthèse", "Constat", "Recommandation", "Vérification", "écart"):
            self.assertNotIn(s, text)
        fr_words = re.compile(r"[éèêàçôûùîœ«»]|\b(les|des|une|avec|pour|sans|aucun|aucune|dans|liaison|règle|clé)\b")
        leftovers = [p for p in paragraphs(doc) if fr_words.search(p) and not p.startswith(("gcloud", "curl", "bq "))]
        self.assertEqual(leftovers, [])
        # la sortie française est inchangée par la couche de langue
        r2, doc2 = write_report(ent, edges, {"report_date": "2026-12-10"})
        self.assertIn("Synthèse managériale", doc2)


if __name__ == "__main__":
    unittest.main()
