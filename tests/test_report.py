"""Tests hors ligne du rapport Word (thèmes, sélection contextuelle, OOXML) : python -m unittest discover -s tests"""
import collections
import json
import os
import re
import tempfile
import unittest
import xml.dom.minidom
import zipfile

from gcpaudit import docx, export, vln
from gcpaudit.cli import main
from gcpaudit.demo import build_demo, build_demo_dev
from gcpaudit.lateral import lateral
from gcpaudit.model import CHECKS, run_checks
from gcpaudit.report_word import DETERMINERS, Report, annex_prefix, col_widths, init_mission
from gcpaudit.themes import STRENGTHS, THEMES

# paragraphe de méthode (scores des droits et des comptes)
METHOD = "Pour les droits et les comptes "


def text_of(cell) -> str:
    """Texte d'une cellule d'une feuille annexe : (texte, ton) pour un jugement coloré."""
    return cell[0] if isinstance(cell, tuple) else cell


def lines_of(cell) -> list:
    """Éléments d'une cellule d'une feuille annexe, sans leur puce."""
    return [x[2:] if x.startswith("• ") else x for x in text_of(cell).split("\n")]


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


def read_parts(path, raw=False):
    """Parties du .docx ; sauf raw, espaces insécables de la typographie française lues comme des espaces (les tests
    portent sur le texte ; la typographie a son propre test)."""
    with zipfile.ZipFile(path) as z:
        parts = {n: z.read(n) for n in z.namelist()}
    if not raw:
        for n in ("word/document.xml", "word/footnotes.xml"):
            if n in parts:
                parts[n] = parts[n].replace("\u00a0".encode("utf-8"), b" ")
    return parts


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
        # risque affiché = CVSS 3.1 du contrôle représentatif (environnemental s'il existe, pas le score de classement)
        v0 = vl[0]
        self.assertEqual(v0["risk"]["source"], "cvss")
        self.assertEqual(v0["risk"]["score"], vln.cvss_of(v0["rep"])["score"])
        self.assertLessEqual(v0["risk"]["score"], 10.0)
        self.assertGreater(v0["score"], v0["risk"]["score"])
        # le contexte est expliqué
        names = {f[0] for f in v0["factors"]}
        self.assertIn("environnement", names)
        self.assertIn("ampleur", names)
        self.assertEqual(vln.global_level(vl), "Insuffisant")

    def test_nonprod_lowers(self):
        """Hors production : exigences de sécurité basses dans le score CVSS environnemental (risque affiché) ; le
        malus de classement ne vaut plus que pour un risque issu de la sévérité de l'outil."""
        ent, edges = entries_of(build_demo_dev())
        vl, _ = vln.build(ent, {}, edges)
        for v in vl:
            w = 0.0 if v["risk"]["source"] == "cvss" else -1.0
            self.assertIn(("environnement", w), [(f[0], f[1]) for f in v["factors"]])
            if v["risk"]["source"] == "cvss":
                self.assertTrue(v["risk"]["env"])
                self.assertIn("/CR:L/IR:L/AR:L", v["risk"]["vector"])
                self.assertLess(v["risk"]["score"], v["risk"]["base_score"])
        forced, _ = vln.build(ent, {"environments": {"demo-shop-dev": "prod"}}, edges)
        self.assertGreater(forced[0]["score"], vl[0]["score"])
        self.assertGreater(forced[0]["risk"]["score"], vl[0]["risk"]["score"])
        self.assertNotIn("CR:L", forced[0]["risk"]["vector"])
        # exigences de sécurité de la fiche de mission : elles priment sur l'environnement
        high, _ = vln.build(ent, {"security_requirements": {"demo-shop-dev": "CR:H/IR:H/AR:H"}}, edges)
        self.assertIn("/CR:H/IR:H/AR:H", high[0]["risk"]["vector"])
        self.assertGreaterEqual(high[0]["risk"]["score"], high[0]["risk"]["base_score"])

    def test_cvss_overrides(self):
        """Surcharge justifiée d'un constat : appliquée au score environnemental, raison citée dans les facteurs."""
        ent, edges = entries_of(build_demo())
        base, _ = vln.build(ent, {}, edges)
        pub = next(v for v in base if v["theme"].id == "PUBLIC")
        m = {"cvss_overrides": [{"check": c, "metrics": "CR:L/IR:L", "why": "données publiées volontairement"}
                                for c in ("GCS-001", "BQ-001", "AR-001", "CE-015", "PS-001")]}
        vl, _ = vln.build(ent, m, edges)
        low = next(v for v in vl if v["theme"].id == "PUBLIC")
        self.assertLess(low["risk"]["score"], pub["risk"]["score"])
        self.assertIn("CR:L/IR:L : données publiées volontairement", low["risk"]["factors"])

    def test_executive_summary(self):
        """Synthèse managériale selon la structure du modèle (introduction, points forts, axes d'amélioration, encadré du
        niveau global), rédigée en phrases de haut niveau : ni puce ni référence de vulnérabilité ou de recommandation,
        y compris dans la note du niveau ; pas de section de risques. Français, anglais."""
        ent, edges = entries_of(build_demo(), build_demo_dev())
        for lang, needles, absent, reason in (
                ("fr", ("(1 projet de production et 1 projet hors production)",
                        "Au total, 21 vulnérabilités ont été retenues (10 de risque élevé et 11 de risque moyen)",
                        "Les points forts et axes d'amélioration suivants ont été relevés :", "Points forts",
                        "Axes d'amélioration", "En premier lieu, des identités peuvent obtenir des droits",
                        "Les 18 autres vulnérabilités retenues sont détaillées au chapitre 4.",
                        "Il est recommandé en priorité de supprimer les chemins d'élévation de privilèges, d'appliquer ",
                        "demandent un effort limité pour un gain important"),
                 ("Principaux risques", "Ce niveau tient à", "risque élevé, 8.8", "Le périmètre comprend 1"),
                 "Niveau retenu au vu de huit vulnérabilités de risque élevé aggravées par le contexte sur un "
                 "environnement de production ou non déterminé."),
                ("en", ("(1 production project and 1 non-production project)",
                        "Overall, 21 vulnerabilities were retained (10 high-risk and 11 medium-risk)",
                        "The following strengths and areas of improvement have been highlighted:", "Strengths",
                        "Areas of improvement", "First, identities can obtain permissions",
                        "As a priority, it is recommended to remove privilege escalation paths, apply ",
                        "require limited effort for a significant gain"),
                 ("Main risks", "This level is due to", "high risk, 8.8"),
                 "Level set by eight high-risk vulnerabilities aggravated by the context on a production or "
                 "undetermined environment.")):
            r, doc = write_report(ent, edges, lang=lang)
            text = " ".join(paragraphs(doc)).replace("\u00a0", " ")
            summary = text[text.index("Synthèse managériale" if lang == "fr" else "Executive summary", 2000):]
            summary = summary[:summary.index("Synthèse des observations" if lang == "fr" else "Summary of observations")]
            for n in needles:
                self.assertIn(n, summary, (lang, n))
            for n in absent:
                self.assertNotIn(n, summary, (lang, n))
            self.assertFalse(re.search(r"\b(VLN|REC)\d", summary), (lang, summary))
            notes = " ".join(t for _, t in r.d.footnotes).replace("\u00a0", " ")
            self.assertIn(reason, notes, lang)
            self.assertFalse(re.search(r"\b(VLN|REC)\d", notes), lang)
            self.assertEqual(r.basis[0], "high_context")
        forced, doc = write_report(ent, edges, mission={"report_date": "2026-12-10", "global_level": "Correct"})
        self.assertIn("Ce niveau a été fixé par l'auditeur.", " ".join(t for _, t in forced.d.footnotes))

    def test_executive_summary_one_page(self):
        """Synthèse managériale sans puce et d'une page : hauteur estimée (lignes de 85 caractères) bornée, avec le
        plus de vulnérabilités (démo) comme avec le plus de points forts."""
        from gcpaudit.report_word import EXEC_STRENGTHS
        ent, edges = entries_of(build_demo(), build_demo_dev())
        strong = [dict(e, results=[dict(x, status="PASS") if x["status"] == "FAIL" and not x["id"].startswith(("PE-", "IAM-0"))
                                   else x for x in e["results"]]) for e in ent]
        for case, entries in (("demo", ent), ("points forts", strong)):
            for lang in ("fr", "en"):
                r, doc = write_report(entries, edges, lang=lang)
                body = doc[doc.index("Synthèse managériale" if lang == "fr" else "Executive summary",
                                     doc.index("</w:sdt>") if "</w:sdt>" in doc else 0):]
                body = body[:body.index('w:val="Heading1"', 10)]
                self.assertNotIn("<w:numPr>", body, (case, lang))
                self.assertNotIn("ListBullet", body, (case, lang))
                paras = paragraphs(body)
                # chaque paragraphe (titres et encadré du niveau compris) : ses lignes plus un interligne ; titre 1
                lines = sum(-(-len(p) // 85) + 1 for p in paras if p) + 4
                self.assertLessEqual(lines, 45, (case, lang, lines))
        r, _ = write_report(strong, edges)
        self.assertEqual(len(r.strengths()[:EXEC_STRENGTHS]), EXEC_STRENGTHS)

    def test_cvss_reasons_translated(self):
        """Chaque raison d'ajustement ou de contexte (affichée dans le rapport Word et l'export) a sa traduction."""
        from gcpaudit import cvss_map, i18n_en
        from gcpaudit.i18n import Tr
        for cid, sp in cvss_map.SPECS.items():
            for rl in sp.get("adj", []) + sp.get("env", []):
                self.assertIn(rl["why"], i18n_en.CVSS_FACTORS, cid)
        tr = Tr("en")
        self.assertEqual(tr.cvss_factor("3.1 I:H : le rôle public permet aussi la modification"),
                         "the public role also allows modification (3.1 I:H)")
        self.assertEqual(tr.cvss_factor("CR:L/IR:L/AR:L : projet hors production (nom du projet), exigences de "
                                        "sécurité basses"),
                         "non-production project (project name), low security requirements (CR:L/IR:L/AR:L)")
        self.assertEqual(tr.cvss_factor("CR:L : texte de l'auditeur : gardé"), "texte de l'auditeur: gardé (CR:L)")
        self.assertEqual(Tr("fr").cvss_factor("MAV:A : raison"), "raison (MAV:A)")

    def test_global_level_anchored_on_risk(self):
        """Niveau global : Insuffisant si critique, ou élevé et aggravé par le contexte ; Faible si élevé."""
        def v(score, *factors, projects=()):
            return {"decision": "vln", "risk": {"score": score, "rating": "high"}, "projects": list(projects),
                    "factors": [(f, 1.0, "") for f in factors]}
        # pondération : élevé aggravé seulement hors production -> Faible ; trois moyens aggravés -> Faible
        envs = {"dev": ("nonprod", "nom du projet"), "prod": ("prod", "nom du projet")}
        self.assertEqual(vln.level_basis([v(8.8, "exposition", projects=["dev"])], envs)[0], "high")
        self.assertEqual(vln.global_level([v(8.8, "exposition", projects=["dev"])], envs=envs), "Faible")
        self.assertEqual(vln.global_level([v(8.8, "exposition", projects=["dev", "prod"])], envs=envs), "Insuffisant")
        self.assertEqual(vln.global_level([v(5.0, "exposition"), v(4.5, "chaînage"), v(6.0, "latéral")]), "Faible")
        self.assertEqual(vln.global_level([v(5.0, "exposition"), v(4.5, "chaînage"), v(3.9, "latéral")]), "Correct")
        self.assertEqual(vln.global_level([v(9.1)]), "Insuffisant")
        self.assertEqual(vln.global_level([v(8.8, "exposition")]), "Insuffisant")
        self.assertEqual(vln.global_level([v(8.8, "ampleur", "données", "environnement")]), "Faible")
        self.assertEqual(vln.global_level([v(6.9, "exposition", "chaînage")]), "Correct")
        self.assertEqual(vln.global_level([{"decision": "vln", "risk": {"score": None, "rating": "medium"},
                                            "factors": []}]), "Correct")
        self.assertEqual(vln.global_level([]), "Satisfaisant")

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
        d = c.replace("</Properties>", '<property fmtid="x" pid="5" name="_dlc_DocIdItemGuid"><vt:lpwstr>g'
                                       '</vt:lpwstr></property></Properties>')
        self.assertEqual(docx.strip_docid_props(d), c)  # étiquette de sensibilité conservée, ID SharePoint retiré
        self.assertEqual(docx.label_texts(c), ["A"])
        self.assertEqual(docx.label_texts(c.replace("FooterText", "FooterFontProps")), [""])
        self.assertEqual(docx.label_texts(d.replace("MSIP_Label_abc_Enabled", "X").replace("FooterText", "Y")), [])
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
            self.assertIn("VLN01 [8.8 Élevé] : Chemins d", doc)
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

    def test_french_typography(self):
        """Espace insécable avant « ; : ! ? » et dans les guillemets, en français seulement ; commandes inchangées."""
        ent, edges = entries_of(build_demo())
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "r.docx")
            Report(ent, edges, {"report_date": "2026-12-01"}).write(p)
            doc = read_parts(p, raw=True)["word/document.xml"].decode("utf-8")
            Report(ent, edges, {"report_date": "2026-12-01"}, lang="en").write(p)
            en = read_parts(p, raw=True)["word/document.xml"].decode("utf-8")
        runs = re.findall(r"<w:r>(?:(?!</w:r>).)*</w:r>", doc, re.S)
        text = "".join(t for r in runs if "Aptos Mono" not in r for t in re.findall(r"<w:t[^>]*>([^<]*)</w:t>", r))
        self.assertIn("\u00a0:", text)
        self.assertNotRegex(text, r"[^\s] [;:!?»]")  # aucun signe précédé d'une espace ordinaire
        self.assertIn("1er décembre 2026", text)
        mono = re.findall(r'<w:rFonts w:ascii="Aptos Mono"[^>]*/>.*?<w:t[^>]*>([^<]*)</w:t>', doc)
        self.assertFalse(any("\u00a0" in x for x in mono))
        # commandes de vérification : dans le classeur annexe, telles quelles
        rep = Report(ent, edges, {"report_date": "2026-12-01"})
        cmds = [row[3] for v in rep.vlns for row in export.proof_table(rep, v)[1]]
        self.assertTrue(cmds and all("\u00a0" not in x for x in cmds))
        self.assertNotIn("\u00a0", "".join(re.findall(r"<w:t[^>]*>([^<]*)</w:t>", en)))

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
        self.assertIn("Constats détaillés", emph)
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


PNG = bytes.fromhex("89504e470d0a1a0a0000000d4948445200000001000000010806000000"
                    "1f15c4890000000d49444154789c6360000002000154a24f5d0000000049454e44ae426082")


def make_rich_template(path, dotx=False):
    """Modèle avec, en page de garde, un logo (image) et un lien mailto ; un modèle attaché au chemin local de son
    auteur ; une propriété SharePoint ; en option un .dotx avec macros (vbaProject)."""
    parts = {k: v.encode("utf-8") for k, v in docx.builtin_parts().items()}
    drawing = ('<w:r><w:drawing><wp:inline xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing">'
               '<a:graphic xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><a:graphicData><a:blip '
               'r:embed="rId90"/></a:graphicData></a:graphic></wp:inline></w:drawing></w:r>')
    cover = (f'<w:p>{drawing}</w:p><w:p><w:r><w:t>Assessment report</w:t></w:r></w:p>'
             '<w:p><w:hyperlink r:id="rId91"><w:r><w:t>john.doe@corp.example</w:t></w:r></w:hyperlink></w:p>')
    doc = parts["word/document.xml"].decode("utf-8")
    body = cover + '<w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr><w:r><w:t>Old chapter</w:t></w:r></w:p>'
    parts["word/document.xml"] = doc.replace("<w:body>", "<w:body>" + body).encode("utf-8")
    rels = parts["word/_rels/document.xml.rels"].decode("utf-8")
    extra = ('<Relationship Id="rId90" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" '
             'Target="media/image9.png"/><Relationship Id="rId91" Type="http://schemas.openxmlformats.org/'
             'officeDocument/2006/relationships/hyperlink" Target="mailto:john.doe@corp.example" '
             'TargetMode="External"/>')
    if dotx:
        extra += ('<Relationship Id="rId92" Type="http://schemas.microsoft.com/office/2006/relationships/vbaProject" '
                  'Target="vbaProject.bin"/>')
        parts["word/vbaProject.bin"] = b"VBA"
    parts["word/_rels/document.xml.rels"] = rels.replace("</Relationships>", extra + "</Relationships>").encode()
    parts["word/media/image9.png"] = PNG
    st = parts["word/settings.xml"].decode("utf-8")
    parts["word/settings.xml"] = st.replace("<w:settings ", '<w:settings xmlns:r="http://schemas.openxmlformats.org/'
                                            'officeDocument/2006/relationships" ', 1).replace(
        "</w:settings>", '<w:attachedTemplate r:id="rId1"/></w:settings>').encode("utf-8") \
        if "xmlns:r=" not in st else st.replace("</w:settings>", '<w:attachedTemplate r:id="rId1"/></w:settings>').encode()
    parts["word/_rels/settings.xml.rels"] = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/'
        'package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/'
        'relationships/attachedTemplate" Target="file:///C:\\Users\\jdoe\\Downloads\\Corp.dotm" TargetMode="External"/>'
        '</Relationships>').encode("utf-8")
    parts["docProps/custom.xml"] = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Properties xmlns="http://schemas.openxmlformats.org/'
        'officeDocument/2006/custom-properties" xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/'
        'docPropsVTypes"><property fmtid="{D5CDD505-2E9C-101B-9397-08002B2CF9AE}" pid="2" name="_dlc_DocIdItemGuid">'
        '<vt:lpwstr>cf49973b</vt:lpwstr></property></Properties>').encode("utf-8")
    ct = parts["[Content_Types].xml"].decode("utf-8")
    ct = ct.replace("<Default ", '<Default Extension="png" ContentType="image/png"/><Default ', 1)
    if "/docProps/custom.xml" not in ct:
        ct = ct.replace("</Types>", '<Override PartName="/docProps/custom.xml" ContentType="application/vnd.'
                        'openxmlformats-officedocument.custom-properties+xml"/></Types>')
    if dotx:
        ct = ct.replace("wordprocessingml.document.main+xml", "wordprocessingml.template.main+xml")
        ct = ct.replace("<Default ", '<Default Extension="bin" ContentType="application/vnd.ms-office.vbaProject"/>'
                                     '<Default ', 1)
    parts["[Content_Types].xml"] = ct.encode("utf-8")
    with zipfile.ZipFile(path, "w") as z:
        for n, data in parts.items():
            z.writestr(n, data)


class Corrections232Report(unittest.TestCase):
    def build(self, ent, edges, m, tpl=None, **kw):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "r.docx")
            r = Report(ent, edges, m, tpl, **kw)
            r.write(p)
            parts = read_parts(p)
            for n, data in parts.items():
                if n.endswith(".xml") or n.endswith(".rels"):
                    xml.dom.minidom.parseString(data)  # Word refuse un XML mal formé
            return r, parts

    def test_invalid_xml_chars(self):
        raw = build_demo()
        for k in raw["calls"]["apikeys.keys"]["data"]:
            k["displayName"] = "Clé maps\x0bcopiée\x1b[31m depuis Word\x00\ufffe"
        ent, edges = entries_of(raw)
        _, parts = self.build(ent, edges, {"report_date": "2026-12-10"})
        self.assertIn("Clé maps copiée", parts["word/document.xml"].decode("utf-8"))

    def test_template_leftovers_removed(self):
        ent, edges = entries_of(build_demo())
        with tempfile.TemporaryDirectory() as d:
            t = os.path.join(d, "t.docx")
            make_rich_template(t)
            self.assertEqual(docx.Template(t).cover_images(), ["word/media/image9.png"])
            r, parts = self.build(ent, edges, {"report_date": "2026-12-10", "cover_images": {"word/media/image9.png": ""},
                                               "cover": {"john.doe@corp.example": "a.b@c.example"}}, t)
        self.assertNotIn("word/media/image9.png", parts)  # ancien logo retiré du paquet
        rels = parts["word/_rels/document.xml.rels"].decode("utf-8")
        self.assertNotIn("mailto:", rels)
        self.assertNotIn("rId90", rels)
        self.assertNotIn("attachedTemplate", parts["word/settings.xml"].decode("utf-8"))
        self.assertNotIn("jdoe", parts["word/_rels/settings.xml.rels"].decode("utf-8"))
        self.assertNotIn("_dlc_DocIdItemGuid", parts["docProps/custom.xml"].decode("utf-8"))
        # sans clé « cover » : textes du modèle signalés
        with tempfile.TemporaryDirectory() as d:
            t = os.path.join(d, "t.docx")
            make_rich_template(t)
            r = Report(ent, edges, {"report_date": "2026-12-10"}, t)
            self.assertTrue(any("aucune clé « cover »" in w for w in r.warnings()))

    def test_dotx_converted(self):
        ent, edges = entries_of(build_demo())
        with tempfile.TemporaryDirectory() as d:
            t = os.path.join(d, "t.dotx")
            make_rich_template(t, dotx=True)
            _, parts = self.build(ent, edges, {"report_date": "2026-12-10"}, t)
        ct = parts["[Content_Types].xml"].decode("utf-8")
        self.assertIn("wordprocessingml.document.main+xml", ct)
        self.assertNotIn("template.main", ct)
        self.assertNotIn("vbaProject", ct + parts["word/_rels/document.xml.rels"].decode("utf-8"))
        self.assertNotIn("word/vbaProject.bin", parts)

    def test_mission_file(self):
        from gcpaudit.report_word import load_mission
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "m.json")
            base = {"client": "Société Générale", "report_date": "2026-12-10"}
            for data in (b"\xef\xbb\xbf" + json.dumps(base, ensure_ascii=False).encode("utf-8"),
                         json.dumps(base, ensure_ascii=False).encode("utf-16")):
                with open(p, "wb") as f:
                    f.write(data)
                self.assertEqual(load_mission(p)["client"], "Société Générale")
            with open(p, "wb") as f:
                f.write(json.dumps(base, ensure_ascii=False).encode("cp1252"))
            with self.assertRaisesRegex(ValueError, "UTF-8"):
                load_mission(p)
            for bad, msg in (({"report_date": "10/12/2026"}, "AAAA-MM-JJ"),
                             ({"themes": {"IAM": {"effort": [1, "x"]}}}, "effort"),
                             ({"themes": {"IAM": {"priority": "haute"}}}, "priority"),
                             ({"versions": ["v1"]}, "liste d'objets"),
                             ({"security_requirements": {"p": "MAV:A"}}, "seules CR, IR et AR"),
                             ({"security_requirements": {"p": "CR:Q"}}, "valeur inconnue : CR:Q"),
                             ({"cvss_overrides": [{"check": "GCS-001", "metrics": "CR:L"}]}, "justification obligatoire"),
                             ({"cvss_overrides": [{"check": "LOG-001", "metrics": "CR:L", "why": "x"}]},
                              "contrôle scoré attendu")):
                with open(p, "w", encoding="utf-8") as f:
                    json.dump(bad, f)
                with self.assertRaisesRegex(ValueError, msg):
                    load_mission(p)
            # image de page de garde relative à la fiche de mission
            os.makedirs(os.path.join(d, "img"))
            with open(os.path.join(d, "img", "logo.png"), "wb") as f:
                f.write(PNG)
            with open(p, "w", encoding="utf-8") as f:
                json.dump({"cover_images": {"word/media/image9.png": "img/logo.png"}}, f)
            self.assertEqual(load_mission(p)["cover_images"]["word/media/image9.png"], os.path.join(d, "img/logo.png"))

    def test_environment_synonyms(self):
        ent, edges = entries_of(build_demo(), build_demo_dev())
        r = Report(ent, edges, {"report_date": "2026-12-10",
                                "environments": {"demo-shop-prod": "Production", "demo-shop-dev": "recette"}})
        self.assertEqual({p: e[0] for p, e in r.envs.items()}, {"demo-shop-prod": "prod", "demo-shop-dev": "nonprod"})
        r = Report(ent, edges, {"report_date": "2026-12-10", "environments": {"demo-shop-dev": "xyz"}})
        self.assertEqual(r.envs["demo-shop-dev"][0], "unknown")
        self.assertTrue(any("xyz" in w for w in r.warnings()))

    def test_partial_collection(self):
        raw = build_demo()
        raw["meta"]["auth_failed"] = "invalid_grant"
        raw["calls"]["compute.firewalls"]["truncated"] = True
        ent, edges = entries_of(raw)
        r, parts = self.build(ent, edges, {"report_date": "2026-12-10"})
        text = docx.text_of(parts["word/document.xml"].decode("utf-8"))
        self.assertIn("interrompue avant son terme", text)
        self.assertIn("qu'en partie", text)
        self.assertTrue(any("collecte interrompue" in w for w in r.warnings()))
        r, _ = self.build(ent, edges, {"report_date": "2026-12-10"}, lang="en")
        self.assertEqual(r.tr.missing, set())  # paragraphes des limites traduits

    def test_null_and_positive_titles(self):
        ent, edges = entries_of(build_demo())
        m = {"report_date": "2026-12-01", "versions": [{"version": "1.0", "date": "2026-12-01", "author": None,
                                                         "change": None}], "distribution": [{"name": None}]}
        _, parts = self.build(ent, edges, m)
        doc = parts["word/document.xml"].decode("utf-8")
        self.assertNotIn(">None<", doc)
        text = docx.text_of(doc)
        self.assertIn("1er décembre 2026", text)
        self.assertNotIn("Conformes : Droits d'impersonation", text)

    def test_cli_inputs(self):
        with tempfile.TemporaryDirectory() as d:
            demo = os.path.join(d, "demo")
            self.assertEqual(main(["--no-color", "demo", "--out", demo]), 0)
            out = os.path.join(d, "r.docx")
            self.assertEqual(main(["--no-color", "report", demo, "-o", out]), 0)  # dossier multi-projets
            self.assertEqual(main(["--no-color", "report", os.path.join(demo, "*"), "-o", out]), 0)  # out/*
            # collecte interrompue plus récente : la collecte complète est conservée
            src = os.path.join(demo, "gcpaudit-demo-shop-prod", "raw.json")
            with open(src, encoding="utf-8") as f:
                raw = json.load(f)
            raw["meta"]["collected_at"] = "2099-01-01T00:00:00Z"
            raw["meta"]["interrupted"] = True
            later = os.path.join(d, "raw_later.json")
            with open(later, "w", encoding="utf-8") as f:
                json.dump(raw, f)
            import contextlib
            import io
            err = io.StringIO()
            with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(main(["--no-color", "report", src, later, "-o", out]), 0)
            self.assertIn("une collecte complète est fournie", err.getvalue())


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

    def test_agree(self):
        """Marques de pluriel des constats accordées sur le nombre qui les précède dans le fragment."""
        from gcpaudit.i18n import agree
        for s, fr, want in (
                ("13 accès non prévu(s) à 6 compte(s)", True, "13 accès non prévus à 6 comptes"),
                ("1 principal(aux) peuvent obtenir 1 compte(s) de service privilégié(s)", True,
                 "1 principal peut obtenir 1 compte de service privilégié"),
                ("4 principal(aux) peuvent obtenir 2 compte(s)", True, "4 principaux peuvent obtenir 2 comptes"),
                ("0 clé(s)", True, "0 clé"), ("0 key(s)", False, "0 keys"),
                ("2/5 déclencheur(s) ; réseau(x)", True, "2/5 déclencheurs ; réseau(x)"),
                ("1/3 VM(s) sans OS Login", True, "1/3 VM sans OS Login"),
                ("europe-west1 instance(s)", True, "europe-west1 instance(s)"),
                ("v1.2 version(s), 2/x règle(s)", True, "v1.2 version(s), 2/x règle(s)"),
                ("3 sous-réseau(x)", True, "3 sous-réseaux"),
                ("3 external identity(ies), 1 public repository(ies)", False, "3 external identities, 1 public repository"),
                ("13 unexpected access(es)", False, "13 unexpected accesses"),
                ("Clé(s) : aucune", True, "Clé(s) : aucune")):
            self.assertEqual(agree(s, fr), want, s)

    def test_theme_texts(self):
        """Message clé et fonctionnement normal de chaque thème, dans chaque langue ; phrases propres à un contrôle
        ajoutées seulement quand il est en écart ; écart, situation attendue et mesure de chaque point de contrôle,
        rédigés en phrases impersonnelles (ni « nous » ni « vous »), sans forme « libellé : contenu »."""
        from gcpaudit import i18n_en, themes
        from gcpaudit.i18n import Tr
        self.assertEqual(set(themes.MESSAGES), set(themes.THEME_BY_ID))
        self.assertEqual(set(themes.NORMALS), set(themes.THEME_BY_ID))
        self.assertEqual(set(i18n_en.MESSAGES), set(themes.MESSAGES))
        for tid, (base, by) in themes.NORMALS.items():
            self.assertEqual(len(i18n_en.NORMALS[tid][1]), len(by), tid)
            for ids, _ in by:
                self.assertTrue(all(themes.THEME_OF[c] == tid for c in ids), (tid, ids))
        self.assertEqual(set(themes.PROSE), set(themes.THEME_OF))  # tous les points de contrôle d'un thème
        self.assertEqual(set(i18n_en.PROSE), set(themes.PROSE))
        person = {"fr": re.compile(r"\b(nous|vous|on|notre|nos|votre|vos)\b", re.I),
                  "en": re.compile(r"\b(we|you|our|your|us)\b", re.I)}
        for lang, prose, messages in (("fr", themes.PROSE, themes.MESSAGES), ("en", i18n_en.PROSE, i18n_en.MESSAGES)):
            for cid, texts in prose.items():
                gap, expected, action = texts
                self.assertTrue(expected.endswith("."), (lang, cid))
                self.assertFalse(gap.endswith(".") or action.endswith("."), (lang, cid))
                self.assertTrue(action[:1].islower(), (lang, cid))  # suite de « Il est recommandé de »
                for x in texts:
                    self.assertFalse(person[lang].search(x), (lang, cid, x))
                    self.assertNotIn("**", x)
                    self.assertNotIn(":", x.replace("://", ""), (lang, cid, x))
            for tid, m in messages.items():
                self.assertFalse(":" in m or "**" in m or person[lang].search(m), (lang, tid, m))
                # repris après « En premier lieu, » dans la synthèse managériale : premier mot en minuscule, sauf
                # sigle ou nom de produit (API, GKE, Cloud SQL)
                first = re.match(r"[^\W\d_]+", m).group(0)
                self.assertTrue(first in DETERMINERS or first.isupper() or first == "Cloud", (lang, tid, m))
        t = themes.THEME_BY_ID["PRIVESC"]
        for lang in ("fr", "en"):
            T = Tr(lang)
            self.assertEqual(len(T.normal(t, ["PE-001"])), 1)
            deploy = T.normal(t, ["PE-001", "PE-007"])
            self.assertEqual(len(deploy), 2)
            self.assertIn("Privileged Access Manager", deploy[1])
            self.assertTrue(T.message(t))
            self.assertEqual(T.prose("XX-001"), None)
            self.assertIn("pipeline", T.prose("PE-007")[1])
        T = Tr("fr")
        self.assertEqual(T.de("Il est recommandé de ", "attacher x"), "Il est recommandé d'attacher x")
        self.assertEqual(T.de("Il est recommandé de ", "**activer** x"), "Il est recommandé d'**activer** x")
        self.assertEqual(T.de("Il est recommandé de ", "retirer x"), "Il est recommandé de retirer x")
        self.assertEqual(T.number(3), "trois")
        self.assertEqual(T.number(12), "12")

    def test_vulnerability_layout(self):
        """Chaque vulnérabilité, en phrases liées : paragraphe d'ouverture (message du thème en gras, écarts les plus
        graves avec des exemples, risque), fonctionnement normal, détail par point de contrôle (écart en titre court,
        situation attendue puis « Or, » l'écart relevé et sa raison), sans commande (classeur annexe) ;
        recommandation impersonnelle : une mesure par point de contrôle, éléments à traiter en premier, sans
        paragraphe « À terme » qui les répéterait. Ni encadré ni forme « libellé : contenu ». Texte justifié."""
        ent, edges = entries_of(build_demo(), build_demo_dev())
        r, doc = write_report(ent, edges, {"report_date": "2026-12-10"})
        paras = paragraphs(doc)
        body = doc[doc.index("Vulnérabilités détaillées"):doc.index("Observations par domaine")]
        self.assertNotIn("Aptos Mono", body)
        self.assertNotIn("EFEBFC", body)  # plus d'encadré
        for v in r.vlns:
            i = paras.index("Observation", paras.index(next(p for p in paras if p.startswith(v["ref"] + " ["))))
            j = paras.index("Recommandation", i)
            k = paras.index("Synthèse de la vulnérabilité", j)
            obs, rec = paras[i + 1:j], paras[j + 1:k]
            self.assertTrue(obs[0].startswith(r.tr.message(v["theme"]) + " En particulier, "), obs[0])
            self.assertTrue(obs[1].startswith("En fonctionnement normal, "), obs[1])
            for label in ("À retenir", "Risque : ", "Fonctionnement attendu : ", "Attendu : ", "Vérification"):
                self.assertFalse([p for p in obs if p.startswith(label)], (v["ref"], label))
            self.assertIn("Constats détaillés", obs)
            self.assertEqual(len([p for p in obs if " Or, " in p]), len(v["checks"]), v["ref"])
            for g in v["checks"]:
                expected = r.tr.prose(g[0][1]["id"])[1]
                self.assertTrue([p for p in obs if p.startswith(expected + " Or, ")], (v["ref"], g[0][1]["id"]))
            self.assertFalse(re.search(r"\b(nous|vous)\b", " ".join(obs[:2] + rec)), v["ref"])
            if v["decision"] == "vln":
                self.assertTrue(rec[0].startswith(("Il est recommandé en priorité de ", "Il est recommandé en "
                                                   "priorité d'")), rec[0])
                self.assertFalse([p for p in rec if p.startswith("À terme")], v["ref"])
                self.assertEqual(len(rec), len(v["checks"]), v["ref"])
                if len(rec) > 1:
                    self.assertTrue(rec[-1].startswith("Enfin, "), rec[-1])
        v = r.vlns[0]
        self.assertEqual(v["theme"].id, "PRIVESC")
        i = paras.index("Recommandation", paras.index(next(p for p in paras if p.startswith(v["ref"] + " ["))))
        self.assertTrue([p for p in paras[i:i + 12] if ", en commençant par " in p])
        # un même élément n'est cité qu'une fois comme exemple, dans l'ouverture comme dans la recommandation
        rec = paras[i + 1:paras.index("Synthèse de la vulnérabilité", i)]
        firsts = [p.split(", en commençant par ", 1)[1] for p in rec if ", en commençant par " in p]
        items = [x for f in firsts for x in re.split(r", | et ", f.rstrip("."))]
        self.assertEqual(len(items), len(set(items)), items)
        # texte courant justifié (y compris avec un modèle dont le style Normal ne l'est pas)
        for p in re.findall(r"<w:p>.*?</w:p>", body, re.S):
            if "Il est recommandé en priorité" in p or "En fonctionnement normal" in p:
                self.assertIn('<w:jc w:val="both"/>', p)

    def test_theme_text_matches_failures(self):
        ent, edges = entries_of(build_demo())
        t = next(x for x in THEMES if x.id == "NETEXPO")
        self.assertEqual(t.title_for(["CE-008"]), t.title)  # une IP publique seule : pas de service exposé
        self.assertNotEqual(t.title_for(["CE-008", "NET-003"]), t.title)
        self.assertEqual(t.lead(1), "L'écart suivant a été relevé dans l'exposition réseau")
        r, doc = write_report(ent, edges)
        paras = paragraphs(doc)
        def cap(x):
            return x[:1].upper() + x[1:]
        for v in r.vlns:
            labels = v["theme"].gap_labels(v["failed"])
            self.assertEqual(len(labels), len(v["checks"]))
            others = [lab for c, lab in v["theme"].gaps if c not in v["failed"]]
            i = paras.index("Observation", paras.index(next(p for p in paras if p.startswith(v["ref"] + " ["))))
            section = paras[i + 1:paras.index("Recommandation", i)]
            # ouverture : message clé, écarts des points de contrôle les plus graves ; détail : un titre court par
            # écart, aucun pour un point de contrôle conforme
            lead = section[0]
            self.assertTrue(lead.startswith(r.tr.message(v["theme"])), lead)
            for g in v["checks"][:3]:
                self.assertIn(r.tr.prose(g[0][1]["id"])[0], lead, (v["ref"], g[0][1]["id"]))
            for g in v["checks"][3:]:
                self.assertNotIn(r.tr.prose(g[0][1]["id"])[0], lead, (v["ref"], g[0][1]["id"]))
            for lab in labels:
                self.assertIn(cap(lab), section, (v["ref"], lab))
            for lab in others:
                self.assertNotIn(cap(lab), section, (v["ref"], lab))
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
        self.assertEqual(vln.global_level([{"decision": "vln", "risk": {"score": 7.5, "rating": "high"}, "factors": []}],
                                          {}, 0.9), "Faible")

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
        """Tableau de constats : un même constat relevé dans plusieurs projets (même élément, même cause) n'y est écrit
        qu'une fois, avec la liste des projets ; constats affichés répartis entre les projets, production d'abord."""
        raws = [rename(build_demo() if i % 2 == 0 else build_demo_dev(), f"acme-{'prod' if i % 2 == 0 else 'dev'}-{i:02d}")
                for i in range(8)]
        ent, edges = entries_of(*raws)
        r = Report(ent, edges, {}, max_rows=10)
        v = next(x for x in r.vlns if x["theme"].id == "PRIVESC")
        group = next(g for g in v["checks"] if g[0][1]["id"] == "PE-001")
        prod = [p for p, _ in group if "-prod-" in p]
        dev = [x["meta"]["project"] for x in raws if "-dev-" in x["meta"]["project"]]
        cs = r.constats_of(group, v["hot"])
        # copies d'un même projet : les principaux communs (groupes, comptes d'un projet tiers) une ligne avec la
        # liste des projets ; les comptes propres à chaque projet, de même nom, une ligne aussi (repère PROJECT_ID)
        self.assertTrue(cs)
        rows = sum(len(x["evidence"]) for _, x in group)
        self.assertEqual(sum(c["rows"] for c in cs), rows)
        self.assertLess(len(cs), rows / 2)
        whos = {c["whos"][0][0]: c["projects"] for c in cs}
        self.assertEqual(whos["group:devs@example.com"], prod)
        self.assertEqual(whos["serviceAccount:terraform@demo-seed.iam.gserviceaccount.com"], prod)
        self.assertEqual([(c["projects"], c["whos"][0][0]) for c in cs if "app-backend@" in c["whos"][0][0]],
                         [(prod, "serviceAccount:app-backend@PROJECT_ID.iam.gserviceaccount.com")])
        shown, hidden, unseen = r.pick_constats(group, cs)
        self.assertEqual((len(shown), hidden, unseen), (min(10, len(cs)), max(0, len(cs) - 10), []))
        # répartition : un constat par projet (premier projet du constat) et par tour, production d'abord ; ordre
        # d'apparition conservé ; projets sans constat affiché signalés
        fake = [{"projects": [p]} for p in [dev[0]] * 5 + [prod[0]] * 5 + [dev[1], prod[1]]]
        g2 = [(p, {"evidence": [{}]}) for p in dev + prod]
        r.max_rows = 4
        shown, hidden, unseen = r.pick_constats(g2, fake)
        self.assertEqual([fake.index(c) if c is not fake[0] else 0 for c in shown], [0, 5, 10, 11])
        self.assertEqual((hidden, unseen), (8, dev[2:] + prod[2:]))
        r.max_rows = 2
        shown, hidden, unseen = r.pick_constats(g2, fake)
        self.assertEqual([c["projects"] for c in shown], [[prod[0]], [prod[1]]])
        self.assertEqual(unseen, dev + prod[2:])
        # annexe des points non évalués : au-delà de 3 projets, un décompte au lieu de la liste ; tous les projets
        # audités : « les N projets audités »
        self.assertEqual(r.projects_label(prod), "4 projets (dont 4 en production)")
        self.assertEqual(r.projects_label(prod + dev), "les 8 projets audités (dont 4 en production)")
        # rapport : colonne des projets ; repère PROJECT_ID expliqué sous chaque tableau qui l'emploie
        r, doc = write_report(ent, edges, max_rows=10)
        paras = paragraphs(doc)
        self.assertTrue([p for p in paras if "PROJECT_ID" in p])
        self.assertIn("PROJECT_ID et PROJECT_NUMBER désignent l'identifiant et le numéro de chaque projet de la ligne "
                      "(notation de la documentation Google Cloud), et un élément suivi de ses projets n'est relevé "
                      "que dans ceux-ci.", paras)
        self.assertIn(", ".join(prod), " ".join(paras))

    def test_project_findings_summarised(self):
        """Plus de deux constats différents d'un projet à l'autre : une ligne de synthèse, puis le tableau des
        constats (une cause par ligne, avec ses projets) ; ni tableau ni feuille « Constat par projet »."""
        from gcpaudit import export
        names = [f"acme-prod-{i:02d}" for i in range(3)]
        ent, edges = entries_of(*[rename(build_demo(), n) for n in names])
        for i, e in enumerate(ent):
            x = next(x for x in e["results"] if x["id"] == "PE-001")
            x["observed"] = f"{i + 1} principal(aux) avec au moins une technique d'élévation"
        r, doc = write_report(ent, edges, annex="audit-acme")
        paras = paragraphs(doc)
        v = next(x for x in r.vlns if x["theme"].id == "PRIVESC")
        g = next(g for g in v["checks"] if g[0][1]["id"] == "PE-001")
        n = len(r.table_of(v, g)[0])  # lignes du tableau (constats.for_word)
        gap = r.tr.prose("PE-001")[0]
        self.assertTrue([p for p in paras if p.endswith(f" Or, dans les 3 projets audités, {gap} ({n} constats distincts, "
                                                        "présentés dans le tableau ci-dessous).") or
                         f" Or, dans les 3 projets audités, {gap} ({n} constats distincts, présentés dans le tableau "
                         "ci-dessous). En effet, " in p])
        self.assertFalse([p for p in paras if "Constat par projet" in p])
        if v in export.annex_vlns(r):
            self.assertNotIn("Constat par projet", [s[0] for s in export.annex_sheets(r, v)])

    def test_full_project_lists(self):
        """Synthèse des vulnérabilités et périmètre de chaque vulnérabilité : tous les projets audités, « les N projets
        audités » ; sinon la liste complète, sans « … et N autres projets » ni décompte, un projet par ligne jusqu'à
        8."""
        names = [f"acme-{'prod' if i % 2 == 0 else 'dev'}-{i:02d}" for i in range(10)]
        raws = [rename(build_demo() if i % 2 == 0 else build_demo_dev(), n) for i, n in enumerate(names)]
        ent, edges = entries_of(*raws)
        r, doc = write_report(ent, edges)
        paras = paragraphs(doc)
        everywhere = [v for v in r.vlns if len(v["projects"]) == 10]
        self.assertTrue(everywhere)
        self.assertEqual(everywhere[0]["projects"], sorted(names))
        self.assertGreaterEqual(paras.count("les 10 projets audités"), 2 * len(everywhere))  # synthèse + périmètre
        self.assertFalse([p for p in paras if re.fullmatch(r"… et \d+ autres? projets?", p)])
        few = next(v for v in r.vlns if 1 < len(v["projects"]) <= 8)
        i = paras.index(f"{few['ref']} : {few['title']}")
        self.assertEqual(paras[i + 3:i + 3 + len(few["projects"])], few["projects"])  # un projet par ligne

    def test_multi_project_findings_condensed(self):
        raws = [rename(build_demo(), f"acme-prod-{i:02d}") for i in range(5)]
        ent, edges = entries_of(*raws)
        r, doc = write_report(ent, edges)
        paras = paragraphs(doc)
        # constats identiques dans les 5 projets : une seule ligne pour tous
        self.assertTrue(any(" Or, dans les 5 projets audités, " in p for p in paras))
        self.assertFalse(any("dans le projet acme-prod-00" in p for p in paras))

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
        for s in ("Executive summary", "Detailed vulnerabilities", "Non-vulnerability observations",
                  "Summary of observations", "Vulnerability mapping", "In normal operation, ", "In particular, ",
                  "As a priority, it is recommended to ", "Detailed findings",
                  "The overall security level is rated insufficient", "VLN01 [8.8 High]: Privilege escalation paths",
                  "security configuration review of the Google Cloud environment"):
            self.assertIn(s, text)
        for s in ("Synthèse", "Constat", "Recommandation", "Vérification", "écart", "Key takeaway", "Expected: ",
                  "Risk: "):
            self.assertNotIn(s, text)
        self.assertFalse(re.search(r"\b(we|you|our|your)\b", text, re.I))
        fr_words = re.compile(r"[éèêàçôûùîœ«»]|\b(les|des|une|avec|pour|sans|aucun|aucune|dans|liaison|règle|clé)\b")
        leftovers = [p for p in paragraphs(doc) if fr_words.search(p) and not p.startswith(("gcloud", "curl", "bq "))]
        self.assertEqual(leftovers, [])
        # la sortie française est inchangée par la couche de langue
        r2, doc2 = write_report(ent, edges, {"report_date": "2026-12-10"})
        self.assertIn("Synthèse managériale", doc2)


if __name__ == "__main__":
    unittest.main()


class CvssVersion233(unittest.TestCase):
    """report --cvss : version du score de base qui classe les vulnérabilités et du risque affiché."""

    def test_versions(self):
        ent, edges = entries_of(build_demo(), build_demo_dev())
        reps = {v: Report(ent, edges, {"report_date": "2026-12-10"}, cvss=v) for v in ("3.0", "3.1", "4.0")}
        for ver, prefix in (("3.0", "CVSS:3.0/"), ("3.1", "CVSS:3.1/"), ("4.0", "CVSS:4.0/")):
            scored = [v for v in reps[ver].vlns if v["risk"]["source"] == "cvss"]
            self.assertTrue(scored)
            self.assertTrue(all(v["risk"]["vector"].startswith(prefix) for v in scored), ver)
            for v in scored:  # base du classement = score de la version choisie du constat représentatif
                self.assertEqual(v["base"], v["risk"]["score"])
                self.assertEqual(v["risk"]["score"], vln.cvss_of(v["rep"], ver)["score"])
        # 3.0 : mêmes scores et même classement que 3.1, seul le préfixe du vecteur change
        self.assertEqual([(v["ref"], v["score"], v["risk"]["score"]) for v in reps["3.0"].vlns],
                         [(v["ref"], v["score"], v["risk"]["score"]) for v in reps["3.1"].vlns])
        # 4.0 : le classement suit les scores 4.0 (au moins un risque affiché diffère de 3.1 sur la démo)
        by31 = {v["theme"].id: v["risk"]["score"] for v in reps["3.1"].vlns}
        self.assertTrue(any(v["risk"]["score"] != by31.get(v["theme"].id) for v in reps["4.0"].vlns))
        # défaut inchangé
        self.assertEqual([v["risk"] for v in Report(ent, edges, {"report_date": "2026-12-10"}).vlns],
                         [v["risk"] for v in reps["3.1"].vlns])

    def test_document(self):
        ent, edges = entries_of(build_demo())
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "r.docx")
            for lang, label, absent in (("fr", "score de base CVSS 4.0 (CVSS-B)", "CVSS:3.1/"),
                                        ("en", "CVSS 4.0 (CVSS-B) base score", "CVSS:3.1/")):
                Report(ent, edges, {"report_date": "2026-12-10"}, lang=lang, cvss="4.0").write(p)
                doc = read_parts(p)["word/document.xml"].decode("utf-8")
                self.assertIn(label, doc)
                self.assertIn("CVSS:4.0/AV:", doc)
                self.assertNotIn(absent, doc)
            Report(ent, edges, {"report_date": "2026-12-10"}, cvss="3.0").write(p)
            doc = read_parts(p)["word/document.xml"].decode("utf-8")
            self.assertIn("score de base CVSS 3.0", doc)
            self.assertIn("CVSS:3.0/AV:", doc)
            self.assertNotIn("CVSS:3.1/", doc)

    def test_cli(self):
        import contextlib
        import io
        err = io.StringIO()
        with self.assertRaises(SystemExit) as cm, contextlib.redirect_stderr(err):
            main(["report", "x", "--cvss", "5"])
        self.assertEqual(cm.exception.code, 2)
        self.assertIn("--cvss", err.getvalue())
        from gcpaudit.cli import parser
        self.assertEqual(parser().parse_args(["report", "x"]).cvss, "3.1")
        self.assertEqual(parser().parse_args(["report", "x", "--cvss", "4.0"]).cvss, "4.0")


class Export(unittest.TestCase):
    """report --csv / --xlsx : une ligne par vulnérabilité, composantes CVSS de la version choisie (--cvss)."""

    @classmethod
    def setUpClass(cls):
        cls.ent, cls.edges = entries_of(build_demo(), build_demo_dev())

    def rep(self, **kw):
        return Report(self.ent, self.edges, {"report_date": "2026-12-10"}, **kw)

    @staticmethod
    def csv_rows(rep):
        from gcpaudit import export
        data = export.csv_bytes(rep)
        text = data.decode("utf-8")
        assert text.startswith("\ufeff") and text.endswith("\r\n"), text[:20]
        return [line for line in text[1:].split("\r\n")[:-1]]

    def test_csv_31_french(self):
        rep = self.rep()
        lines = self.csv_rows(rep)
        head = lines[0].split(";")
        self.assertEqual(len(head), 13 + 8 + 3 + 4)
        self.assertEqual(head[10:13], ["Score de base", "Ajustements CVSS", "Contexte CVSS"])
        self.assertEqual(head[13:24], ["AV : Vecteur d'attaque", "AC : Complexité d'attaque", "PR : Privilèges requis",
                                       "UI : Interaction utilisateur", "S : Portée", "C : Confidentialité",
                                       "I : Intégrité", "A : Disponibilité", "CR : Exigence de confidentialité",
                                       "IR : Exigence d'intégrité", "AR : Exigence de disponibilité"])
        self.assertEqual(len(lines), 1 + len(rep.vlns))
        first = lines[1].split(";")
        v = rep.vlns[0]
        self.assertEqual(first[:3], [v["ref"], v["title"], "Retenue"])
        self.assertEqual(first[8], f"{v['risk']['score']:.1f}".replace(".", ","))  # virgule décimale
        self.assertTrue(first[9].startswith("CVSS:3.1/"))
        metrics = dict(x.split(":") for x in first[9].split("/")[1:])
        self.assertEqual(first[13], {"N": "Réseau (N)", "A": "Adjacent (A)", "L": "Local (L)",
                                     "P": "Physique (P)"}[metrics["AV"]])
        self.assertEqual(first[17], {"U": "Inchangée (U)", "C": "Modifiée (C)"}[metrics["S"]])
        self.assertEqual(first[24], v["rep"]["id"])
        self.assertEqual(first[-1], v["priority"])  # « +++ » sans apostrophe : ne forme aucune formule
        # VLN à score environnemental (projet hors production) : score de base, raisons, valeurs modifiées et
        # exigences décomposées
        ent, edges = entries_of(build_demo_dev())
        rep = Report(ent, edges, {"report_date": "2026-12-10"})
        lines = self.csv_rows(rep)
        env = [(line.split(";"), v) for line, v in zip(lines[1:], rep.vlns) if v["risk"]["env"] and rep.shows_risk(v)]
        self.assertTrue(env)
        for cells, v in env:
            self.assertEqual(cells[6], "CVSS environnemental")
            self.assertEqual(cells[10], f"{v['risk']['base_score']:.1f}".replace(".", ","))
            self.assertTrue(cells[12])
            m = dict(x.split(":") for x in v["risk"]["vector"].split("/")[1:])
            for k, i in (("CR", 21), ("IR", 22), ("AR", 23)):
                self.assertEqual(cells[i], "Basse (L)" if m.get(k) == "L" else "")
            for k, i in zip(("AV", "AC", "PR", "UI", "S", "C", "I", "A"), range(13, 21)):
                if "M" + k in m:
                    self.assertTrue(cells[i].endswith(f"(M{k}:{m['M' + k]})"), cells[i])

    def test_csv_40_english(self):
        rep = self.rep(lang="en", cvss="4.0")
        from gcpaudit import export
        export.csv_bytes(rep)
        self.assertEqual(rep.tr.missing, set())
        lines = self.csv_rows(rep)
        head = lines[0].split(",")
        self.assertEqual(len(head), 13 + 11 + 3 + 4)
        self.assertIn("AT: Attack Requirements", head)
        self.assertIn("CR: Confidentiality Requirement", head)
        self.assertIn("SA: Subsequent System Availability", head)
        first = next(line for line in lines[1:] if "CVSS:4.0/" in line)
        self.assertRegex(first, r",[0-9]+\.[0-9],CVSS:4\.0/AV:")  # point décimal en anglais
        self.assertIn("Network (N)", first)

    def test_csv_30_vector(self):
        lines = self.csv_rows(self.rep(cvss="3.0"))
        scored = [line for line in lines[1:] if "CVSS:3" in line]
        self.assertTrue(scored)
        self.assertTrue(all("CVSS:3.0/AV:" in line and "CVSS:3.1/" not in line for line in scored))

    def test_informative_rows_without_cvss(self):
        rep = self.rep()
        from gcpaudit import export
        rows = export.rows(rep)
        for (cells, rating, prio), v in zip(rows, rep.vlns):
            if v["decision"] != "vln" and not v["capped"]:
                self.assertEqual((cells[2], cells[5], rating, prio), ("Informative", "Info", "info", ""))
                self.assertEqual(set(cells[6:25]), {""})  # ni score, ni vecteur, ni métriques, ni contrôle de référence
                self.assertTrue(cells[25])                # contrôles concernés

    def test_formula_guard_and_quoting(self):
        from gcpaudit.export import csv_cell
        self.assertEqual(csv_cell("=HYPERLINK(1)", ";", ","), "'=HYPERLINK(1)")
        self.assertEqual(csv_cell("@x", ";", ","), "'@x")
        self.assertEqual(csv_cell("-x", ";", ","), "'-x")
        self.assertEqual(csv_cell("+++", ";", ","), "+++")
        self.assertEqual(csv_cell('a;b "c"', ";", ","), '"a;b ""c"""')
        self.assertEqual(csv_cell("a,b", ";", ","), "a,b")
        self.assertEqual(csv_cell("a,b", ",", "."), '"a,b"')
        self.assertEqual(csv_cell(7.5, ";", ","), "7,5")
        self.assertEqual(csv_cell(12, ";", ","), "12")

    def test_xlsx(self):
        from gcpaudit import export
        rep = self.rep(cvss="4.0")
        parts, order = export.xlsx_parts(rep)
        self.assertEqual(order[0], "[Content_Types].xml")
        for n in order:
            xml.dom.minidom.parseString(parts[n])  # XML bien formé
        sheet = parts["xl/worksheets/sheet1.xml"].decode("utf-8")
        n = len(rep.vlns) + 1
        self.assertIn(f'<autoFilter ref="A1:AE{n}"/>', sheet)
        self.assertEqual(sheet.count("<row "), n)
        score = next(v["risk"]["score"] for v in rep.vlns if v["risk"]["score"] is not None)
        self.assertIn(f"<v>{score:.1f}</v>", sheet)
        wb = parts["xl/workbook.xml"].decode("utf-8")
        self.assertIn(f"'Vulnérabilités'!$A$1:$AE${n}", wb)
        with tempfile.TemporaryDirectory() as d:
            p1, p2 = os.path.join(d, "a.xlsx"), os.path.join(d, "b.xlsx")
            export.write_xlsx(rep, p1)
            export.write_xlsx(rep, p2)
            with open(p1, "rb") as f1, open(p2, "rb") as f2:
                self.assertEqual(f1.read(), f2.read())  # reproductible
            with zipfile.ZipFile(p1) as z:
                self.assertEqual(z.namelist(), order)

    def test_annexes(self):
        """Tableau de constats incomplet (--max-rows) : classeur annexe de la vulnérabilité, cité par une seule phrase
        après ses constats, qui compte ce que les tableaux ne reprennent pas ; une feuille par point de contrôle, une cause par ligne comme dans le rapport (projets en première
        colonne, éléments listés, valeurs complètes, « aussi dans »), puis celle de son détail."""
        from gcpaudit import constats, export
        ent, edges = entries_of(build_demo(), build_demo_dev())
        long = "x" * 300 + " fin"
        target = next(x for e in ent for x in e["results"] if x["status"] == "FAIL" and len(x["evidence"]) >= 4)
        k = next(iter(target["evidence"][-1]))
        target["evidence"][-1][k] = long
        rep = Report(ent, edges, {"report_date": "2026-12-10"}, max_rows=3, annex="audit-acme")
        paras = paragraphs(rep.build()["word/document.xml"].decode("utf-8"))

        def note_of(v):
            start = f"Le classeur annexe audit-acme-{v['ref']}.xlsx donne le détail complet de ces constats"
            notes = [p for p in paras if p.startswith(start)]
            self.assertEqual(len(notes), 1, v["ref"])
            return notes[0]
        vs = export.annex_vlns(rep)
        self.assertTrue(vs)
        self.assertEqual([v["ref"] for v in vs], [v["ref"] for v in rep.vlns if any(
            t[1] or any(x.get("details") or x.get("proof") for _, x in g) or rep.technical_cols(g)
            or any(len(c["members"]) > 1 for c in t[0])
            or any(rep.constat_cells(c, rep.by_row(t[0], len(v["projects"]) > 1))[1] for c in t[0])
            for g, t in zip(v["checks"], rep.tables(v)))])
        note = (" — une ligne par cause : chaque combinaison des éléments listés est vérifiée dans chaque projet de la "
                "ligne (un élément suivi de ses projets : dans chacun de ceux-ci).")
        marks = " PROJECT_ID, PROJECT_NUMBER : identifiant et numéro de chaque projet de la ligne."
        number = {p: n for n, p in rep.names.items()}
        crit = (" « prise en compte » : « non » pour une ligne listée pour le contexte (droit probablement attendu pour "
                "la fonction du compte, accordé sous condition IAM ou à vérifier), sans effet sur le risque.")
        seen_long = seen_details = seen_merged = seen_also = False
        for v in vs:
            self.assertEqual(rep.annex_file(v), f"audit-acme-{v['ref']}.xlsx")
            sheets = export.annex_sheets(rep, v)
            # dernière feuille : commandes de vérification de chaque point de contrôle, une ligne par commande
            proofs = [(g[0][1]["id"], x["proof"]) for g in v["checks"] for _, x in g if x.get("proof")]
            self.assertEqual(bool(proofs), sheets[-1][0] == "Vérification")
            if proofs:
                name, title, heads, data = sheets.pop()
                self.assertEqual(heads, ["point de contrôle", "titre", "projets", "commandes"])
                self.assertEqual({(r[0], r[3].replace("\n", " ; ")) for r in data}, set(proofs))
            expect = []  # (feuille, groupe, clé des lignes)
            for g in v["checks"]:
                if any(x["evidence"] for _, x in g):
                    expect.append((g[0][1]["id"], g, "evidence"))
                if any(x.get("details") for _, x in g):
                    expect.append((g[0][1]["id"] + " détail", g, "details"))
            self.assertEqual([s[0] for s in sheets], [e[0] for e in expect])
            for (name, title, heads, data), (_, g, key) in zip(sheets, expect):
                cid = g[0][1]["id"]
                cs = rep.constats_of(g, v["hot"], key)
                total = sum(len(x.get(key) or []) for _, x in g)
                self.assertEqual(len(data), len(cs))  # une ligne par cause
                self.assertEqual(sum(c["rows"] for c in cs), total)
                seen_merged = seen_merged or len(data) < total
                self.assertEqual(heads[0], "projets")
                self.assertEqual([lines_of(row[0]) for row in data], [c["projects"] for c in cs])
                self.assertNotIn("criticité", heads)  # le CVSS est celui de la vulnérabilité
                scored = "prise en compte" in heads
                end = note + (marks if any(map(constats.uses_placeholder, cs)) else "") + (crit if scored else "")
                self.assertTrue(title.startswith(f"{cid} : ") and title.endswith(end), title)
                seen_long = seen_long or any(long in text_of(cell) for row in data for cell in row)
                # chaque élément de chaque ligne de preuve, dans une ligne de son projet
                for p, x in g:
                    for ev in x.get(key) or []:
                        ev = {k: constats.named(constats.text(y), rep.names) for k, y in ev.items()}
                        who, what, _ = constats.roles_of(ev)
                        found = False
                        for row in data:
                            if p not in lines_of(row[0]):
                                continue
                            found = found or all(
                                any(it == x or it.startswith(x + " (")
                                    for it in lines_of(row[heads.index(rep.tr.column(col))])
                                    for x in (ev[col], constats.local(ev[col], p, number.get(p, ""))))
                                for col in (who, what) if col)
                        self.assertTrue(found, (cid, p, who, what))
                if "aussi dans" in heads:
                    seen_also = True
                    self.assertEqual(heads[-1], "aussi dans")
                    ids = [g2[0][1]["id"] for g2 in v["checks"]]
                    for row in data:
                        self.assertTrue(all(x in ids and x != cid for x in row[-1].split(", ") if x), row[-1])
                if key == "details":
                    seen_details = True
                    self.assertIn(" (liste détaillée)", title)
                    self.assertIn("la liste détaillée (", note_of(v))
            hidden = sum(t[1] for t in rep.tables(v))
            if hidden:
                self.assertIn("un autre constat" if hidden == 1 else f"{rep.tr.number(hidden)} autres constats",
                              note_of(v))
            parts, order = export.annex_parts(rep, v)
            self.assertEqual(order[:4], ["[Content_Types].xml", "_rels/.rels", "xl/workbook.xml",
                                         "xl/_rels/workbook.xml.rels"])
            self.assertEqual(order[-1], "xl/styles.xml")
            for n in order:
                xml.dom.minidom.parseString(parts[n])  # XML bien formé
            wb = parts["xl/workbook.xml"].decode("utf-8")
            for i, (name, _, heads, data) in enumerate(sheets, 1):
                sheet = parts[f"xl/worksheets/sheet{i}.xml"].decode("utf-8")
                last = export.col_letter(len(heads) - 1)
                self.assertIn(f'<autoFilter ref="A2:{last}{len(data) + 2}"/>', sheet)
                self.assertIn('<pane ySplit="2" topLeftCell="A3" activePane="bottomLeft" state="frozen"/>', sheet)
                self.assertEqual(sheet.count("<row "), len(data) + 2)
                self.assertIn(f'<definedName name="_xlnm._FilterDatabase" localSheetId="{i - 1}" hidden="1">'
                              f"'{name}'!$A$2:${last}${len(data) + 2}</definedName>", wb)
        self.assertTrue(seen_long)
        self.assertTrue(seen_details)  # CVE retenues de la démo (CE-020, AR-004)
        self.assertTrue(seen_merged)  # lignes de preuve réunies
        self.assertTrue(seen_also)  # même fait relevé par plusieurs points de contrôle (PE-001, IAM-007...)
        self.assertFalse([p for p in paras if "export détaillé" in p or "PROJECT_ID" in p])
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "a"))
            os.makedirs(os.path.join(d, "b"))
            wa = export.write_annexes(rep, os.path.join(d, "a"))
            wb_ = export.write_annexes(rep, os.path.join(d, "b"))
            self.assertEqual([v["ref"] for v, _ in wa], [v["ref"] for v in vs])
            for (_, pa), (_, pb) in zip(wa, wb_):
                self.assertEqual(os.path.basename(pa), os.path.basename(pb))
                with open(pa, "rb") as fa, open(pb, "rb") as fb:
                    self.assertEqual(fa.read(), fb.read())  # reproductible
        # tous les constats affichés : classeur des vulnérabilités ayant une commande de vérification, un détail ou
        # une liste ou un texte coupé dans le rapport, sans note « … et N autres constats »
        rep = Report(ent, edges, {"report_date": "2026-12-10"}, max_rows=1000)
        paras = paragraphs(rep.build()["word/document.xml"].decode("utf-8"))
        vs = export.annex_vlns(rep)
        self.assertEqual([v["ref"] for v in vs], [v["ref"] for v in rep.vlns if any(
            any(x.get("details") or x.get("proof") for _, x in g) or rep.truncated(g, v, len(v["projects"]) > 1)
            for g in v["checks"])])
        self.assertFalse([p for p in paras if "classeur annexe" in p and not p.startswith(
            ("Le classeur annexe ", "Les tableaux de ce rapport ne montrent que ",
             "Les constats sont regroupés par cause racine", METHOD))])
        # colonnes du classeur annexe seulement (rôles et permissions de PE-001...), comptes écrits court : une seule
        # phrase cite le classeur annexe de la vulnérabilité, aucune note sous chaque tableau
        self.assertEqual(len([p for p in paras if p.startswith(
            "Le classeur annexe rapport-audit-gcp-VLN01.xlsx donne le détail complet de ces constats")]), 1)
        self.assertFalse([p for p in paras if "donne en outre" in p])
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(len(export.write_annexes(rep, d)), len(vs))
        # sans détail (résultats d'avant la 2.8.0) ni commande de vérification, ni tableau incomplet (textes de moins
        # de 240 caractères), ni colonne du classeur annexe seulement, ni compte écrit court ou sans ses attributs, ni
        # lignes réunies : ni classeur ni note
        from gcpaudit import plain
        for e in ent:
            for x in e["results"]:
                x.pop("details", None)
                x.pop("proof", None)
                x["evidence"] = [{k: y[:200] if isinstance(y, str) else y for k, y in ev.items()
                                  if not plain.technical(x["id"], k) and k not in plain.ACCOUNT_ATTRS}
                                 for ev in x["evidence"]
                                 if not any(isinstance(y, str) and "gserviceaccount.com" in y for y in ev.values())]
                x["evidence"] = x["evidence"][:1]  # une ligne : rien à réunir
                (x.get("cvss") or {}).pop("rows", None)  # ni ligne de contexte (non comptée)
        rep = Report(ent, edges, {"report_date": "2026-12-10"}, max_rows=1000)
        paras = paragraphs(rep.build()["word/document.xml"].decode("utf-8"))
        self.assertEqual(export.annex_vlns(rep), [])
        self.assertFalse([p for p in paras if "classeur annexe" in p and not p.startswith(
            (METHOD, "Les constats sont regroupés par cause racine"))])
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(export.write_annexes(rep, d), [])
            self.assertEqual(os.listdir(d), [])

    def test_annex_prefix(self):
        self.assertEqual(annex_prefix("rapport-audit-gcp.docx"), "rapport-audit-gcp")
        self.assertEqual(annex_prefix(os.path.join("out", "Audit ACME v1.0.DOCX")), "Audit ACME v1.0")
        self.assertEqual(annex_prefix("rapport"), "rapport")
        self.assertEqual(annex_prefix("rapport.doc"), "rapport.doc")
        self.assertEqual(annex_prefix(".docx"), "")
        self.assertEqual(Report(self.ent, self.edges, {}, annex="").annex, "rapport-audit-gcp")

    def test_col_letter(self):
        from gcpaudit.export import col_letter
        self.assertEqual([col_letter(i) for i in (0, 24, 25, 26, 27, 51, 52, 701, 702)],
                         ["A", "Y", "Z", "AA", "AB", "AZ", "BA", "ZZ", "AAA"])

    def test_cli(self):
        with tempfile.TemporaryDirectory() as d:
            demo = os.path.join(d, "demo")
            self.assertEqual(main(["--no-color", "demo", "--out", demo]), 0)
            c, x = os.path.join(d, "v.csv"), os.path.join(d, "v.xlsx")
            rc = main(["--no-color", "report", os.path.join(demo, "gcpaudit-*"), "-o", os.path.join(d, "r.docx"),
                       "--csv", c, "--xlsx", x, "--cvss", "4.0", "--lang", "en"])
            self.assertEqual(rc, 0)
            with open(c, encoding="utf-8-sig") as f:
                self.assertTrue(f.readline().startswith("Ref.,Vulnerability,Status,Scope,"))
            with zipfile.ZipFile(x) as z:
                self.assertIn("xl/worksheets/sheet1.xml", z.namelist())
            # classeurs annexes à côté du rapport, nommés d'après lui
            annexes = sorted(f for f in os.listdir(d) if f.endswith(".xlsx") and f != "v.xlsx")
            self.assertTrue(annexes)
            self.assertTrue(all(re.fullmatch(r"r-VLN\d\d\.xlsx", f) for f in annexes), annexes)
            for f in annexes:
                with zipfile.ZipFile(os.path.join(d, f)) as z:
                    self.assertIn("xl/worksheets/sheet1.xml", z.namelist())
            # même rapport régénéré, un classeur d'un rapport précédent du même nom resté à côté (numérotation des
            # vulnérabilités changée) : signalé, jamais supprimé
            import contextlib
            import io
            err, out = io.StringIO(), io.StringIO()
            with contextlib.redirect_stderr(err), contextlib.redirect_stdout(out):
                with open(os.path.join(d, "r-VLN99.xlsx"), "wb") as f:
                    f.write(b"")
                rc = main(["--no-color", "report", os.path.join(demo, "gcpaudit-*"), "-o", os.path.join(d, "r.docx"),
                           "--max-rows", "500"])
            self.assertEqual(rc, 0)
            written = [os.path.basename(line.split(" : ", 1)[1].strip()) for line in out.getvalue().splitlines()
                       if line.startswith("[+] Classeur annexe ")]
            self.assertTrue(written)
            stale = [f for f in annexes + ["r-VLN99.xlsx"] if f not in written]
            self.assertIn("r-VLN99.xlsx", stale)
            self.assertTrue(os.path.exists(os.path.join(d, "r-VLN99.xlsx")))
            self.assertIn("[!] classeur(s) annexe(s) d'un rapport précédent du même nom, non cité(s) par ce rapport : "
                          + ", ".join(stale) + " (à ne pas remettre avec le rapport)", err.getvalue())
            self.assertTrue(all(os.path.exists(os.path.join(d, f)) for f in annexes))
