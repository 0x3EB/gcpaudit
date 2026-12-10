"""Lecture client (gcpaudit.plain) : listes un élément par ligne, valeurs codées et en-têtes en clair, colonnes
techniques réservées au classeur annexe ; traduction ligne à ligne ; attributs d'un compte à côté de lui
(constats)."""
from __future__ import annotations

import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import cases_profiles as cp  # noqa: E402
from gcpaudit import constats, docx, plain  # noqa: E402
from gcpaudit.i18n import Tr  # noqa: E402
from gcpaudit.lateral import lateral  # noqa: E402
from gcpaudit.model import run_checks  # noqa: E402
from gcpaudit.report_word import Report  # noqa: E402


class Plain(unittest.TestCase):
    def test_lines(self):
        """Une liste, un élément par ligne (séparateur de la colonne, hors parenthèses) ; lignes conservées."""
        self.assertEqual(plain.lines("IAM-007", "SA privilégiés atteignables", "a@x, b@y"), ["a@x", "b@y"])
        self.assertEqual(plain.lines("PE-001", "rôles", "roles/a (x, y), roles/b"), ["roles/a (x, y)", "roles/b"])
        self.assertEqual(plain.lines("PE-001", "constat", "l1\nl2"), ["l1", "l2"])
        self.assertEqual(plain.lines("PE-007", "voie d'accès", "a | b"), ["a", "b"])
        # séparateur propre à un point de contrôle
        self.assertEqual(plain.lines("IAM-015", "détail", "a, b"), ["a", "b"])
        self.assertEqual(plain.lines("GOV-002", "détail", "a, b"), ["a, b"])
        self.assertEqual(plain.lines("X", "inconnue", ""), [""])

    def test_values_and_headers(self):
        """Valeurs codées en clair (configuration : « clair (CODE) » ; état : clair seul) ; en-têtes techniques en
        clair ; autres valeurs et colonnes inchangées."""
        self.assertEqual(plain.lines("CE-001", "état", "RUNNING"), ["en marche"])
        self.assertEqual(plain.text("état", "RUNNING"), "en marche")
        self.assertEqual(plain.text("état", "autre"), "autre")
        self.assertEqual(plain.text("sslMode", "ENCRYPTED_ONLY"), "connexions chiffrées uniquement (ENCRYPTED_ONLY)")
        self.assertEqual(plain.header("sslMode"), "chiffrement des connexions (sslMode)")
        self.assertEqual(plain.header("principal"), "principal")
        self.assertTrue(plain.technical("PE-001", "permissions"))
        self.assertFalse(plain.technical("PE-002", "permissions"))
        self.assertFalse(plain.technical("PE-001", "constat"))

    def test_translation(self):
        """Traduction ligne à ligne ; en-têtes en clair dans les deux langues."""
        fr, en = Tr("fr"), Tr("en")
        self.assertEqual(en.value("non\noui"), "no\nyes")
        self.assertEqual(en.value("Peut lire la valeur des secrets (Secret Manager)\nprojet : roles/x → hors profil"),
                         "Can read the value of secrets (Secret Manager)\nproject: roles/x → outside the profile")
        self.assertEqual(fr.column("sslMode"), "chiffrement des connexions (sslMode)")
        self.assertEqual(en.column("sslMode"), "connection encryption (sslMode)")
        self.assertEqual(en.column("fonction du compte"), "account function")
        # formes génériques : toute valeur de la famille
        self.assertEqual(en.value("default-pool sans auto-repair"), "default-pool without auto-repair")
        self.assertEqual(en.value("verrouillé, 400 j"), "locked, 400 days")
        self.assertEqual(en.value("appliquée (24h)"), "enforced (24h)")


class AccountAttributes(unittest.TestCase):
    def test_sides(self):
        """Fonction d'un compte : à côté de lui quand il est l'élément qui ou quoi de la ligne ; sinon (déclencheur,
        instance) dans la cause, juste après lui ; compte visé (PE-002) : écrite « fonction du compte »."""
        pe2 = {"principal": "group:g", "rôle": "r", "SA cible": "sa@x", "fonction du compte cible": "Terraform de projet",
               "privilège du SA": "roles/owner", "verdict": "non prévu"}
        who, what, attrs = constats.roles_of(pe2, "PE-002")
        self.assertEqual((who, what, attrs), ("principal", "SA cible", {"fonction du compte cible": "what",
                                                                        "privilège du SA": "what"}))
        cb = {"déclencheur": "t", "compte de service": "sa@x", "fonction du compte": "f", "privilège": "p"}
        self.assertEqual(constats.roles_of(cb, "CB-002"), (None, "déclencheur", {}))
        pe7 = {"compte": "sa@x", "fonction du compte": "f", "principal": "group:g", "voie d'accès": "v"}
        self.assertEqual(constats.roles_of(pe7, "PE-007")[2], {"fonction du compte": "what"})
        self.assertEqual(constats.roles_of(pe7, "PE-001")[2], {"fonction du compte": "who"})
        T = Tr("fr")
        self.assertEqual(constats.label(T, ("sa@x", [("fonction du compte cible", "Terraform de projet")])),
                         "sa@x (fonction du compte : Terraform de projet)")
        cs = constats.of_check([("p", {"id": "CB-002", "evidence": [cb]})])
        self.assertIn(("fonction du compte", "f"), cs[0]["cause"])


class WordColumns(unittest.TestCase):
    def test_technical_columns_in_annex_only(self):
        """Rapport Word : colonnes du classeur annexe seulement (PE-001 « attendu pour sa fonction », « accordé par »,
        « rôles », « permissions ») absentes du tableau, citées par la note qui renvoie au classeur annexe, où elles
        figurent."""
        from gcpaudit import export
        ctx, res, cov = run_checks(cp.build())
        rep = Report([{"ctx": ctx, "results": res, "coverage": cov}], lateral([ctx]), {"report_date": "2026-12-10"},
                     annex="audit")
        doc = rep.build()["word/document.xml"].decode("utf-8")
        heads = []
        for t in re.findall(r"<w:tbl>.*?</w:tbl>", doc, re.S):
            tr = re.search(r"<w:tr[ >].*?</w:tr>", t, re.S).group(0)
            heads.append([docx.unesc(re.sub(r"<[^>]+>", "", c)) for c in re.findall(r"<w:tc>.*?</w:tc>", tr, re.S)])
        pe1 = [h for h in heads if "pire cas" in h]
        self.assertEqual(pe1, [["criticité", "principal", "pire cas", "constat"]])
        paras = [docx.unesc(re.sub(r"<[^>]+>", "", p)) for p in re.findall(r"<w:p[ >].*?</w:p>", doc, re.S)]
        self.assertIn("Détail dans le classeur annexe audit-VLN01.xlsx (feuille PE-001)\xa0: adresse exacte, fonction "
                      "et droits des comptes, «\xa0attendu pour sa fonction\xa0», «\xa0accordé par\xa0», «\xa0rôles\xa0», "
                      "«\xa0permissions\xa0».", paras)
        v = next(v for v in export.annex_vlns(rep) if any(g[0][1]["id"] == "PE-001" for g in v["checks"]))
        sheet = next(s for s in export.annex_sheets(rep, v) if s[0] == "PE-001")
        self.assertEqual(sheet[2], ["projets", "criticité", "principal", "pire cas", "constat",
                                    "attendu pour sa fonction", "accordé par", "rôles", "permissions", "aussi dans"])


if __name__ == "__main__":
    unittest.main()
