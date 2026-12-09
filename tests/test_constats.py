"""Constats : lignes de preuve regroupées, une cause par ligne, sans perte (constats.py)."""
import unittest

from gcpaudit import constats
from gcpaudit.demo import build_demo, build_demo_dev
from gcpaudit.i18n import Tr
from gcpaudit.lateral import lateral
from gcpaudit.model import run_checks
from gcpaudit.report_word import Report


def res(cid, *rows):
    return {"id": cid, "evidence": [dict(r) for r in rows]}


def pe1(principal, roles="roles/editor", scope="projet"):
    return {"principal": principal, "portée": scope, "rôles": roles, "techniques": "t", "conditions": "—",
            "atteint": "VM"}


def i7(member, scope="projet", role="roles/iam.serviceAccountUser"):
    return {"membre": member, "rôle": role, "portée": scope, "condition": "", "rôles élevés": "roles/editor",
            "SA privilégiés atteignables": "sa"}


class Grouping(unittest.TestCase):
    def test_relative_identifiers(self):
        s = ("app@acme-prod.iam.gserviceaccount.com, 123-compute@developer.gserviceaccount.com, acme-prod-logs, "
             "41234, projects/acme-prod/roles/x, xacme-prod")
        rel = constats.relative(s, "acme-prod", "123")
        self.assertEqual(rel, "app@PROJECT_ID.iam.gserviceaccount.com, PROJECT_NUMBER-compute@developer."
                              "gserviceaccount.com, acme-prod-logs, 41234, projects/PROJECT_ID/roles/x, xacme-prod")
        self.assertEqual(constats.absolute(rel, "acme-prod", "123"), s)
        self.assertEqual(constats.relative(s, "", ""), s)
        self.assertEqual(constats.swap("xab ab", "ab", "Z", constats.ID_CHARS), "xab Z")

    def test_one_cause_per_row(self):
        """Lignes qui ne diffèrent que par le principal : un constat, les principaux listés."""
        cs = constats.of_check([("p1", res("PE-001", pe1("user:a"), pe1("user:b"), pe1("user:c", roles="roles/owner")))])
        self.assertEqual([c["values"] for c in cs], [["user:a", "user:b"], ["user:c"]])
        self.assertEqual(cs[0]["cause"], [("portée", "projet"), ("rôles", "roles/editor"), ("techniques", "t"),
                                          ("conditions", "—"), ("atteint", "VM")])
        self.assertEqual(cs[0]["cols"], ["principal", "portée", "rôles", "techniques", "conditions", "atteint"])
        self.assertEqual((cs[0]["id"], cs[0]["item"], cs[0]["rows"], cs[0]["projects"], cs[0]["tokens"]),
                         ("PE-001", "principal", 2, ["p1"], False))

    def test_same_finding_in_several_projects(self):
        """Même constat dans plusieurs projets (comptes propres à chaque projet compris) : une ligne, les projets
        listés ; un constat d'un seul projet garde ses valeurs exactes."""
        g = [("acme-a", res("PE-001", pe1("serviceAccount:app@acme-a.iam.gserviceaccount.com"),
                            pe1("serviceAccount:1-compute@developer.gserviceaccount.com"))),
             ("acme-b", res("PE-001", pe1("serviceAccount:app@acme-b.iam.gserviceaccount.com"),
                            pe1("serviceAccount:2-compute@developer.gserviceaccount.com"))),
             ("acme-c", res("PE-001", pe1("serviceAccount:app@acme-c.iam.gserviceaccount.com")))]
        cs = constats.of_check(g, numbers={"acme-a": "1", "acme-b": "2", "acme-c": "3"})
        self.assertEqual([c["projects"] for c in cs], [["acme-a", "acme-b"], ["acme-c"]])
        self.assertEqual(cs[0]["values"], ["serviceAccount:app@PROJECT_ID.iam.gserviceaccount.com",
                                           "serviceAccount:PROJECT_NUMBER-compute@developer.gserviceaccount.com"])
        self.assertEqual((cs[0]["rows"], cs[0]["tokens"]), (4, True))
        self.assertEqual((cs[1]["values"], cs[1]["tokens"]), (["serviceAccount:app@acme-c.iam.gserviceaccount.com"],
                                                              False))

    def test_projects_share_every_item(self):
        """Projets réunis seulement s'ils ont exactement les mêmes éléments : chaque élément listé est concerné dans
        chaque projet listé."""
        cs = constats.of_check([("a", res("PE-001", pe1("user:x"), pe1("user:y"))), ("b", res("PE-001", pe1("user:x"))),
                                ("c", res("PE-001", pe1("user:y"), pe1("user:x")))])
        self.assertEqual([(c["projects"], c["values"]) for c in cs],
                         [(["a", "c"], ["user:x", "user:y"]), (["b"], ["user:x"])])

    def test_attributes_next_to_the_item(self):
        """Zone, IP publique... : notées à côté de l'élément, hors de la cause ; valeur vide ou négative omise."""
        def vm(name, ip):
            return {"instance": name, "zone": "europe-west1-b", "compte de service": "sa@x", "privilège": "roles/editor",
                    "IP publique": ip, "nœud GKE": "non"}
        cs = constats.of_check([("p", res("PE-003", vm("web-1", "34.1.1.1"), vm("db-1", "—")))])
        self.assertEqual(len(cs), 1)
        self.assertEqual(cs[0]["cause"], [("compte de service", "sa@x"), ("privilège", "roles/editor")])
        self.assertEqual(cs[0]["cols"], ["instance", "compte de service", "privilège"])
        self.assertEqual([constats.label(Tr("fr"), it) for it in cs[0]["items"]],
                         ["web-1 (europe-west1-b ; IP publique : 34.1.1.1)", "db-1 (europe-west1-b)"])
        self.assertEqual(constats.label(Tr("en"), cs[0]["items"][0]), "web-1 (europe-west1-b; public IP: 34.1.1.1)")

    def test_rows_without_item(self):
        """Ligne sans colonne d'élément : la ligne entière est la cause ; lignes identiques réunies."""
        def row(v):
            return {"contrainte": "constraints/x", "valeur": v}
        cs = constats.of_check([("a", res("GOV-002", row("non définie"), row("non définie"))),
                                ("b", res("GOV-002", row("non définie"))), ("c", res("GOV-002", row("autre")))])
        self.assertEqual([(c["projects"], c["rows"], c["item"], c["items"], c["cols"]) for c in cs],
                         [(["a", "b"], 3, None, [], ["contrainte", "valeur"]),
                          (["c"], 1, None, [], ["contrainte", "valeur"])])

    def test_hot_rows_first(self):
        cs = constats.of_check([("p", res("PE-001", pe1("user:a"), pe1("user:b", roles="roles/owner")))],
                               hot={"b"})  # noms normalisés (vln.res_names)
        self.assertEqual([(c["values"], c["hot"]) for c in cs], [(["user:b"], True), (["user:a"], False)])

    def test_merged_across_checks(self):
        """Feuille « Constats » : constats de contrôles différents sur les mêmes éléments, dans les mêmes projets et
        au même endroit réunis, avec les attributs relevés par chacun ; un contrôle au plus une fois par ligne."""
        pe = constats.of_check([("a", res("PE-001", pe1("group:g"), pe1("user:u", scope="dossier 1")))])
        iam = constats.of_check([("a", res("IAM-007", i7("group:g"), i7("group:g", role="roles/iam.serviceAccountTokenCreator"))),
                                 ("b", res("IAM-007", i7("user:u", scope="dossier 1")))])
        lines = constats.merged([pe, iam])
        self.assertEqual([[(c["id"], c["projects"], c["values"]) for c in line] for line in lines],
                         [[("PE-001", ["a"], ["group:g"]), ("IAM-007", ["a"], ["group:g"])],
                          [("PE-001", ["a"], ["user:u"])],
                          [("IAM-007", ["a"], ["group:g"])],
                          [("IAM-007", ["b"], ["user:u"])]])
        self.assertEqual(constats.line_items(lines[0]), [("group:g", (("rôles élevés", "roles/editor"),))])
        # PE-002 et PE-007 (accès par la politique du compte) : même compte de service visé
        pe2 = constats.of_check([("a", res("PE-002", {"principal": "group:g", "rôle": "roles/iam.serviceAccountTokenCreator",
                                                       "capacité": "c", "exploitation": "e",
                                                       "SA cible": "deploy@x.iam.gserviceaccount.com",
                                                       "privilège du SA": "roles/owner", "rôles élevés": "—"}))])
        pe7 = constats.of_check([("a", res("PE-007", {"compte": "deploy@x.iam.gserviceaccount.com", "profil": "p",
                                                       "principal": "group:g",
                                                       "voie d'accès": "politique du compte : roles/iam.serviceAccountTokenCreator",
                                                       "exploitation": "e", "écart": "non prévu"},
                                                      {"compte": "deploy@x.iam.gserviceaccount.com", "profil": "p",
                                                       "principal": "group:g", "voie d'accès": "projet : roles/editor",
                                                       "exploitation": "e", "écart": "non prévu"}))])
        self.assertEqual([[c["id"] for c in line] for line in constats.merged([pe2, pe7])],
                         [["PE-002", "PE-007"], ["PE-007"]])

    def test_lossless_on_demo(self):
        """Chaque ligne de preuve de la démonstration se retrouve dans un constat : même projet, mêmes valeurs."""
        entries = []
        for raw in (build_demo(), build_demo_dev()):
            ctx, results, cov = run_checks(raw)
            entries.append({"ctx": ctx, "results": results, "coverage": cov})
        rep = Report(entries, lateral([e["ctx"] for e in entries]), {})
        seen = 0
        for v in rep.vlns:
            for g in v["checks"]:
                cid = g[0][1]["id"]
                cs = rep.constats_of(g, v["hot"])
                self.assertEqual(sum(c["rows"] for c in cs), sum(len(r["evidence"]) for _, r in g))
                orig, rebuilt = set(), set()
                for p, r in g:
                    for row in r["evidence"]:
                        item = constats.item_key(cid, row)
                        orig.add((p, frozenset((k, constats.text(x)) for k, x in row.items()
                                               if not (item and k in constats.attr_keys(cid)
                                                       and constats.text(x).strip() in constats.BLANK))))
                for c in cs:
                    for p in c["projects"]:
                        n = rep.numbers[p]
                        base = {k: constats.absolute(x, p, n) for k, x in c["cause"]}
                        if not c["item"]:
                            rebuilt.add((p, frozenset(base.items())))
                        for name, extras in c["items"]:
                            row = base | {c["item"]: constats.absolute(name, p, n)}
                            row |= {k: constats.absolute(x, p, n) for k, x in extras}
                            rebuilt.add((p, frozenset(row.items())))
                self.assertEqual(rebuilt, orig, cid)
                seen += len(cs) < sum(len(r["evidence"]) for _, r in g)
        self.assertGreater(seen, 3)  # des lignes réunies


if __name__ == "__main__":
    unittest.main()
