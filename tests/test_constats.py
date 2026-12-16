"""Constats : lignes de preuve regroupées en blocs exacts « qui × quoi × où », une cause par ligne, sans perte
(constats.py)."""
import unittest

from gcpaudit import constats, vln
from gcpaudit.demo import build_demo, build_demo_dev
from gcpaudit.i18n import Tr
from gcpaudit.lateral import lateral
from gcpaudit.model import run_checks
from gcpaudit.report_word import Report


def res(cid, *rows):
    return {"id": cid, "evidence": [dict(r) for r in rows]}


def pe1(principal, roles="roles/editor", scope="projet"):
    return {"principal": principal, "pire cas": "VM", "constat": "Peut prendre la main sur les VM",
            "attendu pour sa fonction": "—", "accordé par": f"{scope} : {roles}", "rôles": roles,
            "permissions": "prendre la main sur les VM : compute.instances.setMetadata"}


def pe2(principal, sa, priv="roles/owner", high="—"):
    return {"principal": principal, "rôle": "roles/iam.serviceAccountTokenCreator", "capacité": "c",
            "exploitation": "e", "SA cible": sa, "privilège du SA": priv, "rôles élevés": high}


def i7(member, scope="projet", role="roles/iam.serviceAccountUser"):
    return {"membre": member, "rôle": role, "portée": scope, "condition": "", "rôles élevés": "roles/editor",
            "SA privilégiés atteignables": "sa"}


def names(items):
    return [n for n, _ in items]


class Blocks(unittest.TestCase):
    def test_one_cause_per_row(self):
        """Lignes qui ne diffèrent que par le principal : une ligne, les principaux listés."""
        cs = constats.of_check([("p1", res("PE-001", pe1("user:a"), pe1("user:b"), pe1("user:c", roles="roles/owner")))])
        self.assertEqual([names(c["whos"]) for c in cs], [["user:a", "user:b"], ["user:c"]])
        self.assertEqual(cs[0]["cause"], [("pire cas", "VM"), ("constat", "Peut prendre la main sur les VM"),
                                          ("attendu pour sa fonction", "—"), ("accordé par", "projet : roles/editor"),
                                          ("rôles", "roles/editor"),
                                          ("permissions", "prendre la main sur les VM : compute.instances.setMetadata")])
        self.assertEqual(cs[0]["cols"], ["principal", "pire cas", "constat", "attendu pour sa fonction", "accordé par",
                                         "rôles", "permissions"])
        self.assertEqual((cs[0]["id"], cs[0]["who"], cs[0]["what"], cs[0]["rows"], cs[0]["projects"], cs[0]["whats"]),
                         ("PE-001", "principal", None, 2, ["p1"], []))

    def test_same_finding_in_several_projects(self):
        """Même principal, même droit au même endroit (hérité d'un dossier) relevé dans plusieurs projets : une ligne,
        les projets listés ; le compte propre à chaque projet, de même nom, écrit une fois avec le repère PROJECT_ID
        et suivi de ses projets."""
        g = [("acme-a", res("PE-001", pe1("group:ops", scope="dossier 7"),
                            pe1("serviceAccount:app@acme-a.iam.gserviceaccount.com"))),
             ("acme-b", res("PE-001", pe1("group:ops", scope="dossier 7"),
                            pe1("serviceAccount:app@acme-b.iam.gserviceaccount.com"))),
             ("acme-c", res("PE-001", pe1("group:ops", scope="dossier 7")))]
        cs = constats.of_check(g)
        self.assertEqual([(c["projects"], c["whos"], c["rows"]) for c in cs],
                         [(["acme-a", "acme-b", "acme-c"], [("group:ops", ())], 3),
                          (["acme-a", "acme-b"], [("serviceAccount:app@PROJECT_ID.iam.gserviceaccount.com", ())], 2)])
        self.assertEqual([constats.uses_placeholder(c) for c in cs], [False, True])
        # compte d'un seul projet : écrit tel quel
        cs = constats.of_check(g[:1])
        self.assertEqual(names(cs[1]["whos"]), ["serviceAccount:app@acme-a.iam.gserviceaccount.com"])
        self.assertFalse(constats.uses_placeholder(cs[1]))

    def test_every_item_in_every_project(self):
        """Une ligne par cause : un élément relevé dans moins de projets que la ligne est suivi de ses projets ;
        chaque combinaison listée est vérifiée dans chacun des projets de son élément."""
        cs = constats.of_check([("a", res("PE-001", pe1("user:x"), pe1("user:y"))), ("b", res("PE-001", pe1("user:x"))),
                                ("c", res("PE-001", pe1("user:y"), pe1("user:x")))])
        self.assertEqual([(c["projects"], c["whos"]) for c in cs],
                         [(["a", "b", "c"], [("user:x", ()), ("user:y", (("projets", "a, c"),))])])
        self.assertEqual(constats.label(Tr("fr"), cs[0]["whos"][1]), "user:y (projets : a, c)")
        self.assertEqual(constats.label(Tr("en"), cs[0]["whos"][1]), "user:y (projects: a, c)")
        # qui et quoi : quoi réunis sous le même qui, chacun suivi de ses projets
        g = [("a", res("PE-002", pe2("group:g", "t1@x"), pe2("group:g", "t2@x"))), ("b", res("PE-002", pe2("group:g", "t1@x")))]
        self.assertEqual([(c["projects"], c["whos"], c["whats"]) for c in constats.of_check(g)],
                         [(["a", "b"], [("group:g", ())],
                           [("t1@x", (("privilège du SA", "a, b : roles/owner"),)),
                            ("t2@x", (("privilège du SA", "roles/owner"), ("projets", "a")))])])

    def test_project_placeholders(self):
        """Identifiants propres au projet de la ligne remplacés par leur repère (notation Google Cloud) ; autres
        projets, noms voisins et ressources inchangés."""
        loc = constats.local
        self.assertEqual(loc("projects/acme-a/roles/TfRole, roles/x", "acme-a", "123"), "projects/PROJECT_ID/roles/TfRole, roles/x")
        self.assertEqual(loc("sa@acme-a.iam.gserviceaccount.com", "acme-a"), "sa@PROJECT_ID.iam.gserviceaccount.com")
        self.assertEqual(loc("acme-a@appspot.gserviceaccount.com", "acme-a"), "PROJECT_ID@appspot.gserviceaccount.com")
        self.assertEqual(loc("acme-a.svc.id.goog[ns/ksa]", "acme-a"), "PROJECT_ID.svc.id.goog[ns/ksa]")
        self.assertEqual(loc("projet acme-a : roles/owner", "acme-a"), "projet PROJECT_ID : roles/owner")
        self.assertEqual(loc("acme-a", "acme-a"), "PROJECT_ID")
        self.assertEqual(loc("123-compute@developer.gserviceaccount.com, service-123@gcp-sa-x.iam.gserviceaccount.com",
                             "acme-a", "123"),
                         "PROJECT_NUMBER-compute@developer.gserviceaccount.com, "
                         "service-PROJECT_NUMBER@gcp-sa-x.iam.gserviceaccount.com")
        self.assertEqual(loc("123@cloudbuild.gserviceaccount.com ; projects/123", "acme-a", "123"),
                         "PROJECT_NUMBER@cloudbuild.gserviceaccount.com ; projects/PROJECT_NUMBER")
        for v in ("sa@acme-ab.iam.gserviceaccount.com", "projects/acme-a-2/roles/x", "acme-a-logs", "bucket acme-a",
                  "sa@x.iam.gserviceaccount.com", "1234-compute@developer.gserviceaccount.com", "service-1234@x",
                  "x123-compute@developer.gserviceaccount.com"):
            self.assertEqual(loc(v, "acme-a", "123"), v)

    def test_who_and_what(self):
        """Deux éléments (qui et quoi) : blocs complets, chaque qui relié à chaque quoi ; le découpage qui donne le
        moins de lignes (égalité : quoi réunis par ensemble de qui)."""
        g = [("p", res("PE-002", pe2("group:g", "a@x"), pe2("group:g", "b@x"), pe2("user:u", "a@x")))]
        cs = constats.of_check(g)
        self.assertEqual([(names(c["whos"]), names(c["whats"])) for c in cs],
                         [(["group:g", "user:u"], ["a@x"]), (["group:g"], ["b@x"])])
        self.assertEqual((cs[0]["who"], cs[0]["what"], cs[0]["rows"], cs[1]["rows"]), ("principal", "SA cible", 2, 1))
        self.assertEqual(cs[0]["cols"], ["principal", "rôle", "capacité", "exploitation", "SA cible"])
        # plusieurs comptes de déploiement usurpables par le même groupe : une ligne
        g = [("p", res("PE-002", *[pe2("group:g", f"sa-{i}@x") for i in range(12)]))]
        self.assertEqual([(names(c["whos"]), len(c["whats"])) for c in constats.of_check(g)], [(["group:g"], 12)])
        # qui réunis par ensemble de quoi quand c'est plus court : w1 -> t1, t3 ; w2 -> t2, t3 (éléments dans l'ordre
        # d'apparition dans le point de contrôle)
        g = [("p", res("PE-002", pe2("user:w1", "t1"), pe2("user:w1", "t3"), pe2("user:w2", "t2"),
                       pe2("user:w2", "t3")))]
        self.assertEqual([(names(c["whos"]), names(c["whats"])) for c in constats.of_check(g)],
                         [(["user:w1"], ["t1", "t3"]), (["user:w2"], ["t3", "t2"])])
        self.assertEqual(constats.bicliques([("w1", "t1"), ("w2", "t2"), ("w3", "t1"), ("w3", "t2")]),
                         [(["w1", "w3"], ["t1"]), (["w2", "w3"], ["t2"])])

    def test_attributes_next_to_the_item(self):
        """Zone, IP publique... : notées à côté de l'élément, hors de la cause ; valeur vide ou négative omise."""
        def vm(name, ip):
            return {"instance": name, "zone": "europe-west1-b", "compte de service": "sa@x", "privilège": "roles/editor",
                    "IP publique": ip, "nœud GKE": "non"}
        cs = constats.of_check([("p", res("PE-003", vm("web-1", "34.1.1.1"), vm("db-1", "—")))])
        self.assertEqual(len(cs), 1)
        self.assertEqual(cs[0]["cause"], [("compte de service", "sa@x"), ("privilège", "roles/editor")])
        self.assertEqual(cs[0]["cols"], ["instance", "compte de service", "privilège"])
        self.assertEqual([constats.label(Tr("fr"), it) for it in cs[0]["whats"]],
                         ["web-1 (europe-west1-b ; IP publique : 34.1.1.1)", "db-1 (europe-west1-b)"])
        self.assertEqual(constats.label(Tr("en"), cs[0]["whats"][0]), "web-1 (europe-west1-b; public IP: 34.1.1.1)")
        self.assertEqual(constats.cell(Tr("fr"), cs[0], "privilège"), ["roles/editor"])

    def test_attributes_per_project(self):
        """Attribut d'un élément relevé dans plusieurs projets : valeur seule si elle est partout la même, sinon
        précédée de ses projets ; privilège d'un compte de service écrit une fois par endroit."""
        g = [("a", res("PE-002", pe2("group:g", "deploy@x", priv="roles/editor | dossier 3 : roles/owner",
                                     high="roles/owner"))),
             ("b", res("PE-002", pe2("group:g", "deploy@x", priv="roles/editor | dossier 3 : roles/owner",
                                     high="roles/editor"))),
             ("c", res("PE-002", pe2("group:g", "deploy@x", priv="roles/viewer | projet a : roles/editor",
                                     high="roles/editor")))]
        cs = constats.of_check(g)
        self.assertEqual(len(cs), 1)
        self.assertEqual(cs[0]["projects"], ["a", "b", "c"])
        self.assertEqual(cs[0]["whos"], [("group:g", (("rôles élevés", "a : roles/owner ; b, c : roles/editor"),))])
        self.assertEqual(cs[0]["whats"], [("deploy@x", (("privilège du SA",
                                                         "a, b : roles/editor ; c : roles/viewer ; dossier 3 : roles/owner"),
                                                        ))])
        # valeur absente dans un projet : chaque valeur précédée de ses projets
        self.assertEqual(constats.attr_value({"a": "34.1.1.1", "b": "—"}, ["a", "b"]), "a : 34.1.1.1")
        self.assertEqual(constats.attr_value({"a": "x", "b": "x"}, ["b", "a"]), "x")
        self.assertIsNone(constats.attr_value({"a": "non"}, ["a"]))
        # chaîne d'accès (« via ... ») : valeur par projet
        self.assertIsNone(constats.priv_value({"a": "via x → y", "b": "roles/owner"}, ["a", "b"]))

    def test_attribute_of_the_pair_stays_in_the_cause(self):
        """Attribut dont la valeur varie pour un même élément dans un même projet (il dépend du couple qui × quoi) :
        laissé dans la cause pour tout le point de contrôle."""
        g = [("p", res("PE-002", pe2("group:g", "a@x", priv="roles/owner"), pe2("user:u", "a@x", priv="roles/editor")))]
        cs = constats.of_check(g)
        self.assertEqual([(names(c["whos"]), c["whats"], dict(c["cause"])["privilège du SA"]) for c in cs],
                         [(["group:g"], [("a@x", ())], "roles/owner"), (["user:u"], [("a@x", ())], "roles/editor")])
        self.assertIn("privilège du SA", cs[0]["cols"])

    def test_rows_without_item(self):
        """Ligne sans élément : la ligne entière est la cause ; lignes identiques réunies, projets listés."""
        def row(v):
            return {"contrainte": "constraints/x", "valeur": v}
        cs = constats.of_check([("a", res("GOV-002", row("non définie"), row("non définie"))),
                                ("b", res("GOV-002", row("non définie"))), ("c", res("GOV-002", row("autre")))])
        self.assertEqual([(c["projects"], c["rows"], c["who"], c["what"], c["whos"], c["whats"], c["cols"]) for c in cs],
                         [(["a", "b"], 3, None, None, [], [], ["contrainte", "valeur"]),
                          (["c"], 1, None, None, [], [], ["contrainte", "valeur"])])

    def test_hot_rows_first(self):
        cs = constats.of_check([("p", res("PE-001", pe1("user:a"), pe1("user:b", roles="roles/owner")))],
                               hot={"b"})  # noms normalisés (vln.res_names)
        self.assertEqual([(names(c["whos"]), c["hot"]) for c in cs], [(["user:b"], True), (["user:a"], False)])

    def test_details(self):
        """Lignes de détail regroupées de la même façon."""
        r = {"id": "CE-020", "evidence": [], "details": [{"instance": "web-1", "CVE": "CVE-1", "gravité": "critique"},
                                                         {"instance": "web-2", "CVE": "CVE-1", "gravité": "critique"}]}
        cs = constats.of_check([("p", r)], key="details")
        self.assertEqual([(names(c["whats"]), c["cause"]) for c in cs],
                         [(["web-1", "web-2"], [("CVE", "CVE-1"), ("gravité", "critique")])])

    def test_audited_project_named(self):
        """« projet <numéro> » d'un projet audité écrit avec son identifiant ; numéros voisins et autres projets
        inchangés."""
        names_ = {"123": "acme-prod"}
        self.assertEqual(constats.named("roles/x | projet 123 : roles/editor", names_),
                         "roles/x | projet acme-prod : roles/editor")
        self.assertEqual(constats.named("projet 1234, projet 123", names_), "projet 1234, projet acme-prod")
        self.assertEqual(constats.named("sousprojet 123 ; projet 99", names_), "sousprojet 123 ; projet 99")
        cs = constats.of_check([("acme-prod", res("PE-001", pe1("user:a", scope="projet 123")))], names=names_)
        self.assertEqual(dict(cs[0]["cause"])["accordé par"], "projet acme-prod : roles/editor")


class Lists(unittest.TestCase):
    def test_bullets(self):
        """Classeur annexe : une liste (deux éléments ou plus) a une puce par élément, écrite en entier (plus
        d'écriture compacte « début{a, b}fin »)."""
        xs = [f"serviceAccount:sa-prod-e{i:02d}-terraform@seed-1.iam.gserviceaccount.com" for i in range(25)]
        self.assertEqual(constats.bulleted(xs), ["• " + x for x in xs])
        self.assertEqual(constats.bulleted(["user:a"]), ["user:a"])
        self.assertEqual(constats.bulleted([]), [])


class AlsoIn(unittest.TestCase):
    def test_same_fact_in_other_checks(self):
        """« aussi dans » : autres points de contrôle de la vulnérabilité qui relèvent un même fait (même projet, même
        principal, même compte visé ou même portée)."""
        pe = constats.of_check([("a", res("PE-001", pe1("group:g"), pe1("user:u", scope="dossier 1")))])
        iam = constats.of_check([("a", res("IAM-007", i7("group:g"), i7("user:u", scope="dossier 2"))),
                                 ("b", res("IAM-007", i7("user:u", scope="dossier 1")))])
        pe2_ = constats.of_check([("a", res("PE-002", pe2("group:g", "deploy@x")))])
        pe7 = constats.of_check([("a", res("PE-007", {"compte": "deploy@x", "fonction du compte": "p",
                                                      "principal": "group:g",
                                                      "voie d'accès": "politique du compte", "exploitation": "e",
                                                      "écart": "non prévu"}))])
        out = constats.also_in([("PE-001", pe), ("PE-002", pe2_), ("PE-007", pe7), ("IAM-007", iam)])
        self.assertEqual(out, [[["IAM-007"], []], [["PE-007"]], [["PE-002"]], [["PE-001"], [], []]])

    def test_project_scope(self):
        """Portée « projet <p> » du projet de la ligne : même endroit que « projet » ; élément qui seul : le projet."""
        pe = constats.of_check([("acme", res("PE-001", pe1("user:u", scope="projet acme")))])
        kms = constats.of_check([("acme", res("KMS-003", {"membre": "user:u", "rôles": "a, b"}))])
        self.assertEqual(constats.also_in([("PE-001", pe), ("KMS-003", kms)]), [[["KMS-003"]], [["PE-001"]]])


class Repeated(unittest.TestCase):
    """Même compte, même droit au même endroit, même jugement, relevé par deux points de contrôle d'une
    vulnérabilité : le second ne le reprend pas dans le rapport Word, sauf s'il le juge plus grave."""
    TF = "sa-prod-acmeuk-terraform@seed.iam.gserviceaccount.com"

    @staticmethod
    def i6(sa, crit="5.0 (Moyenne)", role="roles/orgpolicy.policyAdmin", scope="organisation 111",
           verdict="portée excessive"):
        return {"criticité": crit, "compte de service": sa, "rôle": role, "portée": scope, "verdict": verdict}

    @staticmethod
    def p6(sa, crit="5.0 (Moyenne)", right="roles/orgpolicy.policyAdmin", scope="organisation 111",
           gap="portée excessive"):
        return {"criticité": crit, "compte": sa, "droit": right, "portée": scope, "écart": gap, "motif": "m"}

    def run_(self, first, second):
        seen, order = {}, ["IAM-006", "PE-006"]
        a = constats.of_check(first)
        constats.remember(a, seen)
        return [constats.repeat_of(c, seen, order) for c in constats.of_check(second)]

    def test_same_right(self):
        tf, other = self.TF, "sa-prod-acmede-terraform@seed.iam.gserviceaccount.com"
        first = [("a", res("IAM-006", self.i6(tf), self.i6(other))), ("b", res("IAM-006", self.i6(tf)))]
        # même droit, mêmes comptes, dans des projets déjà montrés : non repris
        self.assertEqual(self.run_(first, [("a", res("PE-006", self.p6(tf), self.p6(other)))]), ["IAM-006"])
        self.assertEqual(self.run_(first, [("b", res("PE-006", self.p6(tf)))]), ["IAM-006"])
        # un projet, un compte, un droit, un endroit ou un jugement de plus, ou plus grave : repris
        for second in ([("c", res("PE-006", self.p6(tf)))],
                       [("b", res("PE-006", self.p6(other)))],
                       [("a", res("PE-006", self.p6(tf, right="roles/orgpolicy.policyAdmin, roles/owner")))],
                       [("a", res("PE-006", self.p6(tf, scope="dossier 222")))],
                       [("a", res("PE-006", self.p6(tf, gap="hors périmètre")))],
                       [("a", res("PE-006", self.p6(tf, crit="7.5 (Élevée)")))]):
            self.assertEqual(self.run_(first, second), [None], second)
        # moins grave (ou non comptée) : non repris
        self.assertEqual(self.run_(first, [("a", res("PE-006", self.p6(tf, crit="non comptée")))]), ["IAM-006"])
        # sans droit ni endroit : jamais repris
        self.assertIsNone(constats.grants_of(constats.of_check([("a", res("PE-001", pe1("user:a")))])[0]))

    def test_placeholders(self):
        """Compte propre à chaque projet (repère PROJECT_ID) : comparé projet par projet."""
        own = "backup@{}.iam.gserviceaccount.com"
        first = [(p, res("IAM-006", self.i6(own.format(p), role="roles/storage.admin", scope="projet", verdict="")))
                 for p in ("a", "b")]
        second = [(p, res("PE-006", self.p6(own.format(p), right="roles/storage.admin", scope="projet", gap="")))
                  for p in ("a", "b")]
        self.assertEqual(self.run_(first, second), ["IAM-006"])
        self.assertEqual(constats.grants_of(constats.of_check(second)[0]),
                         {(p, own.format(p), "projet", "roles/storage.admin", "") for p in ("a", "b")})


class Word(unittest.TestCase):
    """Rapport Word : comptes écrits court, sans leurs attributs ; lignes qui ne diffèrent que par leurs éléments qui
    (à défaut, quoi), leur criticité ou des colonnes du classeur annexe réunies ; le classeur annexe garde tout."""
    T = Tr("fr")
    EN = Tr("en")

    def short(self, s, projects=("demo-prod",), names=None, T=None):
        return constats.short_name(T or self.T, s, list(projects), names or {"123": "demo-prod"})

    def test_short_names(self):
        self.assertEqual(self.short("user:erin@example.com"), ("erin@example.com", False))
        self.assertEqual(self.short("group:devs@example.com"), ("groupe devs@example.com", False))
        self.assertEqual(self.short("group:devs@example.com", T=self.EN), ("group devs@example.com", False))
        self.assertEqual(self.short("domain:example.com"), ("domaine example.com", False))
        self.assertEqual(self.short("serviceAccount:ci@demo-prod.iam.gserviceaccount.com"), ("ci@demo-prod", True))
        self.assertEqual(self.short("ci@PROJECT_ID.iam.gserviceaccount.com"), ("ci@PROJECT_ID", True))
        # compte par défaut de Google : nommé quand il est celui du projet de l'élément
        self.assertEqual(self.short("123-compute@developer.gserviceaccount.com"), ("Compute Engine par défaut", True))
        self.assertEqual(self.short("123-compute@developer.gserviceaccount.com", T=self.EN),
                         ("Compute Engine default", True))
        self.assertEqual(self.short("PROJECT_NUMBER@cloudbuild.gserviceaccount.com", ("a", "b")),
                         ("Cloud Build hérité", True))
        self.assertEqual(self.short("demo-prod@appspot.gserviceaccount.com"), ("App Engine par défaut", True))
        for other in ("123-compute@developer.gserviceaccount.com", "999@cloudbuild.gserviceaccount.com"):
            self.assertEqual(self.short(other, ("demo-dev",)), (other, False))
        self.assertEqual(self.short("123-compute@developer.gserviceaccount.com", ("demo-prod", "demo-dev")),
                         ("123-compute@developer.gserviceaccount.com", False))
        # identités fédérées en clair
        pool = "//iam.googleapis.com/projects/555/locations/global/workloadIdentityPools/gh/"
        self.assertEqual(self.short("principalSet:" + pool + "*"), ("toutes les identités du pool gh", True))
        self.assertEqual(self.short("principalSet:" + pool + "attribute.repository/acme/app"),
                         ("identités du pool gh dont repository = acme/app", True))
        self.assertEqual(self.short("principalSet:" + pool + "group/ops"), ("identités du pool gh du groupe ops", True))
        self.assertEqual(self.short("principal:" + pool + "subject/repo:acme/app:ref:main"),
                         ("identité repo:acme/app:ref:main du pool gh", True))
        # autre valeur : telle quelle
        for s in ("allUsers", "deleted:serviceAccount:x@p.iam.gserviceaccount.com?uid=1", "détenteur de la clé",
                  "principalSet://iam.googleapis.com/projects/555/locations/global/workloadIdentityPools/"):
            self.assertEqual(self.short(s), (s, False))
        self.assertTrue(constats.is_account("serviceAccount:x@p.iam.gserviceaccount.com"))
        self.assertTrue(constats.is_account("x@p.iam.gserviceaccount.com"))
        self.assertFalse(constats.is_account("projet : roles/editor"))

    def test_cells_without_account_attributes(self):
        b = constats.of_check([("demo-prod", res("PE-002", pe2("group:devs@example.com",
                                                                 "ci@demo-prod.iam.gserviceaccount.com",
                                                                 high="roles/editor")))])[0]
        whos, short, dropped = constats.word_cell(self.T, b, "principal", {})
        self.assertEqual((whos, short, dropped), (["groupe devs@example.com"], False, ["rôles élevés"]))
        self.assertEqual(constats.word_cell(self.T, b, "SA cible", {}), (["ci@demo-prod"], True, ["privilège du SA"]))
        # classeur annexe : adresse seule, chaque attribut d'un compte dans sa colonne, juste après celle du compte
        self.assertEqual(constats.cell(self.T, b, "SA cible"), ["ci@demo-prod.iam.gserviceaccount.com"])
        self.assertEqual(constats.cell(self.T, b, "privilège du SA"), ["roles/owner"])
        cols = constats.annex_cols(b)
        self.assertEqual(cols[cols.index("SA cible") + 1], "privilège du SA")
        self.assertEqual(cols[cols.index("principal") + 1], "rôles élevés")
        # compte en tête d'une ligne d'une valeur, seul ou suivi d'une parenthèse
        b = constats.of_check([("demo-prod", res("SRV-004", {
            "ressource": "fonction f", "compte de service": "123-compute@developer.gserviceaccount.com (implicite)"}))],
            names={"123": "demo-prod"})[0]
        self.assertEqual(constats.word_cell(self.T, b, "compte de service", {"123": "demo-prod"}),
                         (["Compute Engine par défaut (implicite)"], True, []))

    def test_attribute_column_per_account(self):
        """Plusieurs comptes dans une cellule : une valeur commune écrite une fois ; sinon « compte : valeur » pour
        chaque compte qui l'a. La fonction d'un compte n'est écrite nulle part, sauf dans PE-006."""
        def row(sa, priv, fn="Terraform de projet"):
            return {"principal": "user:bob@example.com", "SA cible": sa, "privilège du SA": priv,
                    "fonction du compte cible": fn, "capacité": "jeton", "verdict": "non prévu"}
        a, b = "a@demo-prod.iam.gserviceaccount.com", "b@demo-prod.iam.gserviceaccount.com"
        blk = constats.of_check([("demo-prod", res("PE-002", row(a, "roles/owner"), row(b, "roles/editor")))])[0]
        self.assertEqual(constats.cell(self.T, blk, "privilège du SA"),
                         [f"{a} : roles/owner", f"{b} : roles/editor"])
        self.assertNotIn("fonction du compte cible", constats.annex_cols(blk))
        self.assertEqual(constats.tone(blk, "verdict"), "risk")
        blk = constats.of_check([("demo-prod", res("PE-002", row(a, "roles/owner"), row(b, "roles/owner")))])[0]
        self.assertEqual(constats.cell(self.T, blk, "privilège du SA"), ["roles/owner"])
        # PE-006 : le compte est jugé sur sa fonction, gardée
        blk = constats.of_check([("demo-prod", res("PE-006", {"compte": a, "fonction du compte": "Terraform de projet",
                                                              "droit": "roles/owner", "écart": "attendu"}))])[0]
        self.assertIn("fonction du compte", constats.annex_cols(blk))
        self.assertEqual(constats.tone(blk, "écart"), "ok")

    def test_rows_for_word(self):
        """Une ligne du rapport par bloc : des comptes différents restent sur des lignes différentes ; seuls des blocs
        que le rapport écrirait à l'identique (ils ne diffèrent que par une colonne du classeur annexe : actAs) n'en
        font qu'une ; une ligne de contexte (non comptée) reste à part."""
        def pe5(p, crit, act="détenu (projet)", sa="app@demo-prod.iam.gserviceaccount.com"):
            return {"criticité": crit, "principal": p, "technique": "métadonnées", "ressources": "VM bastion",
                    "compte de service": sa, "actAs": act, "portée du jeton": "cloud-platform"}
        bs = constats.of_check([("demo-prod", res("PE-005", pe5("group:devs@example.com", "7.2 (Élevée)"),
                                                  pe5("group:devs@example.com", "6.6 (Moyenne)", act="non requis"),
                                                  pe5("user:a@example.com", "6.6 (Moyenne)"),
                                                  pe5("user:a@example.com", vln.NOT_COUNTED, act="non requis")))])
        self.assertEqual(len(bs), 4)
        rows = constats.for_word(bs)
        self.assertEqual([names(r["whos"]) for r in rows],
                         [["group:devs@example.com"], ["user:a@example.com"], ["user:a@example.com"]])
        self.assertEqual([len(r["members"]) for r in rows], [2, 1, 1])
        self.assertEqual([constats.is_context(r) for r in rows], [False, False, True])
        self.assertEqual(rows[0]["rows"], 2)


class Lossless(unittest.TestCase):
    def test_lossless_on_demo(self):
        """Chaque ligne de preuve de la démonstration se retrouve dans un bloc : mêmes valeurs (criticité de la ligne
        comprise, contrôle noté ligne par ligne), éléments relevés dans chaque projet de la ligne ; attributs à côté de
        leur élément ; seul ajout : « non justifié », jugement d'une ligne comptée qui n'en a pas dans un point de
        contrôle qui juge (constats.judged). Blocs d'un contrôle noté ligne par ligne : les plus graves d'abord."""
        entries = []
        for raw in (build_demo(), build_demo_dev()):
            ctx, results, cov = run_checks(raw)
            entries.append({"ctx": ctx, "results": results, "coverage": cov})
        rep = Report(entries, lateral([e["ctx"] for e in entries]), {})
        projects = [e["ctx"].p for e in entries]
        number = {p: n for n, p in rep.names.items()}
        seen, seen_crit, unjustified = 0, False, set()
        for v in rep.vlns:
            for g in v["checks"]:
                cid = g[0][1]["id"]
                cs = rep.constats_of(g, v["hot"])
                n = sum(len(r["evidence"]) for _, r in g)
                self.assertEqual(sum(c["rows"] for c in cs), n, cid)
                shown = {k for c in cs for k in c["cols"]}
                orig, rebuilt = set(), set()
                crits = [vln.crit_of(dict(c["cause"]).get(vln.CRIT_COL)) for c in cs]
                self.assertEqual(crits, sorted(crits, reverse=True), cid)
                seen_crit = seen_crit or crits[0] > 0
                for p, r in g:
                    for row in vln.with_criticality(r, rep.cvss)["evidence"]:
                        row = {k: constats.named(constats.text(x), rep.names) for k, x in row.items()}
                        who, what, attrs = constats.roles_of(row, cid)
                        orig.add((p, frozenset((k, x) for k, x in row.items() if k in shown)))
                        for k, x in row.items():
                            if k in shown or x.strip() in constats.BLANK:
                                continue
                            # attribut : à côté de son élément, dans chaque ligne où l'élément est relevé pour p
                            elem = row[who] if attrs.get(k) == "who" else row[what]
                            labels = [dict(ex).get(k, "") for c in cs if p in c["projects"]
                                      for name, ex in c["whos"] + c["whats"]
                                      if name in (elem, constats.local(elem, p, number[p]))]
                            self.assertTrue(labels, (cid, elem))
                            places = constats.priv_places(x, p, projects) if k in constats.PRIV_KEYS else None
                            for lb in labels:
                                if places:
                                    self.assertTrue(all(role in lb and (w in lb or w in projects) for w, role in places),
                                                    (cid, x, lb))
                                else:
                                    self.assertIn(x, lb, cid)
                for c in cs:
                    for p in c["projects"]:
                        for w in c["whos"] or [None]:
                            for t in c["whats"] or [None]:
                                if any(x is not None and p not in constats.item_projects(x, c) for x in (w, t)):
                                    continue
                                row = {k: x for k, x in c["cause"]
                                       if not (k in constats.JUDGE_KEYS and x == constats.UNJUSTIFIED)}
                                if len(row) < len(c["cause"]):
                                    self.assertFalse(constats.is_context(c), cid)
                                    self.assertTrue(any(k in dict(b["cause"]) and dict(b["cause"])[k]
                                                        != constats.UNJUSTIFIED for b in cs
                                                        for k in constats.JUDGE_KEYS), cid)
                                    unjustified.add(cid)
                                if w is not None:
                                    row[c["who"]] = w[0]
                                if t is not None:
                                    row[c["what"]] = t[0]
                                rebuilt.add((p, frozenset((k, x.replace(constats.PROJECT_ID, p)
                                                           .replace(constats.PROJECT_NUMBER, number[p]))
                                                          for k, x in row.items())))
                self.assertEqual(rebuilt, orig, cid)
                seen += len(cs) < n
        self.assertGreater(seen, 3)  # des lignes réunies
        self.assertTrue(seen_crit)
        self.assertTrue({"PE-002", "PE-005", "IAM-006"} <= unjustified, unjustified)


if __name__ == "__main__":
    unittest.main()
