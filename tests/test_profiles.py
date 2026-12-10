"""Fonction des comptes de service (gcpaudit.profiles) : classification, droits attendus, retrait des droits attendus
dans les autres contrôles, PE-006, PE-007, IAM-020, fiche de mission (identity_profiles)."""
from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import cases_domains as cd  # noqa: E402
import cases_profiles as cp  # noqa: E402
from cases_sareach import b, sam  # noqa: E402
from gcpaudit import profiles  # noqa: E402
from gcpaudit.cli import main  # noqa: E402
from gcpaudit.model import run_checks  # noqa: E402


def run(raw, decl=None):
    ctx, results, cov = run_checks(raw, profiles=decl)
    assert not [c for c in cov if c["status"] == "bug"], [c for c in cov if c["status"] == "bug"]
    return ctx, {r["id"]: r for r in results}


def col(r, *keys):
    return {tuple(e[k] for k in keys) for e in r["evidence"]}


class Helpers(unittest.TestCase):
    def test_glob_and_member(self):
        self.assertTrue(profiles.glob("*@org-seed.iam.gserviceaccount.com", cp.TF))
        self.assertTrue(profiles.glob("SA-IAM-*", cp.TF))
        self.assertFalse(profiles.glob("sa-iam", cp.TF))  # motif ancré
        self.assertFalse(profiles.glob("a.c", "abc"))  # « . » littéral
        self.assertEqual(profiles.norm_member("serviceAccount:X@Y"), "x@y")

    def test_tokens_and_hits(self):
        toks = profiles.tokens("sa-iam-orgterraform_CI")
        self.assertEqual(toks, ["sa", "iam", "orgterraform", "ci"])
        self.assertEqual(profiles.hits(toks, profiles.IAC_WORDS), ["terraform"])  # six lettres : dans un mot
        self.assertEqual(profiles.hits(["tfx"], profiles.IAC_WORDS), [])  # mot court : exact seulement

    def test_federation(self):
        self.assertEqual(profiles.federation(cp.WIF_INFRA), ("pipeline", "gitlab : project_path = infra/org",
                                                             "infra/org"))
        self.assertEqual(profiles.federation(cp.WIF_ALL), ("pipeline", "gh : *", ""))
        self.assertTrue(profiles.whole_pool(cp.WIF_ALL))
        self.assertFalse(profiles.whole_pool(cp.WIF_INFRA))
        self.assertEqual(profiles.federation("serviceAccount:p.svc.id.goog[ci/runner]"), ("gke", "ci/runner",
                                                                                          "ci runner"))
        self.assertEqual(profiles.federation(
            "principal://iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p.svc.id.goog/"
            "subject/ns/web/sa/api"), ("gke", "web/api", "web api"))
        # pool d'identités du personnel : des humains, pas une charge de travail
        self.assertIsNone(profiles.federation("principalSet://iam.googleapis.com/locations/global/workforcePools/"
                                              "corp/group/admins"))
        self.assertIsNone(profiles.federation("user:a@b.c"))

    def test_role_categories(self):
        ctx, _ = run(cp.build())
        self.assertEqual(profiles.role_categories(ctx, "roles/owner"), {"base": []})
        self.assertEqual(profiles.role_categories(ctx, "roles/orgpolicy.policyAdmin"),
                         {"garde-fous": ["orgpolicy.policy.set"]})
        self.assertEqual(list(profiles.role_categories(ctx, "roles/compute.admin")),
                         ["comptes", "deploiement", "administration"])
        self.assertEqual(profiles.role_categories(ctx, "roles/privilegedaccessmanager.viewer"), {})
        self.assertEqual(profiles.role_categories(ctx, cp.CUSTOM), {})  # inventaire sans lecture des valeurs
        self.assertIsNone(profiles.role_categories(ctx, "roles/unknown.thing"))  # ni définition, ni nom évocateur
        self.assertEqual(profiles.role_categories(ctx, "roles/unknown.admin"), {"administration": []})


class Classification(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ctx, cls.res = run(cp.build())
        cls.acc = {x["email"]: x for x in profiles.accounts(cls.ctx)}

    def test_profiles_and_confidence(self):
        self.assertEqual({e: (x["profile"], x["conf"]) for e, x in self.acc.items()}, {
            cp.TF: ("iac-fondation", "élevée"), cp.BUILD: ("cicd-app", "élevée"),
            cp.RUNTIME: ("runtime", "élevée"), cp.UI_RT: ("runtime", "élevée"),
            cp.TFPROJ: ("iac-projet", "élevée"), cp.TFVM: ("runtime", "élevée"),
            cp.DEPLOY: ("cicd-app", "élevée"), cp.CONFLICT: ("cicd-app", "élevée"),
            cp.MED: ("cicd-app", "moyenne"), cp.LOW: ("iac-projet", "faible")})
        self.assertNotIn(cp.DEV, self.acc)  # aucun indice : non classé

    def test_reasons(self):
        tf = self.acc[cp.TF]
        self.assertEqual(tf["domains"], ["iam"])
        self.assertIn("identité fédérée gitlab : project_path = infra/org", tf["reasons"])
        self.assertIn(profiles.SHAPE_FOUNDATION, tf["reasons"])
        self.assertIn("projet d'origine org-seed", tf["reasons"])
        self.assertIn("domaine déduit du nom : iam", tf["reasons"])
        self.assertIn("déclencheur Cloud Build tf-apply (Terraform)", self.acc[cp.TFPROJ]["reasons"])
        self.assertIn("a déployé le service Cloud Run api", self.acc[cp.BUILD]["reasons"])
        # un nom Terraform ne suffit pas : le compte est attaché à une VM
        self.assertIn("charge de travail VM tools-vm", self.acc[cp.TFVM]["reasons"])
        # compte de déploiement attaché à une charge de travail : aucun retrait
        self.assertTrue(self.acc[cp.CONFLICT]["conflict"])
        self.assertIsNone(profiles.relief_level(self.acc[cp.CONFLICT]))
        self.assertIn(profiles.WHY_CONFLICT, self.acc[cp.CONFLICT]["reasons"])

    def test_relief_levels(self):
        lv = {e: profiles.relief_level(x) for e, x in self.acc.items()}
        self.assertEqual(lv[cp.TF], profiles.HIGH)
        self.assertEqual(lv[cp.MED], profiles.MEDIUM)
        for e in (cp.RUNTIME, cp.TFVM, cp.LOW, cp.CONFLICT):
            self.assertIsNone(lv[e], e)

    def test_expectation(self):
        c = self.ctx
        tf = f"serviceAccount:{cp.TF}"
        self.assertEqual(profiles.expectation(c, tf, "roles/iam.denyAdmin", f"organisation {cp.ORG}"), profiles.HIGH)
        self.assertEqual(profiles.expectation(c, tf, "roles/compute.networkAdmin", f"dossier {cp.FOLDER}"),
                         profiles.MEDIUM)  # hors du domaine iam
        self.assertIsNone(profiles.expectation(c, tf, "roles/owner", "projet"))  # rôle de base : jamais attendu
        self.assertIsNone(profiles.expectation(c, "user:bob@example.com", "roles/iam.denyAdmin", "projet"))
        build = f"serviceAccount:{cp.BUILD}"
        self.assertEqual(profiles.expectation(c, build, "roles/iam.serviceAccountUser", "", cp.RUNTIME),
                         profiles.HIGH)  # compte d'exécution d'un service qu'il a déployé
        self.assertIsNone(profiles.expectation(c, build, "roles/iam.serviceAccountUser", "", cp.TFPROJ))
        self.assertEqual(profiles.combine([profiles.HIGH, profiles.MEDIUM]), profiles.MEDIUM)
        self.assertIsNone(profiles.combine([profiles.HIGH, None]))
        self.assertIsNone(profiles.combine([]))


class Checks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ctx, cls.res = run(cp.build())

    def test_iam006_relief(self):
        r = self.res["IAM-006"]
        self.assertEqual(r["status"], "FAIL")
        rows = col(r, "compte de service", "rôle")
        for e, role in ((cp.TF, "roles/iam.denyAdmin"), (cp.TF, "roles/orgpolicy.policyAdmin"),
                        (cp.TFPROJ, "roles/resourcemanager.projectIamAdmin"), (cp.TFPROJ, "roles/storage.admin")):
            self.assertNotIn((e, role), rows)
        self.assertIn((cp.TF, "roles/compute.networkAdmin"), rows)  # probablement attendu : conservé
        self.assertIn((cp.DEPLOY, "roles/orgpolicy.policyAdmin"), rows)  # pipeline applicatif : hors profil
        self.assertIn((cp.TFVM, "roles/resourcemanager.projectIamAdmin"), rows)
        self.assertEqual(r["observed"], "5 SA avec rôle d'administration")  # networkAdmin non compté
        notes = " ".join(r["notes"])
        self.assertIn("4 ligne(s) retirée(s)", notes)
        self.assertIn(f"non comptées (fonction déduite avec une confiance moyenne) : {cp.TF}", notes)

    def test_pe001_carriers(self):
        r = self.res["PE-001"]
        rows = {e["principal"]: e for e in r["evidence"]}
        self.assertNotIn(f"serviceAccount:{cp.TF}", rows)
        self.assertNotIn(f"serviceAccount:{cp.TFPROJ}", rows)
        # seuls les rôles porteurs des techniques sont cités (pas le rôle d'inventaire ni la lecture de PAM)
        self.assertEqual(rows[f"serviceAccount:{cp.RUNTIME}"]["rôles"], "roles/secretmanager.secretAccessor")
        self.assertIn("2 ligne(s) retirée(s)", " ".join(r["notes"]))

    def test_pe002_pe005(self):
        r = self.res["PE-002"]
        pairs = col(r, "principal", "SA cible")
        self.assertNotIn((f"serviceAccount:{cp.BUILD}", cp.RUNTIME), pairs)  # déployé par le pipeline
        self.assertNotIn((f"serviceAccount:{cp.BUILD}", cp.UI_RT), pairs)  # idem, compte non privilégié
        self.assertNotIn((cp.WIF_INFRA, cp.TF), pairs)  # identité fédérée du dépôt : prévue
        self.assertIn((cp.WIF_ALL, cp.TF), pairs)  # pool entier : signalé
        self.assertIn(("user:bob@example.com", cp.TF), pairs)
        self.assertIn(("group:devops@example.com", cp.BUILD), pairs)
        self.assertEqual(r["observed"], "3 accès d'impersonation vers des SA privilégiés")
        p5 = self.res["PE-005"]
        self.assertEqual(col(p5, "principal", "compte de service"),
                         {(f"serviceAccount:{cp.CONFLICT}", cp.TFVM)})

    def test_iam014_cb002(self):
        r = self.res["IAM-014"]
        self.assertEqual(r["status"], "INFO")
        self.assertEqual(r["observed"], "2 SA externe(s), dont 1 avec droits élevés probablement attendus pour leur "
                                        "fonction (à confirmer)")
        cb = self.res["CB-002"]
        self.assertEqual(cb["observed"], "2/5 déclencheur(s) avec SA privilégié")
        self.assertEqual(col(cb, "déclencheur"), {("app-release",), ("ci",)})
        self.assertIn("3 ligne(s) retirée(s)", " ".join(cb["notes"]))

    def test_pe006(self):
        r = self.res["PE-006"]
        self.assertEqual(r["status"], "FAIL")
        self.assertEqual(r["observed"], "4 droit(s) au-delà de la fonction de 4 compte(s) de service")
        self.assertEqual(col(r, "compte", "droit", "écart"), {
            (cp.CONFLICT, "roles/compute.admin", "portée excessive"),
            (cp.DEPLOY, "roles/orgpolicy.policyAdmin", "hors profil"),
            (cp.TF, "roles/compute.networkAdmin", "hors domaine (à vérifier)"),
            (cp.TFVM, "roles/resourcemanager.projectIamAdmin", "hors profil"),
            (cp.MED, "roles/pubsub.admin", "portée excessive")})
        rows = {(e["compte"], e["droit"]): e for e in r["evidence"]}
        self.assertEqual(rows[(cp.CONFLICT, "roles/compute.admin")]["motif"],
                         "usage d'autres comptes de service (iam.serviceAccounts.actAs) ; attendu au niveau d'une "
                         "ressource")
        self.assertEqual(rows[(cp.TF, "roles/compute.networkAdmin")]["motif"],
                         "hors du domaine déduit du nom : iam ; administration d'un service "
                         "(compute.networks.delete)")
        notes = " ".join(r["notes"])
        self.assertIn(f"Comptes à qualifier (nom ou droits évoquant le déploiement, sans indice d'usage) : {cp.LOW}",
                      notes)
        self.assertEqual(r["cvss"]["v3.1"]["vector"], "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:H")

    def test_pe007(self):
        r = self.res["PE-007"]
        self.assertEqual(r["status"], "FAIL")
        got = col(r, "compte", "principal", "écart")
        for row in ((cp.CONFLICT, profiles.CODE_ON, "garde-fou absent"),
                    (cp.BUILD, "pull request : .*", "garde-fou absent"),
                    (cp.BUILD, "group:devops@example.com", "non prévu"),
                    (cp.TF, cp.WIF_ALL, "garde-fou absent"),
                    (cp.TF, "user:bob@example.com", "non prévu"),
                    (cp.TFPROJ, profiles.KEY_HOLDER, "garde-fou absent"),
                    (cp.TFPROJ, f"serviceAccount:{cp.CONFLICT}", "non prévu"),
                    (cp.DEPLOY, "group:gcp-admins@example.com", "non prévu")):  # droits au-delà du projet
            self.assertIn(row, got)
        principals = {p for _, p, _ in got}
        self.assertNotIn(cp.WIF_INFRA, principals)  # prévu
        self.assertNotIn("push : branche ^main$", principals)  # déclencheur sur branche désignée : prévu
        tf = [e for e in r["evidence"] if e["compte"] == cp.TFPROJ and e["principal"] == profiles.KEY_HOLDER][0]
        self.assertEqual(tf["voie d'accès"], "clé 7a7a7a7a7a7a")
        self.assertEqual(tf["exploitation"], "directe : clé du compte ; " + profiles.WHY_KEY)
        notes = " ".join(r["notes"])
        self.assertIn("accès d'administrateurs", notes)
        self.assertIn(f"Clés non lues pour 1 compte(s) (comptes d'autres projets ou clés illisibles) : {cp.TF}", notes)

    def test_iam020(self):
        r = self.res["IAM-020"]
        self.assertEqual(r["status"], "INFO")
        self.assertEqual(r["observed"], "6 compte(s) à privilèges légitimes identifié(s), 1 à qualifier")
        rows = {e["compte"]: e for e in r["evidence"]}
        self.assertEqual(set(rows), {cp.TF, cp.BUILD, cp.TFPROJ, cp.DEPLOY, cp.CONFLICT, cp.MED, cp.LOW})
        self.assertEqual(rows[cp.TFPROJ]["droits attendus"], "roles/resourcemanager.projectIamAdmin, "
                                                              "roles/storage.admin")
        self.assertEqual(rows[cp.LOW]["confiance"], "faible (à qualifier)")
        self.assertIn("3 compte(s) d'exécution", " ".join(r["notes"]))


    def test_function_and_verdict(self):
        """Fonction du compte à côté du compte (compte classé), verdict de ses droits au regard de sa fonction (compte à
        privilèges légitimes) : mêmes valeurs dans chaque point de contrôle."""
        def row(cid, **kv):
            return next(e for e in self.res[cid]["evidence"] if all(e.get(k) == v for k, v in kv.items()))
        med = row("IAM-006", **{"compte de service": cp.MED})
        self.assertEqual(list(med)[:2], ["compte de service", "fonction du compte"])
        self.assertEqual((med["fonction du compte"], med["verdict"]),
                         ("pipeline de déploiement applicatif (probable)", "portée excessive"))
        self.assertEqual(list(med)[-1], "verdict")
        vm = row("IAM-006", **{"compte de service": cp.TFVM})
        self.assertEqual((vm["fonction du compte"], "verdict" in vm), ("compte d'exécution", False))  # sans retrait
        self.assertNotIn("fonction du compte", row("IAM-006", **{"compte de service": cp.LOW}))  # à qualifier
        tf = row("IAM-014", **{"compte de service": cp.TF})
        self.assertEqual((tf["fonction du compte"], tf["verdict"]), ("Terraform de fondation", "hors domaine (à vérifier)"))
        rel = row("CB-002", déclencheur="app-release")
        self.assertEqual((rel["fonction du compte"], rel["verdict"]), ("pipeline de déploiement applicatif", "hors profil"))
        self.assertEqual(row("CB-002", déclencheur="ci")["fonction du compte"],
                         "pipeline de déploiement applicatif (attaché à une charge de travail)")
        # PE-002 / PE-005 : fonction du compte visé ; accès non prévu à un compte à privilèges légitimes
        dev = row("PE-002", principal="group:devops@example.com", **{"SA cible": cp.BUILD})
        self.assertEqual((dev["fonction du compte cible"], dev["verdict"]),
                         ("pipeline de déploiement applicatif", "non prévu"))
        self.assertEqual(row("PE-002", **{"SA cible": cp.MED})["verdict"], "probablement attendu")
        p5 = row("PE-005", principal=f"serviceAccount:{cp.CONFLICT}")
        self.assertEqual((p5["fonction du compte cible"], "verdict" in p5), ("compte d'exécution", False))
        # PE-006, PE-007 : fonction qualifiée ; IAM-020 : confiance à côté
        self.assertEqual(row("PE-006", compte=cp.MED)["fonction du compte"],
                         "pipeline de déploiement applicatif (probable)")
        self.assertEqual(row("IAM-020", compte=cp.MED)["fonction du compte"], "pipeline de déploiement applicatif")
        self.assertEqual(row("IAM-020", compte=cp.MED)["confiance"], "moyenne")
        self.assertEqual(profiles.function_text(self.ctx, "user:bob@example.com"), "")
        self.assertEqual(profiles.worst_verdict(["attendu", "hors profil", "probablement attendu"]), "hors profil")
        self.assertEqual(profiles.worst_verdict(["attendu", "non sensible"]), "non sensible")
        self.assertEqual(profiles.worst_verdict([]), "")

    def test_pe001_rows(self):
        """PE-001 en clair : pire cas, constat, droits qui donnent la capacité et leur verdict ; détail par droit et
        capacité ; colonnes techniques (rôles, permissions) pour le classeur annexe."""
        rows = {e["principal"]: e for e in self.res["PE-001"]["evidence"]}
        # garde-fous de l'organisation seuls, hors profil : pas une élévation (PE-006 et IAM-006 jugent ce droit), en note
        self.assertNotIn(f"serviceAccount:{cp.DEPLOY}", rows)
        self.assertTrue([n for n in self.res["PE-001"]["notes"]
                         if n.startswith("Modification des garde-fous de l'organisation non retenue") and cp.DEPLOY in n])
        ci = rows[f"serviceAccount:{cp.CONFLICT}"]
        self.assertEqual(ci["constat"].split("\n"), [
            "Peut prendre la main sur les VM (clé SSH, script de démarrage, connexion OS Login administrateur) et "
            "utiliser leurs comptes de service",
            "Peut exécuter du code avec l'identité d'un compte de service : Compute Engine"])
        self.assertEqual(ci["accordé par"], "projet : roles/compute.admin")  # sans retrait : pas de verdict
        self.assertNotIn("fonction du compte", rows[f"serviceAccount:{cp.LOW}"])
        det = [(d["principal"], d["accordé par"], d["verdict"]) for d in self.res["PE-001"]["details"]]
        self.assertFalse([d for d in det if d[0] == f"serviceAccount:{cp.DEPLOY}"])
        self.assertIn((f"serviceAccount:{cp.TF}", "organisation 111 : roles/orgpolicy.policyAdmin", "attendu"), det)
        self.assertIn((f"serviceAccount:{cp.TFVM}", "projet : roles/resourcemanager.projectIamAdmin", "—"), det)

class Variants(unittest.TestCase):
    def test_runtime_over_function(self):
        """Le rôle d'inventaire lit aussi la valeur des secrets : portée excessive du compte d'exécution, et le
        pipeline qui le déploie obtient ces droits (cible privilégiée, plus retirée de PE-002 / PE-005 / CB-002)."""
        _, res = run(cp.build_access())
        rows = col(res["PE-006"], "compte", "droit", "écart")
        self.assertIn((cp.RUNTIME, cp.CUSTOM, "portée excessive"), rows)
        self.assertIn((cp.BUILD, "roles/iam.serviceAccountUser", "cible privilégiée"), rows)
        self.assertIn((f"serviceAccount:{cp.BUILD}", cp.RUNTIME), col(res["PE-002"], "principal", "SA cible"))
        self.assertIn((f"serviceAccount:{cp.BUILD}", cp.RUNTIME), col(res["PE-005"], "principal",
                                                                         "compte de service"))
        self.assertIn(("ui-main",), col(res["CB-002"], "déclencheur"))

    def test_guards_in_place(self):
        _, res = run(cp.build_approval())
        got = col(res["PE-007"], "compte", "principal")
        self.assertNotIn((cp.BUILD, "pull request : .*"), got)
        self.assertNotIn((cp.TFPROJ, profiles.KEY_HOLDER), got)
        self.assertNotIn((cp.TF, cp.WIF_ALL), got)
        self.assertIn((cp.TF, "user:bob@example.com"), got)

    def test_only_expected(self):
        """Seuls des comptes à privilèges légitimes : droits attendus retirés, lignes des comptes de confiance moyenne
        conservées sans faire échouer les contrôles."""
        _, res = run(cp.build_quiet())
        for cid in ("IAM-006", "IAM-007", "IAM-008", "PE-002", "PE-005"):
            self.assertEqual(res[cid]["status"], "INFO", cid)
            self.assertIn("probablement attendu", res[cid]["observed"], cid)
        self.assertEqual(res["PE-002"]["evidence"][0]["principal"], f"serviceAccount:{cp.DEPLOYER}")
        self.assertEqual(res["IAM-014"]["observed"], "1 SA externe(s), aux droits attendus pour leur fonction "
                                                     "(Terraform, CI/CD, outils)")
        self.assertEqual(res["CB-002"]["status"], "PASS")
        self.assertEqual(res["PE-006"]["status"], "PASS")
        self.assertEqual(res["PE-007"]["status"], "PASS")
        _, res = run(cp.build_verify())
        self.assertEqual(res["CB-002"]["status"], "INFO")  # rôle dont la définition n'est pas lue : à confirmer
        self.assertEqual(res["PE-007"]["observed"], "1 accès à vérifier (condition IAM, déclencheur Pub/Sub ou "
                                                    "webhook)")
        self.assertEqual(col(res["PE-007"], "principal", "écart"), {("user:carol@example.com", profiles.ACC_COND)})

    def test_pe001_probable(self):
        """PE-001 : droits probablement attendus (fonction déduite avec une confiance moyenne) : du côté attendu, la
        fonction à confirmer ; ligne conservée sans être comptée, sans pire cas ni constat ; verdict de chaque droit."""
        _, res = run(cp.build_quiet())
        qtf = next(e for e in res["PE-001"]["evidence"] if e["principal"] == f"serviceAccount:{cp.QTF}")
        self.assertEqual(qtf["fonction du compte"], "Terraform de projet (probable)")
        self.assertEqual((qtf["pire cas"], qtf["constat"]), ("—", "—"))
        self.assertEqual(qtf["attendu pour sa fonction"].split("\n"), [
            "modifier les droits d'accès (fonction à confirmer)",
            "obtenir les droits d'autres comptes de service (fonction à confirmer)"])
        self.assertIn("Lignes probablement attendues, non comptées", " ".join(res["PE-001"]["notes"]))
        self.assertEqual(qtf["accordé par"].split("\n"), [
            "projet : roles/iam.serviceAccountAdmin → probablement attendu",
            "projet : roles/resourcemanager.projectIamAdmin → probablement attendu"])

    def test_pe001_per_capability(self):
        """PE-001 : chaque droit jugé sur les seules permissions de la technique qu'il donne ; build lancé avec le
        compte par défaut des builds par ce compte ; pire cas des builds : privilège de ce compte ; conditions qui
        limitent les rôles accordables."""
        _, res = run(cp.build_capabilities())
        pe = {e["principal"]: e for e in res["PE-001"]["evidence"]}
        # pipeline qui lance des builds : attendu (détail) ; son rôle lit aussi les objets de son projet : attendu
        # au niveau du projet (fondation de référence de Google), nommé dans une note de PE-006
        self.assertNotIn(f"serviceAccount:{cp.GITOPS}", pe)
        self.assertEqual({(d["verdict"], d["capacité"]) for d in res["PE-001"]["details"]
                          if d["principal"] == f"serviceAccount:{cp.GITOPS}"},
                         {("attendu", "Peut exécuter du code avec l'identité d'un compte de service : Cloud Build")})
        self.assertFalse([e for e in res["PE-006"]["evidence"] if e["compte"] == cp.GITOPS])
        self.assertIn(cp.GITOPS, " ".join(n for n in res["PE-006"]["notes"]
                                          if n.startswith("Lecture des objets Cloud Storage")))
        # compte Cloud Build hérité, compte par défaut des builds : aucune capacité
        self.assertFalse([d for d in res["PE-001"]["details"] if d["principal"] == f"serviceAccount:{cp.LEGACY}"])
        self.assertNotIn(f"serviceAccount:{cp.LEGACY}", pe)
        # builds lancés avec le compte par défaut, sans rôle élevé (un autre compte du projet en a un)
        self.assertEqual(pe["group:release@example.com"]["pire cas"], "comptes de service sans rôle élevé")
        # conditions qui limitent les rôles accordables : liste vide, virgule finale ; élément sans guillemets :
        # condition ordinaire ; rôle permis qui modifie des politiques IAM : contrôle complet
        for g in ("data-admins", "empty-admins", "trailing-admins"):
            self.assertNotIn(f"group:{g}@example.com", pe)
        self.assertEqual(pe["group:raw-admins@example.com"]["constat"],
                         "Peut modifier les droits d'accès et s'attribuer n'importe quel rôle, propriétaire compris "
                         "(sous condition IAM)")
        self.assertEqual(pe["group:custom-delegates@example.com"]["pire cas"], "politique IAM (administration complète)")
        self.assertEqual((pe["group:sec-admins@example.com"]["constat"], pe["group:sec-admins@example.com"]["pire cas"]),
                         ("Peut s'attribuer des rôles d'élévation permis par une condition IAM : "
                          "roles/iam.serviceAccountUser", "rôles permis par une condition IAM"))
        self.assertEqual(pe["group:app-admins@example.com"]["constat"],
                         "Peut s'attribuer les seuls rôles permis par une condition IAM (définitions non lues) : "
                         f"{cp.APP_OPERATOR}")
        self.assertEqual(pe["group:iam-delegates@example.com"]["pire cas"], "politique IAM (administration complète)")
        self.assertEqual(pe["group:ops-admins@example.com"]["constat"], "Peut lire la valeur des secrets (Secret Manager)")
        self.assertEqual(res["PE-001"]["observed"], "6 principal(aux) avec au moins une technique d'élévation")
        self.assertIn("2 autre(s) principal(aux) avec élévation possible uniquement sous condition IAM",
                      " ".join(res["PE-001"]["notes"]))

    def test_rare_signals(self):
        ctx, _ = run(cp.build_signals())
        acc = {x["email"]: x for x in profiles.accounts(ctx)}
        self.assertEqual((acc[cp.GKE_CD]["profile"], acc[cp.GKE_CD]["conf"]), ("cicd-app", profiles.CONF_HIGH))
        self.assertEqual(acc[cp.GKE_TF]["profile"], "iac-projet")
        self.assertEqual(acc[cp.GKE_RT]["profile"], "runtime")
        self.assertEqual((acc[cp.BREAK]["profile"], acc[cp.BREAK]["conf"]), ("break-glass", profiles.CONF_MED))
        self.assertEqual(acc[cp.SCAN]["profile"], "inventaire-securite")
        self.assertIn(f"usurpé par le compte de pipeline {cp.BUILD}", acc[cp.TFPROJ]["reasons"])
        # liaison en double avec et sans condition : un seul droit, sans condition
        sto = [g for g in profiles.grants(ctx, cp.TFPROJ) if g["role"] == "roles/storage.admin"]
        self.assertEqual([g["cond"] for g in sto], [False])
        # Cloud Asset : politique du compte lui-même et liaison expirée ignorées
        self.assertEqual({g["scope"] for g in profiles.grants(ctx, cp.TF)} & {
            f"compte de service {cp.TF}", "ressource org-seed-tfstate"}, set())

    def test_nothing_classified(self):
        raw = cp.build()
        c = raw["calls"]
        for k in ("cloudbuild.triggers", "run.services", "compute.instances"):
            c[k] = cp.ok([])
        for e in (cp.MED, cp.RUNTIME, cp.UI_RT):
            c[f"iam.sa_iam:{e}"] = cp.ok({})
        c[f"iam.ext_sa_iam:{cp.TF}"] = cp.ok({})
        # droits non sensibles : un nom évocateur (ou un projet d'amorçage) ne suffit pas, aucun compte classé
        c["crm.iam"]["data"]["bindings"] = [cp.b("roles/owner", "group:gcp-admins@example.com"),
                                            cp.b("roles/monitoring.viewer", cp.sam(cp.TFPROJ), cp.sam(cp.DEPLOY))]
        c["iam.role:roles/monitoring.viewer"] = cp.role("monitoring.timeSeries.list")
        c[f"crm.iam.folder:{cp.FOLDER}"] = cp.ok({"bindings": []})
        c[f"crm.iam.org:{cp.ORG}"] = cp.ok({"bindings": []})
        for k in [k for k in c if k.startswith("asset.sa_iam:")]:
            c[k] = cp.ok([])
        ctx, res = run(raw)
        self.assertEqual(profiles.accounts(ctx), [])
        self.assertEqual(res["PE-006"]["status"], "NA")
        self.assertEqual(res["PE-007"]["status"], "NA")
        self.assertEqual(res["IAM-020"]["status"], "NA")

    def test_policy_unread(self):
        raw = cp.build()
        raw["calls"]["crm.iam"] = {"status": "denied", "http": 403, "error": "Permission denied"}
        ctx, results, cov = run_checks(raw)
        ids = {r["id"] for r in results}
        for cid in ("PE-006", "PE-007", "IAM-020"):
            self.assertNotIn(cid, ids)
            self.assertIn(cid, {c["id"] for c in cov})


class Perimeter(unittest.TestCase):
    """Droits rattachés au projet où ils s'appliquent, données du projet d'un pipeline, comptes hors production sur
    le dossier de la production (tests/cases_profiles.py : profiles-perimeter)."""

    @classmethod
    def setUpClass(cls):
        cls.ctx, cls.res = run(cp.build_perimeter())

    def test_rows(self):
        rows = {(e["compte"], e["droit"], e["portée"], e["écart"]): e["motif"] for e in self.res["PE-006"]["evidence"]
                if e["compte"] in (cp.XPIPE, cp.XDEV, cp.XUAT, cp.XRUN, cp.HOMEPIPE, cp.LEGACY, cp.RUNTIME)}
        self.assertEqual(rows, {
            # compte d'un autre projet exécuté ici (VM) : ses droits ailleurs partent de ce projet
            (cp.XRUN, "roles/run.developer", "projet data-lake-444", "hors profil"):
                "exécution de code : déploiement et contrôle des charges de travail "
                "(run.services.create + run.services.update)",
            # pipeline du projet : lecture des secrets et des objets d'un autre projet ; pas ses objets Cloud Storage
            (cp.HOMEPIPE, "roles/secretmanager.secretAccessor", "projet", "portée excessive"):
                "lecture de données (secretmanager.versions.access) ; attendu au niveau d'une ressource",
            (cp.HOMEPIPE, "roles/storage.objectViewer", "projet shared-artifacts-777", "portée excessive"):
                "lecture de données (storage.objects.get) ; attendu au niveau d'une ressource",
            # rôle qui lit aussi d'autres données : seules celles-ci restent
            (cp.HOMEPIPE, cp.APIREAD, "projet", "portée excessive"):
                "lecture de données (bigquery.tables.getData) ; attendu au niveau d'une ressource",
            # comptes hors production (projet d'origine, à défaut nom) dotés de droits sur le dossier de la production
            (cp.XUAT, "roles/run.developer", f"dossier {cp.FOLDER}", "hors périmètre"): profiles.WHY_ENV,
            (cp.XDEV, "roles/run.developer", f"dossier {cp.FOLDER}", "hors périmètre"): profiles.WHY_ENV_NAME,
            # compte d'exécution du projet : exécution de code dans un autre projet, relevée dans ce projet d'origine
            (cp.RUNTIME, "roles/aiplatform.user", "projet ai-models-888", "hors profil"):
                "exécution de code : déploiement et contrôle des charges de travail (aiplatform.customJobs.create)"})
        # compte d'un autre projet (droits dans son projet) et compte Cloud Build hérité (rôle d'office) : aucune ligne
        self.assertEqual(self.res["PE-006"]["status"], "FAIL")

    def test_notes(self):
        notes = self.res["PE-006"]["notes"]
        home = [n for n in notes if n.startswith("Lecture des objets Cloud Storage")]
        self.assertEqual(len(home), 1)
        self.assertIn(f"par 2 compte(s) de pipeline", home[0])
        self.assertIn(cp.LEGACY, home[0])
        self.assertIn(cp.HOMEPIPE, home[0])
        out = [n for n in notes if "non évalués ici" in n]
        self.assertEqual(out, [f"1 droit(s) de 1 compte(s) d'autres projets, accordés hors de ce projet et de ses "
                               f"ancêtres, non évalués ici (ils relèvent de l'audit de leur projet) : {cp.XPIPE}."])

    def test_relevant(self):
        c = self.ctx
        gs = {x["email"]: x for x in profiles.accounts(c)}
        rel = {(e, g["scope"]): profiles.relevant(c, gs[e], g)
               for e in (cp.XPIPE, cp.XRUN, cp.RUNTIME) for g in profiles.grants(c, e)}
        self.assertFalse(rel[(cp.XPIPE, f"projet {cp.XHOME}")])  # droit dans son projet, non audité ici
        self.assertTrue(rel[(cp.XPIPE, f"dossier {cp.FOLDER}")])  # droit sur un ancêtre de ce projet
        self.assertTrue(rel[(cp.XRUN, "projet data-lake-444")])  # exécuté ici (VM)
        self.assertTrue(rel[(cp.RUNTIME, "projet ai-models-888")])  # compte du projet
        self.assertEqual(profiles.outside(c, [gs[cp.XPIPE], gs[cp.XRUN]]), [(cp.XPIPE, 1)])

    def test_verdicts(self):
        c = self.ctx
        # retrait dans les autres contrôles : rôle d'office du compte Cloud Build hérité (confiance moyenne) et rôle
        # du pipeline sur son projet attendus ; droit d'un compte hors production sur le dossier non retiré
        self.assertEqual(profiles.verdict(c, f"serviceAccount:{cp.LEGACY}", "roles/cloudbuild.builds.builder",
                                          "projet"), (profiles.MEDIUM, profiles.PROBABLY_EXPECTED))
        self.assertEqual(profiles.verdict(c, f"serviceAccount:{cp.HOMEPIPE}", cp.APIROLE, "projet"),
                         (profiles.HIGH, profiles.EXPECTED))
        self.assertEqual(profiles.verdict(c, f"serviceAccount:{cp.XDEV}", "roles/run.developer",
                                          f"dossier {cp.FOLDER}"), (None, profiles.GAP_PERIMETER))
        # données du projet du pipeline : Cloud Storage seulement, dans son projet seulement
        x = profiles.account(c, cp.HOMEPIPE)
        g = {"role": "roles/storage.objectViewer", "scope": "projet", "level": "projet", "project": cp.P,
             "target": "", "cond": False}
        self.assertEqual(profiles.judge(c, x, g), (profiles.EXPECTED, ""))
        self.assertEqual(profiles.home_storage(c, x, g), ["storage.objects.get"])
        self.assertEqual(profiles.home_storage(c, x, {**g, "scope": "projet shared-artifacts-777",
                                                      "project": "shared-artifacts-777"}), [])
        self.assertEqual(profiles.judge(c, x, {**g, "role": "roles/secretmanager.secretAccessor"})[0],
                         profiles.GAP_SCOPE)
        self.assertEqual(profiles.home_data(c, [x, profiles.account(c, cp.XPIPE)]), [cp.HOMEPIPE])

    def test_env_cross(self):
        c = self.ctx
        self.assertEqual(profiles.env_cross(c, cp.XUAT), profiles.WHY_ENV)  # projet d'origine app-uat
        self.assertEqual(profiles.env_cross(c, cp.XDEV), profiles.WHY_ENV_NAME)  # projet sans environnement, nom dev
        self.assertEqual(profiles.env_cross(c, cp.XPIPE), "")  # ni le projet ni le nom
        self.assertEqual(profiles.env_cross(c, cp.HOMEPIPE), "")  # compte du projet
        self.assertEqual(profiles.env_cross(c, cp.sa("sa-dev-ui", "app-prd")), "")  # projet d'origine de production
        uat, res = run(cp.build_perimeter_uat())
        self.assertEqual(profiles.env_cross(uat, cp.XUAT), "")  # ce projet n'est pas en production
        self.assertEqual({e["écart"] for e in res["PE-006"]["evidence"] if e["compte"] in (cp.XDEV, cp.XUAT)},
                         {"portée excessive"})


class Entities(unittest.TestCase):
    """Compte Terraform d'une entité, que seul le nom de l'entité distingue d'autres comptes de son projet : droits
    attendus sur son dossier, à l'organisation seulement sous condition sur le tag de ce dossier ; Terraform de
    fondation hors production (tests/cases_profiles.py : profiles-entities)."""
    ORG_SCOPE = f"organisation {cp.ORG}"
    MOTIF = "modification des garde-fous de sécurité (orgpolicy.policy.set) ; " + profiles.LEVEL_TEXT[profiles.FOLD]

    @classmethod
    def setUpClass(cls):
        cls.ctx, cls.res = run(cp.build_entities())
        cls.acc = {x["email"]: x for x in profiles.accounts(cls.ctx)}

    def test_classification(self):
        self.assertEqual({e: (self.acc[e]["profile"], self.acc[e]["conf"]) for e in cp.ENTITY_TFS}, {
            cp.UK_TF: ("iac-entite", "moyenne"), cp.FR_TF: ("iac-entite", "moyenne"),
            cp.DE_TF: ("iac-entite", "élevée"),  # identité fédérée du dépôt infra/acmede
            cp.ORG_TF: ("iac-fondation", "moyenne"), cp.NET_TF: ("iac-fondation", "moyenne"),
            cp.DEV_TF: ("iac-fondation", "moyenne")})
        self.assertEqual(self.acc[cp.NET_TF]["domains"], ["network"])  # un domaine, pas une entité
        self.assertEqual(self.acc[cp.UK_TF]["reasons"][-2:], [
            "entité déduite du nom : acmeuk",
            "comptes du même projet nommés de même à ce mot près : sa-prod-acmede-terraform, sa-prod-acmefr-terraform, "
            "sa-prod-org-terraform"])

    def test_entity(self):
        c = self.ctx
        self.assertEqual(profiles.entity(c, cp.UK_TF), ("acmeuk", [cp.DE_TF, cp.FR_TF, cp.ORG_TF]))
        # le mot qui le distingue désigne l'organisation, un domaine ou un environnement ; ou aucun compte voisin
        for e in (cp.ORG_TF, cp.NET_TF, cp.DEV_TF, cp.TF, cp.BUILD):
            self.assertEqual(profiles.entity(c, e), ("", []), e)
        self.assertTrue(profiles._entity_word("acmeuk"))
        for w in ("org", "net", "env", "proj", "resman", "ro", "rw", "prod", "dev", "deploy", "x", "acmenetwork"):
            self.assertFalse(profiles._entity_word(w), w)

    def test_rows(self):
        rows = {(e["compte"], e["droit"], e["portée"], e["écart"]): e["motif"] for e in self.res["PE-006"]["evidence"]
                if e["compte"] in cp.ENTITY_TFS}
        policy = "roles/orgpolicy.policyAdmin"
        self.assertEqual(rows, {
            (cp.UK_TF, policy, self.ORG_SCOPE, "portée excessive"): self.MOTIF,
            (cp.DE_TF, policy, self.ORG_SCOPE, "portée excessive"): self.MOTIF,
            # à l'organisation sous condition sur le tag de son dossier : à vérifier ; sur ce dossier : attendu
            (cp.FR_TF, policy, self.ORG_SCOPE, "sous condition IAM (à vérifier)"): self.MOTIF,
            (cp.DEV_TF, policy, self.ORG_SCOPE, "hors périmètre"): profiles.WHY_ENV_NAME})
        self.assertEqual(self.res["PE-006"]["status"], "FAIL")

    def test_notes(self):
        # droit sur un dossier : présumé sur celui de l'entité (droits transverses entre entités non jugés)
        self.assertIn(f"Droits sur un dossier de 1 compte(s) Terraform d'entité, présumés porter sur le dossier de "
                      f"leur entité : un droit sur le dossier d'une autre entité n'est pas jugé, à vérifier : "
                      f"{cp.FR_TF}.", self.res["PE-006"]["notes"])

    def test_verdicts(self):
        c = self.ctx
        policy = "roles/orgpolicy.policyAdmin"
        self.assertEqual(profiles.verdict(c, f"serviceAccount:{cp.UK_TF}", policy, self.ORG_SCOPE),
                         (None, profiles.GAP_SCOPE))
        self.assertEqual(profiles.verdict(c, f"serviceAccount:{cp.DE_TF}", policy, f"dossier {cp.FOLDER}"),
                         (profiles.HIGH, profiles.EXPECTED))
        self.assertEqual(profiles.verdict(c, f"serviceAccount:{cp.FR_TF}", policy, f"dossier {cp.FOLDER}"),
                         (profiles.MEDIUM, profiles.PROBABLY_EXPECTED))
        self.assertEqual(profiles.verdict(c, f"serviceAccount:{cp.ORG_TF}", policy, self.ORG_SCOPE),
                         (profiles.MEDIUM, profiles.PROBABLY_EXPECTED))
        self.assertEqual(profiles.verdict(c, f"serviceAccount:{cp.DEV_TF}", policy, self.ORG_SCOPE),
                         (None, profiles.GAP_PERIMETER))
        # Terraform de l'organisation : son nom seul dit l'environnement, pas son projet d'amorçage
        self.assertEqual(profiles.env_cross(c, cp.DEV_TF, by_name=True), profiles.WHY_ENV_NAME)
        self.assertEqual(profiles.env_cross(c, cp.sa("terraform", "demo-seed"), by_name=True), "")
        self.assertEqual(profiles.env_cross(c, cp.sa("terraform", "demo-seed")), profiles.WHY_ENV)
        self.assertEqual(profiles.env_cross(c, cp.sa("sa-dev-terraform", "seed-prod"), by_name=True), "")

    def test_pe001(self):
        """Modifier les garde-fous de l'organisation, seul, n'est pas une élévation : les comptes Terraform d'entité qui
        n'ont que ce droit au-delà de leur fonction ne sont pas des lignes de PE-001 (PE-006 et IAM-006 en jugent) ;
        une note les nomme."""
        rows = {e["principal"].split(":", 1)[1]: (e["pire cas"], e["accordé par"])
                for e in self.res["PE-001"]["evidence"] if e["principal"].split(":", 1)[1] in cp.ENTITY_TFS}
        org = f"{self.ORG_SCOPE} : roles/orgpolicy.policyAdmin → "
        for sa in (cp.UK_TF, cp.DE_TF, cp.DEV_TF):
            self.assertNotIn(sa, rows)
        note = [n for n in self.res["PE-001"]["notes"] if n.startswith("Modification des garde-fous de l'organisation")]
        self.assertTrue(note and all(sa in note[0] for sa in (cp.UK_TF, cp.DE_TF, cp.DEV_TF)), note)
        self.assertEqual(rows[cp.ORG_TF], ("—", org + "probablement attendu"))
        self.assertEqual(rows[cp.NET_TF], ("—", org + "probablement attendu"))

    def test_iam014(self):
        """IAM-014 : une ligne par compte, endroit et verdict ; les écarts des comptes à privilèges légitimes, jugés et
        comptés par PE-006, sont listés sans être comptés une seconde fois (ni vulnérabilité « identités externes »)."""
        r = self.res["IAM-014"]
        rows = {(e["compte de service"], e["portée"], e["rôles"], e.get("verdict", "")): e["niveau"]
                for e in r["evidence"]}
        policy = "roles/orgpolicy.policyAdmin"
        self.assertEqual({k: v for k, v in rows.items() if k[0] in (cp.FR_TF, cp.UK_TF, cp.DEV_TF)}, {
            (cp.FR_TF, f"dossier {cp.FOLDER}", policy, "probablement attendu"): "plan de contrôle",
            (cp.FR_TF, self.ORG_SCOPE, policy, "portée excessive"): "plan de contrôle",
            (cp.UK_TF, self.ORG_SCOPE, policy, "portée excessive"): "plan de contrôle",
            (cp.DEV_TF, self.ORG_SCOPE, policy, "hors périmètre"): "plan de contrôle"})
        self.assertEqual(r["status"], "INFO")
        self.assertIn("Droits de comptes à privilèges légitimes (Terraform, CI/CD, outils) au-delà de leur fonction, "
                      f"jugés et comptés par PE-006 ; listés ici sans être comptés : {cp.DEV_TF}, {cp.DE_TF}, "
                      f"{cp.FR_TF}, {cp.UK_TF}.", r["notes"])
        # sans fonction reconnue (compte applicatif d'un autre projet) : compté ici
        raw = cp.build_entities()
        raw["calls"][f"crm.iam.org:{cp.ORG}"]["data"]["bindings"].append(
            b("roles/resourcemanager.organizationAdmin", sam(cp.sa("batch", "app-dev"))))
        r = run(raw)[1]["IAM-014"]
        self.assertEqual((r["status"], r["observed"]), ("FAIL", "8 SA externe(s), dont 1 avec droits élevés"))
        counted = [r["evidence"][i] for i in r["counted"]]
        self.assertEqual({(e["compte de service"], e["portée"], e["niveau"]) for e in counted},
                         {(cp.sa("batch", "app-dev"), "projet", "limité"),
                          (cp.sa("batch", "app-dev"), self.ORG_SCOPE, "administration")})

    def test_mission_environment(self):
        """Environnement déclaré dans la fiche de mission (« environments ») : il l'emporte sur les labels, l'ID et le
        nom du projet pour juger les droits d'un compte hors production sur la production."""
        raw = cp.build_entities()
        raw["calls"]["crm.project"]["data"]["labels"] = {"env": "dev"}
        policy = "roles/orgpolicy.policyAdmin"
        for envs, want in ((None, ""), ({cp.P: "production"}, profiles.WHY_ENV_NAME), ({cp.P: "Prod "}, profiles.WHY_ENV_NAME),
                           ({cp.P: "recette"}, ""), ({"other": "prod"}, "")):
            ctx, results, _ = run_checks(raw, environments=envs)
            self.assertEqual(profiles.env_cross(ctx, cp.DEV_TF, by_name=True), want, envs)
            rows = {(e["compte"], e["droit"], e["écart"]) for e in next(x for x in results if x["id"] == "PE-006")["evidence"]}
            self.assertEqual((cp.DEV_TF, policy, "hors périmètre") in rows, bool(want), envs)
        # valeur non reconnue : environnement inconnu, pas de production
        ctx, _, _ = run_checks(raw, environments={cp.P: "xyz"})
        self.assertEqual(profiles.env_of(ctx, cp.P), "unknown")

    def test_word_not_repeated(self):
        """Rapport Word : un droit déjà montré par IAM-006 (même compte, même droit au même endroit, même verdict) n'est
        pas repris dans le tableau de PE-006 ; une note renvoie au tableau qui le montre ; un droit jugé plus grave ou
        autrement (écart propre à PE-006) reste."""
        import re
        from gcpaudit import docx
        from gcpaudit.lateral import lateral
        from gcpaudit.report_word import Report
        rep = Report([{"ctx": self.ctx, "results": list(self.res.values()), "coverage": []}], lateral([self.ctx]),
                     {"report_date": "2026-12-10"})
        v = next(x for x in rep.vlns if x["theme"].id == "PRIV")
        tables = dict(zip([g[0][1]["id"] for g in v["checks"]], rep.tables(v)))
        shown, _, _, again, context = tables["PE-006"]
        # 3 droits déjà montrés par IAM-006 ; les droits non comptés : lignes de contexte, classeur annexe seulement
        self.assertEqual((again, context), ({"IAM-006": 3}, 2))
        kept = {n for c in shown for n, _ in c["whats"]}
        self.assertIn(cp.DEV_TF, kept)  # 7.5 dans PE-006, 5.0 dans IAM-006
        self.assertIn(cp.sa("ci-runner"), kept)  # écart « hors profil » : IAM-006 ne le juge pas
        self.assertFalse({cp.UK_TF, cp.DE_TF} & kept)
        doc = rep.build()["word/document.xml"].decode("utf-8")
        paras = [docx.unesc(re.sub(r"<[^>]+>", "", x)).replace("\xa0", " ")
                 for x in re.findall(r"<w:p[ >].*?</w:p>", doc, re.S)]
        self.assertIn("3 constats de ce point de contrôle figurent déjà dans le tableau « Pas de privilèges "
                      "d'administration pour les comptes de service » (mêmes comptes, mêmes droits, mêmes endroits) : "
                      "ils ne sont pas repris ici.", paras)

    def test_declared(self):
        _, res = run(cp.build_entities(), cp.DECLARED_ENTITIES)
        rows = {(e["compte"], e[profiles.FUNCTION_COL], e["écart"]) for e in res["PE-006"]["evidence"]
                if e["compte"] in cp.ENTITY_TFS}
        # entité confirmée : toujours au-delà ; fondation déclarée, droit déclaré : attendus
        self.assertEqual(rows, {(cp.UK_TF, "Terraform d'entité (fiche de mission)", "portée excessive"),
                                (cp.DE_TF, "Terraform d'entité", "portée excessive")})


class Domains(unittest.TestCase):
    """Domaine déduit du nom d'un compte Terraform, calibré sur les comptes d'étape des fondations de référence de
    Google (tests/cases_domains.py : terraform-example-foundation, Cloud Foundation Fabric FAST)."""
    GAP = "hors domaine (à vérifier)"

    @classmethod
    def setUpClass(cls):
        cls.res = {name: run(fn())[1] for name, fn in cd.VARIANTS.items()}

    def rows(self, name):
        return {(e["compte"], e["droit"], e["portée"], e["écart"]): e["motif"]
                for e in self.res[name]["PE-006"]["evidence"]}

    def test_google_foundation(self):
        # projet d'amorçage : rôles réseau prédéfinis (Service Directory de networkAdmin...), création de projets,
        # état Terraform du projet d'origine, projectIamAdmin à l'organisation avec compute.xpnAdmin (administrateur
        # du VPC partagé) attendus ; droits sur le projet hub jugés dans le projet hub ; le compte DNS, sans
        # compute.xpnAdmin, reste hors domaine avec projectIamAdmin sur le dossier
        self.assertEqual(self.rows("domain-seed"), {
            (cd.DNS, "roles/resourcemanager.projectIamAdmin", f"dossier {cd.BOOT}", self.GAP):
                "hors du domaine déduit du nom : network ; administration des accès IAM "
                "(resourcemanager.projects.setIamPolicy)"})
        # rôle personnalisé d'organisation à définition illisible : catégorie seule (administration), attendue
        exp = {e["compte"]: e["droits attendus"] for e in self.res["domain-seed"]["IAM-020"]["evidence"]}
        self.assertIn(cd.FWADMIN, exp[cd.NET])
        # projet hub : le compte réseau administre son propre projet (appliances, IAM du projet) ; le compte DNS y
        # reste hors domaine avec projectIamAdmin sur le dossier réseau (ni création de projets ni VPC partagé), jugé
        # dans les projets de ce dossier seulement
        self.assertEqual(self.rows("domain-hub"), {
            (cd.DNS, "roles/resourcemanager.projectIamAdmin", f"dossier {cd.NETF}", self.GAP):
                "hors du domaine déduit du nom : network ; administration des accès IAM "
                "(resourcemanager.projects.setIamPolicy)"})
        # projet applicatif : restent les droits hors domaine sur ce projet et à l'organisation
        self.assertEqual(self.rows("domain-app"), {
            (cd.NET, "roles/resourcemanager.organizationAdmin", f"organisation {cd.ORG}", self.GAP):
                "hors du domaine déduit du nom : network ; administration des accès IAM "
                "(resourcemanager.folders.setIamPolicy + resourcemanager.organizations.setIamPolicy) ; "
                "administration d'un service (essentialcontacts.contacts.delete)",
            (cd.NET, "roles/resourcemanager.projectIamAdmin", "projet", self.GAP):
                "hors du domaine déduit du nom : network ; administration des accès IAM "
                "(resourcemanager.projects.setIamPolicy)",
            (cd.NET, "roles/storage.objectAdmin", "projet", self.GAP):
                "hors du domaine déduit du nom : network ; lecture de données (storage.objects.get) ; "
                "administration d'un service (storage.folders.delete + storage.managedFolders.delete)"})
        self.assertEqual(self.res["domain-app"]["PE-006"]["status"], "INFO")

    def test_name_words(self):
        # « hub » n'est pas un mot du réseau (Analytics Hub, data hub) ; « net », « svpc » en sont
        ev = {e["compte"]: e["indices"] for e in self.res["domain-seed"]["IAM-020"]["evidence"]}
        self.assertNotIn("domaine déduit du nom", ev[cd.DATAHUB])
        self.assertIn("domaine déduit du nom : network", ev[cd.NET])
        self.assertTrue(profiles.hits(profiles.tokens("prj-d-svpc-1a2b"), profiles.DOMAINS["network"][0]))
        self.assertFalse(profiles.hits(profiles.tokens("sa-tf-data-hub"), profiles.DOMAINS["network"][0]))

    def test_fabric_fast(self):
        net = {(cd.FNET, "roles/owner", f"dossier {cd.NETFOLDER}", "hors profil"): "rôle de base Owner ou Editor"}
        sec = {(cd.FSEC, "roles/owner", f"dossier {cd.SECFOLDER}", "hors profil"): "rôle de base Owner ou Editor"}
        owner = net | sec
        # dossiers Networking et Security : folderAdmin, logging.admin, projectCreator, tagUser du compte d'étape
        # attendus dans ses projets ; owner reste (rôle de base), relevé dans les projets de son dossier seulement
        self.assertEqual(self.rows("domain-landing"), net)
        self.assertEqual(self.rows("domain-security"), sec)
        # projet applicatif : les droits des comptes d'étape sur les dossiers des autres étapes relèvent de leurs
        # projets ; reste le droit à l'organisation
        self.assertEqual(self.rows("domain-teams"), {
            (cd.FNET, "roles/iam.serviceAccountTokenCreator", f"organisation {cd.FORG}", self.GAP):
                "hors du domaine déduit du nom : network ; usage d'autres comptes de service "
                "(iam.serviceAccounts.getAccessToken + iam.serviceAccounts.implicitDelegation)"})
        # projet d'outillage, projet d'origine des comptes d'étape : tous leurs droits ; buckets d'état et de sorties
        # attendus, pas la lecture des secrets
        self.assertEqual(self.rows("domain-iac"), owner | {
            (cd.FNET, "roles/secretmanager.secretAccessor", "projet", self.GAP):
                "hors du domaine déduit du nom : network ; lecture de données (secretmanager.versions.access)"})

    def test_calibration(self):
        """Permissions des rôles prédéfinis de Google de chaque domaine (et de tout compte Terraform) : attendues ;
        lecture de données des clés et secrets, déploiement, Compute hors pare-feu pour la sécurité : non."""
        g = {"role": "roles/x.admin", "scope": "organisation 1", "level": "organisation", "project": "",
             "target": "", "cond": False}
        inside = [("network", "administration", "servicedirectory.namespaces.delete"),
                  ("network", "administration", "ids.endpoints.delete"),
                  ("security", "administration", "compute.firewallPolicies.delete"),
                  ("security", "administration", "compute.regionSslPolicies.delete"),
                  ("security", "administration", "securitycentermanagement.operations.delete"),
                  ("security", "donnees", "logging.privateLogEntries.list"),
                  ("logging", "donnees", "logging.privateLogEntries.list"),
                  ("logging", "administration", "observability.buckets.delete"),
                  ("iam", "administration", "storage.buckets.setIamPolicy"),
                  ("billing", "donnees", "logging.privateLogEntries.list"),
                  ("projects", "garde-fous", "serviceusage.services.disable"),
                  ("logging", "structure", "resourcemanager.projects.create"),
                  ("security", "structure", "billing.resourceAssociations.create"),
                  ("iam", "administration", "resourcemanager.tagValueBindings.delete")]
        outside = [("network", "deploiement", "compute.instances.create"),
                   ("network", "donnees", "storage.objects.get"),
                   ("security", "donnees", "cloudkms.cryptoKeyVersions.useToDecrypt"),
                   ("security", "administration", "compute.instances.delete"),
                   ("logging", "donnees", "bigquery.tables.getData"),
                   ("iam", "structure", "resourcemanager.folders.create")]
        for d, k, p in inside + outside:
            x = {"email": "t@p.iam.gserviceaccount.com", "domains": [d]}
            self.assertEqual(profiles._in_domain(None, x, g, k, p, False), (d, k, p) in inside, (d, k, p))
        # état Terraform : stockage dans le projet d'origine seulement (state)
        x = {"email": "t@p.iam.gserviceaccount.com", "domains": ["network"]}
        self.assertTrue(profiles._in_domain(None, x, g, "donnees", "storage.objects.get", True))
        self.assertTrue(profiles._in_domain(None, x, g, "administration", "storagebatchoperations.jobs.delete", True))
        # rôle personnalisé sans permission sensible lue : catégorie seule
        self.assertTrue(profiles._in_domain(None, x, dict(g, role="organizations/1/roles/netAdmin"),
                                            "administration", "", False))
        self.assertFalse(profiles._in_domain(None, x, dict(g, role="roles/bigquery.admin"), "administration", "",
                                             False))


class Declarations(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ctx, cls.res = run(cp.build(), cp.DECLARED)
        cls.acc = {x["email"]: x for x in profiles.accounts(cls.ctx)}

    def test_declared_profiles(self):
        self.assertEqual(self.acc[cp.TFVM]["profile"], "iac-projet")
        self.assertEqual(self.acc[cp.TFVM]["conf"], "déclarée")
        self.assertFalse(self.acc[cp.TFVM]["conflict"])  # charge de travail déclarée (access)
        self.assertEqual(self.acc[cp.TF]["profile"], "iac-fondation")  # motif *@org-seed
        self.assertEqual(self.acc[cp.TF]["domains"], [])  # déclaré : pas de domaine déduit du nom
        self.assertEqual(self.acc[cp.DEV]["profile"], "runtime")
        self.assertNotIn(cp.sa("pending"), self.acc)

    def test_effects(self):
        rows = col(self.res["PE-006"], "compte", "droit", "écart")
        self.assertIn((cp.DEV, "roles/pubsub.subscriber", "hors périmètre"), rows)  # hors production → production
        self.assertNotIn((cp.TF, "roles/compute.networkAdmin", "hors domaine (à vérifier)"), rows)
        self.assertNotIn((cp.TFVM, "roles/resourcemanager.projectIamAdmin", "hors profil"), rows)
        acc = col(self.res["PE-007"], "compte", "principal")
        self.assertIn((cp.TF, cp.WIF_ALL), acc)  # pool entier : jamais prévu, même déclaré
        self.assertIn((cp.TF, "user:bob@example.com"), acc)  # liste access exhaustive
        self.assertNotIn((cp.TF, cp.WIF_INFRA), acc)
        self.assertIn("Déclarations sans compte correspondant dans ce projet : ghost@nowhere.iam.gserviceaccount.com.",
                      self.res["IAM-020"]["notes"])
        self.assertEqual(self.res["IAM-014"]["observed"], "1 SA externe(s) aux droits limités")

    def test_check_profiles(self):
        self.assertEqual(profiles.check_profiles(cp.DECLARED), [])
        errs = profiles.check_profiles({"a@b": {"profile": "terraform", "why": 3, "roles": "x", "rolez": []},
                                        "c@d": "x", " ": {}})
        self.assertEqual(errs, [
            "« identity_profiles » / a@b / profile : iac-fondation, iac-entite, iac-projet, cicd-app, "
            "inventaire-securite, break-glass, runtime, personnalise attendu",
            "« identity_profiles » / a@b / why : texte attendu (justification)",
            "« identity_profiles » / a@b / roles : liste de chaînes non vides attendue",
            "« identity_profiles » / a@b : clé(s) inconnue(s) : rolez",
            "« identity_profiles » / c@d : objet attendu (profile, why)",
            "« identity_profiles » : adresse de compte vide"])
        self.assertEqual(profiles.check_profiles([]), ["« identity_profiles » : objet attendu"])
        for bad in (["runtime"], {"k": 1}, 3, None):  # profil non textuel : erreur, pas d'exception
            self.assertEqual(len(profiles.check_profiles({"a@b": {"profile": bad, "why": "x"}})), 1)
        self.assertEqual(profiles.pending_profiles(cp.DECLARED), [cp.sa("pending")])
        self.assertNotIn(cp.sa("pending"), profiles.valid_profiles(cp.DECLARED))
        self.assertEqual(profiles.check_profiles({"a@b": {"profile": "runtime", "why": "x", "_indices": "y"}}), [])

    def test_proposals(self):
        ctx, _ = run(cp.build())
        props = profiles.proposals([ctx])
        self.assertEqual(set(props), {cp.MED, cp.LOW})
        self.assertEqual(props[cp.LOW], {"profile": "iac-projet", "why": "", "_confiance": "faible (à qualifier)",
                                         "_indices": profiles.SHAPE_PROJECT})
        ctx2, _ = run(cp.build(), {cp.MED: {"profile": "cicd-app", "why": "pipeline GitHub de l'application"}})
        self.assertEqual(set(profiles.proposals([ctx2])), {cp.LOW})


class Cli(unittest.TestCase):
    def test_mission_round_trip(self):
        with tempfile.TemporaryDirectory() as d:
            raw = os.path.join(d, "raw.json")
            with open(raw, "w", encoding="utf-8") as f:
                json.dump(cp.build(), f)
            m = os.path.join(d, "m.json")
            self.assertEqual(main(["--no-color", "report", raw, "--init-mission", m, "-o",
                                   os.path.join(d, "r.docx")]), 0)
            with open(m, encoding="utf-8") as f:
                mission = json.load(f)
            self.assertEqual(set(mission["identity_profiles"]), {cp.MED, cp.LOW})
            # propositions sans justification : ignorées, la fiche reste utilisable
            self.assertEqual(main(["--no-color", "analyze", raw, "-m", m, "--out", os.path.join(d, "a")]), 0)
            mission["identity_profiles"][cp.LOW]["why"] = "compte d'administration historique, à supprimer"
            mission["identity_profiles"][cp.LOW]["profile"] = "break-glass"
            with open(m, "w", encoding="utf-8") as f:
                json.dump(mission, f, ensure_ascii=False)
            self.assertEqual(main(["--no-color", "analyze", raw, "-m", m, "--out", os.path.join(d, "b")]), 0)
            with open(os.path.join(d, "b", "findings.json"), encoding="utf-8") as f:
                res = {r["id"]: r for r in json.load(f)["results"]}
            row = [e for e in res["IAM-020"]["evidence"] if e["compte"] == cp.LOW][0]
            self.assertEqual(row["fonction du compte"], "compte d'urgence")
            self.assertEqual(row["confiance"], "déclarée (fiche de mission)")
            # fiche invalide : refusée avant toute analyse
            with open(m, "w", encoding="utf-8") as f:
                json.dump({"identity_profiles": {"a@b": {"profile": "terraform", "why": "x"}}}, f)
            self.assertEqual(main(["--no-color", "analyze", raw, "-m", m, "--out", os.path.join(d, "c")]), 2)
            self.assertFalse(os.path.exists(os.path.join(d, "c")))


if __name__ == "__main__":
    unittest.main()
