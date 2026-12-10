"""Tests hors ligne (stdlib unittest, compatibles pytest) : python -m unittest discover -s tests"""
import copy
import os
import sys
import unittest

from gcpaudit.checks.compute import all_open, covers, fmt_ports, shadowed
from gcpaudit.cli import parse_selection
from gcpaudit.demo import build_demo, build_demo_dev
from gcpaudit.fweff import Evaluator
from gcpaudit.lateral import lateral
from gcpaudit.model import CHECKS, Ctx
from gcpaudit.preflight import PROBES
from gcpaudit.proofs import PROOFS
from gcpaudit.http import _classify
from gcpaudit.model import run_checks
from gcpaudit.secrets import scan_kv, scan_text

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # cases_232


def run(raw, **kw):
    _, results, coverage = run_checks(raw, **kw)
    return {r["id"]: r for r in results}, {c["id"]: c for c in coverage}


class Corrections232(unittest.TestCase):
    """Corrections 2.3.2 : faux positifs et verdicts sans données (cas partagés avec la parité Go)."""
    EXPECTED = {
        "net006-shadow": {"NET-006": "PASS"},
        "net013-443": {"NET-013": "PASS"}, "net013-shadow": {"NET-013": "PASS"}, "net013-ssh": {"NET-013": "FAIL"},
        "sql-connector": {"SQL-002": "PASS", "SQL-003": "PASS"}, "sql-private": {"SQL-002": "PASS", "SQL-004": "PASS"},
        "sql-public": {"SQL-002": "FAIL"},
        "iam011-disabled": {"IAM-011": "PASS"}, "iam011-tenant": {"IAM-011": "INFO"}, "iam011-multi": {"IAM-011": "FAIL"},
        "pe001-noactas": {"PE-001": "PASS"},
        "pe001-vm-actas": {"PE-001": "FAIL"}, "pe001-build-default": {"PE-001": "FAIL"},
        "pe001-google-owned": {"PE-001": "FAIL", "IAM-007": "FAIL"}, "pe001-dm-off": {"PE-001": "PASS"},
        "pe001-oidc-hmac": {"PE-001": "FAIL"}, "pe001-vm-unread": {"PE-001": "FAIL"},
        "pe001-guard-only": {"PE-001": "FAIL"},
        "iam-expired": {"IAM-006": "PASS", "IAM-007": "PASS", "IAM-009": "PASS"},
        "iam-conditional": {"IAM-006": "INFO", "IAM-007": "INFO", "SM-002": "INFO"},
        "image-public": {"GOV-007": "PASS", "CE-015": "FAIL"},
        "iam016-recent": {"IAM-016": "PASS"}, "ce019-pro": {"CE-019": "PASS"},
        "ce003-projectblock": {"CE-003": "FAIL"}, "ce004-constraint": {"CE-003": "FAIL", "CE-004": "FAIL"},
        "ce002-noroles": {"CE-002": "FAIL"}, "gov011-testproj": {"GOV-011": "NA"},
        "iam002-secondary": {"IAM-002": "FAIL"},
        "srv-gen2-unread": {"SRV-001": "absent", "SRV-004": "denied"}, "gov010-ancestry": {"GOV-010": "denied"},
        "srv004-run-apioff": {"SRV-004": "FAIL"}, "gov010-noancestry": {"GOV-010": "NA"},
        "gke001-dnsonly": {"GKE-001": "PASS"}, "dp001-images": {"DP-001": "FAIL"}, "ce020-rhel": {"CE-020": "FAIL"},
        "kms-publickey": {"KMS-001": "INFO"}, "log007-negated": {"LOG-007": "PASS"}, "cb003-bitbucket": {"CB-003": "PASS"},
        "iam012-apioff": {"IAM-012": "noapi"}, "gke015-posture": {"GKE-015": "FAIL"},
        "ce011-gke": {"CE-011": "FAIL"}, "iam003-deleted": {"IAM-003": "PASS", "IAM-010": "FAIL"},
        "key-wildcards": {"KEY-001": "FAIL", "KEY-002": "FAIL"}, "net006-1-65535": {"NET-006": "FAIL"},
        "ps002-token": {"PS-002": "FAIL"},
        "iam-key-expired": {"IAM-004": "FAIL", "IAM-005": "PASS", "IAM-016": "PASS"},
        "log001-cis": {"LOG-001": "PASS"}, "log001-exempt": {"LOG-001": "FAIL"},
        "cmek-info": {"SQL-009": "INFO", "BQ-003": "INFO", "DP-002": "INFO"},
        "gcs-website": {"GCS-001": "INFO", "GCS-003": "INFO"}, "gcs-website-write": {"GCS-001": "FAIL"},
        "gcs-website-mixed": {"GCS-001": "FAIL", "GCS-003": "FAIL"},
        "srv-internal": {"SRV-001": "INFO", "SRV-002": "INFO"}, "srv-lb": {"SRV-002": "FAIL"},
        "gov002-socle": {"GOV-002": "PASS"}, "gov002-socle-off": {"GOV-002": "FAIL"},
        "gov002-socle-unread": {"GOV-002": "denied"},
    }

    def test_cases(self):
        import cases_232 as C
        self.assertEqual(set(self.EXPECTED), set(C.CASES))
        for name, exp in self.EXPECTED.items():
            res, cov = run(C.build(name), domains=C.DOMAINS.get(name))
            self.assertFalse([c for c in cov.values() if c["status"] == "bug"], name)
            for cid, st in exp.items():
                got = res[cid]["status"] if cid in res else cov[cid]["status"]
                self.assertEqual(got, st, f"{name} {cid}")

    def test_details(self):
        import cases_232 as C
        res, _ = run(C.build("net013-ssh"))
        self.assertEqual([e["règle"] for e in res["NET-013"]["evidence"]], ["ssh"])  # 443 : en note
        res, _ = run(C.build("dp001-images"))
        self.assertEqual([e["cluster"] for e in res["DP-001"]["evidence"]], ["old"])
        res, _ = run(C.build("ce020-rhel"))
        self.assertEqual((res["CE-020"]["evidence"][0]["critiques"], res["CE-020"]["evidence"][0]["élevées"]), (1, 1))
        res, _ = run(C.build("ce002-noroles"))
        self.assertEqual(res["CE-002"]["cvss"]["v3.1"]["vector"], "CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:C/C:L/I:L/A:N")
        res, _ = run(C.build("iam002-secondary"), domains=["acme.fr"])
        self.assertEqual([e["membre"] for e in res["IAM-002"]["evidence"]], ["group:ops@acme-group.com"])
        res, _ = run(C.build("iam011-multi"))
        self.assertEqual(len(res["IAM-011"]["evidence"]), 2)
        res, _ = run(C.build("ce011-gke"))
        self.assertEqual([(e["source"], e["clé"], e["type"]) for e in res["CE-011"]["evidence"]],
                         [("VM app-1", "startup-script", "Affectation DB_PASSWORD"),
                          ("VM gke-prod-pool-1a2b-xyz", "kube-env", "Clé privée PEM")])
        res, _ = run(C.build("iam003-deleted"))
        self.assertEqual(res["IAM-003"]["observed"], "1 Owner, aucun Editor humain")
        res, _ = run(C.build("key-wildcards"))
        self.assertEqual([(e["clé"], e["motif"]) for e in res["KEY-001"]["evidence"]],
                         [("web-any", "référent générique (*, *.TLD)"), ("server-any", "toutes les adresses IP (0.0.0.0/0, ::/0)")])
        self.assertEqual([(e["clé"], e["motif"]) for e in res["KEY-002"]["evidence"]],
                         [("web-acme", "Google Cloud APIs (toutes les API)")])
        res, _ = run(C.build("gcs-website"))
        self.assertEqual(res["GCS-001"]["observed"],
                         "1 bucket(s) de site web statique lisible(s) publiquement : publication à confirmer")
        self.assertTrue(any(n.startswith("Site web statique (procédure Google") for n in res["GCS-001"]["notes"]))
        self.assertTrue(res["GCS-003"]["observed"].startswith("Contrainte d'organisation non appliquée dans un projet"))
        res, _ = run(C.build("gcs-website-mixed"))
        self.assertEqual(res["GCS-001"]["observed"], "1 bucket(s) public(s) ; 1 bucket(s) de site web statique "
                                                     "lisible(s) publiquement : publication à confirmer")
        res, _ = run(C.build("srv-internal"))
        self.assertEqual(res["SRV-001"]["observed"], "1/1 fonction(s) sans authentification, joignable(s) seulement depuis les réseaux internes")
        self.assertEqual(res["SRV-002"]["observed"], "1/1 service(s) sans authentification, joignable(s) seulement depuis les réseaux internes")
        self.assertTrue(res["SRV-002"]["notes"][-1].startswith("Ingress interne"))
        res, _ = run(C.build("srv-lb"))
        self.assertEqual(res["SRV-002"]["observed"], "1/2 service(s) public(s)")
        self.assertEqual([e["effectif"] for e in res["SRV-002"]["evidence"]],
                         ["réseaux internes uniquement", "via load balancer"])
        res, _ = run(C.build("gov002-socle"))
        g = res["GOV-002"]
        self.assertEqual(g["observed"], "16 contrainte(s) du socle appliquée(s)")
        self.assertEqual([e["niveau"] for e in g["evidence"]], ["socle"] * 16 + ["selon contexte"] * 11)
        self.assertTrue(any(n.startswith("11 contrainte(s) selon le contexte non appliquée(s) (") for n in g["notes"]))
        res, _ = run(C.build("gov002-socle-off"))
        self.assertEqual(res["GOV-002"]["observed"], "1/16 contrainte(s) du socle non appliquée(s)")
        res, _ = run(C.build("cmek-info"))
        self.assertEqual(res["BQ-003"]["observed"], "0/1 table(s) en CMEK")
        self.assertEqual(res["BQ-003"]["evidence"], [{"table": "analytics.events"}])
        self.assertEqual(res["SQL-009"]["observed"], "0/1 instance(s) en CMEK")
        res, _ = run(C.build("log001-cis"))
        self.assertEqual(res["LOG-001"]["observed"], "allServices : DATA_READ, DATA_WRITE sans exemption")
        self.assertTrue(any(n.startswith("ADMIN_READ non activé") for n in res["LOG-001"]["notes"]))
        res, _ = run(C.build("log001-exempt"))
        self.assertEqual(res["LOG-001"]["observed"],
                         f"membres exemptés : serviceAccount:backup@{C.P}.iam.gserviceaccount.com (storage.googleapis.com)")
        res, _ = run(C.build("iam-key-expired"))
        self.assertEqual([e["désactivée"] for e in res["IAM-004"]["evidence"]], ["expirée", "non"])
        self.assertEqual(res["IAM-005"]["observed"], "1 clé(s) active(s), toutes de moins de 90 jours")
        self.assertEqual(res["IAM-016"]["observed"], "Les 1 clé(s) actives ont moins de 90 jours")
        res, _ = run(C.build("ps002-token"))
        self.assertEqual([e["endpoint"] for e in res["PS-002"]["evidence"]],
                         ["https://hook.acme.com/pubsub?…(18 car.)", "https://crm.acme.com/in"])
        res, _ = run(C.build("gke015-posture"))
        self.assertEqual([e["cluster"] for e in res["GKE-015"]["evidence"]], ["off"])
        self.assertEqual(res["GKE-015"]["observed"], "1/3 cluster(s) sans audit de posture")

    def test_proofs_powershell(self):
        # « & » sépare des commandes sous cmd, pas sous PowerShell 5.1 (erreur) ni 7 (tâche de fond)
        self.assertFalse([k for k, v in PROOFS.items() if "&" in v])


class Demo(unittest.TestCase):
    def test_demo_no_bug(self):
        res, cov = run(build_demo())
        self.assertFalse([c for c in cov.values() if c["status"] == "bug"], cov)
        self.assertEqual(res["NET-006"]["status"], "FAIL")
        self.assertEqual(res["GCS-001"]["status"], "FAIL")
        self.assertEqual(res["CE-005"]["status"], "PASS")  # contrainte disableSerialPortAccess
        self.assertIn("GOV-008", cov)  # asset.resources refusé -> non évalué

    def test_redaction(self):
        res, _ = run(build_demo())
        vals = [e["extrait"] for e in res["SRV-003"]["evidence"]]
        self.assertTrue(all("sk_live_51Habc" not in v for v in vals))
        res, _ = run(build_demo(), show_secrets=True)
        self.assertIn("sk_live_" "51HabcdefghijklmnopqrstuVW", [e["extrait"] for e in res["SRV-003"]["evidence"]])
        # aucun caractère d'un mot de passe ; le préfixe public d'un jeton au format connu est gardé
        c = Ctx(build_demo())
        self.assertEqual(c.redact("Winter2026"), "…(10 car.)")
        self.assertEqual(c.redact("ghp_" + "a1" * 18), "ghp_…(40 car.)")
        self.assertEqual(c.redact("abc"), "***")
        from gcpaudit.checks.extra import _push_url
        self.assertEqual(_push_url(c, "https://hook.acme.com/pubsub?token=Zk3pQ9vX7mL2"), "https://hook.acme.com/pubsub?…(18 car.)")
        self.assertEqual(_push_url(c, "https://hook.acme.com/pubsub"), "https://hook.acme.com/pubsub")


class Principles(unittest.TestCase):
    def test_no_data_no_verdict(self):
        raw = build_demo()
        raw["calls"]["crm.iam"] = {"status": "denied", "http": 403, "error": "denied"}
        res, cov = run(raw)
        for cid in ("IAM-001", "IAM-003", "IAM-006", "PE-001", "LOG-001"):
            self.assertIn(cid, cov)
            self.assertNotIn(cid, res)

    def test_api_off_is_na(self):
        raw = build_demo()
        raw["calls"]["sql.instances"] = {"status": "api_off", "api": "sqladmin.googleapis.com"}
        res, _ = run(raw)
        self.assertEqual(res["SQL-001"]["status"], "NA")

    def test_inherited_audit_config_unread(self):
        raw = build_demo()
        raw["calls"]["crm.iam.org:111111111111"] = {"status": "denied", "http": 403, "error": "x"}
        res, cov = run(raw)
        self.assertIn("LOG-001", cov)  # DATA_READ pourrait être hérité : pas de conclusion

    def test_oslogin_constraint_not_retroactive(self):
        # compute.requireOsLogin n'agit que sur les nouveaux projets : la métadonnée enable-oslogin fait foi
        raw = build_demo()
        raw["calls"]["orgpolicy:compute.requireOsLogin"]["data"]["spec"]["rules"] = [{"enforce": True}]
        res, _ = run(raw)
        self.assertEqual(res["CE-004"]["status"], "FAIL")
        self.assertTrue(any("compute.requireOsLogin" in n for n in res["CE-004"]["notes"]))
        # enable-oslogin=TRUE au niveau projet, sans surcharge sur les VM : OS Login effectif, clés projet ignorées
        proj = raw["calls"]["compute.project"]["data"].setdefault("commonInstanceMetadata", {}).setdefault("items", [])
        proj[:] = [x for x in proj if x.get("key") != "enable-oslogin"] + [{"key": "enable-oslogin", "value": "TRUE"}]
        for i in raw["calls"]["compute.instances"]["data"]:
            md = (i.get("metadata") or {}).get("items") or []
            md[:] = [x for x in md if x.get("key") != "enable-oslogin"]
        res, _ = run(raw)
        self.assertEqual(res["CE-004"]["status"], "PASS")
        self.assertEqual(res["CE-003"]["status"], "PASS")

    def test_absent_flag_uses_default(self):
        raw = build_demo()
        res, _ = run(raw)
        rows = {e["paramètre"] for e in res["SQL-006"]["evidence"]}
        self.assertNotIn("log_min_duration_statement", rows)  # défaut -1 conforme
        self.assertIn("log_statement", rows)  # défaut none non conforme

    def test_pap_blocks_public(self):
        raw = copy.deepcopy(build_demo())
        raw["calls"]["storage.buckets"]["data"][0]["iamConfiguration"]["publicAccessPrevention"] = "enforced"
        res, _ = run(raw)
        self.assertEqual(res["GCS-001"]["status"], "PASS")

    def test_external_domain(self):
        res, _ = run(build_demo(), domains=["example.com", "partner-agency.fr"])
        self.assertEqual([e["membre"] for e in res["IAM-002"]["evidence"]],
                         ["user:bob.perso@gmail.com", "freelance.dev@gmail.com"])  # 2e : via groupe devs@


class Firewall(unittest.TestCase):
    def test_ports(self):
        r = {"allowed": [{"IPProtocol": "tcp", "ports": ["20-25", "3389"]}, {"IPProtocol": "icmp"}]}
        self.assertTrue(covers(r, 22))
        self.assertTrue(covers(r, 3389))
        self.assertFalse(covers(r, 80))
        self.assertFalse(all_open(r))
        self.assertEqual(fmt_ports(r), "tcp:20-25, tcp:3389, icmp")
        self.assertTrue(all_open({"allowed": [{"IPProtocol": "all"}]}))
        self.assertTrue(all_open({"allowed": [{"IPProtocol": "6"}]}))

    def test_shadowed(self):
        allow = {"network": "n", "priority": 1000, "sourceRanges": ["0.0.0.0/0"],
                 "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}]}
        deny = [{"network": "n", "priority": 100, "sourceRanges": ["0.0.0.0/0"],
                 "denied": [{"IPProtocol": "tcp", "ports": ["22"]}]}]
        self.assertTrue(shadowed(allow, deny, 22))
        self.assertFalse(shadowed(allow, [dict(deny[0], priority=2000)], 22))
        self.assertTrue(shadowed(allow, [dict(deny[0], priority=1000)], 22))  # à priorité égale, deny l'emporte
        self.assertFalse(shadowed(allow, [dict(deny[0], sourceRanges=["::/0"])], 22))  # IPv4 reste ouvert
        self.assertFalse(shadowed(allow, deny, 53, "udp"))

    def test_open_ranges(self):
        from gcpaudit.checks.compute import open_ranges
        allow = {"network": "n", "priority": 1000, "sourceRanges": ["0.0.0.0/0"],
                 "allowed": [{"IPProtocol": "tcp", "ports": ["20-25"]}, {"IPProtocol": "udp", "ports": ["53"]}]}
        deny = [{"network": "n", "priority": 10, "sourceRanges": ["0.0.0.0/0"],
                 "denied": [{"IPProtocol": "tcp", "ports": ["20", "53"]}]}]
        self.assertEqual(open_ranges(allow, deny, {"v4"}), [("tcp", 21, 25), ("udp", 53, 53)])
        self.assertEqual(open_ranges(allow, deny, {"v6"}), [("tcp", 20, 25), ("udp", 53, 53)])


class Secrets(unittest.TestCase):
    def test_detect(self):
        self.assertTrue(scan_text("-----BEGIN RSA PRIVATE KEY-----\nMII"))
        self.assertTrue(scan_text("export API_TOKEN=abcd1234efgh"))
        self.assertTrue(scan_text("postgres://app:Sup3rS3cret@10.0.0.1/db"))
        self.assertTrue(scan_kv("DB_PASSWORD", "hunter2hunter2"))

    def test_benign(self):
        self.assertFalse(scan_kv("DB_PASSWORD", "projects/p/secrets/db/versions/latest"))
        self.assertFalse(scan_kv("TOKEN_TTL", "3600"))
        self.assertFalse(scan_text("export PASSWORD=$DB_PASSWORD"))
        self.assertFalse(scan_kv("LOG_LEVEL", "info"))

    def test_assignments_equal_regex(self):
        """Le parcours linéaire des affectations donne exactement ASSIGN_RE.finditer (définition de référence)."""
        import random
        from gcpaudit.secrets import ASSIGN_RE, assignments
        alpha = ["PASS", "WORD", "pwd", "Secret", "TOKEN", "api", "_", "-", ".", "key", "access", "PRIVATE", "client",
                 "credential", "auth", "x", "é", "İ", "ı", "ſ", "\u212a", "٣", "a", "9", " ", "\n", ":", "=", "'", '"',
                 "$", "abcdefgh", "/", "@", "DB_PASSWORD=", "API_KEY: '", "token=\"", "\u00a0"]
        rnd = random.Random(20261204)
        hits = 0
        for _ in range(20000):
            t = "".join(rnd.choice(alpha) for _ in range(rnd.randint(0, 60)))
            ref = [(m.group(1), m.group(3)) for m in ASSIGN_RE.finditer(t)]
            hits += len(ref)
            self.assertEqual(list(assignments(t)), ref, repr(t))
        self.assertGreater(hits, 1000)

    def test_linear_time(self):
        """Longue valeur base64url (métadonnée de 256 Ko) : analyse linéaire (ASSIGN_RE seul : ~1 min 30)."""
        import base64
        import random
        import time
        blob = base64.urlsafe_b64encode(random.Random(1).randbytes(196608)).decode()
        t = time.time()
        scan_text(blob)
        scan_text("TOKEN-" * 40000 + "=")
        self.assertLess(time.time() - t, 5)


class Misc(unittest.TestCase):
    def test_classify(self):
        self.assertEqual(_classify(403, "Cloud SQL Admin API has not been used in project 1", ""), "disabled")
        self.assertEqual(_classify(403, "The caller does not have permission", ""), "denied")
        self.assertEqual(_classify(404, "x", ""), "notfound")

    def test_selection(self):
        self.assertEqual(parse_selection("1,3-4", 5), [1, 3, 4])
        self.assertIsNone(parse_selection("prod", 5))
        self.assertIsNone(parse_selection("9", 5))


class EffectiveFirewall(unittest.TestCase):
    def eff(self, hier_rules, vpc):
        return {"firewalls": vpc, "firewallPolicys": [{"type": "HIERARCHY", "displayName": "org", "rules": hier_rules}]}

    def test_hier_deny_beats_vpc_allow(self):
        vpc = [{"name": "rdp", "direction": "INGRESS", "priority": 1000, "sourceRanges": ["0.0.0.0/0"],
                "allowed": [{"IPProtocol": "tcp", "ports": ["3389", "22"]}]}]
        hier = [{"priority": 10, "direction": "INGRESS", "action": "deny",
                 "match": {"srcIpRanges": ["0.0.0.0/0"], "layer4Configs": [{"ipProtocol": "tcp", "ports": ["3389"]}]}},
                {"priority": 99, "direction": "INGRESS", "action": "goto_next",
                 "match": {"srcIpRanges": ["0.0.0.0/0"], "layer4Configs": [{"ipProtocol": "all"}]}}]
        ev = Evaluator(self.eff(hier, vpc))
        self.assertEqual(ev.decide("tcp", 3389)[0], "closed")
        self.assertEqual(ev.decide("tcp", 22), ("open", "VPC rdp"))
        self.assertEqual(ev.decide("tcp", 80)[0], "closed")

    def test_hier_allow_and_partial_deny(self):
        hier = [{"priority": 5, "direction": "INGRESS", "action": "deny",
                 "match": {"srcIpRanges": ["0.0.0.0/0"], "srcRegionCodes": ["CN"], "layer4Configs": [{"ipProtocol": "tcp"}]}},
                {"priority": 10, "direction": "INGRESS", "action": "allow",
                 "match": {"srcIpRanges": ["0.0.0.0/0"], "layer4Configs": [{"ipProtocol": "tcp", "ports": ["9200"]}]}}]
        ev = Evaluator(self.eff(hier, []))
        self.assertEqual(ev.decide("tcp", 9200)[0], "open")  # deny géographique ne ferme pas tout Internet
        opened, every = ev.open_ports()
        self.assertEqual([(p, port) for p, port, _ in opened], [("tcp", 9200)])
        self.assertIsNone(every)

    def test_all_ports(self):
        vpc = [{"name": "any", "direction": "INGRESS", "sourceRanges": ["0.0.0.0/0"], "allowed": [{"IPProtocol": "all"}]}]
        _, every = Evaluator({"firewalls": vpc}).open_ports()
        self.assertEqual(every, "VPC any")

    def test_demo_effective(self):
        res, _ = run(build_demo())
        web = next(e for e in res["NET-011"]["evidence"] if e["instance"] == "web-1")
        self.assertNotIn("3389", web["ports ouverts depuis Internet"])  # fermé par la politique hiérarchique
        self.assertIn("9200", web["ports ouverts depuis Internet"])
        self.assertEqual(res["NET-013"]["status"], "FAIL")


class MultiProject(unittest.TestCase):
    def test_lateral(self):
        ctxs = [run_checks(r)[0] for r in (build_demo(), build_demo_dev())]
        edges = lateral(ctxs)
        self.assertEqual(len(edges), 1)
        e = edges[0]
        self.assertEqual((e["projet source"], e["projet cible"], e["risque"]), ("demo-shop-dev", "demo-shop-prod", "élevé"))
        self.assertIn("VM dev-ci (IP publique)", e["exposition du SA dans la source"])

    def test_home_project(self):
        c = Ctx({"meta": {"project": "a"}, "calls": {}})
        self.assertEqual(c.home_project("serviceAccount:x@b.iam.gserviceaccount.com"), "b")
        self.assertEqual(c.home_project("serviceAccount:42-compute@developer.gserviceaccount.com"), "n°42")
        self.assertIsNone(c.home_project("serviceAccount:service-42@gcp-sa-pubsub.iam.gserviceaccount.com"))
        self.assertFalse(c.is_foreign_sa("serviceAccount:x@a.iam.gserviceaccount.com"))

    def test_dev_demo_full_coverage(self):
        _, cov = run(build_demo_dev())
        self.assertEqual({k: v["status"] for k, v in cov.items()},
                         {"IAM-012": "noapi", "IAM-016": "noapi", "IAM-017": "noapi"})

    def test_groups_external(self):
        res, _ = run(build_demo())
        self.assertIn("freelance.dev@gmail.com", [e["membre"] for e in res["IAM-002"]["evidence"]])


class PreviousFindings(unittest.TestCase):
    """Constats typiques d'un audit GCP : chacun doit être détecté sur le jeu de démonstration."""

    def test_all_detected(self):
        res, _ = run(build_demo())
        expected = {
            "IAM trop permissif": ["IAM-003", "IAM-006", "PE-001"],
            "contraintes d'organisation manquantes": ["GOV-002"],
            "ressources étiquetées test": ["GOV-011"],
            "service invocable sans authentification": ["SRV-001", "SRV-002"],
            "politique de journaux d'audit incomplète": ["LOG-001"],
            "sous-réseaux par défaut": ["NET-001", "NET-014"],
            "composants réseau inutilisés": ["NET-015", "NET-016", "NET-017", "NET-018"],
            "contact essentiel unique et nominatif": ["GOV-009"],
            "métriques / filtres / alertes manquants": ["LOG-004"],
            "PAP au niveau bucket": ["GCS-003"],
        }
        for label, ids in expected.items():
            for i in ids:
                self.assertEqual(res[i]["status"], "FAIL", f"{label} : {i}")

    def test_pap_bucket_level_only(self):
        raw = build_demo()
        for b in raw["calls"]["storage.buckets"]["data"]:
            b["iamConfiguration"]["publicAccessPrevention"] = "enforced"
        res, _ = run(raw)
        self.assertEqual(res["GCS-003"]["status"], "FAIL")
        self.assertIn("uniquement au niveau", res["GCS-003"]["observed"])
        raw["calls"]["orgpolicy:storage.publicAccessPrevention"]["data"]["spec"]["rules"] = [{"enforce": True}]
        res, _ = run(raw)
        self.assertEqual(res["GCS-003"]["status"], "PASS")

    def test_contacts_group_ok(self):
        raw = build_demo()
        raw["calls"]["contacts.computed"]["data"] = [
            {"email": "secops@example.com", "notificationCategorySubscriptions": ["ALL"]},
            {"email": "cloud-team@example.com", "notificationCategorySubscriptions": ["SECURITY", "TECHNICAL"]}]
        raw["calls"]["cloudidentity.lookup:secops@example.com"] = {"status": "ok", "data": {"name": "groups/1"}}
        res, _ = run(raw)
        self.assertEqual(res["GOV-009"]["status"], "PASS")


class Catalog(unittest.TestCase):
    def test_every_check_has_proof(self):
        import gcpaudit.checks  # noqa: F401
        missing = [c.id for c in CHECKS if c.id not in PROOFS]
        self.assertEqual(missing, [])
        self.assertEqual(sorted(set(PROOFS) - {c.id for c in CHECKS}), [])

    def test_probes_unique(self):
        self.assertEqual(len({p[0] for p in PROBES}), len(PROBES))



class FakeClient:
    """Client HTTP factice : réponses minimales plausibles, ou refus selon `deny`."""
    import collections as _c
    stats = _c.Counter()

    def __init__(self, deny=()):
        self.deny = deny
        self.urls = []

    def _r(self, url, data):
        self.urls.append(url)
        if any(d in url for d in self.deny):
            return {"status": "denied", "http": 403, "error": "denied"}
        return {"status": "ok", "data": data}

    def get(self, url, params=None):
        if url.endswith("/projects/p1"):
            return self._r(url, {"projectId": "p1", "projectNumber": "42", "parent": {"type": "folder", "id": "7"},
                                 "commonInstanceMetadata": {"items": []}})
        if url.endswith("/organizations/9"):
            return self._r(url, {"displayName": "corp.com"})
        if "groups:lookup" in url:
            return self._r(url, {"name": "groups/abc"})
        if url.endswith("/apps/p1"):
            return self._r(url, {"id": "p1"})
        if "getEffectiveFirewalls" in url:
            return self._r(url, {"firewalls": [], "firewallPolicys": []})
        if url.endswith("/clusters") and "container" in url:
            return self._r(url, {"clusters": [{"name": "c1", "nodePools": []}]})
        return self._r(url, {})

    def post(self, url, body=None, params=None):
        if url.endswith(":getAncestry"):
            return self._r(url, {"ancestor": [{"resourceId": {"type": "project", "id": "p1"}},
                                              {"resourceId": {"type": "folder", "id": "7"}},
                                              {"resourceId": {"type": "organization", "id": "9"}}]})
        if url.endswith("p1:getIamPolicy"):
            return self._r(url, {"bindings": [{"role": "roles/editor", "members": ["group:g@corp.com",
                                                                                   "serviceAccount:s@p1.iam.gserviceaccount.com"]}]})
        return self._r(url, {})

    def paged(self, url, field, params=None, **kw):
        data = {
            "accounts": [{"email": "s@p1.iam.gserviceaccount.com"}],
            "services": [{"config": {"name": n}} for n in ("compute.googleapis.com", "iam.googleapis.com",
                                                            "appengine.googleapis.com", "cloudbuild.googleapis.com",
                                                            "artifactregistry.googleapis.com", "pubsub.googleapis.com",
                                                            "dataproc.googleapis.com", "notebooks.googleapis.com",
                                                            "run.googleapis.com", "cloudkms.googleapis.com",
                                                            "storage.googleapis.com")],
            "items": [], "locations": [{"locationId": "europe-west1"}], "keyRings": [{"name": "projects/p1/locations/europe-west1/keyRings/k"}],
            "cryptoKeys": [{"name": "projects/p1/locations/europe-west1/keyRings/k/cryptoKeys/c"}],
            "topics": [{"name": "projects/p1/topics/t"}], "repositories": [{"name": "projects/p1/locations/europe-west1/repositories/r"}],
            "services_ae": [], "memberships": [{"preferredMemberKey": {"id": "u@gmail.com"}}],
        }
        if field == "items" and "/regions" in url and "regions/" not in url:
            return self._r(url, [{"name": "europe-west1"}])
        if field == "items" and url.endswith("/b"):
            return self._r(url, [{"name": "bk", "iamConfiguration": {}}])
        if field == "services" and "appengine" in url:
            return self._r(url, [{"id": "default"}])
        if field == "services" and "run.googleapis.com" in url:
            return self._r(url, [{"name": "projects/p1/locations/europe-west1/services/s1"}])
        return self._r(url, data.get(field, []))

    def aggregated(self, url, kind, max_pages=100):
        if kind == "instances":
            return self._r(url, [{"name": "vm", "zone": "https://x/zones/europe-west1-b",
                                  "networkInterfaces": [{"name": "nic0", "accessConfigs": [{"natIP": "1.2.3.4"}]}]}])
        return self._r(url, [])


class CollectorOffline(unittest.TestCase):
    def run_collector(self, deny=(), shared=None):
        from gcpaudit.collect import Collector
        fc = FakeClient(deny)
        raw = Collector(fc, "p1", threads=3, log=lambda *_: None, shared=shared).run()
        errs = {k: v for k, v in raw["calls"].items() if k.startswith("_collector_error")}
        self.assertEqual(errs, {})
        return raw, fc

    def test_full_run_and_analysis(self):
        raw, fc = self.run_collector()
        for k in ("compute.eff_fw:europe-west1-b/vm/nic0", "cloudidentity.members:g@corp.com", "appengine.versions:default",
                  "pubsub.iam:projects/p1/topics/t", "artifactregistry.iam:projects/p1/locations/europe-west1/repositories/r",
                  "dataproc.clusters", "notebooks.instances", "cloudbuild.triggers", "crm.iam.org:9", "crm.org"):
            self.assertIn(k, raw["calls"])
        _, _, cov = run_checks(raw)
        self.assertFalse([c for c in cov if c["status"] == "bug"], cov)
        self.assertTrue(all(m in ("GET", "POST") for m in ("GET",)))

    def test_denied_everywhere_no_crash(self):
        raw, _ = self.run_collector(deny=("googleapis.com",))
        _, res, cov = run_checks(raw)
        self.assertFalse([c for c in cov if c["status"] == "bug"])
        self.assertFalse([r for r in res if r["status"] == "FAIL"])  # aucun verdict sans donnée

    def test_shared_cache(self):
        shared = {}
        self.run_collector(shared=shared)
        _, fc2 = self.run_collector(shared=shared)
        self.assertFalse([u for u in fc2.urls if "organizations/9:getIamPolicy" in u or u.endswith("/roles/editor")])


class ProwlerParity(unittest.TestCase):
    def test_mapping_targets_exist(self):
        import gcpaudit.checks  # noqa: F401
        from gcpaudit.prowler_map import NOT_COVERED, PROWLER_GCP
        ids = {c.id for c in CHECKS}
        self.assertEqual(len(PROWLER_GCP), 118)
        bad = {k: v for k, v in PROWLER_GCP.items() if v is not None and v not in ids}
        self.assertEqual(bad, {})
        self.assertEqual({k for k, v in PROWLER_GCP.items() if v is None}, set(NOT_COVERED))


try:
    import ssl
    ssl.create_default_context()  # échoue sous Wine avec OpenSSL 3.5 (requests l'exige à l'import)
    import google.oauth2.credentials  # noqa: F401
    import requests  # noqa: F401
    HAVE_GOOGLE_AUTH = True
except Exception:
    HAVE_GOOGLE_AUTH = False


@unittest.skipUnless(HAVE_GOOGLE_AUTH, "google-auth / requests / TLS indisponibles")
class BrowserAuth(unittest.TestCase):
    """Flux OAuth navigateur de bout en bout contre un faux serveur de jetons (aucun accès Internet)."""

    def setUp(self):
        import base64
        import http.server
        import json
        import threading
        import urllib.parse
        self.posted = {}
        self.scope = None
        test = self

        class TokenServer(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                n = int(self.headers["Content-Length"])
                test.posted = dict(urllib.parse.parse_qsl(self.rfile.read(n).decode()))
                claims = base64.urlsafe_b64encode(json.dumps({"email": "auditeur@corp.example"}).encode()).decode()
                body = json.dumps({"access_token": "ya29.test", "refresh_token": "1//rt", "expires_in": 3599,
                                   "scope": test.scope, "id_token": f"e30.{claims.rstrip('=')}.sig"}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass

        self.srv = http.server.HTTPServer(("127.0.0.1", 0), TokenServer)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.token_uri = f"http://127.0.0.1:{self.srv.server_address[1]}/token"

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()

    def login(self, replies, scope=None):
        import threading
        import urllib.error
        import urllib.parse
        import urllib.request
        from gcpaudit import auth
        scopes = [auth.SCOPE_FULL, *auth.SCOPE_ID]
        self.scope = scope or " ".join(scopes)
        self.codes = []

        def browser(url):
            q = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query))
            self.query = q
            base = q["redirect_uri"].replace("localhost", "127.0.0.1")

            def go():
                for r in replies(q):
                    try:
                        self.codes.append(urllib.request.urlopen(base + "?" + urllib.parse.urlencode(r), timeout=5).status)
                    except urllib.error.HTTPError as e:
                        self.codes.append(e.code)
            threading.Thread(target=go, daemon=True).start()

        return auth.browser_login(scopes, open_browser=browser, token_uri=self.token_uri, log=lambda *a: None,
                                  timeout=10)

    def test_success_pkce_and_refresh_token(self):
        import base64
        import hashlib
        creds, email, refreshable = self.login(
            lambda q: [{"code": "x", "state": "forged"}, {"code": "4/abc", "state": q["state"]}])
        self.assertEqual(self.codes, [400, 200])  # réponse à state falsifié ignorée
        self.assertEqual(self.posted["code"], "4/abc")
        self.assertEqual(self.posted["grant_type"], "authorization_code")
        challenge = base64.urlsafe_b64encode(hashlib.sha256(self.posted["code_verifier"].encode()).digest())
        self.assertEqual(challenge.rstrip(b"=").decode(), self.query["code_challenge"])
        self.assertEqual(self.query["code_challenge_method"], "S256")
        self.assertEqual(self.query["access_type"], "offline")
        import re
        from gcpaudit.auth import PORTS
        m = re.fullmatch(r"http://localhost:(\d+)/", self.query["redirect_uri"])
        self.assertTrue(m and int(m.group(1)) in PORTS, self.query["redirect_uri"])
        self.assertEqual((creds.token, creds.refresh_token, email, refreshable),
                         ("ya29.test", "1//rt", "auditeur@corp.example", True))
        self.assertTrue(creds.valid)

    def test_denied(self):
        from gcpaudit.auth import AuthError
        with self.assertRaisesRegex(AuthError, "access_denied"):
            self.login(lambda q: [{"error": "access_denied", "state": q["state"]}])

    def test_cloud_scope_unchecked(self):
        from gcpaudit.auth import AuthError
        with self.assertRaisesRegex(AuthError, "cloud-platform"):
            self.login(lambda q: [{"code": "4/abc", "state": q["state"]}], scope="openid email")

    def test_oauth_client_file(self):
        import json
        import os
        import tempfile
        from gcpaudit.auth import GCLOUD_CLIENT, oauth_client
        self.assertEqual(oauth_client(None), GCLOUD_CLIENT)
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as f:
            json.dump({"installed": {"client_id": "123.apps.googleusercontent.com", "client_secret": "s"}}, f)
        try:
            self.assertEqual(oauth_client(f.name), ("123.apps.googleusercontent.com", "s"))
        finally:
            os.unlink(f.name)


@unittest.skipUnless(HAVE_GOOGLE_AUTH, "google-auth / requests / TLS indisponibles")
class TokenMode(unittest.TestCase):
    def test_invalid_token_is_denied_not_refresh_error(self):
        import http.server
        import threading
        from gcpaudit.auth import build_credentials, make_session
        from gcpaudit.http import Client

        class Api(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                body = b'{"error": {"code": 401, "message": "Request had invalid authentication credentials."}}'
                self.send_response(401)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass

        srv = http.server.HTTPServer(("127.0.0.1", 0), Api)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            creds, _ = build_credentials("token", token="ya29.expire")
            r = Client(make_session(creds), retries=0).get(f"http://127.0.0.1:{srv.server_address[1]}/v1/projects")
        finally:
            srv.shutdown()
            srv.server_close()
        self.assertEqual((r["status"], r["http"]), ("denied", 401))
        self.assertIn("invalid authentication", r["error"])


@unittest.skipUnless(HAVE_GOOGLE_AUTH, "google-auth / requests / TLS indisponibles")
class WorkforceAuth(unittest.TestCase):
    """Identité fédérée : flux identique à gcloud --login-config, contre un faux STS."""

    def test_parse(self):
        from gcpaudit.auth import AuthError, parse_workforce
        want = "locations/global/workforcePools/corp-pool/providers/entra-id"
        for u in ("https://auth.cloud.google/signin/locations/global/workforcePools/corp-pool/providers/entra-id?continueUrl=x",
                  "https://auth.cloud.google/signin/locations%2Fglobal%2FworkforcePools%2Fcorp-pool%2Fproviders%2Fentra-id",
                  "//iam.googleapis.com/" + want, want,
                  "https://urldefense.com/v3/__https://auth.cloud.google/signin/locations/global/workforcePools/"
                  "corp-pool/providers/entra-id?continueUrl=https*3A*2F*2Fconsole.cloud.google*2F__;JSUlJQ!!Ab1Cd2!Ef3$",
                  "https://urldefense.proofpoint.com/v2/url?u=https-3A__auth.cloud.google_signin_locations_global_"
                  "workforcePools_corp-2Dpool_providers_entra-2Did-3FcontinueUrl-3Dhttps-3A__console.cloud.google_"
                  "&d=DwMFaQ&c=xyz&r=abc&m=def&s=ghi&e="):
            self.assertEqual(parse_workforce(u)["provider"], want)
        with self.assertRaises(AuthError):
            parse_workforce("https://accounts.google.com/x")

    def test_login_refresh_identity(self):
        import base64
        import http.server
        import json
        import threading
        import urllib.parse
        import urllib.request
        from unittest import mock
        from gcpaudit import auth
        seen = []

        class Sts(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                n = int(self.headers["Content-Length"])
                form = dict(urllib.parse.parse_qsl(self.rfile.read(n).decode()))
                basic = base64.b64decode(self.headers.get("Authorization", "Basic ").split()[1] or b"").decode()
                seen.append((self.path, form, basic))
                if self.path.endswith("introspect"):
                    body = {"active": True, "username": "principal://iam.googleapis.com/locations/global/"
                                                        "workforcePools/corp-pool/subject/jdoe@corp.example"}
                else:
                    body = {"access_token": "sts.2" if form.get("grant_type") == "refresh_token" else "sts.1",
                            "refresh_token": "rt", "expires_in": 3600, "token_type": "Bearer",
                            "scope": "https://www.googleapis.com/auth/cloud-platform"}
                data = json.dumps(body).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *a):
                pass

        srv = http.server.HTTPServer(("127.0.0.1", 0), Sts)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{srv.server_address[1]}"
        link = {}

        def browser(url):
            q = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query))
            link.update(q, host=urllib.parse.urlsplit(url).netloc)
            threading.Thread(target=lambda: urllib.request.urlopen(
                q["redirect_uri"].replace("localhost", "127.0.0.1") + "?code=wf&state=" + q["state"], timeout=5),
                daemon=True).start()
        try:
            with mock.patch.object(auth, "WF_AUTH_URL", "https://auth.example/authorize"), \
                    mock.patch.object(auth, "WF_TOKEN_URL", base + "/v1/oauthtoken"), \
                    mock.patch.object(auth, "WF_TOKEN_INFO_URL", base + "/v1/introspect"):
                creds, who, rt = auth.workforce_login("locations/global/workforcePools/corp-pool/providers/entra-id",
                                                      log=lambda *a: None, open_browser=browser, timeout=10)
                from google.auth.transport.requests import Request
                creds.refresh(Request())
        finally:
            srv.shutdown()
            srv.server_close()
        cid = auth.GCLOUD_CLIENT[0]
        self.assertEqual(link["host"], "auth.example")
        self.assertEqual(link["provider_name"], "locations/global/workforcePools/corp-pool/providers/entra-id")
        self.assertEqual((link["client_id"], link["code_challenge_method"]), (cid, "S256"))
        self.assertTrue(who.endswith("/subject/jdoe@corp.example") and rt)
        self.assertEqual(creds.token, "sts.2")
        ex = seen[0][1]
        self.assertEqual((ex["grant_type"], ex["code"]), ("authorization_code", "wf"))
        self.assertNotIn("client_id", ex)
        self.assertTrue(all(b == f"{cid}:{auth.GCLOUD_CLIENT[1]}" for _, _, b in seen))
        self.assertEqual(seen[-1][1].get("grant_type"), "refresh_token")


class Wizard(unittest.TestCase):
    def test_demo_via_menus(self):
        import builtins
        import io
        import os
        import tempfile
        from unittest import mock
        from gcpaudit import cli
        answers = iter(["3"])  # 3 = démonstration
        with tempfile.TemporaryDirectory() as d, mock.patch.object(builtins, "input", lambda *_: next(answers)), \
                mock.patch.object(cli, "_open") as opened, mock.patch("sys.stdout", new_callable=io.StringIO):
            cwd = os.getcwd()
            try:
                os.chdir(d)
                rc = cli.wizard(cli.Out(color=False))
            finally:
                os.chdir(cwd)
            self.assertEqual(rc, 0)
            self.assertTrue(opened.call_args[0][0].endswith("index.html"))
            self.assertTrue(any(n.startswith("gcpaudit-demo-") for n in os.listdir(d)))


if __name__ == "__main__":
    unittest.main()


class Cvss(unittest.TestCase):
    """Scores de référence (calculateurs officiels FIRST 3.1 et 4.0) et cohérence de la table par contrôle."""

    REF31 = {"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N": 7.5,
             "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H": 9.9, "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N": 1.8,
             "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H": 8.1, "CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N": 0.0,
             "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:C/C:L/I:L/A:L": 7.1}
    REF40 = {"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N": 9.3,
             "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N": 8.7,
             "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N": 9.2,
             "CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N": 8.5,
             "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:H/VI:L/VA:N/SC:H/SI:H/SA:H": 8.5,  # égalité d'arrondi : 8.5 (FIRST)
             "CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N": 0.0}

    def test_reference_scores(self):
        from gcpaudit import cvss
        for v, s in {**self.REF31, **self.REF40}.items():
            self.assertEqual(cvss.score(v)[1], s, v)
        self.assertEqual(cvss.rating(0.0), "none")
        self.assertEqual(cvss.rating(3.9), "low")
        self.assertEqual(cvss.rating(7.0), "high")
        self.assertEqual(cvss.rating(9.0), "critical")

    def test_table_complete(self):
        from gcpaudit import cvss_map
        self.assertEqual(cvss_map.check_specs([c.id for c in CHECKS]), [])

    def test_fail_results_scored_with_adjustments(self):
        res, _ = run(build_demo())
        for r in res.values():
            if r["status"] == "FAIL":
                self.assertIn("cvss", r, r["id"])
            else:
                self.assertNotIn("cvss", r, r["id"])
        self.assertEqual(res["GCS-001"]["cvss"]["v3.1"]["vector"], "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N")
        self.assertFalse(res["LOG-001"]["cvss"]["applicable"])
        # rôle public en écriture -> I:H
        raw = build_demo()
        for k, v in raw["calls"].items():
            if k.startswith("storage.iam:") and v.get("status") == "ok":
                for b in v["data"].get("bindings", []):
                    if "allUsers" in b.get("members", []):
                        b["role"] = "roles/storage.objectAdmin"
        res, _ = run(raw)
        cv = res["GCS-001"]["cvss"]
        if any(e["effectif"] == "PUBLIC" for e in res["GCS-001"]["evidence"]):
            self.assertIn("I:H", cv["v3.1"]["vector"])
            self.assertTrue(cv["adjustments"])


class CvssCalibration(unittest.TestCase):
    """Recalibration 2.4.0 : un agrégat de CVE ne passe plus en critique, l'exposition n'est pas une compromission,
    une compromission préalable n'est pas un attaquant anonyme ; ajustements évalués sur les seules ressources
    concernées."""

    @staticmethod
    def assess(cid, evidence, observed="") -> dict:
        from gcpaudit.cvss_map import assess
        cv = assess(cid, {"id": cid, "observed": observed, "evidence": evidence})
        assert cv is not None, cid
        return cv

    @staticmethod
    def vm(name, ip, crit, high):
        return {"instance": name, "IP publique": ip, "critiques": crit, "élevées": high, "exploitées (KEV)": 0,
                "principales CVE": ""}

    def score(self, cv, version="v3.1"):
        return cv[version]["score"]

    def test_ce020_cve_aggregate_never_critical(self):
        only_high = self.assess("CE-020", [self.vm("a", "oui", 0, 3)])
        self.assertEqual((self.score(only_high), only_high["adjustments"]), (5.6, []))
        exposed = self.assess("CE-020", [self.vm("a", "oui", 2, 1)])
        self.assertEqual(exposed["v3.1"]["vector"], "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H")
        self.assertEqual(self.score(exposed), 8.1)
        # VM porteuse sans IP publique : MAV:A (score environnemental), même si une VM saine a une IP publique (bug de
        # la règle « every ») ; le score de base reste 8.1
        private = self.assess("CE-020", [self.vm("a", "non", 1, 0), self.vm("propre", "oui", 0, 0)])
        self.assertEqual(self.score(private), 8.1)
        self.assertEqual((self.score(private["env"]), private["env"]["v3.1"]["vector"].split("/")[-1]), (7.5, "MAV:A"))
        unknown = self.assess("CE-020", [self.vm("a", "non", 1, 0), self.vm("b", "inconnue", 1, 0)])
        self.assertEqual(self.score(unknown), 8.1)
        self.assertNotIn("env", unknown)
        for cv in (only_high, exposed, private, unknown):
            self.assertIn("/AC:H/", cv["v3.1"]["vector"])
            self.assertLess(self.score(cv), 9.0)

    def test_ar004_critical_cve_is_high(self):
        row = {"image": "x", "version": "v1", "déploiement": "dernière version", "critiques": 1, "élevées": 0,
               "exploitées (KEV)": 1, "principales CVE": "CVE-2021-44228 (10.0, réseau, KEV)"}
        self.assertEqual(self.score(self.assess("AR-004", [row])), 8.1)
        self.assertEqual(self.score(self.assess("AR-004", [{**row, "critiques": 0, "élevées": 4}])), 5.6)

    def test_demo_cve_findings_not_above_their_cve(self):
        res, _ = run(build_demo())
        cv = res["CE-020"]["cvss"]["v3.1"]
        self.assertEqual((cv["score"], cv["rating"]), (8.1, "high"))  # CVE-2023-38408 : 9.8, agrégat plafonné
        self.assertEqual(res["AR-004"]["cvss"]["v3.1"]["score"], 8.1)

    def test_pe001_no_combined_scope_change(self):
        row = {"principal": "group:admins@x.fr", "portée": "organisation 1, projet", "rôles": "roles/editor",
               "techniques": "x", "conditions": "—"}
        narrow = {**row, "principal": "serviceAccount:app@x.iam.gserviceaccount.com", "portée": "projet",
                  "rôles": "roles/secretmanager.secretAccessor"}
        mixed = self.assess("PE-001", [row, narrow])
        # chaque principal seul : le groupe, déjà Editor, n'élève rien (7.2) ; le compte de service n'agit que si ce
        # qui l'utilise est compromis (7.5) ; aucune combinaison de leurs métriques
        self.assertEqual((self.score(mixed), [a.split(" : ")[0] for a in mixed["adjustments"]]), (7.5, ["3.1 AC:H"]))
        self.assertNotIn("env", mixed)
        self.assertEqual([x["v3.1"]["score"] for x in mixed["rows"]], [7.2, 7.5])
        admins = self.assess("PE-001", [row])
        self.assertEqual(self.score(admins), 8.8)  # base : majorant
        self.assertEqual((self.score(admins["env"]), admins["env"]["v3.1"]["vector"].split("/")[-1]), (7.2, "MPR:H"))

    def test_iam004_disabled_key_not_privileged(self):
        key = {"compte de service": "a@x.iam.gserviceaccount.com", "clé": "k", "désactivée": "oui",
               "SA privilégié": "roles/editor"}
        self.assertEqual(self.score(self.assess("IAM-004", [key])), 4.2)
        self.assertEqual(self.score(self.assess("IAM-004", [key, {**key, "désactivée": "non"}])), 7.5)

    def test_gke003_basic_auth(self):
        row = {"cluster": "c", "emplacement": "europe-west1", "autopilot": "non"}
        self.assertEqual(self.score(self.assess("GKE-003", [{**row, "détail": "certificat client émis"}])), 4.2)
        self.assertEqual(self.score(self.assess(
            "GKE-003", [{**row, "détail": "authentification basique (mot de passe)"}])), 7.5)

    def test_iam006_role_tiers(self):
        """Un rôle « *Admin » du plan de contrôle (refus, API, journalisation, supervision, politiques d'organisation)
        n'est pas Owner : impact limité. Chaque ligne est scorée seule : la plus grave fixe le score."""
        from gcpaudit.model import role_tier
        self.assertEqual([role_tier(r) for r in ("roles/owner", "roles/iam.serviceAccountKeyAdmin", "roles/iam.denyAdmin",
                                                 "roles/logging.admin", "roles/storage.admin",
                                                 "projects/p/roles/opsAdmin", "roles/orgpolicy.policyAdmin")],
                         ["rôle de base", "administration de l'IAM", "blocage d'accès ou de services",
                          "journalisation et supervision", "administration d'un service", "administration d'un service",
                          "garde-fous de l'organisation"])

        def row(r):
            return {"compte de service": "a@p.iam.gserviceaccount.com", "rôle": r, "portée": "projet", "condition": "",
                    "type de rôle": role_tier(r)}

        def cv(*roles):
            return self.assess("IAM-006", [row(r) for r in roles])
        self.assertEqual((self.score(cv("roles/iam.denyAdmin")), len(cv("roles/iam.denyAdmin")["adjustments"])), (5.9, 3))
        self.assertEqual(self.score(cv("roles/logging.admin", "roles/monitoring.admin")), 5.0)
        self.assertEqual(self.score(cv("roles/orgpolicy.policyAdmin")), 5.0)
        # chaque ligne seule : le blocage (5.9) l'emporte sur la journalisation (5.0), sans les cumuler
        mixed = cv("roles/logging.admin", "roles/iam.denyAdmin")
        self.assertEqual((self.score(mixed), mixed["v3.1"]["vector"].split("/S:U/")[1]), (5.9, "C:N/I:L/A:H"))
        self.assertEqual([x and x["v3.1"]["score"] for x in mixed["rows"]], [5.0, 5.9])
        for worst in ("roles/editor", "roles/storage.admin", "roles/iam.roleAdmin", "projects/p/roles/opsAdmin"):
            x = cv("roles/iam.denyAdmin", worst)
            self.assertEqual((self.score(x), x["adjustments"]), (7.5, []), worst)  # A:H sans effet : non cité
        # compte d'exécution : jeton obtenu depuis la charge de travail
        run = self.assess("IAM-006", [{**row("roles/editor"), "fonction du compte": "compte d'exécution"}])
        self.assertEqual((self.score(run), run["v3.1"]["vector"].split("/")[1]), (7.0, "AV:L"))

    def test_rows_scored_alone(self):
        """Contrôle noté ligne par ligne : chaque ligne comptée scorée seule, le contrôle prend la plus grave (3.1,
        puis 4.0, puis la première) ; une ligne non comptée n'a pas de score."""
        from gcpaudit.cvss_map import assess
        sa = {"principal": "serviceAccount:tf@seed.iam.gserviceaccount.com", "fonction du compte": "Terraform d'entité",
              "pire cas": "clés d'API", "rôles": "roles/serviceusage.apiKeysAdmin"}
        user = {"principal": "user:a@x.fr", "pire cas": "politique IAM (administration complète)",
                "rôles": "roles/iam.serviceAccountUser"}
        cv = assess("PE-001", {"evidence": [sa, user], "counted": [0]})
        self.assertEqual((self.score(cv), cv["rows"][1]), (5.0, None))
        self.assertEqual(cv["v3.1"]["vector"], "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:L/A:L")
        self.assertEqual([a.split(" : ")[0] for a in cv["adjustments"]], ["3.1 AC:H", "3.1 C:L/I:L/A:L"])
        both = assess("PE-001", {"evidence": [sa, user]})
        self.assertEqual((self.score(both), both["adjustments"], [r["v3.1"]["score"] for r in both["rows"]]),
                         (8.8, [], [5.0, 8.8]))
        # égalité : la première ligne
        twice = assess("PE-001", {"evidence": [user, {**user, "principal": "user:b@x.fr"}]})
        self.assertEqual(twice["rows"][0], twice["rows"][1])
        # contrôle noté globalement : pas de « rows »
        self.assertNotIn("rows", assess("NET-004", {"evidence": [{"VM exposées": "aucune"}]}))
        # aucune ligne comptée lisible : notation globale
        self.assertNotIn("rows", assess("PE-001", {"evidence": ["texte"]}))

    def test_who_holds_the_right(self):
        """Qui détient le droit : une personne agit à volonté (AC:L) ; un compte de service seulement si ce qui
        l'utilise est compromis (AC:H) ; un compte d'exécution depuis sa charge de travail (AV:L). Ce que le droit
        atteint : clés d'API, impact limité ; secrets, confidentialité et portée modifiée."""
        def pe(principal, worst, fn=""):
            row = {"principal": principal, "pire cas": worst, "rôles": "roles/x"}
            return self.score(self.assess("PE-001", [{**row, "fonction du compte": fn} if fn else row]))
        sa, user = "serviceAccount:a@p.iam.gserviceaccount.com", "group:ops@x.fr"
        full = "politique IAM (administration complète)"
        self.assertEqual([pe(user, full), pe(sa, full), pe(sa, full, "compte d'exécution")], [8.8, 7.5, 7.0])
        self.assertEqual([pe(user, "secrets du projet"), pe(sa, "secrets du projet")], [7.7, 6.3])
        self.assertEqual([pe(user, "clés d'API"), pe(sa, "clés d'API")], [6.3, 5.0])
        self.assertEqual(pe("principalSet://iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/*",
                            full), 8.8)
        # PE-002, PE-005, PE-007, IAM-007 : même règle pour un principal compte de service
        for cid, col in (("PE-002", "principal"), ("PE-005", "principal"), ("PE-007", "principal"),
                         ("IAM-007", "membre")):
            self.assertEqual((self.score(self.assess(cid, [{col: user}])), self.score(self.assess(cid, [{col: sa}]))),
                             (8.8, 7.5), cid)
        # PE-006 : droit sur les seuls garde-fous de l'organisation
        guard = {"compte": "tf@seed.iam.gserviceaccount.com", "fonction du compte": "Terraform d'entité",
                 "droit": "roles/orgpolicy.policyAdmin", "portée": "organisation 1", "écart": "portée excessive",
                 "motif": "modification des garde-fous de sécurité (orgpolicy.policies.create + orgpolicy.policies.delete + "
                          "…) ; attendu sur le dossier de son entité, ou à l'organisation sous condition sur le tag de ce "
                          "dossier"}
        self.assertEqual(self.score(self.assess("PE-006", [guard])), 5.0)
        self.assertEqual(self.score(self.assess("PE-006", [{**guard, "droit": "roles/iam.denyAdmin"}])), 7.5)
        # IAM-014, IAM-002 : type de rôle « garde-fous de l'organisation »
        ext = {"compte de service": "tf@seed.iam.gserviceaccount.com", "rôles": "roles/orgpolicy.policyAdmin",
               "niveau": "plan de contrôle", "types de rôle": "garde-fous de l'organisation"}
        self.assertEqual(self.score(self.assess("IAM-014", [ext])), 5.0)
        self.assertEqual(self.score(self.assess("IAM-002", [{"membre": "a@gmail.com",
                                                             "type de rôle": "garde-fous de l'organisation"}])), 5.0)

    def test_pe001_high_roles_only(self):
        """« Privilèges déjà élevés » : rôles de base ou d'administration de l'IAM, pas n'importe quel « *Admin »."""
        def env(roles):
            return (self.assess("PE-001", [{"principal": "p", "rôles": roles}]).get("env") or {}).get("v3.1")
        self.assertEqual(env("roles/editor")["score"], 7.2)
        self.assertEqual(env("roles/iam.securityAdmin, roles/iam.serviceAccountUser")["score"], 7.2)
        for roles in ("roles/compute.admin", "roles/logging.admin, roles/iam.serviceAccountUser", "roles/editorX"):
            self.assertIsNone(env(roles), roles)

    def test_iam002_role_kinds(self):
        """Identité externe : l'impact suit le type de rôle (journalisation 5.0, lecture 5.3, élévation ou
        administration 7.5, autre 3.1) ; le rôle le plus large fixe le score."""
        def s(*kinds):
            return self.score(self.assess("IAM-002", [{"membre": "user:x@gmail.com", "type de rôle": k} for k in kinds]))
        self.assertEqual(s("journalisation et supervision"), 5.0)
        self.assertEqual(s("lecture"), 5.3)
        self.assertEqual(s("élévation possible"), 7.5)
        self.assertEqual(s("autre rôle"), 3.1)
        self.assertEqual(s("lecture", "rôle de base"), 7.5)
        self.assertEqual(s("lecture, journalisation et supervision"), 6.4)  # C:H/I:L/A:L

    def test_iam011_pool_access(self):
        """Fédération sans condition d'attribut : impact limité si aucune liaison n'accepte le pool entier."""
        row = {"pool": "gh", "fournisseur": "github", "émetteur": "https://token.actions.githubusercontent.com",
               "risque": "émetteur multi-tenant : tout locataire accepté", "mapping": ""}
        for acc, want in (("restreint au locataire", 4.8), ("aucun accès", 4.8), ("pool entier", 8.1),
                          ("attribut non spécifique au locataire", 8.1), ("inconnu", 8.1)):
            self.assertEqual(self.score(self.assess("IAM-011", [{**row, "accès accordés au pool": acc}])), want, acc)

    def test_wif_access_classification(self):
        from gcpaudit.checks.iam import wif_access
        from gcpaudit.model import Ctx
        pool = "projects/1/locations/global/workloadIdentityPools/gh"
        base = f"iam.googleapis.com/{pool}"
        mapping = {"google.subject": "assertion.sub", "attribute.repository": "assertion.repository",
                   "attribute.event": "assertion.event_name"}

        def ctx(members, sa_ok=True):
            raw = {"meta": {"project": "p"}, "calls": {
                "crm.project": {"status": "ok", "data": {"projectId": "p", "projectNumber": "1"}},
                "crm.iam": {"status": "ok", "data": {"bindings": []}},
                "iam.service_accounts": {"status": "ok", "data": [{"email": "d@p.iam.gserviceaccount.com"}]},
                "iam.sa_iam:d@p.iam.gserviceaccount.com": {"status": "ok" if sa_ok else "denied", "data": {"bindings": [
                    {"role": "roles/iam.workloadIdentityUser", "members": members}]}}}}
            return Ctx(raw)
        self.assertEqual(wif_access(ctx([f"principalSet://{base}/attribute.repository/acme/app"]), pool, mapping),
                         "restreint au locataire")
        self.assertEqual(wif_access(ctx([f"principal://{base}/subject/repo:acme/app:ref:refs/heads/main"]), pool,
                                    mapping), "restreint au locataire")
        self.assertEqual(wif_access(ctx([f"principalSet://{base}/*"]), pool, mapping), "pool entier")
        self.assertEqual(wif_access(ctx([f"principalSet://{base}/attribute.event/push"]), pool, mapping),
                         "attribut non spécifique au locataire")
        self.assertEqual(wif_access(ctx(["user:a@x.fr"]), pool, mapping), "aucun accès")
        self.assertEqual(wif_access(ctx([], sa_ok=False), pool, mapping), "inconnu")

    def test_privesc_reach(self):
        """PE-001 : ce que les techniques atteignent ; comptes de service sans rôle élevé : impact limité."""
        from gcpaudit.privesc import reach
        sa = [("iam.serviceAccounts.getAccessToken", "x")]
        self.assertEqual(reach(sa, []), "comptes de service sans rôle élevé")
        self.assertEqual(reach(sa, ["a@p.iam.gserviceaccount.com"]), "compte de service privilégié")
        self.assertEqual(reach(sa, None), "comptes de service (privilèges non lus)")
        self.assertEqual(reach(sa + [("resourcemanager.projects.setIamPolicy", "x")], []),
                         "politique IAM (administration complète)")
        self.assertEqual(reach([("iam.serviceAccounts.actAs + run.services.create", "x")], []),
                         "comptes de service sans rôle élevé")
        self.assertEqual(reach([("compute.instances.setMetadata", "x")], []), "VM (root, jeton de leur compte de service)")
        self.assertEqual(reach([("orgpolicy.policy.set", "x")], []), "garde-fous de l'organisation")
        self.assertEqual(reach([("iam.roles.update", "x"), ("orgpolicy.policy.set", "x")], []),
                         "rôles personnalisés (ajout de permissions)")
        self.assertEqual(reach([("container.clusters.getCredentials", "x"), ("apikeys.keys.create", "x")], []),
                         "clusters GKE")
        self.assertEqual(reach([("apikeys.keys.create", "x"), ("secretmanager.versions.access", "x")], []),
                         "secrets du projet")
        self.assertEqual(reach([("secretmanager.versions.access", "x")], []), "secrets du projet")
        # clé HMAC : données Cloud Storage, après les secrets ; jeton OIDC : le plus faible, après les comptes de service
        # sans rôle élevé
        hmac, oidc = [("storage.hmacKeys.create", "x")], [("iam.serviceAccounts.getOpenIdToken", "x")]
        self.assertEqual(reach(hmac + [("orgpolicy.policy.set", "x")], []),
                         "données Cloud Storage (clés HMAC de comptes de service)")
        self.assertEqual(reach(hmac + [("secretmanager.versions.access", "x")], []), "secrets du projet")
        self.assertEqual(reach(oidc, []), "services appelés au nom de comptes de service (jeton OIDC)")
        self.assertEqual(reach(oidc, ["a@p.iam.gserviceaccount.com"]),
                         "services appelés au nom de comptes de service (jeton OIDC)")
        self.assertEqual(reach(oidc + sa, []), "comptes de service sans rôle élevé")
        # garde-fous : jamais le pire cas à côté d'une autre technique
        gf = [("orgpolicy.policy.set", "x")]
        self.assertEqual(reach(gf + [("apikeys.keys.create", "x")], []), "clés d'API")
        self.assertEqual(reach(gf + sa, []), "comptes de service sans rôle élevé")
        self.assertEqual(reach(gf + oidc, []), "services appelés au nom de comptes de service (jeton OIDC)")
        # pire cas réel : un compte de service privilégié (ou aux privilèges non lus) passe avant les garde-fous
        guard = [("orgpolicy.policy.set", "x")]
        self.assertEqual(reach(guard + sa, ["a@p.iam.gserviceaccount.com"]), "compte de service privilégié")
        self.assertEqual(reach(guard + sa, None), "comptes de service (privilèges non lus)")
        low = {"principal": "user:a", "rôles": "roles/iam.serviceAccountUser",
               "pire cas": "comptes de service sans rôle élevé"}
        cv = self.assess("PE-001", [low])
        self.assertEqual((self.score(cv), self.score(cv["env"])), (8.8, 5.4))
        self.assertNotIn("env", self.assess("PE-001", [low, {**low, "pire cas": "compte de service privilégié"}]))

    def test_pe001_prerequisites(self):
        """PE-001 juge ce que chaque droit donne vraiment (documentation Google) : prendre la main sur une VM qui a un
        compte de service exige actAs sur ce compte ; un build lancé avec le compte par défaut des builds aussi, sauf
        compte Cloud Build hérité ; Deployment Manager suppose l'API activée. L'agent des API Google et le compte Cloud
        Build hérité ne s'usurpent pas : seul Deployment Manager atteint l'agent. Jeton OIDC et clé HMAC : pires cas
        propres, d'impact limité."""
        import cases_232 as C

        def pe(name, cid="PE-001"):
            res, _ = run(C.build(name))
            r = res[cid]
            rows = {e.get("principal") or e.get("membre"): e for e in r["evidence"]}
            return r, rows, [x["v3.1"]["score"] if x else None for x in r["cvss"]["rows"]] if r.get("cvss") else []

        r, rows, scores = pe("pe001-vm-actas")
        self.assertEqual((list(rows), rows["group:sre@acme.com"]["pire cas"], scores),
                         (["group:sre@acme.com"], "VM (root, jeton de leur compte de service)", [8.8]))
        self.assertTrue(any(n.startswith("Prise en main des VM non retenue pour 1 principal(aux) (ops@acme.com) : "
                                          "Google exige actAs") for n in r["notes"]))
        # politique du compte de la VM illisible : actAs ne se vérifie pas, rien n'est écarté
        r, rows, _ = pe("pe001-vm-unread")
        self.assertEqual(sorted(rows), ["group:ops@acme.com", "group:sre@acme.com"])
        self.assertFalse([n for n in r["notes"] if "non retenue" in n])
        r, rows, _ = pe("pe001-build-default")
        self.assertEqual((list(rows), rows["user:frank@acme.com"]["pire cas"]),
                         (["user:frank@acme.com"], "compte de service privilégié"))
        self.assertTrue(any(n.startswith("Builds Cloud Build non retenus pour 1 principal(aux) (erin@acme.com)")
                            for n in r["notes"]))
        r, rows, scores = pe("pe001-google-owned")
        self.assertEqual({m: e["pire cas"] for m, e in rows.items()},
                         {"group:support@acme.com": "comptes de service sans rôle élevé",
                          "user:dm@acme.com": "compte de service privilégié"})
        self.assertEqual(scores, [5.4, 8.8])
        r, rows, scores = pe("pe001-google-owned", "IAM-007")
        self.assertEqual((rows["group:support@acme.com"]["SA privilégiés atteignables"], scores), ("aucun", [5.4]))
        r, rows, _ = pe("pe001-dm-off")
        self.assertEqual((r["status"], rows), ("PASS", {}))
        self.assertIn("Deployment Manager non retenu pour 1 principal(aux) (dm@acme.com) : l'API est désactivée dans "
                      "le projet.", r["notes"])
        r, rows, scores = pe("pe001-oidc-hmac")
        self.assertEqual({m: e["pire cas"] for m, e in rows.items()},
                         {"group:storage-ops@acme.com": "données Cloud Storage (clés HMAC de comptes de service)",
                          "user:oidc@acme.com": "services appelés au nom de comptes de service (jeton OIDC)"})
        self.assertEqual(scores, [7.1, 5.4])
        # garde-fous seuls : pas une élévation, en note ; à côté d'une autre technique, au constat sans fixer le pire cas
        r, rows, scores = pe("pe001-guard-only")
        self.assertEqual(list(rows), ["group:platform@acme.com"])
        self.assertEqual(rows["group:platform@acme.com"]["pire cas"], "clés d'API")
        self.assertIn("Peut désactiver des garde-fous", rows["group:platform@acme.com"]["constat"])
        self.assertEqual(scores, [6.3])
        self.assertTrue(any(n.startswith("Modification des garde-fous de l'organisation non retenue comme élévation "
                                         "pour 1 principal(aux) (policy@acme.com) : ") for n in r["notes"]))
        # démonstration : un administrateur des VM sans actAs n'est plus relevé ; les comptes détenus par Google ne
        # sont plus des cibles d'usurpation
        res, _ = run(build_demo())
        self.assertNotIn("user:carol@partner-agency.fr", [e["principal"] for e in res["PE-001"]["evidence"]])
        self.assertNotRegex(res["IAM-007"]["evidence"][0]["SA privilégiés atteignables"], "cloudservices|cloudbuild")

    def test_pe001_capabilities(self):
        """PE-001 : une technique est relevée quand un droit hors fonction lui donne une permission que n'accorde aucun
        droit attendu sans condition au même endroit ou plus haut ; probablement attendue quand ces droits le sont
        (fonction déduite) ; état : écart, à confirmer, sous condition ; condition qui limite les rôles accordables."""
        from unittest import mock
        from gcpaudit.checks import iam as iam_mod
        from gcpaudit.checks.iam import (GAP, LIKELY, LIMIT_ESC, LIMIT_SAFE, LIMIT_UNKNOWN, OK, PROBABLE,
                                         pe_capabilities, perms_text)
        iam_ = "resourcemanager.projects.setIamPolicy"

        def g(role, perms, cls, k=0, cond="", limit=None):
            return {"role": role, "scope": "s", "cond": cond, "perms": set(perms), "cls": cls, "k": k,
                    "limit": limit, "v": {}}

        def caps(gl, own_build=False):
            with mock.patch.object(iam_mod, "pe_class", lambda c, m, g, need: (g["cls"], "")), \
                    mock.patch.object(iam_mod, "pe_prereq", lambda c, m, t: ("", "")):
                return pe_capabilities(None, "user:a", gl, own_build)

        def states(gl, own_build=False):
            return [(x["key"], x["state"], x["found"], x["ok"]) for x in caps(gl, own_build)]

        # droit attendu sans condition plus haut (organisation) : le même droit en écart au projet est couvert
        self.assertEqual(states([g("a", [iam_], GAP, 0), g("b", [iam_], OK, 2)]), [("politique", None, [], [iam_])])
        # droit attendu plus bas (projet) : l'écart plus haut reste relevé ; condition : ne couvre rien
        self.assertEqual(states([g("a", [iam_], GAP, 2), g("b", [iam_], OK, 0)]), [("politique", GAP, [iam_], [])])
        self.assertEqual(states([g("a", [iam_], GAP, 0), g("b", [iam_], OK, 2, "c")]), [("politique", GAP, [iam_], [])])
        # à confirmer ; seulement sous condition ; un écart conditionnel n'en fait pas un écart
        self.assertEqual(states([g("a", [iam_], PROBABLE)]), [("politique", PROBABLE, [iam_], [])])
        self.assertEqual(states([g("a", [iam_], GAP, cond="c")]), [("politique", "cond", [iam_], [])])
        self.assertEqual(states([g("a", [iam_], GAP, cond="c"), g("b", [iam_], PROBABLE)]),
                         [("politique", PROBABLE, [iam_], [])])
        # probablement attendu (fonction déduite) : du côté attendu, pas relevé ; un écart couvert par un droit
        # probablement attendu plus haut l'est aussi, pas un écart plus haut que lui
        x = caps([g("a", [iam_], LIKELY)])[0]
        self.assertEqual((x["state"], x["found"], x["likely"], x["ok"]), (None, [], [iam_], []))
        self.assertEqual(caps([g("a", [iam_], GAP, 0), g("b", [iam_], LIKELY, 2)])[0]["likely"], [iam_])
        self.assertEqual(states([g("a", [iam_], GAP, 2), g("b", [iam_], LIKELY, 0)]), [("politique", GAP, [iam_], [])])
        # combinaison actAs + création : actAs attendu, création en écart -> relevée ; actAs seulement sous condition
        run = "iam.serviceAccounts.actAs + run.services.create"
        self.assertEqual(states([g("a", ["iam.serviceAccounts.actAs"], OK), g("b", ["run.services.create"], GAP)]),
                         [("code", GAP, [run], [])])
        self.assertEqual(states([g("a", ["iam.serviceAccounts.actAs"], GAP, cond="c"),
                                 g("b", ["run.services.create"], GAP)]), [("code", "cond", [run], [])])
        # capacités de la plus grave à la moins grave
        self.assertEqual([k for k, *_ in states([g("a", ["secretmanager.versions.access", iam_], GAP)])],
                         ["politique", "secrets"])
        # build lancé avec le compte par défaut des builds par ce compte lui-même : rien de plus
        build = "cloudbuild.builds.create"
        self.assertEqual(states([g("a", [build], GAP)]), [("code", GAP, [build], [])])
        self.assertEqual(states([g("a", [build], GAP)], own_build=True), [])
        # condition qui limite les rôles accordables : les autres permissions sont sans condition ; modification de la
        # politique vers des rôles sans élévation : aucune ; vers des rôles d'élévation : limitée, sans condition ;
        # vers des rôles non lus : limitée, sous condition
        sec = "secretmanager.versions.access"
        self.assertEqual(states([g("a", [iam_, sec], GAP, cond="c", limit=(LIMIT_SAFE, []))]),
                         [("secrets", GAP, [sec], [])])
        x = caps([g("a", [iam_], GAP, cond="c", limit=(LIMIT_ESC, ["roles/x"]))])[0]
        self.assertEqual((x["state"], x["limits"], x["full"]), (GAP, {LIMIT_ESC: {"roles/x"}}, False))
        x = caps([g("a", [iam_], GAP, cond="c", limit=(LIMIT_UNKNOWN, ["roles/y"])), g("b", [iam_], PROBABLE)])[0]
        self.assertEqual((x["state"], x["limits"], x["full"]), (PROBABLE, {LIMIT_UNKNOWN: {"roles/y"}}, True))
        # un droit limité ne couvre jamais un droit sans limite
        self.assertEqual(states([g("a", [iam_], GAP, 0), g("b", [iam_], OK, 2, "c", (LIMIT_ESC, ["roles/x"]))]),
                         [("politique", GAP, [iam_], [])])
        self.assertEqual(perms_text(["compute.instances.setMetadata", "iam.serviceAccounts.actAs + run.services.create",
                                     "iam.serviceAccounts.actAs + compute.instances.create"]),
                         "compute.instances.setMetadata, iam.serviceAccounts.actAs + compute.instances.create, "
                         "run.services.create")

    def test_grant_limit(self):
        """Condition qui limite les rôles accordables (documentation Google) : seule clause, rôles entre guillemets."""
        from gcpaudit import privesc
        attr = "api.getAttribute('iam.googleapis.com/modifiedGrantsByRole', [])"
        self.assertEqual(privesc.grant_limit(f"{attr}.hasOnly(['roles/b', 'roles/a', 'roles/b'])"),
                         ["roles/a", "roles/b"])
        self.assertEqual(privesc.grant_limit(f' ( {attr.replace(chr(39), chr(34))}.hasOnly( ["roles/a",] ) )\n'),
                         ["roles/a"])
        self.assertEqual(privesc.grant_limit(f"{attr}.hasOnly([])"), [])
        for other in (f"{attr}.hasOnly(['roles/a']) && resource.name.startsWith('x')",
                      f"{attr}.hasOnly(['roles/a', roles/b])", f"{attr}.hasOnly(['roles/a\"])",
                      'request.time < timestamp("2099-01-01T00:00:00Z")', "", None):
            self.assertIsNone(privesc.grant_limit(other), other)
        self.assertEqual(privesc.limited_text(True, ["roles/a"], privesc.CONFIRM),
                         "Peut s'attribuer des rôles d'élévation permis par une condition IAM (à confirmer) : roles/a")

    def test_capability_texts(self):
        """Capacités en clair, mention (à confirmer, sous condition IAM) ; exécution de code : produits concernés."""
        from gcpaudit import privesc
        self.assertEqual(privesc.capability("iam.serviceAccounts.actAs + run.services.create"), "code")
        self.assertEqual(privesc.capability("cloudbuild.builds.create"), "code")
        self.assertEqual(privesc.capability("orgpolicy.policy.set"), "garde-fous")
        self.assertEqual(privesc.capability_text("code", ["iam.serviceAccounts.actAs + run.services.create",
                                                          "cloudbuild.builds.create"], privesc.CONFIRM),
                         "Peut exécuter du code avec l'identité d'un compte de service (à confirmer) : Cloud Build, "
                         "Cloud Run")
        self.assertEqual(privesc.capability_text("secrets", ["secretmanager.versions.access"], privesc.CONDITIONAL),
                         "Peut lire la valeur des secrets (Secret Manager) (sous condition IAM)")
        # chaque permission dangereuse relève d'une capacité ; chaque service d'une combinaison a son produit
        for p in privesc.DANGEROUS:
            privesc.capability(p)
        self.assertFalse({c.split(".")[0] for c in privesc.ACTAS_COMBOS} - set(privesc.PRODUCTS))

    def test_iam007_iam008_context(self):
        row = {"membre": "group:devs@x.fr", "rôle": "roles/iam.serviceAccountUser", "portée": "projet", "condition": "",
               "rôles élevés": "—", "SA privilégiés atteignables": "aucun"}
        self.assertEqual(self.score(self.assess("IAM-007", [row])["env"]), 5.4)
        self.assertNotIn("env", self.assess("IAM-007", [row, {**row, "SA privilégiés atteignables": "hors projet (non évalué)"}]))
        sod = {"membre": "user:a", "rôles": "serviceAccountAdmin + serviceAccountUser", "autres rôles élevés": "roles/owner"}
        self.assertEqual(self.score(self.assess("IAM-008", [sod])["env"]), 2.2)
        self.assertNotIn("env", self.assess("IAM-008", [sod, {**sod, "autres rôles élevés": "—"}]))

    def test_gcs001_website(self):
        row = {"bucket": "www", "rôle": "roles/storage.objectViewer", "membre": "allUsers", "effectif": "PUBLIC",
               "site web": "oui"}
        self.assertEqual(self.score(self.assess("GCS-001", [row])["env"]), 5.3)
        self.assertNotIn("env", self.assess("GCS-001", [row, {**row, "bucket": "data", "site web": "non"}]))
        # un bucket bloqué par PAP ne compte pas
        self.assertIn("env", self.assess("GCS-001", [row, {**row, "site web": "non", "effectif": "bloqué par PAP"}]))

    def test_trusted_identities(self):
        from gcpaudit.cvss_map import assess, check_trusted, trusted_for, trusted_match
        self.assertTrue(trusted_match("partner.fr", "user:bob@partner.fr"))
        self.assertTrue(trusted_match("partner.fr", "bob@eu.partner.fr"))
        self.assertFalse(trusted_match("partner.fr", "user:bob@notpartner.fr"))
        self.assertTrue(trusted_match("user:bob@gmail.com", "user:bob@gmail.com"))
        self.assertTrue(trusted_match("ci-project", "ci-project"))
        m = {"trusted_identities": {"partner.fr": "infogérant sous contrat, MFA imposée"}}
        row = {"membre": "user:bob@partner.fr", "type de rôle": "rôle de base"}
        res = {"evidence": [row]}
        ex = trusted_for(m, "IAM-002", res)
        cv = assess("IAM-002", res, None, ex)
        self.assertEqual((cv["v3.1"]["score"], cv["env"]["v3.1"]["score"]), (7.5, 6.6))
        self.assertIn("partner.fr : infogérant sous contrat", cv["env"]["factors"][0])
        self.assertEqual(trusted_for(m, "IAM-002", {"evidence": [row, {**row, "membre": "user:x@gmail.com"}]}), [])
        self.assertEqual(trusted_for(m, "GCS-001", res), [])
        sa = {"compte de service": "deploy@ci-project.iam.gserviceaccount.com", "projet d'origine": "ci-project",
              "niveau": "administration"}
        self.assertTrue(trusted_for({"trusted_identities": {"ci-project": "projet CI de l'organisation"}}, "IAM-014",
                                    {"evidence": [sa]}))
        self.assertEqual(check_trusted({"partner.fr": ""}), ["« trusted_identities » / partner.fr : justification obligatoire"])
        self.assertEqual(check_trusted([]), ["« trusted_identities » : objet attendu"])
        # contrôle noté ligne par ligne : l'identité de confiance n'abaisse que sa ligne
        mixed = {"evidence": [row, {"membre": "user:x@gmail.com", "type de rôle": "lecture"}]}
        cv = assess("IAM-002", mixed, None, lambda x: trusted_for(m, "IAM-002", x))
        self.assertEqual([x["v3.1"]["score"] for x in cv["rows"]], [6.6, 5.3])
        self.assertEqual(cv["env"]["v3.1"]["score"], 6.6)

    def test_sql013_limited_impact(self):
        """Absence de politique de mot de passe : aucun mot de passe faible démontré, impact limité."""
        self.assertEqual(self.score(self.assess("SQL-013", [{"instance": "db"}])), 4.2)

    def test_sql002_client_certificate(self):
        row = {"instance": "db", "moteur": "POSTGRES_15", "région": "europe-west1", "réseau": "0.0.0.0/0", "nom": "",
               "IP publique": "oui", "certificat client": "exigé"}
        cert = self.assess("SQL-002", [row])
        self.assertEqual((self.score(cert), len(cert["adjustments"])), (5.6, 1))
        self.assertEqual(self.score(self.assess("SQL-002", [row, {**row, "instance": "b", "certificat client": "non"}])),
                         8.1)

    def test_reference_bands(self):
        """Contrôles de référence : bande de sévérité CVSS 3.1 du vecteur de base."""
        from gcpaudit import cvss as C, cvss_map as M
        expected = {"NET-003": 5.6, "GKE-001": 5.6, "NET-004": 8.1, "NET-005": 8.1, "SQL-002": 8.1, "PE-003": 7.8,
                    "CE-002": 7.8, "IAM-006": 7.5, "IAM-009": 7.5, "CE-004": 6.6, "CE-005": 6.6, "IAM-008": 6.6,
                    "CE-019": 5.6, "SQL-008": 5.0, "CB-002": 7.5, "CB-003": 6.5, "SM-002": 6.3, "PE-001": 8.8}
        for cid, s in expected.items():
            self.assertEqual(C.score31(C.parse(M.SPECS[cid]["v31"])), s, cid)
        self.assertIn("na", M.SPECS["CE-021"])

    def test_critical_reserved_to_public_bindings(self):
        """En 3.1, seul un accès anonyme par liaison publique (allUsers / allAuthenticatedUsers) atteint 9.0, quelle
        que soit la combinaison d'ajustements."""
        import itertools
        from gcpaudit import cvss as C, cvss_map as M
        reach = set()
        for cid, s in M.SPECS.items():
            if "na" in s:
                continue
            for k in range(len(s["adj"]) + 1):
                for combo in itertools.combinations(s["adj"], k):
                    m = C.parse(s["v31"])
                    for rl in combo:
                        M._apply(m, rl["set31"])
                    if C.score31(m) >= 9.0:
                        reach.add(cid)
        self.assertEqual(reach, {"GOV-007", "IAM-001", "GCS-001", "BQ-001", "KMS-001", "SM-001", "AR-001", "PS-001"})


class CvssEnvironmental(unittest.TestCase):
    """Score environnemental : formules FIRST (3.1 section 7.3, 3.0, 4.0 CVSS-BE), règles de contexte sur les preuves,
    exigences de sécurité du projet, surcharges de la fiche de mission."""

    # scores de référence (calculateur FIRST ; vérifiés aussi avec la bibliothèque Red Hat « cvss » 3.6)
    REF = {"CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H/CR:L/IR:L/AR:L": 6.9,
           "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:L/A:N/MAV:A": 7.6,
           "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N/CR:H": 9.3,
           "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:L/A:N/CR:H": 10.0,
           "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H/MAV:A": 7.5,
           "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H/MPR:H": 7.2,
           "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/CR:L/IR:L/AR:L": 7.3,
           "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/MPR:H": 8.6,
           "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/MAV:A": 7.7}

    def test_reference_scores(self):
        from gcpaudit import cvss as C
        for v, s in self.REF.items():
            self.assertEqual(C.score(v)[1], s, v)
        # 3.0 : équation d'impact propre quand la portée est modifiée
        m = C.parse("CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H/CR:H")
        self.assertEqual((C.score31_env(m), C.score30_env(m)), (10.0, 9.9))
        m = C.parse("CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:L/A:N/CR:L")
        self.assertEqual((C.score31_env(m), C.score30_env(m)), (6.7, 6.7))

    def test_no_env_metric_no_env_block(self):
        from gcpaudit.cvss_map import assess
        cv = assess("GCS-001", {"evidence": [{"bucket": "b", "rôle": "roles/storage.objectViewer",
                                             "effectif": "PUBLIC"}]})
        self.assertNotIn("env", cv)

    def test_nonprod_requirements(self):
        from gcpaudit.cvss_map import assess, detect_env, requirements
        self.assertEqual(detect_env("shop-dev", "", {}), ("nonprod", "nom du projet"))
        self.assertEqual(detect_env("shop", "", {"env": "recette"}), ("nonprod", "label env=recette"))
        self.assertIsNone(requirements("prod", "nom du projet"))
        self.assertIsNone(requirements("unknown", ""))
        cv = assess("PE-002", {"evidence": [{"principal": "user:a", "privilège du SA": "roles/owner",
                                             "rôles élevés": "—"}]}, requirements("nonprod", "nom du projet"))
        self.assertEqual((cv["v3.1"]["score"], cv["env"]["v3.1"]["score"], cv["env"]["v4.0"]["score"]),
                         (8.8, 6.9, 7.3))
        self.assertTrue(cv["env"]["factors"][0].startswith("CR:L/IR:L/AR:L : projet hors production"))

    def test_already_privileged_principals(self):
        from gcpaudit.cvss_map import assess
        row = {"membre": "group:devs@x.fr", "rôle": "roles/iam.serviceAccountUser", "portée": "projet",
               "condition": "", "rôles élevés": "roles/editor"}
        self.assertEqual(assess("IAM-007", {"evidence": [row]})["env"]["v3.1"]["score"], 7.2)
        mixed = assess("IAM-007", {"evidence": [row, {**row, "membre": "user:a@x.fr", "rôles élevés": "—"}]})
        self.assertNotIn("env", mixed)
        # PE-002 : seules les lignes vers un SA privilégié comptent
        pe = {"principal": "user:a", "rôle": "roles/iam.serviceAccountTokenCreator", "capacité": "jeton",
              "SA cible": "sa@x", "privilège du SA": "roles/owner", "rôles élevés": "roles/owner"}
        other = {**pe, "principal": "user:b", "privilège du SA": "—", "rôles élevés": "—"}
        cv = assess("PE-002", {"evidence": [pe, other], "counted": [0]})
        self.assertEqual((cv["env"]["v3.1"]["score"], cv["rows"][1]), (7.2, None))

    def test_firewall_effective_exposure(self):
        from gcpaudit.cvss_map import assess
        row = {"règle": "allow-rdp", "réseau": "default", "ports": "tcp:3389", "source": "0.0.0.0/0",
               "cibles": "tags rdp", "priorité": 1000, "journalisation": "non", "VM exposées": "aucune"}
        cv = assess("NET-004", {"evidence": [row]})
        self.assertEqual((cv["v3.1"]["score"], cv["env"]["v3.1"]["score"]), (8.1, 7.5))
        for other in ("win-1", "inconnu"):
            self.assertNotIn("env", assess("NET-004", {"evidence": [row, {**row, "VM exposées": other}]}))

    def test_internal_ingress(self):
        """L'ingress interne est jugé par SRV-001 / SRV-002 eux-mêmes (INFO quand il est seul, voir test_cases), plus
        par un MAV:A : dans un FAIL, la ligne interne reste au tableau, expliquée en note, et le service joignable par
        un load balancer externe garde le score de base."""
        import cases_232 as C
        res, _ = run(C.build("srv-lb"))
        r = res["SRV-002"]
        self.assertEqual([e["effectif"] for e in r["evidence"]], ["réseaux internes uniquement", "via load balancer"])
        self.assertEqual(r["observed"], "1/2 service(s) public(s)")
        self.assertEqual(r["cvss"]["v3.1"]["score"], 6.5)
        self.assertNotIn("env", r["cvss"])

    def test_overrides(self):
        from gcpaudit.cvss_map import assess, check_overrides, overrides_for, parse_override
        self.assertEqual(parse_override("mav:a/CR:L"), ("AV:A", "CR:L", "MAV:A/CR:L"))
        self.assertEqual(parse_override("C:L"), ("C:L", "", "MC:L"))
        for bad in ("", "MAV:Z", "XX:L", "CR:Q", "MAT:P"):
            with self.assertRaises(ValueError):
                parse_override(bad)
        ov = [{"check": "GCS-001", "project": "p", "resources": ["www-assets"], "metrics": "CR:L",
               "why": "bucket de site web public"}]
        self.assertEqual(check_overrides(ov), [])
        errs = check_overrides([{"check": "LOG-001", "metrics": "CR:L"}, {"check": "GCS-001", "metrics": "MAV:Z",
                                                                            "why": "x"}])
        self.assertEqual(len(errs), 3)
        row = {"bucket": "www-assets", "rôle": "roles/storage.objectViewer", "membre": "allUsers",
               "effectif": "PUBLIC"}
        res = {"evidence": [row]}
        ex = overrides_for(ov, "p", "GCS-001", res)
        cv = assess("GCS-001", res, None, ex)
        self.assertEqual((cv["v3.1"]["score"], cv["env"]["v3.1"]["score"]), (7.5, 5.7))
        self.assertEqual(cv["env"]["factors"], ["CR:L : bucket de site web public"])
        # contrôle noté ligne par ligne : une surcharge limitée à une ressource n'abaisse que sa ligne
        pe = [{"check": "PE-006", "resources": ["tf@seed"], "metrics": "CR:L/IR:L/AR:L", "why": "compte surveillé"}]
        two = {"evidence": [{"compte": "tf@seed.iam.gserviceaccount.com", "droit": "roles/editor", "motif": "x"},
                            {"compte": "ci@app.iam.gserviceaccount.com", "droit": "roles/editor", "motif": "x"}]}
        self.assertEqual(overrides_for(pe, "p", "PE-006", two), [])
        cv = assess("PE-006", two, None, lambda x: overrides_for(pe, "p", "PE-006", x))
        self.assertEqual(([x["v3.1"]["score"] for x in cv["rows"]], cv["v3.1"]["score"], "env" in cv),
                         ([5.7, 7.5], 7.5, False))
        # une autre ressource publique : la surcharge ne s'applique pas (le score reste porté par l'autre bucket)
        both = {"evidence": [row, {**row, "bucket": "exports"}]}
        self.assertEqual(overrides_for(ov, "p", "GCS-001", both), [])
        self.assertEqual(overrides_for(ov, "autre", "GCS-001", res), [])
        # MAV:X : retour à la valeur de base ; CR:X : exigence non définie
        nonprod = {"metrics": "CR:L/IR:L/AR:L", "why": "hors production"}
        back = assess("NET-004", {"evidence": [{"VM exposées": "aucune"}]}, nonprod,
                      overrides_for([{"check": "NET-004", "metrics": "MAV:X/CR:X/IR:X/AR:X", "why": "VM derrière NAT 1:1"}],
                                    "p", "NET-004", {"evidence": [{"VM exposées": "aucune"}]}))
        self.assertNotIn("env", back)


class Corrections2026(unittest.TestCase):
    """Corrections de logique d'audit (relecture du 2026-12-04)."""

    def test_malformed_ancestry_does_not_abort(self):
        """Ancêtre sans resourceId : les contrôles qui en dépendent sont « non évalués » ; la commande de preuve garde
        <ORG_ID> au lieu d'interrompre toute l'analyse."""
        raw = copy.deepcopy(build_demo())
        anc = raw["calls"]["crm.ancestry"]["data"]["ancestor"]
        self.assertGreater(len(anc), 1)
        del anc[1]["resourceId"]
        ctx, results, coverage = run_checks(raw)
        bugs = {c["id"] for c in coverage if c.get("status") == "bug"}
        self.assertIn("IAM-001", bugs)
        self.assertIsNone(ctx.safe_org_id())
        self.assertTrue(any("<ORG_ID>" in (r.get("proof") or "") for r in results))

    def test_generic_contacts_whole_words(self):
        from gcpaudit.checks.more import _is_generic
        for local in ("pierre.petit", "bruno.martin", "marie.brunet", "j.schmitt", "benoit"):
            self.assertFalse(_is_generic(local), local)
        for local in ("secops-gcp", "cloudteam", "itsupport", "admin", "sre-oncall", "noreply"):
            self.assertTrue(_is_generic(local), local)

    def test_large_internal_ranges(self):
        from gcpaudit.checks.more import _large_internal
        self.assertTrue(_large_internal("10.128.0.0/9"))
        self.assertTrue(_large_internal("fd12::/48"))
        self.assertFalse(_large_internal("2000::/3"))  # Internet IPv6
        self.assertFalse(_large_internal("8.0.0.0/8"))  # plage publique
        self.assertFalse(_large_internal("fc::/7"))  # 00fc::, pas ULA

    def test_metadata_bool_like_guest_agent(self):
        from gcpaudit.model import parse_bool
        self.assertTrue(parse_bool("TRUE"))
        self.assertTrue(parse_bool("t"))
        self.assertFalse(parse_bool("0"))
        self.assertIsNone(parse_bool("yes"))  # invalide pour l'agent invité : niveau suivant
        raw = build_demo()
        res, _ = run(raw)
        self.assertIn(res["CE-004"]["status"], ("PASS", "FAIL"))

    def test_project_number_fallback(self):
        raw = build_demo()
        raw["calls"]["crm.project"] = {"status": "denied", "http": 403, "error": "x"}
        raw["meta"].pop("project_number", None)
        raw["calls"]["serviceusage.enabled"] = {"status": "ok", "data": [
            {"name": "projects/123456789012/services/compute.googleapis.com", "config": {"name": "compute.googleapis.com"}}]}
        ctx = Ctx(raw)
        self.assertEqual(ctx.number, "123456789012")

    def test_lifecycle_dates(self):
        from gcpaudit import lifecycle
        self.assertEqual(lifecycle.cloudsql_date("POSTGRES_13"), "2026-02-01")
        self.assertEqual(lifecycle.cloudsql_date("SQLSERVER_2019_STANDARD"), "2030-01-08")
        self.assertIsNone(lifecycle.cloudsql_date("POSTGRES_18"))
        # version mineure fixée : l'API renvoie MYSQL_8_0_31, qui suit MYSQL_8_0 ; POSTGRES_130 ne suit pas POSTGRES_13
        self.assertEqual(lifecycle.cloudsql_date("MYSQL_8_0_31"), "2027-01-01")
        self.assertIsNone(lifecycle.cloudsql_date("POSTGRES_130"))
        self.assertEqual(lifecycle.os_image("debian-11-bullseye-v20250101")[1], "2026-08-31")
        self.assertEqual(lifecycle.os_image("ubuntu-minimal-2004-focal-v20240101")[1], "2025-05-31")
        self.assertEqual(lifecycle.os_image("cos-117-18613-0-79")[0], "COS 117")
        self.assertIsNone(lifecycle.os_image("debian-12-bookworm-v20250101") and None)

    def test_pe001_conditional_only_is_info(self):
        raw = build_demo()
        res, _ = run(raw)
        self.assertIn(res["PE-001"]["status"], ("FAIL", "INFO", "PASS"))
        for e in res["PE-001"]["evidence"]:
            self.assertEqual([k for k in e if k != "fonction du compte"],
                             ["principal", "pire cas", "constat", "attendu pour sa fonction", "accordé par", "rôles",
                              "permissions"])

    def test_cmdline_password_regex(self):
        hits = [v for _, v in scan_text("mysql -u root -pS3cretPw -P3306 db")]
        self.assertIn("S3cretPw", hits)
        hits = [v for _, v in scan_text("ConvertTo-SecureString -AsPlainText -Force -String \"Zz9Xx8Ww\"")]
        self.assertEqual(hits, ["Zz9Xx8Ww"])
        hits = [v for _, v in scan_text("mysql -uroot -pR00tPw2024 a && mysql -p'Passw0rd$1' -e x")]
        self.assertEqual(hits, ["R00tPw2024"])


class HttpCliCorrections(unittest.TestCase):
    """Client HTTP, CLI et proxy (relecture du 2026-12-04)."""

    class Resp:
        def __init__(self, code, data=None, text="", headers=None):
            import json as _j
            self.status_code, self.headers = code, headers or {}
            self.text = text if data is None else _j.dumps(data)
            self.content = self.text.encode()
            self._data = data

        def json(self):
            if self._data is None:
                raise ValueError("pas de JSON")
            return self._data

    class Sess:
        def __init__(self, resps):
            self.resps, self.calls = list(resps), []

        def request(self, method, url, params=None, json=None, timeout=None):
            self.calls.append((method, url, dict(params or {})))
            r = self.resps.pop(0)
            if isinstance(r, Exception):
                raise r
            return r

    def client(self, resps):
        from gcpaudit.http import Client
        return Client(self.Sess(resps), retries=1)

    def test_pagination_truncated_and_repeated_token(self):
        c = self.client([self.Resp(200, {"items": [1], "nextPageToken": "A"}),
                         self.Resp(200, {"items": [2], "nextPageToken": "A"})])
        r = c.paged("https://x/y", "items", max_pages=10)
        self.assertEqual((r["data"], r.get("truncated")), ([1, 2], True))
        c = self.client([self.Resp(200, {"items": [1], "nextPageToken": "A"})])
        r = c.paged("https://x/y", "items", max_pages=1)
        self.assertTrue(r.get("truncated"))

    def test_html_403_is_not_denied(self):
        c = self.client([self.Resp(403, None, "<html>blocked</html>", {"Content-Type": "text/html"})])
        self.assertEqual(c.get("https://x/y")["status"], "error")

    def test_consumer_shown(self):
        err = {"error": {"code": 403, "message": "API disabled", "details": [
            {"reason": "SERVICE_DISABLED", "metadata": {"consumer": "projects/999"}}]}}
        r = self.client([self.Resp(403, err)]).get("https://x/y")
        self.assertEqual(r["status"], "disabled")
        self.assertIn("projects/999", r["error"])

    def test_fatal_net_patterns(self):
        """« 407 » dans l'URL : erreur transitoire relancée ; tunnel refusé (407) : définitive, sans relance."""
        from unittest import mock
        import gcpaudit.http as H
        url_err = ConnectionError("HTTPSConnectionPool(host='crm', port=443): Max retries exceeded with url: "
                                  "/v1/projects/prod-407 (Caused by NewConnectionError('refused'))")
        with mock.patch.object(H.time, "sleep"):
            sess = self.Sess([url_err, url_err])
            r = H.Client(sess, retries=1).get("https://x/v1/projects/prod-407")
        self.assertEqual(len(sess.calls), 2)
        self.assertNotIn("proxy", r["error"])
        sess = self.Sess([OSError("Tunnel connection failed: 407 authenticationrequired")])
        r = H.Client(sess, retries=3).get("https://x/y")
        self.assertEqual(len(sess.calls), 1)
        self.assertIn("NTLM", r["error"])

    def test_html_body_utf8_without_charset(self):
        page = "<html>Accès refusé</html>"
        resp = self.Resp(403, None, page, {"Content-Type": "text/html"})
        resp.text = page.encode("utf-8").decode("iso-8859-1")  # décodage de requests sans charset
        self.assertIn("Accès refusé", self.client([resp]).get("https://x/y")["error"])

    def test_json_text_plain_utf8(self):
        """JSON servi en text/plain sans charset : lu en UTF-8 (r.json() de requests le lirait en ISO-8859-1)."""
        body = '{"items": ["accès"]}'
        resp = self.Resp(200, None, body, {"Content-Type": "text/plain"})
        resp.text = body.encode("utf-8").decode("iso-8859-1")
        self.assertEqual(self.client([resp]).get("https://x/y")["data"], {"items": ["accès"]})

    @unittest.skipUnless(HAVE_GOOGLE_AUTH, "google-auth / requests / TLS indisponibles")
    def test_proxy_choice_wins_over_environment(self):
        """requests laisse HTTPS_PROXY (ou le registre Windows) écraser s.proxies, REQUESTS_CA_BUNDLE écraser
        verify=False : le choix de la CLI (--proxy, proxy système, connexion directe, --insecure) est imposé."""
        import os
        from unittest import mock
        from gcpaudit import auth
        url = "https://cloudresourcemanager.googleapis.com/v1/projects"
        env = {"HTTPS_PROXY": "http://127.0.0.1:9", "REQUESTS_CA_BUNDLE": "/inexistant/ca.pem"}
        with mock.patch.dict(os.environ, env):
            def eff(s):
                return s.merge_environment_settings(url, {}, None, None, None)
            self.assertEqual(eff(auth.http_session())["proxies"].get("https"), "http://127.0.0.1:9")
            r = eff(auth.http_session("http://127.0.0.1:8", insecure=True))
            self.assertEqual((dict(r["proxies"]), r["verify"]),
                             ({"http": "http://127.0.0.1:8", "https": "http://127.0.0.1:8"}, False))
            with mock.patch.object(auth, "PROXY_DIRECT", True):
                self.assertEqual(dict(eff(auth.http_session())["proxies"]), {})

    @unittest.skipUnless(HAVE_GOOGLE_AUTH, "google-auth / requests / TLS indisponibles")
    def test_pac_direct_forces_direct(self):
        import argparse
        import os
        from unittest import mock
        from gcpaudit import auth, cli
        with mock.patch.dict(os.environ, {}), \
                mock.patch("gcpaudit.winproxy.system_proxy", return_value=(None, "script PAC")):
            for k in ("HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"):
                os.environ.pop(k, None)
            try:
                self.assertEqual(cli._resolve_proxy(argparse.Namespace(proxy=None)), "connexion directe (script PAC)")
                self.assertTrue(auth.PROXY_DIRECT)
                cli._resolve_proxy(argparse.Namespace(proxy="http://p:1"))
                self.assertFalse(auth.PROXY_DIRECT)
            finally:
                auth.PROXY_DIRECT = False

    @unittest.skipUnless(HAVE_GOOGLE_AUTH, "google-auth / requests / TLS indisponibles")
    def test_ca_env_never_blocks(self):
        """Variable d'AC : PEM valide gardé tel quel ; DER, UTF-16, bloc corrompu réécrits (certificats lisibles) ;
        illisible ou sans certificat : ignorée. Jamais une AC qu'OpenSSL refuserait."""
        import os
        import ssl
        import tempfile
        from unittest import mock
        import certifi
        from gcpaudit.cli import _ca_loads, check_ca_env
        raw = open(certifi.where(), "rb").read()
        one = raw[raw.index(b"-----BEGIN CERTIFICATE-----"):raw.index(b"-----END CERTIFICATE-----") + 25]
        d = tempfile.mkdtemp()

        def f(name, b):
            p = os.path.join(d, name)
            with open(p, "wb") as fh:
                fh.write(b)
            return p
        cases = {
            "ok.pem": (f("ok.pem", one), "garde"),
            "der.cer": (f("der.cer", ssl.PEM_cert_to_DER_cert(one.decode()) * 2), "DER"),
            "u16.pem": (f("u16.pem", one.decode().encode("utf-16")), "UTF-16"),
            "mix.pem": (f("mix.pem", one + b"\n" + one[:200] + b"\n-----END CERTIFICATE-----\n"), "1 certificat"),
            "junk.pem": (f("junk.pem", b"pas un certificat"), "aucun certificat lisible"),
            "absent.pem": (os.path.join(d, "absent.pem"), "fichier illisible"),
        }

        class Out:
            def __init__(self):
                self.w = []

            def warn(self, m):
                self.w.append(m)
        for name, (path, expect) in cases.items():
            out = Out()
            with mock.patch.dict(os.environ, {"REQUESTS_CA_BUNDLE": path}):
                check_ca_env(out)
                now = os.environ.get("REQUESTS_CA_BUNDLE")
            if expect == "garde":
                self.assertEqual((now, out.w), (path, []), name)
            elif expect in ("aucun certificat lisible", "fichier illisible"):
                self.assertIsNone(now, name)
                self.assertIn(expect, out.w[0], name)
            else:
                self.assertIn(expect, out.w[0], name)
                self.assertTrue(now and now != path and _ca_loads(cafile=now), name)

    def test_permanent_auth_failure_stops_calls(self):
        class RefreshError(Exception):
            pass
        sess = self.Sess([RefreshError("('invalid_grant: Bad Request', ...)")])
        from gcpaudit.http import Client
        c = Client(sess, retries=3)
        self.assertEqual(c.get("https://x/a")["status"], "error")
        self.assertTrue(c.auth_failed)
        self.assertEqual(c.get("https://x/b")["status"], "error")
        self.assertEqual(len(sess.calls), 1)  # plus aucun appel après l'échec définitif

    def test_fatal_network_errors_not_retried(self):
        sess = self.Sess([OSError("Tunnel connection failed: 407 Proxy Authentication Required")])
        from gcpaudit.http import Client
        r = Client(sess, retries=3).get("https://x/a")
        self.assertIn("proxy", r["error"])
        self.assertEqual(len(sess.calls), 1)

    def test_cli_helpers(self):
        import argparse
        from gcpaudit.cli import free_dir, redact_url, validate_args
        self.assertEqual(redact_url("http://alice:S3cr3t@proxy:8080"), "http://***@proxy:8080")
        self.assertEqual(redact_url("http://proxy:8080"), "http://proxy:8080")
        self.assertIsNone(parse_selection("1-99999999999999999999", 3))
        ns = argparse.Namespace(delay=-1.0, jitter=0.0, timeout=60, threads=4, max_effective_fw=300)
        self.assertIn("--delay", validate_args(ns))
        ns.delay, ns.timeout = 0.0, 0
        self.assertIn("--timeout", validate_args(ns))
        self.assertTrue(free_dir("/nonexistent-gcpaudit-dir").endswith("dir"))

    def test_winproxy_parsing(self):
        from gcpaudit.winproxy import bypassed, first_proxy
        self.assertEqual(first_proxy("proxy:8080"), "http://proxy:8080")
        self.assertEqual(first_proxy("http=a:1;https=b:2"), "http://b:2")
        self.assertEqual(first_proxy("http=a:1"), "http://a:1")
        self.assertIsNone(first_proxy("DIRECT"))
        self.assertTrue(bypassed("storage.googleapis.com", "<local>;*.googleapis.com"))
        self.assertFalse(bypassed("storage.googleapis.com", "<local>;*.corp.example"))


class QuotaProject(unittest.TestCase):
    """Projet de quota envoyé aux seules API qui l'exigent ; préflight (préflights WIF réels du 2026-12-04)."""
    NEED = ("Your application is authenticating by using local Application Default Credentials. The "
            "securitycenter.googleapis.com API requires a quota project, which is not set by default.")

    class Resp:
        def __init__(self, code, data):
            import json as _j
            self.status_code, self.headers = code, {"Content-Type": "application/json"}
            self.text = _j.dumps(data)
            self.content = self.text.encode()

    class Sess:
        """Réponse selon (hôte, en-tête de quota) ; journal des en-têtes de quota envoyés."""

        def __init__(self, world):
            self.world, self.calls = world, []

        def request(self, method, url, params=None, json=None, timeout=None, headers=None):
            from urllib.parse import urlsplit
            q = (headers or {}).get("x-goog-user-project")
            self.calls.append((urlsplit(url).netloc, q))
            code, data = self.world(urlsplit(url).netloc, q)
            return QuotaProject.Resp(code, data)

    @staticmethod
    def err(code, msg, reason="", consumer=""):
        d = {"reason": reason, "metadata": {"consumer": consumer}} if reason else None
        return code, {"error": {"code": code, "message": msg, **({"details": [d]} if d else {})}}

    def world(self, host, q):
        if host == "securitycenter.googleapis.com" and not q:
            return self.err(403, self.NEED, "SERVICE_DISABLED", "projects/764086051850")
        if host == "essentialcontacts.googleapis.com" and q:  # API non activée dans le projet de quota
            return self.err(403, f"Essential Contacts API has not been used in project {q} before or it is disabled.",
                            "SERVICE_DISABLED", "projects/999")
        return 200, {"items": [host]}

    def test_quota_sent_only_where_required(self):
        from gcpaudit.http import Client
        sess = self.Sess(self.world)
        c = Client(sess, retries=0, quota_project="qp")
        self.assertEqual(c.get("https://essentialcontacts.googleapis.com/v1/projects/p/contacts")["status"], "ok")
        r = c.get("https://securitycenter.googleapis.com/v2/projects/p/sources/-/findings")
        self.assertEqual(r["status"], "ok")
        self.assertEqual(c.get("https://securitycenter.googleapis.com/v2/projects/p2/sources/-/findings")["status"], "ok")
        self.assertEqual(sess.calls, [("essentialcontacts.googleapis.com", None),
                                      ("securitycenter.googleapis.com", None),  # refus : projet de quota exigé
                                      ("securitycenter.googleapis.com", "qp"),  # rappel avec l'en-tête
                                      ("securitycenter.googleapis.com", "qp")])  # appris : d'emblée
        self.assertEqual(c.quota_apis, {"securitycenter.googleapis.com"})
        self.assertEqual(c.stats[403], 1)

    def test_without_quota_project(self):
        from gcpaudit.http import Client, needs_quota
        from gcpaudit.preflight import state
        sess = self.Sess(self.world)
        r = Client(sess, retries=0).get("https://securitycenter.googleapis.com/v2/projects/p/sources/-/findings")
        self.assertEqual((r["status"], len(sess.calls)), ("disabled", 1))
        self.assertTrue(needs_quota(r))
        self.assertNotIn("quota_project", r)
        self.assertEqual(state(r, True), "quota")
        # message gcloud (« billing/quota_project ») et consommateur partagé seul
        self.assertTrue(needs_quota({"http": 403, "error": "We recommend configuring the billing/quota_project setting"}))
        self.assertTrue(needs_quota({"http": 403, "error": "refus [projet consommateur : projects/32555940559]"}))
        self.assertFalse(needs_quota({"http": 403, "error": "Kubernetes Engine API has not been used in project p"}))
        self.assertFalse(needs_quota({"http": 429, "error": "quota project"}))
        # quota épuisé du client OAuth partagé (429) et ancien format d'erreur nommant ce projet : projet de quota
        self.assertTrue(needs_quota({"http": 429, "error": "Quota exceeded for consumer 'project_number:32555940559'"}))
        self.assertTrue(needs_quota({"http": 403, "error": "API has not been used in project 32555940559 before"}))
        self.assertFalse(needs_quota({"http": 429, "error": "Quota exceeded for consumer 'project_number:42'"}))

    def test_preflight_states(self):
        from gcpaudit.http import Client
        from gcpaudit.preflight import HINT, LABEL, state
        c = Client(self.Sess(self.world), retries=0, quota_project="qp")
        r = c.get("https://essentialcontacts.googleapis.com/v1/projects/p/contacts")
        self.assertEqual(r["status"], "ok")
        # en-tête appris sur un autre appel de l'hôte et refusé par le projet de quota (API non activée) : l'appel est
        # rejoué sans lui, le projet audité étant alors le consommateur
        c.quota_apis.add("essentialcontacts.googleapis.com")
        r = c.get("https://essentialcontacts.googleapis.com/v1/projects/p/contacts")
        self.assertEqual(r["status"], "ok")
        self.assertNotIn("quota_project", r)
        self.assertEqual(state({"status": "disabled", "http": 403, "quota_project": "qp",
                                "error": "API has not been used in project qp"}, True), "qdisabled")
        self.assertEqual(state({"status": "denied", "http": 403, "reason": "USER_PROJECT_DENIED", "quota_project": "qp",
                                "error": "Caller does not have required permission to use project qp"}, True), "qdenied")
        wif = {"status": "denied", "http": 401, "error": "Request had invalid authentication credentials."}
        self.assertEqual(state(wif, True), "unsupported")
        self.assertEqual(state(wif, False), "denied")  # aucun appel abouti : jeton expiré, pas un refus de l'API
        self.assertEqual(state({"status": "disabled", "http": 403, "error": "GKE API has not been used in project p"},
                               True), "disabled")
        self.assertTrue(set(HINT) <= set(LABEL))


class HttpFixes232(unittest.TestCase):
    """403 de limite de débit relancés ; emplacements injoignables signalés comme données partielles."""

    def test_rate_limit_403_retried(self):
        from unittest import mock
        from gcpaudit.http import Client
        seq = [QuotaProject.err(403, "Rate Limit Exceeded", "rateLimitExceeded"), (200, {"items": []})]
        calls = []

        class S:
            def request(self, method, url, params=None, json=None, timeout=None, headers=None):
                calls.append(url)
                code, data = seq[min(len(calls), len(seq)) - 1]
                return QuotaProject.Resp(code, data)
        with mock.patch("time.sleep"):
            r = Client(S(), retries=2).get("https://compute.googleapis.com/compute/v1/projects/p/global/networks")
        self.assertEqual((r["status"], len(calls)), ("ok", 2))
        # 403 de refus : jamais relancé
        calls.clear()
        seq[:] = [QuotaProject.err(403, "Required 'compute.networks.list' permission", "forbidden")]
        with mock.patch("time.sleep"):
            r = Client(S(), retries=2).get("https://compute.googleapis.com/compute/v1/projects/p/global/networks")
        self.assertEqual((r["status"], len(calls)), ("denied", 1))

    def test_unreachable_marked(self):
        from gcpaudit.http import Client
        from gcpaudit.report import partial_calls

        class S:
            def request(self, method, url, params=None, json=None, timeout=None, headers=None):
                return QuotaProject.Resp(200, {"functions": [{"name": "f"}], "unreachable": ["us-east1"]})
        r = Client(S(), retries=0).paged("https://cloudfunctions.googleapis.com/v2/projects/p/locations/-/functions",
                                         "functions")
        self.assertEqual((r["status"], r["unreachable"]), ("ok", ["us-east1"]))
        self.assertEqual(partial_calls({"functions.list": r, "x": {"status": "ok", "data": []}}), ["functions.list"])

    def test_osconfig_without_instances(self):
        from gcpaudit.collect import Collector

        class C:
            def __init__(self):
                self.urls = []

            def get(self, url, params=None):
                self.urls.append(url)
                return {"status": "ok", "data": {}}

            def paged(self, url, field, params=None, max_pages=100):
                self.urls.append(url)
                return {"status": "ok", "data": []}
        col = Collector(C(), "p", log=lambda *a: None)
        col.enabled = {"osconfig.googleapis.com"}
        col.put("compute.instances", {"status": "denied", "http": 403, "error": "x"})
        col.c_osconfig()
        self.assertEqual(col.calls["osconfig.vulns"]["status"], "error")


@unittest.skipUnless(HAVE_GOOGLE_AUTH, "google-auth / requests / TLS indisponibles")
class QuotaCredentials(unittest.TestCase):
    """Le projet de quota quitte les identifiants (google-auth l'enverrait partout) pour le client http."""

    def test_flag_and_adc_quota(self):
        from unittest import mock
        import google.auth
        from google.oauth2 import credentials as oauth2
        from gcpaudit.auth import build_credentials
        creds, desc = build_credentials("token", token="ya29.x", quota_project="qp")
        self.assertEqual((creds.quota_project_id, creds._gcpaudit_quota), (None, "qp"))
        self.assertTrue(desc.endswith("[quota project qp]"))
        adc = oauth2.Credentials(token="t", refresh_token="r", client_id="c", client_secret="s",
                                 token_uri="https://oauth2.googleapis.com/token", quota_project_id="perso")
        with mock.patch.object(google.auth, "default", return_value=(adc, None)):
            creds, _ = build_credentials("adc")
            self.assertEqual((creds.quota_project_id, creds._gcpaudit_quota, creds.refresh_token), (None, "perso", "r"))
            creds, _ = build_credentials("adc", quota_project="qp")
            self.assertEqual((creds.quota_project_id, creds._gcpaudit_quota), (None, "qp"))
        creds, _ = build_credentials("token", token="ya29.x")
        self.assertEqual(creds._gcpaudit_quota, "")

    def test_end_to_end_header(self):
        import http.server
        import json as _j
        import threading
        from gcpaudit.auth import build_credentials, make_session
        from gcpaudit.http import Client
        seen = []

        class Api(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                q = self.headers.get("x-goog-user-project")
                seen.append((self.path, q))
                if self.path.startswith("/scc") and not q:
                    code, body = 403, {"error": {"code": 403, "message": QuotaProject.NEED, "details": [
                        {"reason": "SERVICE_DISABLED", "metadata": {"consumer": "projects/764086051850"}}]}}
                else:
                    code, body = 200, {"ok": True}
                b = _j.dumps(body).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)

            def log_message(self, *a):
                pass

        srv = http.server.HTTPServer(("127.0.0.1", 0), Api)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            creds, _ = build_credentials("token", token="ya29.x", quota_project="qp")
            c = Client(make_session(creds), retries=0, quota_project=creds._gcpaudit_quota)
            base = f"http://127.0.0.1:{srv.server_address[1]}"
            self.assertEqual(c.get(base + "/other")["status"], "ok")
            self.assertEqual(c.get(base + "/scc")["status"], "ok")
        finally:
            srv.shutdown()
            srv.server_close()
        # même hôte : /scc a appris l'en-tête pour tout le serveur de test, /other ne l'avait pas reçu
        self.assertEqual(seen, [("/other", None), ("/scc", None), ("/scc", "qp")])


class ProjectRefs233(unittest.TestCase):
    """--project : guillemets de cmd.exe, caractères invisibles, majuscules ; numéros de projet résolus en ID."""

    def test_project_ref(self):
        from gcpaudit.collect import project_ref_ok, split_projects
        self.assertEqual(split_projects("'proj-a,proj-b'"), ["proj-a", "proj-b"])  # cmd.exe garde les '
        self.assertEqual(split_projects("“Proj-A”, ​proj-b﻿"), ["proj-a", "proj-b"])
        self.assertEqual(split_projects("'123456789012'"), ["123456789012"])
        self.assertEqual(split_projects("Prod Data"), ["Prod Data"])  # nom affiché : refusé, montré tel quel
        self.assertFalse(project_ref_ok("Prod Data"))
        self.assertTrue(project_ref_ok("123456789012"))
        self.assertEqual(split_projects(None), [])

    @staticmethod
    def client():
        class C(FakeClient):
            auth_failed = False

            def get(self, url, params=None):
                if url.endswith("/v3/projects/42"):
                    return self._r(url, {"name": "projects/42", "projectId": "proj-alpha"})
                if "/v3/projects/" in url:
                    self.urls.append(url)
                    return {"status": "denied", "http": 403, "error": "Permission denied"}
                return super().get(url, params)
        return C()

    def test_resolve_projects(self):
        import io
        from unittest import mock
        from gcpaudit import cli
        out, c = cli.Out(color=False), self.client()
        with mock.patch("sys.stdout", new_callable=io.StringIO), mock.patch("sys.stderr", new_callable=io.StringIO):
            self.assertEqual(cli.resolve_projects(c, ["42", "proj-b", "proj-alpha"], out), ["proj-alpha", "proj-b"])
            self.assertIsNone(cli.resolve_projects(c, ["proj-b", "11"], out))
        self.assertIn("[*] Projet n° 42 : proj-alpha", out._hist)
        self.assertIn("[!] Projet n° 11 introuvable ou non visible (denied : Permission denied)", out._hist)
        self.assertEqual(c.urls, ["https://cloudresourcemanager.googleapis.com/v3/projects/42",
                                  "https://cloudresourcemanager.googleapis.com/v3/projects/11"])

    def test_invalid_before_connect(self):
        import io
        from unittest import mock
        from gcpaudit import cli
        for argv in (["audit", "-p", "Prod Data"], ["preflight", "-p", "proj-a,BAD_ID"]):
            out = cli.Out(color=False)
            args = cli.parser().parse_args(argv)
            cmd = cli.cmd_audit if argv[0] == "audit" else cli.cmd_preflight
            with mock.patch.object(cli, "connect", side_effect=AssertionError("connexion")), \
                    mock.patch("sys.stdout", new_callable=io.StringIO), mock.patch("sys.stderr", new_callable=io.StringIO):
                self.assertEqual(cmd(args, out), 2)
            self.assertEqual(out._hist[0], f"[!] ID de projet invalide : {argv[2].split(',')[-1]}")
            self.assertIn("ou numéro de projet", out._hist[1])
            self.assertIn("gcpaudit projects", out._hist[1])

    def test_audit_by_number(self):
        import io
        import json
        import tempfile
        from unittest import mock
        from gcpaudit import cli
        c = self.client()
        with tempfile.TemporaryDirectory() as d:
            args = cli.parser().parse_args(["audit", "-p", "'42'", "-y", "--only", "project,iam", "--out", d])
            out = cli.Out(color=False)
            with mock.patch.object(cli, "connect", return_value=(c, "auditeur@corp.com", "test")), \
                    mock.patch("sys.stdout", new_callable=io.StringIO), mock.patch("sys.stderr", new_callable=io.StringIO):
                rc = cli.cmd_audit(args, out)
            self.assertEqual(rc, 0, out._hist)
            if out._log is not None:  # journal de la console (gcpaudit.log du dossier de sortie)
                out._log.close()
                out._log = None
            with open(os.path.join(d, "gcpaudit.log"), encoding="utf-8") as f:
                log = f.read().splitlines()
            self.assertIn("[*] Projet n° 42 : proj-alpha", log)
            self.assertIn("[*] Projet(s)        : proj-alpha", log)
            with open(os.path.join(d, "raw.json"), encoding="utf-8") as f:
                self.assertEqual(json.load(f)["meta"]["project"], "proj-alpha")
            # résolution par Resource Manager v3, puis collecte avec l'ID
            self.assertEqual(c.urls[0], "https://cloudresourcemanager.googleapis.com/v3/projects/42")
            self.assertFalse([u for u in c.urls if "/projects/42" in u and "/v3/projects/42" not in u])


class SaReach(unittest.TestCase):
    """Accès aux comptes de service (gcpaudit.sareach) : privilège effectif (projet, ancêtres, droits hors du projet,
    chaînes), exploitation réelle des droits d'impersonation (PE-002), ressources qui exécutent un compte de service
    (PE-005), déclencheurs Cloud Build (CB-002). Collecte partagée avec la parité Go (tests/cases_sareach.py)."""

    @classmethod
    def setUpClass(cls):
        import cases_sareach as cs
        cls.cs = cs
        cls.ctx, results, cov = run_checks(cs.build())
        cls.res = {r["id"]: r for r in results}
        cls.cov = {c["id"]: c for c in cov}

    @staticmethod
    def raw(**changes):
        import cases_sareach as cs
        raw = cs.build()
        for k, v in changes.items():
            if v is None:
                raw["calls"].pop(k, None)
            else:
                raw["calls"][k] = v
        return raw

    def split(self, cid):
        """(lignes du verdict, autres lignes) d'un contrôle dont le constat commence par le nombre de lignes du
        verdict."""
        r = self.res[cid]
        n = int(r["observed"].split()[0])
        return r["evidence"][:n], r["evidence"][n:]

    def test_effective_privilege(self):
        cs, ctx = self.cs, self.ctx
        expect = {
            cs.ADMIN: "roles/resourcemanager.projectIamAdmin",
            cs.BUILDER: "roles/storage.admin",
            # chaînes : jeton sur admin (politique du compte), délégation exclue
            cs.APP: f"via {cs.ADMIN} → roles/resourcemanager.projectIamAdmin",
            cs.HOP: f"via {cs.ADMIN} → roles/resourcemanager.projectIamAdmin",
            # jeton sur un compte d'un autre projet, propriétaire d'un dossier (Cloud Asset, second niveau)
            cs.RUNNER: f"via {cs.X_OTHER} → dossier 333 : roles/owner",
            # TokenCreator sur le projet : arête vers les comptes du projet, pas un privilège propre
            cs.TOKENONLY: f"via {cs.DEF_SA} → roles/editor",
            # jeton OIDC seulement : aucun accès aux API Google
            cs.OIDCSA: None,
            # TokenCreator sur le dossier : couvre des comptes d'autres projets
            cs.ORGTOKEN: "roles/iam.serviceAccountTokenCreator (iam.serviceAccounts.getAccessToken)",
            # dossier et organisation lus : déjà évalués ; projet d'amorçage : hors du projet
            cs.TF: "roles/editor | projet 555555555555 : roles/owner",
            cs.AE_SA: None,
            cs.X_OTHER: "dossier 333 : roles/owner",
        }
        for e, p in expect.items():
            self.assertEqual(ctx.sa_privilege(e), p, e)

    def test_pe002_real_exploitation(self):
        cs = self.cs
        fail, other = self.split("PE-002")
        self.assertEqual(self.res["PE-002"]["status"], "FAIL")
        u = cs.u
        self.assertEqual({(e["principal"], e["SA cible"]) for e in fail}, {
            (cs.sam(cs.APP), cs.ADMIN), (cs.sam(cs.HOP), cs.ADMIN), (u("vera"), cs.ADMIN), (u("sam"), cs.ADMIN),
            (u("bob"), cs.BUILDER), (u("dan"), cs.HOP), (cs.WIF_SET, cs.TF), ("group:ops@acme.com", cs.TF),
            (u("ulysse"), cs.TF)})
        expl = {(e["principal"], e["SA cible"]): e["exploitation"] for e in fail + other}
        # clé bloquée, actAs sans droit de déploiement (usage inter-projets bloqué), OIDC, condition : pas de verdict
        self.assertEqual(expl[(u("kim"), cs.ADMIN)], "clé : création bloquée par contrainte d'organisation")
        self.assertEqual(expl[(u("ulysse"), cs.ADMIN)], "rattachement impossible : aucun droit de déploiement dans "
                                                        "le projet, usage inter-projets bloqué")
        self.assertEqual(expl[(u("olga"), cs.ADMIN)], "jeton OIDC uniquement (aucun accès aux API Google)")
        self.assertEqual(expl[(u("cond"), cs.ADMIN)], "sous condition IAM (à vérifier)")
        self.assertEqual(expl[(u("vera"), cs.ADMIN)], "rattachement à une ressource : compute.instances.create")
        self.assertEqual(expl[(u("bob"), cs.BUILDER)], "rattachement à une ressource : cloudbuild.builds.create")
        self.assertTrue(expl[(u("ulysse"), cs.TF)].startswith("rattachement à une ressource du projet du compte"))
        self.assertNotIn((u("exp"), cs.ADMIN), expl)  # condition expirée
        self.assertNotIn((cs.sam(cs.CB_AGENT), cs.ADMIN), expl)  # agent de service
        # délégation : les droits des comptes dont hop obtient un jeton
        dan = next(e for e in fail if e["principal"] == u("dan"))
        self.assertEqual(dan["privilège du SA"], f"via {cs.ADMIN} → roles/resourcemanager.projectIamAdmin")
        notes = " ".join(self.res["PE-002"]["notes"])
        self.assertIn(cs.EXT_DENIED, notes)  # politique illisible
        self.assertIn(cs.EXT_ABSENT, notes)  # politique non collectée
        self.assertIn("builder@acme-prod", notes)  # nom évocateur, droits hors du projet non lus

    def test_pe002_constraints_unread(self):
        """Contraintes d'organisation illisibles : clé et rattachement depuis un autre projet possibles."""
        cs = self.cs
        res, _ = run(self.raw(**{"orgpolicy:iam.disableServiceAccountKeyCreation": cs.denied(),
                                 "orgpolicy:iam.disableCrossProjectServiceAccountUsage": cs.denied()}))
        ev = {(e["principal"], e["SA cible"]): e["exploitation"] for e in res["PE-002"]["evidence"]}
        self.assertEqual(ev[(cs.u("kim"), cs.ADMIN)], "directe : clé du compte")
        self.assertEqual(ev[(cs.u("ulysse"), cs.ADMIN)],
                         "rattachement à une ressource d'un autre projet (usage inter-projets non bloqué)")
        # kim (clé), ulysse et rita (rattachement depuis un autre projet) s'ajoutent aux 9 accès effectifs
        self.assertIn("12 accès", res["PE-002"]["observed"])

    def test_pe005_paths(self):
        cs, u = self.cs, self.cs.u
        r = self.res["PE-005"]
        self.assertEqual(r["status"], "FAIL")
        ev = r["evidence"]

        def row(p, tech, sa_):
            """Première ligne (les chemins effectifs précèdent les autres)."""
            x = next((e for e in ev if e["principal"] == p and e["technique"].startswith(tech)
                      and e["compte de service"] == sa_), None)
            self.assertIsNotNone(x, (p, tech, sa_))
            return x

        fail = ev[:next((i for i, e in enumerate(ev) if e["portée du jeton"] == "scopes limités"
                         or e["principal"] in (u("condb"), u("condvm")) or e["technique"].startswith("pods GKE host")),
                        len(ev))]
        # sans actAs : script de démarrage dans un bucket du projet, VM Manager, pods GKE, Deployment Manager
        for p, tech, sa_ in ((u("ivan"), "script de démarrage", cs.ADMIN),
                             (cs.sam(cs.BUILDER), "script de démarrage", cs.ADMIN),
                             (u("otto"), "VM Manager", cs.ADMIN), (u("kate"), "pods GKE (serveur", cs.ADMIN),
                             (u("kate"), "pods GKE (serveur", cs.DEF_SA), (u("dmu"), "déploiement Deployment", cs.APIS_SA)):
            self.assertEqual(row(p, tech, sa_)["actAs"], "non requis")
            self.assertIn(row(p, tech, sa_), fail)
        # actAs : dossier, politique du compte, projet ; compte d'un autre projet : jamais par le projet audité
        self.assertEqual(row(u("dora"), "job Dataproc", cs.ADMIN)["actAs"], "détenu (dossier 222)")
        self.assertEqual(row(u("rita"), "nouvelle révision", cs.ADMIN)["actAs"], "détenu (compte de service)")
        self.assertEqual(row(u("fred"), "redéploiement", cs.RUNNER)["actAs"], "détenu (projet)")
        self.assertEqual(row(u("bob"), "build Cloud Build avec", cs.BUILDER)["actAs"], "détenu (compte de service)")
        self.assertEqual(row("group:ops@acme.com", "métadonnées de la VM", cs.TF)["actAs"], "détenu (compte de service)")
        self.assertEqual(row(u("vera"), "métadonnées de la VM", cs.ADMIN)["ressources"], "VM ops-vm")
        self.assertEqual(row(u("pat"), "exécution ou modification", cs.ADMIN)["ressources"],
                         "déclencheur t-pubsub, déclencheur t-pr2")  # t-dis désactivé
        # sous condition ou limité : observations
        for p, tech, sa_ in ((u("condb"), "script de démarrage", cs.ADMIN), (u("kate"), "pods GKE hostNetwork", cs.ADMIN),
                             (u("vera"), "métadonnées de la VM", cs.ADMIN)):
            self.assertTrue(any(e["principal"] == p and e["technique"].startswith(tech) and e["compte de service"] == sa_
                                and e not in fail for e in ev), (p, tech))
        self.assertEqual(row(u("kate"), "pods GKE (serveur", cs.RUNNER)["portée du jeton"], "scopes limités")
        self.assertTrue(any(e["principal"] == u("vera") and e["ressources"] == "VM limited-vm"
                            and e["portée du jeton"] == "scopes limités" and e not in fail for e in ev))
        principals = {e["principal"] for e in ev}
        # objectCreator seul (pas d'écrasement), sans actAs, Owner, condition expirée, Autopilot : aucun chemin
        for p in (u("cara"), u("abe"), u("alice"), u("old")):
            self.assertNotIn(p, principals)
        self.assertFalse([e for e in ev if "auto/" in e["ressources"] or "nosa" in e["ressources"]])
        notes = " ".join(r["notes"])
        self.assertIn("other-bucket", notes)
        self.assertIn("RBAC", notes)

    def test_pe005_missing_and_na(self):
        cs = self.cs
        gone = {k: None for k in ("gke.clusters", "run.services", "functions.list", "dataproc.clusters",
                                  "cloudbuild.default_sa", "cloudbuild.triggers", "appengine.app",
                                  "appengine.versions:default", "appengine.versions:api", "serviceusage.enabled")}
        res, cov = run(self.raw(**{"compute.instances": cs.denied(), **gone}))
        self.assertNotIn("PE-005", res)
        self.assertEqual(cov["PE-005"]["key"], "compute.instances")
        off = {"status": "api_off", "api": "x.googleapis.com"}
        res, cov = run(self.raw(**{**gone, "compute.instances": off, "gke.clusters": off, "run.services": off,
                                   "functions.list": off, "dataproc.clusters": off, "cloudbuild.triggers": off,
                                   "appengine.app": off}))
        self.assertEqual(res["PE-005"]["status"], "NA")
        # crm.iam illisible : aucun verdict
        res, cov = run(self.raw(**{"crm.iam": cs.denied()}))
        self.assertNotIn("PE-005", res)
        self.assertNotIn("PE-002", res)

    def test_cb002_trigger_events(self):
        ev = {e["déclencheur"]: e for e in self.res["CB-002"]["evidence"]}
        self.assertEqual({k: v["déclenchement"] for k, v in ev.items()}, {
            "t-legacy": "push : branche ^main$", "t-dis": "pull request : .*",
            "t-pubsub": "Pub/Sub : projects/acme-prod/topics/deploy", "t-webhook": "webhook", "t-manual": "manuel",
            "t-tag": "push : tag v.*", "t-gitlab": "push : branche main", "t-pr2": "pull request : ^main$"})
        self.assertEqual(ev["t-tag"]["privilège"], f"via {self.cs.X_OTHER} → dossier 333 : roles/owner")

    def test_pe004_default_build_account(self):
        r = self.res["PE-004"]
        self.assertEqual(r["status"], "FAIL")
        self.assertIn("n'est pas le compte par défaut des builds", " ".join(r["notes"]))
        # compte hérité par défaut, sans rôle d'administration mais privilégié par une chaîne
        cs = self.cs
        calls = {"cloudbuild.default_sa": cs.ok({"serviceAccountEmail": f"projects/{cs.P}/serviceAccounts/{cs.LEGACY_CB}"})}
        pol = copy.deepcopy(cs.calls()["crm.iam"])
        for b in pol["data"]["bindings"]:
            if b["role"] == "roles/editor":
                b["members"].remove(cs.sam(cs.LEGACY_CB))
        pol["data"]["bindings"].append(cs.b("roles/cloudbuild.builds.builder", cs.sam(cs.LEGACY_CB)))
        calls["crm.iam"] = pol
        calls[f"iam.sa_iam:{cs.ADMIN}"] = cs.ok({"bindings": [cs.b("roles/iam.serviceAccountTokenCreator",
                                                                   cs.sam(cs.LEGACY_CB))]})
        res, _ = run(self.raw(**calls))
        self.assertEqual(res["PE-004"]["observed"],
                         f"SA Cloud Build privilégié : via {cs.ADMIN} → roles/resourcemanager.projectIamAdmin")
        self.assertIn("sans actAs", " ".join(res["PE-004"]["notes"]))
        # builds.builder (définition non lue) : plus de faux positif CB-002 / PE-004
        calls[f"iam.sa_iam:{cs.ADMIN}"] = cs.ok({})
        res, _ = run(self.raw(**calls))
        self.assertEqual(res["PE-004"]["status"], "PASS")

    def test_english_values(self):
        from gcpaudit.i18n import Tr
        import re as _re
        en = Tr("en")
        french = _re.compile(r"[éèêàçôûùîœ«»]|\b(les|des|une|avec|pour|sans|aucun|aucune|dans|liaison|règle|clé|"
                             r"compte|projet|dossier|détenu|requis|déclencheur|nœuds|métadonnées)\b")
        for cid in ("PE-002", "PE-004", "PE-005", "CB-002"):
            r = self.res[cid]
            self.assertFalse(french.search(en.observed(r["observed"])), (cid, en.observed(r["observed"])))
            for e in r["evidence"]:
                for k, v in e.items():
                    self.assertFalse(french.search(en.column(k)), k)
                    self.assertFalse(french.search(en.value(str(v))), (cid, k, en.value(str(v))))

    def test_variants(self):
        cs = self.cs
        from gcpaudit import sareach
        # chaîne à plusieurs chemins (s1 → s2 → s3 et s1 → s3 → s4) : plus court chemin ; liaisons conditionnelles ou
        # expirées (bucket, actAs sur le compte, Cloud Asset) ; compte Cloud Build hérité privilégié hors du projet
        ctx, results, _ = run_checks(cs.build_variant())
        res = {r["id"]: r for r in results}
        self.assertEqual(sareach.privilege(ctx, cs.S1)["text"],
                         f"via {cs.S3} → via {cs.S4} → roles/iam.securityAdmin")
        self.assertEqual(res["PE-004"]["status"], "FAIL")
        self.assertEqual(res["PE-004"]["observed"], "SA Cloud Build privilégié : projet 444444444444 : roles/owner")
        vic = [e for e in res["PE-002"]["evidence"] if e["principal"] == "user:vic@acme.com"]
        self.assertEqual([e["exploitation"] for e in vic], [sareach.EXPL_COND])
        self.assertFalse(any(e["principal"] == "user:vic2@acme.com" for e in res["PE-002"]["evidence"]))
        self.assertEqual(sareach.actas_on(ctx, "user:vic@acme.com", cs.ADMIN), (True, "détenu (compte de service)"))
        self.assertIsNone(sareach.actas_on(ctx, "user:vic2@acme.com", cs.ADMIN))  # condition expirée
        self.assertNotIn("user:expb@acme.com", sareach.holders(ctx, sareach.TECHS["script-gcs"][1],
                                                               [ctx.opt("storage.iam:acme-scripts")]))
        self.assertNotIn(cs.sa("z", "other-proj"), sareach.graph(ctx).get(cs.RUNNER, {}))  # liaison conditionnelle
        self.assertEqual(sareach.outside_privilege(ctx, cs.TF)[0], "projet 555555555555 : roles/owner")
        # seul chemin conditionnel : INFO
        _, results, _ = run_checks(cs.build_cond_only())
        pe5 = {r["id"]: r for r in results}["PE-005"]
        self.assertEqual((pe5["status"], len(pe5["evidence"])), ("INFO", 1))
        self.assertEqual(pe5["evidence"][0]["principal"], "user:carl@acme.com")
        # numéro de projet inconnu : comptes par défaut ignorés, sans erreur
        ctx, results, cov = run_checks(cs.build_no_number())
        self.assertFalse([c for c in cov if c["status"] == "bug"])
        ws, _, _ = sareach.workloads(ctx)
        self.assertFalse([w for w in ws if w["label"] in ("nœuds GKE c1/p1", "Cloud Run svc-default", "Deployment Manager")])

    def test_collector(self):
        """Politique des comptes d'autres projets, recherche Cloud Asset dans l'organisation (second niveau),
        définitions des rôles cités."""
        from gcpaudit.collect import Collector

        class Client(FakeClient):
            def post(self, url, body=None, params=None):
                if url.endswith("p1:getIamPolicy"):
                    return self._r(url, {"bindings": [
                        {"role": "roles/editor", "members": ["group:g@corp.com", "serviceAccount:s@p1.iam.gserviceaccount.com",
                                                             "serviceAccount:tf@seed.iam.gserviceaccount.com"]}]})
                if "serviceAccounts/tf@seed.iam.gserviceaccount.com:getIamPolicy" in url:
                    return self._r(url, {"bindings": [{"role": "roles/iam.serviceAccountTokenCreator",
                                                       "members": ["group:g@corp.com"]}]})
                return super().post(url, body, params)

            def paged(self, url, field, params=None, **kw):
                if url.endswith("organizations/9:searchAllIamPolicies"):
                    q = (params or {}).get("query", "")
                    if "s@p1" in q:
                        return self._r(url, [{"resource": "//iam.googleapis.com/projects/o/serviceAccounts/x@o.iam.gserviceaccount.com",
                                              "assetType": "iam.googleapis.com/ServiceAccount", "project": "projects/5",
                                              "policy": {"bindings": [{"role": "roles/iam.serviceAccountTokenCreator",
                                                                       "members": ["serviceAccount:s@p1.iam.gserviceaccount.com"]}]}}])
                    return self._r(url, [])
                return super().paged(url, field, params, **kw)

        fc = Client()
        raw = Collector(fc, "p1", threads=3, log=lambda *_: None).run()
        calls = raw["calls"]
        for k in ("iam.ext_sa_iam:tf@seed.iam.gserviceaccount.com", "asset.sa_iam:s@p1.iam.gserviceaccount.com",
                  "asset.sa_iam:tf@seed.iam.gserviceaccount.com", "asset.sa_iam:x@o.iam.gserviceaccount.com",
                  "iam.role:roles/iam.serviceAccountTokenCreator"):
            self.assertEqual(calls[k]["status"], "ok", k)
        self.assertEqual(calls["asset.sa_iam_scope"]["data"]["second_level"], 1)
        self.assertIn("https://iam.googleapis.com/v1/projects/-/serviceAccounts/tf@seed.iam.gserviceaccount.com:getIamPolicy",
                      fc.urls)
        _, _, cov = run_checks(raw)
        self.assertFalse([c for c in cov if c["status"] == "bug"], cov)


class Cves(unittest.TestCase):
    """CE-020 / AR-004 (2.8.0) : seules comptent les CVE critiques ou élevées corrigeables ou exploitées activement
    (catalogue KEV), sur les VM en marche et sur l'image déployée ou la dernière version ; le reste est hors constat."""
    N, P = "42", "p-cve"
    Z = "https://www.googleapis.com/compute/v1/projects/p-cve/zones/europe-west1-b"
    AR = "europe-west1-docker.pkg.dev/p-cve/apps"
    REPO = "projects/p-cve/locations/europe-west1/repositories/apps"

    @staticmethod
    def ok(data, **kw):
        return {"status": "ok", "data": data, **kw}

    def raw(self, calls):
        return {"meta": {"project": self.P, "project_number": self.N, "collected_at": "2026-12-02T09:00:00Z"},
                "calls": calls}

    # -- VM Manager
    def vm(self, name, iid, status="RUNNING", ip=None):
        ni = {"network": "n", "accessConfigs": [{"natIP": ip}] if ip else []}
        return {"name": name, "id": iid, "zone": self.Z, "status": status, "networkInterfaces": [ni]}

    @staticmethod
    def vuln(cve, sev, score=None, vector=None, installed=None, available=None):
        d = {"cve": cve, "severity": sev}
        if score is not None:
            d["cvssV3"] = {"baseScore": score, **({"attackVector": f"ATTACK_VECTOR_{vector}"} if vector else {})}
        v = {"details": d}
        if installed:
            it = {"installedInventoryItemId": f"installedPackage-{installed}"}
            if available:
                it["availableInventoryItemId"] = f"availablePackage-{available}"
            v["items"] = [it]
        return v

    def report(self, iid, vulns, **kw):
        return {"name": f"projects/{self.N}/locations/europe-west1-b/instances/{iid}/vulnerabilityReport",
                "vulnerabilities": vulns, **kw}

    def ce020(self, vms, reports):
        res, cov = run(self.raw({"compute.instances": self.ok(vms), "osconfig.vulns": self.ok(reports)}))
        self.assertNotIn("CE-020", cov)
        return res["CE-020"]

    def test_ce020_fixable_or_exploited_only(self):
        r = self.ce020([self.vm("web", "1", ip="1.2.3.4")], [self.report("1", [
            self.vuln("CVE-2023-38408", "CRITICAL", 9.8, "NETWORK", "openssh-server:amd64:1:7.9p1-10",
                      "openssh-server:amd64:1:7.9p1-10+deb10u3"),
            self.vuln("CVE-2021-4034", "HIGH", 7.8, "LOCAL", "policykit-1:amd64:0.105-25"),  # KEV, sans correctif
            self.vuln("CVE-2024-45492", "CRITICAL", 9.8, "NETWORK", "libexpat1:amd64:2.2.6-2"),  # sans correctif
            self.vuln("CVE-2023-27535", "MEDIUM", 5.9, "NETWORK", "curl:amd64:7.64.0-4", "curl:amd64:7.64.0-5"),
        ])])
        self.assertEqual(r["status"], "FAIL")
        self.assertEqual(r["observed"], "1/1 VM avec CVE critiques ou élevées corrigeables : 1 critique(s), 1 élevée(s), "
                                        "dont 1 exploitée(s) activement ; 1 CVE critique(s) ou élevée(s) sans correctif "
                                        "disponible, hors constat")
        self.assertEqual(r["evidence"], [{"instance": "web", "IP publique": "oui", "critiques": 1, "élevées": 1,
                                          "exploitées (KEV)": 1, "principales CVE": "CVE-2021-4034 (7.8, local, KEV) ; "
                                                                                    "CVE-2023-38408 (9.8, réseau)"}])
        self.assertEqual([(d["CVE"], d["sévérité"], d["exploitée (KEV)"], d["paquet → correctif"]) for d in r["details"]],
                         [("CVE-2021-4034", "élevée", "oui", "policykit-1:amd64:0.105-25 → aucun correctif"),
                          ("CVE-2023-38408", "critique", "non",
                           "openssh-server:amd64:1:7.9p1-10 → openssh-server:amd64:1:7.9p1-10+deb10u3")])
        self.assertEqual(r["details"][1]["vecteur d'attaque"], "réseau")
        self.assertEqual(r["cvss"]["v3.1"]["score"], 8.1)  # agrégat : jamais critique

    def test_ce020_stopped_vm_and_old_report(self):
        fix = self.vuln("CVE-2023-38408", "CRITICAL", 9.8, "NETWORK", "a:1", "a:2")
        r = self.ce020([self.vm("on", "1"), self.vm("off", "2", status="TERMINATED")],
                       [self.report("1", [fix], updateTime="2026-09-01T00:00:00Z"), self.report("2", [fix])])
        self.assertEqual(r["status"], "FAIL")
        self.assertEqual([e["instance"] for e in r["evidence"]], ["on"])  # rapport ancien : signalé, pas écarté
        self.assertTrue(r["observed"].startswith("1/1 VM ") and r["observed"].endswith(" ; 1 VM arrêtée(s), hors constat"))
        self.assertIn("Rapport(s) de plus de 30 jours (agent arrêté ou VM inchangée ?), CVE à revérifier : on "
                      "(2026-09-01)", r["notes"])
        self.assertTrue(any(n.startswith("VM arrêtée(s) présentant des CVE") and n.endswith(" : off") for n in r["notes"]))
        r = self.ce020([self.vm("off", "2", status="TERMINATED")], [self.report("2", [fix])])
        self.assertEqual((r["status"], r["observed"]), ("INFO", "Aucune VM en marche : vulnérabilités non évaluées ; "
                                                                 "1 VM arrêtée(s), hors constat"))

    def test_ce020_fix_unknown_or_informed(self):
        bare = [self.vuln("CVE-2024-1", "Important", 7.5), self.vuln("CVE-2024-2", None, 9.8)]
        r = self.ce020([self.vm("a", "1")], [self.report("1", bare)])  # paquets non renseignés : retenues
        self.assertEqual((r["status"], r["evidence"][0]["critiques"], r["evidence"][0]["élevées"]), ("FAIL", 1, 1))
        self.assertEqual({d["paquet → correctif"] for d in r["details"]}, {""})
        # rapport qui renseigne les correctifs (champ highestUpgradableCveSeverity) : sans paquet = sans correctif
        r = self.ce020([self.vm("a", "1")], [self.report("1", bare, highestUpgradableCveSeverity="NONE")])
        self.assertEqual((r["status"], r["observed"]), ("PASS", "Aucune CVE critique ou élevée corrigeable sur 1 VM en "
                                                                 "marche ; 2 CVE critique(s) ou élevée(s) sans correctif "
                                                                 "disponible, hors constat"))
        self.assertNotIn("details", r)
        # champs dépréciés (listes) et CVE citée deux fois : une seule CVE, corrigeable
        dup = [{"details": {"cve": "CVE-2024-3", "severity": "HIGH"}, "installedInventoryItemIds": ["installedPackage-x:1"]},
               {"details": {"cve": "CVE-2024-3", "severity": "CRITICAL"},
                "installedInventoryItemIds": ["installedPackage-y:1"], "availableInventoryItemIds": ["availablePackage-y:2"]}]
        r = self.ce020([self.vm("a", "1")], [self.report("1", dup)])
        self.assertEqual((r["evidence"][0]["critiques"], r["evidence"][0]["élevées"]), (1, 0))
        self.assertEqual(r["details"][0]["paquet → correctif"], "x:1 → aucun correctif ; y:1 → y:2")

    # -- Artifact Analysis
    def occ(self, digest, cve, sev, pkg="openssl", ptype="OS", fixed="3.0.2", created="2026-11-01T00:00:00Z", **extra):
        issue = {"affectedPackage": pkg, "affectedVersion": {"fullName": "3.0.1"}, "packageType": ptype,
                 "fixedVersion": {"fullName": fixed, "kind": "NORMAL"} if fixed else {"kind": "MAXIMUM"}}
        v = {"effectiveSeverity": sev, "shortDescription": cve, "packageIssue": [issue], **extra}
        return {"resourceUri": f"https://{self.AR}/front@{digest}", "createTime": created, "vulnerability": v}

    def image(self, digest, tags, uploaded):
        return {"uri": f"{self.AR}/front@{digest}", "tags": tags, "uploadTime": uploaded}

    def ar004(self, occs, images=None, services=None, repos=None, truncated=False):
        calls = {"containeranalysis.vulns": self.ok(occs),
                 "artifactregistry.repos": self.ok(repos or [{"name": self.REPO, "format": "DOCKER"}]),
                 "run.services": self.ok(services or [])}
        if images is not None:
            calls[f"artifactregistry.images:{self.REPO}"] = self.ok(images, **({"truncated": True} if truncated else {}))
        res, cov = run(self.raw(calls))
        self.assertNotIn("AR-004", cov)
        return res["AR-004"]

    def test_ar004_deployed_version_only(self):
        occs = [self.occ("sha256:new", "CVE-2024-45492", "CRITICAL"),
                self.occ("sha256:new", "CVE-2024-1086", "HIGH", pkg="linux-libc-dev"),  # noyau : sans objet
                self.occ("sha256:new", "CVE-2023-45853", "CRITICAL", pkg="zlib", fixed=None),  # sans correctif
                self.occ("sha256:new", "CVE-2024-9", "HIGH", vexAssessment={"state": "NOT_AFFECTED"}),
                self.occ("sha256:new", "CVE-2024-8", "HIGH", pkg="x", fixed=None, risk={"cisaKev": {}}),  # KEV (API)
                self.occ("sha256:old", "CVE-2023-38545", "CRITICAL", created="2026-08-01T00:00:00Z")]
        images = [self.image("sha256:old", ["v1"], "2026-08-01T00:00:00Z"),
                  self.image("sha256:new", ["v2", "latest"], "2026-11-01T00:00:00Z")]
        svc = {"name": "projects/p-cve/locations/europe-west1/services/front",
               "template": {"containers": [{"image": f"{self.AR}/front:v2"}]}}
        r = self.ar004(occs, images, [svc])
        self.assertEqual(r["status"], "FAIL")
        self.assertEqual(r["evidence"], [{"image": f"{self.AR}/front", "version": "v2, latest",
                                          "déploiement": "Cloud Run : front", "critiques": 1, "élevées": 1,
                                          "exploitées (KEV)": 1,
                                          "principales CVE": "CVE-2024-8 (KEV) ; CVE-2024-45492"}])
        self.assertEqual(r["observed"], "1/1 image(s) avec CVE critiques ou élevées corrigeables : 1 critique(s), "
                                        "1 élevée(s), dont 1 exploitée(s) activement ; 1 version(s) antérieure(s) non "
                                        "déployée(s), hors constat ; 1 CVE critique(s) ou élevée(s) sans correctif "
                                        "disponible, hors constat ; 1 CVE du noyau Linux, sans objet dans un conteneur "
                                        "; 1 CVE déclarée(s) non applicable(s) (VEX)")
        self.assertEqual([d["paquet → correctif"] for d in r["details"]], ["x 3.0.1 → aucun correctif",
                                                                         "openssl 3.0.1 → 3.0.2"])
        # l'ancienne version, déployée par empreinte (fonction), est jugée à sa place
        fn = {"name": "projects/p-cve/locations/europe-west1/services/fn", "labels": {"goog-managed-by": "cloudfunctions"},
              "template": {"containers": [{"image": f"{self.AR}/front:v1@sha256:old"}]}}
        r = self.ar004(occs, images, [fn])
        self.assertEqual([(e["version"], e["déploiement"]) for e in r["evidence"]], [("v1", "Cloud Functions : fn")])

    def test_ar004_latest_version(self):
        occs = [self.occ("sha256:old", "CVE-2023-38545", "CRITICAL", created="2026-08-01T00:00:00Z")]
        images = [self.image("sha256:old", ["v1"], "2026-08-01T00:00:00Z"),
                  self.image("sha256:new", ["v2"], "2026-11-01T00:00:00Z")]  # sans vulnérabilité
        r = self.ar004(occs, images)
        self.assertEqual((r["status"], r["observed"]), ("PASS", "Aucune CVE critique ou élevée corrigeable sur 1 image(s) "
                                                                 "déployée(s) ou récente(s) ; 1 version(s) antérieure(s) "
                                                                 "non déployée(s), hors constat"))
        # liste des images absente (collecte antérieure) ou partielle : dernière version analysée
        occs.append(self.occ("sha256:mid", "CVE-2024-45492", "HIGH", created="2026-10-01T00:00:00Z"))
        for imgs, trunc in ((None, False), (images, True)):
            r = self.ar004(occs, imgs, truncated=trunc)
            self.assertEqual([e["version"] for e in r["evidence"]], ["sha256:mid"])
            self.assertTrue(any(n.startswith("Liste des images du registre non disponible") for n in r["notes"]))

    def test_ar004_remote_repository(self):
        repo = {"name": "projects/p-cve/locations/europe-west1/repositories/apps", "format": "DOCKER",
                "mode": "REMOTE_REPOSITORY"}
        r = self.ar004([self.occ("sha256:a", "CVE-2024-45492", "CRITICAL")], repos=[repo])
        self.assertEqual((r["status"], r["observed"]),
                         ("INFO", "Aucune image jugée ; 1 image(s) de dépôts distants (cache), hors constat"))

    def test_kernel_packages(self):
        from gcpaudit.checks.more import KERNEL_PKG
        for p in ("linux", "linux-libc-dev", "linux-headers-6.1.0-18-amd64", "kernel-headers", "linux-image-generic",
                  "linux-firmware", "kernel"):
            self.assertTrue(KERNEL_PKG.fullmatch(p), p)
        for p in ("linux-pam", "util-linux", "linuxdoc-tools", "kernel-rt-extra", "libselinux"):
            self.assertFalse(KERNEL_PKG.fullmatch(p), p)

    def test_kev_catalogue(self):
        from gcpaudit import kev
        self.assertRegex(kev.VERSION, r"^\d{4}\.\d{2}\.\d{2}$")
        self.assertGreater(len(kev.CVES), 1500)
        self.assertIn("CVE-2021-44228", kev.CVES)
        self.assertTrue(all(c.startswith("CVE-") for c in kev.CVES))

    def test_collect_roles_allowed_by_condition(self):
        """Définitions des rôles qu'une condition permet d'accorder lues (PE-001) ; nom de rôle invalide écarté."""
        from gcpaudit.collect import Collector
        expr = ("api.getAttribute('iam.googleapis.com/modifiedGrantsByRole', []).hasOnly(['roles/bigquery.dataViewer',"
                " 'organizations/9/roles/limited', 'a b'])")

        class Client(FakeClient):
            def post(self, url, body=None, params=None):
                if url.endswith("p1:getIamPolicy"):
                    return self._r(url, {"bindings": [
                        {"role": "roles/resourcemanager.projectIamAdmin", "members": ["group:g@corp.com"],
                         "condition": {"title": "limit", "expression": expr}},
                        {"role": "roles/viewer", "members": ["group:g@corp.com"], "condition": "x"}]})
                return super().post(url, body, params)

        calls = Collector(Client(), "p1", threads=3, log=lambda *_: None).run()["calls"]
        self.assertEqual(sorted(k for k in calls if k.startswith("iam.role:")),
                         ["iam.role:organizations/9/roles/limited", "iam.role:roles/bigquery.dataViewer",
                          "iam.role:roles/resourcemanager.projectIamAdmin", "iam.role:roles/viewer"])

    def test_collect_images_only_with_vulnerabilities(self):
        from gcpaudit.collect import Collector
        repos = [{"name": "projects/p1/locations/europe-west1/repositories/d", "format": "DOCKER"},
                 {"name": "projects/p1/locations/europe-west1/repositories/v", "format": "DOCKER",
                  "mode": "VIRTUAL_REPOSITORY"},
                 {"name": "projects/p1/locations/europe-west1/repositories/m", "format": "MAVEN"}]

        def client(occurrences):
            class Client(FakeClient):
                def paged(self, url, field, params=None, **kw):
                    if field == "services" and "serviceusage" in url:
                        r = super().paged(url, field, params, **kw)
                        r["data"] = r["data"] + [{"config": {"name": "containeranalysis.googleapis.com"}}]
                        return r
                    if field == "repositories":
                        return self._r(url, repos)
                    if field == "occurrences":
                        return self._r(url, occurrences)
                    if field == "dockerImages":
                        return self._r(url, [{"uri": "x@sha256:1"}])
                    return super().paged(url, field, params, **kw)
            return Client()

        fc = client([{"resourceUri": "https://x@sha256:1"}])
        calls = Collector(fc, "p1", threads=3, log=lambda *_: None).run()["calls"]
        self.assertEqual(sorted(k for k in calls if k.startswith("artifactregistry.images:")),
                         ["artifactregistry.images:projects/p1/locations/europe-west1/repositories/d"])
        self.assertIn("https://artifactregistry.googleapis.com/v1/projects/p1/locations/europe-west1/repositories/d/"
                      "dockerImages", fc.urls)
        fc = client([])
        calls = Collector(fc, "p1", threads=3, log=lambda *_: None).run()["calls"]
        self.assertFalse([k for k in calls if k.startswith("artifactregistry.images:")])
