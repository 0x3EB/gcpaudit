#!/usr/bin/env python3
"""Fichiers de référence des rapports (report.py, report_multi.py) et des mouvements latéraux (lateral.py),
produits par le gcpaudit Python, pour les tests de parité octet pour octet du portage Go.

Écrit :
  internal/report/testdata/cases/<cas>/{input.json, findings.json, report.html}
  internal/report/testdata/index/<cas>/{input.json, index.html, consolidated.json}
  internal/report/testdata/round.json            round(100 * p / n, 1) (repr Python), n = 1..150, p = 0..n
  internal/lateral/testdata/lateral.json         scénarios multi-projets + arêtes attendues

La chaîne de version est remplacée par « @VERSION@ » (le test Go y substitue version.Version).
Les résultats passent par un aller-retour JSON avant write_html / write_index (le test Go charge le JSON).

Usage (depuis gcpaudit/) :
  <venv>/bin/python go/internal/report/testdata/gen_ref.py
"""
from __future__ import annotations

import copy
import json
import os
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPORT = os.path.dirname(HERE)
GO = os.path.dirname(os.path.dirname(REPORT))
PYSRC = os.path.dirname(GO)
sys.path.insert(0, PYSRC)

import gcpaudit.report as report  # noqa: E402
import gcpaudit.report_multi as report_multi  # noqa: E402
from gcpaudit.lateral import lateral  # noqa: E402
from gcpaudit.model import run_checks  # noqa: E402

VERSION = "@VERSION@"
DOMAINS = ["example.com"]
CASES = os.path.join(HERE, "cases")
INDEX = os.path.join(HERE, "index")
LATERAL = os.path.join(GO, "internal", "lateral", "testdata")


def rt(x):
    """Aller-retour JSON (ordre conservé)."""
    return json.loads(json.dumps(x, ensure_ascii=False))


def dump(path, obj):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=1)


def load_base(name):
    with open(os.path.join(GO, "testdata", f"raw_{name}.json"), encoding="utf-8") as f:
        return json.load(f)


# ------------------------------------------------------------------ données synthétiques
SPECIAL = "<b>&amp; \"guillemets\" l'apostrophe</b> — « Démo »  nbsp \x01ctl\ttab\nlf\rcr  ls ps \x7fdel \u0085nel 🙂 \\ /"


def ok(data, **kw):
    return {"status": "ok", "data": data, **kw}


def mk(project, number, calls, **meta):
    m = {"tool": "gcpaudit", "project": project, "project_number": number, "collected_at": "2026-12-02T09:00:00Z",
         "identity": "auditor@example.com", "auth": "test"}
    m.update(meta)
    return {"meta": m, "calls": calls}


def bnd(role, *members, condition=None):
    b = {"role": role, "members": list(members)}
    if condition:
        b["condition"] = condition
    return b


def lateral_raws():
    alpha = mk("alpha", "111111111111", {
        "crm.project": ok({"projectId": "alpha", "projectNumber": "111111111111"}),
        "crm.org": ok({"displayName": "Example.COM"}),
        "crm.iam": ok({"bindings": [
            bnd("roles/owner", "user:boss@example.com", "serviceAccount:admin-sa@alpha.iam.gserviceaccount.com"),
            bnd("roles/editor", "serviceAccount:sa1@beta.iam.gserviceaccount.com"),
            bnd("roles/viewer", "serviceAccount:222222222222-compute@developer.gserviceaccount.com",
                "serviceAccount:x@gamma.iam.gserviceaccount.com", "serviceAccount:d@delta.iam.gserviceaccount.com"),
            bnd("projects/alpha/roles/deployer", "serviceAccount:sa2@beta.iam.gserviceaccount.com",
                "serviceAccount:dang-sa@alpha.iam.gserviceaccount.com"),
            bnd("roles/pubsub.admin", "serviceAccount:ext@gamma.iam.gserviceaccount.com"),
            bnd("roles/storage.objectViewer", "serviceAccount:ext@gamma.iam.gserviceaccount.com",
                condition={"title": "temp", "expression": "request.time < timestamp('2027-01-01T00:00:00Z')"}),
            bnd("roles/run.invoker", "serviceAccount:beta@appspot.gserviceaccount.com",
                "serviceAccount:333333333333-compute@developer.gserviceaccount.com",
                "serviceAccount:@appspot.gserviceaccount.com",
                "serviceAccount:555555555555-compute@developer.gserviceaccount.com",
                "serviceAccount:222222222222@cloudbuild.gserviceaccount.com",
                "serviceAccount:service-111111111111@gcp-sa-pubsub.iam.gserviceaccount.com",
                "serviceAccount:svc@alpha.iam.gserviceaccount.com",
                "serviceAccount:111111111111-compute@developer.gserviceaccount.com"),
            bnd("roles/compute.viewer", "serviceAccount:noat"),
        ] + [bnd(f"roles/very.long.role.name.number{i}.viewer", "serviceAccount:ext@gamma.iam.gserviceaccount.com")
             for i in range(12)]}),
        "iam.custom_roles": ok([{"name": "projects/alpha/roles/deployer", "includedPermissions": [
            "iam.serviceAccounts.actAs", "compute.instances.create", "run.services.create",
            "compute.instances.setMetadata", "resourcemanager.projects.get"]}]),
        "iam.role:roles/viewer": ok({"includedPermissions": ["resourcemanager.projects.get"]}),
        "iam.role:roles/editor": ok({"includedPermissions": ["iam.serviceAccounts.actAs", "compute.instances.create"]}),
        "iam.role:roles/iam.serviceAccountUser": ok({"includedPermissions": ["iam.serviceAccounts.actAs"]}),
        "iam.role:roles/iam.serviceAccountTokenCreator": ok({"includedPermissions": [
            "iam.serviceAccounts.getAccessToken", "iam.serviceAccounts.signJwt"]}),
        "iam.sa_iam:admin-sa@alpha.iam.gserviceaccount.com": ok({"bindings": [
            bnd("roles/iam.serviceAccountTokenCreator", "serviceAccount:sa3@beta.iam.gserviceaccount.com", "group:x@example.com")]}),
        "iam.sa_iam:plain-sa@alpha.iam.gserviceaccount.com": ok({"bindings": [
            bnd("roles/iam.serviceAccountUser", "serviceAccount:sa1@beta.iam.gserviceaccount.com",
                "serviceAccount:service-222@gcp-sa-cloudbuild.iam.gserviceaccount.com")]}),
        "iam.sa_iam:other@alpha.iam.gserviceaccount.com": {"status": "denied", "http": 403, "error": "denied"},
        "iam.sa_iam:dang-sa@alpha.iam.gserviceaccount.com": ok({"bindings": [
            bnd("roles/iam.serviceAccountTokenCreator", "serviceAccount:sa4@beta.iam.gserviceaccount.com")]}),
        "iam.sa_iam:empty@alpha.iam.gserviceaccount.com": ok(None),
        "compute.instances": ok([
            {"name": "alpha-vm", "serviceAccounts": [{"email": "sa9@alpha.iam.gserviceaccount.com"}],
             "networkInterfaces": [{"accessConfigs": [{"natIP": "1.2.3.4"}]}]}]),
    }, identity="auditeur <test> & 'co'")
    beta = mk("beta", "222222222222", {
        "crm.ancestry": ok({"ancestor": [{"resourceId": {"type": "project", "id": "beta"}},
                                         {"resourceId": {"type": "organization", "id": "999"}}]}),
        "crm.iam": ok({"bindings": [
            bnd("roles/owner", "serviceAccount:sa9@alpha.iam.gserviceaccount.com"),
            bnd("roles/viewer", "serviceAccount:sa1@beta.iam.gserviceaccount.com"),
        ]}),
        "compute.instances": ok([
            {"name": "vm1", "serviceAccounts": [{"email": "sa1@beta.iam.gserviceaccount.com"}],
             "networkInterfaces": [{"accessConfigs": [{"natIP": "34.1.1.1"}]}]},
            {"name": "vm2", "serviceAccounts": [{"email": "other@beta.iam.gserviceaccount.com"},
                                                {"email": "sa1@beta.iam.gserviceaccount.com"}],
             "networkInterfaces": [{"accessConfigs": []}, {}]},
            {"name": "vm3", "serviceAccounts": [{"email": "222222222222-compute@developer.gserviceaccount.com"}],
             "networkInterfaces": [{"accessConfigs": [{"natIP": None}, {"natIP": ""}]}]},
            {"name": "vm4", "labels": {"goog-gke-node": ""},
             "serviceAccounts": [{"email": "sa2@beta.iam.gserviceaccount.com"}], "networkInterfaces": None},
        ]),
        "functions.list": ok([
            {"name": "projects/beta/locations/eu/functions/fn1",
             "serviceConfig": {"serviceAccountEmail": "sa1@beta.iam.gserviceaccount.com",
                               "service": "projects/beta/locations/eu/services/fn1"}},
            {"name": "projects/beta/locations/eu/functions/fn2",
             "serviceConfig": {"serviceAccountEmail": "sa2@beta.iam.gserviceaccount.com",
                               "service": "projects/beta/locations/eu/services/fn2"}},
            {"name": "projects/beta/locations/eu/functions/fn3",
             "serviceConfig": {"serviceAccountEmail": "sa1@beta.iam.gserviceaccount.com"}},
            {"name": "fn4", "serviceConfig": None},
        ]),
        "functions.iam:projects/beta/locations/eu/functions/fn1": ok({"bindings": [
            bnd("roles/cloudfunctions.invoker", "allUsers")]}),
        "run.iam:projects/beta/locations/eu/services/fn2": ok({"bindings": [
            bnd("roles/run.invoker", "allAuthenticatedUsers")]}),
        "run.services": ok([
            {"name": "projects/beta/locations/eu/services/svc1", "template": {"serviceAccount": "sa1@beta.iam.gserviceaccount.com"}},
            {"name": "projects/beta/locations/eu/services/svc2", "template": {"serviceAccount": "sa2@beta.iam.gserviceaccount.com"}},
            {"name": "svc3", "template": None},
        ]),
        "run.iam:projects/beta/locations/eu/services/svc1": ok({"bindings": [bnd("roles/run.invoker", "allUsers")]}),
        "run.iam:projects/beta/locations/eu/services/svc2": ok({"bindings": [bnd("roles/run.invoker", "user:a@example.com")]}),
        "gke.clusters": ok([
            {"name": "c1", "nodePools": [{"name": "np1", "config": {"serviceAccount": "sa2@beta.iam.gserviceaccount.com"}},
                                         {"name": "np2", "config": None},
                                         {"name": "np3", "config": {"serviceAccount": "sa1@beta.iam.gserviceaccount.com"}}]},
            {"name": "c2", "nodePools": None},
        ]),
        "cloudbuild.triggers": ok([
            {"name": "t1", "serviceAccount": "projects/beta/serviceAccounts/sa1@beta.iam.gserviceaccount.com"},
            {"serviceAccount": "projects/beta/serviceAccounts/sa2@beta.iam.gserviceaccount.com"},
            {"name": "t3", "serviceAccount": None},
        ]),
        "iam.sa_keys:sa1@beta.iam.gserviceaccount.com": ok({"keys": [{"name": "k1"}, {"name": "k2"}]}),
        "iam.sa_keys:sa2@beta.iam.gserviceaccount.com": ok({"keys": []}),
        "iam.sa_iam:sa1@beta.iam.gserviceaccount.com": ok({"bindings": [
            bnd("roles/iam.serviceAccountTokenCreator", *[f"user:u{i}@example.com" for i in range(4)]),
            bnd("roles/iam.serviceAccountKeyAdmin", "group:g@example.com", "user:z@example.com"),
            bnd("roles/viewer", "user:no@example.com")]}),
        "iam.sa_iam:sa2@beta.iam.gserviceaccount.com": ok({"bindings": [
            bnd("roles/iam.serviceAccountUser", "user:x@example.com"),
            bnd("roles/iam.serviceAccountKeyAdmin", "user:y@example.com", "user:y2@example.com", "user:y3@example.com",
                "user:y4@example.com", "user:y5@example.com")]}),
    })
    delta = mk("delta", "444444444444", {
        "crm.iam": {"status": "denied", "http": 403, "error": "Permission 'resourcemanager.projects.getIamPolicy' denied"},
        "iam.sa_iam:z@delta.iam.gserviceaccount.com": ok({"bindings": [
            bnd("roles/owner", "serviceAccount:sa1@beta.iam.gserviceaccount.com")]}),
    })
    epsilon = mk("epsilon", "", {
        "crm.project": ok({"projectId": "epsilon", "projectNumber": "555555555555"}),
        "crm.iam": ok({"bindings": [bnd("roles/viewer", "user:a@example.com")]}),
        "compute.instances": ok([
            {"name": "eps-vm", "serviceAccounts": [{"email": "555555555555-compute@developer.gserviceaccount.com"}],
             "networkInterfaces": [{"accessConfigs": [{"natIP": "8.8.8.8"}]}]}]),
    })
    return [alpha, beta, delta, epsilon]


def synth_raw():
    raw = copy.deepcopy(load_base("dev"))
    meta = raw["meta"]
    meta["project_name"] = SPECIAL
    meta = {"report_version": "ancienne", **meta, "nested": {"a": [1.5, 1e-05, 1e16, 100.0, -0.0, None, True], "b": {}},
            "empty_list": [], "big": 12345678901234567890}
    raw["meta"] = meta
    calls = raw["calls"]
    calls["test.denied_long"] = {"status": "denied", "http": 403, "error": ("Accès refusé « é » " * 20)}
    calls["test.error_none_http"] = {"status": "error", "http": None, "error": None}
    calls["test.disabled"] = {"status": "disabled", "error": SPECIAL}
    calls["test.nostatus"] = {"data": []}
    calls["test.weird"] = {"status": "weird"}
    calls["test.http_float"] = {"status": "error", "http": 500.0, "error": ["liste", 1]}
    del calls["serviceusage.enabled"]
    return raw


def mutate_synth(results, coverage):
    fails = [r for r in results if r["status"] == "FAIL"]
    r0 = fails[0]
    rows = []
    for i in range(612):
        row = {"n": i, "texte": SPECIAL if i % 7 == 0 else f"ligne {i}"}
        if i % 3 == 0:
            row["flottant"] = [1.5, 0.1 + 0.2, 1e-05, 1e16, 100.0, -0.0, 2.5e-7, 123456789.125][i % 8]
        if i % 5 == 0:
            row["liste"] = [None, True, False, "a'b", 'a"b', "a'\"b", 1, 2.0, {"k": "v", "n": None}, [], {}]
        if i % 11 == 0:
            row["dict"] = {"x": [1, "y"], "z": {"w": False}}
        if i % 13 == 0:
            row["nul"] = None
            row["bool"] = i % 2 == 0
            row["grand"] = 12345678901234567890
        if i % 17 == 0:
            row["vide"] = ""
        rows.append(row)
    r0["evidence"] = rows
    r0["notes"] = [SPECIAL, "note 2", ""]
    r0["refs"] = []
    r0["observed"] = SPECIAL
    r0["proof"] = ""
    if len(fails) > 1:
        fails[1]["observed"] = ""
        fails[1]["rationale"] = ""
        fails[1]["remediation"] = ""
        fails[1]["severity"] = "info"
        fails[1]["refs"] = ["", "x"]
        fails[1]["evidence"] = [{"a": 1}, {}, {"b": None, "a": "é"}]
    passes = [r for r in results if r["status"] == "PASS"]
    if passes:
        passes[0]["rationale"] = "ignorée (conforme)"
        passes[0]["title"] = SPECIAL
    nas = [r for r in results if r["status"] == "NA"]
    if nas:
        nas[0]["proof"] = "ignorée (N/A)"
        nas[0]["observed"] = SPECIAL
    infos = [r for r in results if r["status"] == "INFO"]
    if infos:
        infos[0]["remediation"] = "ignorée (INFO)"
    base = {k: coverage[0][k] for k in ("id", "section", "title", "severity", "refs")} if coverage else \
        {"id": "GOV-001", "section": "gov", "title": "t", "severity": "low", "refs": []}
    coverage.append({**base, "id": "ZZZ-001", "key": "x.y", "status": "weird", "error": None})
    coverage.append({**base, "id": "AAA-001", "key": "x.z", "status": "denied", "error": "é" * 300 + SPECIAL})
    coverage.append({**base, "id": "AAA-002", "section": "apikeys", "key": "k", "status": "bug",
                     "error": "KeyError: 'x' @ 12"})
    return results, coverage


# ------------------------------------------------------------------ génération
def gen_case(name, raw, base, show_secrets, extra_meta, mutate=None):
    ctx, results, coverage = run_checks(raw, show_secrets=show_secrets, domains=DOMAINS)
    results, coverage = rt(results), rt(coverage)
    if mutate:
        results, coverage = mutate(results, coverage)
        results, coverage = rt(results), rt(coverage)
    d = os.path.join(CASES, name)
    os.makedirs(d, exist_ok=True)
    report.write_json(os.path.join(d, "findings.json"), ctx, results, coverage, extra_meta)
    report.write_html(os.path.join(d, "report.html"), ctx, results, coverage, extra_meta)
    inp = {"show_secrets": show_secrets, "domains": DOMAINS, "extra_meta": extra_meta,
           "results": results, "coverage": coverage}
    if base:
        inp["base"] = base
    else:
        inp["raw"] = raw
    dump(os.path.join(d, "input.json"), inp)
    return {"name": name, "ctx": ctx, "results": results, "coverage": coverage}


def check_roundtrip(raw):
    """Le HTML ne doit pas dépendre de l'aller-retour JSON (tuples, ensembles...)."""
    import tempfile
    ctx, results, coverage = run_checks(raw, domains=DOMAINS)
    with tempfile.TemporaryDirectory() as t:
        a, b = os.path.join(t, "a"), os.path.join(t, "b")
        report.write_html(a, ctx, results, coverage, {})
        report.write_html(b, ctx, rt(results), rt(coverage), {})
        if open(a, encoding="utf-8").read() != open(b, encoding="utf-8").read():
            print(f"ATTENTION : HTML différent après aller-retour JSON ({raw['meta'].get('project')})")


def gen_index(name, items):
    """items : [(cas généré, chemin du rapport)]."""
    d = os.path.join(INDEX, name)
    os.makedirs(d, exist_ok=True)
    entries = [{"project": c["ctx"].p, "ctx": c["ctx"], "results": c["results"],
                "coverage": c["coverage"], "report": rep, "dir": "d", "html": "h"} for c, rep in items]
    report_multi.write_index(d, entries)
    dump(os.path.join(d, "input.json"), {"entries": [{"case": c["name"], "report": rep} for c, rep in items]})


def main():
    report.__version__ = VERSION
    report_multi.__version__ = VERSION
    for d in (CASES, INDEX):
        shutil.rmtree(d, ignore_errors=True)
    os.makedirs(LATERAL, exist_ok=True)

    prod, dev = load_base("prod"), load_base("dev")
    for raw in (prod, dev):
        check_roundtrip(raw)

    def em(raw, show=False):
        return {"identity": raw["meta"]["identity"], "auth": raw["meta"]["auth"], "show_secrets": show}

    cases = {}
    cases["prod"] = gen_case("prod", prod, "prod", False, em(prod))
    cases["dev"] = gen_case("dev", dev, "dev", False, em(dev))
    cases["prod_secrets"] = gen_case("prod_secrets", prod, "prod", True, em(prod, True))
    syn = synth_raw()
    cases["synth"] = gen_case("synth", syn, None, False,
                              {"identity": SPECIAL, "auth": None, "show_secrets": 1, "zz": [1.5, None, {"a": []}]},
                              mutate_synth)
    empty = copy.deepcopy(dev)
    empty["meta"] = {"project": "vide & <co>"}
    cases["empty"] = gen_case("empty", empty, None, False, {}, lambda r, c: ([], []))
    nometa = {"calls": {"serviceusage.enabled": ok([{"config": {"name": "b.googleapis.com"}},
                                                    {"name": "projects/1/services/a.googleapis.com/"},
                                                    {"config": {"name": "b.googleapis.com"}}, {"config": {}}])}}
    cases["nometa"] = gen_case("nometa", nometa, None, False, {"identity": "x"},
                               lambda r, c: ([x for x in r if x["status"] in ("INFO", "NA")][:3], c[:2]))
    lat = lateral_raws()
    for raw in lat:
        p = raw["meta"]["project"]
        cases[p] = gen_case(p, raw, None, False, em(raw))

    gen_index("demo", [(cases["prod"], "gcpaudit-demo-shop-prod/report.html"),
                       (cases["dev"], "gcpaudit-demo-shop-dev/report.html")])
    gen_index("lat", [(cases["alpha"], "gcpaudit-alpha/report.html"), (cases["beta"], "x'y & <z>/report.html"),
                      (cases["delta"], "delta.html"), (cases["epsilon"], "e/report.html"),
                      (cases["synth"], "s/report.html")])
    gen_index("empty", [(cases["empty"], "vide/report.html")])
    gen_index("nometa", [(cases["nometa"], "n/report.html"), (cases["dev"], "d/report.html")])

    # arrondi du taux de conformité
    rounds = [repr(round(100 * p / n, 1)) for n in range(1, 151) for p in range(0, n + 1)]
    rounds += [repr(round(100 * p / 400, 1)) for p in range(0, 401)]
    dump(os.path.join(HERE, "round.json"), rounds)

    # mouvements latéraux
    scen = []
    for name, raws in (("demo", [prod, dev]), ("demo_rev", [dev, prod]), ("synth", lat), ("synth_rev", lat[::-1]),
                       ("single", [lat[0]]), ("dup", [lat[1], lat[0], lat[1]])):
        ctxs = [run_checks(r, domains=DOMAINS)[0] for r in raws]
        refs = ["prod" if r is prod else "dev" if r is dev else r for r in raws]  # base : go/testdata/raw_<nom>.json
        scen.append({"name": name, "raws": refs, "edges": lateral(ctxs)})
    dump(os.path.join(LATERAL, "lateral.json"), {"scenarios": scen})
    for s in scen:
        print(f"latéral {s['name']}: {len(s['edges'])} arête(s)")
    print("ok")


if __name__ == "__main__":
    main()
