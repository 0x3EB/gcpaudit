#!/usr/bin/env python3
"""Cas faits main des corrections du 2026-12-04 (IAM-002 : comptes de service et groupes imbriqués des groupes ;
PE-001 : liaisons conditionnelles ; PE-002 : rôle OIDC et rôles personnalisés d'impersonation), résultats du moteur
Python de référence.

Chaque cas part d'une collecte de référence (testdata/raw_<base>.json), remplace (set) ou supprime (del) des clés de
« calls », complète « meta », et enregistre le résultat Python des contrôles listés (ids). Le test Go
(corrections_test.go) rejoue les mêmes cas.

Usage (depuis gcpaudit/go) : python3 internal/checks/iam/testdata/gen_corrections.py
"""
from __future__ import annotations

import copy
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
GO = os.path.abspath(os.path.join(HERE, "..", "..", "..", ".."))
sys.path.insert(0, os.path.dirname(GO))

from gcpaudit import checks  # noqa: E402,F401
from gcpaudit.model import run_checks  # noqa: E402

BASES = {b: json.load(open(os.path.join(GO, "testdata", f"raw_{b}.json"), encoding="utf-8")) for b in ("prod",)}
CASES = []


def ok(data, **kw):
    return {"status": "ok", "data": data, **kw}


def denied():
    return {"status": "denied", "http": 403, "error": "refusé (test)"}


def case(name, ids, set_=None, delete=(), meta=None, base="prod", domains=("example.com",)):
    CASES.append({"name": name, "base": base, "ids": list(ids), "set": set_ or {}, "del": list(delete),
                  "meta": meta or {}, "domains": list(domains)})


P = "demo-shop-prod"

# ------------------------------------------------------------------ IAM-002
I2 = ["IAM-002"]


def mem(ident, typ="<absent>"):
    m = {"preferredMemberKey": {"id": ident}}
    if typ != "<absent>":
        m["type"] = typ
    return m


DEVS = ok([mem("dave@example.com", "USER"), mem("freelance.dev@gmail.com", "USER"),
           mem("deployer@other-proj.iam.gserviceaccount.com", "SERVICE_ACCOUNT"),
           mem("robot@other.gserviceaccount.com", "USER"), mem("x@notgserviceaccount.com", "USER"),
           mem("ext-team@partner.com", "GROUP"), mem("team@example.com", "GROUP"),
           mem("sa-typed@partner.com", "SERVICE_ACCOUNT"), mem("anon@partner.com", None), mem("GMail@GMAIL.COM"),
           mem("grp@EXAMPLE.COM.gserviceaccount.com", "GROUP"), mem("sub@dept.example.com", "GROUP")])
case("iam2-groupes", I2, {"cloudidentity.members:devs@example.com": DEVS})
case("iam2-groupes-sans-domaine", I2, {"cloudidentity.members:devs@example.com": DEVS, "crm.org": denied()}, domains=())
case("iam2-groupes-sa-seuls", I2, {"cloudidentity.members:devs@example.com": ok([
    mem("a@p.iam.gserviceaccount.com", "SERVICE_ACCOUNT"), mem("b@gmail.com", "SERVICE_ACCOUNT")])})
case("iam2-groupes-imbriques-internes", I2, {"cloudidentity.members:devs@example.com": ok([
    mem("t1@example.com", "GROUP"), mem("t2@example.com", "GROUP"), mem("t3@example.com", "GROUP")])})

# ------------------------------------------------------------------ PE-001
P1 = ["PE-001"]
EMPTY = ok({"bindings": []})
ANC = {"crm.iam.folder:222222222222": EMPTY, "crm.iam.org:111111111111": EMPTY}
CR = copy.deepcopy(BASES["prod"]["calls"]["iam.custom_roles"])
CR["data"].append({"name": f"projects/{P}/roles/godmode", "includedPermissions": [
    "resourcemanager.projects.setIamPolicy", "iam.serviceAccounts.getAccessToken", "iam.serviceAccountKeys.create",
    "iam.roles.update", "orgpolicy.policy.set", "compute.instances.setMetadata", "storage.hmacKeys.create",
    "iam.serviceAccounts.actAs", "compute.instances.create", "run.jobs.create", "aiplatform.customJobs.create"]})


def pol(*bindings):
    return {"crm.iam": ok({"bindings": list(bindings)}), "iam.custom_roles": CR, **ANC}


def b(role, *members, title=None, expr=None):
    x = {"role": role, "members": list(members)}
    if title is not None or expr is not None:
        x["condition"] = {k: v for k, v in (("title", title), ("expression", expr)) if v is not None}
    return x


EXP = "request.time < timestamp(\"2027-01-01T00:00:00Z\")"
case("pe1-condition-seule", P1, pol(b("roles/editor", "user:cond@example.com", title="temp", expr=EXP),
                                    b("roles/viewer", "user:cond@example.com", "user:v@example.com")))
case("pe1-mixte", P1, pol(
    b("roles/editor", "user:a@example.com"), b("roles/editor", "user:b@example.com", expr=EXP),
    b("roles/owner", "user:c@example.com", title="break-glass"), b("roles/viewer", "user:c@example.com"),
    b("roles/owner", "user:d@example.com"), b("roles/editor", "user:d@example.com", title="d-cond"),
    b("roles/iam.serviceAccountAdmin", "user:e@example.com"), b("roles/editor", "user:e@example.com", title="e-cond"),
    b("roles/editor", f"serviceAccount:service-123456789012@gcp-sa-cloudbuild.iam.gserviceaccount.com", "allUsers",
      "allAuthenticatedUsers")))
case("pe1-conditions-longues", P1, pol(
    b(f"projects/{P}/roles/godmode", "user:l@example.com", title="x" * 80),
    b("roles/editor", "user:l@example.com", title="y" * 80), b("roles/viewer", "user:l@example.com", title="z" * 80),
    b("roles/browser", "user:l@example.com", expr="w" * 30)))
case("pe1-inconnus-owner", P1, pol(b("roles/owner", "user:o@example.com"), b("roles/zzz.inconnu", "user:o@example.com"),
                                   b("roles/editor", "user:p@example.com"),
                                   b("roles/yyy.inconnu", "user:p@example.com", title="t")))
case("pe1-tous-inconnus", P1, pol(b("roles/unknown.a", "user:x@example.com", title="t"),
                                  b("roles/unknown.b", "user:y@example.com")))
case("pe1-pass", P1, pol(b("roles/viewer", "user:v@example.com"), b("roles/owner", "user:o@example.com"),
                         b("roles/viewer", "user:w@example.com", title="t")))
case("pe1-condition-vide", P1, pol(b("roles/editor", "user:f@example.com", title="", expr=""),
                                   {"role": "roles/editor", "members": ["user:g@example.com"], "condition": {}},
                                   {"role": "roles/editor", "members": ["user:h@example.com"], "condition": None}))
case("pe1-owner-condition-seule", P1, pol(b("roles/owner", "user:c@example.com", title="break-glass")))
case("pe1-heritage", P1, {**pol(b("roles/editor", "user:a@example.com", title="t")),
                          "crm.iam.folder:222222222222": ok({"bindings": [b("roles/editor", "user:a@example.com")]})})

# ------------------------------------------------------------------ PE-002
P2 = ["PE-002"]
SA = f"plain@{P}.iam.gserviceaccount.com"
PRIV = f"ci-deployer@{P}.iam.gserviceaccount.com"
CR2 = copy.deepcopy(BASES["prod"]["calls"]["iam.custom_roles"])
CR2["data"] += [{"name": f"projects/{P}/roles/impers", "includedPermissions": [
    "iam.serviceAccounts.getAccessToken", "iam.serviceAccounts.actAs", "compute.instances.get",
    "iam.serviceAccounts.signBlob", "iam.serviceAccounts.signBlob"]},
    {"name": f"projects/{P}/roles/lecture", "includedPermissions": ["iam.serviceAccounts.get"]},
    {"name": 1, "includedPermissions": ["iam.serviceAccounts.signJwt"]}]


def sa_iam(*bindings, sas=(SA,), extra=None):
    s = {"iam.service_accounts": ok([{"email": e} for e in sas]), "iam.custom_roles": CR2,
         f"iam.sa_iam:{SA}": ok({"bindings": list(bindings)})}
    s.update(extra or {})
    return s


case("pe2-roles-personnalises", P2, sa_iam(
    {"role": f"projects/{P}/roles/impers", "members": ["user:x@example.com", f"serviceAccount:{SA}",
                                                       f"serviceAccount:service-{1}@gcp-sa-x.iam.gserviceaccount.com"]},
    {"role": "roles/iam.serviceAccountOpenIdTokenCreator", "members": ["user:y@example.com"]},
    {"role": "roles/iam.serviceAccountAdmin", "members": ["user:z@example.com"]},
    {"role": "roles/viewer", "members": ["user:v@example.com"]},
    {"role": f"projects/{P}/roles/deployer", "members": ["user:d@example.com"]},
    {"role": f"projects/{P}/roles/lecture", "members": ["user:l@example.com"]},
    {"role": "roles/inconnu", "members": ["user:u@example.com"]},
    {"role": None, "members": ["user:n@example.com"]},
    {"role": 5, "members": ["user:five@example.com"]},
    {"role": True, "members": ["user:true@example.com"]},
    {"role": 2.5, "members": ["user:f@example.com"]},
    {"members": ["user:sans-role@example.com"]},
    extra={"iam.role:5": ok({"includedPermissions": ["iam.serviceAccounts.getAccessToken", "x.y"]}),
           "iam.role:2.5": ok({"includedPermissions": ["x.y"]})}))
case("pe2-sa-privilegie", P2, sa_iam(
    {"role": f"projects/{P}/roles/deployer", "members": ["user:d@example.com"]}, sas=(SA, PRIV),
    extra={f"iam.sa_iam:{PRIV}": ok({"bindings": [{"role": f"projects/{P}/roles/impers", "members": ["group:g@example.com"]},
                                                  {"role": "roles/iam.serviceAccountOpenIdTokenCreator",
                                                   "members": ["user:o@example.com"]}]})}))
case("pe2-role-liste", P2, sa_iam({"role": ["x"], "members": ["user:a@example.com"]}))
case("pe2-role-dict", P2, sa_iam({"role": {"a": 1}, "members": ["user:a@example.com"]}))
case("pe2-role-absent-defini", P2, sa_iam({"members": ["user:q@example.com"]},
                                          extra={"iam.role:": ok({"includedPermissions": ["iam.serviceAccounts.actAs"]})}))
case("pe2-role-absent-defini-sans-membre", P2, sa_iam({"members": []},
                                                      extra={"iam.role:": ok({"includedPermissions": [
                                                          "iam.serviceAccounts.actAs"]})}))
case("pe2-binding-non-dict", P2, sa_iam("x"))
case("pe2-role-null-perso-null", P2, {**sa_iam({"role": None, "members": ["user:n@example.com"]}),
                                      "iam.custom_roles": ok(CR2["data"] + [{"name": None, "includedPermissions": [
                                          "iam.serviceAccountKeys.create"]}])})
case("pe2-aucun", P2, sa_iam({"role": "roles/viewer", "members": ["user:v@example.com"]}))
case("pe2-role-false-perso-0", P2, {**sa_iam({"role": False, "members": ["user:f@example.com"]}),
                                    "iam.custom_roles": ok(CR2["data"] + [{"name": 0.0, "includedPermissions": [
                                        "iam.serviceAccounts.implicitDelegation"]}])})
case("pe2-perso-nom-liste", P2, {**sa_iam({"role": None, "members": ["user:n@example.com"]}),
                                 "iam.custom_roles": ok(CR2["data"] + [{"name": ["x"], "includedPermissions": []}])})
case("pe2-perso-dict", P2, {**sa_iam({"role": 7, "members": ["user:n@example.com"]}),
                            "iam.custom_roles": ok({"projects/p/roles/r": {"name": "r"}})})
case("pe2-perso-dict-role-texte", P2, {**sa_iam({"role": "projects/p/roles/r", "members": ["user:n@example.com"]}),
                                       "iam.custom_roles": ok({})})


def outcome(raw, ids, domains):
    _, results, coverage = run_checks(raw, show_secrets=False, domains=domains)
    out = {}
    for r in results:
        if r["id"] in ids:
            out[r["id"]] = {"kind": "result", "status": r["status"], "observed": r["observed"],
                            "evidence": r["evidence"], "notes": r["notes"], "proof": r["proof"]}
            if "details" in r:  # lignes de détail (2.8.0) : seulement si présentes
                out[r["id"]]["details"] = r["details"]
    for c in coverage:
        if c["id"] in ids:
            out[c["id"]] = {"kind": "coverage", "status": c["status"], "key": c["key"],
                            "error": c["error"] if c["status"] != "bug" else ""}
    return json.loads(json.dumps(out, ensure_ascii=False))


def build(cs):
    raw = copy.deepcopy(BASES[cs["base"]])
    for k in cs["del"]:
        raw["calls"].pop(k, None)
    raw["calls"].update(copy.deepcopy(cs["set"]))
    raw["meta"].update(cs["meta"])
    return raw


def main():
    for cs in CASES:
        cs["expected"] = outcome(build(cs), set(cs["ids"]), cs["domains"])
    path = os.path.join(HERE, "corrections.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump({"cases": CASES}, f, ensure_ascii=False, indent=1)
    print(f"{len(CASES)} cas -> {path}")


if __name__ == "__main__":
    main()
