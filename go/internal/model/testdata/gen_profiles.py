"""Valeurs de référence de profiles_test.go, calculées par gcpaudit/profiles.py : erreurs de la clé identity_profiles
de la fiche de mission (check_profiles), déclarations retenues (valid_profiles) ou en attente de justification
(pending_profiles), propositions de report --init-mission (proposals) sur des collectes de go/testdata
(raw_<base>.json : lancer go/tools/gen_extra_fixtures.py avant).
Usage (depuis la racine du projet) : python3 go/internal/model/testdata/gen_profiles.py"""
import copy
import json
import os
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..", ".."))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tests"))
import cases_profiles as cpr  # noqa: E402
from gcpaudit import profiles  # noqa: E402
from gcpaudit.model import Ctx  # noqa: E402

TESTDATA = os.path.join(ROOT, "go", "testdata")
OK = {"profile": "cicd-app", "why": "pipeline"}
ITEMS = [
    None, [], "iac-projet", 3, {},
    {"": OK}, {"  \t": OK}, {"\x1f": OK}, {"​": OK},
    {"a@b": "iac-projet"}, {"a@b": None}, {"a@b": ["iac-projet"]},
    {"a@b": {"profile": "terraform", "why": "x"}}, {"a@b": {"why": "x"}}, {"a@b": {"profile": None, "why": "x"}},
    {"a@b": {"profile": ["runtime"], "why": "x"}}, {"a@b": {"profile": {"k": 1}, "why": "x"}},
    {"a@b": {"profile": 3, "why": "x"}}, {"a@b": {"profile": True, "why": "x"}}, {"a@b": {"profile": "Runtime"}},
    {"a@b": {"profile": "runtime", "why": 3}}, {"a@b": {"profile": "runtime", "why": ["x"]}},
    {"a@b": {"profile": "runtime", "why": None}}, {"a@b": {"profile": "runtime", "why": ""}},
    {"a@b": {"profile": "runtime", "why": "  "}}, {"a@b": {"profile": "runtime", "why": "\x1f"}},
    {"a@b": {"profile": "runtime"}}, {"a@b": {"profile": "runtime", "why": 0}},
    {"a@b": {"profile": "runtime", "why": False}},
    {"a@b": {**OK, "roles": "roles/x"}}, {"a@b": {**OK, "roles": []}}, {"a@b": {**OK, "projects": ["p", ""]}},
    {"a@b": {**OK, "act_as": [1]}}, {"a@b": {**OK, "access": ["  "]}}, {"a@b": {**OK, "access": [" "]}},
    {"a@b": {**OK, "access": None}}, {"a@b": {**OK, "roles": {"r": 1}}},
    {"a@b": {**OK, "zeta": 1, "colour": "x", "_note": "y", "Profile": "runtime", "": 2}},
    {"a@b": {"profile": "personnalise", "why": "outil", "roles": ["roles/run.*"], "projects": ["app-*"],
             "act_as": ["x@p.iam.gserviceaccount.com"], "access": ["group:g@example.com", "VM *"]}},
    {"b@x": OK, "a@x": {"profile": "runtime"}, "c@x": {"profile": "bad", "why": "x"}, "d@x": "x",
     "  e@x ": {**OK, "why": "  ok  "}, "f@x": {"profile": "break-glass", "why": "", "_confiance": "faible"}},
    cpr.DECLARED,
]
PROPOSALS = [  # (collectes, déclarations)
    (["profiles"], None),
    (["profiles"], cpr.DECLARED),
    (["profiles", "profiles-access"], None),
    (["profiles-access", "profiles"], {cpr.MED: {"profile": "cicd-app", "why": "pipeline externe"}}),
    (["profiles-signals"], None),
    (["profiles-quiet", "profiles-verify", "profiles-signals"], None),
    (["prod", "dev"], None),
    (["conforme", "sareach"], None),
    ([], None),
]


def main():
    raws = {}

    def raw(b):
        if b not in raws:
            with open(os.path.join(TESTDATA, f"raw_{b}.json"), encoding="utf-8") as f:
                raws[b] = json.load(f)
        return raws[b]

    mission = [{"items": it, "errors": profiles.check_profiles(it), "valid": profiles.valid_profiles(it),
                "pending": profiles.pending_profiles(it)} for it in ITEMS]
    props = [{"bases": bases, "profiles": decl,
              "proposals": profiles.proposals([Ctx(copy.deepcopy(raw(b)), domains=["example.com"], profiles=decl)
                                               for b in bases])}
             for bases, decl in PROPOSALS]
    out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "profiles_cases.json")
    with open(out, "w", encoding="utf-8") as f:
        json.dump({"mission": mission, "proposals": props}, f, ensure_ascii=False, indent=1)
        f.write("\n")
    print(f"{len(mission)} fiches, {len(props)} jeux de propositions -> {out}")


if __name__ == "__main__":
    main()
