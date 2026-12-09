#!/usr/bin/env python3
"""Cas faits main des corrections du 2026-12-04 (SRV-007 : versions App Engine illisibles), résultats du moteur
Python de référence.

Chaque cas part d'une collecte de référence (testdata/raw_<base>.json), remplace (set) ou supprime (del) des clés de
« calls », complète « meta », et enregistre le résultat Python des contrôles listés (ids). Le test Go
(corrections_test.go) rejoue les mêmes cas.

Usage (depuis gcpaudit/go) : python3 internal/checks/extra/testdata/gen_corrections.py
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


# ------------------------------------------------------------------ SRV-007
S7 = ["SRV-007"]
SVCS = ok([{"id": "default"}, {"id": "api"}, {"id": "admin"}])
HTTP = ok([{"id": "v1", "servingStatus": "SERVING", "handlers": [{"urlRegex": "/.*", "securityLevel": "SECURE_OPTIONAL"},
                                                                  {"urlRegex": "/static", "securityLevel": "SECURE_ALWAYS"}]}])
HTTPS = ok([{"id": "v2", "servingStatus": "SERVING", "env": "standard",
             "handlers": [{"urlRegex": "/.*", "securityLevel": "SECURE_ALWAYS"}]}])
FLEX = ok([{"id": "v3", "servingStatus": "SERVING", "env": "flexible", "handlers": [{"urlRegex": "/.*"}]},
           {"id": "v4", "servingStatus": "STOPPED", "handlers": [{"urlRegex": "/.*"}]}])
case("srv7-illisibles-fail", S7, {"appengine.services": SVCS, "appengine.versions:default": HTTP,
                                  "appengine.versions:api": denied(), "appengine.versions:admin": HTTPS})
case("srv7-illisibles-missing", S7, {"appengine.services": SVCS, "appengine.versions:default": HTTPS,
                                     "appengine.versions:api": denied(), "appengine.versions:admin": denied()})
case("srv7-absentes-missing", S7, {"appengine.services": SVCS, "appengine.versions:default": HTTPS}, ["appengine.versions:api"])
case("srv7-illisibles-aucune-standard", S7, {"appengine.services": SVCS, "appengine.versions:default": FLEX,
                                             "appengine.versions:api": denied(), "appengine.versions:admin": FLEX})
case("srv7-aucune-standard", S7, {"appengine.services": ok([{"id": "default"}]), "appengine.versions:default": FLEX})
case("srv7-versions-null", S7, {"appengine.services": ok([{"id": "default"}]), "appengine.versions:default": ok(None)})
case("srv7-aucun-service", S7, {"appengine.services": ok([])})
case("srv7-pass", S7, {"appengine.services": ok([{"id": "default"}, {"id": "admin"}]), "appengine.versions:default": HTTPS,
                       "appengine.versions:admin": HTTPS})
case("srv7-fail-complet", S7, {"appengine.services": ok([{"id": "default"}]), "appengine.versions:default": HTTP})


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
