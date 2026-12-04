#!/usr/bin/env python3
"""Références des aides CVSS et des avertissements d'en-tête de report.py (branches que les cas de gen_ref.py
n'exercent pas), produites par le gcpaudit Python, pour report/cvss_test.go.

Écrit internal/report/testdata/cvss_ref.json :
  score_txt / badge / block / pair : [{"in": entrée, "out": sortie Python}]
  annex                            : [{"results": [...], "out": cvss_annex(results)}]
  warn                             : [{"raw": ..., "extra_meta": ..., "out": avertissements d'en-tête}]

Usage (depuis gcpaudit/) :
  <venv>/bin/python go/internal/report/testdata/gen_cvss_ref.py
"""
from __future__ import annotations

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PYSRC = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(HERE))))
sys.path.insert(0, PYSRC)

import gcpaudit.report as report  # noqa: E402
from gcpaudit.model import Ctx  # noqa: E402

SPECIAL = "<b>&amp; \"g\" l'a</b> « é » …"
V31 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
V40 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N"
V31C = "CVSS:3.1/AV:N/AC:H/PR:L/UI:R/S:C/C:L/I:H/A:N"
V40C = "CVSS:4.0/AV:A/AC:H/AT:P/PR:H/UI:A/VC:L/VI:H/VA:N/SC:H/SI:L/SA:N"
ODD = "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:Q/I:N/A:N"   # valeurs inconnues : libellé = valeur


def sc(score, rating, vector=V31):
    return {"vector": vector, "score": score, "rating": rating}


def applicable(a, b, **kw):
    return {"applicable": True, "v3.1": a, "v4.0": b, **kw}


SCORES = [None, {}, sc(7.5, "high"), sc(0.0, "none"), sc(10, "critical"), sc(0.05, "low"), sc(0.15, "low"),
          sc(0.25, "low"), sc(0.35, "low"), sc(2.675, "low"), sc(4.45, "medium"), sc(8.95, "high"), sc(9.0, "critical")]

BLOCKS = [
    None, {}, {"applicable": False}, {"applicable": False, "reason": SPECIAL}, {"applicable": 0, "reason": None},
    {"applicable": None, "reason": "motif"},
    applicable(sc(7.5, "high"), sc(8.7, "high", V40), scenario=SPECIAL, adjustments=[]),
    applicable(sc(7.5, "high"), sc(8.7, "high", V40), scenario="s", adjustments=None),
    applicable(sc(7.5, "high"), sc(8.7, "high", V40)),
    applicable(sc(6.4, "medium", V31C), sc(2.3, "low", V40C), scenario="sc",
               adjustments=["3.1 C:L ; 4.0 VC:L : " + SPECIAL, "4.0 SC:H : x"]),
    applicable(sc(0.0, "none", ODD), sc(0.0, "none", "AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N"),
               scenario="", adjustments=["a"]),
    {"applicable": 1, "v3.1": sc(9.8, "critical"), "v4.0": sc(9.3, "critical", V40), "scenario": None},
]

PAIRS = [
    {}, {"cvss": None}, {"cvss": {}}, {"cvss": {"applicable": False, "reason": "r"}},
    {"cvss": {"applicable": True, "v3.1": sc(7.5, "high")}},
    {"cvss": {"applicable": True, "v3.1": {}, "v4.0": sc(8.7, "high", V40)}},
    {"cvss": applicable(sc(7.5, "high"), sc(8.7, "high", V40))},
    {"cvss": applicable(sc(10, "critical"), sc(0.0, "none", V40))},
    {"cvss": {"applicable": False, "v3.1": sc(7.5, "high"), "v4.0": sc(8.7, "high", V40)}},
]


def res(rid, status="FAIL", severity="high", cvss=None, title=None):
    r = {"id": rid, "section": "gov", "title": title or f"Contrôle {rid}", "severity": severity, "status": status}
    if cvss is not None:
        r["cvss"] = cvss
    return r


ANNEX = [
    [],
    [res("A-1", "PASS", cvss=applicable(sc(9.0, "critical"), sc(9.0, "critical", V40)))],
    [res("B-1", cvss={}), res("B-2", cvss=None), res("B-3")],
    [res("N-2", cvss={"applicable": False, "reason": SPECIAL}), res("N-1", "FAIL", "low", {"applicable": False})],
    [
        res("Z-9", "FAIL", "medium", applicable(sc(7.5, "high"), sc(8.7, "high", V40)), SPECIAL),
        res("A-9", "FAIL", "critical", applicable(sc(7.5, "high"), sc(8.7, "high", V40))),
        res("M-1", "FAIL", "low", applicable(sc(7.5, "high"), sc(9.3, "critical", V40))),
        res("C-1", "FAIL", "info", applicable(sc(9.8, "critical"), sc(2.1, "low", V40))),
        res("C-0", "FAIL", "high", applicable(sc(0.0, "none"), sc(0.0, "none", V40))),
        res("Ä-1", "FAIL", "high", applicable(sc(7.5, "high"), sc(8.7, "high", V40))),
        res("a-1", "FAIL", "high", applicable(sc(7.5, "high"), sc(8.7, "high", V40))),
        res("P-1", "PASS", "high", applicable(sc(10, "critical"), sc(10, "critical", V40))),
        res("X-1", "FAIL", "medium", {"applicable": False, "reason": "gouvernance"}),
        res("X-0", "FAIL", "medium", {"applicable": 0}),
        res("Y-1", "FAIL", "medium"),
    ],
]


def calls(n_trunc, extra=None):
    names = [f"svc.{i:02d}" for i in range(n_trunc)]
    out = {}
    for i, k in enumerate(reversed(names)):          # ordre d'insertion inverse : le tri compte
        out[k] = {"status": "ok", "data": [], "truncated": [True, 1, "oui", [0], {"a": 1}][i % 5]}
    out.update(extra or {})
    return out


ODDKEYS = {"z<&>'\"": {"status": "ok", "truncated": True}, "Éa": {"truncated": True}, "B": {"truncated": True},
           "a": {"truncated": True}, "f0": {"truncated": False}, "f1": {"truncated": 0}, "f2": {"truncated": ""},
           "f3": {"truncated": None}, "f4": {"truncated": []}, "f5": {"status": "ok"}, "f6": {}}

WARN = [
    ({"project": "p", "interrupted": True}, {"auth_failed": SPECIAL}, calls(25, ODDKEYS)),
    ({"project": "p", "interrupted": 0, "auth_failed": ""}, {}, calls(20)),
    ({"project": "p", "interrupted": "oui"}, {"auth_failed": True}, calls(21)),
    ({"project": "p"}, {}, {}),
    ({"project": "p", "interrupted": [], "auth_failed": 0, "show_secrets": True}, {"interrupted": 1}, calls(1)),
    ({"project": "p", "auth_failed": "Jeton expiré"}, {"auth_failed": None}, calls(0, ODDKEYS)),
    ({"project": "p", "auth_failed": "x"}, {}, {"k": {"truncated": True}}),
]

START = "voir l'annexe « Couverture ».</p>"
END = "<h3>Par domaine</h3>"


def warn_out(raw, extra):
    import tempfile
    ctx = Ctx(raw)
    with tempfile.TemporaryDirectory() as t:
        p = os.path.join(t, "r.html")
        report.write_html(p, ctx, [], [], extra)
        html = open(p, encoding="utf-8").read()
    i, k = html.index(START) + len(START), html.index(END)
    return html[i:k]


def main():
    out = {
        "score_txt": [{"in": x, "out": report.cvss_score_txt(x)} for x in SCORES],
        "badge": [{"in": x, "out": report.cvss_badge(x)} for x in SCORES if x],
        "block": [{"in": x, "out": report.cvss_block(x)} for x in BLOCKS],
        "pair": [{"in": x, "out": report.cvss_pair(x)} for x in PAIRS],
        "annex": [{"results": x, "out": report.cvss_annex(x)} for x in ANNEX],
        "warn": [{"raw": {"meta": m, "calls": c}, "extra_meta": em, "out": warn_out({"meta": m, "calls": c}, em)}
                 for m, em, c in WARN],
    }
    with open(os.path.join(HERE, "cvss_ref.json"), "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=1)
    print({k: len(v) for k, v in out.items()})


if __name__ == "__main__":
    main()
