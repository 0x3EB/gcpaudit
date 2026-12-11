#!/usr/bin/env python3
"""Génère, à partir du gcpaudit Python (référence), les données du portage Go et le jeu de parité.

  * internal/model/meta_gen.go      métadonnées des contrôles (ordre, titres, sévérités, références, textes)
  * internal/proofs/proofs_gen.go   commandes de preuve
  * internal/prowler/prowler_gen.go correspondance Prowler
  * internal/privesc/privesc_gen.go permissions dangereuses (ordre conservé)
  * internal/preflight/probes_gen.go sondes du préflight
  * internal/themes/themes_gen.go   thèmes du rapport Word (causes racines, libellés d'écart, points forts)
  * internal/docx/builtin_gen.go    modèle Word neutre intégré
  * internal/pptx/builtin_gen.go    modèle PowerPoint neutre intégré (support de point d'étape)
  * internal/i18n/en_gen.go         catalogue anglais du rapport Word (--lang en)
  * internal/plain/plain_gen.go     lecture client des tableaux de constats (listes, valeurs et en-têtes en clair)
  * internal/kev/kev_gen.go         catalogue KEV de la CISA embarqué (CVE exploitées activement)
  * testdata/raw_{prod,dev}.json    collectes de démonstration
  * testdata/parity.json            cas (mutations) + résultats attendus du moteur Python

Usage : python3 tools/gen_from_python.py   (depuis gcpaudit/go, avec google-auth inutile : moteur pur)
"""
from __future__ import annotations

import copy
import json
import os
import random
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
GO = os.path.dirname(HERE)
PYSRC = os.path.dirname(GO)
sys.path.insert(0, PYSRC)

from gcpaudit import checks  # noqa: E402,F401
from gcpaudit import cvss, cvss_map, docx, lifecycle, pptx, preflight, privesc, proofs, prowler_map, report  # noqa: E402
from gcpaudit import i18n_en, kev, plain, themes  # noqa: E402
from gcpaudit.demo import build_demo, build_demo_dev  # noqa: E402
from gcpaudit.model import CHECKS, SECTIONS, run_checks  # noqa: E402


def q(s) -> str:
    return json.dumps(s, ensure_ascii=False)


def write(path, text):
    path = os.path.join(GO, path)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)
    subprocess.run([os.path.expanduser("~/.local/go/bin/gofmt"), "-w", path], check=False)


HEAD = "// Code généré par tools/gen_from_python.py à partir du gcpaudit Python. NE PAS MODIFIER.\n\n"


def gen_themes():
    def strs(xs):
        return "[]string{" + ", ".join(q(x) for x in xs) + "}"
    lines = [HEAD + "package themes\n", "var Themes = []*Theme{"]
    for t in themes.THEMES:
        gaps = "".join(f"\n\t\t\t{{{q(c)}, {q(lab)}}}," for c, lab in t.gaps)
        strong = "".join(f"\n\t\t\t{{{strs(ids)}, {q(title)}}}," for ids, title in t.strong)
        lines.append(f"\t{{ID: {q(t.id)}, Title: {q(t.title)},\n\t\tWhere: {q(t.where)},\n\t\tRisk: {q(t.risk)},"
                     f"\n\t\tRec: {q(t.rec)},\n\t\tRecText: {q(t.rec_text)},"
                     f"\n\t\tEffort: []int{{{', '.join(str(x) for x in t.effort)}}},"
                     f"\n\t\tGaps: []Gap{{{gaps}\n\t\t}},"
                     + (f"\n\t\tStrong: []Strong{{{strong}\n\t\t}}," if t.strong else "")
                     + f"\n\t\tData: {str(t.data).lower()}, Exposure: {str(t.exposure).lower()}, "
                     f"Amplify: {strs(t.amplify)}}},")
    lines.append("}\n\nvar Strengths = []Strength{")
    for ids, phrase in themes.STRENGTHS:
        lines.append(f"\t{{{strs(ids)}, {q(phrase)}}},")
    lines.append("}\n")
    lines.append("// PassTitles : titre d'un contrôle conforme quand son titre décrit l'écart (themes.PASS_TITLES).")
    lines.append("var PassTitles = map[string]string{")
    for cid, title in themes.PASS_TITLES.items():
        lines.append(f"\t{q(cid)}: {q(title)},")
    lines.append("}\n")
    lines.append("// Messages : message clé d'un thème (themes.MESSAGES).")
    lines.append("var Messages = map[string]string{")
    for tid, x in themes.MESSAGES.items():
        lines.append(f"\t{q(tid)}: {q(x)},")
    lines.append("}\n")
    lines.append("// Normals : fonctionnement attendu d'un thème (themes.NORMALS).")
    lines.append("var Normals = map[string]Normal{")
    for tid, (base, by) in themes.NORMALS.items():
        extra = "".join(f"\n\t\t{{{strs(ids)}, {q(x)}}}," for ids, x in by)
        lines.append(f"\t{q(tid)}: {{Base: {q(base)},\n\t\tBy: []Strong{{{extra}\n\t\t}}}},")
    lines.append("}\n")
    lines.append("// Prose : point de contrôle rédigé en phrases (themes.PROSE) : écart, situation attendue, mesure.")
    lines.append("var Prose = map[string]ProseText{")
    for cid, (gap, exp, act) in themes.PROSE.items():
        lines.append(f"\t{q(cid)}: {{Gap: {q(gap)},\n\t\tExpected: {q(exp)},\n\t\tAction: {q(act)}}},")
    lines.append("}\n")
    write("internal/themes/themes_gen.go", "\n".join(lines))


def gen_docx_builtin():
    parts = docx.builtin_parts()
    lines = [HEAD + "package docx\n", "// BuiltinOrder, Builtin : modèle neutre intégré (gcpaudit/docx.py, builtin_parts).",
             "var BuiltinOrder = []string{" + ", ".join(q(n) for n in parts) + "}\n", "var Builtin = map[string]string{"]
    for n, text in parts.items():
        lines.append(f"\t{q(n)}: {q(text)},")
    lines.append("}\n")
    write("internal/docx/builtin_gen.go", "\n".join(lines))


def gen_pptx_builtin():
    parts = pptx.builtin_parts()
    lines = [HEAD + "package pptx\n", "// BuiltinOrder, Builtin : modèle PowerPoint neutre intégré (gcpaudit/pptx.py, "
             "builtin_parts).", "var BuiltinOrder = []string{" + ", ".join(q(n) for n in parts) + "}\n",
             "var Builtin = map[string]string{"]
    for n, text in parts.items():
        lines.append(f"\t{q(n)}: {q(text)},")
    lines.append("}\n")
    write("internal/pptx/builtin_gen.go", "\n".join(lines))


def gen_i18n():
    def m(name, d):
        return [f"var {name} = map[string]string{{"] + [f"\t{q(k)}: {q(v)}," for k, v in d.items()] + ["}\n"]
    lines = [HEAD + "package i18n\n", 'import "gcpaudit/internal/themes"\n',
             "// Catalogue anglais (gcpaudit/i18n_en.py), indexé par le texte français.\n"]
    lines += m("enReport", i18n_en.REPORT) + m("enLevels", i18n_en.LEVELS)
    lines += ["var enChecks = map[string][3]string{"]
    lines += [f"\t{q(k)}: {{{q(a)},\n\t\t{q(b)},\n\t\t{q(c)}}}," for k, (a, b, c) in i18n_en.CHECKS.items()]
    lines += ["}\n", "var enObserved = [][2]string{"] + [f"\t{{{q(a)}, {q(b)}}}," for a, b in i18n_en.OBSERVED] + ["}\n"]
    lines += m("enColumns", i18n_en.COLUMNS) + m("enValues", i18n_en.VALUES) + m("enSections", i18n_en.SECTIONS)
    lines += m("enStrengths", i18n_en.STRENGTHS) + m("enPassTitles", i18n_en.PASS_TITLES)
    lines += m("enCvssFactors", i18n_en.CVSS_FACTORS)
    lines += ["var enCvssFactorTemplates = [][2]string{"] + [f"\t{{{q(a)}, {q(b)}}},"
                                                             for a, b in i18n_en.CVSS_FACTOR_TEMPLATES] + ["}\n"]
    lines += ["var enThemes = map[string]ThemeText{"]
    for tid, x in i18n_en.THEMES.items():
        strong = ", ".join(q(t) for t in x["strong"])
        gaps = "".join(f"\n\t\t\t{q(c)}: {q(lab)}," for c, lab in x["gaps"].items())
        lines.append(f"\t{q(tid)}: {{Title: {q(x['title'])}, StrongTitles: []string{{{strong}}},\n\t\tWhere: {q(x['where'])},"
                     f"\n\t\tRisk: {q(x['risk'])},\n\t\tRec: {q(x['rec'])},\n\t\tRecText: {q(x['rec_text'])},"
                     f"\n\t\tGaps: map[string]string{{{gaps}\n\t\t}}}},")
    lines.append("}\n")
    lines += m("enMessages", i18n_en.MESSAGES)
    lines += ["var enProse = map[string]themes.ProseText{"]
    for cid, (gap, exp, act) in i18n_en.PROSE.items():
        lines.append(f"\t{q(cid)}: {{Gap: {q(gap)},\n\t\tExpected: {q(exp)},\n\t\tAction: {q(act)}}},")
    lines.append("}\n")
    lines += ["var enNormals = map[string]NormalText{"]
    for tid, (base, by) in i18n_en.NORMALS.items():
        lines.append(f"\t{q(tid)}: {{Base: {q(base)},\n\t\tBy: []string{{{', '.join(q(x) for x in by)}}}}},")
    lines.append("}\n")
    write("internal/i18n/en_gen.go", "\n".join(lines))


def gen_plain():
    """Lecture client des tableaux de constats (gcpaudit/plain.py)."""
    lines = [HEAD + "package plain\n", "// Colonnes de liste : colonne -> séparateur des éléments (hors parenthèses).",
             "var lists = map[string]string{"]
    lines += [f"\t{q(k)}: {q(v)}," for k, v in plain.LISTS.items()]
    lines += ["}\n", "// Colonnes de liste propres à un point de contrôle.", "var checkLists = map[[2]string]string{"]
    lines += [f"\t{{{q(a)}, {q(b)}}}: {q(v)}," for (a, b), v in plain.CHECK_LISTS.items()]
    lines += ["}\n", "// Valeurs codées : colonne -> {valeur exacte : texte affiché}.",
              "var values = map[string]map[string]string{"]
    for col, d in plain.VALUES.items():
        lines.append(f"\t{q(col)}: {{")
        lines += [f"\t\t{q(k)}: {q(v)}," for k, v in d.items()]
        lines.append("\t},")
    lines += ["}\n", "// En-têtes en clair des colonnes au nom technique.", "var headers = map[string]string{"]
    lines += [f"\t{q(k)}: {q(v)}," for k, v in plain.HEADERS.items()]
    lines += ["}\n", "// Colonnes techniques : (point de contrôle, colonne), dans le classeur annexe seulement.",
              "var technical = map[[2]string]bool{"]
    lines += [f"\t{{{q(a)}, {q(b)}}}: true," for a, b in sorted(plain.TECHNICAL)]
    lines += ["}\n", "// Attributs d'un compte : classeur annexe seulement, sauf (point de contrôle, attribut) de keptAttrs.",
              "var accountAttrs = map[string]bool{"]
    lines += [f"\t{q(k)}: true," for k in plain.ACCOUNT_ATTRS]
    lines += ["}\n", "// accountAttrOrder : attributs d'un compte, dans l'ordre des notes du rapport.",
              "var accountAttrOrder = []string{" + ", ".join(q(k) for k in plain.ACCOUNT_ATTRS) + "}\n",
              "var keptAttrs = map[[2]string]bool{"]
    lines += [f"\t{{{q(a)}, {q(b)}}}: true," for a, b in sorted(plain.KEPT_ATTRS)]
    lines += ["}\n", "// Fonction d'un compte : écrite seulement pour les (point de contrôle, attribut) de keptAttrs.",
              "var functionAttrs = map[string]bool{"]
    lines += [f"\t{q(k)}: true," for k in plain.FUNCTION_ATTRS]
    lines.append("}\n")
    write("internal/plain/plain_gen.go", "\n".join(lines))


def gen_meta():
    lines = [HEAD + "package model\n", "var Sections = []Section{"]
    for k, v in SECTIONS:
        lines.append(f"\t{{{q(k)}, {q(v)}}},")
    lines.append("}\n\nvar Meta = []CheckMeta{")
    for c in CHECKS:
        refs = ", ".join(q(r) for r in c.refs)
        lines.append(f"\t{{ID: {q(c.id)}, Section: {q(c.section)}, Title: {q(c.title)}, Severity: {q(c.severity)}, "
                     f"Refs: []string{{{refs}}},\n\t\tRationale: {q(c.rationale)},\n\t\tRemediation: {q(c.remediation)}}},")
    lines.append("}\n")
    write("internal/model/meta_gen.go", "\n".join(lines))


def gen_proofs():
    lines = [HEAD + "package proofs\n", "var Proofs = map[string]string{"]
    for k, v in proofs.PROOFS.items():
        lines.append(f"\t{q(k)}: {q(v)},")
    lines.append("}\n")
    write("internal/proofs/proofs_gen.go", "\n".join(lines))


def gen_prowler():
    lines = [HEAD + "package prowler\n", "// Map : contrôle Prowler GCP -> identifiant gcpaudit (\"\" = non couvert), ordre Prowler.",
             "var Map = []Entry{"]
    for k, v in prowler_map.PROWLER_GCP.items():
        lines.append(f"\t{{{q(k)}, {q(v or '')}}},")
    lines.append("}\n\nvar NotCovered = map[string]string{")
    for k, v in prowler_map.NOT_COVERED.items():
        lines.append(f"\t{q(k)}: {q(v)},")
    lines.append("}\n")
    write("internal/prowler/prowler_gen.go", "\n".join(lines))


def gen_privesc():
    def kvs(name, d):
        out = [f"var {name} = []KV{{"]
        out += [f"\t{{{q(k)}, {q(v)}}}," for k, v in d.items()]
        out.append("}\n")
        return out
    lines = [HEAD + "package privesc\n"]
    lines += kvs("dangerousList", privesc.DANGEROUS)
    lines += kvs("actasList", privesc.ACTAS_COMBOS)
    lines += kvs("impersonationList", privesc.IMPERSONATION_ROLES)
    lines.append("var ImpersonationPerms = []string{" + ", ".join(q(x) for x in privesc.IMPERSONATION_PERMS) + "}\n")
    for name in ("POLICY_PERMS", "VM_PERMS", "SECRET_PERMS", "SA_PERMS"):
        go = "".join(w.capitalize() for w in name.lower().split("_"))
        lines.append(f"var {go} = []string{{" + ", ".join(q(x) for x in getattr(privesc, name)) + "}\n")
    # capacités en clair (colonnes « constat » et « attendu pour sa fonction » de PE-001), de la plus grave à la moins
    # grave ; produits des techniques « code » (ordre conservé) ; pire cas de chaque capacité
    lines.append("var Capabilities = []Cap{")
    for k, perms, text, short in privesc.CAPABILITIES:
        lines.append(f"\t{{{q(k)}, []string{{{', '.join(q(x) for x in perms)}}},\n\t\t{q(text)},\n\t\t{q(short)}}},")
    lines.append("}\n")
    lines += kvs("productsList", privesc.PRODUCTS)
    lines += kvs("reachList", privesc.REACH_OF)
    # pire cas de PE-001 : capacités de contrôle complet, puis d'impact limité (après les comptes de service)
    lines.append("var FullReach = []string{" + ", ".join(q(x) for x in privesc.FULL_REACH) + "}\n")
    lines.append("var LimitedReach = []string{" + ", ".join(q(x) for x in privesc.LIMITED_REACH) + "}\n")
    # capacités qui donnent les droits de comptes de service (pire cas selon leur privilège)
    lines.append("var SaReach = []string{" + ", ".join(q(x) for x in privesc.SA_REACH) + "}\n")
    lines.append("const (")
    lines.append(f"\tActas = {q(privesc.ACTAS)}")
    lines.append(f"\tConfirm = {q(privesc.CONFIRM)}")
    lines.append(f"\tConditional = {q(privesc.CONDITIONAL)}")
    lines.append(f"\tLikely = {q(privesc.LIKELY)}")
    # condition qui limite les rôles accordables : motif (privesc.go : correspondance complète), espaces, phrases
    lines.append(f"\tLimitPattern = {q(privesc.LIMIT_RX.pattern)}")
    lines.append(f"\tLimitSpace = {q(privesc.LIMIT_SPACE)}")
    lines.append(f"\tLimitedEsc = {q(privesc.LIMITED_ESC)}")
    lines.append(f"\tLimitedUnknown = {q(privesc.LIMITED_UNKNOWN)}")
    # permissions de build et de Deployment Manager (prérequis et comptes atteints, PE-001)
    lines.append(f"\tBuildPerm = {q(privesc.BUILD_PERM)}")
    # garde-fous : seuls, pas une élévation (PE-001)
    lines.append(f"\tGuardCap = {q(privesc.GUARD_CAP)}")
    lines.append(f"\tDmPerm = {q(privesc.DM_PERM)}")
    for name in ("REACH_POLICY", "REACH_VM", "REACH_ROLES", "REACH_GUARD", "REACH_GKE", "REACH_APIKEYS",
                 "REACH_SECRETS", "REACH_HMAC", "REACH_OIDC", "REACH_SA_PRIV", "REACH_SA_LOW", "REACH_SA_UNKNOWN",
                 "REACH_LIMITED"):
        go = "".join(w.capitalize() for w in name.lower().split("_")).replace("Sa", "SA")
        lines.append(f"\t{go} = {q(getattr(privesc, name))}")
    lines.append(")\n")
    write("internal/privesc/privesc_gen.go", "\n".join(lines))


def gen_cvss():
    """Tables FIRST (CVSS 4.0), libellés, spécifications par contrôle et texte de méthode."""
    lines = [HEAD + "package cvss\n",
             "// Tables du calculateur de référence FIRST (cvss-v4-calculator, BSD-2-Clause : voir gcpaudit/cvss.py).",
             "var lookup40 = map[string]float64{"]
    lines += [f"\t{q(k)}: {v!r}," for k, v in cvss.LOOKUP40.items()]
    lines.append("}\n")
    lines.append("var maxComposed = map[string]map[int][]string{")
    for eq in ("eq1", "eq2", "eq4", "eq5"):
        lines.append(f"\t{q(eq)}: {{" + ", ".join(f"{k}: {{{', '.join(q(x) for x in v)}}}"
                                                 for k, v in cvss.MAX_COMPOSED[eq].items()) + "},")
    lines.append("}\n")
    lines.append("var maxComposedEq3 = map[int]map[string][]string{")
    for k, v in cvss.MAX_COMPOSED["eq3"].items():
        lines.append(f"\t{k}: {{" + ", ".join(f"{q(kk)}: {{{', '.join(q(x) for x in vv)}}}" for kk, vv in v.items()) + "},")
    lines.append("}\n")
    lines.append("var maxSeverity = map[string]map[int]int{")
    for eq in ("eq1", "eq2", "eq4", "eq5"):
        lines.append(f"\t{q(eq)}: {{" + ", ".join(f"{k}: {v}" for k, v in cvss.MAX_SEVERITY[eq].items()) + "},")
    lines.append("}\n")
    lines.append("var maxSeverityEq36 = map[int]map[int]int{")
    for k, v in cvss.MAX_SEVERITY["eq3eq6"].items():
        lines.append(f"\t{k}: {{" + ", ".join(f"{kk}: {vv}" for kk, vv in v.items()) + "},")
    lines.append("}\n")
    lines.append("var MetricLabel = map[string]string{" + ", ".join(f"{q(k)}: {q(v)}" for k, v in cvss.METRIC_LABEL.items()) + "}\n")
    lines.append("var valueLabel = map[string]map[string]string{")
    for k, v in cvss.VALUE_LABEL.items():
        lines.append(f"\t{q(k)}: {{" + ", ".join(f"{q(kk)}: {q(vv)}" for kk, vv in v.items()) + "},")
    lines.append("}\n")
    lines.append("var RatingLabel = map[string]string{" + ", ".join(f"{q(k)}: {q(v)}" for k, v in cvss.RATING_LABEL.items()) + "}\n")
    # spécifications par contrôle (ordre du registre Python)
    lines.append(f"const modifiedSuffix = {q(cvss.MODIFIED_SUFFIX)}\n")
    lines.append(f"const reqNonprod = {q(cvss_map.REQ_NONPROD)}\n")

    def go_rules(rls):
        rules = []
        for rl in rls:
            w = rl["where"] or ("", "")
            rules.append("{" + ", ".join([
                f"HasCol: {'true' if rl['col'] is not None else 'false'}", f"Col: {q(rl['col'] or '')}",
                f"Re: {q(rl['re'] or '')}", f"Set31: {q(rl['set31'])}", f"Set40: {q(rl['set40'])}", f"Why: {q(rl['why'])}",
                f"HasWhere: {'true' if rl['where'] else 'false'}", f"WhereCol: {q(w[0])}", f"WhereRe: {q(w[1])}",
                f"HasObs: {'true' if rl['obs'] is not None else 'false'}", f"Obs: {q(rl['obs'] or '')}",
                f"Every: {'true' if rl['every'] else 'false'}"]) + "}")
        return ", ".join(rules)
    lines.append("var Specs = map[string]Spec{")
    for cid, sp in cvss_map.SPECS.items():
        if "na" in sp:
            lines.append(f"\t{q(cid)}: {{NA: {q(sp['na'])}}},")
            continue
        lines.append(f"\t{q(cid)}: {{V31: {q(sp['v31'])}, V40: {q(sp['v40'])}, Scenario: {q(sp['scenario'])}, "
                     f"Adj: []Rule{{{go_rules(sp['adj'])}}}, Env: []Rule{{{go_rules(sp['env'])}}}, "
                     f"Rows: {'true' if sp['rows'] else 'false'}}},")
    lines.append("}\n")
    lines.append(f"// Method : annexe D du rapport (report.CVSS_METHOD).\nconst Method = {q(report.CVSS_METHOD)}\n")
    write("internal/cvss/cvss_gen.go", "\n".join(lines))


def gen_kev():
    ids = sorted(kev.CVES, key=lambda c: tuple(int(x) for x in c.split("-")[1:]))
    rows, line = [], []
    for c in ids:  # lignes d'au plus ~110 caractères
        if line and len(" ".join(line + [c])) > 110:
            rows.append(" ".join(line))
            line = []
        line.append(c)
    rows.append(" ".join(line))
    body = "\n".join(rows)
    write("internal/kev/kev_gen.go", HEAD + f"""// Package kev : catalogue KEV de la CISA (Known Exploited Vulnerabilities, CVE exploitées activement),
// embarqué : identifiants seuls (gcpaudit/kev.py).
package kev

import "strings"

const (
	Version  = {q(kev.VERSION)}
	Released = {q(kev.RELEASED)}
)

// CVEs : identifiants du catalogue.
var CVEs = func() map[string]bool {{
	m := map[string]bool{{}}
	for _, c := range strings.Fields(list) {{
		m[c] = true
	}}
	return m
}}()

const list = `
{body}
`
""")


def gen_lifecycle():
    lines = [HEAD + "package lifecycle\n", 'import "regexp"\n', f"const SoonDays = {lifecycle.SOON_DAYS}\n"]
    lines.append("var FunctionsRuntimes = map[string]string{" + ", ".join(
        f"{q(k)}: {q(v)}" for k, v in lifecycle.FUNCTIONS_RUNTIMES.items()) + "}\n")
    lines.append("var AppEngineRuntimes = map[string]string{" + ", ".join(
        f"{q(k)}: {q(v)}" for k, v in lifecycle.APPENGINE_RUNTIMES.items()) + "}\n")
    lines.append("var CloudSQLVersions = [][2]string{" + ", ".join(
        f"{{{q(k)}, {q(v)}}}" for k, v in lifecycle.CLOUDSQL_VERSIONS) + "}\n")
    lines.append("var OSImages = []OSImage{")
    for rx, label, d in lifecycle.OS_IMAGES:
        # \Z Python (fin de texte stricte) = \z RE2 ; aucun $ (le $ Python accepte un \n final, pas RE2)
        assert "$" not in rx.pattern, rx.pattern
        lines.append(f"\t{{regexp.MustCompile({q(rx.pattern.replace(chr(92) + 'Z', chr(92) + 'z'))}), {q(label)}, {q(d)}}},")
    lines.append("}\n")
    write("internal/lifecycle/lifecycle_gen.go", "\n".join(lines))


def gen_pycase():
    """Casse de str.lower() / str.upper() de CPython, caractère par caractère, et propriétés du sigma final (Cased,
    Case_Ignorable) déduites du comportement de CPython : tables exactes, indépendantes de la version Unicode de Go.
    Empreinte : chaque point de code (hors surrogates) seul, puis dans les contextes du sigma final."""
    import hashlib
    import platform
    import unicodedata

    def gq(s):  # littéral Go en ASCII
        out = []
        for ch in s:
            o = ord(ch)
            if 0x20 <= o < 0x7F and ch not in '"\\':
                out.append(ch)
            elif o <= 0xFFFF:
                out.append(f"\\u{o:04x}")
            else:
                out.append(f"\\U{o:08x}")
        return '"' + "".join(out) + '"'

    def ranges(cs):
        out = []
        for c in cs:
            if out and out[-1][1] == c - 1:
                out[-1][1] = c
            else:
                out.append([c, c])
        return out

    lower, upper, ign, cased = [], [], [], []
    h = hashlib.sha256()
    for c in range(0x110000):
        if 0xD800 <= c <= 0xDFFF:
            continue
        ch = chr(c)
        if ch != "Σ" and ch.lower() != ch:
            lower.append((c, ch.lower()))
        if ch.upper() != ch:
            upper.append((c, ch.upper()))
        t1 = ("AΣ" + ch).lower()[1] == "ς"
        t2 = ("AΣ" + ch + "A").lower()[1] == "ς"
        if t1 and not t2:
            ign.append(c)
        elif (ch + "Σ").lower()[-1] == "ς":
            cased.append(c)
        for x in (ch.lower(), ch.upper(), ("A" + ch + "Σ").lower(), (ch + "Σ").lower(), ("AΣ" + ch).lower(),
                  ("AΣ" + ch + "A").lower()):
            h.update(x.encode("utf-8"))
            h.update(b"\0")
    ver = f"Python {platform.python_version()}, UCD {unicodedata.unidata_version}"
    lines = [HEAD + "package j\n",
             f"// Tables de casse de CPython ({ver}). pyLowerMap exclut Σ (sigma final contextuel).",
             f"const pyCaseSource = {q(ver)}\n",
             f"const pyCaseDigest = {q(h.hexdigest())}\n",
             "var pyLowerMap = map[rune]string{" + ", ".join(f"0x{c:x}: {gq(v)}" for c, v in lower) + "}\n",
             "var pyUpperMap = map[rune]string{" + ", ".join(f"0x{c:x}: {gq(v)}" for c, v in upper) + "}\n",
             "var pyCaseIgnorable = [][2]rune{" + ", ".join(f"{{0x{a:x}, 0x{b:x}}}" for a, b in ranges(ign)) + "}\n",
             "var pyCased = [][2]rune{" + ", ".join(f"{{0x{a:x}, 0x{b:x}}}" for a, b in ranges(cased)) + "}\n"]
    write("internal/j/pycase_gen.go", "\n".join(lines))
    print(f"casse : {len(lower)} minuscules, {len(upper)} majuscules, {len(ranges(ign))} plages ignorables, "
          f"{len(ranges(cased))} plages à casse ({ver})")


def goval(v):
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, str):
        return q(v)
    if isinstance(v, dict):
        return "j.M(" + ", ".join(f"{q(k)}, {goval(x)}" for k, x in v.items()) + ")"
    raise TypeError(v)


def gen_probes():
    lines = [HEAD + "package preflight\n", 'import "gcpaudit/internal/j"\n',
             "// Probes : (capacité, méthode, url, paramètres, rôle suggéré, contrôles concernés) ; « {p} » = projet ;",
             "// url spéciales : FOLDER_IAM, ORG_IAM, ORG_ASSET, ACM, EFF_FW ; paramètre « _body » = corps du POST.",
             "var Probes = []Probe{"]
    for cap, method, url, params, role, chk in preflight.PROBES:
        lines.append(f"\t{{Cap: {q(cap)}, Method: {q(method)}, URL: {q(url)}, "
                     f"Params: {goval(params) if params else 'nil'}, Role: {q(role)}, Checks: {q(chk)}}},")
    lines.append("}\n\nvar Label = map[string]string{")
    lines += [f"\t{q(k)}: {q(v)}," for k, v in preflight.LABEL.items()]
    lines.append("}\n\nvar Hint = map[string]string{")
    lines += [f"\t{q(k)}: {q(v)}," for k, v in preflight.HINT.items()]
    lines.append("}\n")
    write("internal/preflight/probes_gen.go", "\n".join(lines))


# --------------------------------------------------------------------- parité
KINDS = ("denied", "api_off", "notfound", "empty")


def mutate(raw, muts):
    raw = copy.deepcopy(raw)
    calls = raw["calls"]
    for key, kind in muts:
        r = calls.get(key) or {}
        if kind == "denied":
            calls[key] = {"status": "denied", "http": 403, "error": "mutation"}
        elif kind == "notfound":
            calls[key] = {"status": "notfound", "http": 404, "error": "mutation"}
        elif kind == "api_off":
            calls[key] = {"status": "api_off", "api": r.get("api") or "mutation.googleapis.com"}
        elif kind == "empty":
            if r.get("status") != "ok":
                continue
            d = r.get("data")
            r = dict(r)
            r["data"] = [] if isinstance(d, list) else {} if isinstance(d, dict) else None
            calls[key] = r
    return raw


def outcome(raw, show, domains, profiles=None, environments=None):
    _, results, coverage = run_checks(raw, show_secrets=show, domains=domains, profiles=profiles,
                                      environments=environments)
    out = {}
    for r in results:
        out[r["id"]] = {"kind": "result", "status": r["status"], "observed": r["observed"],
                        "evidence": r["evidence"], "notes": r["notes"], "proof": r["proof"]}
        if "details" in r:  # lignes de détail (2.8.0) : seulement si présentes
            out[r["id"]]["details"] = r["details"]
    for c in coverage:
        out[c["id"]] = {"kind": "coverage", "status": c["status"], "key": c["key"],
                        "error": c["error"] if c["status"] != "bug" else ""}
    return json.loads(json.dumps(out, ensure_ascii=False))


def cases():
    bases = {"prod": build_demo(), "dev": build_demo_dev()}
    out = [{"name": "prod", "base": "prod", "muts": [], "show": False, "domains": ["example.com"]},
           {"name": "prod-sans-domaine", "base": "prod", "muts": [], "show": False, "domains": []},
           {"name": "prod-secrets", "base": "prod", "muts": [], "show": True, "domains": ["example.com"]},
           {"name": "dev", "base": "dev", "muts": [], "show": False, "domains": ["example.com"]}]
    for b, raw in bases.items():
        for key in raw["calls"]:
            st = raw["calls"][key].get("status")
            for kind in KINDS:
                if kind == st or (kind == "empty" and st != "ok"):
                    continue
                out.append({"name": f"{b}:{kind}:{key}", "base": b, "muts": [[key, kind]], "show": False,
                            "domains": ["example.com"]})
    rnd = random.Random(20261203)
    for i in range(200):
        b = "prod" if i % 3 else "dev"
        keys = list(bases[b]["calls"])
        muts = [[k, rnd.choice(KINDS)] for k in rnd.sample(keys, max(2, len(keys) // 8))]
        out.append({"name": f"{b}:multi:{i}", "base": b, "muts": muts, "show": bool(i % 5 == 0),
                    "domains": [] if i % 7 == 0 else ["example.com"]})
    return bases, out


def expected_only(path):
    bases, cs = cases()
    res = {}
    for c in cs:
        res[c["name"]] = outcome(mutate(bases[c["base"]], c["muts"]), c["show"], c["domains"])
    with open(path, "w", encoding="utf-8") as f:
        json.dump(res, f, ensure_ascii=False)


def gen_parity():
    bases, cs = cases()
    tmp = os.path.join(GO, "testdata", ".exp")
    os.makedirs(tmp, exist_ok=True)
    runs = []
    for seed in ("0", "1", "2"):
        p = os.path.join(tmp, f"exp{seed}.json")
        subprocess.run([sys.executable, __file__, "--expected-only", p], check=True,
                       env={**os.environ, "PYTHONHASHSEED": seed})
        with open(p, encoding="utf-8") as f:
            runs.append(json.load(f))
        os.remove(p)
    os.rmdir(tmp)
    exp0 = runs[0]
    unstable = 0
    for name in exp0:
        for cid, o in exp0[name].items():
            if any(r[name].get(cid) != o for r in runs[1:]):
                o["unstable"] = True
                unstable += 1
    base_names = {"prod": "prod", "dev": "dev"}
    out_cases = []
    for c in cs:
        e = exp0[c["name"]]
        if c["muts"]:
            ref = exp0[base_names[c["base"]]] if c["show"] is False and c["domains"] == ["example.com"] else None
            if ref is not None:
                c["diff"] = {k: v for k, v in e.items() if ref.get(k) != v}
                c["diff_from"] = base_names[c["base"]]
                missing = [k for k in ref if k not in e]
                if missing:
                    c["absent"] = missing
            else:
                c["expected"] = e
        else:
            c["expected"] = e
        out_cases.append(c)
    for b, raw in bases.items():
        for d in ("testdata", os.path.join("internal", "demo")):  # internal/demo : embarqué dans l'exe
            with open(os.path.join(GO, d, f"raw_{b}.json"), "w", encoding="utf-8") as f:
                json.dump(raw, f, ensure_ascii=False, indent=1)
    with open(os.path.join(GO, "testdata", "parity.json"), "w", encoding="utf-8") as f:
        json.dump({"cases": out_cases}, f, ensure_ascii=False)
    print(f"parité : {len(out_cases)} cas, {unstable} résultat(s) instable(s) (ordre d'ensembles Python)")


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--expected-only":
        expected_only(sys.argv[2])
        sys.exit(0)
    gen_meta()
    gen_proofs()
    gen_prowler()
    gen_privesc()
    gen_cvss()
    gen_lifecycle()
    gen_kev()
    gen_pycase()
    gen_probes()
    gen_themes()
    gen_docx_builtin()
    gen_pptx_builtin()
    gen_i18n()
    gen_plain()
    gen_parity()
    print("ok")
