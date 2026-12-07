"""Scores CVSS 3.1 et 4.0 (métriques de base et environnementales), calculés hors ligne.

* CVSS 3.1 : formules de la spécification FIRST (sections 7.1 et 7.3), arrondi « Roundup » de l'annexe A ; les
  métriques temporelles ne sont pas utilisées (X, coefficient 1).
* CVSS 4.0 : algorithme et tables du calculateur de référence FIRST (dépôt FIRSTdotorg/cvss-v4-calculator,
  fichiers cvss_score.js, cvss_lookup.js, max_composed.js, max_severity.js), arrondi identique au calculateur
  officiel (Math.round) ; métriques environnementales selon la fonction m() du calculateur (valeur modifiée si
  elle est définie, E:X -> A, CR/IR/AR:X -> H). Tables reproduites sous licence BSD-2-Clause :

    Copyright (c) 2023 FIRST.ORG, Inc., Red Hat, and contributors
    Redistribution and use in source and binary forms, with or without modification, are permitted provided
    that the following conditions are met: 1. Redistributions of source code must retain the above copyright
    notice, this list of conditions and the following disclaimer. 2. Redistributions in binary form must
    reproduce the above copyright notice, this list of conditions and the following disclaimer in the
    documentation and/or other materials provided with the distribution.
    THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED
    WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A
    PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY
    DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES ARISING IN ANY WAY OUT OF THE
    USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

Les calculs n'utilisent que des opérations flottantes élémentaires dans un ordre fixe (pas de pow) : le portage
Go produit exactement les mêmes scores.
"""
from __future__ import annotations

import math

ORDER31 = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
ORDER40 = ("AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA")
VALUES31 = {"AV": "NALP", "AC": "LH", "PR": "NLH", "UI": "NR", "S": "UC", "C": "HLN", "I": "HLN", "A": "HLN"}
VALUES40 = {"AV": "NALP", "AC": "LH", "AT": "NP", "PR": "NLH", "UI": "NPA", "VC": "HLN", "VI": "HLN", "VA": "HLN",
            "SC": "HLN", "SI": "HLN", "SA": "HLN"}
# métriques environnementales, dans l'ordre des vecteurs FIRST : exigences de sécurité puis métriques de base
# modifiées (M + nom de la métrique de base) ; X (non défini) n'est jamais écrit dans un vecteur
REQS = ("CR", "IR", "AR")
ENV31 = REQS + tuple("M" + k for k in ORDER31)
ENV40 = REQS + tuple("M" + k for k in ORDER40)
VALUES_ENV31 = {**{k: "HML" for k in REQS}, **{"M" + k: v for k, v in VALUES31.items()}}
VALUES_ENV40 = {**{k: "HML" for k in REQS}, **{"M" + k: v for k, v in VALUES40.items()}, "MSI": "SHLN", "MSA": "SHLN"}

# Libellés (français) des métriques et de leurs valeurs, pour le détail des rapports.
METRIC_LABEL = {
    "AV": "Vecteur d'attaque", "AC": "Complexité d'attaque", "AT": "Conditions d'attaque",
    "PR": "Privilèges requis", "UI": "Interaction utilisateur", "S": "Portée",
    "C": "Confidentialité", "I": "Intégrité", "A": "Disponibilité",
    "VC": "Confidentialité (système vulnérable)", "VI": "Intégrité (système vulnérable)",
    "VA": "Disponibilité (système vulnérable)", "SC": "Confidentialité (systèmes subséquents)",
    "SI": "Intégrité (systèmes subséquents)", "SA": "Disponibilité (systèmes subséquents)",
    "CR": "Exigence de confidentialité", "IR": "Exigence d'intégrité", "AR": "Exigence de disponibilité",
}
VALUE_LABEL = {
    "AV": {"N": "Réseau", "A": "Adjacent", "L": "Local", "P": "Physique"},
    "AC": {"L": "Faible", "H": "Élevée"},
    "AT": {"N": "Aucune", "P": "Présentes"},
    "PR": {"N": "Aucun", "L": "Faibles", "H": "Élevés"},
    "UI": {"N": "Aucune", "R": "Requise", "P": "Passive", "A": "Active"},
    "S": {"U": "Inchangée", "C": "Modifiée"},
    "IMPACT": {"H": "Élevé", "L": "Faible", "N": "Aucun"},
    "REQ": {"H": "Haute", "M": "Moyenne", "L": "Basse"},
}
MODIFIED_SUFFIX = " (contexte)"
RATING_LABEL = {"none": "Aucune", "low": "Faible", "medium": "Moyenne", "high": "Élevée", "critical": "Critique"}


def value_label(metric: str, value: str) -> str:
    if metric in REQS:
        metric = "REQ"
    elif metric not in VALUE_LABEL and metric[:1] == "M" and len(metric) > 1:
        metric = metric[1:]  # métrique modifiée : mêmes valeurs que la métrique de base
    table = VALUE_LABEL.get(metric) or VALUE_LABEL["IMPACT"]
    return table.get(value, value)


def metric_label(metric: str) -> str:
    """Libellé d'une métrique ; une métrique modifiée (MAV, MPR...) reprend celui de la métrique de base."""
    if metric in METRIC_LABEL:
        return METRIC_LABEL[metric]
    if metric[:1] == "M" and metric[1:] in METRIC_LABEL:
        return METRIC_LABEL[metric[1:]] + MODIFIED_SUFFIX
    return metric


def parse(vector: str) -> dict:
    """« CVSS:3.1/AV:N/... » ou « AV:N/... » -> {métrique: valeur} (ordre conservé)."""
    out = {}
    for part in (vector or "").split("/"):
        if ":" not in part or part.startswith("CVSS:"):
            continue
        k, v = part.split(":", 1)
        out[k] = v
    return out


def fmt(metrics: dict, version: str) -> str:
    """Vecteur de base, suivi des métriques environnementales définies (ni absentes ni X), dans l'ordre FIRST."""
    order = ORDER31 if version == "3.1" else ORDER40
    env = ENV31 if version == "3.1" else ENV40
    return f"CVSS:{version}/" + "/".join(f"{k}:{metrics[k]}" for k in order) + "".join(
        f"/{k}:{metrics[k]}" for k in env if metrics.get(k, "X") != "X")


def valid(metrics: dict, version: str) -> bool:
    vals = VALUES31 if version == "3.1" else VALUES40
    return all(k in metrics and len(metrics[k]) == 1 and metrics[k] in vals[k] for k in vals)


def valid_env(metrics: dict, version: str) -> bool:
    """Métriques environnementales connues de la version, valeurs admises (X compris)."""
    vals = VALUES_ENV31 if version == "3.1" else VALUES_ENV40
    return all(k in vals and len(v) == 1 and (v == "X" or v in vals[k]) for k, v in metrics.items())


def has_env(metrics: dict, version: str) -> bool:
    env = ENV31 if version == "3.1" else ENV40
    return any(metrics.get(k, "X") != "X" for k in env)


def rating(score: float) -> str:
    if score == 0:
        return "none"
    if score < 4.0:
        return "low"
    if score < 7.0:
        return "medium"
    if score < 9.0:
        return "high"
    return "critical"


def _round_half_up(x: float) -> float:
    """Entier le plus proche, égalité vers +inf (Math.round JavaScript), sans erreur sur x + 0.5."""
    r = math.floor(x)
    if x - r >= 0.5:
        r += 1
    return float(r)


# ------------------------------------------------------------------------------------------ CVSS 3.1
_AV31 = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC31 = {"L": 0.77, "H": 0.44}
_UI31 = {"N": 0.85, "R": 0.62}
_CIA31 = {"H": 0.56, "L": 0.22, "N": 0.0}
_PR31 = {"U": {"N": 0.85, "L": 0.62, "H": 0.27}, "C": {"N": 0.85, "L": 0.68, "H": 0.5}}


def _roundup31(x: float) -> float:
    i = int(_round_half_up(x * 100000))
    if i % 10000 == 0:
        return i / 100000.0
    return (math.floor(i / 10000) + 1) / 10.0


def score31(m: dict) -> float:
    iss = 1 - ((1 - _CIA31[m["C"]]) * (1 - _CIA31[m["I"]]) * (1 - _CIA31[m["A"]]))
    if m["S"] == "U":
        impact = 6.42 * iss
    else:
        b = iss - 0.02
        p = 1.0
        for _ in range(15):  # (iss - 0.02) ** 15, multiplications dans un ordre fixe
            p = p * b
        impact = 7.52 * (iss - 0.029) - 3.25 * p
    expl = 8.22 * _AV31[m["AV"]] * _AC31[m["AC"]] * _PR31[m["S"]][m["PR"]] * _UI31[m["UI"]]
    if impact <= 0:
        return 0.0
    if m["S"] == "U":
        return _roundup31(min(impact + expl, 10))
    return _roundup31(min(1.08 * (impact + expl), 10))


_REQ31 = {"H": 1.5, "M": 1.0, "L": 0.5}


def _eff(m: dict, k: str) -> str:
    """Valeur effective d'une métrique de base : la métrique modifiée si elle est définie."""
    v = m.get("M" + k, "X")
    return m[k] if v == "X" else v


def score31_env(m: dict, v30: bool = False) -> float:
    """Score environnemental CVSS 3.1 (spécification FIRST, section 7.3), métriques temporelles non définies ;
    v30 : équation de la version 3.0 pour une portée modifiée ((MISS − 0.02)^15 au lieu de
    (MISS × 0.9731 − 0.02)^13)."""
    av, ac, pr, ui, sc = (_eff(m, k) for k in ("AV", "AC", "PR", "UI", "S"))
    c, i, a = _eff(m, "C"), _eff(m, "I"), _eff(m, "A")
    cr, ir, ar = (_REQ31.get(m.get(k, "X"), 1.0) for k in REQS)
    miss = min(1 - ((1 - cr * _CIA31[c]) * (1 - ir * _CIA31[i]) * (1 - ar * _CIA31[a])), 0.915)
    if sc == "U":
        impact = 6.42 * miss
    else:
        b, n = (miss - 0.02, 15) if v30 else (miss * 0.9731 - 0.02, 13)
        p = 1.0
        for _ in range(n):  # puissance par multiplications dans un ordre fixe
            p = p * b
        impact = 7.52 * (miss - 0.029) - 3.25 * p
    expl = 8.22 * _AV31[av] * _AC31[ac] * _PR31[sc][pr] * _UI31[ui]
    if impact <= 0:
        return 0.0
    if sc == "U":
        return _roundup31(_roundup31(min(impact + expl, 10)))
    return _roundup31(_roundup31(min(1.08 * (impact + expl), 10)))


def score30_env(m: dict) -> float:
    """Score environnemental CVSS 3.0 (mêmes métriques, équation d'impact modifié propre à 3.0)."""
    return score31_env(m, v30=True)


# ------------------------------------------------------------------------------------------ CVSS 4.0
LOOKUP40 = {
    "000000": 10.0, "000001": 9.9, "000010": 9.8, "000011": 9.5, "000020": 9.5, "000021": 9.2,
    "000100": 10.0, "000101": 9.6, "000110": 9.3, "000111": 8.7, "000120": 9.1, "000121": 8.1,
    "000200": 9.3, "000201": 9.0, "000210": 8.9, "000211": 8.0, "000220": 8.1, "000221": 6.8,
    "001000": 9.8, "001001": 9.5, "001010": 9.5, "001011": 9.2, "001020": 9.0, "001021": 8.4,
    "001100": 9.3, "001101": 9.2, "001110": 8.9, "001111": 8.1, "001120": 8.1, "001121": 6.5,
    "001200": 8.8, "001201": 8.0, "001210": 7.8, "001211": 7.0, "001220": 6.9, "001221": 4.8,
    "002001": 9.2, "002011": 8.2, "002021": 7.2, "002101": 7.9, "002111": 6.9, "002121": 5.0,
    "002201": 6.9, "002211": 5.5, "002221": 2.7, "010000": 9.9, "010001": 9.7, "010010": 9.5,
    "010011": 9.2, "010020": 9.2, "010021": 8.5, "010100": 9.5, "010101": 9.1, "010110": 9.0,
    "010111": 8.3, "010120": 8.4, "010121": 7.1, "010200": 9.2, "010201": 8.1, "010210": 8.2,
    "010211": 7.1, "010220": 7.2, "010221": 5.3, "011000": 9.5, "011001": 9.3, "011010": 9.2,
    "011011": 8.5, "011020": 8.5, "011021": 7.3, "011100": 9.2, "011101": 8.2, "011110": 8.0,
    "011111": 7.2, "011120": 7.0, "011121": 5.9, "011200": 8.4, "011201": 7.0, "011210": 7.1,
    "011211": 5.2, "011220": 5.0, "011221": 3.0, "012001": 8.6, "012011": 7.5, "012021": 5.2,
    "012101": 7.1, "012111": 5.2, "012121": 2.9, "012201": 6.3, "012211": 2.9, "012221": 1.7,
    "100000": 9.8, "100001": 9.5, "100010": 9.4, "100011": 8.7, "100020": 9.1, "100021": 8.1,
    "100100": 9.4, "100101": 8.9, "100110": 8.6, "100111": 7.4, "100120": 7.7, "100121": 6.4,
    "100200": 8.7, "100201": 7.5, "100210": 7.4, "100211": 6.3, "100220": 6.3, "100221": 4.9,
    "101000": 9.4, "101001": 8.9, "101010": 8.8, "101011": 7.7, "101020": 7.6, "101021": 6.7,
    "101100": 8.6, "101101": 7.6, "101110": 7.4, "101111": 5.8, "101120": 5.9, "101121": 5.0,
    "101200": 7.2, "101201": 5.7, "101210": 5.7, "101211": 5.2, "101220": 5.2, "101221": 2.5,
    "102001": 8.3, "102011": 7.0, "102021": 5.4, "102101": 6.5, "102111": 5.8, "102121": 2.6,
    "102201": 5.3, "102211": 2.1, "102221": 1.3, "110000": 9.5, "110001": 9.0, "110010": 8.8,
    "110011": 7.6, "110020": 7.6, "110021": 7.0, "110100": 9.0, "110101": 7.7, "110110": 7.5,
    "110111": 6.2, "110120": 6.1, "110121": 5.3, "110200": 7.7, "110201": 6.6, "110210": 6.8,
    "110211": 5.9, "110220": 5.2, "110221": 3.0, "111000": 8.9, "111001": 7.8, "111010": 7.6,
    "111011": 6.7, "111020": 6.2, "111021": 5.8, "111100": 7.4, "111101": 5.9, "111110": 5.7,
    "111111": 5.7, "111120": 4.7, "111121": 2.3, "111200": 6.1, "111201": 5.2, "111210": 5.7,
    "111211": 2.9, "111220": 2.4, "111221": 1.6, "112001": 7.1, "112011": 5.9, "112021": 3.0,
    "112101": 5.8, "112111": 2.6, "112121": 1.5, "112201": 2.3, "112211": 1.3, "112221": 0.6,
    "200000": 9.3, "200001": 8.7, "200010": 8.6, "200011": 7.2, "200020": 7.5, "200021": 5.8,
    "200100": 8.6, "200101": 7.4, "200110": 7.4, "200111": 6.1, "200120": 5.6, "200121": 3.4,
    "200200": 7.0, "200201": 5.4, "200210": 5.2, "200211": 4.0, "200220": 4.0, "200221": 2.2,
    "201000": 8.5, "201001": 7.5, "201010": 7.4, "201011": 5.5, "201020": 6.2, "201021": 5.1,
    "201100": 7.2, "201101": 5.7, "201110": 5.5, "201111": 4.1, "201120": 4.6, "201121": 1.9,
    "201200": 5.3, "201201": 3.6, "201210": 3.4, "201211": 1.9, "201220": 1.9, "201221": 0.8,
    "202001": 6.4, "202011": 5.1, "202021": 2.0, "202101": 4.7, "202111": 2.1, "202121": 1.1,
    "202201": 2.4, "202211": 0.9, "202221": 0.4, "210000": 8.8, "210001": 7.5, "210010": 7.3,
    "210011": 5.3, "210020": 6.0, "210021": 5.0, "210100": 7.3, "210101": 5.5, "210110": 5.9,
    "210111": 4.0, "210120": 4.1, "210121": 2.0, "210200": 5.4, "210201": 4.3, "210210": 4.5,
    "210211": 2.2, "210220": 2.0, "210221": 1.1, "211000": 7.5, "211001": 5.5, "211010": 5.8,
    "211011": 4.5, "211020": 4.0, "211021": 2.1, "211100": 6.1, "211101": 5.1, "211110": 4.8,
    "211111": 1.8, "211120": 2.0, "211121": 0.9, "211200": 4.6, "211201": 1.8, "211210": 1.7,
    "211211": 0.7, "211220": 0.8, "211221": 0.2, "212001": 5.3, "212011": 2.4, "212021": 1.4,
    "212101": 2.4, "212111": 1.2, "212121": 0.5, "212201": 1.0, "212211": 0.3, "212221": 0.1,
}

MAX_COMPOSED = {
    "eq1": {0: ["AV:N/PR:N/UI:N/"], 1: ["AV:A/PR:N/UI:N/", "AV:N/PR:L/UI:N/", "AV:N/PR:N/UI:P/"],
            2: ["AV:P/PR:N/UI:N/", "AV:A/PR:L/UI:P/"]},
    "eq2": {0: ["AC:L/AT:N/"], 1: ["AC:H/AT:N/", "AC:L/AT:P/"]},
    "eq3": {0: {"0": ["VC:H/VI:H/VA:H/CR:H/IR:H/AR:H/"],
                "1": ["VC:H/VI:H/VA:L/CR:M/IR:M/AR:H/", "VC:H/VI:H/VA:H/CR:M/IR:M/AR:M/"]},
            1: {"0": ["VC:L/VI:H/VA:H/CR:H/IR:H/AR:H/", "VC:H/VI:L/VA:H/CR:H/IR:H/AR:H/"],
                "1": ["VC:L/VI:H/VA:L/CR:H/IR:M/AR:H/", "VC:L/VI:H/VA:H/CR:H/IR:M/AR:M/",
                      "VC:H/VI:L/VA:H/CR:M/IR:H/AR:M/", "VC:H/VI:L/VA:L/CR:M/IR:H/AR:H/",
                      "VC:L/VI:L/VA:H/CR:H/IR:H/AR:M/"]},
            2: {"1": ["VC:L/VI:L/VA:L/CR:H/IR:H/AR:H/"]}},
    "eq4": {0: ["SC:H/SI:S/SA:S/"], 1: ["SC:H/SI:H/SA:H/"], 2: ["SC:L/SI:L/SA:L/"]},
    "eq5": {0: ["E:A/"], 1: ["E:P/"], 2: ["E:U/"]},
}
MAX_SEVERITY = {"eq1": {0: 1, 1: 4, 2: 5}, "eq2": {0: 1, 1: 2},
                "eq3eq6": {0: {0: 7, 1: 6}, 1: {0: 8, 1: 8}, 2: {1: 10}},
                "eq4": {0: 6, 1: 5, 2: 4}, "eq5": {0: 1, 1: 1, 2: 1}}

_LEVELS = {
    "AV": {"N": 0.0, "A": 0.1, "L": 0.2, "P": 0.3}, "PR": {"N": 0.0, "L": 0.1, "H": 0.2},
    "UI": {"N": 0.0, "P": 0.1, "A": 0.2}, "AC": {"L": 0.0, "H": 0.1}, "AT": {"N": 0.0, "P": 0.1},
    "VC": {"H": 0.0, "L": 0.1, "N": 0.2}, "VI": {"H": 0.0, "L": 0.1, "N": 0.2}, "VA": {"H": 0.0, "L": 0.1, "N": 0.2},
    "SC": {"H": 0.1, "L": 0.2, "N": 0.3}, "SI": {"S": 0.0, "H": 0.1, "L": 0.2, "N": 0.3},
    "SA": {"S": 0.0, "H": 0.1, "L": 0.2, "N": 0.3},
    "CR": {"H": 0.0, "M": 0.1, "L": 0.2}, "IR": {"H": 0.0, "M": 0.1, "L": 0.2}, "AR": {"H": 0.0, "M": 0.1, "L": 0.2},
}


def _eff40(base: dict) -> dict:
    """Valeurs effectives du calculateur FIRST (fonction m()) : métrique modifiée si elle est définie, E:X -> A,
    CR/IR/AR:X -> H (pire cas)."""
    m = {k: _eff(base, k) for k in ORDER40}
    e = base.get("E", "X")
    m["E"] = "A" if e == "X" else e
    for k in REQS:
        v = base.get(k, "X")
        m[k] = "H" if v == "X" else v
    return m


def _macro40(m: dict) -> str:
    av, pr, ui = m["AV"], m["PR"], m["UI"]
    if av == "N" and pr == "N" and ui == "N":
        eq1 = 0
    elif (av == "N" or pr == "N" or ui == "N") and av != "P":
        eq1 = 1
    else:
        eq1 = 2
    eq2 = 0 if (m["AC"] == "L" and m["AT"] == "N") else 1
    vc, vi, va = m["VC"], m["VI"], m["VA"]
    if vc == "H" and vi == "H":
        eq3 = 0
    elif vc == "H" or vi == "H" or va == "H":
        eq3 = 1
    else:
        eq3 = 2
    if m["SI"] == "S" or m["SA"] == "S":  # MSI:S / MSA:S (sûreté)
        eq4 = 0
    elif m["SC"] == "H" or m["SI"] == "H" or m["SA"] == "H":
        eq4 = 1
    else:
        eq4 = 2
    eq5 = {"A": 0, "P": 1, "U": 2}[m["E"]]
    eq6 = 0 if ((m["CR"] == "H" and vc == "H") or (m["IR"] == "H" and vi == "H") or (m["AR"] == "H" and va == "H")) \
        else 1
    return f"{eq1}{eq2}{eq3}{eq4}{eq5}{eq6}"


def score40(base: dict) -> float:
    """Score CVSS 4.0 : CVSS-B (métriques de base seules) ou CVSS-BE (avec métriques environnementales)."""
    m = _eff40(base)
    if all(m[k] == "N" for k in ("VC", "VI", "VA", "SC", "SI", "SA")):
        return 0.0
    macro = _macro40(m)
    value = LOOKUP40[macro]
    eq1, eq2, eq3, eq4, eq5, eq6 = (int(c) for c in macro)

    def lk(e1, e2, e3, e4, e5, e6):
        return LOOKUP40.get(f"{e1}{e2}{e3}{e4}{e5}{e6}")

    s1 = lk(eq1 + 1, eq2, eq3, eq4, eq5, eq6)
    s2 = lk(eq1, eq2 + 1, eq3, eq4, eq5, eq6)
    if eq3 == 1 and eq6 == 1:
        s36 = lk(eq1, eq2, eq3 + 1, eq4, eq5, eq6)
    elif eq3 == 0 and eq6 == 1:
        s36 = lk(eq1, eq2, eq3 + 1, eq4, eq5, eq6)
    elif eq3 == 1 and eq6 == 0:
        s36 = lk(eq1, eq2, eq3, eq4, eq5, eq6 + 1)
    elif eq3 == 0 and eq6 == 0:
        left = lk(eq1, eq2, eq3, eq4, eq5, eq6 + 1)
        right = lk(eq1, eq2, eq3 + 1, eq4, eq5, eq6)
        s36 = left if (left is not None and right is not None and left > right) else right
    else:
        s36 = lk(eq1, eq2, eq3 + 1, eq4, eq5, eq6 + 1)
    s4 = lk(eq1, eq2, eq3, eq4 + 1, eq5, eq6)
    s5 = lk(eq1, eq2, eq3, eq4, eq5 + 1, eq6)

    maxes = []
    for a in MAX_COMPOSED["eq1"][eq1]:
        for b in MAX_COMPOSED["eq2"][eq2]:
            for c in MAX_COMPOSED["eq3"][eq3][str(eq6)]:
                for d in MAX_COMPOSED["eq4"][eq4]:
                    for e in MAX_COMPOSED["eq5"][eq5]:
                        maxes.append(a + b + c + d + e)
    dist = {}
    for mv in maxes:
        mx = parse(mv)
        dist = {k: _LEVELS[k][m[k]] - _LEVELS[k][mx[k]]
                for k in ("AV", "PR", "UI", "AC", "AT", "VC", "VI", "VA", "SC", "SI", "SA", "CR", "IR", "AR")}
        if any(v < 0 for v in dist.values()):
            continue
        break

    cur1 = dist["AV"] + dist["PR"] + dist["UI"]
    cur2 = dist["AC"] + dist["AT"]
    cur36 = dist["VC"] + dist["VI"] + dist["VA"] + dist["CR"] + dist["IR"] + dist["AR"]
    cur4 = dist["SC"] + dist["SI"] + dist["SA"]
    step = 0.1
    ms1 = MAX_SEVERITY["eq1"][eq1] * step
    ms2 = MAX_SEVERITY["eq2"][eq2] * step
    ms36 = MAX_SEVERITY["eq3eq6"][eq3][eq6] * step
    ms4 = MAX_SEVERITY["eq4"][eq4] * step
    n = 0
    n1 = n2 = n36 = n4 = n5 = 0.0
    if s1 is not None:
        n += 1
        n1 = (value - s1) * (cur1 / ms1)
    if s2 is not None:
        n += 1
        n2 = (value - s2) * (cur2 / ms2)
    if s36 is not None:
        n += 1
        n36 = (value - s36) * (cur36 / ms36)
    if s4 is not None:
        n += 1
        n4 = (value - s4) * (cur4 / ms4)
    if s5 is not None:
        n += 1
        n5 = (value - s5) * 0
    mean = 0.0 if n == 0 else (n1 + n2 + n36 + n4 + n5) / n
    value = value - mean
    if value < 0:
        value = 0.0
    if value > 10:
        value = 10.0
    return _round_half_up(value * 10) / 10


def score(vector: str) -> tuple[str, float, str]:
    """(version, score, niveau) d'un vecteur complet « CVSS:3.1/... » ou « CVSS:4.0/... », métriques
    environnementales comprises."""
    version = "4.0" if vector.startswith("CVSS:4.0/") else "3.1"
    m = parse(vector)
    if version == "4.0":
        s = score40(m)
    else:
        s = score31_env(m) if has_env(m, "3.1") else score31(m)
    return version, s, rating(s)
