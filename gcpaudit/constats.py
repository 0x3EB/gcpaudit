"""Constats d'une vulnérabilité : les lignes de preuve regroupées, une cause par ligne.

Une ligne de preuve décrit un élément (principal, instance, bucket...) dans un projet. Les lignes d'un point de
contrôle qui ne diffèrent que par l'élément forment un constat : sa cause (les autres colonnes) et la liste des éléments
concernés. Les attributs propres à un élément (zone, état, IP publique, autres rôles élevés du principal...) sont notés
à côté de lui, hors de la cause.

Un même constat relevé dans plusieurs projets avec les mêmes éléments (droit hérité d'un dossier, même groupe doté du
même rôle dans chaque projet, compte Compute par défaut éditeur de son projet) n'est écrit qu'une fois, avec la liste
des projets : chaque élément listé est concerné dans chaque projet listé. Pour reconnaître un même constat d'un projet
à l'autre, l'identifiant et le numéro du projet de la ligne sont remplacés, dans les valeurs, par la notation de la
documentation Google (PROJECT_ID, PROJECT_NUMBER : app@PROJECT_ID.iam.gserviceaccount.com,
PROJECT_NUMBER-compute@developer.gserviceaccount.com) ; un constat d'un seul projet garde ses valeurs exactes. Les
feuilles de preuve du classeur annexe gardent toutes les lignes, valeurs exactes : rien n'est perdu.

Feuille « Constats » du classeur annexe : constats de tous les points de contrôle de la vulnérabilité ; ceux de points
de contrôle différents qui portent sur les mêmes éléments, dans les mêmes projets et au même endroit (même portée des
droits, même compte de service visé) n'y forment qu'une ligne, avec la liste des contrôles et la cause de chacun.
"""
from __future__ import annotations

from .vln import norm, res_names

# colonnes qui désignent l'élément d'une ligne de preuve : la première de la ligne qui en fait partie, sauf exception
ITEM_KEYS = ("principal", "membre", "utilisateur", "groupe", "compte", "compte de service", "instance", "bucket",
             "dataset", "table", "cluster", "dépôt", "image", "clé", "déclencheur", "règle", "sous-réseau", "réseau",
             "disque", "instantané", "MIG", "backend", "abonnement", "topic", "secret", "contact", "adresse",
             "fournisseur", "pool", "sink", "exclusion", "access id", "NAT", "proxy", "politique", "service",
             "fonction")
# PE-007 : une ligne par compte de déploiement et par principal ; la cause est l'accès au compte, l'élément le principal
ITEM_OF = {"PE-007": "principal"}
# attributs propres à un élément, notés à côté de lui : localisation et état (valeur seule), autres (« colonne :
# valeur ») ; valeur vide ou négative omise
PLACE_KEYS = ("zone", "région", "emplacement", "état")
ATTR_KEYS = ("IP publique", "nœud GKE", "rôles élevés", "autres rôles élevés", "actAs")
# PE-002 : l'exploitation d'un droit d'usurpation dépend des droits de déploiement de chaque principal
ATTR_OF = {"PE-002": ("exploitation",)}
BLANK = ("", "—", "-", "non", "None")
# valeurs omises de la description d'une cause (feuille « Constats ») : « non » y reste significatif
EMPTY = ("", "—", "-")
# endroit où porte un constat, pour réunir ceux de points de contrôle différents : portée des droits, compte de service
# visé ; IAM-008 et KMS-003 (cumul de rôles, sans portée) : le projet ; PE-007 : le compte de déploiement, quand le
# principal y accède par la politique IAM du compte (PE-002 relève alors le même droit)
ANCHOR_KEYS = ("portée", "SA cible")
ANCHOR_PROJECT = ("IAM-008", "KMS-003")
PROJECT_ID, PROJECT_NUMBER = "PROJECT_ID", "PROJECT_NUMBER"
ID_CHARS = "abcdefghijklmnopqrstuvwxyz0123456789-"
DIGITS = "0123456789"


def text(v) -> str:
    return "" if v is None else str(v)


def swap(s: str, word: str, token: str, chars: str) -> str:
    """Occurrences entières de word (sans caractère de chars accolé) remplacées par token."""
    if not word:
        return s
    out, i, j = [], 0, s.find(word)
    while j >= 0:
        k = j + len(word)
        if (j == 0 or s[j - 1] not in chars) and (k == len(s) or s[k] not in chars):
            out += [s[i:j], token]
            i = k
            j = s.find(word, k)
        else:
            j = s.find(word, j + 1)
    out.append(s[i:])
    return "".join(out)


def relative(s: str, p: str, n: str) -> str:
    """Identifiant et numéro du projet de la ligne remplacés par PROJECT_ID et PROJECT_NUMBER."""
    return swap(swap(s, p, PROJECT_ID, ID_CHARS), n, PROJECT_NUMBER, DIGITS)


def absolute(s: str, p: str, n: str) -> str:
    """Inverse de relative pour un projet."""
    s = s.replace(PROJECT_ID, p) if p else s
    return s.replace(PROJECT_NUMBER, n) if n else s


def item_key(cid, row):
    """Colonne qui désigne l'élément d'une ligne (None : aucune, la ligne entière est la cause)."""
    k = ITEM_OF.get(cid)
    if k in row:
        return k
    return next((k for k in row if k in ITEM_KEYS), None)


def attr_keys(cid) -> tuple:
    return PLACE_KEYS + ATTR_KEYS + ATTR_OF.get(cid, ())


def label(T, it) -> str:
    """Élément avec ses attributs, dans la langue du rapport : « web-1 (europe-west1-b ; RUNNING ; IP publique :
    34.77.10.11) »."""
    name, extras = it
    parts = [T.value(v) if k in PLACE_KEYS else f"{T.column(k)}{T(' : ')}{T.value(v)}" for k, v in extras]
    return f"{T.value(name)} ({T(' ; ').join(parts)})" if parts else T.value(name)


def item_sig(it) -> str:
    name, extras = it
    return "\x1e".join([name] + [f"{k}\x1f{v}" for k, v in extras])


def of_check(group, hot=frozenset(), numbers=None) -> list:
    """Constats d'un point de contrôle (group : [(projet, résultat)]), dans l'ordre d'apparition (projets du groupe,
    lignes de preuve des ressources exposées ou liées à un chemin de privilèges en tête) :
    [{id, projects, item (colonne de l'élément ou None), cols (colonnes, élément compris, attributs exclus), items
    [(élément, ((colonne, attribut), ...))], values (éléments), cause [(colonne, valeur)], rows (lignes de preuve), hot
    (ressource exposée ou liée à un chemin de privilèges), tokens (PROJECT_ID ou PROJECT_NUMBER dans les valeurs)}].
    Valeurs non traduites ; numbers : {projet: numéro}."""
    cid = group[0][1]["id"]
    numbers = numbers or {}
    first, order = {}, []
    for p, r in group:
        n = text(numbers.get(p))
        for row in sorted(r.get("evidence") or [], key=lambda row: 0 if set(res_names(row)) & hot else 1):
            item = item_key(cid, row)
            skip = attr_keys(cid) if item else ()
            rel = {k: relative(text(v), p, n) for k, v in row.items()}
            cause = tuple((k, rel[k]) for k in row if k != item and k not in skip)
            key = (p, item, cause)
            c = first.get(key)
            if c is None:
                c = first[key] = {"p": p, "n": n, "item": item, "cols": [k for k in row if k not in skip],
                                  "cause": cause, "items": [], "rows": 0, "hot": False}
                order.append(key)
            if item:
                it = (rel[item], tuple((k, rel[k]) for k in skip if k in row and rel[k].strip() not in BLANK))
                if it not in c["items"]:
                    c["items"].append(it)
            c["rows"] += 1
            c["hot"] = c["hot"] or bool(set(res_names(row)) & hot)
    out, by = [], {}
    for key in order:
        c = first[key]
        k2 = (c["item"], c["cause"], tuple(sorted(item_sig(it) for it in c["items"])))
        x = by.get(k2)
        if x is None:
            x = by[k2] = {"id": cid, "projects": [], "numbers": [], "item": c["item"], "cols": c["cols"],
                          "items": c["items"], "cause": c["cause"], "rows": 0, "hot": False}
            out.append(x)
        x["projects"].append(c["p"])
        x["numbers"].append(c["n"])
        x["rows"] += c["rows"]
        x["hot"] = x["hot"] or c["hot"]
    for x in out:
        if len(x["projects"]) == 1:
            p, n = x["projects"][0], x["numbers"][0]
            x["items"] = [(absolute(v, p, n), tuple((k, absolute(e, p, n)) for k, e in ex)) for v, ex in x["items"]]
            x["cause"] = tuple((k, absolute(v, p, n)) for k, v in x["cause"])
        x["cause"] = list(x["cause"])
        x["values"] = [v for v, _ in x["items"]]
        strings = x["values"] + [e for _, ex in x["items"] for _, e in ex] + [v for _, v in x["cause"]]
        x["tokens"] = len(x["projects"]) > 1 and any(PROJECT_ID in s or PROJECT_NUMBER in s for s in strings)
        del x["numbers"]
    return out


def anchor(c):
    """Endroit où porte un constat (portée des droits, compte de service visé) ; None : jamais réuni avec un autre."""
    cause = dict(c["cause"])
    for k in ANCHOR_KEYS:
        if k in cause:
            return norm(cause[k])
    if c["id"] == "PE-007":
        return norm(cause.get("compte")) if cause.get("voie d'accès", "").startswith("politique du compte") else None
    return "projet" if c["id"] in ANCHOR_PROJECT else None


def merged(per_check) -> list:
    """Lignes de la feuille « Constats » : constats de chaque point de contrôle (dans l'ordre des points de contrôle),
    ceux de points de contrôle différents réunis quand ils portent sur les mêmes éléments, dans les mêmes projets et au
    même endroit -> [[constat, ...]] (un ou plusieurs constats, de points de contrôle différents)."""
    out, by = [], {}
    for cs in per_check:
        for c in cs:
            a = anchor(c)
            k = (None if a is None or not c["values"]
                 else (a, tuple(sorted({norm(v) for v in c["values"]})), tuple(sorted(c["projects"]))))
            line = by.get(k) if k is not None else None
            if line is not None and all(x["id"] != c["id"] for x in line):
                line.append(c)
                continue
            out.append([c])
            if k is not None and k not in by:
                by[k] = out[-1]
    return out


def line_items(line) -> list:
    """Éléments d'une ligne de la feuille « Constats » : ceux de son premier constat, avec les attributs relevés par
    chacun de ses constats."""
    out = []
    for name, ex in line[0]["items"]:
        ex = list(ex)
        for c in line[1:]:
            for n2, ex2 in c["items"]:
                if norm(n2) == norm(name):
                    ex += [e for e in ex2 if e not in ex]
        out.append((name, tuple(ex)))
    return out
