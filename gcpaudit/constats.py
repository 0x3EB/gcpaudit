"""Constats d'un point de contrôle : les lignes de preuve regroupées en blocs exacts, une cause par ligne.

Une ligne de preuve relie, dans un projet, au plus deux éléments : qui (principal, membre, utilisateur, groupe) et quoi
(compte de service visé, compte de déploiement, instance, bucket, règle...). Ses autres colonnes forment la cause : ce
qu'il faudra corriger (le droit et l'endroit où il est accordé, la façon de l'exploiter, la configuration en défaut).

Les lignes de même cause sont réunies en blocs exacts « qui × quoi × où » : une ligne liste les éléments qui, les
éléments quoi et les projets, et chaque combinaison listée est vérifiée dans chaque projet de la ligne. Quand ce n'est
pas le cas, la ligne se coupe en blocs complets, en choisissant le découpage qui en donne le moins. Trente principaux
dotés du même rôle au même endroit font une ligne ; un groupe qui peut usurper plusieurs comptes de service aussi ; un droit
hérité d'un dossier, relevé dans chaque projet audité sous ce dossier, n'est écrit qu'une fois, avec ses projets.

Les attributs propres à un élément (zone, état, IP publique, rôles élevés d'un principal, privilège ou fonction d'un
compte de service...) sont notés à côté de lui, hors de la cause, quand ils ne dépendent que de
l'élément dans un projet ; une valeur qui diffère d'un projet à l'autre est précédée de ses projets. Rien n'est perdu :
chaque ligne de preuve se retrouve dans un bloc, valeurs exactes.

Classeur annexe : une feuille par point de contrôle, une ligne par bloc ; une longue liste y est écrite de façon
compacte (« sa-prod-{alpha, beta}-terraform@... ») et la colonne « aussi dans » cite les autres points de contrôle de
la vulnérabilité qui relèvent un même fait (même projet, même principal, même compte ou ressource visé, ou même portée).
"""
from __future__ import annotations

from . import plain
from .vln import norm, res_names

# colonnes qui désignent l'élément qui (identité titulaire du droit) et l'élément quoi (compte visé, ressource) d'une
# ligne : la première colonne de la ligne qui en fait partie, de valeur non vide
WHO_KEYS = ("principal", "membre", "utilisateur", "groupe")
WHAT_KEYS = ("SA cible", "compte", "compte de service", "instance", "bucket", "bucket sans règle", "bucket sans CMEK",
             "dataset", "dataset sans CMEK", "table", "cluster", "dépôt", "image", "clé", "déclencheur", "règle",
             "sous-réseau", "réseau", "disque", "instantané", "MIG", "backend", "abonnement", "topic", "secret",
             "secret sans rotation", "contact", "adresse", "fournisseur", "pool", "sink", "exclusion", "access id", "NAT",
             "proxy", "politique", "service", "fonction", "fonction gen1", "ressource")
# attributs propres à un élément, notés à côté de lui : localisation et état (valeur seule), autres (« colonne :
# valeur ») ; ceux de l'élément qui, puis ceux de l'élément quoi (à défaut, de l'autre élément de la ligne). Un
# attribut dont la valeur varie pour un même élément dans un même projet (il dépend du couple qui × quoi) reste dans
# la cause.
PLACE_KEYS = ("zone", "région", "emplacement", "état")
WHO_ATTRS = ("rôles élevés", "autres rôles élevés", "fonction du compte")
WHAT_ATTRS = PLACE_KEYS + ("IP publique", "nœud GKE", "privilège du SA", "fonction du compte cible", "projet d'origine",
                           "version", "déploiement")
# attribut noté à côté de l'élément quoi bien que la ligne ait un élément qui (fonction du compte de déploiement de
# PE-007, que les principaux de la ligne peuvent obtenir)
WHAT_SIDE = {("PE-007", "fonction du compte")}
# attribut d'un compte : noté à côté de l'élément seulement s'il désigne ce compte (sinon, déclencheur de CB-002 ou
# instance de PE-003, il reste dans la cause, juste après la colonne du compte) ; nom écrit à côté de l'élément
ACCOUNT_KEYS = ("principal", "membre", "compte", "compte de service", "SA cible")
OWN_KEYS = {"fonction du compte": ACCOUNT_KEYS, "fonction du compte cible": ACCOUNT_KEYS}
ATTR_NAME = {"fonction du compte cible": "fonction du compte"}
# privilège d'un compte de service vu d'un projet (« rôle | dossier 22 : rôle ») : relevé dans plusieurs projets, écrit
# une fois par endroit (« p1 : rôle ; p2 : rôle ; dossier 22 : rôle »)
PRIV_KEYS = ("privilège du SA",)
SCOPE_WORDS = ("projet", "dossier", "organisation")
# valeur d'attribut omise (vide ou négative)
BLANK = ("", "—", "-", "non", "None")
EMPTY = ("", "—", "-")
# écriture compacte d'une liste du classeur annexe au-delà de LIST_MAX éléments : ceux qui partagent un début et une
# fin (coupés à un séparateur, MIN_COMMON caractères au moins) sont écrits une fois, « début{a, b, c}fin »
LIST_MAX = 20
MIN_COMMON = 6
SEP_CHARS = "-_.:/@ "
WORD_CHARS = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-"
DIGITS = "0123456789"


def text(v) -> str:
    return "" if v is None else str(v)


def named(s: str, names: dict) -> str:
    """« projet 123456789012 » -> « projet demo-shop-prod » pour un projet audité (names : {numéro: identifiant})."""
    if not names or "projet " not in s:
        return s
    out, i, j = [], 0, s.find("projet ")
    while j >= 0:
        k = e = j + len("projet ")
        while e < len(s) and s[e] in DIGITS:
            e += 1
        if (e > k and s[k:e] in names and (j == 0 or s[j - 1] not in WORD_CHARS)
                and (e == len(s) or s[e] not in WORD_CHARS)):
            out += [s[i:k], names[s[k:e]]]
            i = e
        j = s.find("projet ", k)
    out.append(s[i:])
    return "".join(out)


def first_key(row, keys):
    """Première colonne de la ligne parmi keys, de valeur non vide (None : aucune)."""
    return next((k for k in row if k in keys and text(row[k]).strip() not in EMPTY), None)


def roles_of(row, cid="") -> tuple:
    """(colonne qui, colonne quoi, {colonne d'attribut: "who" | "what"}) d'une ligne de preuve (cid : point de
    contrôle)."""
    who, what = first_key(row, WHO_KEYS), first_key(row, WHAT_KEYS)
    attrs = {}
    for k in row:
        if (cid, k) in WHAT_SIDE:
            side = "what" if what else ("who" if who else None)
        elif k in WHO_ATTRS:
            side = "who" if who else ("what" if what else None)
        elif k in WHAT_ATTRS:
            side = "what" if what else ("who" if who else None)
        else:
            continue
        if side and (k not in OWN_KEYS or (who if side == "who" else what) in OWN_KEYS[k]):
            attrs[k] = side
    return who, what, attrs


def attr_value(vals: dict, projects: list):
    """Valeur d'un attribut d'élément à partir de ses valeurs par projet : la valeur seule si elle est la même dans
    tous les projets de l'élément, sinon chaque valeur précédée de ses projets (« p1, p2 : v1 ; p3 : v2 ») ; valeurs
    vides ou négatives omises ; None si aucune."""
    ps = [p for p in projects if p in vals]
    nb = [(p, vals[p]) for p in ps if vals[p].strip() not in BLANK]
    if not nb:
        return None
    if len({v for _, v in nb}) == 1 and len(nb) == len(ps):
        return nb[0][1]
    by = {}
    for p, v in nb:
        by.setdefault(v, []).append(p)
    return " ; ".join(f"{', '.join(qs)} : {v}" for v, qs in by.items())


def priv_places(v: str, p: str, projects: list):
    """Privilège d'un compte de service vu du projet p (« rôle | dossier 22 : rôle ») -> [(endroit, rôle)] ; [] si
    vide ; None s'il n'a pas cette forme (chaîne d'accès « via ... »)."""
    if v.strip() in BLANK:
        return []
    parts = v.split(" | ")
    if len(parts) > 2 or v.startswith("via ") or " → " in v:
        return None
    out = [(p, parts[0])]
    if len(parts) == 2:
        where, sep, role = parts[1].partition(" : ")
        kind, _, name = where.partition(" ")
        if not sep or kind not in SCOPE_WORDS or not name:
            return None
        out.append((name if kind == "projet" and name in projects else where, role))
    return out


def priv_value(vals: dict, projects: list):
    """Privilège d'un compte de service relevé dans plusieurs projets, une fois par endroit : projets audités (ordre
    du rapport) puis autres endroits, ceux de même rôle réunis (« p1, p2 : roles/editor ; dossier 22 : roles/owner »)
    ; None si une valeur n'a pas la forme attendue (valeur par projet, attr_value)."""
    places = {}
    for p in projects:
        if p not in vals:
            continue
        pl = priv_places(vals[p], p, projects)
        if pl is None:
            return None
        for where, role in pl:
            rs = places.setdefault(where, [])
            if role not in rs:
                rs.append(role)
    by = {}
    for where in [x for x in projects if x in places] + [x for x in places if x not in projects]:
        by.setdefault(", ".join(places[where]), []).append(where)
    return " ; ".join(f"{', '.join(ws)} : {r}" for r, ws in by.items())


def bicliques(pairs: list) -> list:
    """Blocs complets couvrant les couples (qui, quoi) : [(qui..., quoi...)], chaque qui relié à chaque quoi. Un seul
    côté : un bloc. Deux côtés : les quoi réunis par ensemble de qui identique, ou les qui par ensemble de quoi
    identique, le découpage qui donne le moins de blocs (égalité : le premier)."""
    whos = list(dict.fromkeys(w for w, _ in pairs))
    whats = list(dict.fromkeys(t for _, t in pairs))
    if whos == [None] or whats == [None]:
        return [(whos, whats)]
    rel = set(pairs)
    by_what, by_who = {}, {}
    for t in whats:
        by_what.setdefault(tuple(w for w in whos if (w, t) in rel), []).append(t)
    for w in whos:
        by_who.setdefault(tuple(t for t in whats if (w, t) in rel), []).append(w)
    if len(by_who) < len(by_what):
        return [(ws, list(ts)) for ts, ws in by_who.items()]
    return [(list(ws), ts) for ws, ts in by_what.items()]


def of_check(group, hot=frozenset(), key="evidence", names=None) -> list:
    """Blocs d'un point de contrôle (group : [(projet, résultat)]) dans l'ordre d'apparition (projets du groupe, lignes
    des ressources exposées ou liées à un chemin de privilèges en tête) : [{id, projects, who, what (colonnes des
    éléments, None : aucun), cols (colonnes affichées, attributs exclus), cause [(colonne, valeur)], whos, whats
    ([(élément, ((attribut, valeur), ...))]), rows (lignes de preuve), hot}]. Valeurs non traduites, « projet <numéro> »
    d'un projet audité écrit avec son identifiant (names : {numéro: identifiant}) ; key : "evidence" ou "details"
    (lignes de détail)."""
    cid = group[0][1]["id"]
    rows = [(p, {k: named(text(v), names) for k, v in row.items()}, bool(set(res_names(row)) & hot)) for p, r in group
            for row in sorted(r.get(key) or [], key=lambda row: 0 if set(res_names(row)) & hot else 1)]
    # attribut propre à un élément : même valeur sur toutes les lignes de l'élément dans un projet
    seen, mixed = {}, set()
    for p, row, _ in rows:
        who, what, attrs = roles_of(row, cid)
        for k, side in attrs.items():
            ek = (k, side, text(row[who if side == "who" else what]), p)
            if seen.setdefault(ek, text(row[k])) != text(row[k]):
                mixed.add(k)
    facts, order, elems = {}, [], {}
    for p, row, h in rows:
        who, what, attrs = roles_of(row, cid)
        attrs = {k: s for k, s in attrs.items() if k not in mixed}
        w = text(row[who]) if who else None
        t = text(row[what]) if what else None
        for side, name in (("who", w), ("what", t)):
            if name is not None:
                elems.setdefault((side, name), {})
        for k, side in attrs.items():
            elems[(side, w if side == "who" else t)].setdefault(k, {}).setdefault(p, text(row[k]))
        ck = (who, what, tuple((k, text(row[k])) for k in row if k not in (who, what) and k not in attrs))
        fk = (ck, w, t, p)
        f = facts.get(fk)
        if f is None:
            f = facts[fk] = {"cols": [k for k in row if k not in attrs], "rows": 0, "hot": False}
            order.append(fk)
        f["rows"] += 1
        f["hot"] = f["hot"] or h

    def value(k, vals, ps):
        vals = {p: vals[p] for p in ps if p in vals}
        if k in PRIV_KEYS and len(vals) > 1:
            v = priv_value(vals, ps)
            if v is not None:
                return v or None
        return attr_value(vals, ps)

    def item(side, name, ps):
        """Élément et ses attributs dans les projets de la ligne."""
        ex = ((k, value(k, vals, ps)) for k, vals in elems[(side, name)].items())
        return name, tuple((k, v) for k, v in ex if v is not None)

    by_cause = {}
    for ck, w, t, p in order:
        by_cause.setdefault(ck, {}).setdefault((w, t), []).append(p)
    out = []
    for ck, pairs in by_cause.items():
        who, what, cause = ck
        by_ps = {}
        for pair, ps in pairs.items():
            by_ps.setdefault(tuple(ps), []).append(pair)
        for ps, prs in by_ps.items():
            for ws, ts in bicliques(prs):
                fs = [facts[(ck, w, t, p)] for w in ws for t in ts for p in ps]
                out.append({"id": cid, "projects": list(ps), "who": who, "what": what, "cols": fs[0]["cols"],
                            "cause": list(cause), "whos": [item("who", w, ps) for w in ws if w is not None],
                            "whats": [item("what", t, ps) for t in ts if t is not None],
                            "rows": sum(f["rows"] for f in fs), "hot": any(f["hot"] for f in fs)})
    return out


def label(T, it) -> str:
    """Élément avec ses attributs, dans la langue du rapport : « web-1 (europe-west1-b ; RUNNING ; IP publique :
    34.77.10.11) »."""
    name, extras = it
    parts = [T.value(plain.text(k, v)) if k in PLACE_KEYS else
             f"{T.column(ATTR_NAME.get(k, k))}{T(' : ')}{T.value(plain.text(k, v))}" for k, v in extras]
    return f"{T.value(name)} ({T(' ; ').join(parts)})" if parts else T.value(name)


def cell(T, b, col) -> list:
    """Lignes d'une cellule d'un bloc, traduites : éléments (un par ligne, avec leurs attributs) ou valeur (une ligne
    par élément d'une liste, valeurs codées en clair : plain.lines)."""
    if col == b["who"]:
        return [label(T, it) for it in b["whos"]]
    if col == b["what"]:
        return [label(T, it) for it in b["whats"]]
    return [T.value(x) for x in plain.lines(b["id"], col, dict(b["cause"]).get(col, ""))]


def _common_prefix(xs: list) -> str:
    p = xs[0]
    for x in xs[1:]:
        n = 0
        while n < len(p) and n < len(x) and p[n] == x[n]:
            n += 1
        p = p[:n]
    return p


def _shape(s: str) -> tuple:
    """Famille d'un élément pour l'écriture compacte : type (« user: »), premier mot, domaine (après « @ »)."""
    head, body = "", s
    i = s.find(":")
    if i > 0 and " " not in s[:i]:
        head, body = s[:i + 1], s[i + 1:]
    word = body
    for j, ch in enumerate(body):
        if ch in SEP_CHARS:
            word = body[:j]
            break
    k = s.find("@")
    return head, word, s[k + 1:] if k >= 0 else ""


def compact(lines: list) -> list:
    """Liste du classeur annexe : telle quelle jusqu'à LIST_MAX éléments ; au-delà, les éléments d'une même famille
    (type, premier mot, domaine) qui partagent un début et une fin coupés à un séparateur sont écrits une fois :
    « serviceAccount:sa-prod-{alpha, beta}-terraform@seed.iam.gserviceaccount.com »."""
    if len(lines) <= LIST_MAX:
        return list(lines)
    fams = {}
    for s in lines:
        fams.setdefault(_shape(s), []).append(s)
    out = []
    for (head, _, _), xs in fams.items():
        if len(xs) < 2:
            out += xs
            continue
        bodies = [x[len(head):] for x in xs]
        pre = _common_prefix(bodies)
        n = max((i + 1 for i, ch in enumerate(pre) if ch in SEP_CHARS), default=0)
        pre = pre[:n]
        rests = [b[n:] for b in bodies]
        suf = _common_prefix([r[::-1] for r in rests])[::-1]
        m = next((i for i, ch in enumerate(suf) if ch in SEP_CHARS), len(suf))
        suf = suf[m:]
        if len(pre) + len(suf) < MIN_COMMON:
            out += xs
            continue
        out.append(head + pre + "{" + ", ".join(r[:len(r) - len(suf)] for r in rests) + "}" + suf)
    return out


def anchors(b) -> list:
    """Endroits d'un bloc pour « aussi dans » : éléments quoi, sinon portées des droits (colonne « portée » ; colonne
    « accordé par » de PE-001 : endroit de chaque droit, « dossier 22 : roles/x → attendu »), sinon le projet (élément
    qui seul)."""
    if b["whats"]:
        return [norm(n) for n, _ in b["whats"]]
    cause = dict(b["cause"])
    scope = cause.get("portée")
    if scope is not None:
        out = []
        for part in scope.split(" ; "):
            out += [x.strip() for x in part.split(" : ")[0].split(", ")]
        return [norm(x) for x in out if x]
    granted = cause.get("accordé par")
    if granted is not None:
        out = list(dict.fromkeys(line.split(" : ")[0].strip() for line in granted.split("\n")))
        return [norm(x) for x in out if x]
    return ["projet"] if b["whos"] else []


def facts_of(b) -> set:
    """Faits d'un bloc : (projet, élément qui, endroit) ; la portée « projet <p> » du projet p est « projet »."""
    ws = [norm(n) for n, _ in b["whos"]] or [""]
    return {(p, w, "projet" if a == norm(f"projet {p}") else a) for p in b["projects"] for w in ws for a in anchors(b)}


def also_in(per_check: list) -> list:
    """Autres points de contrôle qui relèvent un même fait que chaque bloc (per_check : [(identifiant, blocs)] d'une
    vulnérabilité) -> [[[identifiants] par bloc] par point de contrôle], dans l'ordre des points de contrôle."""
    ids = [cid for cid, _ in per_check]
    index = {}
    for cid, bs in per_check:
        for b in bs:
            for f in facts_of(b):
                index.setdefault(f, set()).add(cid)
    out = []
    for cid, bs in per_check:
        rows = []
        for b in bs:
            others = set()
            for f in facts_of(b):
                others |= index[f]
            rows.append([x for x in ids if x in others and x != cid])
        out.append(rows)
    return out
