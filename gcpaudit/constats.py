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

from . import plain, profiles
from .vln import CRIT_COL, NOT_COUNTED, crit_of, norm, res_names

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
WORD_CHARS = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-"
DIGITS = "0123456789"
# repères des identifiants propres au projet d'une ligne (notation de la documentation Google Cloud) : rôle
# personnalisé du projet, compte de service du projet, comptes gérés par Google du projet ; la même cause relevée dans
# plusieurs projets n'est écrite qu'une fois (« projects/PROJECT_ID/roles/x », « sa@PROJECT_ID.iam... »)
PROJECT_ID, PROJECT_NUMBER = "PROJECT_ID", "PROJECT_NUMBER"
ID_BEFORE = ("projects/", "projet ")
ID_AFTER = ("@appspot.gserviceaccount.com", ".svc.id.goog")
SA_DOMAIN = ".iam.gserviceaccount.com"
NUM_AFTER = ("-compute@developer.gserviceaccount.com", "@cloudbuild.gserviceaccount.com")
# projets d'un élément d'une ligne qui réunit des éléments relevés dans des projets différents (noté à côté de lui)
ITEM_PROJECTS = "projets"
# rapport Word : comptes écrits court (short_name) ; comptes par défaut de Google nommés quand ils sont ceux du projet
# de l'élément : (fin de l'adresse, début de l'adresse : "number" numéro ou "id" identifiant du projet, nom)
TYPE_HEADS = ("user", "serviceAccount")
NAMED_HEADS = {"group": "groupe {name}", "domain": "domaine {name}"}
# identités fédérées (Workload ou Workforce Identity) : « principalSet://iam.googleapis.com/.../workloadIdentityPools/
# gh/* » écrit « toutes les identités du pool gh » ; (fin du chemin, texte)
POOL_KINDS = ("/workloadIdentityPools/", "/workforcePools/")
FEDERATED_HEADS = ("principal", "principalSet")
DEFAULT_ACCOUNTS = (("-compute@developer.gserviceaccount.com", "number", "Compute Engine par défaut"),
                    ("@cloudbuild.gserviceaccount.com", "number", "Cloud Build hérité"),
                    ("@appspot.gserviceaccount.com", "id", "App Engine par défaut"))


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


def _swap(s: str, tok: str, repl: str, bound: str, ok) -> str:
    """s où chaque occurrence de tok, bornée (caractères voisins hors de bound) et dans un contexte accepté par
    ok(avant, après), est remplacée par repl."""
    out, i, j = [], 0, s.find(tok)
    while j >= 0:
        e = j + len(tok)
        if (j == 0 or s[j - 1] not in bound) and (e == len(s) or s[e] not in bound) and ok(s[:j], s[e:]):
            out += [s[i:j], repl]
            i = e
        j = s.find(tok, e)
    out.append(s[i:])
    return "".join(out)


def local(s: str, p: str, n: str = "") -> str:
    """Valeur d'une ligne du projet p (numéro n) dont les identifiants propres au projet sont remplacés par leur
    repère : valeur égale à p, « projects/p/… », « projet p », « compte@p.iam.gserviceaccount.com »,
    « p@appspot.gserviceaccount.com », « p.svc.id.goog » -> PROJECT_ID ; « projects/n », « n-compute@developer… »,
    « n@cloudbuild… », « service-n@… » -> PROJECT_NUMBER."""
    if not p:
        return s
    if s == p:
        return PROJECT_ID
    if p in s:
        s = _swap(s, p, PROJECT_ID, WORD_CHARS,
                  lambda b, a: b.endswith(ID_BEFORE) or a.startswith(ID_AFTER) or (b.endswith("@")
                                                                                   and a.startswith(SA_DOMAIN)))
    if n and n in s:
        s = _swap(s, n, PROJECT_NUMBER, DIGITS,
                  lambda b, a: b.endswith("projects/") or (b.endswith("service-") and a.startswith("@"))
                  or (a.startswith(NUM_AFTER) and (not b or b[-1] not in WORD_CHARS)))
    return s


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
    rows = with_placeholders(rows, cid, {v: k for k, v in (names or {}).items()})
    order_of = {p: i for i, (p, _) in enumerate(group)}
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

    def item(side, name, ps, all_ps):
        """Élément et ses attributs dans ses projets (ps) ; ses projets à côté de lui s'ils ne sont pas tous ceux de
        la ligne (all_ps)."""
        ex = [(k, value(k, vals, ps)) for k, vals in elems[(side, name)].items()]
        if list(ps) != list(all_ps):
            ex.append((ITEM_PROJECTS, ", ".join(ps)))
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
        subs = [(list(ps), ws, ts) for ps, prs in by_ps.items() for ws, ts in bicliques(prs)]
        for side, parts in merged(subs):
            fs = [facts[(ck, w, t, p)] for ps, ws, ts in parts for w in ws for t in ts for p in ps]
            all_ps = sorted({p for ps, _, _ in parts for p in ps}, key=lambda p: order_of[p])
            whos, whats = [], []
            for ps, ws, ts in parts:
                for w in ws:
                    if w is not None and all(n != w for n, _ in whos):
                        whos.append(item("who", w, ps if side == "who" else all_ps, all_ps))
                for t in ts:
                    if t is not None and all(n != t for n, _ in whats):
                        whats.append(item("what", t, ps if side == "what" else all_ps, all_ps))
            out.append({"id": cid, "projects": all_ps, "who": who, "what": what, "cols": fs[0]["cols"],
                        "cause": list(cause), "whos": whos, "whats": whats, "rows": sum(f["rows"] for f in fs),
                        "hot": any(f["hot"] for f in fs)})
    return out


def merged(subs: list) -> list:
    """Blocs complets d'une même cause (subs : [(projets, qui, quoi)]) réunis en une ligne quand ils partagent leurs
    éléments qui (les éléments quoi suivis de leurs projets) ou leurs éléments quoi (les éléments qui suivis des leurs),
    le regroupement qui donne le moins de lignes (égalité : par éléments qui) -> [(côté annoté : "what", "who" ou
    None, [(projets, qui, quoi)])] dans l'ordre d'apparition."""
    by_who, by_what = {}, {}
    for sub in subs:
        by_who.setdefault(tuple(sub[1]), []).append(sub)
        by_what.setdefault(tuple(sub[2]), []).append(sub)
    if len(by_who) == len(subs) and len(by_what) == len(subs):
        return [(None, [sub]) for sub in subs]
    if len(by_what) < len(by_who):
        return [("who", parts) for parts in by_what.values()]
    return [("what", parts) for parts in by_who.values()]


def with_placeholders(rows: list, cid: str, numbers: dict) -> list:
    """Lignes (projet, valeurs, chaude) où les identifiants propres au projet sont remplacés par leur repère (local)
    quand la ligne ainsi écrite, hors attributs des éléments, se retrouve dans plusieurs projets ; les autres restent
    telles quelles. numbers : {identifiant: numéro} des projets audités."""
    out, spread = [], {}
    for p, row, h in rows:
        t = {k: local(v, p, numbers.get(p, "")) for k, v in row.items()}
        out.append((p, row, h, t))
        if t != row:
            spread.setdefault(_cause_key(t, cid), set()).add(p)
    return [(p, t if t != row and len(spread[_cause_key(t, cid)]) > 1 else row, h) for p, row, h, t in out]


def _cause_key(row, cid) -> tuple:
    """Ligne hors attributs des éléments (éléments et cause)."""
    attrs = roles_of(row, cid)[2]
    return tuple((k, v) for k, v in row.items() if k not in attrs)


def item_projects(it, b) -> list:
    """Projets d'un élément d'un bloc : ceux notés à côté de lui, sinon ceux de la ligne."""
    v = dict(it[1]).get(ITEM_PROJECTS)
    return v.split(", ") if v is not None else list(b["projects"])


def uses_placeholder(b) -> bool:
    """Bloc écrit avec un repère PROJECT_ID ou PROJECT_NUMBER."""
    vals = [n for n, _ in b["whos"] + b["whats"]] + [v for _, ex in b["whos"] + b["whats"] for _, v in ex]
    return any(PROJECT_ID in x or PROJECT_NUMBER in x for x in vals + [v for _, v in b["cause"]])


def label(T, it) -> str:
    """Élément avec ses attributs, dans la langue du rapport : « web-1 (europe-west1-b ; RUNNING ; IP publique :
    34.77.10.11) » ; les attributs d'un compte ont leur colonne (attr_cell)."""
    name, extras = it
    extras = [(k, v) for k, v in extras if k not in plain.ACCOUNT_ATTRS]
    parts = [T.value(plain.text(k, v)) if k in PLACE_KEYS else
             f"{T.column(ATTR_NAME.get(k, k))}{T(' : ')}{T.value(plain.text(k, v))}" for k, v in extras]
    return f"{T.value(name)} ({T(' ; ').join(parts)})" if parts else T.value(name)


def short_name(T, s: str, projects: list, names: dict) -> tuple:
    """Compte écrit court dans le rapport Word, dans la langue du rapport : sans préfixe de type (« user: »,
    « serviceAccount: ») ; groupe ou domaine nommé comme tel ; compte de service sans son domaine
    (« ci-deployer@demo-prod ») ; compte par défaut de Google nommé (« Compute Engine par défaut ») quand il est celui
    du projet de l'élément (projects : ses projets, PROJECT_NUMBER ou PROJECT_ID compris ; names : {numéro: identifiant}
    des projets audités). Autre valeur : telle quelle. -> (texte, adresse raccourcie)"""
    head, sep, body = s.partition(":")
    if sep and head in NAMED_HEADS and body:
        return T(NAMED_HEADS[head], name=body), False
    if sep and head in FEDERATED_HEADS:
        fed = federated(T, s)
        if fed is not None:
            return fed, True
    if sep and head in TYPE_HEADS and body:
        s = body
    for end, kind, name in DEFAULT_ACCOUNTS:
        start = s[:-len(end)]
        if s.endswith(end) and start:
            own = start == PROJECT_NUMBER if kind == "number" else start == PROJECT_ID
            if kind == "number" and start in (names or {}):
                start = names[start]
            if own or list(projects) == [start]:
                return T(name), True
            return T.value(s), False
    if s.endswith(SA_DOMAIN) and "@" in s[:-len(SA_DOMAIN)]:
        return s[:-len(SA_DOMAIN)], True
    return T.value(s), False


def federated(T, s: str):
    """Identité fédérée en clair : « toutes les identités du pool gh », « identités du pool ext dont repository =
    ex/app », « identités du pool p du groupe g », « identité alice du pool p » ; None pour une autre forme."""
    for kind in POOL_KINDS:
        i = s.find(kind)
        if i < 0 or not s.startswith(("principal://iam.googleapis.com/", "principalSet://iam.googleapis.com/")):
            continue
        pool, _, rest = s[i + len(kind):].partition("/")
        if not pool:
            return None
        if s.startswith("principalSet:"):
            if rest == "*":
                return T("toutes les identités du pool {pool}", pool=pool)
            what, _, value = rest.partition("/")
            if what.startswith("attribute.") and value:
                return T("identités du pool {pool} dont {attr} = {value}", pool=pool, attr=what[len("attribute."):],
                         value=value)
            if what == "group" and value:
                return T("identités du pool {pool} du groupe {group}", pool=pool, group=value)
        elif rest.startswith("subject/") and len(rest) > len("subject/"):
            return T("identité {subject} du pool {pool}", subject=rest[len("subject/"):], pool=pool)
        return None
    return None


def is_account(s: str) -> bool:
    """Ligne d'une cellule qui n'est qu'un compte (« user:… », « serviceAccount:… », adresse d'un compte de service) :
    écrite court dans le rapport Word."""
    head, sep, body = s.partition(":")
    if sep and (head in TYPE_HEADS or head in NAMED_HEADS or head in FEDERATED_HEADS):
        return bool(body) and " " not in body
    return " " not in s and "@" in s and s.endswith("gserviceaccount.com")


def word_label(T, it, b, names: dict) -> tuple:
    """Élément d'un bloc dans le rapport Word : nom court (short_name), attributs d'un compte omis (plain.word_attr).
    -> (texte, adresse raccourcie, attributs omis écrits dans le classeur annexe)"""
    name, extras = it
    base, short = short_name(T, name, item_projects(it, b), names)
    kept = [(k, v) for k, v in extras if plain.word_attr(b["id"], k)]
    parts = [T.value(plain.text(k, v)) if k in PLACE_KEYS else
             f"{T.column(ATTR_NAME.get(k, k))}{T(' : ')}{T.value(plain.text(k, v))}" for k, v in kept]
    dropped = [k for k, _ in extras if not plain.word_attr(b["id"], k) and plain.annex_col(b["id"], k)]
    return (f"{base} ({T(' ; ').join(parts)})" if parts else base), short, dropped


def word_cell(T, b, col, names: dict) -> tuple:
    """Lignes d'une cellule d'un bloc dans le rapport Word (cell) : éléments écrits court (word_label), compte en tête
    d'une ligne d'une valeur, seul ou suivi d'une parenthèse, écrit court (short_name). -> (lignes, adresse raccourcie,
    attributs omis écrits dans le classeur annexe)"""
    if col in (b["who"], b["what"]):
        out = [word_label(T, it, b, names) for it in b["whos" if col == b["who"] else "whats"]]
        return [x for x, _, _ in out], any(s for _, s, _ in out), [k for _, _, d in out for k in d]
    lines, short = [], False
    for x in plain.lines(b["id"], col, dict(b["cause"]).get(col, "")):
        head, sp, tail = x.partition(" ")
        if is_account(head) and (not tail or tail.startswith("(")):
            head, sh = short_name(T, head, b["projects"], names)
            x = head + sp + T.value(tail) if tail else head
            short = short or sh
        else:
            x = T.value(x)
        lines.append(x)
    return lines, short, []


def word_key(b) -> tuple:
    """Ligne d'un bloc telle que le rapport Word la montre (hors criticité, colonne de tri) : colonnes du rapport,
    projets, éléments et leurs attributs écrits, ligne de contexte ou non."""
    cid = b["id"]
    cause = tuple((k, v) for k, v in b["cause"] if k != CRIT_COL and not plain.technical(cid, k))
    items = tuple(tuple((n, tuple((k, v) for k, v in ex if plain.word_attr(cid, k))) for n, ex in b[side])
                  for side in ("whos", "whats"))
    return b["who"], b["what"], cause, tuple(b["projects"]), items, is_context(b)


def for_word(bs: list) -> list:
    """Lignes du rapport Word, une par bloc (de la plus grave à la moins grave) ; des blocs que le rapport écrirait à
    l'identique (ils ne diffèrent que par des colonnes ou des attributs du classeur annexe seulement) n'en font
    qu'une, à la place du premier, qui garde ses blocs (« members »)."""
    out, at = [], {}
    for b in bs:
        key = word_key(b)
        g = at.get(key)
        if g is None:
            g = at[key] = dict(b, members=[b])
            out.append(g)
            continue
        g["members"].append(b)
        g["rows"] += b["rows"]
        g["hot"] = g["hot"] or b["hot"]
    return out


def cell(T, b, col) -> list:
    """Lignes d'une cellule d'un bloc, traduites : éléments (un par ligne, avec leurs attributs hors ceux d'un compte),
    attribut d'un compte (attr_cell) ou valeur (une ligne par élément d'une liste, valeurs codées en clair :
    plain.lines)."""
    if col == b["who"]:
        return [label(T, it) for it in b["whos"]]
    if col == b["what"]:
        return [label(T, it) for it in b["whats"]]
    if col not in dict(b["cause"]) and any(k == col for _, ex in b["whos"] + b["whats"] for k, _ in ex):
        return attr_cell(T, b, col)
    return [T.value(x) for x in plain.lines(b["id"], col, dict(b["cause"]).get(col, ""))]


def annex_cols(b) -> list:
    """Colonnes d'un bloc dans le classeur annexe : celles de la preuve (sans la fonction d'un compte hors
    plain.KEPT_ATTRS), chaque attribut d'un compte (plain.ACCOUNT_ATTRS) juste après la colonne de ce compte."""
    out = []
    for k in b["cols"]:
        if not plain.annex_col(b["id"], k):
            continue
        out.append(k)
        side = "whos" if k == b["who"] else "whats" if k == b["what"] else None
        if side:
            for _, ex in b[side]:
                out += [a for a, _ in ex if a in plain.ACCOUNT_ATTRS and plain.annex_col(b["id"], a) and a not in out]
    return out


def attr_cell(T, b, k) -> list:
    """Lignes de la colonne d'un attribut d'un compte (annex_cols) : sa valeur, une seule fois si chaque compte de la
    cellule a la même ; sinon une ligne par compte qui l'a, « compte : valeur »."""
    items = next(its for its in (b["whos"], b["whats"]) if any(a == k for _, ex in its for a, _ in ex))
    vals = [(n, T.value(plain.text(k, dict(ex)[k]))) for n, ex in items if k in dict(ex)]
    if len(vals) == len(items) and len({v for _, v in vals}) == 1:
        return [vals[0][1]]
    return [f"{T.value(n)}{T(' : ')}{v}" for n, v in vals]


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
    """Faits d'un bloc : (projet, élément qui, endroit), chaque élément dans ses projets ; la portée « projet <p> » du
    projet p est « projet ». Repères PROJECT_ID / PROJECT_NUMBER remplacés par le projet (et son numéro tel qu'écrit
    dans les autres contrôles, sinon le repère)."""
    ws = [(norm(n), item_projects(it, b)) for it in b["whos"] for n in [it[0]]] or [("", b["projects"])]
    if b["whats"]:
        ts = [(norm(n), item_projects(it, b)) for it in b["whats"] for n in [it[0]]]
    else:
        ts = [(a, b["projects"]) for a in anchors(b)]
    out = set()
    for p in b["projects"]:
        for w, wps in ws:
            for a, aps in ts:
                if p in wps and p in aps:
                    a = a.replace(PROJECT_ID.lower(), p)
                    out.add((p, w.replace(PROJECT_ID.lower(), p), "projet" if a == norm(f"projet {p}") else a))
    return out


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


# droit et endroit d'une ligne : un même droit au même endroit pour le même compte, relevé par deux points de contrôle
# d'une vulnérabilité, n'est montré qu'une fois dans le rapport Word (repeat_of)
RIGHT_KEYS = ("rôle", "rôles", "droit")
# jugement du droit au regard de la fonction du compte (verdict d'un contrôle, écart de PE-006) : le même, ou aucun
JUDGE_KEYS = ("verdict", "écart")
# jugement d'une ligne comptée qui n'en a pas, dans un point de contrôle qui juge ses lignes (judged) : ni le compte ni
# sa cible n'ont de fonction à privilèges légitimes (ou le compte est une personne), aucune fonction ne justifie le
# droit
UNJUSTIFIED = "non justifié"
# ton d'un jugement (cellule colorée du rapport Word et du classeur annexe) : droit en trop, injustifié ou garde-fou
# absent (risque), à vérifier, attendu ; couleurs (fond, texte) de chacun et texte d'une ligne de contexte (non comptée)
TONES = {**dict.fromkeys(profiles.FAIL_GAPS + profiles.ACC_FAIL + (UNJUSTIFIED,), "risk"),
         **dict.fromkeys((profiles.GAP_DOMAIN, profiles.GAP_COND, profiles.GAP_UNKNOWN, profiles.ACC_CHECK), "check"),
         **dict.fromkeys((profiles.EXPECTED, profiles.PROBABLY_EXPECTED, profiles.NEUTRAL, profiles.ACC_EXPECTED),
                         "ok")}
TONE_COLORS = {"risk": ("FFCDD2", "B71C1C"), "check": ("FFE0B2", "8A4B00"), "ok": ("EEEEEE", "424242")}
CONTEXT_COLOR = "808080"
# puce d'un élément d'une liste écrite dans une cellule (deux éléments ou plus)
BULLET = "•"


def tone(b, col):
    """Ton du jugement d'un bloc dans une colonne (TONES), None hors jugement ou valeur sans ton."""
    return TONES.get(dict(b["cause"]).get(col, "")) if col in JUDGE_KEYS else None


def is_context(b) -> bool:
    """Ligne de contexte : listée sans être comptée (vln.with_criticality)."""
    return dict(b["cause"]).get(CRIT_COL) == NOT_COUNTED


def judged(bs: list) -> list:
    """Blocs d'un point de contrôle dont une ligne porte un jugement (première colonne de JUDGE_KEYS présente) :
    chaque ligne comptée sans jugement reçoit UNJUSTIFIED dans cette colonne, en dernier ; lignes de contexte et
    points de contrôle sans jugement inchangés."""
    key = next((k for k in JUDGE_KEYS if any(k in dict(b["cause"]) for b in bs)), None)
    if key is None:
        return bs
    for b in bs:
        cause = dict(b["cause"])
        if not is_context(b) and not any(cause.get(k) for k in JUDGE_KEYS):
            b["cause"] = [x for x in b["cause"] if x[0] != key] + [(key, UNJUSTIFIED)]
            if key not in b["cols"]:
                b["cols"] = b["cols"] + [key]
    return bs


def word_kind(b) -> str:
    """Nature d'une ligne pour le rapport Word : « risk » (écart avéré : jugement rouge, ou ligne comptée sans
    jugement), seule montrée dans ses tableaux ; « check » (jugement à vérifier) ou « context » (attendu, non
    sensible, ou ligne non comptée), classeur annexe seulement."""
    cause = dict(b["cause"])
    t = TONES.get(next((cause[k] for k in JUDGE_KEYS if k in cause), ""))
    if t == "check":
        return "check"
    return "context" if t == "ok" or is_context(b) else "risk"


def bulleted(lines: list) -> list:
    """Lignes d'une cellule du classeur annexe : une liste (deux lignes ou plus) a une puce par élément."""
    return [f"{BULLET} {x}" for x in lines] if len(lines) > 1 else list(lines)


def grants_of(b):
    """Droits précis d'un bloc : {(projet, titulaire, endroit, rôle, jugement)} (titulaire : élément qui, sinon quoi ;
    endroit : colonne « portée », « projet » pour le projet de la ligne ; chaque rôle de la colonne du droit ;
    jugement : verdict ou écart, "" sans), chaque élément dans ses projets ; None si le bloc n'a pas de droit,
    d'endroit ou de titulaire."""
    cause = dict(b["cause"])
    right = next((k for k in RIGHT_KEYS if k in cause), None)
    scope = cause.get("portée")
    items = b["whos"] or b["whats"]
    if right is None or not scope or not items or not cause[right].strip():
        return None
    judge = next((cause[k] for k in JUDGE_KEYS if k in cause), "")
    out = set()
    for it in items:
        for p in item_projects(it, b):
            who = norm(it[0].replace(PROJECT_ID, p))
            where = scope.replace(PROJECT_ID, p)
            where = "projet" if where in (f"projet {p}", "projet") else where
            for r in cause[right].split(", "):
                out.add((p, who, where, r.replace(PROJECT_ID, p), judge))
    return out


def repeat_of(b, seen: dict, order: list):
    """Point de contrôle précédent de la vulnérabilité qui montre déjà chaque droit précis du bloc (grants_of : même
    compte, même droit au même endroit, même jugement), avec une criticité au moins égale (seen : droits montrés,
    remember ; order : identifiants dans l'ordre du rapport) : le premier ; None sinon."""
    g = grants_of(b)
    if not g:
        return None
    crit = crit_value(b)
    ids = None
    for f in g:
        ok = {c for c, v in seen.get(f, []) if v >= crit and c != b["id"]}
        ids = ok if ids is None else ids & ok
        if not ids:
            return None
    return next(c for c in order if c in ids)


def remember(bs: list, seen: dict) -> None:
    """Droits précis des blocs montrés (seen : {droit: [(identifiant, criticité)]})."""
    for b in bs:
        for f in grants_of(b) or ():
            seen.setdefault(f, []).append((b["id"], crit_value(b)))


def crit_value(b) -> float:
    """Criticité d'un bloc (crit_of) : -1 pour une ligne non comptée ou un contrôle noté globalement."""
    return crit_of(dict(b["cause"]).get(CRIT_COL))
