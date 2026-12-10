"""Langue du rapport Word (--lang).

Le français est la langue de référence : les textes sont écrits en français dans le code, et les catalogues des
autres langues (i18n_en.py) sont indexés par le texte français (modèle str.format, paramètres nommés pour les textes
du rapport, positionnels pour les constats des contrôles). Sans traduction, le texte français est conservé et noté
dans Tr.missing (vérifié par les tests).
"""
from __future__ import annotations

import datetime as dt
import re

LANGS = ("fr", "en")
MONTHS = {"fr": ("janvier", "février", "mars", "avril", "mai", "juin", "juillet", "août", "septembre", "octobre",
                 "novembre", "décembre"),
          "en": ("January", "February", "March", "April", "May", "June", "July", "August", "September", "October",
                 "November", "December")}


def _catalog(lang):
    if lang == "en":
        from . import i18n_en
        return i18n_en
    return None


def split_outside(v: str, sep: str) -> list[str]:
    """Fragments de v séparés par sep, hors parenthèses : « a (b, c), d » -> [« a (b, c) », « d »]."""
    out, depth, start, i = [], 0, 0, 0
    while i < len(v):
        ch = v[i]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(depth - 1, 0)
        elif depth == 0 and v.startswith(sep, i):
            out.append(v[start:i])
            i += len(sep)
            start = i
            continue
        i += 1
    out.append(v[start:])
    return out


# verbe accordé avec le nom marqué qui le précède immédiatement (français) : pluriel -> singulier
VERBS_FR = ((" peuvent ", " peut "), (" sont ", " est "), (" ont ", " a "))
# marque de pluriel d'un constat produit par un contrôle (« 3 clé(s) active(s) », « 4 principal(aux) »)
NUMBER_WORDS = (("deux", "trois", "quatre", "cinq", "six", "sept", "huit", "neuf"),
                ("two", "three", "four", "five", "six", "seven", "eight", "nine"))
ELIDE = "aàâeéèêëiîïoôuùûyh"
PLURAL_MARK = re.compile(r"(\w)\((s|es|x|aux|ies)\)")
ASCII_DIGITS = "0123456789"


def _wordish(c: str) -> bool:
    """Caractère qui colle un nombre à un identifiant (« europe-west1 », « v1.2 », « a/3 »)."""
    return c.isalnum() or c in "_./-"


def last_count(s: str, start: int, end: int):
    """Dernier nombre isolé de s[start:end] (entier, ou fraction « 2/5 » dont compte le numérateur), None sans
    nombre : ni précédé ni suivi d'une lettre, d'un chiffre, de « _ », « . », « / » ou « - »."""
    n, i = None, start
    while i < end:
        if s[i] not in ASCII_DIGITS or (i > 0 and _wordish(s[i - 1])):
            i += 1
            continue
        j = i
        while j < end and s[j] in ASCII_DIGITS:
            j += 1
        k = j
        if k + 1 < end and s[k] == "/" and s[k + 1] in ASCII_DIGITS:
            k += 1
            while k < end and s[k] in ASCII_DIGITS:
                k += 1
        if k == end or not _wordish(s[k]):
            n = int(s[i:j])
        i = max(k, i + 1)
    return n


def agree(s: str, fr: bool = True) -> str:
    """Accorde les marques de pluriel d'un constat sur le nombre qui les précède dans le même fragment (« ; ») :
    « 1 clé(s) active(s) » -> « 1 clé active », « 4 principal(aux) » -> « 4 principaux », « 3 identity(ies) » ->
    « 3 identities », « 1 principal(aux) peuvent » -> « 1 principal peut » (VERBS_FR) ; singulier pour 0 et 1 en français, pour 1 en anglais. Une marque sans nombre
    devant elle est gardée."""
    out, last = [], 0
    for m in PLURAL_MARK.finditer(s):
        n = last_count(s, s.rfind(";", 0, m.start()) + 1, m.start())
        if n is None:
            continue
        one = n <= 1 if fr else n == 1
        mark = m.group(2)
        out.append(s[last:m.start(1) + 1])
        if mark == "aux":
            if not one:
                out[-1] = (out[-1][:-2] if out[-1].endswith("al") else out[-1]) + "aux"
        elif mark == "ies":
            if not one:
                out[-1] = (out[-1][:-1] if out[-1].endswith("y") else out[-1]) + "ies"
        elif not one:
            out.append(mark)
        last = m.end()
        if one and fr:
            for many, single in VERBS_FR:
                if s.startswith(many, last):
                    out.append(single)
                    last += len(many)
                    break
    out.append(s[last:])
    return "".join(out)


def _template_re(t: str):
    """Modèle de constat (« {0}/{1} cluster(s) sans CMEK ») -> expression régulière (groupes paresseux)."""
    s = t.replace("{{", "\0").replace("}}", "\1")
    out = []
    for p in re.split(r"(\{\d+\})", s):
        if re.fullmatch(r"\{\d+\}", p):
            out.append("(.*?)")
        else:
            out.append(re.escape(p.replace("\0", "{").replace("\1", "}")))
    return re.compile("".join(out), re.S)


class Tr:
    def __init__(self, lang: str = "fr"):
        if lang not in LANGS:
            raise ValueError(f"langue non prise en charge : {lang} (parmi {', '.join(LANGS)})")
        self.lang = lang
        self.cat = _catalog(lang)
        self.missing: set[str] = set()
        self._obs = None
        self._affixes = None

    @property
    def fr(self) -> bool:
        return self.cat is None

    # -- textes du rapport
    def __call__(self, s: str, **kw) -> str:
        if self.cat is not None:
            t = self.cat.REPORT.get(s)
            if t is None:
                self.missing.add(s)
            else:
                s = t
        return s.format(**kw) if kw else s

    def plural(self, n, one, many) -> str:
        if self.fr:
            return f"{n} {one if n <= 1 else many}"
        return f"{n} {self(one) if n == 1 else self(many)}"

    def join(self, items) -> str:
        """« a, b et c » / « a, b and c »."""
        items = list(items)
        if len(items) <= 1:
            return items[0] if items else ""
        return ", ".join(items[:-1]) + self(" et ") + items[-1]

    def date(self, d) -> str:
        if isinstance(d, str):
            try:
                d = dt.date.fromisoformat(d[:10])
            except ValueError:
                return d
        if self.fr:
            return f"{'1er' if d.day == 1 else d.day} {MONTHS['fr'][d.month - 1]} {d.year}"
        return f"{d.day} {MONTHS[self.lang][d.month - 1]} {d.year}"

    # -- thèmes, contrôles, domaines
    def theme(self, t) -> dict:
        """Textes d'un thème : title, strong [(ids, titre)], where, risk, rec, rec_text, gaps {id: libellé}."""
        if self.fr:
            return {"title": t.title, "strong": list(t.strong), "where": t.where, "risk": t.risk, "rec": t.rec,
                    "rec_text": t.rec_text, "gaps": dict(t.gaps)}
        x = self.cat.THEMES[t.id]
        return {"title": x["title"], "strong": [(ids, x["strong"][i]) for i, (ids, _) in enumerate(t.strong)],
                "where": x["where"], "risk": x["risk"], "rec": x["rec"], "rec_text": x["rec_text"],
                "gaps": {c: x["gaps"][c] for c, _ in t.gaps}}

    def theme_title(self, t, failed) -> str:
        x, failed = self.theme(t), set(failed)
        for ids, title in x["strong"]:
            if failed & set(ids):
                return title
        return x["title"]

    def gap_labels(self, t, failed) -> list[str]:
        gaps, failed = self.theme(t)["gaps"], set(failed)
        return [gaps[c] for c, _ in t.gaps if c in failed]

    def level(self, level) -> str:
        """Niveau de sécurité global (« Faible » : Weak, alors que le risque « Faible » est Low)."""
        return level if self.fr else self.cat.LEVELS.get(level, level)

    def strength(self, phrase) -> str:
        return phrase if self.fr else self.cat.STRENGTHS.get(phrase, phrase)

    def section(self, sid, name) -> str:
        return name if self.fr else self.cat.SECTIONS.get(sid, name)

    def check(self, cid, field, fr_text) -> str:
        """Titre, justification ou remédiation d'un contrôle."""
        if self.fr or cid not in self.cat.CHECKS:
            return fr_text
        return self.cat.CHECKS[cid][("title", "rationale", "remediation").index(field)]

    def message(self, t) -> str:
        """Message d'un thème (themes.MESSAGES) : première phrase de sa vulnérabilité, en gras."""
        from .themes import MESSAGES
        return MESSAGES[t.id] if self.fr else self.cat.MESSAGES[t.id]

    def normal(self, t, failed) -> list:
        """Fonctionnement normal d'un thème (themes.NORMALS) : texte de base, puis la phrase de chaque groupe de
        contrôles dont l'un est en écart (un paragraphe chacun)."""
        from .themes import NORMALS
        base, by = NORMALS[t.id]
        texts = [base] + [x for _, x in by] if self.fr else [self.cat.NORMALS[t.id][0]] + self.cat.NORMALS[t.id][1]
        failed = set(failed)
        return [texts[0]] + [texts[i + 1] for i, (ids, _) in enumerate(by) if failed & set(ids)]

    def prose(self, cid):
        """(écart, situation attendue, mesure) d'un point de contrôle rédigés en phrases (themes.PROSE) ; None pour
        un contrôle hors thème."""
        from .themes import PROSE
        return PROSE.get(cid) if self.fr else self.cat.PROSE.get(cid)

    def number(self, n) -> str:
        """Nombre de deux à neuf en lettres (« trois autres écarts »), sinon en chiffres."""
        words = NUMBER_WORDS[0 if self.fr else 1]
        return words[n - 2] if 2 <= n <= 9 else str(n)

    def de(self, lead, x) -> str:
        """« … de » suivi d'une proposition infinitive : élidé en « d' » devant une voyelle ou un h (français)."""
        first = x.lstrip("*")[:1].lower()
        if self.fr and lead.endswith(" de ") and first and first in ELIDE:
            return lead[:-3] + "d'" + x
        return lead + x

    def infinitives(self, xs, prep) -> str:
        """Propositions infinitives coordonnées, la préposition (« de », « à ») répétée devant chacune sauf la première
        en français : « supprimer a, de réduire b et d'appliquer c » ; en anglais, sans préposition."""
        if not self.fr:
            return self.join(xs)
        return self.join(xs[:1] + [self.de(" de ", x)[1:] if prep == "de" else prep + " " + x for x in xs[1:]])

    def pass_title(self, cid, fr_text) -> str:
        """Titre d'un contrôle conforme formulé positivement (themes.PASS_TITLES)."""
        return fr_text if self.fr else self.cat.PASS_TITLES.get(cid, fr_text)

    def observed(self, s) -> str:
        """Constat d'un contrôle (texte produit par le moteur) : modèle entier, sinon fragments séparés par « ; » ;
        marques de pluriel accordées (agree)."""
        if self.fr or not s:
            return agree(s) if s else s
        if self._obs is None:
            self._obs = [(_template_re(fr), en, " ; " in fr) for fr, en in self.cat.OBSERVED]
        # constat composé (« a ; b ») : un modèle qui commence par {0} ne doit pas absorber les autres fragments
        whole = self._observed1(s, composite=" ; " in s)
        if whole is None:
            whole = "; ".join(self._observed1(p) or p for p in s.split(" ; "))
        return self.typo(agree(whole, fr=False))

    def _observed1(self, s, composite=False):
        for rx, en, semi in self._obs:
            if composite and not semi:
                continue
            m = rx.fullmatch(s)
            if m:
                return en.format(*(self.cat.VALUES.get(g, g) for g in m.groups()))
        return None

    def cvss_factor(self, s) -> str:
        """Facteur du score CVSS environnemental (« métriques : raison ») mis en forme pour le rapport : « raison
        (métriques) ». La raison est traduite si elle vient de l'outil (règle de contexte, projet hors production) ;
        une justification de l'auditeur est gardée telle quelle."""
        metrics, sep, why = s.partition(" : ")
        if not sep:
            return self.typo(s)
        if not self.fr:
            en = self.cat.CVSS_FACTORS.get(why)
            if en is None:
                for fr_t, en_t in self.cat.CVSS_FACTOR_TEMPLATES:
                    m = _template_re(fr_t).fullmatch(why)
                    if m:
                        en = en_t.format(*(self.cat.VALUES.get(g, g) for g in m.groups()))
                        break
            why = en if en is not None else why
        return self.typo(f"{why} ({metrics})")

    def typo(self, s) -> str:
        """Typographie anglaise des valeurs restées en français (« : », « ; », guillemets)."""
        if self.fr:
            return s
        return s.replace(" : ", ": ").replace(" ; ", "; ").replace("« ", "“").replace(" »", "”")

    def column(self, k) -> str:
        """En-tête d'une colonne : en clair pour une colonne au nom technique (plain.HEADERS ; anglais :
        COLUMNS)."""
        if self.fr:
            from .plain import header
            return header(k)
        return self.cat.COLUMNS.get(k, k)

    SEPS = ((" | ", " | "), (" ; ", "; "), (", ", ", "), (" → ", " → "))

    def value(self, v: str) -> str:
        """Valeur de cellule : correspondance exacte, sinon fragment par fragment (« | », « ; », « , », « → »)."""
        if self.fr:
            return v
        return self.typo(self._value(v, 0))

    def _value(self, v, level):
        """Une ligne à la fois (liste d'éléments un par ligne) ; séparateurs hors parenthèses d'abord : « x → libellé
        (a, b) » garde le libellé entier, traduit tel quel ; sinon, à défaut, n'importe où (« CVE-1 (9.8, réseau) »)."""
        if v in self.cat.VALUES:
            return self.cat.VALUES[v]
        if "\n" in v:
            return "\n".join(self._value(x, level) for x in v.split("\n"))
        for i in range(level, len(self.SEPS)):
            sep, en = self.SEPS[i]
            parts = split_outside(v, sep)
            if len(parts) > 1:
                return en.join(self._value(p, i + 1) for p in parts)
        for i in range(level, len(self.SEPS)):
            sep, en = self.SEPS[i]
            if sep in v:
                return en.join(self._value(p, i + 1) for p in v.split(sep))
        return self._affix(v)

    def _affix(self, v):
        """Préfixe (« état … », clé finissant par une espace) ou suffixe (« … (groupe) », clé commençant par une
        espace) connu, le plus long d'abord."""
        if self._affixes is None:
            keys = sorted(self.cat.VALUES, key=lambda k: (-len(k), k))
            self._affixes = ([k for k in keys if k.endswith(" ") and k.strip()],
                             [k for k in keys if k.startswith(" ") and k.strip()])
        for k in self._affixes[0]:
            if v.startswith(k) and len(v) > len(k):
                return self.cat.VALUES[k] + v[len(k):]
        for k in self._affixes[1]:
            if v.endswith(k) and len(v) > len(k):
                return v[:-len(k)] + self.cat.VALUES[k]
        return v
