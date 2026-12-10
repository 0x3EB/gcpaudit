"""Détection hors ligne de secrets en clair (métadonnées VM, startup-scripts,
variables d'environnement de fonctions / Cloud Run / templates). Aucune validation
en ligne des secrets trouvés."""
from __future__ import annotations

import re

VALUE_PATTERNS = [
    ("Clé privée PEM", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----")),
    ("Clé JSON de compte de service GCP", re.compile(r'"type"\s*:\s*"service_account"')),
    ("Clé d'API Google", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("Jeton OAuth Google (ya29)", re.compile(r"\bya29\.[0-9A-Za-z_\-]{20,}")),
    ("Clé d'accès AWS", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("Jeton GitHub", re.compile(r"\b(?:ghp|gho|ghs|ghu|github_pat)_[0-9A-Za-z_]{30,}")),
    ("Jeton GitLab", re.compile(r"\bglpat-[0-9A-Za-z_\-]{20,}")),
    ("Jeton Slack", re.compile(r"\bxox[abposr]-[0-9A-Za-z\-]{10,}")),
    ("Clé Stripe", re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{20,}")),
    ("Clé SendGrid", re.compile(r"\bSG\.[0-9A-Za-z_\-]{22}\.[0-9A-Za-z_\-]{43}\b")),
    ("JWT", re.compile(r"\beyJ[0-9A-Za-z_\-]{10,}\.eyJ[0-9A-Za-z_\-]{10,}\.[0-9A-Za-z_\-]{10,}")),
    ("Chaîne de connexion avec mot de passe",
     re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqps?|mssql|sqlserver|ftp|https?)://"
                r"[^\s:/@'\"]+:([^\s@'\"$]{3,})@")),
    ("Mot de passe en ligne de commande",
     re.compile(r"(?:sshpass\s+(?-i:-p)\s*|mysql\b[^\n]*\s(?-i:-p)|--password[= ]|PGPASSWORD=|"
                r"ConvertTo-SecureString\s+(?:-String\s+)?|-AsPlainText\s+-Force\s+-String\s+|"
                r"net\s+user\s+\S+\s+)(['\"]?)([^\s'\"$\-][^\s'\"$]{3,})\1", re.I)),
]

ASSIGN_RE = re.compile(
    r"(?i)\b([A-Z0-9_.\-]*(?:PASS(?:WORD|WD)?|PWD|SECRET|TOKEN|API[_\-]?KEY|ACCESS[_\-]?KEY|PRIVATE[_\-]?KEY|"
    r"CLIENT[_\-]?SECRET|CREDENTIALS?|AUTH)[A-Z0-9_.\-]*)\s*[:=]\s*(['\"]?)([^\s'\"]{6,})\2")

# Parcours linéaire équivalent à ASSIGN_RE.finditer (qui reste la définition de référence, cf. tests). ASSIGN_RE est
# quadratique sur une longue suite de caractères de nom coupée de nombreux « - » ou « . » (valeur base64url : 6 s pour
# 64 Ko, 1 min 30 pour 256 Ko) : il retente chaque frontière de mot de la suite et la reparcourt jusqu'au bout.
# Or, dans une suite maximale [a, b) de caractères de nom : (1) le nom capturé finit toujours en b (ni « : », ni « = »,
# ni espace ne sont des caractères de nom) ; (2) « un mot-clé figure dans [p, b) » ne peut que cesser d'être vrai quand
# p avance ; (3) la suite « := valeur » ne dépend que de b. Seule la première frontière de mot de la suite (après la
# position courante) peut donc commencer une correspondance : un essai par suite, coût linéaire, mêmes résultats.
_NAME_RUN = re.compile(r"(?i)[A-Z0-9_.\-]+")
_WORD_BOUNDARY = re.compile(r"(?i)\b")
_KEYWORD = re.compile(r"(?i)PASS(?:WORD|WD)?|PWD|SECRET|TOKEN|API[_\-]?KEY|ACCESS[_\-]?KEY|PRIVATE[_\-]?KEY|"
                      r"CLIENT[_\-]?SECRET|CREDENTIALS?|AUTH")
_ASSIGN_TAIL = re.compile(r"(?i)\s*[:=]\s*(['\"]?)([^\s'\"]{6,})\1")


def assignments(text: str):
    """(nom, valeur) de chaque affectation, dans l'ordre et avec les mêmes bornes que ASSIGN_RE.finditer(text)."""
    pos = 0
    for run in _NAME_RUN.finditer(text):
        a, b = run.span()
        if b <= pos:
            continue
        w = _WORD_BOUNDARY.search(text, max(a, pos), b)
        if w is None or w.start() >= b:
            continue
        p = w.start()
        if not _KEYWORD.search(text, p, b):
            continue
        t = _ASSIGN_TAIL.match(text, b)
        if t is None:
            continue
        yield text[p:b], t.group(2)
        pos = t.end()


NAME_RE = re.compile(r"(?i)(pass(word|wd)?|pwd|secret|token|api[_\-]?key|apikey|private[_\-]?key|credential|"
                     r"access[_\-]?key|client[_\-]?secret|conn(ection)?[_\-]?str|dsn|auth)")

# Nom qui désigne le secret lui-même : un mot-clé y finit un mot (PASSIVE, TOKENIZER, AUTHOR ne sont pas des secrets)…
NAME_KEYWORD = re.compile(r"(?i)(?:pass(?:word|wd|phrase)?|pwd|secret|token|api[_\-]?key|apikey|private[_\-]?key|"
                          r"credentials?|access[_\-]?key|client[_\-]?secret|conn(?:ection)?[_\-]?str(?:ing)?|dsn|auth)"
                          r"s?(?:[^a-z]|\Z)")
# … et aucun qualificatif ne le suit : …_DOMAIN, …_ID, …_ALGO, …_URL, …_NAME désignent autre chose que le secret
NAME_QUALIFIER = re.compile(r"(?i)(?:^|[_.\-])(?:domain|ids?|algo(?:rithm)?|provider|issuer|url|uri|endpoint|"
                            r"host|name|user(?:name)?|version|type|mode|method|scheme|scopes?|audience|path|file|dir|"
                            r"region|project|enabled|disabled|ttl|timeout|expiry|length)\Z")


def designates_secret(name: str) -> bool:
    """Le nom désigne le secret lui-même (DB_PASSWORD, PGPASSWORD, API_KEY), pas un attribut du secret ni autre chose
    (FIREBASE_AUTH_DOMAIN, OAUTH_CLIENT_ID, PASSWORD_HASH_ALGO, FTP_PASSIVE_MODE)."""
    return bool(NAME_KEYWORD.search(name)) and not NAME_QUALIFIER.search(name)

# valeurs qui ne sont pas des secrets (références, booléens, placeholders)
BENIGN = re.compile(r"^(true|false|yes|no|none|null|changeme|\*+|x+|<.*>|\$\{?.*|\$\(.*|%.*%|projects/.+/secrets/.+|"
                    r"sm://.*|secret(s)?manager.*|https?://[^@]*|/[\w/.\-]+|\d{1,6}|[\w.\-]+\.(txt|json|pem|key))$",
                    re.I)


def _benign(v: str) -> bool:
    return bool(BENIGN.match(v.strip())) or len(set(v)) < 4


# valeurs qu'un nom de secret peut porter sans être le secret :
# - un domaine d'une extension courante (…firebaseapp.com, identifiant client OAuth …apps.googleusercontent.com) ;
#   « p4ss.word » reste un mot de passe possible ;
# - sous un nom en …SECRET, le nom d'un secret Secret Manager : des mots en minuscules dont l'un dit ce que le secret
#   contient (DB_PASSWORD_SECRET=db-password, --secret=github-token), c'est-à-dire la pratique recommandée ;
#   « s3cr3t-value-xyz » reste un secret possible.
DOMAIN = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+(?:"
                    r"com|net|org|io|app|dev|cloud|google|internal|local|fr|eu|de|be|ch|lu|uk|nl|es|it|co|ai|me|info|biz)")
SECRET_REF = re.compile(r"[a-z][a-z0-9]*(?:[_-][a-z][a-z0-9]*)+")
SECRET_REF_WORD = re.compile(r"(?:^|[_-])(?:password|passwd|pwd|pass|token|key|secret|credential|cred|apikey)s?"
                             r"(?:[_-]|\Z)")
ENDS_SECRET = re.compile(r"(?i)secrets?\Z")
# sous un nom en …HEADER, le nom de l'en-tête (API_KEY_HEADER=x-api-key) ; « Bearer … » en est la valeur : un secret
ENDS_HEADER = re.compile(r"(?i)(?:^|[_.\-])headers?\Z")
HEADER_NAME = re.compile(r"(?i)[a-z]+(?:-[a-z]+)*")


def _named_benign(name: str, v: str) -> bool:
    """Valeur qui ne peut pas être le secret que le nom désigne (références, domaines, URL sans identifiants…). La
    parenthèse, le point-virgule ou la virgule finale d'une substitution de commande ($(… --secret=db-password)) sont
    ignorés."""
    if _benign(v):
        return True
    s = v.strip().rstrip(");,")
    return (bool(DOMAIN.fullmatch(s))
            or (bool(ENDS_SECRET.search(name)) and bool(SECRET_REF.fullmatch(s)) and bool(SECRET_REF_WORD.search(s)))
            or (bool(ENDS_HEADER.search(name)) and bool(HEADER_NAME.fullmatch(s))))


def scan_text(text: str) -> list[tuple[str, str]]:
    """[(type, valeur)] trouvés dans un texte libre (script, valeur de métadonnée)."""
    if not text:
        return []
    out, seen = [], set()
    for kind, rx in VALUE_PATTERNS:
        for m in rx.finditer(text):
            val = m.group(m.lastindex) if m.lastindex else m.group(0)
            if kind.startswith("Mot de passe") and _benign(val):
                continue
            if (kind, val) not in seen:
                seen.add((kind, val))
                out.append((kind, val))
    for name, val in assignments(text):
        if not designates_secret(name) or _named_benign(name, val) or any(val in v for _, v in out):
            continue
        k = f"Affectation {name}"
        if (k, val) not in seen:
            seen.add((k, val))
            out.append((k, val))
    return out


def scan_kv(name: str, value) -> list[tuple[str, str]]:
    """Variable d'environnement / métadonnée nom=valeur."""
    value = "" if value is None else str(value)
    hits = scan_text(value)
    if (not hits and NAME_RE.search(name or "") and designates_secret(name or "") and len(value) >= 6
            and not _named_benign(name or "", value)):
        hits.append((f"Variable au nom sensible « {name} »", value))
    return hits
