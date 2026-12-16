"""Lecture client des tableaux de constats (rapport Word et classeur annexe) : ce que lit un client qui ne connaît pas
Google Cloud, sans rien perdre de la preuve.

- Listes : une colonne qui liste des éléments (rôles, comptes atteignables, voies d'accès, ports...) est écrite un
  élément par ligne, comme une valeur écrite sur plusieurs lignes par son point de contrôle (PE-001).
- Valeurs codées : une valeur de configuration de Google Cloud (sslMode ALLOW_UNENCRYPTED_AND_ENCRYPTED, ingress
  ALLOW_ALL...) est écrite en clair, la valeur exacte entre parenthèses ; un état ou une sévérité, en clair seulement.
- En-têtes : une colonne au nom technique (block-project-ssh-keys, sslMode...) est titrée en clair, le nom exact entre
  parenthèses.
- Colonnes techniques : la preuve exacte destinée à l'auditeur (rôles et permissions de PE-001, correspondance
  d'attributs d'une fédération d'identité, identifiants) et les colonnes secondaires (condition, type de rôle,
  priorité d'une règle...) sont dans le classeur annexe, pas dans le rapport Word, qui garde quatre ou cinq colonnes.
- Comptes : le rapport Word les écrit court (sans « serviceAccount: » ni domaine d'un compte de service, compte par
  défaut de Google nommé) et sans leurs attributs (fonction, privilège, rôles élevés) ; le classeur annexe, en entier.

Les données (findings.json, règles CVSS, regroupement des constats) gardent les valeurs exactes : seul l'affichage
change. Les textes en clair ont leur traduction anglaise dans i18n_en.
"""
from __future__ import annotations

from .i18n import split_outside

# colonnes de liste : colonne -> séparateur des éléments (hors parenthèses) ; (point de contrôle, colonne) pour une
# colonne dont le nom a un autre sens ailleurs
LISTS = {
    "SA privilégiés atteignables": ", ",
    "règles associées": ", ",
    "ports ouverts depuis Internet": " ; ",
    "droits attendus": ", ",
    "indices": " ; ",
    "voie d'accès": " | ",
    "exploitation": " | ",
    "rôles": ", ",
    "rôles projet": ", ",
    "rôles du SA": ", ",
    "rôles élevés": ", ",
    "autres rôles élevés": ", ",
    "types de rôle": ", ",
    "type de rôle": ", ",
    "principales CVE": " ; ",
    "ressources": ", ",
    "VM exposées": ", ",
    "services": ", ",
    "régions": ", ",
    "problèmes": ", ",
    "handlers non forcés": ", ",
    "mapping": ", ",
}
CHECK_LISTS = {
    ("IAM-015", "détail"): ", ",
    ("GKE-009", "détail"): ", ",
}

# valeurs codées : colonne -> {valeur exacte : texte affiché}
VALUES = {
    "état": {
        "RUNNING": "en marche",
        "TERMINATED": "arrêtée",
        "STOPPED": "arrêtée",
        "STOPPING": "en cours d'arrêt",
        "SUSPENDED": "suspendue",
        "SUSPENDING": "en cours de suspension",
        "PROVISIONING": "en démarrage",
        "STAGING": "en démarrage",
        "REPAIRING": "en réparation",
        "ACTIVE": "active",
        "INACTIVE": "inactive",
        "DELETED": "supprimée",
        "SCANNING_ACTIVE": "analyse activée",
        "SCANNING_DISABLED": "analyse désactivée",
    },
    "sévérité": {"CRITICAL": "critique", "HIGH": "élevée", "MEDIUM": "moyenne", "LOW": "faible"},
    "classe": {
        "THREAT": "menace",
        "VULNERABILITY": "vulnérabilité",
        "MISCONFIGURATION": "mauvaise configuration",
        "OBSERVATION": "observation",
        "SCC_ERROR": "erreur de Security Command Center",
        "POSTURE_VIOLATION": "écart à la posture de sécurité",
        "TOXIC_COMBINATION": "combinaison de risques",
    },
    "sslMode": {
        "ALLOW_UNENCRYPTED_AND_ENCRYPTED": "connexions non chiffrées acceptées (ALLOW_UNENCRYPTED_AND_ENCRYPTED)",
        "ENCRYPTED_ONLY": "connexions chiffrées uniquement (ENCRYPTED_ONLY)",
        "TRUSTED_CLIENT_CERTIFICATE_REQUIRED": "certificat client exigé (TRUSTED_CLIENT_CERTIFICATE_REQUIRED)",
    },
    "ingress": {
        "ALLOW_ALL": "tout Internet (ALLOW_ALL)",
        "ALLOW_INTERNAL_ONLY": "réseau interne uniquement (ALLOW_INTERNAL_ONLY)",
        "ALLOW_INTERNAL_AND_GCLB": "réseau interne et load balancer (ALLOW_INTERNAL_AND_GCLB)",
        "INGRESS_TRAFFIC_ALL": "tout Internet (INGRESS_TRAFFIC_ALL)",
        "INGRESS_TRAFFIC_INTERNAL_ONLY": "réseau interne uniquement (INGRESS_TRAFFIC_INTERNAL_ONLY)",
        "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER":
            "réseau interne et load balancer (INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER)",
    },
    "génération": {"GEN_1": "1re génération (GEN_1)", "GEN_2": "2e génération (GEN_2)"},
    "origine": {
        "USER_PROVIDED": "importée par un utilisateur (USER_PROVIDED)",
        "GOOGLE_PROVIDED": "générée par Google (GOOGLE_PROVIDED)",
    },
    "schéma": {
        "EXTERNAL": "externe, classique (EXTERNAL)",
        "EXTERNAL_MANAGED": "externe, géré (EXTERNAL_MANAGED)",
        "INTERNAL": "interne (INTERNAL)",
        "INTERNAL_MANAGED": "interne, géré (INTERNAL_MANAGED)",
        "INTERNAL_SELF_MANAGED": "interne, autogéré (INTERNAL_SELF_MANAGED)",
    },
    "action": {"ALLOW": "autoriser (ALLOW)", "DENY": "refuser (DENY)"},
    "sous-type": {
        "REMOVE_ROLE": "retirer le rôle (REMOVE_ROLE)",
        "REPLACE_ROLE": "remplacer le rôle (REPLACE_ROLE)",
        "REPLACE_ROLE_CUSTOMIZABLE": "remplacer par un rôle personnalisé (REPLACE_ROLE_CUSTOMIZABLE)",
    },
    "commentControl": {
        "COMMENTS_DISABLED": "aucune validation par commentaire (COMMENTS_DISABLED)",
        "COMMENTS_ENABLED": "validation par commentaire pour tous (COMMENTS_ENABLED)",
        "COMMENTS_ENABLED_FOR_EXTERNAL_CONTRIBUTORS_ONLY":
            "validation par commentaire des contributeurs externes seulement "
            "(COMMENTS_ENABLED_FOR_EXTERNAL_CONTRIBUTORS_ONLY)",
    },
    "type": {
        "HIERARCHY": "hiérarchique (HIERARCHY)",
        "NETWORK": "réseau (NETWORK)",
        "INTERNAL": "interne (INTERNAL)",
        "EXTERNAL": "externe (EXTERNAL)",
    },
    "planification": {"DAILY": "quotidienne", "WEEKLY": "hebdomadaire", "MONTHLY": "mensuelle"},
    "publicAccessPrevention (bucket)": {
        "enforced": "imposée (enforced)",
        "inherited": "héritée (inherited)",
        "unspecified": "non définie (unspecified)",
    },
    "posture": {"DISABLED": "désactivée (DISABLED)", "BASIC": "standard (BASIC)",
                "ENTERPRISE": "avancée (ENTERPRISE)"},
    "vulnérabilités": {
        "VULNERABILITY_DISABLED": "analyse désactivée (VULNERABILITY_DISABLED)",
        "VULNERABILITY_BASIC": "analyse standard (VULNERABILITY_BASIC)",
        "VULNERABILITY_ENTERPRISE": "analyse avancée (VULNERABILITY_ENTERPRISE)",
        "VULNERABILITY_MODE_UNSPECIFIED": "non définie (VULNERABILITY_MODE_UNSPECIFIED)",
    },
}

# en-têtes en clair des colonnes au nom technique (français ; anglais : i18n_en.COLUMNS)
HEADERS = {
    "block-project-ssh-keys": "clés SSH du projet bloquées (block-project-ssh-keys)",
    "enable-oslogin": "OS Login (enable-oslogin)",
    "enable-oslogin-2fa": "OS Login avec validation en deux étapes (enable-oslogin-2fa)",
    "serial-port-enable": "port série activé (serial-port-enable)",
    "deletionProtection": "protection contre la suppression (deletionProtection)",
    "disques autoDelete": "disques supprimés avec la VM (autoDelete)",
    "publicAccessPrevention (bucket)": "prévention de l'accès public (publicAccessPrevention du bucket)",
    "public access prevention": "prévention de l'accès public (public access prevention)",
    "sslMode": "chiffrement des connexions (sslMode)",
    "commentControl": "validation par commentaire (commentControl)",
    "ingress": "trafic entrant accepté (ingress)",
    "mapping": "correspondance des attributs (mapping)",
    "uid": "identifiant (uid)",
    "access id": "identifiant d'accès (access id)",
    "schéma": "type de load balancer (schéma)",
    "actAs": "droit d'utiliser le compte (actAs)",
    "scopes": "accès aux API (scopes)",
    "politique mdp": "politique de mot de passe",
    "auth IAM": "authentification IAM",
}

# colonnes du classeur annexe seulement : (point de contrôle, colonne). La preuve exacte destinée à l'auditeur (rôles et
# permissions de PE-001, correspondance d'attributs, identifiants) et les colonnes secondaires d'un point de contrôle
# (condition, type de rôle, priorité d'une règle, URL...) ; le tableau du rapport Word garde les colonnes essentielles :
# qui, quoi, comment, où, le jugement (au plus WORD_COLS)
TECHNICAL = {
    ("PE-001", "rôles"),
    ("PE-001", "permissions"),
    ("PE-001", "attendu pour sa fonction"),
    ("PE-001", "accordé par"),
    ("PE-002", "rôle"),
    ("PE-002", "exploitation"),
    ("PE-002", "privilège du SA"),
    ("PE-003", "fonction du compte"),
    ("PE-005", "actAs"),
    ("PE-005", "portée du jeton"),
    ("PE-005", "ressources"),
    ("PE-005", "privilège du SA"),
    ("PE-006", "motif"),
    ("PE-007", "exploitation"),
    ("IAM-002", "type de rôle"),
    ("IAM-004", "clé"),
    ("IAM-004", "expire"),
    ("IAM-004", "désactivée"),
    ("IAM-004", "origine"),
    ("IAM-006", "condition"),
    ("IAM-006", "type de rôle"),
    ("IAM-007", "condition"),
    ("IAM-009", "condition"),
    ("IAM-011", "mapping"),
    ("IAM-011", "émetteur"),
    ("IAM-014", "niveau"),
    ("IAM-014", "types de rôle"),
    ("CB-002", "déclenchement"),
    ("CB-002", "fonction du compte"),
    ("CB-002", "désactivé"),
    ("GCS-001", "public access prevention"),
    ("GCS-001", "site web"),
    ("NET-003", "réseau"),
    ("NET-003", "cibles"),
    ("NET-003", "priorité"),
    ("NET-003", "journalisation"),
    ("NET-004", "réseau"),
    ("NET-004", "cibles"),
    ("NET-004", "priorité"),
    ("NET-004", "journalisation"),
    ("NET-005", "réseau"),
    ("NET-005", "cibles"),
    ("NET-005", "priorité"),
    ("NET-005", "journalisation"),
    ("NET-005", "services"),
    ("NET-006", "réseau"),
    ("NET-006", "cibles"),
    ("NET-006", "priorité"),
    ("NET-006", "journalisation"),
    ("NET-013", "type"),
    ("NET-013", "priorité"),
    ("SQL-002", "nom"),
    ("SQL-005", "moteur"),
    ("SQL-005", "réf"),
    ("SQL-006", "moteur"),
    ("SQL-006", "réf"),
    ("SQL-007", "moteur"),
    ("SQL-007", "réf"),
    ("SRV-001", "génération"),
    ("SRV-001", "URL"),
    ("SRV-002", "URL"),
    ("AR-004", "principales CVE"),
    ("CE-020", "principales CVE"),
    ("CE-025", "créé"),
    ("GOV-006", "classe"),
    ("KEY-001", "uid"),
    ("KEY-002", "uid"),
    ("KEY-003", "uid"),
    ("LOG-002", "désactivé"),
}

# attributs d'un compte (fonction, privilège, rôles élevés, projet d'origine) : chacun dans sa colonne du classeur
# annexe, juste après celle du compte ; omis du rapport Word, sauf (point de contrôle, attribut) qui fait l'objet du
# point de contrôle (fonction d'un compte jugé par PE-006 sur sa fonction). La fonction d'un compte (FUNCTION_ATTRS)
# n'est écrite que là.
ACCOUNT_ATTRS = ("fonction du compte", "fonction du compte cible", "privilège du SA", "rôles élevés",
                 "autres rôles élevés", "projet d'origine")
KEPT_ATTRS = {("PE-006", "fonction du compte")}
FUNCTION_ATTRS = ("fonction du compte", "fonction du compte cible")


def text(col: str, v: str) -> str:
    """Valeur d'une cellule écrite en clair (valeur codée connue), sinon telle quelle."""
    return VALUES.get(col, {}).get(v, v)


def separator(cid: str, col: str):
    """Séparateur des éléments d'une colonne de liste, None sinon."""
    return CHECK_LISTS.get((cid, col)) or LISTS.get(col)


def lines(cid: str, col: str, v: str) -> list[str]:
    """Lignes d'une cellule : chaque ligne de la valeur, chaque élément d'une colonne de liste sur sa propre ligne
    (séparateur hors parenthèses), valeurs codées en clair."""
    sep = separator(cid, col)
    out = []
    for line in v.split("\n"):
        parts = split_outside(line, sep) if sep else [line]
        out += [text(col, p) for p in parts]
    return out


def header(col: str) -> str:
    return HEADERS.get(col, col)


def technical(cid: str, col: str) -> bool:
    """Colonne du classeur annexe seulement (TECHNICAL)."""
    return (cid, col) in TECHNICAL


def word_attr(cid: str, k: str) -> bool:
    """Attribut d'un élément écrit à côté de lui dans le rapport Word (ACCOUNT_ATTRS, KEPT_ATTRS)."""
    return k not in ACCOUNT_ATTRS or (cid, k) in KEPT_ATTRS


def annex_col(cid: str, k: str) -> bool:
    """Colonne ou attribut écrit dans le classeur annexe : tous, sauf la fonction d'un compte hors KEPT_ATTRS."""
    return k not in FUNCTION_ATTRS or (cid, k) in KEPT_ATTRS
