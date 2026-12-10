"""Permissions IAM permettant une élévation de privilèges dans GCP.

Sources : recherches Rhino Security Labs (GCP IAM privilege escalation), documentation
Google « service account impersonation » et retours d'audits. Une permission listée ici,
détenue au niveau projet, permet d'obtenir les droits d'un autre principal (en général
un compte de service plus privilégié) ou de modifier la politique IAM.
"""
import re

DANGEROUS = {
    "resourcemanager.projects.setIamPolicy": "Modifier la politique IAM du projet (s'octroyer roles/owner)",
    "resourcemanager.folders.setIamPolicy": "Modifier la politique IAM d'un dossier",
    "resourcemanager.organizations.setIamPolicy": "Modifier la politique IAM de l'organisation",
    "iam.serviceAccounts.setIamPolicy": "S'octroyer TokenCreator / ServiceAccountUser sur n'importe quel SA",
    "iam.serviceAccounts.getAccessToken": "Générer un jeton OAuth au nom de n'importe quel SA du projet",
    "iam.serviceAccounts.getOpenIdToken": "Générer un jeton OIDC au nom d'un SA (services protégés par IAP/Run)",
    "iam.serviceAccounts.signBlob": "Signer un JWT au nom d'un SA -> jeton d'accès",
    "iam.serviceAccounts.signJwt": "Signer un JWT au nom d'un SA -> jeton d'accès",
    "iam.serviceAccounts.implicitDelegation": "Chaîne de délégation vers d'autres SA",
    "iam.serviceAccountKeys.create": "Créer une clé JSON persistante pour un SA",
    "iam.roles.update": "Ajouter des permissions à un rôle personnalisé déjà attribué",
    "iam.roles.create": "Créer un rôle personnalisé (combiné à setIamPolicy)",
    "orgpolicy.policy.set": "Désactiver des contraintes d'organisation (clés SA, domaines, IP publiques...)",
    "compute.projects.setCommonInstanceMetadata": "Injecter une clé SSH/startup-script projet -> toutes les VM et leurs SA",
    "compute.instances.setMetadata": "Injecter une clé SSH/startup-script sur une VM -> jeton du SA de la VM",
    "compute.instances.osAdminLogin": "Connexion root OS Login sur les VM -> jeton du SA de la VM",
    "storage.hmacKeys.create": "Créer une clé HMAC Cloud Storage pour un SA",
    "secretmanager.versions.access": "Lire la valeur de tous les secrets du projet",
    "deploymentmanager.deployments.create": "Déployer des ressources avec le SA Google APIs (Editor)",
    "cloudbuild.builds.create": "Lancer un build avec le SA Cloud Build (souvent très privilégié)",
    "container.clusters.getCredentials": "Obtenir un kubeconfig des clusters GKE",
    "apikeys.keys.create": "Créer des clés d'API",
}

# combinaisons iam.serviceAccounts.actAs + permission de création -> exécuter du code avec un SA
ACTAS_COMBOS = {
    "compute.instances.create": "Créer une VM rattachée à un SA privilégié",
    "cloudfunctions.functions.create": "Déployer une fonction avec un SA privilégié",
    "cloudfunctions.functions.update": "Mettre à jour une fonction avec un SA privilégié",
    "run.services.create": "Déployer un service Cloud Run avec un SA privilégié",
    "run.jobs.create": "Créer un job Cloud Run avec un SA privilégié",
    "composer.environments.create": "Créer un environnement Composer avec un SA privilégié",
    "dataproc.clusters.create": "Créer un cluster Dataproc avec un SA privilégié",
    "dataflow.jobs.create": "Lancer un job Dataflow avec un SA privilégié",
    "notebooks.instances.create": "Créer un notebook Vertex AI avec un SA privilégié",
    "aiplatform.customJobs.create": "Lancer un custom job Vertex AI avec un SA privilégié",
    # déployer une révision ou rattacher un SA exige actAs sur ce SA, même sans le changer
    "run.services.update": "Remplacer l'image d'un service Cloud Run -> jeton de son SA",
    "cloudscheduler.jobs.create": "Planifier un appel HTTP authentifié avec un SA privilégié",
    "run.jobs.update": "Remplacer l'image ou le SA d'un job Cloud Run -> jeton de son SA",
    "compute.instances.setServiceAccount": "Rattacher un SA privilégié à une VM existante",
    "cloudbuild.builds.create": "Lancer un build avec un SA choisi (--service-account)",
    "appengine.versions.create": "Déployer une version App Engine avec un SA privilégié",
    "workflows.workflows.create": "Créer un workflow exécuté avec un SA privilégié",
}

# rôles d'impersonation sur un SA (politique IAM du SA lui-même)
IMPERSONATION_ROLES = {
    "roles/iam.serviceAccountTokenCreator": "génération de jetons (impersonation directe)",
    "roles/iam.serviceAccountOpenIdTokenCreator": "génération de jetons OIDC (services protégés par IAM / IAP)",
    "roles/iam.serviceAccountUser": "actAs (rattacher le SA à une ressource)",
    "roles/iam.serviceAccountKeyAdmin": "création de clés",
    "roles/iam.workloadIdentityUser": "impersonation via Workload Identity",
    "roles/iam.serviceAccountAdmin": "modification de la politique IAM du SA",
    "roles/owner": "tous droits",
    "roles/editor": "actAs / clés",
}


# permissions d'impersonation, pour reconnaître un rôle personnalisé posé sur la politique IAM d'un SA
IMPERSONATION_PERMS = (
    "iam.serviceAccounts.getAccessToken", "iam.serviceAccounts.signBlob", "iam.serviceAccounts.signJwt",
    "iam.serviceAccounts.getOpenIdToken", "iam.serviceAccounts.implicitDelegation", "iam.serviceAccounts.actAs",
    "iam.serviceAccountKeys.create", "iam.serviceAccounts.setIamPolicy",
)


ACTAS = "iam.serviceAccounts.actAs"


def techniques(perms: set) -> list[tuple[str, str]]:
    """[(permission(s), technique)] à partir d'un ensemble de permissions effectives."""
    out = [(p, DANGEROUS[p]) for p in sorted(perms) if p in DANGEROUS]
    if ACTAS in perms:
        for p, t in ACTAS_COMBOS.items():
            if p in perms:
                out.append((f"{ACTAS} + {p}", t))
    return out


# Ce que permettent les techniques, en clair pour le client (colonnes « constat » et « attendu pour sa fonction » de
# PE-001), de la plus grave à la moins grave : (clé, permissions, phrase, libellé court). Une technique relève de la
# capacité qui contient sa permission ; les combinaisons « iam.serviceAccounts.actAs + création » relèvent de « code ».
POLICY_PERMS = ("resourcemanager.projects.setIamPolicy", "resourcemanager.folders.setIamPolicy",
                "resourcemanager.organizations.setIamPolicy")
VM_PERMS = ("compute.projects.setCommonInstanceMetadata", "compute.instances.setMetadata",
            "compute.instances.osAdminLogin")
ROLE_PERMS = ("iam.roles.create", "iam.roles.update")
GUARD_PERMS = ("orgpolicy.policy.set",)
# garde-fous : lever une politique d'organisation ne donne ni rôle, ni identité, ni donnée ; seule, cette capacité
# n'est pas une élévation (PE-001 ne la retient qu'à côté d'autres techniques, qu'elle peut débloquer)
GUARD_CAP = "garde-fous"
GKE_PERMS = ("container.clusters.getCredentials",)
APIKEY_PERMS = ("apikeys.keys.create",)
SECRET_PERMS = ("secretmanager.versions.access",)
TOKEN_PERMS = ("iam.serviceAccounts.setIamPolicy", "iam.serviceAccounts.getAccessToken",
               "iam.serviceAccounts.signBlob", "iam.serviceAccounts.signJwt", "iam.serviceAccounts.implicitDelegation",
               "iam.serviceAccountKeys.create")
# clé HMAC d'un compte de service : accès à Cloud Storage (API XML) avec ses droits, rien d'autre
HMAC_PERMS = ("storage.hmacKeys.create",)
# jeton d'identité (OIDC) d'un compte de service : appel des services qui lui font confiance, aucun accès aux API Google
OIDC_PERMS = ("iam.serviceAccounts.getOpenIdToken",)
BUILD_PERM = "cloudbuild.builds.create"
DM_PERM = "deploymentmanager.deployments.create"
CODE_PERMS = (BUILD_PERM, DM_PERM)
SA_PERMS = TOKEN_PERMS + HMAC_PERMS + OIDC_PERMS + CODE_PERMS
CAPABILITIES = (
    ("politique", POLICY_PERMS,
     "Peut modifier les droits d'accès et s'attribuer n'importe quel rôle, propriétaire compris",
     "modifier les droits d'accès"),
    ("vm", VM_PERMS,
     "Peut prendre la main sur les VM (clé SSH, script de démarrage, connexion OS Login administrateur) et utiliser "
     "leurs comptes de service", "prendre la main sur les VM"),
    ("roles", ROLE_PERMS,
     "Peut créer des rôles personnalisés ou ajouter des permissions à des rôles déjà attribués",
     "modifier des rôles personnalisés"),
    (GUARD_CAP, GUARD_PERMS,
     "Peut désactiver des garde-fous de l'organisation (politiques d'organisation : clés de comptes de service, "
     "domaines autorisés, IP publiques…)", "désactiver des garde-fous"),
    ("gke", GKE_PERMS, "Peut obtenir les identifiants de connexion des clusters GKE", "se connecter aux clusters GKE"),
    ("cles", APIKEY_PERMS, "Peut créer des clés d'API", "créer des clés d'API"),
    ("secrets", SECRET_PERMS, "Peut lire la valeur des secrets (Secret Manager)", "lire les secrets"),
    ("hmac", HMAC_PERMS,
     "Peut créer des clés HMAC pour les comptes de service et accéder à Cloud Storage avec leurs droits",
     "accéder à Cloud Storage avec les droits de comptes de service"),
    ("comptes", TOKEN_PERMS,
     "Peut obtenir les droits d'autres comptes de service (jeton, clé, ou en s'accordant le droit de les utiliser)",
     "obtenir les droits d'autres comptes de service"),
    ("code", CODE_PERMS, "Peut exécuter du code avec l'identité d'un compte de service",
     "exécuter du code avec l'identité d'un compte de service"),
    ("oidc", OIDC_PERMS,
     "Peut obtenir des jetons d'identité (OIDC) de comptes de service pour appeler les services qui leur font "
     "confiance (Cloud Run, Cloud Functions, IAP), sans accès aux API Google",
     "appeler des services au nom de comptes de service"),
)
CAP_ORDER = tuple(k for k, _, _, _ in CAPABILITIES)
CAP_TEXT = {k: t for k, _, t, _ in CAPABILITIES}
CAP_SHORT = {k: s for k, _, _, s in CAPABILITIES}
# service d'une technique « code » (préfixe de sa permission de création) -> produit cité dans la phrase
PRODUCTS = {"cloudbuild": "Cloud Build", "deploymentmanager": "Deployment Manager", "compute": "Compute Engine",
            "cloudfunctions": "Cloud Functions", "run": "Cloud Run", "appengine": "App Engine",
            "composer": "Cloud Composer", "dataproc": "Dataproc", "dataflow": "Dataflow",
            "notebooks": "Vertex AI Workbench", "aiplatform": "Vertex AI", "cloudscheduler": "Cloud Scheduler",
            "workflows": "Workflows"}
# état d'une capacité dans la colonne « constat » (phrase suivie de la mention)
CONFIRM = " (à confirmer)"
CONDITIONAL = " (sous condition IAM)"
# capacité attendue pour une fonction déduite avec une confiance moyenne (colonne « attendu pour sa fonction »)
LIKELY = " (fonction à confirmer)"

# Condition IAM qui limite les rôles qu'un principal peut accorder (documentation Google « Set limits on granting
# roles ») : api.getAttribute('iam.googleapis.com/modifiedGrantsByRole', []).hasOnly([rôles]), seule clause de
# l'expression. Une requête qui ne modifie pas de politique IAM la passe (valeur par défaut : liste vide) : les autres
# permissions du rôle sont accordées sans condition ; une modification de politique n'accorde que les rôles listés.
_WS = "[ \\t\\r\\n]*"  # espaces ASCII (même ensemble en Go)
LIMIT_RX = re.compile(_WS + r"\(?" + _WS + r"api\.getAttribute\(" + _WS +
                      r"['\"]iam\.googleapis\.com/modifiedGrantsByRole['\"]" + _WS + "," + _WS + r"\[" + _WS + r"\]" +
                      _WS + r"\)" + _WS + r"\.hasOnly\(" + _WS + r"\[([^\]]*)\]" + _WS + r"\)" + _WS + r"\)?" + _WS)
LIMIT_SPACE = " \t\r\n"
# capacité « politique » d'un droit limité par une telle condition : phrase (rôles d'élévation parmi les rôles
# permis ; rôles permis dont la définition n'est pas lue), suivie de la mention et des rôles
LIMITED_ESC = "Peut s'attribuer des rôles d'élévation permis par une condition IAM"
LIMITED_UNKNOWN = "Peut s'attribuer les seuls rôles permis par une condition IAM (définitions non lues)"


def grant_limit(expr):
    """Rôles qu'une condition IAM permet d'accorder (LIMIT_RX), triés ; None pour toute autre condition."""
    m = LIMIT_RX.fullmatch(expr) if isinstance(expr, str) else None
    if m is None:
        return None
    inner = m.group(1).strip(LIMIT_SPACE)
    if not inner:
        return []
    items = inner.split(",")
    if len(items) > 1 and not items[-1].strip(LIMIT_SPACE):
        items = items[:-1]  # virgule finale
    out = set()
    for it in items:
        s = it.strip(LIMIT_SPACE)
        if len(s) < 2 or s[0] not in "'\"" or s[-1] != s[0] or "'" in s[1:-1] or '"' in s[1:-1]:
            return None
        out.add(s[1:-1])
    return sorted(out)


def limited_text(esc: bool, roles, mention: str = "") -> str:
    """Phrase de la capacité « politique » d'un droit limité par une condition IAM : rôles d'élévation permis (esc),
    sinon rôles permis dont la définition n'est pas lue ; mention, puis rôles."""
    return f"{LIMITED_ESC if esc else LIMITED_UNKNOWN}{mention} : {', '.join(roles)}"


def capability(t: str) -> str:
    """Capacité d'une technique (permission, ou « iam.serviceAccounts.actAs + création »)."""
    if t.startswith(ACTAS + " + "):
        return "code"
    for k, perms, _, _ in CAPABILITIES:
        if t in perms:
            return k
    raise KeyError(t)


def products(techs) -> list[str]:
    """Produits par lesquels des techniques « code » exécutent du code (ordre de PRODUCTS, puis services inconnus)."""
    svc = {t.split(" + ")[-1].split(".")[0] for t in techs}
    return [p for s, p in PRODUCTS.items() if s in svc] + sorted(s for s in svc if s not in PRODUCTS)


def capability_text(key: str, techs, mention: str = "") -> str:
    """Phrase d'une capacité pour des techniques, suivie d'une mention (CONFIRM, CONDITIONAL) : « Peut … (à
    confirmer) » ; « code » : produits après la mention, « Peut exécuter … (à confirmer) : Cloud Build, Cloud Run »."""
    if key == "code":
        return f"{CAP_TEXT[key]}{mention} : {', '.join(products(techs))}"
    return CAP_TEXT[key] + mention


# Pire cas de PE-001 : ce que permettent d'atteindre les techniques retenues, la capacité la plus grave
#   politique IAM            modification d'une politique IAM : administration complète
#   VM                       clé SSH / script de démarrage / connexion root (avec actAs sur leur compte de service) :
#                            contrôle des VM et jeton de leur SA
#   rôles personnalisés      ajout de permissions à des rôles attribués : tout droit
#   compte de service        droits d'un compte de service privilégié, ou dont les privilèges ne sont pas lus (jeton,
#                            clé, signature, rattachement à une ressource, build Cloud Build, déploiement Deployment
#                            Manager)
#   clusters GKE, secrets    contrôle des charges de travail des clusters ; lecture des secrets
#   données Cloud Storage    clés HMAC de comptes de service : objets accessibles à ces comptes
#   clés d'API               impact limité
#   comptes de service sans rôle élevé
#   services (jeton OIDC)    appel des services qui font confiance à un compte de service, sans accès aux API Google
# Les garde-fous de l'organisation ne fixent jamais le pire cas : seuls, ils ne sont pas une élévation (PE-001 ne retient
# pas la ligne) ; à côté d'autres techniques, ils peuvent les débloquer sans rien donner de plus.
REACH_POLICY = "politique IAM (administration complète)"
REACH_VM = "VM (root, jeton de leur compte de service)"
REACH_ROLES = "rôles personnalisés (ajout de permissions)"
REACH_GUARD = "garde-fous de l'organisation"
REACH_GKE = "clusters GKE"
REACH_APIKEYS = "clés d'API"
REACH_SECRETS = "secrets du projet"
REACH_HMAC = "données Cloud Storage (clés HMAC de comptes de service)"
REACH_OIDC = "services appelés au nom de comptes de service (jeton OIDC)"
REACH_SA_PRIV = "compte de service privilégié"
REACH_SA_LOW = "comptes de service sans rôle élevé"
REACH_SA_UNKNOWN = "comptes de service (privilèges non lus)"
REACH_LIMITED = "rôles permis par une condition IAM"
REACH_OF = {"politique": REACH_POLICY, "vm": REACH_VM, "roles": REACH_ROLES, GUARD_CAP: REACH_GUARD,
            "gke": REACH_GKE, "cles": REACH_APIKEYS, "secrets": REACH_SECRETS, "hmac": REACH_HMAC,
            "oidc": REACH_OIDC}


FULL_REACH = ("politique", "vm", "roles")
LIMITED_REACH = ("gke", "secrets", "hmac", "cles")
SA_REACH = ("comptes", "code")


def reach(techs, privileged_sas) -> str:
    """Ce que permettent d'atteindre des techniques [(permission(s), libellé)] : la capacité la plus grave (contrôle
    complet, compte de service privilégié ou aux privilèges non lus, puis clusters GKE, secrets, données Cloud Storage,
    clés d'API, comptes de service sans rôle élevé, services appelés par jeton OIDC ; garde-fous seulement seuls) ;
    comptes de service selon privileged_sas (comptes de service privilégiés que les techniques atteignent ; [] : aucun ;
    None : inconnu)."""
    keys = {capability(p) for p, _ in techs}
    for k in FULL_REACH:
        if k in keys:
            return REACH_OF[k]
    sa = REACH_SA_UNKNOWN if privileged_sas is None else REACH_SA_PRIV if privileged_sas else REACH_SA_LOW
    if keys & set(SA_REACH) and sa != REACH_SA_LOW:
        return sa
    for k in LIMITED_REACH:
        if k in keys:
            return REACH_OF[k]
    if "oidc" in keys and not keys & set(SA_REACH):
        return REACH_OIDC
    return REACH_GUARD if keys == {GUARD_CAP} else sa
