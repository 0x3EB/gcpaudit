"""Fonction des comptes de service et droits attendus : moteur de classification.

Un compte Terraform, un pipeline CI/CD ou un outil d'inventaire a besoin de droits élevés : un droit n'est une
vulnérabilité que s'il dépasse la fonction du compte, et le vrai risque d'un compte légitimement puissant est qu'on
l'obtienne en dehors de son pipeline. Le moteur répond à trois questions.

1. Qui est ce compte ? Indices concordants :
   * usage (le plus fiable) : déclencheur Cloud Build qui s'exécute avec lui (et ce qu'il exécute : Terraform...),
     identité fédérée ou Workload Identity GKE autorisée à l'usurper (et le dépôt ou l'espace de noms), services
     Cloud Run qu'il a créés ou modifiés (creator, lastModifier), charges de travail qui s'exécutent avec lui (compte
     d'exécution), compte de pipeline qui l'usurpe ;
   * forme : niveau et nature de ses droits (IAM, garde-fous ou structure à l'organisation : fondation ; IAM du
     projet : Terraform de projet ; déploiement : CI/CD ; lecture seule à l'organisation : outil), projet d'origine
     (amorçage, CI/CD) ;
   * nom, qui confirme sans jamais décider seul : mots du nom, du nom affiché et de la description du compte.
   Confiance élevée : un indice d'usage confirmé par la forme, le nom ou le projet d'origine (compte d'exécution :
   charge de travail) ; moyenne : usage seul, ou forme et nom concordants sans usage ; faible : nom ou forme seuls
   (compte « à qualifier », non évalué). Une déclaration de la fiche de mission (identity_profiles) l'emporte.
2. Que doit-il pouvoir faire ? Chaque rôle est classé d'après ses permissions (catégories), chaque profil autorise
   des catégories à des niveaux (organisation, dossier, projet, ressource) ; un domaine lu dans le nom d'un compte
   Terraform (iam, network, security...) restreint les services attendus en dehors des projets et dossiers de ce
   domaine, calibré sur les rôles prédéfinis de Google et ses fondations de référence (création de projets, état
   Terraform du projet d'origine, administrateur du VPC partagé : attendus) ; un droit sur un autre projet est jugé au
   regard du domaine dans ce projet-là. Un compte Terraform que seul le nom d'une entité (pays, filiale, tenant)
   distingue d'autres comptes de son projet est le compte de cette entité : ses droits vont sur son dossier, et à
   l'organisation seulement sous condition sur le tag de ce dossier.
3. Qu'est-ce qui est une vulnérabilité ? Les droits au-delà de la fonction (PE-006) et les accès au compte en dehors
   de son pipeline (PE-007). Les droits et accès attendus des comptes à privilèges légitimes classés avec une
   confiance élevée (ou déclarés) sortent des autres contrôles ; ceux d'une confiance moyenne y restent sans être
   comptés (« probablement attendus ») ; IAM-020 liste la classification. Toujours signalés : rôles de base (Owner,
   Editor) hors compte d'urgence, clés, humains capables d'obtenir le compte, pool fédéré entier, déclencheur sur
   toute branche ou pull request sans approbation, compte de déploiement attaché à une charge de travail.
"""
from __future__ import annotations

import re

from . import sareach
from .cvss_map import NONPROD_TOKENS, PROD_TOKENS, classify_env, detect_env, env_value
from .model import IAM_ADMIN_ROLES, PRIMITIVE, condition_expired, is_admin_role, last

ALL = ("organisation", "dossier", "projet", "ressource")
FOLD = ("dossier", "projet", "ressource")
PROJ = ("projet", "ressource")
RES = ("ressource",)
HIGH_LEVELS = ("organisation", "dossier")

# --------------------------------------------------------------------------- catégories de droits
CATEGORIES = {
    "base": "rôle de base Owner ou Editor",
    "iam": "administration des accès IAM",
    "comptes": "usage d'autres comptes de service",
    "garde-fous": "modification des garde-fous de sécurité",
    "structure": "modification de la structure de l'organisation",
    "donnees": "lecture de données",
    "deploiement": "exécution de code : déploiement et contrôle des charges de travail",
    "administration": "administration d'un service",
}
CAT_ORDER = tuple(CATEGORIES)
# permissions sensibles par catégorie (une permission appartient à la première catégorie qui la cite) ; une autre
# permission de suppression ou de partage (delete, setIamPolicy) relève de l'administration d'un service
CAT_PERMS = {
    "iam": ("resourcemanager.projects.setIamPolicy", "resourcemanager.folders.setIamPolicy",
            "resourcemanager.organizations.setIamPolicy", "iam.roles.create", "iam.roles.update", "iam.roles.delete",
            "iam.roles.undelete", "iam.workloadIdentityPools.create", "iam.workloadIdentityPools.update",
            "iam.workloadIdentityPoolProviders.create", "iam.workloadIdentityPoolProviders.update",
            "privilegedaccessmanager.entitlements.create", "privilegedaccessmanager.entitlements.update"),
    "comptes": sareach.TOKEN + (sareach.SETPOL, sareach.KEY, sareach.ACTAS, sareach.DELEG, "storage.hmacKeys.create",
                                "apikeys.keys.create"),
    "garde-fous": ("orgpolicy.policy.set", "orgpolicy.policies.create", "orgpolicy.policies.update",
                   "orgpolicy.policies.delete", "orgpolicy.customConstraints.create",
                   "orgpolicy.customConstraints.update", "orgpolicy.customConstraints.delete",
                   "accesscontextmanager.policies.update", "accesscontextmanager.policies.delete",
                   "accesscontextmanager.servicePerimeters.create", "accesscontextmanager.servicePerimeters.update",
                   "accesscontextmanager.servicePerimeters.delete", "accesscontextmanager.servicePerimeters.replaceAll",
                   "accesscontextmanager.servicePerimeters.commit", "accesscontextmanager.accessLevels.update",
                   "accesscontextmanager.accessLevels.delete", "accesscontextmanager.accessLevels.replaceAll",
                   "logging.sinks.update", "logging.sinks.delete", "logging.buckets.update", "logging.buckets.delete",
                   "logging.settings.update", "logging.exclusions.create", "logging.exclusions.update",
                   "iam.denypolicies.create", "iam.denypolicies.update", "iam.denypolicies.delete",
                   "securitycenter.muteconfigs.create", "securitycenter.muteconfigs.update",
                   "securitycenter.findings.setMute", "serviceusage.services.disable"),
    "structure": ("resourcemanager.projects.create", "resourcemanager.projects.delete",
                  "resourcemanager.projects.move", "resourcemanager.projects.undelete",
                  "resourcemanager.folders.create", "resourcemanager.folders.delete", "resourcemanager.folders.move",
                  "resourcemanager.folders.undelete", "billing.resourceAssociations.create",
                  "billing.accounts.update"),
    "donnees": ("secretmanager.versions.access", "cloudkms.cryptoKeyVersions.useToDecrypt", "bigquery.tables.getData",
                "bigquery.tables.export", "spanner.databases.read", "spanner.databases.select",
                "datastore.entities.get", "bigtable.tables.readRows", "pubsub.subscriptions.consume",
                "logging.privateLogEntries.list", "storage.objects.get", "cloudsql.instances.export"),
    "deploiement": tuple(sorted((set(sareach.DEPLOY) | {p for t in sareach.TECHS.values() for alt in t[1] for p in alt}
                                 | {"container.clusters.getCredentials",
                                    "artifactregistry.repositories.uploadArtifacts",
                                    "compute.instances.setServiceAccount"})
                                - {"storage.objects.create", "storage.objects.delete"})),
}
ADMIN_VERBS = ("delete", "setIamPolicy")
PERM_CAT = {}
for _k in CAT_ORDER:
    for _p in CAT_PERMS.get(_k, ()):
        PERM_CAT.setdefault(_p, _k)

# --------------------------------------------------------------------------- profils
# allow : catégories autorisées et leurs niveaux ; cibles : comptes de service qu'il peut utiliser (toutes ; deployees :
# comptes d'exécution des charges de travail qu'il déploie ; declarees : act_as de la fiche ; aucune) ; privileged :
# fonction à privilèges légitimes (ses droits attendus sortent des autres contrôles) ; env : un compte d'un projet
# hors production n'a pas de droits sur un projet de production. Terraform d'entité : compte d'une entité ou d'un
# tenant, droits sur son dossier ; à l'organisation, seulement sous condition sur le tag de ce dossier (Cloud
# Foundation Fabric FAST, usine à tenants : « tenants cannot operate at the organization level » ;
# terraform-example-foundation : seul le compte de l'étape org a roles/orgpolicy.policyAdmin à l'organisation).
PROFILES = {
    "iac-fondation": {"label": "Terraform de fondation",
                      "allow": {"iam": ALL, "comptes": ALL, "garde-fous": ALL, "structure": ALL, "donnees": ALL,
                                "deploiement": ALL, "administration": ALL},
                      "cibles": "toutes", "privileged": True, "env": True},
    "iac-entite": {"label": "Terraform d'entité",
                   "allow": {"iam": FOLD, "comptes": FOLD, "garde-fous": FOLD, "structure": FOLD, "donnees": FOLD,
                             "deploiement": FOLD, "administration": FOLD},
                   "cibles": "toutes", "privileged": True, "env": True},
    "iac-projet": {"label": "Terraform de projet",
                   "allow": {"iam": PROJ, "comptes": PROJ, "donnees": PROJ, "deploiement": PROJ,
                             "administration": PROJ},
                   "cibles": "toutes", "privileged": True, "env": True},
    "cicd-app": {"label": "pipeline de déploiement applicatif",
                 "allow": {"comptes": RES, "donnees": RES, "deploiement": PROJ, "administration": PROJ},
                 "cibles": "deployees", "privileged": True, "env": True},
    "inventaire-securite": {"label": "outil de lecture (inventaire, sécurité, supervision)", "allow": {},
                            "cibles": "aucune", "privileged": True, "env": False},
    "break-glass": {"label": "compte d'urgence", "allow": {k: ALL for k in CAT_ORDER}, "cibles": "toutes",
                    "privileged": True, "env": False},
    "runtime": {"label": "compte d'exécution", "allow": {"donnees": PROJ, "administration": PROJ},
                "cibles": "declarees", "privileged": False, "env": True},
    "personnalise": {"label": "profil personnalisé (rôles déclarés)", "allow": {}, "cibles": "declarees",
                     "privileged": True, "env": False},
}
# comptes Terraform de l'organisation : leur projet d'origine, le projet d'amorçage, sert tous les environnements ;
# seul leur nom dit l'environnement auquel ils sont destinés (sa-dev-org-terraform)
ENV_BY_NAME = ("iac-fondation", "iac-entite")
DECL_KEYS = ("profile", "why", "roles", "projects", "act_as", "access")
CONF_DECL, CONF_HIGH, CONF_MED, CONF_LOW = "déclarée", "élevée", "moyenne", "faible"
CONF_LABEL = {CONF_DECL: "déclarée (fiche de mission)", CONF_HIGH: "élevée", CONF_MED: "moyenne",
              CONF_LOW: "faible (à qualifier)"}
HIGH, MEDIUM = "high", "medium"

# --------------------------------------------------------------------------- indices de nom
IAC_WORDS = ("terraform", "tf", "tfe", "tfc", "iac", "terragrunt", "tofu", "opentofu", "pulumi", "crossplane", "cnrm",
             "kcc", "configconnector", "atlantis", "spacelift", "provisioner", "infra", "infrastructure", "bootstrap",
             "seed", "foundation", "foundations", "fondation", "landingzone", "lz")
CICD_WORDS = ("ci", "cd", "cicd", "deploy", "deployer", "deployment", "build", "builder", "cloudbuild", "pipeline",
              "pipelines", "github", "gh", "gha", "gitlab", "jenkins", "argo", "argocd", "flux", "fluxcd", "spinnaker",
              "tekton", "circleci", "azdo", "bitbucket", "release", "clouddeploy", "skaffold", "harness", "octopus",
              "codefresh", "buildkite", "drone", "concourse", "teamcity", "bamboo", "runner", "ansible", "automation",
              "devops")
RUNTIME_WORDS = ("runtime", "run", "cloudrun", "app", "apps", "api", "svc", "worker", "backend", "frontend", "front",
                 "web", "ui", "job", "jobs", "cron", "func", "function", "functions", "batch", "consumer", "producer",
                 "gke", "node", "nodes", "workload", "compute", "vm", "invoker", "scheduler")
TOOL_WORDS = ("scanner", "scan", "inventory", "inventaire", "asset", "assets", "cspm", "cnapp", "audit", "auditor",
              "security", "secops", "soc", "siem", "scc", "wiz", "prisma", "orca", "lacework", "sysdig", "tenable",
              "qualys", "crowdstrike", "splunk", "datadog", "dynatrace", "newrelic", "grafana", "elastic",
              "chronicle", "readonly", "reader", "viewer", "monitoring", "observability", "finops", "steampipe",
              "prowler", "forseti", "scoutsuite")
URGENT_WORDS = ("breakglass", "break", "glass", "emergency", "urgence", "firefighter")
FOUNDATION_WORDS = ("org", "organization", "organisation", "root", "seed", "bootstrap", "foundation", "foundations",
                    "fondation", "landing", "landingzone", "lz")
SEED_WORDS = ("seed", "bootstrap", "cicd", "ci", "cd", "iac", "terraform", "tf", "automation", "deploy", "pipeline",
              "pipelines", "devops", "build", "builds", "infra", "management", "mgmt", "tooling", "admin")
HINTS = {"iac": IAC_WORDS, "cicd": CICD_WORDS, "runtime": RUNTIME_WORDS, "outil": TOOL_WORDS,
         "urgence": URGENT_WORDS}
# domaines d'un compte Terraform spécialisé (mot du nom) : mots, catégories et services attendus, permissions attendues
# en plus (exacte, préfixe finissant par « . », suffixe commençant par « * »). Calibrés sur les rôles prédéfinis de
# Google de chaque domaine (leurs permissions sensibles y entrent toutes, hors lecture de données des rôles de clés et
# de secrets) et sur les comptes d'étape des fondations de référence de Google (terraform-example-foundation, Cloud
# Foundation Fabric FAST). « hub » n'est pas un mot du réseau (Analytics Hub, API hub, data hub).
DOMAINS = {
    "iam": (("iam", "identity", "identities", "idp", "rbac"), ("iam", "comptes", "garde-fous", "administration"),
            ("iam", "iamcredentials", "privilegedaccessmanager", "orgpolicy", "resourcemanager", "cloudidentity",
             "essentialcontacts", "accesscontextmanager"),
            ("*.setIamPolicy", "logging.privateLogEntries.list")),
    "network": (("network", "networks", "networking", "net", "nw", "vpc", "svpc", "dns", "firewall", "fw",
                 "interconnect", "connectivity", "spoke", "xpn", "sharedvpc", "vpn"), ("garde-fous", "administration"),
                ("compute", "dns", "networkconnectivity", "networksecurity", "networkservices", "networkmanagement",
                 "vpcaccess", "servicenetworking", "servicedirectory", "ids", "accesscontextmanager",
                 "certificatemanager", "orgpolicy"), ()),
    "security": (("security", "sec", "secops", "scc", "kms", "guardrails", "compliance"),
                 ("iam", "garde-fous", "administration"),
                 ("securitycenter", "securitycentermanagement", "securityposture", "cloudkms", "orgpolicy",
                  "accesscontextmanager", "iam", "logging", "binaryauthorization", "containeranalysis", "privateca",
                  "websecurityscanner", "cloudsecurityscanner", "cloudsecuritycompliance", "assuredoss", "dspm",
                  "modelarmor", "cloudasset", "dlp", "secretmanager"),
                 ("compute.firewallPolicies.", "compute.regionFirewallPolicies.", "compute.firewalls.",
                  "compute.securityPolicies.", "compute.regionSecurityPolicies.", "compute.sslCertificates.",
                  "compute.regionSslCertificates.", "compute.sslPolicies.", "compute.regionSslPolicies.",
                  "compute.packetMirrorings.", "compute.globalOperations.", "compute.regionOperations.",
                  "logging.privateLogEntries.list")),
    "logging": (("log", "logs", "logging", "monitoring", "observability", "obs"), ("garde-fous", "administration"),
                ("logging", "monitoring", "cloudtrace", "errorreporting", "observability", "bigquery", "storage",
                 "pubsub", "cloudprofiler"), ("logging.privateLogEntries.list",)),
    "billing": (("billing", "finops", "budget", "budgets"), ("structure", "administration"),
                ("billing", "billingbudgets", "resourcemanager", "consumerprocurement"),
                ("logging.privateLogEntries.list", "serviceusage.services.disable")),
    "projects": (("factory", "pf", "vending", "projectfactory"), ("structure", "iam", "comptes", "administration"),
                 ("resourcemanager", "billing", "serviceusage", "iam", "compute", "essentialcontacts"),
                 ("serviceusage.services.disable",)),
}
# droits de tout compte Terraform, quel que soit son domaine (comptes d'étape des fondations de référence de Google) :
# création des projets qu'il gère, rattachement à la facturation, liaison des tags
IAC_COMMON = ("resourcemanager.projects.create", "billing.resourceAssociations.create",
              "resourcemanager.tagValueBindings.create", "resourcemanager.tagValueBindings.delete")
# mots qui, seuls à distinguer deux comptes d'un même projet nommés de même, ne désignent pas une entité : organisation
# et amorçage, étapes et comptes des fondations de référence de Google (terraform-example-foundation :
# sa-terraform-bootstrap, -org, -env, -net, -proj ; Cloud Foundation Fabric FAST : resman, networking, security, pf,
# dp, sandbox, comptes -rw et -ro), domaines, environnements, fonctions (indices de nom), portée commune et mots d'un
# nom de compte ; un mot de six lettres ou plus suffit dans un mot plus long (hits)
NOT_ENTITY_WORDS = tuple(sorted(
    set(FOUNDATION_WORDS) | set(SEED_WORDS) | {w for ws in HINTS.values() for w in ws}
    | {w for words, *_ in DOMAINS.values() for w in words} | PROD_TOKENS | NONPROD_TOKENS
    | {"env", "envs", "environment", "environments", "environnement", "environnements", "proj", "project",
       "projects", "projet", "projets", "resman", "stage", "stages", "tenant", "tenants", "dp", "data", "sbox",
       "vpcsc", "global", "common", "shared", "core", "central", "main", "master", "platform", "hub", "ops",
       "tooling", "tools", "plan", "apply", "rw", "ro", "read", "write", "sa", "gsa", "svc", "service", "account",
       "gcp", "google", "cloud", "old", "new", "legacy", "backup"}))
# administrateur du VPC partagé (documentation Google) : compute.xpnAdmin et resourcemanager.projectIamAdmin à
# l'organisation ou sur un dossier
XPN_HOST = "compute.organizations.enableXpnHost"
XPN_IAM = "resourcemanager.projects.setIamPolicy"
# état Terraform dans le projet d'origine du compte : services des rôles prédéfinis storage.*
STATE_SERVICES = ("storage", "storagebatchoperations")
# fonctions dont les données Cloud Storage du projet d'origine (projet du pipeline : sources des builds, journaux,
# artefacts, état Terraform) sont attendues au niveau du projet, comme dans la fondation de référence de Google
# (terraform-example-foundation, app_infra_pipeline_cb : storage.objectAdmin sur le projet du pipeline)
HOME_DATA_PROFILES = ("cicd-app",)
# usages d'un compte dans ce projet qui en donnent le jeton (déclencheur, charge de travail) : ses droits ailleurs
# partent aussi de ce projet
RUN_KINDS = ("trigger", "workload")

# comptes par défaut de Google : leur domaine dit leur fonction
DEFAULT_DOMAINS = {"cloudbuild.gserviceaccount.com": ("cloudbuild",), "developer.gserviceaccount.com": ("compute",),
                   "appspot.gserviceaccount.com": ("app",)}
# ressources des pipelines (déclencheurs, builds, Deployment Manager) : pas une charge de travail d'exécution
PIPE_TECHS = ("trigger", "build-legacy", "build-default", "dm")
FEDERATED = ("principal://", "principalSet://")
WIF = re.compile(r"(principal|principalSet)://iam\.googleapis\.com/projects/[^/]+/locations/[^/]+/"
                 r"workloadIdentityPools/([^/]+)/(.*)")
GKE_WI = re.compile(r"serviceAccount:([^\[\]]+)\.svc\.id\.goog\[([^/\]]*)/([^\]]*)\]")

SHAPE_FOUNDATION = "droits sur l'IAM, les garde-fous ou la structure à l'organisation ou sur un dossier"
SHAPE_PROJECT = "administration IAM du projet"
SHAPE_CICD = "droits de déploiement sans administration des accès"
SHAPE_READ = "lecture seule à l'organisation ou sur un dossier"

# écarts (colonne « écart » de PE-006), dans l'ordre d'affichage ; ceux de FAIL_GAPS font échouer PE-006
GAP_PROFILE = "hors profil"
GAP_SCOPE = "portée excessive"
GAP_PERIMETER = "hors périmètre"
GAP_TARGET = "cible privilégiée"
GAP_DOMAIN = "hors domaine (à vérifier)"
GAP_COND = "sous condition IAM (à vérifier)"
GAP_UNKNOWN = "à vérifier (définition du rôle non lue)"
GAP_ORDER = (GAP_PROFILE, GAP_SCOPE, GAP_PERIMETER, GAP_TARGET, GAP_DOMAIN, GAP_COND, GAP_UNKNOWN)
FAIL_GAPS = (GAP_PROFILE, GAP_SCOPE, GAP_PERIMETER, GAP_TARGET)
EXPECTED = "attendu"
PROBABLY_EXPECTED = "probablement attendu"
NEUTRAL = "non sensible"
LEVEL_TEXT = {PROJ: "attendu au niveau du projet ou d'une ressource", RES: "attendu au niveau d'une ressource",
              FOLD: "attendu sur le dossier de son entité, ou à l'organisation sous condition sur le tag de ce dossier"}
WHY_ENV = "compte d'un projet hors production doté de droits sur ce projet de production"
WHY_ENV_NAME = "compte hors production d'après son nom et doté de droits sur ce projet de production"
WHY_TARGET = "compte de service privilégié qu'il ne déploie pas"
WHY_UNKNOWN = "définition du rôle non lue"
WHY_TARGET_EXCESS = "compte d'exécution qui dépasse lui-même sa fonction"
WHY_CONFLICT = "compte de déploiement attaché à une charge de travail : aucun droit retiré"

# accès (colonne « écart » de PE-007)
ACC_EXPECTED = "prévu"
ACC_UNEXPECTED = "non prévu"
ACC_GUARD = "garde-fou absent"
ACC_COND = "sous condition IAM (à vérifier)"
ACC_CHECK = "à vérifier"
ACC_ORDER = (ACC_GUARD, ACC_UNEXPECTED, ACC_CHECK, ACC_COND)
ACC_FAIL = (ACC_GUARD, ACC_UNEXPECTED)
WHY_POOL = "pool d'identités fédérées entier"
WHY_KEY = "identifiant permanent utilisable hors du pipeline"
WHY_WORKLOAD = "tout code exécuté sur la ressource obtient le jeton du compte"
WHY_ANY_BRANCH = "exécuté pour toute branche ou tout tag poussé sans revue de code"
WHY_PR = "code d'une pull request exécuté sans approbation ni commentaire de contrôle"
WHY_PUBSUB = "quiconque peut publier sur le sujet lance le build"
WHY_WEBHOOK = "quiconque détient l'URL et la clé du webhook lance le build"
EXPL_BUILD = "code exécuté avec le compte"
EXPL_RESOURCE = "rebond par la ressource"
KEY_HOLDER = "détenteur de la clé"
CODE_ON = "code exécuté sur la ressource"
REPO_KINDS = ("github", "repositoryEventConfig", "bitbucketServerTriggerConfig", "gitlabEnterpriseEventsConfig")
BROAD_REFS = ("", ".*", ".+", "(.*)", "(.+)", "*")
# rôles d'administration : leur détenteur peut déjà s'accorder n'importe quel droit (accès non détaillés)
ADMIN_ROLES = ("roles/owner", "roles/resourcemanager.organizationAdmin", "roles/resourcemanager.folderAdmin",
               "roles/resourcemanager.folderIamAdmin", "roles/resourcemanager.projectIamAdmin",
               "roles/iam.securityAdmin")


# --------------------------------------------------------------------------- fiche de mission
def check_profiles(items) -> list:
    """Erreurs de la clé « identity_profiles » de la fiche de mission. Une déclaration sans justification (why vide,
    comme les propositions de --init-mission) n'est pas une erreur : elle reste en attente (pending)."""
    if not isinstance(items, dict):
        return ["« identity_profiles » : objet attendu"]
    errs = []
    for k, v in items.items():
        where = f"« identity_profiles » / {k}"
        if not str(k).strip():
            errs.append("« identity_profiles » : adresse de compte vide")
            continue
        if not isinstance(v, dict):
            errs.append(f"{where} : objet attendu (profile, why)")
            continue
        if not isinstance(v.get("profile"), str) or v["profile"] not in PROFILES:
            errs.append(f"{where} / profile : {', '.join(PROFILES)} attendu")
        if v.get("why") is not None and not isinstance(v["why"], str):
            errs.append(f"{where} / why : texte attendu (justification)")
        for f in DECL_KEYS[2:]:
            x = v.get(f)
            if x is not None and not (isinstance(x, list) and all(isinstance(s, str) and s.strip() for s in x)):
                errs.append(f"{where} / {f} : liste de chaînes non vides attendue")
        extra = sorted(str(x) for x in v if x not in DECL_KEYS and not str(x).startswith("_"))
        if extra:
            errs.append(f"{where} : clé(s) inconnue(s) : {', '.join(extra)}")
    return errs


def valid_profiles(items) -> dict:
    """Déclarations utilisables : sans erreur (les autres sont refusées par check_profiles au chargement de la fiche)
    et justifiées (why non vide)."""
    if not isinstance(items, dict):
        return {}
    return {str(k): v for k, v in items.items() if not check_profiles({k: v}) and str(v.get("why") or "").strip()}


def pending_profiles(items) -> list:
    """Déclarations sans justification (why vide) : ignorées tant qu'elles ne sont pas confirmées."""
    if not isinstance(items, dict):
        return []
    return [str(k) for k, v in items.items() if not check_profiles({k: v}) and not str(v.get("why") or "").strip()]


def norm_member(s) -> str:
    """Adresse comparable : minuscules, sans le préfixe serviceAccount:."""
    s = str(s).strip().lower()
    return s[len("serviceaccount:"):] if s.startswith("serviceaccount:") else s


def glob(pattern, value) -> bool:
    """Motif simple (« * » : n'importe quelle suite de caractères), insensible à la casse."""
    rx = ".*".join(re.escape(x) for x in str(pattern).lower().split("*"))
    return re.fullmatch(rx, str(value).lower(), re.S) is not None


def tokens(text) -> list:
    return [t for t in re.split(r"[^a-z]+", str(text or "").lower()) if t]


def hits(toks, words) -> list:
    """Mots de la liste présents parmi les mots d'un texte (un mot de six lettres ou plus suffit dans un mot plus long :
    « orgterraform »)."""
    out = set()
    for t in toks:
        if t in words:
            out.add(t)
        else:
            out |= {w for w in words if len(w) >= 6 and w in t}
    return sorted(out)


def _home(c, email) -> str:
    """Projet d'origine d'un compte de service (ID, ou numéro), "" s'il n'est pas déductible."""
    h = c.home_project(f"serviceAccount:{email}") or ""
    return h[2:] if h.startswith("n°") else h


def _bindings(c) -> list:
    """Liaisons du projet et de ses ancêtres lisibles ; aucune si la politique du projet n'est pas lue."""
    return c.bindings() if c.st("crm.iam") == "ok" else []


# --------------------------------------------------------------------------- indices d'usage
def federation(member):
    """(type, libellé, valeur) d'un membre fédéré : « gke » (Workload Identity GKE : espace de noms/compte),
    « pipeline » (pool d'identités de charge de travail : dépôt, sujet...) ; None sinon (pool d'identités du
    personnel : des humains)."""
    m = str(member)
    g = GKE_WI.fullmatch(m)
    if g:
        return "gke", f"{g.group(2)}/{g.group(3)}", f"{g.group(2)} {g.group(3)}"
    x = WIF.fullmatch(m)
    if not x:
        return None
    pool, rest = x.group(2), x.group(3)
    if pool.endswith(".svc.id.goog"):
        y = re.fullmatch(r"subject/ns/([^/]+)/sa/(.+)", rest)
        if y:
            return "gke", f"{y.group(1)}/{y.group(2)}", f"{y.group(1)} {y.group(2)}"
        return "gke", rest, rest
    if rest == "*":
        return "pipeline", f"{pool} : *", ""
    kind, _, value = rest.partition("/")
    name = kind[len("attribute."):] if kind.startswith("attribute.") else kind
    return "pipeline", f"{pool} : {name} = {value}", value


def whole_pool(member) -> bool:
    x = WIF.fullmatch(str(member))
    return bool(x) and x.group(3) == "*" and not x.group(2).endswith(".svc.id.goog")


def _trigger_text(t) -> str:
    """Texte d'un déclencheur qui dit ce qu'il exécute : nom, description, fichier, tags, substitutions, dépôt, étapes."""
    parts = [t.get("name"), t.get("description"), t.get("filename"), " ".join(str(x) for x in t.get("tags") or [])]
    parts += [f"{k} {v}" for k, v in sorted((t.get("substitutions") or {}).items())]
    for k in REPO_KINDS:
        cfg = t.get(k) or {}
        parts += [cfg.get("owner"), cfg.get("name"), cfg.get("repository"), cfg.get("projectNamespace"),
                  cfg.get("repoSlug")]
    for k in ("triggerTemplate", "sourceToBuild", "gitFileSource"):
        cfg = t.get(k) or {}
        parts += [cfg.get("repoName"), cfg.get("uri"), cfg.get("repository"), cfg.get("path")]
    for s in (t.get("build") or {}).get("steps") or []:
        parts += [s.get("name"), s.get("entrypoint"), s.get("script")] + [str(a) for a in s.get("args") or []]
    return " ".join(str(p) for p in parts if p)


def _trigger_sa(t, dflt) -> str:
    return str(t.get("serviceAccount") or "").split("/")[-1] or dflt


def neutral(label) -> str:
    """Libellé d'une ressource exécutée avec un compte de service, sans mot français (colonnes du rapport)."""
    for fr, en in (("nœuds GKE ", "GKE "), ("fonction ", "Cloud Functions "), ("cluster Dataproc ", "Dataproc ")):
        if label.startswith(fr):
            return en + label[len(fr):]
    return label


def _is_source(u) -> bool:
    """Indice d'un compte de pipeline : déclencheur, identité fédérée, Workload Identity d'un outil de CI/CD."""
    return u["kind"] in ("trigger", "federation") or (u["kind"] == "gke" and u["hint"] != "runtime")


def _is_pipe(u) -> bool:
    return _is_source(u) or u["kind"] in ("deploys", "pipeline-sa")


def usages(c) -> dict:
    """{compte: [indice d'usage]} ; indice : {kind, detail, hint (iac, cicd, runtime ou None), text}."""
    def build():
        out = {}

        def add(e, kind, detail, hint, text=""):
            lst = out.setdefault(e, [])
            if not any(u["kind"] == kind and u["detail"] == detail for u in lst):
                lst.append({"kind": kind, "detail": detail, "hint": hint, "text": text})

        dflt = sareach.build_default_sa(c)
        for t in c.opt("cloudbuild.triggers") or []:
            sa = _trigger_sa(t, dflt)
            if t.get("disabled") or not sa:
                continue
            text = _trigger_text(t)
            iac = bool(hits(tokens(text), IAC_WORDS))
            add(sa, "trigger", f"déclencheur Cloud Build {t.get('name') or t.get('id') or ''}" +
                (" (Terraform)" if iac else ""), "iac" if iac else None, text)
        pols = sareach.sa_policies(c)
        for e, pol, _ in pols:
            for b in pol.get("bindings") or []:
                if not (sareach.role_caps(c, str(b.get("role") or "")) or set()) & set(sareach.TOKEN):
                    continue
                active, cond = sareach._active(c, b)
                if not active or cond:
                    continue
                for m in b.get("members") or []:
                    f = federation(m)
                    if f is None:
                        continue
                    toks = tokens(f[2])
                    if f[0] == "gke":
                        hint = "iac" if hits(toks, IAC_WORDS) else "cicd" if hits(toks, CICD_WORDS) else "runtime"
                        add(e, "gke", f"Workload Identity GKE {f[1]}", hint, f[2])
                    else:
                        add(e, "federation", f"identité fédérée {f[1]}", "iac" if hits(toks, IAC_WORDS) else None,
                            f[2])
        for s in sorted(c.opt("run.services") or [], key=lambda s: str(s.get("name") or "")):
            for who in (s.get("lastModifier"), s.get("creator")):
                w = str(who or "").lower()
                if w.endswith(".gserviceaccount.com"):
                    add(w, "deploys", f"a déployé le service Cloud Run {last(str(s.get('name') or ''))}", None)
        for w in sareach.workloads(c)[0]:
            if not set(w["techs"]) & set(PIPE_TECHS):
                add(w["sa"], "workload", f"charge de travail {neutral(w['label'])}", "runtime")
        sources = {e for e, us in out.items() if any(_is_source(u) for u in us)}
        for e, pol, _ in pols:
            for b in pol.get("bindings") or []:
                if not (sareach.role_caps(c, str(b.get("role") or "")) or set()) & set(sareach.TOKEN):
                    continue
                active, cond = sareach._active(c, b)
                if not active or cond:
                    continue
                for m in sorted(str(x) for x in b.get("members") or []):
                    x = m.split(":", 1)[1] if m.startswith("serviceAccount:") else ""
                    if x in sources and x != e:
                        add(e, "pipeline-sa", f"usurpé par le compte de pipeline {x}", None)
        return {k: out[k] for k in sorted(out)}
    return c.cached("profiles.usages", build)


def _sa_meta(c) -> dict:
    return c.cached("profiles.meta", lambda: {
        str(s.get("email")): (str(s.get("displayName") or ""), str(s.get("description") or ""))
        for s in c.opt("iam.service_accounts") or [] if s.get("email")})


def known_sas(c) -> list:
    """Comptes de service présents dans la collecte : comptes du projet, membres des politiques lues (projet, ancêtres,
    comptes de service), comptes des déclencheurs, des déploiements et des charges de travail, comptes dont les droits
    hors projet sont lus."""
    def build():
        out = {str(s.get("email")) for s in c.opt("iam.service_accounts") or [] if s.get("email")}
        out |= {b["member"].split(":", 1)[1] for b in _bindings(c) if b["member"].startswith("serviceAccount:")}
        for t, pol, _ in sareach.sa_policies(c):
            out.add(t)
            out |= {str(m).split(":", 1)[1] for b in pol.get("bindings") or [] for m in b.get("members") or []
                    if str(m).startswith("serviceAccount:")}
        out |= set(usages(c))
        out |= {e for e, _ in c.sub("asset.sa_iam")}
        return sorted(x for x in out if "@" in x and not GKE_WI.fullmatch(f"serviceAccount:{x}")
                      and not c.is_service_agent(f"serviceAccount:{x}"))
    return c.cached("profiles.known", build)


# --------------------------------------------------------------------------- droits et catégories
def perm_category(p):
    k = PERM_CAT.get(p)
    if k is None and p.rsplit(".", 1)[-1] in ADMIN_VERBS:
        k = "administration"
    return k


def role_categories(c, role):
    """{catégorie: permissions sensibles} d'un rôle (dans l'ordre des catégories) : permissions de sa définition (sinon
    permissions connues des rôles prédéfinis courants), rôle de base, rôle d'administration de l'IAM ou d'un service
    d'après son nom ; {} : rôle non sensible ; None : définition non lue et rôle inconnu."""
    cache = c.cached("profiles.cats", dict)
    if role in cache:
        return cache[role]
    out = None
    if role in PRIMITIVE:
        out = {"base": []}
    else:
        perms = c.role_perms(role)
        if perms is None:
            perms = set(sareach.KNOWN_PERMS.get(role, ())) | set(sareach.ROLE_CAPS.get(role, ()))
        if perms or c.role_perms(role) is not None or role in IAM_ADMIN_ROLES or is_admin_role(role):
            found = {}
            for p in sorted(perms):
                k = perm_category(p)
                if k:
                    found.setdefault(k, []).append(p)
            if role in IAM_ADMIN_ROLES:
                found.setdefault("iam", [])
            if not found and is_admin_role(role):
                found["administration"] = []
            out = {k: found[k] for k in CAT_ORDER if k in found}
    cache[role] = out
    return out


def grants(c, email) -> list:
    """Droits d'un compte : liaisons du projet et de ses ancêtres lisibles, politiques des comptes de service
    collectées, politiques de l'organisation qui le citent (Cloud Asset) ; [{role, scope, level, project, target,
    cond}], une entrée par rôle et portée (sans condition si l'une des liaisons n'en a pas)."""
    cache = c.cached("profiles.grants", dict)
    if email in cache:
        return cache[email]
    member = f"serviceAccount:{email}"
    out, idx = [], {}

    def add(role, scope, level, project, target, cond):
        k = (role, scope)
        if k in idx:
            if not cond:
                out[idx[k]]["cond"] = False
            return
        idx[k] = len(out)
        out.append({"role": role, "scope": scope, "level": level, "project": project, "target": target,
                    "cond": bool(cond)})

    for b in _bindings(c):
        if b["member"] == member:
            lvl = b["scope"].split(" ", 1)[0]
            add(b["role"], b["scope"], lvl, c.p if lvl == "projet" else "", "", b["condition"])
    for t, pol, _ in sareach.sa_policies(c):
        if t == email:
            continue
        for b in pol.get("bindings") or []:
            if member not in (b.get("members") or []):
                continue
            active, cond = sareach._active(c, b)
            if active:
                add(str(b.get("role") or ""), f"compte de service {t}", "ressource", _home(c, t), t, cond)
    r = c.res(f"asset.sa_iam:{email}")
    for res in (r.get("data") or []) if r.get("status") == "ok" else []:
        binds = [b for b in (res.get("policy") or {}).get("bindings") or [] if member in (b.get("members") or [])]
        if not binds:
            continue
        atype, name = str(res.get("assetType") or ""), last(str(res.get("resource") or ""))
        if atype in sareach.ASSET_SCOPES:
            w = sareach._where(c, res)
            if w is None:
                continue
            scope, level, project, target = w[1], w[0], name if w[0] == "projet" else "", ""
        else:
            target = name if atype == "iam.googleapis.com/ServiceAccount" else ""
            if target == email:
                continue
            scope = f"compte de service {target}" if target else f"ressource {name}"
            level, project = "ressource", last(str(res.get("project") or ""))
        for b in binds:
            cond = b.get("condition") or {}
            if cond and condition_expired(cond.get("expression"), c.now):
                continue
            add(str(b.get("role") or ""), scope, level, project, target, cond)
    cache[email] = out
    return out


def shape(c, email):
    """(forme, libellé) des droits sans condition d'un compte : fondation, projet, cicd, lecture ; (None, "")."""
    lv, unknown = {}, False
    gs = [g for g in grants(c, email) if not g["cond"]]
    for g in gs:
        cats = role_categories(c, g["role"])
        if cats is None:
            unknown = True
            continue
        for k in cats:
            lv.setdefault(k, set()).add(g["level"])
    if any(lv.get(k, set()) & set(HIGH_LEVELS) for k in ("base", "iam", "garde-fous", "structure")):
        return "fondation", SHAPE_FOUNDATION
    if "iam" in lv:
        return "projet", SHAPE_PROJECT
    if "deploiement" in lv and not set(lv) & {"base", "garde-fous", "structure"}:
        return "cicd", SHAPE_CICD
    if gs and not lv and not unknown and any(g["level"] in HIGH_LEVELS for g in gs):
        return "lecture", SHAPE_READ
    return None, ""


# --------------------------------------------------------------------------- classification
def _sensitive(c, e) -> bool:
    """Le compte détient-il un droit sensible (ou dont la définition n'est pas lue) ? Sans droit sensible, un nom
    évocateur ne suffit pas à le proposer « à qualifier »."""
    return any(role_categories(c, g["role"]) != {} for g in grants(c, e))


def _entity_word(w) -> bool:
    return len(w) >= 2 and not hits([w], NOT_ENTITY_WORDS)


def entity(c, e):
    """(entité, comptes) d'un compte d'après son nom : le mot qui seul le distingue d'autres comptes connus du même
    projet (même nombre de mots), quand ce mot ne désigne ni l'organisation, ni une étape, un domaine, un environnement
    ou une fonction (NOT_ENTITY_WORDS) et que celui de l'autre compte désigne une autre entité ou l'organisation (org,
    root...) : sa-prod-uk-terraform à côté de sa-prod-fr-terraform ou de sa-prod-org-terraform ; ("", []) sinon."""
    def build():
        out = {}
        for x in known_sas(c):
            local, _, dom = x.partition("@")
            out.setdefault(dom, []).append((x, tokens(local)))
        return out
    local, _, dom = e.partition("@")
    toks = tokens(local)
    found, sibs = {}, []
    for o, ot in c.cached("profiles.families", build).get(dom, []):
        if o == e or len(ot) != len(toks):
            continue
        diff = [i for i, (a, b) in enumerate(zip(toks, ot)) if a != b]
        if len(diff) == 1 and _entity_word(toks[diff[0]]) and (
                _entity_word(ot[diff[0]]) or hits([ot[diff[0]]], FOUNDATION_WORDS)):
            found[diff[0]] = toks[diff[0]]
            sibs.append(o)
    return " + ".join(found[i] for i in sorted(found)), sibs


def _classify(c, e):
    us = usages(c).get(e, [])
    pipe = [u for u in us if _is_pipe(u)]
    work = [u for u in us if u["kind"] == "workload" or (u["kind"] == "gke" and u["hint"] == "runtime")]
    dn, ds = _sa_meta(c).get(e, ("", ""))
    ntoks = tokens(e.split("@")[0]) + tokens(dn) + tokens(ds) + list(DEFAULT_DOMAINS.get(e.split("@")[-1], ()))
    names = {k: hits(ntoks, ws) for k, ws in HINTS.items()}
    n = {k for k, v in names.items() if v}
    found = hits(ntoks + [t for u in pipe for t in tokens(u["text"])], FOUNDATION_WORDS)
    sk, sdetail = shape(c, e)
    home = _home(c, e)
    seed = bool(home) and bool(hits(tokens(home), SEED_WORDS))
    iac_kind = "iac-fondation" if sk == "fondation" or found else "iac-projet"
    conflict = bool(pipe and work)
    if pipe:
        iac = any(u["hint"] == "iac" for u in pipe) or "iac" in n or (sk in ("fondation", "projet") and "cicd" not in n)
        prof = iac_kind if iac else "cicd-app"
        corro = (bool(n & {"iac", "cicd"}) or sk in ("fondation", "projet", "cicd") or seed
                 or len({u["kind"] for u in pipe}) > 1 or any(u["hint"] in ("iac", "cicd") for u in pipe))
        conf = CONF_HIGH if corro else CONF_MED
    elif work:
        prof, conf = "runtime", CONF_HIGH
    elif "urgence" in n and sk == "fondation":
        prof, conf = "break-glass", CONF_MED
    elif "iac" in n and (sk in ("fondation", "projet") or (seed and _sensitive(c, e))):
        prof, conf = iac_kind, CONF_MED
    elif "cicd" in n and (sk == "cicd" or (seed and _sensitive(c, e))):
        prof, conf = "cicd-app", CONF_MED
    elif sk == "lecture" and ("outil" in n or c.is_foreign_sa(f"serviceAccount:{e}")):
        prof, conf = "inventaire-securite", CONF_MED
    elif (n & {"iac", "cicd", "urgence"} and _sensitive(c, e)) or sk in ("fondation", "projet"):
        prof = ("break-glass" if "urgence" in n else iac_kind if ("iac" in n or sk in ("fondation", "projet"))
                else "cicd-app")
        conf = CONF_LOW
    else:
        return None
    ent, sibs = entity(c, e) if prof == "iac-fondation" else ("", [])
    if ent:
        prof = "iac-entite"
    domains = ([k for k, (words, *_) in DOMAINS.items() if hits(ntoks, words)]
               if prof.startswith("iac-") and conf != CONF_LOW else [])
    reasons = [u["detail"] for u in pipe + work][:4]
    if sk:
        reasons.append(sdetail)
    if seed and home not in (c.p, c.number):
        reasons.append(f"projet d'origine {home}")
    words = sorted(set().union(*names.values()) | set(hits(ntoks, FOUNDATION_WORDS)))
    if words:
        reasons.append("nom : " + ", ".join(words))
    if ent:
        more = f" (+{len(sibs) - 3})" if len(sibs) > 3 else ""
        reasons.append("entité déduite du nom : " + ent)
        reasons.append("comptes du même projet nommés de même à ce mot près : "
                       + ", ".join(s.split("@")[0] for s in sibs[:3]) + more)
    if domains:
        reasons.append("domaine déduit du nom : " + " + ".join(domains))
    if conflict:
        reasons.append(WHY_CONFLICT)
    return {"email": e, "profile": prof, "conf": conf, "declared": False, "reasons": reasons, "domains": domains,
            "decl": {}, "usage": us, "shape": sk, "conflict": conflict}


def accounts(c) -> list:
    """Comptes classés, par ordre d'adresse : déclarés (première déclaration correspondante, dans l'ordre de la fiche),
    puis classés par le moteur ; {email, profile, conf, declared, reasons, domains, decl, usage, shape}."""
    def build():
        out = {}
        known = known_sas(c)
        for key, d in (c.profiles or {}).items():
            pat = norm_member(key)
            for e in known:
                if e not in out and glob(pat, e):
                    us = usages(c).get(e, [])
                    # charge de travail non déclarée (access) : les droits du compte y sont exposés
                    conflict = PROFILES[d["profile"]]["privileged"] and any(
                        u["kind"] == "workload" and not any(glob(a, u["detail"][len("charge de travail "):])
                                                            for a in d.get("access") or []) for u in us)
                    out[e] = {"email": e, "profile": d["profile"], "conf": CONF_DECL, "declared": True,
                              "reasons": [f"déclaré dans la fiche de mission : {str(d.get('why') or '').strip()}"] +
                              ([WHY_CONFLICT] if conflict else []),
                              "domains": [], "decl": d, "usage": us, "shape": None, "conflict": conflict}
        for e in known:
            if e not in out:
                x = _classify(c, e)
                if x:
                    out[e] = x
        return [out[k] for k in sorted(out)]
    return c.cached("profiles.accounts", build)


def account(c, member):
    """Compte classé (adresse, ou membre serviceAccount:), None sinon."""
    m = c.cached("profiles.by_email", lambda: {x["email"].lower(): x for x in accounts(c)})
    return m.get(norm_member(member))


def evaluated(c, privileged_only=False) -> list:
    """Comptes évalués par PE-006 (et PE-007 : privileged_only) : déclarés, ou classés avec une confiance élevée ou
    moyenne."""
    return [x for x in accounts(c) if x["conf"] != CONF_LOW
            and (PROFILES[x["profile"]]["privileged"] or not privileged_only)]


def relief_level(x):
    """Retrait des droits attendus d'un compte dans les autres contrôles : HIGH (déclaré, confiance élevée : retirés),
    MEDIUM (confiance moyenne : conservés sans être comptés), None (compte d'exécution, non classé, à qualifier,
    compte de déploiement attaché à une charge de travail : ses droits y sont exposés)."""
    if x is None or not PROFILES[x["profile"]]["privileged"] or x["conflict"]:
        return None
    return {CONF_DECL: HIGH, CONF_HIGH: HIGH, CONF_MED: MEDIUM}.get(x["conf"])


def deployed(c, email) -> list:
    """Comptes d'exécution des services Cloud Run que ce compte a créés ou modifiés en dernier (creator,
    lastModifier)."""
    def build():
        out = {}
        dce = c.default_ce_sa if c.number else ""
        for s in c.opt("run.services") or []:
            sa = str((s.get("template") or {}).get("serviceAccount") or "") or dce
            for who in (s.get("lastModifier"), s.get("creator")):
                if who and sa:
                    out.setdefault(str(who).lower(), set()).add(sa)
        return {k: sorted(v) for k, v in out.items()}
    return c.cached("profiles.deployed", build).get(email.lower(), [])


def workload_sas(c) -> list:
    """Comptes des charges de travail d'exécution du projet (VM, nœuds GKE, Cloud Run, fonctions, Dataproc, App
    Engine)."""
    return c.cached("profiles.workload_sas", lambda: sorted(
        {w["sa"] for w in sareach.workloads(c)[0] if not set(w["techs"]) & set(PIPE_TECHS)}))


def target_status(c, x, target) -> str:
    """Usage d'un compte de service par ce compte : « prévu » (cibles de son profil, act_as déclaré ; pipeline
    applicatif : comptes d'exécution des services qu'il a déployés, puis des charges de travail du projet, hors comptes
    à privilèges légitimes), « excès » (compte d'exécution qu'il déploie mais qui dépasse lui-même sa fonction : le
    pipeline obtient ces droits), « autre »."""
    if any(glob(norm_member(p), target) for p in x["decl"].get("act_as") or []):
        return "prévu"
    mode = PROFILES[x["profile"]]["cibles"]
    if mode == "toutes":
        return "prévu"
    if mode != "deployees":
        return "autre"
    t = account(c, target)
    if t is not None and PROFILES[t["profile"]]["privileged"] and t["conf"] != CONF_LOW:
        return "autre"
    if target not in deployed(c, x["email"]) and target not in workload_sas(c):
        return "autre"
    if t is not None and t["profile"] == "runtime" and t["conf"] != CONF_LOW and any(
            r["écart"] in FAIL_GAPS for r in excess(c, t)[0]):
        return "excès"
    return "prévu"


def allowed_target(c, x, target) -> bool:
    return target_status(c, x, target) == "prévu"


def env_of(c, project, name="", labels=None) -> str:
    """Environnement d'un projet : celui que déclare la fiche de mission (« environments » ; unknown si la valeur
    n'est pas reconnue), sinon ses labels, son ID et son nom (detect_env)."""
    forced = c.environments.get(project)
    if forced:
        return env_value(forced) or "unknown"
    return detect_env(project, name, labels)[0]


def env_cross(c, email, by_name=False) -> str:
    """Motif d'un compte d'un autre projet, hors production, doté de droits sur ce projet de production (fiche de
    mission, labels, ID, nom : env_of) : environnement de son projet d'origine (ID), à défaut celui que désigne son nom
    (« sa-dev-… ») ; by_name : celui que désigne son nom seul, sauf projet d'origine de production (ENV_BY_NAME) ; ""
    sinon."""
    home = _home(c, email)
    if not home or home in (c.p, c.number):
        return ""
    here = env_of(c, c.p, c.meta.get("project_name") or "", (c.opt("crm.project") or {}).get("labels"))
    if here != "prod":
        return ""
    there = env_of(c, home)
    if there == "nonprod" and not by_name:
        return WHY_ENV
    if there != "prod" and classify_env(email.split("@", 1)[0]) == "nonprod":
        return WHY_ENV_NAME
    return ""


def own(c, x) -> bool:
    """Compte de ce projet (projet d'origine), ou dont ce projet donne le jeton (déclencheur, charge de travail) : ses
    droits ailleurs partent de ce projet."""
    home = _home(c, x["email"])
    return (bool(home) and home in (c.p, c.number)) or any(u["kind"] in RUN_KINDS for u in x["usage"])


def relevant(c, x, g) -> bool:
    """Le droit relève-t-il de ce projet : il s'y applique (sa politique, ses ancêtres, ses ressources et ses comptes),
    ou il appartient à un compte du projet (own) ? Les autres droits d'un compte d'un autre projet relèvent de l'audit
    de leur projet."""
    return own(c, x) or _applies(c, g)


def _pipeline_home(c, x, g) -> bool:
    """Droit d'un compte de pipeline (HOME_DATA_PROFILES) sur son propre projet, le projet du pipeline."""
    home = _home(c, x["email"])
    return (x["profile"] in HOME_DATA_PROFILES and g["scope"] == "projet" and bool(home)
            and home in (c.p, c.number))


def home_storage(c, x, g) -> list:
    """Permissions de lecture des objets Cloud Storage d'un droit d'un compte de pipeline sur son propre projet :
    attendues au niveau du projet (sources des builds, journaux, artefacts, état Terraform)."""
    if not _pipeline_home(c, x, g):
        return []
    return [p for p in (role_categories(c, g["role"]) or {}).get("donnees") or []
            if p.split(".", 1)[0] in STATE_SERVICES]


def _cat_text(cats, k) -> str:
    ps = cats[k]
    return CATEGORIES[k] + (f" ({' + '.join(ps[:2])}{' + …' if len(ps) > 2 else ''})" if ps else "")


def _perms(c, role) -> set:
    """Permissions d'un rôle : sa définition, sinon permissions connues des rôles prédéfinis courants."""
    perms = c.role_perms(role)
    return perms if perms is not None else set(sareach.KNOWN_PERMS.get(role, ())) | set(sareach.ROLE_CAPS.get(role, ()))


def _applies(c, g) -> bool:
    """Le droit s'applique-t-il à ce projet (sa politique, ses ancêtres, ses ressources) ? Un droit sur un autre projet
    ou un autre dossier est jugé au regard du domaine dans ce projet-là, s'il est audité, où son nom est connu."""
    lv = g["level"]
    if lv == "projet":
        return g["scope"] == "projet"
    if lv in HIGH_LEVELS:
        anc = c.ancestors()
        return anc is None or ("folder" if lv == "dossier" else "organization", g["scope"].partition(" ")[2]) in anc
    return not g["project"] or g["project"] in (c.p, c.number)


def _domain_project(c, x) -> bool:
    """Ce projet appartient-il au domaine du compte (ID ou nom : « prj-net-hub-svpc », « prod-net-landing-0 ») ?"""
    toks = tokens(c.p) + tokens(c.meta.get("project_name"))
    return any(hits(toks, DOMAINS[d][0]) for d in x["domains"])


def _own_scope(c, x, g) -> bool:
    """Portée qui appartient au domaine du compte : ce projet s'il est du domaine (le compte administre ses propres
    projets : projet hub de la fondation de Google), ou un dossier ancêtre où il crée des projets (dossier Networking
    de Fabric FAST) ; jamais l'organisation."""
    if g["level"] == "organisation" or not _domain_project(c, x):
        return False
    return g["level"] != "dossier" or any(
        h["scope"] == g["scope"] and "resourcemanager.projects.create" in _perms(c, h["role"])
        for h in grants(c, x["email"]))


def _xpn_admin(c, email) -> bool:
    """Le compte administre-t-il le VPC partagé (compute.xpnAdmin : activation des projets hôtes) ?"""
    cache = c.cached("profiles.xpn", dict)
    if email not in cache:
        cache[email] = any(XPN_HOST in _perms(c, g["role"]) for g in grants(c, email))
    return cache[email]


def _in_domain(c, x, g, k, p, state) -> bool:
    """Permission sensible p (catégorie k ; "" : catégorie déduite du nom du rôle) dans le domaine du compte."""
    if p:
        svc = p.split(".", 1)[0]
    elif g["role"].startswith("roles/"):
        svc = g["role"][len("roles/"):].split(".", 1)[0]
    else:
        svc = None  # rôle personnalisé sans permission sensible : catégorie seule
    if p in IAC_COMMON or (state and svc in STATE_SERVICES):
        return True
    for d in x["domains"]:
        _, dcats, dsvc, extra = DOMAINS[d]
        if k in dcats and (svc is None or svc in dsvc):
            return True
        if p and any(p == e or (e.endswith(".") and p.startswith(e)) or (e.startswith("*") and p.endswith(e[1:]))
                     for e in extra):
            return True
    return p == XPN_IAM and "network" in x["domains"] and g["level"] in HIGH_LEVELS and _xpn_admin(c, x["email"])


def _outside_domain(c, x, g, cats) -> dict:
    """{catégorie: permissions} d'un droit hors du domaine déduit du nom du compte ; {} : dans le domaine (domaine du
    nom, droits de tout compte Terraform, état Terraform dans son projet d'origine, administrateur du VPC partagé),
    sur une portée du domaine, ou jugé dans un autre projet."""
    if not _applies(c, g) or _own_scope(c, x, g):
        return {}
    home = _home(c, x["email"])
    state = g["level"] in ("projet", "ressource") and bool(home) and home in (c.p, c.number)
    out = {}
    for k, ps in cats.items():
        bad = [p for p in ps or [""] if not _in_domain(c, x, g, k, p, state)]
        if bad:
            out[k] = [p for p in bad if p]
    return out


def judge(c, x, g, perms=None):
    """(écart, motif) d'un droit au regard de la fonction du compte : EXPECTED, NEUTRAL ou l'écart ; perms : droit
    jugé sur ces seules permissions du rôle (celles d'une technique d'élévation de PE-001), le rôle de base et les
    catégories déduites du nom du rôle compris."""
    if any(glob(r, g["role"]) for r in x["decl"].get("roles") or []):
        return EXPECTED, ""
    cats = role_categories(c, g["role"])
    if cats is None:
        return GAP_UNKNOWN, WHY_UNKNOWN
    cats = dict(cats) if perms is None else {k: [p for p in ps if p in perms] for k, ps in cats.items()
                                             if not ps or any(p in perms for p in ps)}
    used, priv, status = False, None, ""
    if "comptes" in cats and g["target"]:
        status = target_status(c, x, g["target"])
        if status == "prévu":
            used = True
            cats.pop("comptes")
        else:
            caps = (sareach.role_caps(c, g["role"]) or set()) - {sareach.OIDC}
            xp = sareach.exploit(c, f"serviceAccount:{x['email']}", caps,
                                 not c.is_foreign_sa(f"serviceAccount:{g['target']}")) if caps else None
            p = sareach.privilege(c, g["target"]) if xp and xp[1] else None
            if p is None:
                cats.pop("comptes")  # compte cible sans privilège, ou usage non exploitable : non sensible
            else:
                priv = p["text"]
    if "donnees" in cats and _pipeline_home(c, x, g):
        rest = [p for p in cats["donnees"] if p.split(".", 1)[0] not in STATE_SERVICES]
        if len(rest) < len(cats["donnees"]):
            used = True  # objets Cloud Storage du projet du pipeline : attendus (home_storage)
            if rest:
                cats["donnees"] = rest
            else:
                cats.pop("donnees")
    if not cats:
        return (EXPECTED, "") if used else (NEUTRAL, "")
    per = [p.strip().lower() for p in x["decl"].get("projects") or []]
    if per and g["project"] and not any(glob(p, g["project"]) for p in per):
        return GAP_PERIMETER, "hors des projets déclarés : " + ", ".join(per)
    if PROFILES[x["profile"]]["env"] and (g["project"] in (c.p, c.number) or
                                          (g["level"] in HIGH_LEVELS and _applies(c, g))):
        why = env_cross(c, x["email"], x["profile"] in ENV_BY_NAME)
        if why:
            return GAP_PERIMETER, why
    allow = PROFILES[x["profile"]]["allow"]
    bad = [k for k in cats if g["level"] not in allow.get(k, ())]
    if bad:
        why = []
        for k in bad:
            why.append(_cat_text(cats, k))
            if allow.get(k):
                why.append(LEVEL_TEXT.get(allow[k], ""))
            if k == "comptes" and priv:
                why.append(priv)
        return (GAP_SCOPE if all(allow.get(k) for k in bad) else GAP_PROFILE), " ; ".join(w for w in why if w)
    if priv:
        return GAP_TARGET, f"{WHY_TARGET_EXCESS if status == 'excès' else WHY_TARGET} ; {priv}"
    if x["domains"]:
        out = _outside_domain(c, x, g, cats)
        if out:
            return GAP_DOMAIN, " ; ".join(["hors du domaine déduit du nom : " + " + ".join(x["domains"])] +
                                          [_cat_text(out, k) for k in out])
    return EXPECTED, ""


def excess(c, x):
    """(lignes d'écart, nombre de droits attendus) d'un compte : chaque droit qui relève de ce projet (relevant) au
    regard de sa fonction."""
    cache = c.cached("profiles.excess", dict)
    if x["email"] in cache:
        return cache[x["email"]]
    rows, n_ok = [], 0
    for g in grants(c, x["email"]):
        if not relevant(c, x, g):
            continue
        gap, why = judge(c, x, g)
        if gap in (EXPECTED, NEUTRAL):
            n_ok += gap == EXPECTED
            continue
        rows.append({"compte": x["email"], FUNCTION_COL: function_label(x), "droit": g["role"], "portée": g["scope"],
                     "écart": GAP_COND if g["cond"] and gap in FAIL_GAPS else gap, "motif": why})
    rows.sort(key=lambda r: (GAP_ORDER.index(r["écart"]), r["droit"], r["portée"]))
    cache[x["email"]] = (rows, n_ok)
    return rows, n_ok


def outside(c, xs) -> list:
    """Comptes d'autres projets dont des droits ne relèvent pas de ce projet (relevant), non évalués ici :
    [(compte, nombre de droits)]."""
    out = []
    for x in xs:
        n = sum(1 for g in grants(c, x["email"]) if not relevant(c, x, g))
        if n:
            out.append((x["email"], n))
    return out


def home_data(c, xs) -> list:
    """Comptes de pipeline qui lisent les objets Cloud Storage de leur propre projet (home_storage)."""
    return [x["email"] for x in xs if any(home_storage(c, x, g) for g in grants(c, x["email"]))]


def entity_folders(c, xs) -> list:
    """Comptes Terraform d'entité dont un droit attendu porte sur un dossier, présumé être celui de leur entité (un
    droit sur le dossier d'une autre entité n'est pas jugé)."""
    return [x["email"] for x in xs if x["profile"] == "iac-entite"
            and any(g["level"] == "dossier" and relevant(c, x, g) and judge(c, x, g)[0] == EXPECTED
                    for g in grants(c, x["email"]))]


def expected_rights(c, x) -> list:
    """Rôles attendus d'un compte (colonne « droits attendus » d'IAM-020)."""
    return sorted({g["role"] for g in grants(c, x["email"]) if judge(c, x, g)[0] == EXPECTED})


# --------------------------------------------------------------------------- retrait des droits attendus
def verdict(c, member, role, scope="", target="", perms=None):
    """(niveau de retrait, verdict) d'une liaison (projet, ancêtres : portée « projet », « dossier x », « organisation
    x » ; politique d'un compte de service : target) au regard de la fonction du compte : (HIGH ou MEDIUM, « attendu »
    ou « non sensible » ; MEDIUM : « probablement attendu » quand la fonction est déduite avec une confiance moyenne),
    (MEDIUM, écart à vérifier : hors domaine, définition non lue), (None, écart) ; (None, "") sans fonction à
    privilèges légitimes. perms : liaison jugée sur ces seules permissions du rôle (judge)."""
    x = account(c, member) if str(member).startswith("serviceAccount:") else None
    lvl = relief_level(x)
    if lvl is None:
        return None, ""
    if target:
        g = {"role": role, "scope": f"compte de service {target}", "level": "ressource", "project": _home(c, target),
             "target": target, "cond": False}
    else:
        lv = scope.split(" ", 1)[0]
        g = {"role": role, "scope": scope, "level": lv, "project": c.p if lv == "projet" else "", "target": "",
             "cond": False}
    gap = judge(c, x, g, perms)[0]
    if gap == EXPECTED:
        return lvl, (EXPECTED if lvl == HIGH else PROBABLY_EXPECTED)
    if gap == NEUTRAL:
        return lvl, NEUTRAL
    return (MEDIUM if gap in (GAP_DOMAIN, GAP_UNKNOWN) else None), gap


def expectation(c, member, role, scope="", target=""):
    """Niveau de retrait d'une liaison (verdict) : HIGH, MEDIUM ou None."""
    return verdict(c, member, role, scope, target)[0]


FUNCTION_COL, TARGET_FUNCTION_COL, VERDICT_COL = "fonction du compte", "fonction du compte cible", "verdict"
FN_DECLARED, FN_PROBABLE = " (fiche de mission)", " (probable)"
FN_WORKLOAD, FN_LOW = " (attaché à une charge de travail)", " (à qualifier)"
# verdicts d'un droit, du plus grave au moins grave (constat regroupant plusieurs droits : le plus grave)
VERDICT_ORDER = (GAP_PROFILE, GAP_SCOPE, GAP_PERIMETER, GAP_TARGET, GAP_COND, GAP_DOMAIN, GAP_UNKNOWN,
                 PROBABLY_EXPECTED, NEUTRAL, EXPECTED)


def function_label(x, qualified=True) -> str:
    """Fonction d'un compte classé (attribut « fonction du compte ») : « Terraform de projet », « … (fiche de
    mission) » déclarée, « … (probable) » déduite avec une confiance moyenne, « … (à qualifier) » avec une confiance
    faible (qualified : sinon, la confiance est donnée à côté, IAM-020), « … (attaché à une charge de travail) »."""
    label = PROFILES[x["profile"]]["label"]
    if x["conflict"]:
        return label + FN_WORKLOAD
    if not qualified:
        return label
    return label + {CONF_DECL: FN_DECLARED, CONF_MED: FN_PROBABLE, CONF_LOW: FN_LOW}.get(x["conf"], "")


def function_text(c, member) -> str:
    """Fonction d'un compte de service classé, notée à côté du compte dans les contrôles (function_label) ; "" pour
    un compte non classé ou à qualifier, ou un autre principal."""
    m = str(member)
    if ":" in m and not m.startswith("serviceAccount:"):
        return ""
    x = account(c, m)
    if x is None or x["conf"] == CONF_LOW:
        return ""
    return function_label(x)


def has_function(c, member) -> bool:
    """Compte à privilèges légitimes (Terraform, CI/CD, outil, compte d'urgence) : ses droits sont jugés au regard de
    sa fonction (colonne « verdict »)."""
    return relief_level(account(c, member)) is not None


def worst_verdict(labels) -> str:
    """Verdict d'un constat qui regroupe plusieurs droits : le plus grave ; "" sans verdict."""
    labels = set(labels)
    return next((v for v in VERDICT_ORDER if v in labels), "")


def with_function(c, row, key, member=None, verdict="") -> dict:
    """Ligne de preuve avec la fonction du compte (compte de service classé) à côté de la colonne key, et le verdict
    de ses droits au regard de sa fonction en dernière colonne (compte à privilèges légitimes)."""
    fn = function_text(c, member if member is not None else row[key])
    out = {}
    for k, v in row.items():
        out[k] = v
        if k == key and fn:
            out[FUNCTION_COL] = fn
    if verdict:
        out[VERDICT_COL] = verdict
    return out


def with_target_function(c, row, key) -> dict:
    """Ligne de preuve avec la fonction du compte visé (colonne key : compte de service cible) à côté de lui."""
    fn = function_text(c, row[key])
    if not fn:
        return row
    out = {}
    for k, v in row.items():
        out[k] = v
        if k == key:
            out[TARGET_FUNCTION_COL] = fn
    return out


def account_expectation(c, email):
    """Niveau de retrait des constats qui portent sur l'ensemble des droits d'un compte (CB-002) : aucun droit au-delà
    de sa fonction."""
    x = account(c, email)
    lvl = relief_level(x)
    if lvl is None:
        return None
    rows = excess(c, x)[0]
    if any(r["écart"] in FAIL_GAPS for r in rows):
        return None
    return MEDIUM if rows else lvl


def sift(rows, level_of):
    """(lignes conservées, lignes comptées, lignes probablement attendues, nombre de lignes retirées) : une ligne
    attendue (HIGH) est retirée ; probablement attendue (MEDIUM), elle reste sans être comptée."""
    keep, counted, med, n = [], [], [], 0
    for r in rows:
        lvl = level_of(r)
        if lvl == HIGH:
            n += 1
            continue
        keep.append(r)
        (med if lvl == MEDIUM else counted).append(r)
    return keep, counted, med, n


def counted_of(rows, med, hard=None) -> list:
    """Indices des lignes conservées par sift qui sont comptées dans le score : ni probablement attendues (med) ni,
    si hard est donné, écartées par lui (droit sous condition IAM, à vérifier) ; les autres sont listées sans être
    comptées. Les indices restent valables pour les lignes transformées une à une (with_function)."""
    return [i for i, r in enumerate(rows) if not any(r is m for m in med) and (hard is None or hard(r))]


def combine(levels):
    """Niveau d'un constat qui regroupe plusieurs liaisons : le plus faible."""
    levels = list(levels)
    if not levels or None in levels:
        return None
    return MEDIUM if MEDIUM in levels else HIGH


def expected_accessor(c, x, member) -> bool:
    """Accès prévu à un compte : accès déclarés (access, liste exhaustive), sinon identité fédérée de charge de
    travail (hors pool entier), Workload Identity GKE d'un compte de déploiement, compte de pipeline compatible
    (Terraform, compte d'urgence, ou pipeline applicatif vers un pipeline applicatif)."""
    m = str(member)
    if whole_pool(m):
        return False
    acc = x["decl"].get("access")
    if acc:
        return any(glob(a, m) for a in acc)
    f = federation(m)
    if f is not None:
        return f[0] == "pipeline" or PROFILES[x["profile"]]["privileged"]
    other = account(c, m) if m.startswith("serviceAccount:") else None
    if other is None or other is x or other["conf"] == CONF_LOW:
        return False
    return (other["profile"] in ("iac-fondation", "iac-entite", "iac-projet", "break-glass")
            or (other["profile"] == "cicd-app" and x["profile"] == "cicd-app"))


def access_verdict(c, principal, sa, role=""):
    """(niveau de retrait, verdict) d'un accès d'un principal à un compte de service (PE-002, PE-005) : accès prévu au
    compte cible, ou usage prévu par le principal d'un compte qu'il peut utiliser ; accès non prévu à un compte à
    privilèges légitimes (None, ACC_UNEXPECTED) ; (None, "") sans fonction à privilèges légitimes de part et d'autre."""
    t = account(c, sa)
    lt = relief_level(t)
    if lt is not None and expected_accessor(c, t, principal):
        return lt, (EXPECTED if lt == HIGH else PROBABLY_EXPECTED)
    p = account(c, principal) if str(principal).startswith("serviceAccount:") else None
    lp = relief_level(p)
    if lp is None:
        return None, (ACC_UNEXPECTED if lt is not None else "")
    if role:
        return verdict(c, principal, role, "", sa)
    # compte d'exécution qui dépasse lui-même sa fonction : chemin d'élévation conservé
    if allowed_target(c, p, sa):
        return lp, (EXPECTED if lp == HIGH else PROBABLY_EXPECTED)
    return None, GAP_TARGET


def access_expectation(c, principal, sa, role=""):
    """Niveau de retrait d'un accès d'un principal à un compte de service (access_verdict)."""
    return access_verdict(c, principal, sa, role)[0]


def account_verdict(c, email) -> str:
    """Verdict des droits d'un compte au regard de sa fonction (constats qui portent sur l'ensemble de ses droits :
    CB-002) : l'écart le plus grave, sinon attendu ; "" sans fonction à privilèges légitimes."""
    x = account(c, email)
    lvl = relief_level(x)
    if lvl is None:
        return ""
    rows = excess(c, x)[0]
    if rows:
        return worst_verdict(r["écart"] for r in rows)
    return EXPECTED if lvl == HIGH else PROBABLY_EXPECTED


# --------------------------------------------------------------------------- accès aux comptes (PE-007)
def _trigger_access(t):
    """(événement, écart, motif) d'un déclencheur : push sur des branches ou tags désignés et pull request soumise à
    approbation (prévu), toute branche ou pull request sans contrôle (garde-fou absent), Pub/Sub ou webhook (à
    vérifier)."""
    ev = sareach.trigger_event(t)
    for k in REPO_KINDS:
        pr = (t.get(k) or {}).get("pullRequest") or {}
        if pr:
            if pr.get("commentControl", "COMMENTS_DISABLED") == "COMMENTS_DISABLED" and \
                    not (t.get("approvalConfig") or {}).get("approvalRequired"):
                return ev, ACC_GUARD, WHY_PR
            return ev, ACC_EXPECTED, ""
    ref = None
    for k in REPO_KINDS:
        push = (t.get(k) or {}).get("push") or {}
        if push:
            ref = push.get("branch") or push.get("tag") or ""
            break
    tt = t.get("triggerTemplate") or {}
    if ref is None and tt:
        ref = tt.get("branchName") or tt.get("tagName") or ""
    if ref is not None:
        core = str(ref)
        core = core[1:] if core.startswith("^") else core
        core = core[:-1] if core.endswith("$") else core
        return (ev, ACC_GUARD, WHY_ANY_BRANCH) if core in BROAD_REFS else (ev, ACC_EXPECTED, "")
    if t.get("pubsubConfig"):
        return ev, ACC_CHECK, WHY_PUBSUB
    if t.get("webhookConfig") is not None:
        return ev, ACC_CHECK, WHY_WEBHOOK
    return ev, ACC_EXPECTED, ""


def _admins(c):
    """(administrateurs de l'organisation, administrateurs du projet ou d'un dossier) : membres qui détiennent sans
    condition un rôle leur permettant de s'accorder n'importe quel droit."""
    def build():
        org, proj = set(), set()
        for b in _bindings(c):
            if b["role"] in ADMIN_ROLES and not b["condition"]:
                (org if b["scope"].startswith("organisation") else proj).add(b["member"])
        return org, proj
    return c.cached("profiles.admins", build)


def access_paths(c, x):
    """Moyens d'obtenir un compte : politique du compte, permissions du projet et de ses ancêtres, contrôle d'une
    ressource exécutée avec lui, charges de travail qui s'exécutent avec lui, déclencheurs Cloud Build, clés ;
    {rows, expected, admins, unread_policy, unread_keys}. Les administrateurs (Owner, administrateurs de l'IAM), qui
    peuvent déjà s'accorder ces droits, ne sont pas listés."""
    e = x["email"]
    out = {"rows": [], "expected": 0, "admins": 0, "unread_policy": False, "unread_keys": False}
    local = not c.is_foreign_sa(f"serviceAccount:{e}")
    org_admins, proj_admins = _admins(c)
    # un administrateur du projet n'obtient rien de plus d'un compte du projet sans droit hors du projet
    contained = local and not any(g["level"] in HIGH_LEVELS or (g["level"] == "projet" and g["project"] not in
                                                               (c.p, c.number)) for g in grants(c, e))

    def admin(m):
        return m in org_admins or (contained and m in proj_admins)

    def add(principal, how, expl, gap, why=""):
        if gap == ACC_EXPECTED:
            out["expected"] += 1
            return
        out["rows"].append({"compte": e, FUNCTION_COL: function_label(x), "principal": principal, "voie d'accès": how,
                            "exploitation": f"{expl} ; {why}" if why else expl, "écart": gap})

    def member_path(m, how, caps, cond):
        if c.is_service_agent(m) or m == f"serviceAccount:{e}" or m.startswith(sareach.SKIP_MEMBERS):
            return
        xp = sareach.exploit(c, m, caps, local)
        if xp is None or xp[2] in ("délégation", "oidc") or not (cond or xp[1]):
            return
        if admin(m):
            out["admins"] += 1
        elif cond:
            add(m, how, xp[0], ACC_COND)
        elif whole_pool(m):
            add(m, how, xp[0], ACC_GUARD, WHY_POOL)
        else:
            add(m, how, xp[0], ACC_EXPECTED if expected_accessor(c, x, m) else ACC_UNEXPECTED)

    pol = c.opt(f"iam.sa_iam:{e}")
    if pol is None:
        pol = c.opt(f"iam.ext_sa_iam:{e}")
    out["unread_policy"] = pol is None
    for b in (pol or {}).get("bindings") or []:
        role = str(b.get("role") or "")
        caps = (sareach.role_caps(c, role) or set()) - {sareach.OIDC}
        active, cond = sareach._active(c, b)
        if caps and active:
            for m in sorted(str(y) for y in b.get("members") or []):
                member_path(m, f"politique du compte : {role}", caps, cond)
    for b in _bindings(c):
        if b["scope"] == "projet" and not local:
            continue  # permissions du projet audité : comptes de ce projet seulement
        caps = (sareach.role_perms_x(c, b["role"]) & set(sareach.SA_CAPS)) - {sareach.OIDC}
        if caps:
            member_path(b["member"], f"{b['scope']} : {b['role']}", caps, b["condition"])
    for s in sareach.service_edges(c):
        if s["to"] != e or s["from"] == f"serviceAccount:{e}":
            continue
        how = f"{sareach.TECHS[s['tech']][0]} ; {neutral(s['res'])}"
        if admin(s["from"]):
            out["admins"] += 1
        elif s["cond"] or s["limited"]:
            add(s["from"], how, EXPL_RESOURCE, ACC_COND)
        else:
            add(s["from"], how, EXPL_RESOURCE, ACC_EXPECTED if expected_accessor(c, x, s["from"]) or
                access_expectation(c, s["from"], e) else ACC_UNEXPECTED)
    acc = x["decl"].get("access") or []
    for w in sareach.workloads(c)[0]:
        if w["sa"] == e and not set(w["techs"]) & set(PIPE_TECHS):
            label = f"charge de travail {neutral(w['label'])}"
            add(CODE_ON, label, sareach.EXPL_TOKEN, ACC_EXPECTED if any(glob(a, neutral(w["label"])) for a in acc)
                else ACC_GUARD, WHY_WORKLOAD)
    dflt = sareach.build_default_sa(c)
    for t in c.opt("cloudbuild.triggers") or []:
        if t.get("disabled") or _trigger_sa(t, dflt) != e:
            continue
        ev, gap, why = _trigger_access(t)
        add(ev, f"déclencheur {t.get('name') or t.get('id') or ''}", EXPL_BUILD, gap, why)
    kd = c.opt(f"iam.sa_keys:{e}")
    out["unread_keys"] = kd is None
    for k in (kd or {}).get("keys") or []:
        if not k.get("disabled"):
            add(KEY_HOLDER, f"clé {last(str(k.get('name') or ''))[:12]}", sareach.EXPL_KEY, ACC_GUARD, WHY_KEY)
    # une ligne par principal et par écart : voies d'accès et exploitations regroupées
    grouped = {}
    for r in out["rows"]:
        g = grouped.setdefault((r["principal"], r["écart"]), {**r, "voie d'accès": [], "exploitation": []})
        for k in ("voie d'accès", "exploitation"):
            if r[k] not in g[k]:
                g[k].append(r[k])
    out["rows"] = sorted(({**g, "voie d'accès": " | ".join(g["voie d'accès"]),
                           "exploitation": " | ".join(g["exploitation"])} for g in grouped.values()),
                         key=lambda r: (ACC_ORDER.index(r["écart"]), r["principal"]))
    return out


# --------------------------------------------------------------------------- restitution
def conf_text(x) -> str:
    return CONF_LABEL[x["conf"]]


def evaluated_notes(xs) -> list:
    by = {}
    for x in xs:
        by.setdefault(x["profile"], []).append(x)
    return ["Comptes évalués : " + ", ".join(f"{len(v)} {PROFILES[k]['label']}" for k, v in sorted(by.items())) +
            (f" ; {sum(1 for x in xs if x['conf'] == CONF_MED)} classé(s) avec une confiance moyenne"
             if any(x["conf"] == CONF_MED for x in xs) else "") + " (classification : IAM-020)."]


def relief_notes(n_high, medium) -> list:
    """Notes d'un contrôle dont des lignes sont retirées (n_high) ou conservées sans être comptées (medium : comptes)."""
    out = []
    if n_high:
        out.append(f"{n_high} ligne(s) retirée(s) : droits ou accès attendus pour la fonction de comptes à privilèges "
                   "légitimes (Terraform, CI/CD, outils), classés par IAM-020 ; leurs écarts sont dans PE-006 et "
                   "PE-007.")
    if medium:
        accts = sorted(set(medium))
        out.append(f"Lignes probablement attendues, non comptées (fonction déduite avec une confiance moyenne) : "
                   f"{', '.join(accts[:6])}" + (f" (+{len(accts) - 6})" if len(accts) > 6 else "") +
                   " ; à confirmer dans la fiche de mission (identity_profiles).")
    return out


def candidate_notes(c) -> list:
    """Comptes à qualifier (nom ou forme évoquant le déploiement, sans indice d'usage concordant)."""
    low = [x["email"] for x in accounts(c) if x["conf"] == CONF_LOW]
    if not low:
        return []
    return [f"Comptes à qualifier (nom ou droits évoquant le déploiement, sans indice d'usage) : {', '.join(low[:8])}"
            + (f" (+{len(low) - 8})" if len(low) > 8 else "") +
            " ; les déclarer dans la fiche de mission (identity_profiles) pour les évaluer."]


def proposals(ctxs) -> dict:
    """Propositions pour la fiche de mission (--init-mission avec des collectes) : comptes classés avec une confiance
    moyenne ou faible, à confirmer (why) ou à supprimer ; indices et confiance pour mémoire (clés « _ »)."""
    out, sure = {}, set()
    for c in ctxs:
        for x in accounts(c):
            if x["declared"] or x["conf"] == CONF_HIGH:
                sure.add(x["email"])  # fonction établie dans au moins un projet
            elif x["email"] not in out:
                out[x["email"]] = {"profile": x["profile"], "why": "", "_confiance": conf_text(x),
                                   "_indices": " ; ".join(x["reasons"])}
    return {k: out[k] for k in sorted(out) if k not in sure}


def unmatched(c) -> list:
    """Déclarations de la fiche de mission qui ne correspondent à aucun compte de la collecte."""
    known = known_sas(c)
    return [k for k in (c.profiles or {}) if not any(glob(norm_member(k), e) for e in known)]


def unmatched_notes(c) -> list:
    um = unmatched(c)
    return [f"Déclarations sans compte correspondant dans ce projet : {', '.join(um[:8])}" +
            (f" (+{len(um) - 8})" if len(um) > 8 else "") + "."] if um else []
