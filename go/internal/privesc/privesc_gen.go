// Code généré par tools/gen_from_python.py à partir du gcpaudit Python. NE PAS MODIFIER.

package privesc

var dangerousList = []KV{
	{"resourcemanager.projects.setIamPolicy", "Modifier la politique IAM du projet (s'octroyer roles/owner)"},
	{"resourcemanager.folders.setIamPolicy", "Modifier la politique IAM d'un dossier"},
	{"resourcemanager.organizations.setIamPolicy", "Modifier la politique IAM de l'organisation"},
	{"iam.serviceAccounts.setIamPolicy", "S'octroyer TokenCreator / ServiceAccountUser sur n'importe quel SA"},
	{"iam.serviceAccounts.getAccessToken", "Générer un jeton OAuth au nom de n'importe quel SA du projet"},
	{"iam.serviceAccounts.getOpenIdToken", "Générer un jeton OIDC au nom d'un SA (services protégés par IAP/Run)"},
	{"iam.serviceAccounts.signBlob", "Signer un JWT au nom d'un SA -> jeton d'accès"},
	{"iam.serviceAccounts.signJwt", "Signer un JWT au nom d'un SA -> jeton d'accès"},
	{"iam.serviceAccounts.implicitDelegation", "Chaîne de délégation vers d'autres SA"},
	{"iam.serviceAccountKeys.create", "Créer une clé JSON persistante pour un SA"},
	{"iam.roles.update", "Ajouter des permissions à un rôle personnalisé déjà attribué"},
	{"iam.roles.create", "Créer un rôle personnalisé (combiné à setIamPolicy)"},
	{"orgpolicy.policy.set", "Désactiver des contraintes d'organisation (clés SA, domaines, IP publiques...)"},
	{"compute.projects.setCommonInstanceMetadata", "Injecter une clé SSH/startup-script projet -> toutes les VM et leurs SA"},
	{"compute.instances.setMetadata", "Injecter une clé SSH/startup-script sur une VM -> jeton du SA de la VM"},
	{"compute.instances.osAdminLogin", "Connexion root OS Login sur les VM -> jeton du SA de la VM"},
	{"storage.hmacKeys.create", "Créer une clé HMAC Cloud Storage pour un SA"},
	{"secretmanager.versions.access", "Lire la valeur de tous les secrets du projet"},
	{"deploymentmanager.deployments.create", "Déployer des ressources avec le SA Google APIs (Editor)"},
	{"cloudbuild.builds.create", "Lancer un build avec le SA Cloud Build (souvent très privilégié)"},
	{"container.clusters.getCredentials", "Obtenir un kubeconfig des clusters GKE"},
	{"apikeys.keys.create", "Créer des clés d'API"},
}

var actasList = []KV{
	{"compute.instances.create", "Créer une VM rattachée à un SA privilégié"},
	{"cloudfunctions.functions.create", "Déployer une fonction avec un SA privilégié"},
	{"cloudfunctions.functions.update", "Mettre à jour une fonction avec un SA privilégié"},
	{"run.services.create", "Déployer un service Cloud Run avec un SA privilégié"},
	{"run.jobs.create", "Créer un job Cloud Run avec un SA privilégié"},
	{"composer.environments.create", "Créer un environnement Composer avec un SA privilégié"},
	{"dataproc.clusters.create", "Créer un cluster Dataproc avec un SA privilégié"},
	{"dataflow.jobs.create", "Lancer un job Dataflow avec un SA privilégié"},
	{"notebooks.instances.create", "Créer un notebook Vertex AI avec un SA privilégié"},
	{"aiplatform.customJobs.create", "Lancer un custom job Vertex AI avec un SA privilégié"},
	{"run.services.update", "Remplacer l'image d'un service Cloud Run -> jeton de son SA"},
	{"cloudscheduler.jobs.create", "Planifier un appel HTTP authentifié avec un SA privilégié"},
	{"run.jobs.update", "Remplacer l'image ou le SA d'un job Cloud Run -> jeton de son SA"},
	{"compute.instances.setServiceAccount", "Rattacher un SA privilégié à une VM existante"},
	{"cloudbuild.builds.create", "Lancer un build avec un SA choisi (--service-account)"},
	{"appengine.versions.create", "Déployer une version App Engine avec un SA privilégié"},
	{"workflows.workflows.create", "Créer un workflow exécuté avec un SA privilégié"},
}

var impersonationList = []KV{
	{"roles/iam.serviceAccountTokenCreator", "génération de jetons (impersonation directe)"},
	{"roles/iam.serviceAccountOpenIdTokenCreator", "génération de jetons OIDC (services protégés par IAM / IAP)"},
	{"roles/iam.serviceAccountUser", "actAs (rattacher le SA à une ressource)"},
	{"roles/iam.serviceAccountKeyAdmin", "création de clés"},
	{"roles/iam.workloadIdentityUser", "impersonation via Workload Identity"},
	{"roles/iam.serviceAccountAdmin", "modification de la politique IAM du SA"},
	{"roles/owner", "tous droits"},
	{"roles/editor", "actAs / clés"},
}

var ImpersonationPerms = []string{"iam.serviceAccounts.getAccessToken", "iam.serviceAccounts.signBlob", "iam.serviceAccounts.signJwt", "iam.serviceAccounts.getOpenIdToken", "iam.serviceAccounts.implicitDelegation", "iam.serviceAccounts.actAs", "iam.serviceAccountKeys.create", "iam.serviceAccounts.setIamPolicy"}

var PolicyPerms = []string{"resourcemanager.projects.setIamPolicy", "resourcemanager.folders.setIamPolicy", "resourcemanager.organizations.setIamPolicy"}

var VmPerms = []string{"compute.projects.setCommonInstanceMetadata", "compute.instances.setMetadata", "compute.instances.osAdminLogin"}

var SecretPerms = []string{"secretmanager.versions.access"}

var SaPerms = []string{"iam.serviceAccounts.setIamPolicy", "iam.serviceAccounts.getAccessToken", "iam.serviceAccounts.signBlob", "iam.serviceAccounts.signJwt", "iam.serviceAccounts.implicitDelegation", "iam.serviceAccountKeys.create", "storage.hmacKeys.create", "iam.serviceAccounts.getOpenIdToken", "cloudbuild.builds.create", "deploymentmanager.deployments.create"}

var Capabilities = []Cap{
	{"politique", []string{"resourcemanager.projects.setIamPolicy", "resourcemanager.folders.setIamPolicy", "resourcemanager.organizations.setIamPolicy"},
		"Peut modifier les droits d'accès et s'attribuer n'importe quel rôle, propriétaire compris",
		"modifier les droits d'accès"},
	{"vm", []string{"compute.projects.setCommonInstanceMetadata", "compute.instances.setMetadata", "compute.instances.osAdminLogin"},
		"Peut prendre la main sur les VM (clé SSH, script de démarrage, connexion OS Login administrateur) et utiliser leurs comptes de service",
		"prendre la main sur les VM"},
	{"roles", []string{"iam.roles.create", "iam.roles.update"},
		"Peut créer des rôles personnalisés ou ajouter des permissions à des rôles déjà attribués",
		"modifier des rôles personnalisés"},
	{"garde-fous", []string{"orgpolicy.policy.set"},
		"Peut désactiver des garde-fous de l'organisation (politiques d'organisation : clés de comptes de service, domaines autorisés, IP publiques…)",
		"désactiver des garde-fous"},
	{"gke", []string{"container.clusters.getCredentials"},
		"Peut obtenir les identifiants de connexion des clusters GKE",
		"se connecter aux clusters GKE"},
	{"cles", []string{"apikeys.keys.create"},
		"Peut créer des clés d'API",
		"créer des clés d'API"},
	{"secrets", []string{"secretmanager.versions.access"},
		"Peut lire la valeur des secrets (Secret Manager)",
		"lire les secrets"},
	{"hmac", []string{"storage.hmacKeys.create"},
		"Peut créer des clés HMAC pour les comptes de service et accéder à Cloud Storage avec leurs droits",
		"accéder à Cloud Storage avec les droits de comptes de service"},
	{"comptes", []string{"iam.serviceAccounts.setIamPolicy", "iam.serviceAccounts.getAccessToken", "iam.serviceAccounts.signBlob", "iam.serviceAccounts.signJwt", "iam.serviceAccounts.implicitDelegation", "iam.serviceAccountKeys.create"},
		"Peut obtenir les droits d'autres comptes de service (jeton, clé, ou en s'accordant le droit de les utiliser)",
		"obtenir les droits d'autres comptes de service"},
	{"code", []string{"cloudbuild.builds.create", "deploymentmanager.deployments.create"},
		"Peut exécuter du code avec l'identité d'un compte de service",
		"exécuter du code avec l'identité d'un compte de service"},
	{"oidc", []string{"iam.serviceAccounts.getOpenIdToken"},
		"Peut obtenir des jetons d'identité (OIDC) de comptes de service pour appeler les services qui leur font confiance (Cloud Run, Cloud Functions, IAP), sans accès aux API Google",
		"appeler des services au nom de comptes de service"},
}

var productsList = []KV{
	{"cloudbuild", "Cloud Build"},
	{"deploymentmanager", "Deployment Manager"},
	{"compute", "Compute Engine"},
	{"cloudfunctions", "Cloud Functions"},
	{"run", "Cloud Run"},
	{"appengine", "App Engine"},
	{"composer", "Cloud Composer"},
	{"dataproc", "Dataproc"},
	{"dataflow", "Dataflow"},
	{"notebooks", "Vertex AI Workbench"},
	{"aiplatform", "Vertex AI"},
	{"cloudscheduler", "Cloud Scheduler"},
	{"workflows", "Workflows"},
}

var reachList = []KV{
	{"politique", "politique IAM (administration complète)"},
	{"vm", "VM (root, jeton de leur compte de service)"},
	{"roles", "rôles personnalisés (ajout de permissions)"},
	{"garde-fous", "garde-fous de l'organisation"},
	{"gke", "clusters GKE"},
	{"cles", "clés d'API"},
	{"secrets", "secrets du projet"},
	{"hmac", "données Cloud Storage (clés HMAC de comptes de service)"},
	{"oidc", "services appelés au nom de comptes de service (jeton OIDC)"},
}

var FullReach = []string{"politique", "vm", "roles"}

var LimitedReach = []string{"gke", "secrets", "hmac", "cles"}

var SaReach = []string{"comptes", "code"}

const (
	Actas          = "iam.serviceAccounts.actAs"
	Confirm        = " (à confirmer)"
	Conditional    = " (sous condition IAM)"
	Likely         = " (fonction à confirmer)"
	LimitPattern   = "[ \\t\\r\\n]*\\(?[ \\t\\r\\n]*api\\.getAttribute\\([ \\t\\r\\n]*['\\\"]iam\\.googleapis\\.com/modifiedGrantsByRole['\\\"][ \\t\\r\\n]*,[ \\t\\r\\n]*\\[[ \\t\\r\\n]*\\][ \\t\\r\\n]*\\)[ \\t\\r\\n]*\\.hasOnly\\([ \\t\\r\\n]*\\[([^\\]]*)\\][ \\t\\r\\n]*\\)[ \\t\\r\\n]*\\)?[ \\t\\r\\n]*"
	LimitSpace     = " \t\r\n"
	LimitedEsc     = "Peut s'attribuer des rôles d'élévation permis par une condition IAM"
	LimitedUnknown = "Peut s'attribuer les seuls rôles permis par une condition IAM (définitions non lues)"
	BuildPerm      = "cloudbuild.builds.create"
	GuardCap       = "garde-fous"
	DmPerm         = "deploymentmanager.deployments.create"
	ReachPolicy    = "politique IAM (administration complète)"
	ReachVm        = "VM (root, jeton de leur compte de service)"
	ReachRoles     = "rôles personnalisés (ajout de permissions)"
	ReachGuard     = "garde-fous de l'organisation"
	ReachGke       = "clusters GKE"
	ReachApikeys   = "clés d'API"
	ReachSecrets   = "secrets du projet"
	ReachHmac      = "données Cloud Storage (clés HMAC de comptes de service)"
	ReachOidc      = "services appelés au nom de comptes de service (jeton OIDC)"
	ReachSAPriv    = "compte de service privilégié"
	ReachSALow     = "comptes de service sans rôle élevé"
	ReachSAUnknown = "comptes de service (privilèges non lus)"
	ReachLimited   = "rôles permis par une condition IAM"
)
