package model

// Portage de gcpaudit/profiles.py : fonction des comptes de service et droits attendus. Le moteur classe chaque
// compte (Terraform de fondation ou de projet, pipeline applicatif, outil de lecture, compte d'urgence, compte
// d'exécution) d'après ses usages, la forme de ses droits et son nom ; les droits attendus pour sa fonction sortent
// des autres contrôles, PE-006 signale les droits au-delà, PE-007 les accès au compte en dehors de son pipeline,
// IAM-020 la classification. Une déclaration de la fiche de mission (identity_profiles) l'emporte.

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"gcpaudit/internal/cvss"
	"gcpaudit/internal/j"
	"gcpaudit/internal/privesc"
)

// niveaux des droits (portée d'une liaison)
var highLevels = []string{"organisation", "dossier"}
var levelSets = map[string][]string{"all": {"organisation", "dossier", "projet", "ressource"},
	"fold": {"dossier", "projet", "ressource"}, "proj": {"projet", "ressource"}, "res": {"ressource"}}

// ------------------------------------------------------------------ catégories de droits

// CatOrder : catégories de droits, dans l'ordre d'affichage (CATEGORIES Python).
var CatOrder = []string{"base", "iam", "comptes", "garde-fous", "structure", "donnees", "deploiement", "administration"}

// Categories : libellés des catégories.
var Categories = map[string]string{
	"base":           "rôle de base Owner ou Editor",
	"iam":            "administration des accès IAM",
	"comptes":        "usage d'autres comptes de service",
	"garde-fous":     "modification des garde-fous de sécurité",
	"structure":      "modification de la structure de l'organisation",
	"donnees":        "lecture de données",
	"deploiement":    "exécution de code : déploiement et contrôle des charges de travail",
	"administration": "administration d'un service",
}

// permissions sensibles par catégorie (une permission appartient à la première catégorie qui la cite)
var catPerms = map[string][]string{
	"iam": {"resourcemanager.projects.setIamPolicy", "resourcemanager.folders.setIamPolicy",
		"resourcemanager.organizations.setIamPolicy", "iam.roles.create", "iam.roles.update", "iam.roles.delete",
		"iam.roles.undelete", "iam.workloadIdentityPools.create", "iam.workloadIdentityPools.update",
		"iam.workloadIdentityPoolProviders.create", "iam.workloadIdentityPoolProviders.update",
		"privilegedaccessmanager.entitlements.create", "privilegedaccessmanager.entitlements.update"},
	"comptes": append(append([]string{}, saToken...), saSetPol, saKey, saActAs, saDeleg, "storage.hmacKeys.create",
		"apikeys.keys.create"),
	"garde-fous": {"orgpolicy.policy.set", "orgpolicy.policies.create", "orgpolicy.policies.update",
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
		"securitycenter.findings.setMute", "serviceusage.services.disable"},
	"structure": {"resourcemanager.projects.create", "resourcemanager.projects.delete",
		"resourcemanager.projects.move", "resourcemanager.projects.undelete",
		"resourcemanager.folders.create", "resourcemanager.folders.delete", "resourcemanager.folders.move",
		"resourcemanager.folders.undelete", "billing.resourceAssociations.create",
		"billing.accounts.update"},
	"donnees": {"secretmanager.versions.access", "cloudkms.cryptoKeyVersions.useToDecrypt", "bigquery.tables.getData",
		"bigquery.tables.export", "spanner.databases.read", "spanner.databases.select",
		"datastore.entities.get", "bigtable.tables.readRows", "pubsub.subscriptions.consume",
		"logging.privateLogEntries.list", "storage.objects.get", "cloudsql.instances.export"},
	"deploiement": deployPerms(),
}

// deployPerms : permissions de création avec actAs, techniques de rebond par les ressources et quelques permissions
// de déploiement, hors écriture d'objets Cloud Storage (triées).
func deployPerms() []string {
	s := j.Set{}
	for _, kv := range privesc.ActasCombos {
		s.Add(kv.K)
	}
	for _, t := range SATechs {
		for _, alt := range t.Alts {
			s.Add(alt...)
		}
	}
	s.Add("container.clusters.getCredentials", "artifactregistry.repositories.uploadArtifacts",
		"compute.instances.setServiceAccount")
	delete(s, "storage.objects.create")
	delete(s, "storage.objects.delete")
	return s.Sorted()
}

var adminVerbs = j.SetOf("delete", "setIamPolicy")
var permCat = func() map[string]string {
	out := map[string]string{}
	for _, k := range CatOrder {
		for _, p := range catPerms[k] {
			if _, ok := out[p]; !ok {
				out[p] = k
			}
		}
	}
	return out
}()

// ------------------------------------------------------------------ profils

// ProfileDef : fonction d'un compte. Allow : catégorie -> niveaux autorisés (« all », « fold », « proj », « res ») ;
// Cibles : comptes de service qu'il peut utiliser (toutes, deployees, declarees, aucune) ; Privileged : fonction à
// privilèges légitimes ; Env : un compte d'un projet hors production n'a pas de droits sur la production. Terraform
// d'entité : compte d'une entité ou d'un tenant, droits sur son dossier ; à l'organisation, seulement sous condition
// sur le tag de ce dossier.
type ProfileDef struct {
	Label      string
	Allow      map[string]string
	Cibles     string
	Privileged bool
	Env        bool
}

// ProfileOrder : profils dans l'ordre de PROFILES.
var ProfileOrder = []string{"iac-fondation", "iac-entite", "iac-projet", "cicd-app", "inventaire-securite",
	"break-glass", "runtime", "personnalise"}

var Profiles = map[string]ProfileDef{
	"iac-fondation": {"Terraform de fondation", map[string]string{"iam": "all", "comptes": "all", "garde-fous": "all",
		"structure": "all", "donnees": "all", "deploiement": "all", "administration": "all"}, "toutes", true, true},
	"iac-entite": {"Terraform d'entité", map[string]string{"iam": "fold", "comptes": "fold", "garde-fous": "fold",
		"structure": "fold", "donnees": "fold", "deploiement": "fold", "administration": "fold"}, "toutes", true, true},
	"iac-projet": {"Terraform de projet", map[string]string{"iam": "proj", "comptes": "proj", "donnees": "proj",
		"deploiement": "proj", "administration": "proj"}, "toutes", true, true},
	"cicd-app": {"pipeline de déploiement applicatif", map[string]string{"comptes": "res", "donnees": "res",
		"deploiement": "proj", "administration": "proj"}, "deployees", true, true},
	"inventaire-securite": {"outil de lecture (inventaire, sécurité, supervision)", map[string]string{}, "aucune", true,
		false},
	"break-glass": {"compte d'urgence", func() map[string]string {
		out := map[string]string{}
		for _, k := range CatOrder {
			out[k] = "all"
		}
		return out
	}(), "toutes", true, false},
	"runtime":      {"compte d'exécution", map[string]string{"donnees": "proj", "administration": "proj"}, "declarees", false, true},
	"personnalise": {"profil personnalisé (rôles déclarés)", map[string]string{}, "declarees", true, false},
}

var declKeys = []string{"profile", "why", "roles", "projects", "act_as", "access"}

const (
	ConfDecl = "déclarée"
	ConfHigh = "élevée"
	ConfMed  = "moyenne"
	ConfLow  = "faible"
)

var confLabel = map[string]string{ConfDecl: "déclarée (fiche de mission)", ConfHigh: "élevée", ConfMed: "moyenne",
	ConfLow: "faible (à qualifier)"}

// niveaux de retrait des droits attendus ("" : aucun)
const (
	ReliefHigh   = "high"
	ReliefMedium = "medium"
)

// ------------------------------------------------------------------ indices de nom

type wordList struct {
	list []string
	set  j.Set
}

func words(ws ...string) wordList { return wordList{ws, j.SetOf(ws...)} }

var (
	IACWords = words("terraform", "tf", "tfe", "tfc", "iac", "terragrunt", "tofu", "opentofu", "pulumi", "crossplane",
		"cnrm", "kcc", "configconnector", "atlantis", "spacelift", "provisioner", "infra", "infrastructure", "bootstrap",
		"seed", "foundation", "foundations", "fondation", "landingzone", "lz")
	cicdWords = words("ci", "cd", "cicd", "deploy", "deployer", "deployment", "build", "builder", "cloudbuild",
		"pipeline", "pipelines", "github", "gh", "gha", "gitlab", "jenkins", "argo", "argocd", "flux", "fluxcd",
		"spinnaker", "tekton", "circleci", "azdo", "bitbucket", "release", "clouddeploy", "skaffold", "harness",
		"octopus", "codefresh", "buildkite", "drone", "concourse", "teamcity", "bamboo", "runner", "ansible",
		"automation", "devops")
	runtimeWords = words("runtime", "run", "cloudrun", "app", "apps", "api", "svc", "worker", "backend", "frontend",
		"front", "web", "ui", "job", "jobs", "cron", "func", "function", "functions", "batch", "consumer", "producer",
		"gke", "node", "nodes", "workload", "compute", "vm", "invoker", "scheduler")
	toolWords = words("scanner", "scan", "inventory", "inventaire", "asset", "assets", "cspm", "cnapp", "audit",
		"auditor", "security", "secops", "soc", "siem", "scc", "wiz", "prisma", "orca", "lacework", "sysdig", "tenable",
		"qualys", "crowdstrike", "splunk", "datadog", "dynatrace", "newrelic", "grafana", "elastic", "chronicle",
		"readonly", "reader", "viewer", "monitoring", "observability", "finops", "steampipe", "prowler", "forseti",
		"scoutsuite")
	urgentWords     = words("breakglass", "break", "glass", "emergency", "urgence", "firefighter")
	foundationWords = words("org", "organization", "organisation", "root", "seed", "bootstrap", "foundation",
		"foundations", "fondation", "landing", "landingzone", "lz")
	seedWords = words("seed", "bootstrap", "cicd", "ci", "cd", "iac", "terraform", "tf", "automation", "deploy",
		"pipeline", "pipelines", "devops", "build", "builds", "infra", "management", "mgmt", "tooling", "admin")
)

// indices de nom, dans l'ordre de HINTS
var hintOrder = []string{"iac", "cicd", "runtime", "outil", "urgence"}
var hints = map[string]wordList{"iac": IACWords, "cicd": cicdWords, "runtime": runtimeWords, "outil": toolWords,
	"urgence": urgentWords}

// domaines d'un compte Terraform spécialisé (mot du nom) : mots, catégories et services attendus, permissions attendues
// en plus (exacte, préfixe finissant par « . », suffixe commençant par « * »). Calibrés sur les rôles prédéfinis de
// Google de chaque domaine (leurs permissions sensibles y entrent toutes, hors lecture de données des rôles de clés et
// de secrets) et sur les comptes d'étape des fondations de référence de Google (terraform-example-foundation, Cloud
// Foundation Fabric FAST). « hub » n'est pas un mot du réseau (Analytics Hub, API hub, data hub).
type domainDef struct {
	words    wordList
	cats     []string
	services []string
	extra    []string
}

var domainOrder = []string{"iam", "network", "security", "logging", "billing", "projects"}
var domains = map[string]domainDef{
	"iam": {words("iam", "identity", "identities", "idp", "rbac"), []string{"iam", "comptes", "garde-fous", "administration"},
		[]string{"iam", "iamcredentials", "privilegedaccessmanager", "orgpolicy", "resourcemanager", "cloudidentity",
			"essentialcontacts", "accesscontextmanager"},
		[]string{"*.setIamPolicy", "logging.privateLogEntries.list"}},
	"network": {words("network", "networks", "networking", "net", "nw", "vpc", "svpc", "dns", "firewall", "fw",
		"interconnect", "connectivity", "spoke", "xpn", "sharedvpc", "vpn"), []string{"garde-fous", "administration"},
		[]string{"compute", "dns", "networkconnectivity", "networksecurity", "networkservices", "networkmanagement",
			"vpcaccess", "servicenetworking", "servicedirectory", "ids", "accesscontextmanager", "certificatemanager",
			"orgpolicy"}, nil},
	"security": {words("security", "sec", "secops", "scc", "kms", "guardrails", "compliance"),
		[]string{"iam", "garde-fous", "administration"},
		[]string{"securitycenter", "securitycentermanagement", "securityposture", "cloudkms", "orgpolicy",
			"accesscontextmanager", "iam", "logging", "binaryauthorization", "containeranalysis", "privateca",
			"websecurityscanner", "cloudsecurityscanner", "cloudsecuritycompliance", "assuredoss", "dspm", "modelarmor",
			"cloudasset", "dlp", "secretmanager"},
		[]string{"compute.firewallPolicies.", "compute.regionFirewallPolicies.", "compute.firewalls.",
			"compute.securityPolicies.", "compute.regionSecurityPolicies.", "compute.sslCertificates.",
			"compute.regionSslCertificates.", "compute.sslPolicies.", "compute.regionSslPolicies.",
			"compute.packetMirrorings.", "compute.globalOperations.", "compute.regionOperations.",
			"logging.privateLogEntries.list"}},
	"logging": {words("log", "logs", "logging", "monitoring", "observability", "obs"), []string{"garde-fous", "administration"},
		[]string{"logging", "monitoring", "cloudtrace", "errorreporting", "observability", "bigquery", "storage",
			"pubsub", "cloudprofiler"},
		[]string{"logging.privateLogEntries.list"}},
	"billing": {words("billing", "finops", "budget", "budgets"), []string{"structure", "administration"},
		[]string{"billing", "billingbudgets", "resourcemanager", "consumerprocurement"},
		[]string{"logging.privateLogEntries.list", "serviceusage.services.disable"}},
	"projects": {words("factory", "pf", "vending", "projectfactory"), []string{"structure", "iam", "comptes", "administration"},
		[]string{"resourcemanager", "billing", "serviceusage", "iam", "compute", "essentialcontacts"},
		[]string{"serviceusage.services.disable"}},
}

// droits de tout compte Terraform, quel que soit son domaine (comptes d'étape des fondations de référence de Google) :
// création des projets qu'il gère, rattachement à la facturation, liaison des tags
var iacCommon = j.SetOf("resourcemanager.projects.create", "billing.resourceAssociations.create",
	"resourcemanager.tagValueBindings.create", "resourcemanager.tagValueBindings.delete")

// administrateur du VPC partagé (documentation Google) : compute.xpnAdmin et resourcemanager.projectIamAdmin à
// l'organisation ou sur un dossier
const (
	xpnHost = "compute.organizations.enableXpnHost"
	xpnIAM  = "resourcemanager.projects.setIamPolicy"
)

// état Terraform dans le projet d'origine du compte : services des rôles prédéfinis storage.*
var stateServices = j.SetOf("storage", "storagebatchoperations")

// fonctions dont les données Cloud Storage du projet d'origine (projet du pipeline : sources des builds, journaux,
// artefacts, état Terraform) sont attendues au niveau du projet, comme dans la fondation de référence de Google
// (terraform-example-foundation, app_infra_pipeline_cb : storage.objectAdmin sur le projet du pipeline)
var homeDataProfiles = j.SetOf("cicd-app")

// usages d'un compte dans ce projet qui en donnent le jeton (déclencheur, charge de travail) : ses droits ailleurs
// partent aussi de ce projet
var runKinds = j.SetOf("trigger", "workload")

// comptes par défaut de Google : leur domaine dit leur fonction
var defaultDomains = map[string][]string{"cloudbuild.gserviceaccount.com": {"cloudbuild"},
	"developer.gserviceaccount.com": {"compute"}, "appspot.gserviceaccount.com": {"app"}}

// ressources des pipelines (déclencheurs, builds, Deployment Manager) : pas une charge de travail d'exécution
var pipeTechs = j.SetOf("trigger", "build-legacy", "build-default", "dm")

var wifRe = regexp.MustCompile(`^(principal|principalSet)://iam\.googleapis\.com/projects/[^/]+/locations/[^/]+/` +
	`workloadIdentityPools/([^/]+)/(.*)$`)
var gkeWIRe = regexp.MustCompile(`^serviceAccount:([^\[\]]+)\.svc\.id\.goog\[([^/\]]*)/([^\]]*)\]$`)
var gkeSubjectRe = regexp.MustCompile(`^subject/ns/([^/]+)/sa/(.+)$`)

const (
	ShapeFoundation = "droits sur l'IAM, les garde-fous ou la structure à l'organisation ou sur un dossier"
	ShapeProject    = "administration IAM du projet"
	ShapeCICD       = "droits de déploiement sans administration des accès"
	ShapeRead       = "lecture seule à l'organisation ou sur un dossier"
)

// écarts (colonne « écart » de PE-006), dans l'ordre d'affichage ; ceux de FailGaps font échouer PE-006
const (
	GapProfile   = "hors profil"
	GapScope     = "portée excessive"
	GapPerimeter = "hors périmètre"
	GapTarget    = "cible privilégiée"
	GapDomain    = "hors domaine (à vérifier)"
	GapCond      = "sous condition IAM (à vérifier)"
	GapUnknown   = "à vérifier (définition du rôle non lue)"
	gapExpected  = "attendu"
	gapNeutral   = "non sensible"
)

var gapOrder = []string{GapProfile, GapScope, GapPerimeter, GapTarget, GapDomain, GapCond, GapUnknown}

// Verdicts d'un droit au regard de la fonction du compte (colonne « verdict ») ; colonnes de la fonction du compte.
const (
	Expected          = gapExpected
	ProbablyExpected  = "probablement attendu"
	NeutralVerdict    = gapNeutral
	FunctionCol       = "fonction du compte"
	TargetFunctionCol = "fonction du compte cible"
	VerdictCol        = "verdict"
	fnDeclared        = " (fiche de mission)"
	fnProbable        = " (probable)"
	fnWorkload        = " (attaché à une charge de travail)"
	fnLow             = " (à qualifier)"
)

// verdictOrder : verdicts d'un droit, du plus grave au moins grave (constat regroupant plusieurs droits : le plus
// grave).
var verdictOrder = []string{GapProfile, GapScope, GapPerimeter, GapTarget, GapCond, GapDomain, GapUnknown,
	ProbablyExpected, gapNeutral, gapExpected}

// FailGaps : écarts qui font échouer PE-006.
var FailGaps = j.SetOf(GapProfile, GapScope, GapPerimeter, GapTarget)
var levelText = map[string]string{"proj": "attendu au niveau du projet ou d'une ressource",
	"res":  "attendu au niveau d'une ressource",
	"fold": "attendu sur le dossier de son entité, ou à l'organisation sous condition sur le tag de ce dossier"}

const (
	WhyEnv          = "compte d'un projet hors production doté de droits sur ce projet de production"
	WhyEnvName      = "compte hors production d'après son nom et doté de droits sur ce projet de production"
	WhyTarget       = "compte de service privilégié qu'il ne déploie pas"
	WhyUnknown      = "définition du rôle non lue"
	WhyTargetExcess = "compte d'exécution qui dépasse lui-même sa fonction"
	WhyConflict     = "compte de déploiement attaché à une charge de travail : aucun droit retiré"
)

// accès (colonne « écart » de PE-007)
const (
	AccExpected   = "prévu"
	AccUnexpected = "non prévu"
	AccGuard      = "garde-fou absent"
	AccCond       = "sous condition IAM (à vérifier)"
	AccCheck      = "à vérifier"
)

var accOrder = []string{AccGuard, AccUnexpected, AccCheck, AccCond}

// AccFail : accès qui font échouer PE-007.
var AccFail = j.SetOf(AccGuard, AccUnexpected)

const (
	WhyPool      = "pool d'identités fédérées entier"
	WhyKey       = "identifiant permanent utilisable hors du pipeline"
	WhyWorkload  = "tout code exécuté sur la ressource obtient le jeton du compte"
	WhyAnyBranch = "exécuté pour toute branche ou tout tag poussé sans revue de code"
	WhyPR        = "code d'une pull request exécuté sans approbation ni commentaire de contrôle"
	WhyPubsub    = "quiconque peut publier sur le sujet lance le build"
	WhyWebhook   = "quiconque détient l'URL et la clé du webhook lance le build"
	ExplBuild    = "code exécuté avec le compte"
	ExplResource = "rebond par la ressource"
	KeyHolder    = "détenteur de la clé"
	CodeOn       = "code exécuté sur la ressource"
)

var repoKinds = []string{"github", "repositoryEventConfig", "bitbucketServerTriggerConfig", "gitlabEnterpriseEventsConfig"}
var broadRefs = j.SetOf("", ".*", ".+", "(.*)", "(.+)", "*")

// rôles d'administration : leur détenteur peut déjà s'accorder n'importe quel droit (accès non détaillés)
var adminRoles = j.SetOf("roles/owner", "roles/resourcemanager.organizationAdmin", "roles/resourcemanager.folderAdmin",
	"roles/resourcemanager.folderIamAdmin", "roles/resourcemanager.projectIamAdmin", "roles/iam.securityAdmin")

// AdminRole : rôle d'administration dont le détenteur peut déjà s'accorder n'importe quel droit (profiles.ADMIN_ROLES).
func AdminRole(role string) bool { return adminRoles.Has(role) }

// getm : (x or {}) : objet attendu (AttributeError de Python sur un autre type).
func getm(v j.V) j.V {
	if !v.Truthy() {
		return j.Of(j.NewMap())
	}
	if !v.IsMap() {
		panic(fmt.Sprintf("AttributeError: '%s' object has no attribute 'get'", j.PyType(v)))
	}
	return v
}

// ------------------------------------------------------------------ fiche de mission

func validStrList(x j.V) bool {
	if !x.IsList() {
		return false
	}
	for _, s := range x.L() {
		if !s.IsStr() || j.PyStrip(s.Str()) == "" {
			return false
		}
	}
	return true
}

// CheckProfiles : erreurs de la clé « identity_profiles » de la fiche de mission (check_profiles). Une déclaration
// sans justification (why vide) n'est pas une erreur : elle reste en attente.
func CheckProfiles(items j.V) []string {
	if !items.IsMap() {
		return []string{"« identity_profiles » : objet attendu"}
	}
	var errs []string
	for _, kv := range items.Items() {
		k, v := kv.K, kv.V
		where := "« identity_profiles » / " + k
		if j.PyStrip(k) == "" {
			errs = append(errs, "« identity_profiles » : adresse de compte vide")
			continue
		}
		if !v.IsMap() {
			errs = append(errs, where+" : objet attendu (profile, why)")
			continue
		}
		p := v.G("profile")
		if _, ok := Profiles[p.Str()]; !ok || !p.IsStr() {
			errs = append(errs, where+" / profile : "+strings.Join(ProfileOrder, ", ")+" attendu")
		}
		if w := v.G("why"); !w.Nil() && !w.IsStr() {
			errs = append(errs, where+" / why : texte attendu (justification)")
		}
		for _, f := range declKeys[2:] {
			if x := v.G(f); !x.Nil() && !validStrList(x) {
				errs = append(errs, where+" / "+f+" : liste de chaînes non vides attendue")
			}
		}
		var extra []string
		for _, x := range v.Keys() {
			if !j.Contains(declKeys, x) && !strings.HasPrefix(x, "_") {
				extra = append(extra, x)
			}
		}
		if len(extra) > 0 {
			sort.Strings(extra)
			errs = append(errs, where+" : clé(s) inconnue(s) : "+strings.Join(extra, ", "))
		}
	}
	return errs
}

func declOK(k string, v j.V) bool { return len(CheckProfiles(j.Of(j.M(k, v.X)))) == 0 }

// ValidProfiles : déclarations utilisables : sans erreur et justifiées (why non vide).
func ValidProfiles(items j.V) *j.OMap {
	out := j.NewMap()
	if !items.IsMap() {
		return out
	}
	for _, kv := range items.Items() {
		if declOK(kv.K, kv.V) && j.PyStrip(kv.V.G("why").Or("").Py()) != "" {
			out.Set(kv.K, kv.V.X)
		}
	}
	return out
}

// PendingProfiles : déclarations sans justification (why vide), ignorées tant qu'elles ne sont pas confirmées.
func PendingProfiles(items j.V) []string {
	var out []string
	if !items.IsMap() {
		return out
	}
	for _, kv := range items.Items() {
		if declOK(kv.K, kv.V) && j.PyStrip(kv.V.G("why").Or("").Py()) == "" {
			out = append(out, kv.K)
		}
	}
	return out
}

// NormMember : adresse comparable : minuscules, sans le préfixe serviceAccount:.
func NormMember(s string) string {
	s = j.PyLower(j.PyStrip(s))
	return strings.TrimPrefix(s, "serviceaccount:")
}

// Glob : motif simple (« * » : n'importe quelle suite de caractères), insensible à la casse.
func Glob(pattern, value string) bool {
	p, v := j.PyLower(pattern), j.PyLower(value)
	parts := strings.Split(p, "*")
	if len(parts) == 1 {
		return p == v
	}
	if !strings.HasPrefix(v, parts[0]) {
		return false
	}
	v = v[len(parts[0]):]
	end := parts[len(parts)-1]
	if !strings.HasSuffix(v, end) {
		return false
	}
	v = v[:len(v)-len(end)]
	for _, mid := range parts[1 : len(parts)-1] {
		i := strings.Index(v, mid)
		if i < 0 {
			return false
		}
		v = v[i+len(mid):]
	}
	return true
}

// Tokens : mots (lettres a-z) d'un texte en minuscules.
func Tokens(text string) []string {
	var out []string
	for _, t := range nonLetters.Split(j.PyLower(text), -1) {
		if t != "" {
			out = append(out, t)
		}
	}
	return out
}

// hits : mots de la liste présents parmi les mots d'un texte (un mot de six lettres ou plus suffit dans un mot plus
// long : « orgterraform ») ; triés.
func hits(toks []string, ws wordList) []string {
	out := j.Set{}
	for _, t := range toks {
		if ws.set.Has(t) {
			out.Add(t)
			continue
		}
		for _, w := range ws.list {
			if len(w) >= 6 && strings.Contains(t, w) {
				out.Add(w)
			}
		}
	}
	return out.Sorted()
}

// profHome : projet d'origine d'un compte de service (ID, ou numéro), "" s'il n'est pas déductible.
func profHome(email string) string {
	h, _ := HomeProject("serviceAccount:" + email)
	return strings.TrimPrefix(h, "n°")
}

// profBindings : liaisons du projet et de ses ancêtres lisibles ; aucune si la politique du projet n'est pas lue.
func (c *Ctx) profBindings() []Binding {
	if c.St("crm.iam") == "ok" {
		return c.Bindings(true)
	}
	return nil
}

// ------------------------------------------------------------------ indices d'usage

// Federation : (type, libellé, valeur) d'un membre fédéré : « gke » (Workload Identity GKE : espace de noms/compte),
// « pipeline » (pool d'identités de charge de travail : dépôt, sujet...) ; ok=false sinon (pool d'identités du
// personnel : des humains).
func Federation(member string) (string, string, string, bool) {
	if g := gkeWIRe.FindStringSubmatch(member); g != nil {
		return "gke", g[2] + "/" + g[3], g[2] + " " + g[3], true
	}
	x := wifRe.FindStringSubmatch(member)
	if x == nil {
		return "", "", "", false
	}
	pool, rest := x[2], x[3]
	if strings.HasSuffix(pool, ".svc.id.goog") {
		if y := gkeSubjectRe.FindStringSubmatch(rest); y != nil {
			return "gke", y[1] + "/" + y[2], y[1] + " " + y[2], true
		}
		return "gke", rest, rest, true
	}
	if rest == "*" {
		return "pipeline", pool + " : *", "", true
	}
	kind, value, _ := strings.Cut(rest, "/")
	name := strings.TrimPrefix(kind, "attribute.")
	return "pipeline", pool + " : " + name + " = " + value, value, true
}

// WholePool : membre fédéré qui désigne un pool d'identités de charge de travail entier.
func WholePool(member string) bool {
	x := wifRe.FindStringSubmatch(member)
	return x != nil && x[3] == "*" && !strings.HasSuffix(x[2], ".svc.id.goog")
}

// triggerText : texte d'un déclencheur qui dit ce qu'il exécute : nom, description, fichier, tags, substitutions,
// dépôt, étapes.
func triggerText(t j.V) string {
	parts := []j.V{t.G("name"), t.G("description"), t.G("filename")}
	var tags []string
	for _, x := range t.G("tags").L() {
		tags = append(tags, x.Py())
	}
	parts = append(parts, j.Of(strings.Join(tags, " ")))
	subs := getm(t.G("substitutions")).Items()
	sort.SliceStable(subs, func(a, b int) bool { return subs[a].K < subs[b].K })
	for _, kv := range subs {
		parts = append(parts, j.Of(kv.K+" "+kv.V.Py()))
	}
	for _, k := range repoKinds {
		cfg := getm(t.G(k))
		parts = append(parts, cfg.G("owner"), cfg.G("name"), cfg.G("repository"), cfg.G("projectNamespace"),
			cfg.G("repoSlug"))
	}
	for _, k := range []string{"triggerTemplate", "sourceToBuild", "gitFileSource"} {
		cfg := getm(t.G(k))
		parts = append(parts, cfg.G("repoName"), cfg.G("uri"), cfg.G("repository"), cfg.G("path"))
	}
	for _, s := range getm(t.G("build")).G("steps").L() {
		parts = append(parts, s.G("name"), s.G("entrypoint"), s.G("script"))
		for _, a := range s.G("args").L() {
			parts = append(parts, j.Of(a.Py()))
		}
	}
	var out []string
	for _, p := range parts {
		if p.Truthy() {
			out = append(out, p.Py())
		}
	}
	return strings.Join(out, " ")
}

func triggerSA(t j.V, dflt string) string {
	s := t.G("serviceAccount").Or("").Py()
	s = s[strings.LastIndex(s, "/")+1:]
	if s == "" {
		return dflt
	}
	return s
}

// Neutral : libellé d'une ressource exécutée avec un compte de service, sans mot français (colonnes du rapport).
func Neutral(label string) string {
	for _, p := range [][2]string{{"nœuds GKE ", "GKE "}, {"fonction ", "Cloud Functions "}, {"cluster Dataproc ", "Dataproc "}} {
		if strings.HasPrefix(label, p[0]) {
			return p[1] + label[len(p[0]):]
		}
	}
	return label
}

// Usage : indice d'usage d'un compte (kind : trigger, federation, gke, deploys, workload, pipeline-sa ; hint : iac,
// cicd, runtime ou "").
type Usage struct{ Kind, Detail, Hint, Text string }

// indice d'un compte de pipeline : déclencheur, identité fédérée, Workload Identity d'un outil de CI/CD
func (u Usage) isSource() bool {
	return u.Kind == "trigger" || u.Kind == "federation" || (u.Kind == "gke" && u.Hint != "runtime")
}

func (u Usage) isPipe() bool { return u.isSource() || u.Kind == "deploys" || u.Kind == "pipeline-sa" }

type usageIdx struct {
	keys []string
	m    map[string][]Usage
}

// indexOf : l.index(x) de Python (ValueError si absent).
func indexOf(l []string, x string) int {
	for i, y := range l {
		if y == x {
			return i
		}
	}
	panic(fmt.Sprintf("ValueError: %s is not in list", j.Repr(x)))
}

func techsIn(techs []string, s j.Set) bool {
	for _, t := range techs {
		if s.Has(t) {
			return true
		}
	}
	return false
}

// Usages : {compte: [indice d'usage]} (comptes par ordre d'adresse).
func (c *Ctx) Usages() map[string][]Usage { return c.usages().m }

func (c *Ctx) usages() *usageIdx {
	return c.Cached("profiles.usages", func() any {
		out := &usageIdx{m: map[string][]Usage{}}
		add := func(e, kind, detail, hint, text string) {
			lst, ok := out.m[e]
			if !ok {
				out.keys = append(out.keys, e)
			}
			for _, u := range lst {
				if u.Kind == kind && u.Detail == detail {
					return
				}
			}
			out.m[e] = append(lst, Usage{kind, detail, hint, text})
		}
		dflt := c.BuildDefaultSA()
		for _, t := range c.Opt("cloudbuild.triggers").L() {
			sa := triggerSA(t, dflt)
			if t.G("disabled").Truthy() || sa == "" {
				continue
			}
			text := triggerText(t)
			iac := len(hits(Tokens(text), IACWords)) > 0
			detail, hint := "déclencheur Cloud Build "+t.G("name").Or(t.G("id")).Or("").Py(), ""
			if iac {
				detail, hint = detail+" (Terraform)", "iac"
			}
			add(sa, "trigger", detail, hint, text)
		}
		pols := c.saPolicies()
		tokenBindings := func(p saPolicy) []j.V {
			var out []j.V
			for _, b := range p.pol.G("bindings").L() {
				caps, _ := c.SARoleCaps(b.G("role").Or("").Py())
				if len(caps.Inter(saTokenSet)) == 0 {
					continue
				}
				if active, cond := c.bindingActive(b); !active || cond {
					continue
				}
				out = append(out, b)
			}
			return out
		}
		for _, p := range pols {
			for _, b := range tokenBindings(p) {
				for _, mm := range b.G("members").L() {
					kind, label, value, ok := Federation(mm.Py())
					if !ok {
						continue
					}
					toks := Tokens(value)
					if kind == "gke" {
						hint := "runtime"
						if len(hits(toks, IACWords)) > 0 {
							hint = "iac"
						} else if len(hits(toks, cicdWords)) > 0 {
							hint = "cicd"
						}
						add(p.email, "gke", "Workload Identity GKE "+label, hint, value)
					} else {
						hint := ""
						if len(hits(toks, IACWords)) > 0 {
							hint = "iac"
						}
						add(p.email, "federation", "identité fédérée "+label, hint, value)
					}
				}
			}
		}
		svcs := c.Opt("run.services").L()
		sort.SliceStable(svcs, func(a, b int) bool {
			return svcs[a].G("name").Or("").Py() < svcs[b].G("name").Or("").Py()
		})
		for _, s := range svcs {
			for _, who := range []j.V{s.G("lastModifier"), s.G("creator")} {
				w := j.PyLower(who.Or("").Py())
				if strings.HasSuffix(w, ".gserviceaccount.com") {
					add(w, "deploys", "a déployé le service Cloud Run "+Last(s.G("name").Or("").Py()), "", "")
				}
			}
		}
		ws, _, _ := c.SAWorkloads()
		for _, w := range ws {
			if !techsIn(w.Techs, pipeTechs) {
				add(w.SA, "workload", "charge de travail "+Neutral(w.Label), "runtime", "")
			}
		}
		sources := j.Set{}
		for e, us := range out.m {
			for _, u := range us {
				if u.isSource() {
					sources.Add(e)
					break
				}
			}
		}
		for _, p := range pols {
			for _, b := range tokenBindings(p) {
				var ms []string
				for _, x := range b.G("members").L() {
					ms = append(ms, x.Py())
				}
				sort.Strings(ms)
				for _, mm := range ms {
					x := ""
					if strings.HasPrefix(mm, "serviceAccount:") {
						x = mm[len("serviceAccount:"):]
					}
					if sources.Has(x) && x != p.email {
						add(p.email, "pipeline-sa", "usurpé par le compte de pipeline "+x, "", "")
					}
				}
			}
		}
		sort.Strings(out.keys)
		return out
	}).(*usageIdx)
}

func (c *Ctx) saMeta() map[string][2]string {
	return c.Cached("profiles.meta", func() any {
		out := map[string][2]string{}
		for _, s := range c.Opt("iam.service_accounts").L() {
			if s.G("email").Truthy() {
				out[s.G("email").Py()] = [2]string{s.G("displayName").Or("").Py(), s.G("description").Or("").Py()}
			}
		}
		return out
	}).(map[string][2]string)
}

// KnownSAs : comptes de service présents dans la collecte : comptes du projet, membres des politiques lues (projet,
// ancêtres, comptes de service), comptes des déclencheurs, des déploiements et des charges de travail, comptes dont
// les droits hors projet sont lus.
func (c *Ctx) KnownSAs() []string {
	return c.Cached("profiles.known", func() any {
		out := j.Set{}
		for _, s := range c.Opt("iam.service_accounts").L() {
			if s.G("email").Truthy() {
				out.Add(s.G("email").Py())
			}
		}
		for _, b := range c.profBindings() {
			if strings.HasPrefix(b.Member, "serviceAccount:") {
				out.Add(b.Member[len("serviceAccount:"):])
			}
		}
		for _, p := range c.saPolicies() {
			out.Add(p.email)
			for _, b := range p.pol.G("bindings").L() {
				for _, mm := range b.G("members").L() {
					if s := mm.Py(); strings.HasPrefix(s, "serviceAccount:") {
						out.Add(s[len("serviceAccount:"):])
					}
				}
			}
		}
		out.Add(c.usages().keys...)
		for _, kv := range c.Sub("asset.sa_iam") {
			out.Add(kv.K)
		}
		var res []string
		for _, x := range out.Sorted() {
			if strings.Contains(x, "@") && !gkeWIRe.MatchString("serviceAccount:"+x) && !IsServiceAgent("serviceAccount:"+x) {
				res = append(res, x)
			}
		}
		return res
	}).([]string)
}

// ------------------------------------------------------------------ droits et catégories

func permCategory(p string) string {
	if k, ok := permCat[p]; ok {
		return k
	}
	if adminVerbs.Has(p[strings.LastIndex(p, ".")+1:]) {
		return "administration"
	}
	return ""
}

// CatPerms : catégorie d'un rôle et ses permissions sensibles.
type CatPerms struct {
	K     string
	Perms []string
}

type roleCats struct {
	cats []CatPerms
	ok   bool
}

// RoleCategories : catégories d'un rôle (dans l'ordre des catégories) : permissions de sa définition (sinon
// permissions connues des rôles prédéfinis courants), rôle de base, rôle d'administration de l'IAM ou d'un service
// d'après son nom ; vide : rôle non sensible ; ok=false : définition non lue et rôle inconnu.
func (c *Ctx) RoleCategories(role string) ([]CatPerms, bool) {
	cache := c.Cached("profiles.cats", func() any { return map[string]roleCats{} }).(map[string]roleCats)
	if r, ok := cache[role]; ok {
		return r.cats, r.ok
	}
	var out roleCats
	if IsPrimitive(role) {
		out = roleCats{[]CatPerms{{"base", nil}}, true}
	} else {
		perms, read := c.RolePerms(role)
		if !read {
			perms = j.SetOf(saKnownPerms[role]...).Add(saRoleCaps[role]...)
		}
		iamAdmin := j.Contains(IAMAdminRoles, role)
		if len(perms) > 0 || read || iamAdmin || IsAdminRole(role) {
			found := map[string][]string{}
			for _, p := range perms.Sorted() {
				if k := permCategory(p); k != "" {
					found[k] = append(found[k], p)
				}
			}
			if _, ok := found["iam"]; iamAdmin && !ok {
				found["iam"] = nil
			}
			if len(found) == 0 && IsAdminRole(role) {
				found["administration"] = nil
			}
			cats := []CatPerms{}
			for _, k := range CatOrder {
				if ps, ok := found[k]; ok {
					cats = append(cats, CatPerms{k, ps})
				}
			}
			out = roleCats{cats, true}
		}
	}
	cache[role] = out
	return out.cats, out.ok
}

// Grant : droit d'un compte (une entrée par rôle et portée ; Cond : sous condition si toutes les liaisons en ont une).
type Grant struct {
	Role, Scope, Level, Project, Target string
	Cond                                bool
}

// SAGrants : droits d'un compte : liaisons du projet et de ses ancêtres lisibles, politiques des comptes de service
// collectées, politiques de l'organisation qui le citent (Cloud Asset).
func (c *Ctx) SAGrants(email string) []Grant {
	cache := c.Cached("profiles.grants", func() any { return map[string][]Grant{} }).(map[string][]Grant)
	if g, ok := cache[email]; ok {
		return g
	}
	member := "serviceAccount:" + email
	var out []Grant
	idx := map[[2]string]int{}
	add := func(role, scope, level, project, target string, cond bool) {
		k := [2]string{role, scope}
		if i, ok := idx[k]; ok {
			if !cond {
				out[i].Cond = false
			}
			return
		}
		idx[k] = len(out)
		out = append(out, Grant{role, scope, level, project, target, cond})
	}
	for _, b := range c.profBindings() {
		if b.Member == member {
			lvl, _, _ := strings.Cut(b.Scope, " ")
			proj := ""
			if lvl == "projet" {
				proj = c.P
			}
			add(b.Role, b.Scope, lvl, proj, "", b.Condition != "")
		}
	}
	for _, p := range c.saPolicies() {
		if p.email == email {
			continue
		}
		for _, b := range p.pol.G("bindings").L() {
			if !hasMember(b, member) {
				continue
			}
			if active, cond := c.bindingActive(b); active {
				add(b.G("role").Or("").Py(), "compte de service "+p.email, "ressource", profHome(p.email), p.email, cond)
			}
		}
	}
	r := c.Res("asset.sa_iam:" + email)
	if r.G("status").Str() == "ok" {
		for _, res := range r.G("data").L() {
			var binds []j.V
			for _, b := range getm(res.G("policy")).G("bindings").L() {
				if hasMember(b, member) {
					binds = append(binds, b)
				}
			}
			if len(binds) == 0 {
				continue
			}
			atype, name := res.G("assetType").Or("").Py(), Last(res.G("resource").Or("").Py())
			var scope, level, project, target string
			if _, ok := assetScopes[atype]; ok {
				kind, label, ok := c.assetWhere(res)
				if !ok {
					continue
				}
				scope, level = label, kind
				if kind == "projet" {
					project = name
				}
			} else {
				if atype == "iam.googleapis.com/ServiceAccount" {
					target = name
				}
				if target == email {
					continue
				}
				scope = "ressource " + name
				if target != "" {
					scope = "compte de service " + target
				}
				level, project = "ressource", Last(res.G("project").Or("").Py())
			}
			for _, b := range binds {
				cond := getm(b.G("condition"))
				if cond.Truthy() && ConditionExpired(cond.G("expression"), c.Now) {
					continue
				}
				add(b.G("role").Or("").Py(), scope, level, project, target, cond.Truthy())
			}
		}
	}
	cache[email] = out
	return out
}

// saShape : (forme, libellé) des droits sans condition d'un compte : fondation, projet, cicd, lecture ; ("", "").
func (c *Ctx) saShape(email string) (string, string) {
	lv := map[string]j.Set{}
	unknown := false
	var gs []Grant
	for _, g := range c.SAGrants(email) {
		if !g.Cond {
			gs = append(gs, g)
		}
	}
	for _, g := range gs {
		cats, ok := c.RoleCategories(g.Role)
		if !ok {
			unknown = true
			continue
		}
		for _, k := range cats {
			if lv[k.K] == nil {
				lv[k.K] = j.Set{}
			}
			lv[k.K].Add(g.Level)
		}
	}
	for _, k := range []string{"base", "iam", "garde-fous", "structure"} {
		if lv[k].Has("organisation") || lv[k].Has("dossier") {
			return "fondation", ShapeFoundation
		}
	}
	if _, ok := lv["iam"]; ok {
		return "projet", ShapeProject
	}
	_, dep := lv["deploiement"]
	_, base := lv["base"]
	_, guard := lv["garde-fous"]
	_, structure := lv["structure"]
	if dep && !base && !guard && !structure {
		return "cicd", ShapeCICD
	}
	if len(gs) > 0 && len(lv) == 0 && !unknown {
		for _, g := range gs {
			if j.Contains(highLevels, g.Level) {
				return "lecture", ShapeRead
			}
		}
	}
	return "", ""
}

// ------------------------------------------------------------------ classification

// sensitive : le compte détient-il un droit sensible (ou dont la définition n'est pas lue) ?
func (c *Ctx) sensitive(e string) bool {
	for _, g := range c.SAGrants(e) {
		if cats, ok := c.RoleCategories(g.Role); !ok || len(cats) > 0 {
			return true
		}
	}
	return false
}

// Account : compte de service classé (ou déclaré dans la fiche de mission).
type Account struct {
	Email    string
	Profile  string
	Conf     string
	Declared bool
	Reasons  []string
	Domains  []string
	Decl     j.V
	Usage    []Usage
	Shape    string
	Conflict bool
}

// notEntityWords : mots qui, seuls à distinguer deux comptes d'un même projet nommés de même, ne désignent pas une
// entité (NOT_ENTITY_WORDS Python) : organisation et amorçage, étapes et comptes des fondations de référence de Google,
// domaines, environnements, fonctions (indices de nom), portée commune et mots d'un nom de compte.
var notEntityWords = func() wordList {
	s := j.SetOf(foundationWords.list...).Add(seedWords.list...).Add(cvss.EnvWords()...)
	for _, k := range hintOrder {
		s.Add(hints[k].list...)
	}
	for _, k := range domainOrder {
		s.Add(domains[k].words.list...)
	}
	s.Add("env", "envs", "environment", "environments", "environnement", "environnements", "proj", "project",
		"projects", "projet", "projets", "resman", "stage", "stages", "tenant", "tenants", "dp", "data", "sbox",
		"vpcsc", "global", "common", "shared", "core", "central", "main", "master", "platform", "hub", "ops",
		"tooling", "tools", "plan", "apply", "rw", "ro", "read", "write", "sa", "gsa", "svc", "service", "account",
		"gcp", "google", "cloud", "old", "new", "legacy", "backup")
	return words(s.Sorted()...)
}()

func entityWord(w string) bool { return len(w) >= 2 && len(hits([]string{w}, notEntityWords)) == 0 }

type namedSA struct {
	email string
	toks  []string
}

// entity : (entité, comptes) d'un compte d'après son nom : le mot qui seul le distingue d'autres comptes connus du
// même projet (même nombre de mots), quand ce mot ne désigne ni l'organisation, ni une étape, un domaine, un
// environnement ou une fonction (notEntityWords) et que celui de l'autre compte désigne une autre entité ou
// l'organisation (org, root...) : sa-prod-uk-terraform à côté de sa-prod-fr-terraform ou de sa-prod-org-terraform ;
// ("", nil) sinon.
func (c *Ctx) entity(e string) (string, []string) {
	fam := c.Cached("profiles.families", func() any {
		out := map[string][]namedSA{}
		for _, x := range c.KnownSAs() {
			local, dom, _ := strings.Cut(x, "@")
			out[dom] = append(out[dom], namedSA{x, Tokens(local)})
		}
		return out
	}).(map[string][]namedSA)
	local, dom, _ := strings.Cut(e, "@")
	toks := Tokens(local)
	found := map[int]string{}
	var sibs []string
	for _, o := range fam[dom] {
		if o.email == e || len(o.toks) != len(toks) {
			continue
		}
		var diff []int
		for i := range toks {
			if toks[i] != o.toks[i] {
				diff = append(diff, i)
			}
		}
		if len(diff) != 1 {
			continue
		}
		i := diff[0]
		if entityWord(toks[i]) && (entityWord(o.toks[i]) || len(hits([]string{o.toks[i]}, foundationWords)) > 0) {
			found[i] = toks[i]
			sibs = append(sibs, o.email)
		}
	}
	idx := make([]int, 0, len(found))
	for i := range found {
		idx = append(idx, i)
	}
	sort.Ints(idx)
	ws := make([]string, 0, len(idx))
	for _, i := range idx {
		ws = append(ws, found[i])
	}
	return strings.Join(ws, " + "), sibs
}

func (c *Ctx) classify(e string) *Account {
	us := c.usages().m[e]
	var pipe, work []Usage
	for _, u := range us {
		if u.isPipe() {
			pipe = append(pipe, u)
		}
	}
	for _, u := range us {
		if u.Kind == "workload" || (u.Kind == "gke" && u.Hint == "runtime") {
			work = append(work, u)
		}
	}
	meta := c.saMeta()[e]
	local, dom := e, e
	if i := strings.Index(e, "@"); i >= 0 {
		local = e[:i]
	}
	if i := strings.LastIndex(e, "@"); i >= 0 {
		dom = e[i+1:]
	}
	ntoks := append(append(append(Tokens(local), Tokens(meta[0])...), Tokens(meta[1])...), defaultDomains[dom]...)
	names := map[string][]string{}
	n := j.Set{}
	for _, k := range hintOrder {
		names[k] = hits(ntoks, hints[k])
		if len(names[k]) > 0 {
			n.Add(k)
		}
	}
	ftoks := append([]string{}, ntoks...)
	for _, u := range pipe {
		ftoks = append(ftoks, Tokens(u.Text)...)
	}
	found := len(hits(ftoks, foundationWords)) > 0
	sk, sdetail := c.saShape(e)
	home := profHome(e)
	seed := home != "" && len(hits(Tokens(home), seedWords)) > 0
	iacKind := "iac-projet"
	if sk == "fondation" || found {
		iacKind = "iac-fondation"
	}
	conflict := len(pipe) > 0 && len(work) > 0
	shapeIAC := sk == "fondation" || sk == "projet"
	var prof, conf string
	switch {
	case len(pipe) > 0:
		iac := n.Has("iac") || (shapeIAC && !n.Has("cicd"))
		kinds := j.Set{}
		hinted := false
		for _, u := range pipe {
			kinds.Add(u.Kind)
			if u.Hint == "iac" {
				iac = true
			}
			if u.Hint == "iac" || u.Hint == "cicd" {
				hinted = true
			}
		}
		prof = "cicd-app"
		if iac {
			prof = iacKind
		}
		corro := n.Has("iac") || n.Has("cicd") || shapeIAC || sk == "cicd" || seed || len(kinds) > 1 || hinted
		conf = ConfMed
		if corro {
			conf = ConfHigh
		}
	case len(work) > 0:
		prof, conf = "runtime", ConfHigh
	case n.Has("urgence") && sk == "fondation":
		prof, conf = "break-glass", ConfMed
	case n.Has("iac") && (shapeIAC || (seed && c.sensitive(e))):
		prof, conf = iacKind, ConfMed
	case n.Has("cicd") && (sk == "cicd" || (seed && c.sensitive(e))):
		prof, conf = "cicd-app", ConfMed
	case sk == "lecture" && (n.Has("outil") || c.IsForeignSA("serviceAccount:"+e)):
		prof, conf = "inventaire-securite", ConfMed
	case ((n.Has("iac") || n.Has("cicd") || n.Has("urgence")) && c.sensitive(e)) || shapeIAC:
		switch {
		case n.Has("urgence"):
			prof = "break-glass"
		case n.Has("iac") || shapeIAC:
			prof = iacKind
		default:
			prof = "cicd-app"
		}
		conf = ConfLow
	default:
		return nil
	}
	var ent string
	var sibs []string
	if prof == "iac-fondation" {
		if ent, sibs = c.entity(e); ent != "" {
			prof = "iac-entite"
		}
	}
	var doms []string
	if strings.HasPrefix(prof, "iac-") && conf != ConfLow {
		for _, k := range domainOrder {
			if len(hits(ntoks, domains[k].words)) > 0 {
				doms = append(doms, k)
			}
		}
	}
	var reasons []string
	for _, u := range append(append([]Usage{}, pipe...), work...) {
		if len(reasons) < 4 {
			reasons = append(reasons, u.Detail)
		}
	}
	if sk != "" {
		reasons = append(reasons, sdetail)
	}
	if seed && home != c.P && home != c.Number() {
		reasons = append(reasons, "projet d'origine "+home)
	}
	ws := j.Set{}
	for _, k := range hintOrder {
		ws.Add(names[k]...)
	}
	ws.Add(hits(ntoks, foundationWords)...)
	if len(ws) > 0 {
		reasons = append(reasons, "nom : "+strings.Join(ws.Sorted(), ", "))
	}
	if ent != "" {
		var ls []string
		for i, x := range sibs {
			if i < 3 {
				ls = append(ls, strings.SplitN(x, "@", 2)[0])
			}
		}
		more := ""
		if len(sibs) > 3 {
			more = fmt.Sprintf(" (+%d)", len(sibs)-3)
		}
		reasons = append(reasons, "entité déduite du nom : "+ent,
			"comptes du même projet nommés de même à ce mot près : "+strings.Join(ls, ", ")+more)
	}
	if len(doms) > 0 {
		reasons = append(reasons, "domaine déduit du nom : "+strings.Join(doms, " + "))
	}
	if conflict {
		reasons = append(reasons, WhyConflict)
	}
	return &Account{Email: e, Profile: prof, Conf: conf, Reasons: reasons, Domains: doms, Usage: us, Shape: sk,
		Conflict: conflict}
}

// ProfAccounts : comptes classés, par ordre d'adresse : déclarés (première déclaration correspondante, dans l'ordre
// de la fiche), puis classés par le moteur.
func (c *Ctx) ProfAccounts() []*Account {
	return c.Cached("profiles.accounts", func() any {
		out := map[string]*Account{}
		known := c.KnownSAs()
		for _, kv := range c.Profiles.Items() {
			d := kv.V
			pat := NormMember(kv.K)
			for _, e := range known {
				if _, ok := out[e]; ok || !Glob(pat, e) {
					continue
				}
				us := c.usages().m[e]
				prof := d.G("profile").Str()
				conflict := false
				if Profiles[prof].Privileged {
					for _, u := range us {
						if u.Kind != "workload" {
							continue
						}
						declared := false
						for _, a := range d.G("access").L() {
							if Glob(a.Str(), u.Detail[len("charge de travail "):]) {
								declared = true
								break
							}
						}
						if !declared {
							conflict = true
							break
						}
					}
				}
				reasons := []string{"déclaré dans la fiche de mission : " + j.PyStrip(d.G("why").Or("").Py())}
				if conflict {
					reasons = append(reasons, WhyConflict)
				}
				out[e] = &Account{Email: e, Profile: prof, Conf: ConfDecl, Declared: true, Reasons: reasons,
					Decl: d, Usage: us, Conflict: conflict}
			}
		}
		for _, e := range known {
			if _, ok := out[e]; !ok {
				if x := c.classify(e); x != nil {
					out[e] = x
				}
			}
		}
		keys := make([]string, 0, len(out))
		for k := range out {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		res := make([]*Account, 0, len(keys))
		for _, k := range keys {
			res = append(res, out[k])
		}
		return res
	}).([]*Account)
}

// ProfAccount : compte classé (adresse, ou membre serviceAccount:), nil sinon.
func (c *Ctx) ProfAccount(member string) *Account {
	m := c.Cached("profiles.by_email", func() any {
		out := map[string]*Account{}
		for _, x := range c.ProfAccounts() {
			out[j.PyLower(x.Email)] = x
		}
		return out
	}).(map[string]*Account)
	return m[NormMember(member)]
}

// Evaluated : comptes évalués par PE-006 (et PE-007 : privilegedOnly) : déclarés, ou classés avec une confiance
// élevée ou moyenne.
func (c *Ctx) Evaluated(privilegedOnly bool) []*Account {
	var out []*Account
	for _, x := range c.ProfAccounts() {
		if x.Conf != ConfLow && (Profiles[x.Profile].Privileged || !privilegedOnly) {
			out = append(out, x)
		}
	}
	return out
}

// ReliefLevel : retrait des droits attendus d'un compte dans les autres contrôles : ReliefHigh (déclaré, confiance
// élevée : retirés), ReliefMedium (confiance moyenne : conservés sans être comptés), "" (compte d'exécution, non
// classé, à qualifier, compte de déploiement attaché à une charge de travail).
func ReliefLevel(x *Account) string {
	if x == nil || !Profiles[x.Profile].Privileged || x.Conflict {
		return ""
	}
	switch x.Conf {
	case ConfDecl, ConfHigh:
		return ReliefHigh
	case ConfMed:
		return ReliefMedium
	}
	return ""
}

// deployed : comptes d'exécution des services Cloud Run que ce compte a créés ou modifiés en dernier.
func (c *Ctx) deployed(email string) []string {
	m := c.Cached("profiles.deployed", func() any {
		out := map[string]j.Set{}
		dce := ""
		if c.Number() != "" {
			dce = c.DefaultCESA()
		}
		for _, s := range c.Opt("run.services").L() {
			sa := getm(s.G("template")).G("serviceAccount").Or("").Py()
			if sa == "" {
				sa = dce
			}
			for _, who := range []j.V{s.G("lastModifier"), s.G("creator")} {
				if who.Truthy() && sa != "" {
					k := j.PyLower(who.Py())
					if out[k] == nil {
						out[k] = j.Set{}
					}
					out[k].Add(sa)
				}
			}
		}
		return out
	}).(map[string]j.Set)
	return m[j.PyLower(email)].Sorted()
}

// workloadSAs : comptes des charges de travail d'exécution du projet.
func (c *Ctx) workloadSAs() []string {
	return c.Cached("profiles.workload_sas", func() any {
		s := j.Set{}
		ws, _, _ := c.SAWorkloads()
		for _, w := range ws {
			if !techsIn(w.Techs, pipeTechs) {
				s.Add(w.SA)
			}
		}
		return s.Sorted()
	}).([]string)
}

// targetStatus : usage d'un compte de service par ce compte : « prévu », « excès » (compte d'exécution qu'il déploie
// mais qui dépasse lui-même sa fonction), « autre ».
func (c *Ctx) targetStatus(x *Account, target string) string {
	for _, p := range x.Decl.G("act_as").L() {
		if Glob(NormMember(p.Str()), target) {
			return "prévu"
		}
	}
	mode := Profiles[x.Profile].Cibles
	if mode == "toutes" {
		return "prévu"
	}
	if mode != "deployees" {
		return "autre"
	}
	t := c.ProfAccount(target)
	if t != nil && Profiles[t.Profile].Privileged && t.Conf != ConfLow {
		return "autre"
	}
	if !j.Contains(c.deployed(x.Email), target) && !j.Contains(c.workloadSAs(), target) {
		return "autre"
	}
	if t != nil && t.Profile == "runtime" && t.Conf != ConfLow {
		rows, _ := c.Excess(t)
		for _, r := range rows {
			if FailGaps.Has(r.Gap) {
				return "excès"
			}
		}
	}
	return "prévu"
}

func (c *Ctx) allowedTarget(x *Account, target string) bool {
	return c.targetStatus(x, target) == "prévu"
}

// envByName : comptes Terraform de l'organisation (ENV_BY_NAME Python) : leur projet d'origine, le projet
// d'amorçage, sert tous les environnements ; seul leur nom dit l'environnement auquel ils sont destinés.
var envByName = j.SetOf("iac-fondation", "iac-entite")

// EnvOf : environnement d'un projet : celui que déclare la fiche de mission (« environments » ; unknown si la valeur
// n'est pas reconnue), sinon ses labels, son ID et son nom (DetectEnv).
func (c *Ctx) EnvOf(project string) string { return c.envOf(project, "", j.V{}) }

func (c *Ctx) envOf(project, name string, labels j.V) string {
	if forced := c.Environments.G(project); forced.Truthy() {
		if e := cvss.EnvValue(forced); e != "" {
			return e
		}
		return "unknown"
	}
	e, _ := cvss.DetectEnv(project, name, labels)
	return e
}

// envCross : motif d'un compte d'un autre projet, hors production, doté de droits sur ce projet de production
// (fiche de mission, labels, ID, nom : envOf) : environnement de son projet d'origine (ID), à défaut celui que désigne son nom (« sa-dev-… ») ;
// byName : celui que désigne son nom seul, sauf projet d'origine de production ; "" sinon.
func (c *Ctx) envCross(email string, byName bool) string {
	home := profHome(email)
	if home == "" || home == c.P || home == c.Number() {
		return ""
	}
	here := c.envOf(c.P, c.MetaV.G("project_name").Or("").Str(), c.Opt("crm.project").G("labels"))
	if here != "prod" {
		return ""
	}
	there := c.envOf(home, "", j.V{})
	if there == "nonprod" && !byName {
		return WhyEnv
	}
	local, _, _ := strings.Cut(email, "@")
	if there != "prod" && cvss.ClassifyEnv(local) == "nonprod" {
		return WhyEnvName
	}
	return ""
}

// own : compte de ce projet (projet d'origine), ou dont ce projet donne le jeton (déclencheur, charge de travail) :
// ses droits ailleurs partent de ce projet.
func (c *Ctx) own(x *Account) bool {
	if home := profHome(x.Email); home != "" && (home == c.P || home == c.Number()) {
		return true
	}
	for _, u := range x.Usage {
		if runKinds.Has(u.Kind) {
			return true
		}
	}
	return false
}

// Relevant : le droit relève-t-il de ce projet : il s'y applique (sa politique, ses ancêtres, ses ressources et ses
// comptes), ou il appartient à un compte du projet (own) ? Les autres droits d'un compte d'un autre projet relèvent de
// l'audit de leur projet.
func (c *Ctx) Relevant(x *Account, g Grant) bool {
	return c.own(x) || c.domApplies(g)
}

// pipelineHome : droit d'un compte de pipeline (homeDataProfiles) sur son propre projet, le projet du pipeline.
func (c *Ctx) pipelineHome(x *Account, g Grant) bool {
	if !homeDataProfiles.Has(x.Profile) || g.Scope != "projet" {
		return false
	}
	home := profHome(x.Email)
	return home != "" && (home == c.P || home == c.Number())
}

// HomeStorage : permissions de lecture des objets Cloud Storage d'un droit d'un compte de pipeline sur son propre
// projet : attendues au niveau du projet (sources des builds, journaux, artefacts, état Terraform).
func (c *Ctx) HomeStorage(x *Account, g Grant) []string {
	if !c.pipelineHome(x, g) {
		return nil
	}
	cats, _ := c.RoleCategories(g.Role)
	var out []string
	for _, cp := range cats {
		if cp.K != "donnees" {
			continue
		}
		for _, p := range cp.Perms {
			if svc, _, _ := strings.Cut(p, "."); stateServices.Has(svc) {
				out = append(out, p)
			}
		}
	}
	return out
}

func catText(cp CatPerms) string {
	s := Categories[cp.K]
	if len(cp.Perms) > 0 {
		s += " (" + strings.Join(cp.Perms[:min(2, len(cp.Perms))], " + ")
		if len(cp.Perms) > 2 {
			s += " + …"
		}
		s += ")"
	}
	return s
}

// domPerms : permissions d'un rôle : sa définition, sinon permissions connues des rôles prédéfinis courants.
func (c *Ctx) domPerms(role string) j.Set {
	if perms, ok := c.RolePerms(role); ok {
		return perms
	}
	return j.SetOf(saKnownPerms[role]...).Add(saRoleCaps[role]...)
}

// domApplies : le droit s'applique-t-il à ce projet (sa politique, ses ancêtres, ses ressources) ? Un droit sur un
// autre projet ou un autre dossier est jugé au regard du domaine dans ce projet-là, s'il est audité, où son nom est
// connu.
func (c *Ctx) domApplies(g Grant) bool {
	switch {
	case g.Level == "projet":
		return g.Scope == "projet"
	case j.Contains(highLevels, g.Level):
		anc, ok := c.Ancestors()
		if !ok {
			return true
		}
		t := "organization"
		if g.Level == "dossier" {
			t = "folder"
		}
		_, id, _ := strings.Cut(g.Scope, " ")
		for _, a := range anc {
			if a.Type == t && a.ID == id {
				return true
			}
		}
		return false
	}
	return g.Project == "" || g.Project == c.P || g.Project == c.Number()
}

// domainProject : ce projet appartient-il au domaine du compte (ID ou nom : « prj-net-hub-svpc »,
// « prod-net-landing-0 ») ?
func (c *Ctx) domainProject(x *Account) bool {
	toks := append(Tokens(c.P), Tokens(c.MetaV.G("project_name").Or("").Py())...)
	for _, d := range x.Domains {
		if len(hits(toks, domains[d].words)) > 0 {
			return true
		}
	}
	return false
}

// ownScope : portée qui appartient au domaine du compte : ce projet s'il est du domaine (le compte administre ses
// propres projets : projet hub de la fondation de Google), ou un dossier ancêtre où il crée des projets (dossier
// Networking de Fabric FAST) ; jamais l'organisation.
func (c *Ctx) ownScope(x *Account, g Grant) bool {
	if g.Level == "organisation" || !c.domainProject(x) {
		return false
	}
	if g.Level != "dossier" {
		return true
	}
	for _, h := range c.SAGrants(x.Email) {
		if h.Scope == g.Scope && c.domPerms(h.Role).Has("resourcemanager.projects.create") {
			return true
		}
	}
	return false
}

// xpnAdmin : le compte administre-t-il le VPC partagé (compute.xpnAdmin : activation des projets hôtes) ?
func (c *Ctx) xpnAdmin(email string) bool {
	cache := c.Cached("profiles.xpn", func() any { return map[string]bool{} }).(map[string]bool)
	if v, ok := cache[email]; ok {
		return v
	}
	v := false
	for _, g := range c.SAGrants(email) {
		if c.domPerms(g.Role).Has(xpnHost) {
			v = true
			break
		}
	}
	cache[email] = v
	return v
}

// inDomain : permission sensible p (catégorie k ; "" : catégorie déduite du nom du rôle) dans le domaine du compte.
func (c *Ctx) inDomain(x *Account, g Grant, k, p string, state bool) bool {
	svc, known := "", true
	switch {
	case p != "":
		svc, _, _ = strings.Cut(p, ".")
	case strings.HasPrefix(g.Role, "roles/"):
		svc, _, _ = strings.Cut(g.Role[len("roles/"):], ".")
	default:
		known = false // rôle personnalisé sans permission sensible : catégorie seule
	}
	if iacCommon.Has(p) || (state && known && stateServices.Has(svc)) {
		return true
	}
	for _, d := range x.Domains {
		def := domains[d]
		if j.Contains(def.cats, k) && (!known || j.Contains(def.services, svc)) {
			return true
		}
		if p == "" {
			continue
		}
		for _, e := range def.extra {
			if p == e || (strings.HasSuffix(e, ".") && strings.HasPrefix(p, e)) ||
				(strings.HasPrefix(e, "*") && strings.HasSuffix(p, e[1:])) {
				return true
			}
		}
	}
	return p == xpnIAM && j.Contains(x.Domains, "network") && j.Contains(highLevels, g.Level) && c.xpnAdmin(x.Email)
}

// outsideDomain : catégories et permissions d'un droit hors du domaine déduit du nom du compte ; vide : dans le
// domaine (domaine du nom, droits de tout compte Terraform, état Terraform dans son projet d'origine, administrateur
// du VPC partagé), sur une portée du domaine, ou jugé dans un autre projet.
func (c *Ctx) outsideDomain(x *Account, g Grant, cats []CatPerms) []CatPerms {
	if !c.domApplies(g) || c.ownScope(x, g) {
		return nil
	}
	home := profHome(x.Email)
	state := (g.Level == "projet" || g.Level == "ressource") && home != "" && (home == c.P || home == c.Number())
	var out []CatPerms
	for _, cp := range cats {
		ps := cp.Perms
		if len(ps) == 0 {
			ps = []string{""}
		}
		outside, bad := false, []string(nil)
		for _, p := range ps {
			if !c.inDomain(x, g, cp.K, p, state) {
				outside = true
				if p != "" {
					bad = append(bad, p)
				}
			}
		}
		if outside {
			out = append(out, CatPerms{cp.K, bad})
		}
	}
	return out
}

// judge : (écart, motif) d'un droit au regard de la fonction du compte : attendu, non sensible ou l'écart.
func (c *Ctx) judge(x *Account, g Grant) (string, string) { return c.judgePerms(x, g, nil) }

// judgePerms : judge sur ces seules permissions du rôle (celles d'une technique d'élévation de PE-001 ; nil : toutes),
// le rôle de base et les catégories déduites du nom du rôle compris.
func (c *Ctx) judgePerms(x *Account, g Grant, perms j.Set) (string, string) {
	for _, r := range x.Decl.G("roles").L() {
		if Glob(r.Str(), g.Role) {
			return gapExpected, ""
		}
	}
	all, ok := c.RoleCategories(g.Role)
	if !ok {
		return GapUnknown, WhyUnknown
	}
	cats := make([]CatPerms, 0, len(all))
	for _, cp := range all {
		if perms == nil || len(cp.Perms) == 0 {
			cats = append(cats, cp)
			continue
		}
		var kept []string
		for _, p := range cp.Perms {
			if perms[p] {
				kept = append(kept, p)
			}
		}
		if len(kept) > 0 {
			cats = append(cats, CatPerms{cp.K, kept})
		}
	}
	drop := func(k string) {
		for i, cp := range cats {
			if cp.K == k {
				cats = append(cats[:i:i], cats[i+1:]...)
				return
			}
		}
	}
	has := func(k string) bool {
		for _, cp := range cats {
			if cp.K == k {
				return true
			}
		}
		return false
	}
	used, priv, status := false, "", ""
	if has("comptes") && g.Target != "" {
		status = c.targetStatus(x, g.Target)
		if status == "prévu" {
			used = true
			drop("comptes")
		} else {
			caps, _ := c.SARoleCaps(g.Role)
			caps = caps.Minus(j.SetOf(saOIDC))
			found := false
			if len(caps) > 0 {
				if xp, ok := c.SAExploit("serviceAccount:"+x.Email, caps,
					!c.IsForeignSA("serviceAccount:"+g.Target)); ok && xp.Eff == 1 {
					if p, ok := c.SAPrivilegeOf(g.Target); ok {
						found, priv = true, p.Text
					}
				}
			}
			if !found {
				drop("comptes") // compte cible sans privilège, ou usage non exploitable : non sensible
			}
		}
	}
	for i, cp := range cats {
		if cp.K != "donnees" {
			continue
		}
		if c.pipelineHome(x, g) {
			var rest []string
			for _, p := range cp.Perms {
				if svc, _, _ := strings.Cut(p, "."); !stateServices.Has(svc) {
					rest = append(rest, p)
				}
			}
			if len(rest) < len(cp.Perms) {
				used = true // objets Cloud Storage du projet du pipeline : attendus (HomeStorage)
				if len(rest) > 0 {
					cats[i] = CatPerms{cp.K, rest}
				} else {
					cats = append(cats[:i:i], cats[i+1:]...)
				}
			}
		}
		break
	}
	if len(cats) == 0 {
		if used {
			return gapExpected, ""
		}
		return gapNeutral, ""
	}
	var per []string
	for _, p := range x.Decl.G("projects").L() {
		per = append(per, j.PyLower(j.PyStrip(p.Str())))
	}
	if len(per) > 0 && g.Project != "" {
		in := false
		for _, p := range per {
			if Glob(p, g.Project) {
				in = true
				break
			}
		}
		if !in {
			return GapPerimeter, "hors des projets déclarés : " + strings.Join(per, ", ")
		}
	}
	def := Profiles[x.Profile]
	if def.Env && (g.Project == c.P || g.Project == c.Number() || (j.Contains(highLevels, g.Level) && c.domApplies(g))) {
		if why := c.envCross(x.Email, envByName.Has(x.Profile)); why != "" {
			return GapPerimeter, why
		}
	}
	var bad []CatPerms
	for _, cp := range cats {
		if !j.Contains(levelSets[def.Allow[cp.K]], g.Level) {
			bad = append(bad, cp)
		}
	}
	if len(bad) > 0 {
		var why []string
		scope := true
		for _, cp := range bad {
			why = append(why, catText(cp))
			if lv := def.Allow[cp.K]; lv != "" {
				if t := levelText[lv]; t != "" {
					why = append(why, t)
				}
			} else {
				scope = false
			}
			if cp.K == "comptes" && priv != "" {
				why = append(why, priv)
			}
		}
		if scope {
			return GapScope, strings.Join(why, " ; ")
		}
		return GapProfile, strings.Join(why, " ; ")
	}
	if priv != "" {
		w := WhyTarget
		if status == "excès" {
			w = WhyTargetExcess
		}
		return GapTarget, w + " ; " + priv
	}
	if len(x.Domains) > 0 {
		if out := c.outsideDomain(x, g, cats); len(out) > 0 {
			why := []string{"hors du domaine déduit du nom : " + strings.Join(x.Domains, " + ")}
			for _, cp := range out {
				why = append(why, catText(cp))
			}
			return GapDomain, strings.Join(why, " ; ")
		}
	}
	return gapExpected, ""
}

// ExcessRow : droit d'un compte au-delà de sa fonction (ligne de PE-006).
type ExcessRow struct{ Compte, Fonction, Droit, Portee, Gap, Motif string }

// Row : ligne de preuve.
func (r ExcessRow) Row() *j.OMap {
	return R("compte", r.Compte, FunctionCol, r.Fonction, "droit", r.Droit, "portée", r.Portee, "écart", r.Gap,
		"motif", r.Motif)
}

type excessRes struct {
	rows []ExcessRow
	ok   int
}

// Excess : (lignes d'écart, nombre de droits attendus) d'un compte : chaque droit qui relève de ce projet (Relevant)
// au regard de sa fonction.
func (c *Ctx) Excess(x *Account) ([]ExcessRow, int) {
	cache := c.Cached("profiles.excess", func() any { return map[string]excessRes{} }).(map[string]excessRes)
	if r, ok := cache[x.Email]; ok {
		return r.rows, r.ok
	}
	var rows []ExcessRow
	nOK := 0
	for _, g := range c.SAGrants(x.Email) {
		if !c.Relevant(x, g) {
			continue
		}
		gap, why := c.judge(x, g)
		if gap == gapExpected || gap == gapNeutral {
			if gap == gapExpected {
				nOK++
			}
			continue
		}
		if g.Cond && FailGaps.Has(gap) {
			gap = GapCond
		}
		rows = append(rows, ExcessRow{x.Email, FunctionLabel(x, true), g.Role, g.Scope, gap, why})
	}
	sort.SliceStable(rows, func(a, b int) bool {
		ia, ib := indexOf(gapOrder, rows[a].Gap), indexOf(gapOrder, rows[b].Gap)
		if ia != ib {
			return ia < ib
		}
		if rows[a].Droit != rows[b].Droit {
			return rows[a].Droit < rows[b].Droit
		}
		return rows[a].Portee < rows[b].Portee
	})
	cache[x.Email] = excessRes{rows, nOK}
	return rows, nOK
}

// OutsideCount : compte d'un autre projet et nombre de ses droits qui ne relèvent pas de ce projet.
type OutsideCount struct {
	Email string
	N     int
}

// Outside : comptes d'autres projets dont des droits ne relèvent pas de ce projet (Relevant), non évalués ici.
func (c *Ctx) Outside(xs []*Account) []OutsideCount {
	var out []OutsideCount
	for _, x := range xs {
		n := 0
		for _, g := range c.SAGrants(x.Email) {
			if !c.Relevant(x, g) {
				n++
			}
		}
		if n > 0 {
			out = append(out, OutsideCount{x.Email, n})
		}
	}
	return out
}

// HomeData : comptes de pipeline qui lisent les objets Cloud Storage de leur propre projet (HomeStorage).
func (c *Ctx) HomeData(xs []*Account) []string {
	var out []string
	for _, x := range xs {
		for _, g := range c.SAGrants(x.Email) {
			if len(c.HomeStorage(x, g)) > 0 {
				out = append(out, x.Email)
				break
			}
		}
	}
	return out
}

// EntityFolders : comptes Terraform d'entité dont un droit attendu porte sur un dossier, présumé être celui de leur
// entité (un droit sur le dossier d'une autre entité n'est pas jugé).
func (c *Ctx) EntityFolders(xs []*Account) []string {
	var out []string
	for _, x := range xs {
		if x.Profile != "iac-entite" {
			continue
		}
		for _, g := range c.SAGrants(x.Email) {
			if g.Level != "dossier" || !c.Relevant(x, g) {
				continue
			}
			if gap, _ := c.judge(x, g); gap == gapExpected {
				out = append(out, x.Email)
				break
			}
		}
	}
	return out
}

// ExpectedRights : rôles attendus d'un compte (colonne « droits attendus » d'IAM-020).
func (c *Ctx) ExpectedRights(x *Account) []string {
	s := j.Set{}
	for _, g := range c.SAGrants(x.Email) {
		if gap, _ := c.judge(x, g); gap == gapExpected {
			s.Add(g.Role)
		}
	}
	return s.Sorted()
}

// ------------------------------------------------------------------ retrait des droits attendus

// Verdict : (niveau de retrait, verdict) d'une liaison (projet, ancêtres : portée « projet », « dossier x »,
// « organisation x » ; politique d'un compte de service : target) au regard de la fonction du compte : (ReliefHigh
// ou ReliefMedium, « attendu » ou « non sensible » ; ReliefMedium : « probablement attendu » quand la fonction est
// déduite avec une confiance moyenne), (ReliefMedium, écart à vérifier : hors domaine, définition non lue), ("",
// écart) ; ("", "") sans fonction à privilèges légitimes.
func (c *Ctx) Verdict(member, role, scope, target string) (string, string) {
	return c.VerdictPerms(member, role, scope, target, nil)
}

// VerdictPerms : Verdict d'une liaison jugée sur ces seules permissions du rôle (judgePerms ; nil : toutes).
func (c *Ctx) VerdictPerms(member, role, scope, target string, perms j.Set) (string, string) {
	var x *Account
	if strings.HasPrefix(member, "serviceAccount:") {
		x = c.ProfAccount(member)
	}
	lvl := ReliefLevel(x)
	if lvl == "" {
		return "", ""
	}
	var g Grant
	if target != "" {
		g = Grant{role, "compte de service " + target, "ressource", profHome(target), target, false}
	} else {
		lv, _, _ := strings.Cut(scope, " ")
		proj := ""
		if lv == "projet" {
			proj = c.P
		}
		g = Grant{role, scope, lv, proj, "", false}
	}
	gap, _ := c.judgePerms(x, g, perms)
	switch gap {
	case gapExpected:
		return lvl, expectedText(lvl)
	case gapNeutral:
		return lvl, gapNeutral
	case GapDomain, GapUnknown:
		return ReliefMedium, gap
	}
	return "", gap
}

// expectedText : verdict d'un droit ou d'un accès attendu : « attendu », ou « probablement attendu » (fonction
// déduite avec une confiance moyenne).
func expectedText(lvl string) string {
	if lvl == ReliefHigh {
		return gapExpected
	}
	return ProbablyExpected
}

// Expectation : niveau de retrait d'une liaison (Verdict) : ReliefHigh, ReliefMedium ou "".
func (c *Ctx) Expectation(member, role, scope, target string) string {
	lvl, _ := c.Verdict(member, role, scope, target)
	return lvl
}

// FunctionLabel : fonction d'un compte classé (attribut « fonction du compte ») : « Terraform de projet », « …
// (fiche de mission) » déclarée, « … (probable) » déduite avec une confiance moyenne, « … (à qualifier) » avec une
// confiance faible (qualified : sinon, la confiance est donnée à côté, IAM-020), « … (attaché à une charge de
// travail) ».
func FunctionLabel(x *Account, qualified bool) string {
	label := Profiles[x.Profile].Label
	if x.Conflict {
		return label + fnWorkload
	}
	if !qualified {
		return label
	}
	switch x.Conf {
	case ConfDecl:
		return label + fnDeclared
	case ConfMed:
		return label + fnProbable
	case ConfLow:
		return label + fnLow
	}
	return label
}

// FunctionText : fonction d'un compte de service classé, notée à côté du compte dans les contrôles
// (FunctionLabel) ; "" pour un compte non classé ou à qualifier, ou un autre principal.
func (c *Ctx) FunctionText(member string) string {
	if strings.Contains(member, ":") && !strings.HasPrefix(member, "serviceAccount:") {
		return ""
	}
	x := c.ProfAccount(member)
	if x == nil || x.Conf == ConfLow {
		return ""
	}
	return FunctionLabel(x, true)
}

// HasFunction : compte à privilèges légitimes (Terraform, CI/CD, outil, compte d'urgence) : ses droits sont jugés au
// regard de sa fonction (colonne « verdict »).
func (c *Ctx) HasFunction(member string) bool { return ReliefLevel(c.ProfAccount(member)) != "" }

// WorstVerdict : verdict d'un constat qui regroupe plusieurs droits : le plus grave ; "" sans verdict.
func WorstVerdict(labels []string) string {
	for _, v := range verdictOrder {
		if j.Contains(labels, v) {
			return v
		}
	}
	return ""
}

// WithFunction : ligne de preuve avec la fonction du compte member (compte de service classé) à côté de la colonne
// key, et le verdict de ses droits au regard de sa fonction en dernière colonne (compte à privilèges légitimes).
func (c *Ctx) WithFunction(row *j.OMap, key, member, verdict string) *j.OMap {
	fn := c.FunctionText(member)
	out := j.NewMap()
	for _, k := range row.Keys() {
		v, _ := row.Get(k)
		out.Set(k, v)
		if k == key && fn != "" {
			out.Set(FunctionCol, fn)
		}
	}
	if verdict != "" {
		out.Set(VerdictCol, verdict)
	}
	return out
}

// WithTargetFunction : ligne de preuve avec la fonction du compte visé sa (colonne key : compte de service cible) à
// côté de lui.
func (c *Ctx) WithTargetFunction(row *j.OMap, key, sa string) *j.OMap {
	fn := c.FunctionText(sa)
	if fn == "" {
		return row
	}
	out := j.NewMap()
	for _, k := range row.Keys() {
		v, _ := row.Get(k)
		out.Set(k, v)
		if k == key {
			out.Set(TargetFunctionCol, fn)
		}
	}
	return out
}

// AccountExpectation : niveau de retrait des constats qui portent sur l'ensemble des droits d'un compte (CB-002).
func (c *Ctx) AccountExpectation(email string) string {
	x := c.ProfAccount(email)
	lvl := ReliefLevel(x)
	if lvl == "" {
		return ""
	}
	rows, _ := c.Excess(x)
	for _, r := range rows {
		if FailGaps.Has(r.Gap) {
			return ""
		}
	}
	if len(rows) > 0 {
		return ReliefMedium
	}
	return lvl
}

// Sift : (lignes conservées, lignes comptées, lignes probablement attendues, nombre de lignes retirées) : une ligne
// attendue (ReliefHigh) est retirée ; probablement attendue (ReliefMedium), elle reste sans être comptée.
func Sift(rows []any, levelOf func(*j.OMap) string) (keep, counted, med []any, n int) {
	for _, r := range rows {
		lvl := levelOf(r.(*j.OMap))
		if lvl == ReliefHigh {
			n++
			continue
		}
		keep = append(keep, r)
		if lvl == ReliefMedium {
			med = append(med, r)
		} else {
			counted = append(counted, r)
		}
	}
	return
}

// CountedOf : indices des lignes conservées par Sift comptées dans le score : ni probablement attendues (med) ni, si
// hard est donné, écartées par lui (droit sous condition IAM, à vérifier) ; les autres sont listées sans être
// comptées. Les indices restent valables pour les lignes transformées une à une (WithFunction).
func CountedOf(rows, med []any, hard func(*j.OMap) bool) []int {
	var out []int
	for i, r := range rows {
		attendu := false
		for _, x := range med {
			if x == r {
				attendu = true
				break
			}
		}
		if !attendu && (hard == nil || hard(r.(*j.OMap))) {
			out = append(out, i)
		}
	}
	return out
}

// Pick : lignes d'indices donnés.
func Pick(rows []any, idx []int) []any {
	out := make([]any, 0, len(idx))
	for _, i := range idx {
		out = append(out, rows[i])
	}
	return out
}

// Combine : niveau d'un constat qui regroupe plusieurs liaisons : le plus faible ("" si l'une n'est pas attendue).
func Combine(levels []string) string {
	if len(levels) == 0 {
		return ""
	}
	out := ReliefHigh
	for _, l := range levels {
		if l == "" {
			return ""
		}
		if l == ReliefMedium {
			out = ReliefMedium
		}
	}
	return out
}

// expectedAccessor : accès prévu à un compte : accès déclarés (liste exhaustive), sinon identité fédérée de charge de
// travail (hors pool entier), Workload Identity GKE d'un compte de déploiement, compte de pipeline compatible.
func (c *Ctx) expectedAccessor(x *Account, member string) bool {
	if WholePool(member) {
		return false
	}
	if acc := x.Decl.G("access"); acc.Truthy() {
		for _, a := range acc.L() {
			if Glob(a.Str(), member) {
				return true
			}
		}
		return false
	}
	if kind, _, _, ok := Federation(member); ok {
		return kind == "pipeline" || Profiles[x.Profile].Privileged
	}
	var other *Account
	if strings.HasPrefix(member, "serviceAccount:") {
		other = c.ProfAccount(member)
	}
	if other == nil || other == x || other.Conf == ConfLow {
		return false
	}
	switch other.Profile {
	case "iac-fondation", "iac-entite", "iac-projet", "break-glass":
		return true
	}
	return other.Profile == "cicd-app" && x.Profile == "cicd-app"
}

// AccessVerdict : (niveau de retrait, verdict) d'un accès d'un principal à un compte de service (PE-002, PE-005) :
// accès prévu au compte cible, ou usage prévu par le principal d'un compte qu'il peut utiliser ; accès non prévu à
// un compte à privilèges légitimes ("", AccUnexpected) ; ("", "") sans fonction à privilèges légitimes de part et
// d'autre.
func (c *Ctx) AccessVerdict(principal, sa, role string) (string, string) {
	t := c.ProfAccount(sa)
	lt := ReliefLevel(t)
	if lt != "" && c.expectedAccessor(t, principal) {
		return lt, expectedText(lt)
	}
	var p *Account
	if strings.HasPrefix(principal, "serviceAccount:") {
		p = c.ProfAccount(principal)
	}
	lp := ReliefLevel(p)
	if lp == "" {
		if lt != "" {
			return "", AccUnexpected
		}
		return "", ""
	}
	if role != "" {
		return c.Verdict(principal, role, "", sa)
	}
	// compte d'exécution qui dépasse lui-même sa fonction : chemin d'élévation conservé
	if c.allowedTarget(p, sa) {
		return lp, expectedText(lp)
	}
	return "", GapTarget
}

// AccessExpectation : niveau de retrait d'un accès d'un principal à un compte de service (AccessVerdict).
func (c *Ctx) AccessExpectation(principal, sa, role string) string {
	lvl, _ := c.AccessVerdict(principal, sa, role)
	return lvl
}

// AccountVerdict : verdict des droits d'un compte au regard de sa fonction (constats qui portent sur l'ensemble de ses
// droits : CB-002) : l'écart le plus grave, sinon attendu ; "" sans fonction à privilèges légitimes.
func (c *Ctx) AccountVerdict(email string) string {
	x := c.ProfAccount(email)
	lvl := ReliefLevel(x)
	if lvl == "" {
		return ""
	}
	rows, _ := c.Excess(x)
	if len(rows) > 0 {
		gaps := make([]string, len(rows))
		for i, r := range rows {
			gaps[i] = r.Gap
		}
		return WorstVerdict(gaps)
	}
	return expectedText(lvl)
}

// ------------------------------------------------------------------ accès aux comptes (PE-007)

// TriggerEvent : événement qui lance un déclencheur (colonne « déclenchement ») : pull request ou push (branche, tag)
// d'un dépôt, message Pub/Sub, webhook, sinon lancement manuel (trigger_event).
func TriggerEvent(t j.V) string {
	for _, k := range repoKinds {
		cfg := getm(t.G(k))
		if pr := getm(cfg.G("pullRequest")); pr.Truthy() {
			return "pull request : " + pr.G("branch").Or("").Py()
		}
		if push := getm(cfg.G("push")); push.Truthy() {
			if push.G("branch").Truthy() {
				return "push : branche " + push.Req("branch").Py()
			}
			return "push : tag " + push.G("tag").Or("").Py()
		}
	}
	if tt := getm(t.G("triggerTemplate")); tt.Truthy() {
		if tt.G("branchName").Truthy() {
			return "push : branche " + tt.Req("branchName").Py()
		}
		return "push : tag " + tt.G("tagName").Or("").Py()
	}
	if t.G("pubsubConfig").Truthy() {
		return "Pub/Sub : " + getm(t.G("pubsubConfig")).G("topic").Or("").Py()
	}
	if !t.G("webhookConfig").Nil() {
		return "webhook"
	}
	return "manuel"
}

// triggerAccess : (événement, écart, motif) d'un déclencheur : push sur des branches ou tags désignés et pull
// request soumise à approbation (prévu), toute branche ou pull request sans contrôle (garde-fou absent), Pub/Sub ou
// webhook (à vérifier).
func triggerAccess(t j.V) (string, string, string) {
	ev := TriggerEvent(t)
	for _, k := range repoKinds {
		if pr := getm(getm(t.G(k)).G("pullRequest")); pr.Truthy() {
			if j.Eq(pr.GD("commentControl", "COMMENTS_DISABLED").X, "COMMENTS_DISABLED") &&
				!getm(t.G("approvalConfig")).G("approvalRequired").Truthy() {
				return ev, AccGuard, WhyPR
			}
			return ev, AccExpected, ""
		}
	}
	var ref j.V
	found := false
	for _, k := range repoKinds {
		if push := getm(getm(t.G(k)).G("push")); push.Truthy() {
			ref, found = push.G("branch").Or(push.G("tag")).Or(""), true
			break
		}
	}
	if !found {
		if tt := getm(t.G("triggerTemplate")); tt.Truthy() {
			ref, found = tt.G("branchName").Or(tt.G("tagName")).Or(""), true
		}
	}
	if found {
		core := ref.Py()
		core = strings.TrimPrefix(core, "^")
		core = strings.TrimSuffix(core, "$")
		if broadRefs.Has(core) {
			return ev, AccGuard, WhyAnyBranch
		}
		return ev, AccExpected, ""
	}
	if t.G("pubsubConfig").Truthy() {
		return ev, AccCheck, WhyPubsub
	}
	if !t.G("webhookConfig").Nil() {
		return ev, AccCheck, WhyWebhook
	}
	return ev, AccExpected, ""
}

type adminSets struct{ org, proj j.Set }

// admins : administrateurs de l'organisation, et du projet ou d'un dossier : membres qui détiennent sans condition
// un rôle leur permettant de s'accorder n'importe quel droit.
func (c *Ctx) admins() adminSets {
	return c.Cached("profiles.admins", func() any {
		a := adminSets{j.Set{}, j.Set{}}
		for _, b := range c.profBindings() {
			if adminRoles.Has(b.Role) && b.Condition == "" {
				if strings.HasPrefix(b.Scope, "organisation") {
					a.org.Add(b.Member)
				} else {
					a.proj.Add(b.Member)
				}
			}
		}
		return a
	}).(adminSets)
}

// AccessResult : moyens d'obtenir un compte (PE-007).
type AccessResult struct {
	Rows                     []any
	Expected, Admins         int
	UnreadPolicy, UnreadKeys bool
}

type accessRow struct{ principal, how, expl, gap string }

// AccessPaths : moyens d'obtenir un compte : politique du compte, permissions du projet et de ses ancêtres, contrôle
// d'une ressource exécutée avec lui, charges de travail qui s'exécutent avec lui, déclencheurs Cloud Build, clés. Les
// administrateurs (Owner, administrateurs de l'IAM), qui peuvent déjà s'accorder ces droits, ne sont pas listés.
func (c *Ctx) AccessPaths(x *Account) AccessResult {
	e := x.Email
	var out AccessResult
	var rows []accessRow
	local := !c.IsForeignSA("serviceAccount:" + e)
	adm := c.admins()
	// un administrateur du projet n'obtient rien de plus d'un compte du projet sans droit hors du projet
	contained := local
	if contained {
		for _, g := range c.SAGrants(e) {
			if j.Contains(highLevels, g.Level) || (g.Level == "projet" && g.Project != c.P && g.Project != c.Number()) {
				contained = false
				break
			}
		}
	}
	admin := func(mb string) bool { return adm.org.Has(mb) || (contained && adm.proj.Has(mb)) }
	add := func(principal, how, expl, gap, why string) {
		if gap == AccExpected {
			out.Expected++
			return
		}
		if why != "" {
			expl += " ; " + why
		}
		rows = append(rows, accessRow{principal, how, expl, gap})
	}
	memberPath := func(mb, how string, caps j.Set, cond bool) {
		if IsServiceAgent(mb) || mb == "serviceAccount:"+e || hasAnyPrefix(mb, skipMembers) {
			return
		}
		xp, ok := c.SAExploit(mb, caps, local)
		if !ok || xp.Kind == "délégation" || xp.Kind == "oidc" || !(cond || xp.Eff == 1) {
			return
		}
		switch {
		case admin(mb):
			out.Admins++
		case cond:
			add(mb, how, xp.Label, AccCond, "")
		case WholePool(mb):
			add(mb, how, xp.Label, AccGuard, WhyPool)
		case c.expectedAccessor(x, mb):
			add(mb, how, xp.Label, AccExpected, "")
		default:
			add(mb, how, xp.Label, AccUnexpected, "")
		}
	}
	pol := c.Opt("iam.sa_iam:" + e)
	if pol.Nil() {
		pol = c.Opt("iam.ext_sa_iam:" + e)
	}
	out.UnreadPolicy = pol.Nil()
	for _, b := range getm(pol).G("bindings").L() {
		role := b.G("role").Or("").Py()
		caps, _ := c.SARoleCaps(role)
		caps = caps.Minus(j.SetOf(saOIDC))
		active, cond := c.bindingActive(b)
		if len(caps) > 0 && active {
			var ms []string
			for _, y := range b.G("members").L() {
				ms = append(ms, y.Py())
			}
			sort.Strings(ms)
			for _, mb := range ms {
				memberPath(mb, "politique du compte : "+role, caps, cond)
			}
		}
	}
	for _, b := range c.profBindings() {
		if b.Scope == "projet" && !local {
			continue // permissions du projet audité : comptes de ce projet seulement
		}
		caps := c.rolePermsX(b.Role).Inter(saCaps).Minus(j.SetOf(saOIDC))
		if len(caps) > 0 {
			memberPath(b.Member, b.Scope+" : "+b.Role, caps, b.Condition != "")
		}
	}
	for _, s := range c.SAServiceEdges() {
		if s.To != e || s.From == "serviceAccount:"+e {
			continue
		}
		how := SATechs[s.Tech].Label + " ; " + Neutral(s.Res)
		switch {
		case admin(s.From):
			out.Admins++
		case s.Cond || s.Limited:
			add(s.From, how, ExplResource, AccCond, "")
		case c.expectedAccessor(x, s.From) || c.AccessExpectation(s.From, e, "") != "":
			add(s.From, how, ExplResource, AccExpected, "")
		default:
			add(s.From, how, ExplResource, AccUnexpected, "")
		}
	}
	acc := x.Decl.G("access").L()
	ws, _, _ := c.SAWorkloads()
	for _, w := range ws {
		if w.SA != e || techsIn(w.Techs, pipeTechs) {
			continue
		}
		gap := AccGuard
		for _, a := range acc {
			if Glob(a.Str(), Neutral(w.Label)) {
				gap = AccExpected
				break
			}
		}
		add(CodeOn, "charge de travail "+Neutral(w.Label), ExplToken, gap, WhyWorkload)
	}
	dflt := c.BuildDefaultSA()
	for _, t := range c.Opt("cloudbuild.triggers").L() {
		if t.G("disabled").Truthy() || triggerSA(t, dflt) != e {
			continue
		}
		ev, gap, why := triggerAccess(t)
		add(ev, "déclencheur "+t.G("name").Or(t.G("id")).Or("").Py(), ExplBuild, gap, why)
	}
	kd := c.Opt("iam.sa_keys:" + e)
	out.UnreadKeys = kd.Nil()
	for _, k := range getm(kd).G("keys").L() {
		if !k.G("disabled").Truthy() {
			add(KeyHolder, "clé "+j.Head(Last(k.G("name").Or("").Py()), 12), ExplKey, AccGuard, WhyKey)
		}
	}
	// une ligne par principal et par écart : voies d'accès et exploitations regroupées
	type group struct {
		principal, gap string
		hows, expls    []string
	}
	var groups []*group
	idx := map[[2]string]*group{}
	for _, r := range rows {
		k := [2]string{r.principal, r.gap}
		g, ok := idx[k]
		if !ok {
			g = &group{principal: r.principal, gap: r.gap}
			idx[k] = g
			groups = append(groups, g)
		}
		if !j.Contains(g.hows, r.how) {
			g.hows = append(g.hows, r.how)
		}
		if !j.Contains(g.expls, r.expl) {
			g.expls = append(g.expls, r.expl)
		}
	}
	sort.SliceStable(groups, func(a, b int) bool {
		ia, ib := indexOf(accOrder, groups[a].gap), indexOf(accOrder, groups[b].gap)
		if ia != ib {
			return ia < ib
		}
		return groups[a].principal < groups[b].principal
	})
	for _, g := range groups {
		out.Rows = append(out.Rows, R("compte", e, FunctionCol, FunctionLabel(x, true), "principal", g.principal,
			"voie d'accès", strings.Join(g.hows, " | "), "exploitation", strings.Join(g.expls, " | "), "écart", g.gap))
	}
	return out
}

// ------------------------------------------------------------------ restitution

// ConfText : libellé de la confiance d'un compte.
func ConfText(x *Account) string { return confLabel[x.Conf] }

// EvaluatedNotes : comptes évalués par profil.
func EvaluatedNotes(xs []*Account) []string {
	by := map[string]int{}
	med := 0
	for _, x := range xs {
		by[x.Profile]++
		if x.Conf == ConfMed {
			med++
		}
	}
	keys := make([]string, 0, len(by))
	for k := range by {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%d %s", by[k], Profiles[k].Label))
	}
	s := "Comptes évalués : " + strings.Join(parts, ", ")
	if med > 0 {
		s += fmt.Sprintf(" ; %d classé(s) avec une confiance moyenne", med)
	}
	return []string{s + " (classification : IAM-020)."}
}

// ReliefNotes : notes d'un contrôle dont des lignes sont retirées (nHigh) ou conservées sans être comptées (medium :
// comptes).
func ReliefNotes(nHigh int, medium []string) []string {
	var out []string
	if nHigh > 0 {
		out = append(out, fmt.Sprintf("%d ligne(s) retirée(s) : droits ou accès attendus pour la fonction de comptes "+
			"à privilèges légitimes (Terraform, CI/CD, outils), classés par IAM-020 ; leurs écarts sont dans PE-006 et "+
			"PE-007.", nHigh))
	}
	if len(medium) > 0 {
		accts := j.SetOf(medium...).Sorted()
		s := "Lignes probablement attendues, non comptées (fonction déduite avec une confiance moyenne) : " +
			strings.Join(accts[:min(6, len(accts))], ", ")
		if len(accts) > 6 {
			s += fmt.Sprintf(" (+%d)", len(accts)-6)
		}
		out = append(out, s+" ; à confirmer dans la fiche de mission (identity_profiles).")
	}
	return out
}

// CandidateNotes : comptes à qualifier (nom ou forme évoquant le déploiement, sans indice d'usage concordant).
func (c *Ctx) CandidateNotes() []string {
	var low []string
	for _, x := range c.ProfAccounts() {
		if x.Conf == ConfLow {
			low = append(low, x.Email)
		}
	}
	if len(low) == 0 {
		return nil
	}
	s := "Comptes à qualifier (nom ou droits évoquant le déploiement, sans indice d'usage) : " +
		strings.Join(low[:min(8, len(low))], ", ")
	if len(low) > 8 {
		s += fmt.Sprintf(" (+%d)", len(low)-8)
	}
	return []string{s + " ; les déclarer dans la fiche de mission (identity_profiles) pour les évaluer."}
}

// Proposals : propositions pour la fiche de mission (--init-mission avec des collectes) : comptes classés avec une
// confiance moyenne ou faible, à confirmer (why) ou à supprimer ; indices et confiance pour mémoire (clés « _ »).
func Proposals(ctxs []*Ctx) *j.OMap {
	out := map[string]*j.OMap{}
	sure := j.Set{}
	for _, c := range ctxs {
		for _, x := range c.ProfAccounts() {
			if x.Declared || x.Conf == ConfHigh {
				sure.Add(x.Email) // fonction établie dans au moins un projet
			} else if _, ok := out[x.Email]; !ok {
				out[x.Email] = j.M("profile", x.Profile, "why", "", "_confiance", ConfText(x),
					"_indices", strings.Join(x.Reasons, " ; "))
			}
		}
	}
	keys := make([]string, 0, len(out))
	for k := range out {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	res := j.NewMap()
	for _, k := range keys {
		if !sure.Has(k) {
			res.Set(k, out[k])
		}
	}
	return res
}

// Unmatched : déclarations de la fiche de mission qui ne correspondent à aucun compte de la collecte.
func (c *Ctx) Unmatched() []string {
	known := c.KnownSAs()
	var out []string
	for _, k := range c.Profiles.Keys() {
		pat := NormMember(k)
		hit := false
		for _, e := range known {
			if Glob(pat, e) {
				hit = true
				break
			}
		}
		if !hit {
			out = append(out, k)
		}
	}
	return out
}

// UnmatchedNotes : note des déclarations sans compte correspondant.
func (c *Ctx) UnmatchedNotes() []string {
	um := c.Unmatched()
	if len(um) == 0 {
		return nil
	}
	s := "Déclarations sans compte correspondant dans ce projet : " + strings.Join(um[:min(8, len(um))], ", ")
	if len(um) > 8 {
		s += fmt.Sprintf(" (+%d)", len(um)-8)
	}
	return []string{s + "."}
}
