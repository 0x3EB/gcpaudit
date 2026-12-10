package model

// Portage de gcpaudit/sareach.py : accès aux comptes de service (qui peut obtenir les droits d'un compte, directement
// ou en prenant le contrôle d'une ressource qui s'exécute avec lui) et privilège effectif d'un compte (projet et
// ancêtres, droits hors du projet lus par Cloud Asset, chaînes d'accès). Dans le paquet model : Ctx.SAPrivilege en
// dépend (pas de cycle d'import).

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"gcpaudit/internal/j"
	"gcpaudit/internal/privesc"
)

const (
	saActAs  = "iam.serviceAccounts.actAs"
	saSetPol = "iam.serviceAccounts.setIamPolicy"
	saKey    = "iam.serviceAccountKeys.create"
	saDeleg  = "iam.serviceAccounts.implicitDelegation"
	saOIDC   = "iam.serviceAccounts.getOpenIdToken"
)

var (
	saToken    = []string{"iam.serviceAccounts.getAccessToken", "iam.serviceAccounts.signBlob", "iam.serviceAccounts.signJwt"}
	saCapsList = append(append([]string{}, saToken...), saSetPol, saKey, saActAs, saDeleg, saOIDC)
	saCaps     = j.SetOf(saCapsList...)
	saTokenSet = j.SetOf(saToken...)
	// permissions qui, accordées sur le projet lui-même, ne donnent que les droits d'un compte de service du projet
	edgePerms = j.SetOf(append(append([]string{}, saToken...), saSetPol, saKey, saDeleg, saOIDC,
		"cloudbuild.builds.create")...)
)

// usage d'un compte de service que donnent les rôles prédéfinis d'impersonation, sans lecture de leur définition
var saRoleCaps = map[string][]string{
	"roles/iam.serviceAccountTokenCreator":       append(append([]string{}, saToken...), saDeleg, saOIDC),
	"roles/iam.serviceAccountOpenIdTokenCreator": {saOIDC},
	"roles/iam.serviceAccountUser":               {saActAs},
	"roles/iam.serviceAccountKeyAdmin":           {saKey},
	"roles/iam.workloadIdentityUser":             {"iam.serviceAccounts.getAccessToken", saOIDC},
	"roles/iam.serviceAccountAdmin":              {saSetPol},
	"roles/owner":                                append(append([]string{}, saToken...), saSetPol, saKey, saActAs, saDeleg, saOIDC),
	"roles/editor":                               {saKey, saActAs},
}

// permissions utiles des rôles prédéfinis courants des politiques de ressources, quand leur définition n'est pas lue
var saKnownPerms = map[string][]string{
	"roles/storage.admin":              {"storage.objects.create", "storage.objects.delete"},
	"roles/storage.objectAdmin":        {"storage.objects.create", "storage.objects.delete"},
	"roles/storage.objectUser":         {"storage.objects.create", "storage.objects.delete"},
	"roles/storage.objectCreator":      {"storage.objects.create"},
	"roles/storage.legacyBucketOwner":  {"storage.objects.create", "storage.objects.delete"},
	"roles/storage.legacyBucketWriter": {"storage.objects.create", "storage.objects.delete"},
	"roles/run.admin":                  {"run.services.update"},
	"roles/run.developer":              {"run.services.update"},
	"roles/cloudfunctions.admin":       {"cloudfunctions.functions.update"},
	"roles/cloudfunctions.developer":   {"cloudfunctions.functions.update"},
}

// KnownRolePerms : permissions connues d'un rôle prédéfini courant dont la définition n'est pas lue (permissions
// utiles et usage d'un compte de service) ; vide s'il n'y figure pas.
func KnownRolePerms(role string) j.Set {
	return j.SetOf(saKnownPerms[role]...).Add(saRoleCaps[role]...)
}

// SATech : moyen de prendre le contrôle d'une ressource exécutée avec un compte de service.
type SATech struct {
	Label string
	Alts  [][]string // alternatives de permissions (toutes celles d'une alternative)
	Need  string     // actAs exigé : « sa » (sur le compte), « projet » (au niveau du projet), "" (non)
	Cond  bool
}

// SATechOrder : ordre des moyens (TECHS Python).
var SATechOrder = []string{"vm-meta", "projet-meta", "oslogin", "script-gcs", "osconfig", "gke-pods", "gke-hostnet",
	"run-rev", "fn-redeploy", "dataproc-job", "ae-deploy", "build-legacy", "build-default", "trigger", "dm"}

var SATechs = map[string]SATech{
	"vm-meta":     {"métadonnées de la VM (clé SSH, script de démarrage)", [][]string{{"compute.instances.setMetadata"}}, "sa", false},
	"projet-meta": {"métadonnées du projet (clé SSH, script de démarrage)", [][]string{{"compute.projects.setCommonInstanceMetadata"}}, "projet", false},
	"oslogin":     {"connexion OS Login", [][]string{{"compute.instances.osLogin"}, {"compute.instances.osAdminLogin"}}, "sa", false},
	"script-gcs": {"script de démarrage hébergé dans Cloud Storage (exécuté au démarrage)",
		[][]string{{"storage.objects.create", "storage.objects.delete"}}, "", false},
	"osconfig": {"VM Manager : patch job ou règle OS (scripts exécutés en root)",
		[][]string{{"osconfig.patchJobs.exec"}, {"osconfig.osPolicyAssignments.create"}, {"osconfig.osPolicyAssignments.update"}}, "", false},
	"gke-pods":      {"pods GKE (serveur de métadonnées du nœud exposé)", [][]string{{"container.pods.create"}, {"container.pods.exec"}}, "", false},
	"gke-hostnet":   {"pods GKE hostNetwork (contournement du serveur de métadonnées GKE)", [][]string{{"container.pods.create"}}, "", true},
	"run-rev":       {"nouvelle révision du service Cloud Run", [][]string{{"run.services.update"}}, "sa", false},
	"fn-redeploy":   {"redéploiement de la fonction", [][]string{{"cloudfunctions.functions.update"}}, "sa", false},
	"dataproc-job":  {"job Dataproc sur le cluster", [][]string{{"dataproc.jobs.create"}}, "sa", false},
	"ae-deploy":     {"déploiement d'une version App Engine", [][]string{{"appengine.versions.create"}}, "sa", false},
	"build-legacy":  {"build Cloud Build (compte hérité par défaut, sans actAs)", [][]string{{"cloudbuild.builds.create"}}, "", false},
	"build-default": {"build Cloud Build avec le compte par défaut", [][]string{{"cloudbuild.builds.create"}}, "sa", false},
	"trigger": {"exécution ou modification du déclencheur Cloud Build",
		[][]string{{"cloudbuild.builds.create"}, {"cloudbuild.builds.update"}}, "sa", false},
	"dm": {"déploiement Deployment Manager (compte des API Google)", [][]string{{"deploymentmanager.deployments.create"}}, "", false},
}

// libellés de la colonne « exploitation » de PE-002
const (
	ExplToken      = "directe : jeton d'accès"
	ExplPolicy     = "directe : modification de la politique IAM du compte"
	ExplKey        = "directe : clé du compte"
	ExplDeploy     = "rattachement à une ressource : "
	ExplXProj      = "rattachement à une ressource d'un autre projet (usage inter-projets non bloqué)"
	ExplForeign    = "rattachement à une ressource du projet du compte ou d'un autre projet (droits de déploiement non visibles)"
	ExplNoDeploy   = "rattachement impossible : aucun droit de déploiement dans le projet, usage inter-projets bloqué"
	ExplKeyBlocked = "clé : création bloquée par contrainte d'organisation"
	ExplDeleg      = "délégation : comptes que le compte cible peut usurper"
	ExplOIDC       = "jeton OIDC uniquement (aucun accès aux API Google)"
	ExplCond       = "sous condition IAM (à vérifier)"
	NotRequired    = "non requis"
)

// sources des ressources exécutées avec un compte de service (non lues : chemins non évalués)
var saSources = []string{"compute.instances", "gke.clusters", "run.services", "functions.list", "dataproc.clusters",
	"cloudbuild.triggers", "appengine.app"}
var scriptKeys = []string{"startup-script-url", "windows-startup-script-url", "sysprep-specialize-script-url"}
var skipMembers = []string{"deleted:", "projectOwner:", "projectEditor:", "projectViewer:"}

const saPyWS = `\t\n\x0b\f\r\x{1c}-\x{1f} \x{85}\x{a0}\x{1680}\x{2000}-\x{200a}\x{2028}\x{2029}\x{202f}\x{205f}\x{3000}`

var gcsURL = regexp.MustCompile(`^(?:gs://|https?://storage\.(?:googleapis|cloud\.google)\.com/)([^/?#` + saPyWS + `]+)`)
var scopeOrder = map[string]int{"organisation": 0, "dossier": 1, "projet": 2}
var assetScopes = map[string]string{"cloudresourcemanager.googleapis.com/Organization": "organisation",
	"cloudresourcemanager.googleapis.com/Folder": "dossier", "cloudresourcemanager.googleapis.com/Project": "projet"}

// mots d'un nom de compte de service évoquant le déploiement ou l'administration (Terraform, CI/CD...)
var nameWords = j.SetOf("admin", "ansible", "argo", "argocd", "atlantis", "automation", "bootstrap", "build", "builder",
	"cd", "ci", "cicd", "cloudbuild", "deploy", "deployer", "deployment", "flux", "github", "gitlab", "iac", "infra",
	"jenkins", "org", "pipeline", "pipelines", "provisioner", "pulumi", "seed", "spinnaker", "terraform", "tf", "tfe")
var nonLetters = regexp.MustCompile(`[^a-z]+`)

var saInterest = func() j.Set {
	s := j.SetOf(saCapsList...)
	for _, kv := range privesc.ActasCombos {
		s.Add(kv.K)
	}
	for _, t := range SATechs {
		for _, alt := range t.Alts {
			s.Add(alt...)
		}
	}
	return s
}()

// ------------------------------------------------------------------ rôles et permissions

// SARoleCaps : permissions d'usage d'un compte de service que donne un rôle posé sur sa politique ; ok=false si la
// définition n'est pas lue (role_caps).
func (c *Ctx) SARoleCaps(role string) (j.Set, bool) {
	if caps, ok := saRoleCaps[role]; ok {
		return j.SetOf(caps...), true
	}
	perms, ok := c.RolePerms(role)
	if !ok {
		return nil, false
	}
	return perms.Inter(saCaps), true
}

// SAFilterCaps : permissions d'usage d'un compte de service parmi des permissions (définition d'un rôle).
func SAFilterCaps(perms j.Set) j.Set { return perms.Inter(saCaps) }

// rolePermsX : définition lue, sinon permissions connues des rôles prédéfinis courants ; plus l'usage des comptes
// de service des rôles d'impersonation.
func (c *Ctx) rolePermsX(role string) j.Set {
	out := j.Set{}
	if p, ok := c.RolePerms(role); ok {
		out.Add(p.Sorted()...)
	} else {
		out.Add(saKnownPerms[role]...)
	}
	return out.Add(saRoleCaps[role]...)
}

type idxEntry struct {
	unc   bool
	scope string
}

// saIndex : {membre: {permission: (sans condition, portée)}} (projet et ancêtres lisibles ; ancestorsOnly : dossiers
// et organisation seulement).
func (c *Ctx) saIndex(ancestorsOnly bool) map[string]map[string]idxEntry {
	name := "sareach.index"
	if ancestorsOnly {
		name = "sareach.index_anc"
	}
	return c.Cached(name, func() any {
		idx := map[string]map[string]idxEntry{}
		for _, b := range c.Bindings(true) {
			m := b.Member
			if strings.HasPrefix(m, "deleted:") || (ancestorsOnly && b.Scope == "projet") {
				continue
			}
			perms := c.rolePermsX(b.Role).Inter(saInterest)
			if len(perms) == 0 {
				continue
			}
			unc := b.Condition == ""
			d := idx[m]
			if d == nil {
				d = map[string]idxEntry{}
				idx[m] = d
			}
			for p := range perms {
				cur, ok := d[p]
				if !ok || (unc && !cur.unc) {
					d[p] = idxEntry{unc, b.Scope}
				}
			}
		}
		return idx
	}).(map[string]map[string]idxEntry)
}

// deployPerm : première permission de déploiement avec un compte de service (ACTAS_COMBOS) détenue sans condition.
func (c *Ctx) deployPerm(member string) string {
	have := c.saIndex(false)[member]
	for _, kv := range privesc.ActasCombos {
		if e, ok := have[kv.K]; ok && e.unc {
			return kv.K
		}
	}
	return ""
}

func (c *Ctx) orgpolTrue(constraint string) bool {
	v, ok := c.Orgpol(constraint)
	return ok && v
}

// SAExpl : exploitation d'un usage d'un compte de service. Eff : 1 effectif, 0 non, -1 selon les comptes que le
// compte cible peut usurper (délégation).
type SAExpl struct {
	Label string
	Eff   int
	Kind  string
}

// SAExploit : usage d'un compte de service que donnent ces permissions à un membre (exploit) ; ok=false si aucun.
func (c *Ctx) SAExploit(member string, caps j.Set, local bool) (SAExpl, bool) {
	if len(caps.Inter(saTokenSet)) > 0 {
		return SAExpl{ExplToken, 1, "jeton"}, true
	}
	if caps.Has(saSetPol) {
		return SAExpl{ExplPolicy, 1, "politique"}, true
	}
	if caps.Has(saKey) && !(local && c.orgpolTrue("iam.disableServiceAccountKeyCreation")) {
		return SAExpl{ExplKey, 1, "clé"}, true
	}
	if caps.Has(saActAs) {
		if dp := c.deployPerm(member); dp != "" {
			return SAExpl{ExplDeploy + dp, 1, "rattachement"}, true
		}
		if !local {
			return SAExpl{ExplForeign, 1, "rattachement"}, true
		}
		if c.orgpolTrue("iam.disableCrossProjectServiceAccountUsage") {
			return SAExpl{ExplNoDeploy, 0, "rattachement"}, true
		}
		return SAExpl{ExplXProj, 1, "rattachement"}, true
	}
	if caps.Has(saKey) {
		return SAExpl{ExplKeyBlocked, 0, "clé"}, true
	}
	if caps.Has(saDeleg) {
		return SAExpl{ExplDeleg, -1, "délégation"}, true
	}
	if caps.Has(saOIDC) {
		return SAExpl{ExplOIDC, 0, "oidc"}, true
	}
	return SAExpl{}, false
}

type saPolicy struct {
	email string
	pol   j.V
	local bool
}

// saPolicies : politiques IAM lues des comptes du projet (iam.sa_iam), puis de ceux d'autres projets (iam.ext_sa_iam),
// par ordre d'adresse.
func (c *Ctx) saPolicies() []saPolicy {
	var out []saPolicy
	for _, p := range []struct {
		prefix string
		local  bool
	}{{"iam.sa_iam", true}, {"iam.ext_sa_iam", false}} {
		subs := c.Sub(p.prefix)
		sort.SliceStable(subs, func(a, b int) bool { return subs[a].K < subs[b].K })
		for _, kv := range subs {
			if kv.V.G("status").Str() == "ok" {
				out = append(out, saPolicy{kv.K, kv.V.G("data").Or(j.NewMap()), p.local})
			}
		}
	}
	return out
}

// bindingActive : (active, sous condition) d'une liaison : une condition expirée ne donne plus aucun droit.
func (c *Ctx) bindingActive(b j.V) (bool, bool) {
	cond := b.G("condition").Or(j.NewMap())
	if cond.Truthy() {
		if !cond.IsMap() {
			panic(fmt.Sprintf("AttributeError: '%s' object has no attribute 'get'", j.PyType(cond)))
		}
		if ConditionExpired(cond.G("expression"), c.Now) {
			return false, true
		}
	}
	return true, cond.Truthy()
}

func hasMember(b j.V, member string) bool { return b.G("members").Or([]any{}).In(member) }

// ------------------------------------------------------------------ ressources exécutées avec un compte

// SAWorkload : ressource exécutée avec un compte de service.
type SAWorkload struct {
	Label   string
	SA      string
	Limited bool
	Techs   []string
	Pols    map[string][]j.V
}

type saWorkloads struct {
	ws     []SAWorkload
	unread []string
	notes  []string
}

func (c *Ctx) projectMetaOpt() *j.OMap {
	out := j.NewMap()
	for _, i := range c.Opt("compute.project").Or(j.NewMap()).G("commonInstanceMetadata").Or(j.NewMap()).G("items").L() {
		out.Set(i.G("key").Str(), i.GD("value", "").X)
	}
	return out
}

func (c *Ctx) metaOn(inst j.V, key string) bool {
	for _, items := range []*j.OMap{MetaItems(inst), c.projectMetaOpt()} {
		if v, ok := items.Get(key); ok {
			if b, ok := ParseBool(v); ok {
				return b
			}
		}
	}
	return false
}

func (c *Ctx) scriptBuckets(inst j.V) []string {
	im, pm := MetaItems(inst), c.projectMetaOpt()
	var out []string
	for _, k := range scriptKeys {
		v, ok := im.Get(k)
		if !ok {
			v, _ = pm.Get(k)
		}
		if mm := gcsURL.FindStringSubmatch(j.PyStrip(j.Of(v).Or("").Py())); mm != nil && !j.Contains(out, mm[1]) {
			out = append(out, mm[1])
		}
	}
	return out
}

func fullScope(scopes j.V) bool {
	for _, s := range scopes.L() {
		if strings.HasSuffix(s.Py(), "/cloud-platform") {
			return true
		}
	}
	return false
}

// SAWorkloads : (ressources, sources non lues, notes) : ressources exécutées avec un compte de service.
func (c *Ctx) SAWorkloads() ([]SAWorkload, []string, []string) {
	r := c.Cached("sareach.workloads", func() any {
		var out []SAWorkload
		var notes, outside []string
		num := c.Number()
		dce := ""
		if num != "" {
			dce = c.DefaultCESA()
		}
		buckets := j.Set{}
		for _, b := range c.Opt("storage.buckets").L() {
			buckets.Add(b.G("name").Or("").Py())
		}
		for _, i := range c.Opt("compute.instances").L() {
			sas := i.G("serviceAccounts").L()
			sa := ""
			if len(sas) > 0 {
				sa = sas[0].Or(j.NewMap()).G("email").Or("").Py()
			}
			if sa == "" {
				continue
			}
			techs, pols := []string{"vm-meta", "projet-meta"}, map[string][]j.V{}
			if c.metaOn(i, "enable-oslogin") {
				techs = append(techs, "oslogin")
			}
			bks := c.scriptBuckets(i)
			var mine []string
			for _, b := range bks {
				if buckets.Has(b) {
					mine = append(mine, b)
				} else if !j.Contains(outside, b) {
					outside = append(outside, b)
				}
			}
			if len(mine) > 0 {
				techs = append(techs, "script-gcs")
				for _, b := range mine {
					pols["script-gcs"] = append(pols["script-gcs"], c.Opt("storage.iam:"+b))
				}
			}
			if c.metaOn(i, "enable-osconfig") {
				techs = append(techs, "osconfig")
			}
			out = append(out, SAWorkload{"VM " + i.G("name").Or("").Py(), sa, !fullScope(sas[0].G("scopes")), techs, pols})
		}
		if len(outside) > 0 {
			notes = append(notes, "Scripts de démarrage hébergés dans des buckets hors du projet (droits non lus) : "+
				strings.Join(outside, ", ")+".")
		}
		for _, cl := range c.Opt("gke.clusters").L() {
			if cl.G("autopilot").Or(j.NewMap()).G("enabled").Truthy() {
				continue // Autopilot : serveur de métadonnées GKE imposé, pods hostNetwork refusés
			}
			wi := cl.G("workloadIdentityConfig").Or(j.NewMap()).G("workloadPool").Truthy()
			for _, p := range cl.G("nodePools").L() {
				cfg := p.G("config").Or(j.NewMap())
				sa := cfg.G("serviceAccount").Or("default").Py()
				if sa == "default" {
					sa = dce
				}
				if sa == "" {
					continue
				}
				wmc := cfg.G("workloadMetadataConfig").Or(j.NewMap())
				def := "GCE_METADATA"
				if wi {
					def = "GKE_METADATA"
				}
				mode := wmc.G("mode").Or(wmc.G("nodeMetadata")).Or(def).Py()
				tech := "gke-pods"
				if mode == "GKE_METADATA" || mode == "GKE_METADATA_SERVER" {
					tech = "gke-hostnet"
				}
				out = append(out, SAWorkload{"nœuds GKE " + cl.G("name").Or("").Py() + "/" + p.G("name").Or("").Py(), sa,
					!fullScope(cfg.G("oauthScopes")), []string{tech}, map[string][]j.V{}})
			}
		}
		for _, s := range c.Opt("run.services").L() {
			name := s.G("name").Or("").Py()
			sa := s.G("template").Or(j.NewMap()).G("serviceAccount").Or("").Py()
			if sa == "" {
				sa = dce
			}
			if sa != "" {
				out = append(out, SAWorkload{"Cloud Run " + Last(name), sa, false, []string{"run-rev"},
					map[string][]j.V{"run-rev": {c.Opt("run.iam:" + name)}}})
			}
		}
		for _, f := range c.Opt("functions.list").L() {
			name := f.G("name").Or("").Py()
			sc := f.G("serviceConfig").Or(j.NewMap())
			sa := sc.G("serviceAccountEmail").Or(f.G("serviceAccountEmail")).Or("").Py()
			if sa == "" { // compte d'exécution par défaut : Compute (2e génération) ou App Engine (1re génération)
				if sc.Truthy() || j.Eq(f.G("environment").X, "GEN_2") {
					sa = dce
				} else {
					sa = c.DefaultAESA()
				}
			}
			if sa != "" {
				out = append(out, SAWorkload{"fonction " + Last(name), sa, false, []string{"fn-redeploy"},
					map[string][]j.V{"fn-redeploy": {c.Opt("functions.iam:" + name)}}})
			}
		}
		for _, cl := range c.Opt("dataproc.clusters").L() {
			sa := cl.G("config").Or(j.NewMap()).G("gceClusterConfig").Or(j.NewMap()).G("serviceAccount").Or("").Py()
			if sa == "" {
				sa = dce
			}
			if sa != "" {
				out = append(out, SAWorkload{"cluster Dataproc " + cl.G("clusterName").Or("").Py(), sa, false,
					[]string{"dataproc-job"}, map[string][]j.V{}})
			}
		}
		vers := c.Sub("appengine.versions")
		sort.SliceStable(vers, func(a, b int) bool { return vers[a].K < vers[b].K })
		for _, kv := range vers {
			if kv.V.G("status").Str() != "ok" {
				continue
			}
			for _, v := range kv.V.G("data").L() {
				out = append(out, SAWorkload{"App Engine " + kv.K + "/" + v.G("id").Or("").Py(),
					v.G("serviceAccount").Or(c.DefaultAESA()).Py(), false, []string{"ae-deploy"}, map[string][]j.V{}})
			}
		}
		legacy := ""
		if num != "" {
			legacy = num + "@cloudbuild.gserviceaccount.com"
		}
		dflt := c.BuildDefaultSA()
		if dflt != "" {
			tech := "build-default"
			if dflt == legacy {
				tech = "build-legacy"
			}
			out = append(out, SAWorkload{"builds Cloud Build", dflt, false, []string{tech}, map[string][]j.V{}})
		}
		for _, t := range c.Opt("cloudbuild.triggers").L() {
			sa := lastSlash(t.G("serviceAccount").Or("").Py())
			if sa != "" && sa != dflt && !t.G("disabled").Truthy() {
				out = append(out, SAWorkload{"déclencheur " + t.G("name").Or(t.G("id")).Or("").Py(), sa, false,
					[]string{"trigger"}, map[string][]j.V{}})
			}
		}
		if en, _ := c.EnabledServices(); en.Has("deploymentmanager.googleapis.com") && num != "" {
			out = append(out, SAWorkload{"Deployment Manager", num + "@cloudservices.gserviceaccount.com", false,
				[]string{"dm"}, map[string][]j.V{}})
		}
		var unread []string
		for _, k := range saSources {
			if st := c.St(k); st != "ok" && st != "api_off" && st != "notfound" {
				unread = append(unread, k)
			}
		}
		return saWorkloads{out, unread, notes}
	}).(saWorkloads)
	return r.ws, r.unread, r.notes
}

func lastSlash(s string) string { return s[strings.LastIndex(s, "/")+1:] }

// BuildDefaultSA : compte de service par défaut des builds : celui que déclare Cloud Build, sinon le compte hérité
// quand les déclencheurs sont lisibles ; "" s'il est inconnu.
func (c *Ctx) BuildDefaultSA() string {
	num := c.Number()
	legacy := ""
	if num != "" {
		legacy = num + "@cloudbuild.gserviceaccount.com"
	}
	if d := c.Opt("cloudbuild.default_sa"); d.IsMap() {
		if s := lastSlash(d.G("serviceAccountEmail").Or("").Py()); s != "" {
			return s
		}
		return legacy
	}
	if c.St("cloudbuild.triggers") == "ok" {
		return legacy
	}
	return ""
}

// holders : {membre: sous condition} des membres qui détiennent toutes les permissions d'au moins une alternative
// (projet et ancêtres, complétés par l'une des politiques de ressource) ; key : clé de cache ("" : pas de cache).
func (c *Ctx) holders(alts [][]string, pols []j.V, key string) map[string]bool {
	cache := c.Cached("sareach.holders", func() any { return map[string]map[string]bool{} }).(map[string]map[string]bool)
	if key != "" {
		if h, ok := cache[key]; ok {
			return h
		}
	}
	idx := c.saIndex(false)
	best := map[string]bool{}
	var ps []j.V
	for _, p := range pols {
		if p.IsMap() {
			ps = append(ps, p)
		}
	}
	if len(ps) == 0 {
		ps = []j.V{{}}
	}
	for _, pol := range ps {
		extra := map[string]map[string]bool{}
		for _, b := range pol.Or(j.NewMap()).G("bindings").L() {
			active, cond := c.bindingActive(b)
			if !active {
				continue
			}
			perms := c.rolePermsX(b.G("role").Or("").Py()).Inter(saInterest)
			for _, mv := range b.G("members").L() {
				m := mv.Str()
				d := extra[m]
				if d == nil {
					d = map[string]bool{}
					extra[m] = d
				}
				for p := range perms {
					d[p] = d[p] || !cond
				}
			}
		}
		members := j.Set{}
		for m := range idx {
			members.Add(m)
		}
		for m := range extra {
			members.Add(m)
		}
		for m := range members {
			have := map[string]bool{}
			for p, e := range idx[m] {
				have[p] = e.unc
			}
			for p, u := range extra[m] {
				have[p] = have[p] || u
			}
			found, anyUnc := false, false
			for _, alt := range alts {
				all, allUnc := true, true
				for _, p := range alt {
					u, ok := have[p]
					if !ok {
						all = false
						break
					}
					allUnc = allUnc && u
				}
				if all {
					found = true
					anyUnc = anyUnc || allUnc
				}
			}
			if found {
				cond := !anyUnc
				if prev, ok := best[m]; ok {
					best[m] = prev && cond
				} else {
					best[m] = cond
				}
			}
		}
	}
	if key != "" {
		cache[key] = best
	}
	return best
}

type actas struct {
	cond  bool
	label string
	ok    bool
}

// actasOn : (sous condition, libellé) si le membre détient actAs sur le compte (projet et ancêtres, ou politique du
// compte) ; compte d'un autre projet : dossiers et organisation seulement.
func (c *Ctx) actasOn(member, sa string) actas {
	cache := c.Cached("sareach.actas", func() any { return map[[2]string]actas{} }).(map[[2]string]actas)
	k := [2]string{member, sa}
	if a, ok := cache[k]; ok {
		return a
	}
	a := c.actasOn1(member, sa)
	cache[k] = a
	return a
}

func (c *Ctx) actasOn1(member, sa string) actas {
	cur, has := c.saIndex(c.IsForeignSA("serviceAccount:" + sa))[member][saActAs]
	if has && cur.unc {
		return actas{false, "détenu (" + cur.scope + ")", true}
	}
	pol := c.Opt("iam.sa_iam:" + sa)
	if pol.Nil() {
		pol = c.Opt("iam.ext_sa_iam:" + sa)
	}
	onSA := false
	for _, b := range pol.Or(j.NewMap()).G("bindings").L() {
		if !hasMember(b, member) {
			continue
		}
		caps, _ := c.SARoleCaps(b.G("role").Or("").Py())
		if !caps.Has(saActAs) {
			continue
		}
		active, cond := c.bindingActive(b)
		if !active {
			continue
		}
		if !cond {
			return actas{false, "détenu (compte de service)", true}
		}
		onSA = true
	}
	if has {
		return actas{true, "détenu (" + cur.scope + ")", true}
	}
	if onSA {
		return actas{true, "détenu (compte de service)", true}
	}
	return actas{}
}

// ActasOn : actAs détenu par le membre sur le compte (projet et ancêtres, ou politique du compte) : ok, et cond s'il ne
// l'est que sous condition IAM.
func (c *Ctx) ActasOn(member, sa string) (cond, ok bool) {
	a := c.actasOn(member, sa)
	return a.cond, a.ok
}

// SAPolicyRead : politique IAM du compte de service lue (iam.sa_iam, ou iam.ext_sa_iam pour un compte d'un autre
// projet) : sinon actAs détenu sur ce seul compte ne se voit pas, et son absence ne se conclut pas.
func (c *Ctx) SAPolicyRead(sa string) bool {
	for _, p := range []string{"iam.sa_iam", "iam.ext_sa_iam"} {
		if st := c.St(p + ":" + sa); st == "ok" || st == "api_off" || st == "notfound" {
			return true
		}
	}
	return false
}

// ActasProject : actAs détenu par le membre au niveau du projet ou d'un ancêtre : ok, et cond s'il ne l'est que sous
// condition IAM.
func (c *Ctx) ActasProject(member string) (cond, ok bool) {
	a := c.actasProject(member)
	return a.cond, a.ok
}

func (c *Ctx) actasProject(member string) actas {
	cur, has := c.saIndex(false)[member][saActAs]
	if !has {
		return actas{}
	}
	return actas{!cur.unc, "détenu (" + cur.scope + ")", true}
}

// SAEdge : chemin de rebond (contrôle d'une ressource exécutée avec un compte de service).
type SAEdge struct {
	From, To, Tech, Res, ActAs string
	Cond, Limited              bool
}

// SAServiceEdges : chemins de rebond pour chaque principal capable de prendre le contrôle d'une ressource exécutée avec
// un compte de service.
func (c *Ctx) SAServiceEdges() []SAEdge {
	return c.Cached("sareach.service_edges", func() any {
		var out []SAEdge
		ws, _, _ := c.SAWorkloads()
		for _, w := range ws {
			for _, t := range w.Techs {
				tech := SATechs[t]
				pols := w.Pols[t]
				key := t
				if len(pols) > 0 {
					key = ""
				}
				hold := c.holders(tech.Alts, pols, key)
				ms := make([]string, 0, len(hold))
				for m := range hold {
					ms = append(ms, m)
				}
				sort.Strings(ms)
				for _, m := range ms {
					// membres de commodité des politiques de bucket (projectOwner:...) : rôles de base du projet
					if m == "serviceAccount:"+w.SA || hasAnyPrefix(m, skipMembers) || IsServiceAgent(m) {
						continue
					}
					var a actas
					switch tech.Need {
					case "sa":
						a = c.actasOn(m, w.SA)
					case "projet":
						a = c.actasProject(m)
					default:
						a = actas{false, NotRequired, true}
					}
					if !a.ok {
						continue
					}
					out = append(out, SAEdge{m, w.SA, t, w.Label, a.label, hold[m] || a.cond || tech.Cond, w.Limited})
				}
			}
		}
		return out
	}).([]SAEdge)
}

func hasAnyPrefix(s string, ps []string) bool {
	for _, p := range ps {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

// ------------------------------------------------------------------ graphe et privilège effectif

type saGraph struct {
	g   map[string][]string // voisins triés
	tok map[string]j.Set
}

func (c *Ctx) saGraph() saGraph {
	return c.Cached("sareach.graph", func() any {
		g := map[string]map[string]string{}
		tok := map[string]j.Set{}
		type pair struct{ m, t string }
		var deleg []pair
		add := func(member, dst, kind string) {
			if strings.HasPrefix(member, "serviceAccount:") {
				src := member[len("serviceAccount:"):]
				if src != dst {
					if g[src] == nil {
						g[src] = map[string]string{}
					}
					if _, ok := g[src][dst]; !ok {
						g[src][dst] = kind
					}
					if kind == "jeton" {
						if tok[src] == nil {
							tok[src] = j.Set{}
						}
						tok[src].Add(dst)
					}
				}
			}
		}
		grant := func(member, dst string, caps j.Set, local bool) {
			x, ok := c.SAExploit(member, caps, local)
			if !ok {
				return
			}
			if x.Kind == "délégation" {
				deleg = append(deleg, pair{member, dst})
			} else if x.Eff == 1 {
				add(member, dst, x.Kind)
			}
		}
		for _, sp := range c.saPolicies() {
			for _, b := range sp.pol.G("bindings").L() {
				if b.G("condition").Truthy() {
					continue
				}
				caps, _ := c.SARoleCaps(b.G("role").Or("").Py())
				for _, mv := range b.G("members").L() {
					grant(mv.Str(), sp.email, caps, sp.local)
				}
			}
		}
		sas, _ := c.ProjectSAs()
		sas = j.Sorted(sas)
		idx := c.saIndex(false)
		members := make([]string, 0, len(idx))
		for m := range idx {
			members = append(members, m)
		}
		sort.Strings(members)
		for _, m := range members {
			if strings.HasPrefix(m, "serviceAccount:") {
				caps := j.Set{}
				for p, e := range idx[m] {
					if e.unc && saCaps.Has(p) {
						caps.Add(p)
					}
				}
				for _, t := range sas {
					grant(m, t, caps, true)
				}
			}
		}
		for _, e := range c.SAServiceEdges() {
			if !(e.Cond || e.Limited) {
				add(e.From, e.To, "ressource")
			}
		}
		subs := c.Sub("asset.sa_iam")
		sort.SliceStable(subs, func(a, b int) bool { return subs[a].K < subs[b].K })
		for _, kv := range subs {
			if kv.V.G("status").Str() != "ok" {
				continue
			}
			member := "serviceAccount:" + kv.K
			for _, res := range kv.V.G("data").L() {
				if !j.Eq(res.G("assetType").X, "iam.googleapis.com/ServiceAccount") {
					continue
				}
				y := Last(res.G("resource").Or("").Py())
				if !strings.Contains(y, "@") {
					continue
				}
				for _, b := range res.G("policy").Or(j.NewMap()).G("bindings").L() {
					if b.G("condition").Truthy() || !hasMember(b, member) {
						continue
					}
					caps, _ := c.SARoleCaps(b.G("role").Or("").Py())
					grant(member, y, caps, false)
				}
			}
		}
		// implicitDelegation sur t : jetons des comptes dont t obtient lui-même un jeton
		for _, d := range deleg {
			for _, w := range tok[d.t].Sorted() {
				add(d.m, w, "délégation")
			}
		}
		out := map[string][]string{}
		for k, v := range g {
			ks := make([]string, 0, len(v))
			for d := range v {
				ks = append(ks, d)
			}
			sort.Strings(ks)
			out[k] = ks
		}
		return saGraph{out, tok}
	}).(saGraph)
}

// SAPriv : privilège effectif d'un compte de service.
type SAPriv struct {
	Text    string
	Outside bool // droits hors du projet
	Role    string
}

// saRank : (rang, libellé) du privilège que donne un rôle ; ok=false sinon.
func (c *Ctx) saRank(role string, local bool) (int, string, bool) {
	if IsPrimitive(role) || IsAdminRole(role) {
		return 0, role, true
	}
	perms, _ := c.RolePerms(role)
	var hit []string
	for p := range perms {
		if privesc.IsDangerous(p) && p != saOIDC && !(local && edgePerms.Has(p)) {
			hit = append(hit, p)
		}
	}
	if len(hit) == 0 {
		return 0, "", false
	}
	sort.Strings(hit)
	return 1, fmt.Sprintf("%s (%s)", role, hit[0]), true
}

func (c *Ctx) ownPrivilege(email string) (string, string, bool) {
	var binds []Binding
	for _, b := range c.MemberRoles("serviceAccount:" + email) {
		if b.Condition == "" {
			binds = append(binds, b)
		}
	}
	roles := j.Set{}
	for _, b := range binds {
		roles.Add(b.Role)
	}
	bestRank, bestLabel, bestRole, found := 0, "", "", false
	for _, r := range roles.Sorted() {
		local := true
		for _, b := range binds {
			if b.Role == r && b.Scope != "projet" {
				local = false
			}
		}
		rank, label, ok := c.saRank(r, local)
		if ok && (!found || rank < bestRank) {
			bestRank, bestLabel, bestRole, found = rank, label, r, true
		}
	}
	return bestLabel, bestRole, found
}

// assetWhere : (type, libellé) de la portée d'un résultat Cloud Asset ; ok=false si elle est déjà évaluée ou n'est
// ni un projet, ni un dossier, ni l'organisation.
func (c *Ctx) assetWhere(res j.V) (string, string, bool) {
	kind, ok := assetScopes[res.G("assetType").Or("").Py()]
	if !ok {
		return "", "", false
	}
	name := Last(res.G("resource").Or("").Py())
	num := c.Number()
	if kind == "projet" {
		if name == c.P || name == num || (num != "" && j.Eq(res.G("project").X, "projects/"+num)) {
			return "", "", false
		}
	} else {
		for _, p := range c.Policies()[1:] {
			if p.Scope == kind+" "+name && p.Status == "ok" {
				return "", "", false
			}
		}
	}
	return kind, kind + " " + name, true
}

func (c *Ctx) outsidePrivilege(email string) (string, string, bool) {
	r := c.Res("asset.sa_iam:" + email)
	if r.G("status").Str() != "ok" {
		return "", "", false
	}
	member := "serviceAccount:" + email
	type key struct {
		scope, rank  int
		where, label string
	}
	less := func(a, b key) bool {
		if a.scope != b.scope {
			return a.scope < b.scope
		}
		if a.rank != b.rank {
			return a.rank < b.rank
		}
		if a.where != b.where {
			return a.where < b.where
		}
		return a.label < b.label
	}
	var best key
	bestText, bestRole, found := "", "", false
	for _, res := range r.G("data").L() {
		kind, where, ok := c.assetWhere(res)
		if !ok {
			continue
		}
		for _, b := range res.G("policy").Or(j.NewMap()).G("bindings").L() {
			if b.G("condition").Truthy() || !hasMember(b, member) {
				continue
			}
			role := b.G("role").Or("").Py()
			rank, label, ok := c.saRank(role, false)
			if !ok {
				continue
			}
			k := key{scopeOrder[kind], rank, where, label}
			if !found || less(k, best) {
				best, bestText, bestRole, found = k, where+" : "+label, role, true
			}
		}
	}
	return bestText, bestRole, found
}

func (c *Ctx) saDirect(email string) (SAPriv, bool) {
	cache := c.Cached("sareach.direct", func() any { return map[string]*SAPriv{} }).(map[string]*SAPriv)
	if p, ok := cache[email]; ok {
		if p == nil {
			return SAPriv{}, false
		}
		return *p, true
	}
	ownT, ownR, own := c.ownPrivilege(email)
	outT, outR, out := c.outsidePrivilege(email)
	if !own && !out {
		cache[email] = nil
		return SAPriv{}, false
	}
	var parts []string
	role := outR
	if own {
		parts = append(parts, ownT)
		role = ownR
	}
	if out {
		parts = append(parts, outT)
	}
	p := &SAPriv{strings.Join(parts, " | "), out, role}
	cache[email] = p
	return *p, true
}

// SAChain : privilège obtenu par une chaîne d'accès (le plus court chemin vers un compte privilégié).
func (c *Ctx) SAChain(email string) (SAPriv, bool) {
	g := c.saGraph().g
	type item struct {
		cur  string
		path []string
	}
	seen := j.SetOf(email)
	queue := []item{{email, nil}}
	for len(queue) > 0 {
		it := queue[0]
		queue = queue[1:]
		for _, nxt := range g[it.cur] {
			if seen.Has(nxt) {
				continue
			}
			seen.Add(nxt)
			p2 := append(append([]string{}, it.path...), nxt)
			if d, ok := c.saDirect(nxt); ok {
				parts := make([]string, 0, len(p2)+1)
				for _, n := range p2 {
					parts = append(parts, "via "+n)
				}
				parts = append(parts, d.Text)
				return SAPriv{strings.Join(parts, " → "), d.Outside, d.Role}, true
			}
			queue = append(queue, item{nxt, p2})
		}
	}
	return SAPriv{}, false
}

// SAPrivilegeOf : privilège effectif d'un compte de service (privilege) ; ok=false s'il n'est pas privilégié.
func (c *Ctx) SAPrivilegeOf(email string) (SAPriv, bool) {
	cache := c.Cached("sareach.priv", func() any { return map[string]*SAPriv{} }).(map[string]*SAPriv)
	if p, ok := cache[email]; ok {
		if p == nil {
			return SAPriv{}, false
		}
		return *p, true
	}
	p, ok := c.saDirect(email)
	if !ok {
		p, ok = c.SAChain(email)
	}
	if !ok {
		cache[email] = nil
		return SAPriv{}, false
	}
	cache[email] = &p
	return p, true
}

// SADelegPrivilege : privilège obtenu par délégation (implicitDelegation sur ce compte) : celui du premier compte dont
// ce compte obtient un jeton et qui est privilégié.
func (c *Ctx) SADelegPrivilege(email string) (SAPriv, bool) {
	for _, w := range c.saGraph().tok[email].Sorted() {
		if p, ok := c.SAPrivilegeOf(w); ok {
			return SAPriv{"via " + w + " → " + p.Text, p.Outside, p.Role}, true
		}
	}
	return SAPriv{}, false
}

// saGain : le compte apporte-t-il au membre des droits qu'il n'a pas déjà ?
func (c *Ctx) saGain(member string, p SAPriv) bool {
	if p.Outside {
		return true
	}
	roles := j.Set{}
	for _, b := range c.MemberRoles(member) {
		if b.Condition == "" {
			roles.Add(b.Role)
		}
	}
	return !(roles.Has("roles/owner") || roles.Has(p.Role))
}

// ------------------------------------------------------------------ restitution

// SAServiceRows : (lignes effectives, lignes sous condition, autres chemins) des chemins de rebond vers des comptes
// de service privilégiés, agrégés par (principal, moyen, compte de service, portée du jeton).
func (c *Ctx) SAServiceRows() ([]any, []any, int) {
	type gkey struct {
		from, tech, to string
		limited        bool
	}
	type group struct {
		res   []string
		eff   bool
		actas string
	}
	groups := map[gkey]*group{}
	var order []gkey
	for _, e := range c.SAServiceEdges() {
		k := gkey{e.From, e.Tech, e.To, e.Limited}
		g := groups[k]
		if g == nil {
			g = &group{actas: e.ActAs}
			groups[k] = g
			order = append(order, k)
		}
		if !j.Contains(g.res, e.Res) {
			g.res = append(g.res, e.Res)
		}
		if !(e.Cond || e.Limited) && !g.eff {
			g.eff, g.actas = true, e.ActAs
		}
	}
	high := map[string]string{}
	for _, k := range order {
		if _, ok := high[k.from]; !ok {
			high[k.from] = c.HighRolesOf(k.from)
		}
	}
	techIdx := map[string]int{}
	for i, t := range SATechOrder {
		techIdx[t] = i
	}
	sorted := append([]gkey{}, order...)
	sort.SliceStable(sorted, func(a, b int) bool {
		x, y := sorted[a], sorted[b]
		hx, hy := high[x.from] != "—", high[y.from] != "—"
		if hx != hy {
			return !hx
		}
		if x.from != y.from {
			return x.from < y.from
		}
		if x.to != y.to {
			return x.to < y.to
		}
		if techIdx[x.tech] != techIdx[y.tech] {
			return techIdx[x.tech] < techIdx[y.tech]
		}
		return !x.limited && y.limited
	})
	var fail, info []any
	other := 0
	for _, k := range sorted {
		g := groups[k]
		p, ok := c.SAPrivilegeOf(k.to)
		if !ok || !c.saGain(k.from, p) {
			other++
			continue
		}
		scope := "cloud-platform"
		if k.limited {
			scope = "scopes limités"
		}
		row := R("principal", k.from, "technique", SATechs[k.tech].Label, "ressources", strings.Join(g.res, ", "),
			"compte de service", k.to, "privilège du SA", p.Text, "actAs", g.actas, "portée du jeton", scope,
			"rôles élevés", high[k.from])
		if g.eff {
			fail = append(fail, row)
		} else {
			info = append(info, row)
		}
	}
	return fail, info, other
}

// NamedForDeploy : nom de compte de service évoquant le déploiement ou l'administration (indice, jamais un verdict).
func NamedForDeploy(email string) bool {
	local := strings.SplitN(email, "@", 2)[0]
	for _, w := range nonLetters.Split(j.PyLower(local), -1) {
		if nameWords.Has(w) {
			return true
		}
	}
	return false
}

// SAOutsideNotes : droits hors du projet non lus (Cloud Asset) pour ces comptes, et ceux dont le nom évoque le
// déploiement ou l'administration.
func (c *Ctx) SAOutsideNotes(emails []string) []string {
	var unread []string
	for _, e := range emails {
		if c.St("asset.sa_iam:"+e) != "ok" && !IsServiceAgent("serviceAccount:"+e) {
			unread = append(unread, e)
		}
	}
	if len(unread) == 0 {
		return nil
	}
	out := []string{fmt.Sprintf("Droits hors du projet non lus pour %d compte(s) de service (Cloud Asset : "+
		"roles/cloudasset.viewer sur l'organisation) : leur privilège est évalué sur le projet, ses ancêtres et les "+
		"chaînes d'accès visibles.", len(unread))}
	var named []string
	for _, e := range unread {
		if NamedForDeploy(e) {
			named = append(named, e)
		}
	}
	if len(named) > 0 {
		s := "Comptes de service dont le nom évoque le déploiement ou l'administration, droits hors du projet à " +
			"vérifier : " + strings.Join(named[:min(8, len(named))], ", ")
		if len(named) > 8 {
			s += fmt.Sprintf(" (+%d)", len(named)-8)
		}
		out = append(out, s+".")
	}
	return out
}
