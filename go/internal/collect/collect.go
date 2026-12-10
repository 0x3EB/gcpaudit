// Package collect : collecte en lecture seule de la configuration d'un projet GCP (portage de
// gcpaudit/collect.py, comportement identique).
//
// Toutes les réponses brutes sont conservées dans calls[clé] = résultat (voir httpc) : c'est la preuve,
// réanalysable hors ligne. Aucun appel ne modifie l'environnement : uniquement GET, et les POST « lecture »
// (getIamPolicy, getAncestry, getEffectiveOrgPolicy).
package collect

import (
	"fmt"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"

	"gcpaudit/internal/httpc"
	"gcpaudit/internal/j"
	"gcpaudit/internal/model"
	"gcpaudit/internal/privesc"
	"gcpaudit/internal/version"
)

const (
	CRM1 = "https://cloudresourcemanager.googleapis.com/v1"
	CRM3 = "https://cloudresourcemanager.googleapis.com/v3"
	IAM  = "https://iam.googleapis.com/v1"
	CE   = "https://compute.googleapis.com/compute/v1"
	GCS  = "https://storage.googleapis.com/storage/v1"
	SQL  = "https://sqladmin.googleapis.com/v1"
	BQ   = "https://bigquery.googleapis.com/bigquery/v2"
	KMS  = "https://cloudkms.googleapis.com/v1"
	SM   = "https://secretmanager.googleapis.com/v1"
	LOG  = "https://logging.googleapis.com/v2"
	MON  = "https://monitoring.googleapis.com/v3"
	DNS  = "https://dns.googleapis.com/dns/v1"
	GKE  = "https://container.googleapis.com/v1"
	GCF  = "https://cloudfunctions.googleapis.com/v2"
	RUN1 = "https://run.googleapis.com/v1"
	RUN2 = "https://run.googleapis.com/v2"
	SU   = "https://serviceusage.googleapis.com/v1"
	OP2  = "https://orgpolicy.googleapis.com/v2"
	EC   = "https://essentialcontacts.googleapis.com/v1"
	AK   = "https://apikeys.googleapis.com/v2"
	AA   = "https://accessapproval.googleapis.com/v1"
	CA   = "https://cloudasset.googleapis.com/v1"
	SCC  = "https://securitycenter.googleapis.com/v2" // v1 retirée par Google (« This API is no longer available »)
	PA   = "https://policyanalyzer.googleapis.com/v1"
	REC  = "https://recommender.googleapis.com/v1"
	CB   = "https://cloudbuild.googleapis.com/v1"
	CB2  = "https://cloudbuild.googleapis.com/v2" // emplacements de Cloud Build (régions des déclencheurs)
	AR   = "https://artifactregistry.googleapis.com/v1"
	PS   = "https://pubsub.googleapis.com/v1"
	AE   = "https://appengine.googleapis.com/v1"
	DP   = "https://dataproc.googleapis.com/v1"
	NB   = "https://notebooks.googleapis.com/v2"
	CI   = "https://cloudidentity.googleapis.com/v1"
	OSC  = "https://osconfig.googleapis.com/v1"
	CAN  = "https://containeranalysis.googleapis.com/v1"
	ACM  = "https://accesscontextmanager.googleapis.com/v1"

	MaxBQTables = 300
	MaxGroups   = 60
	MaxExtSA    = 100 // comptes de service d'autres projets dont la politique IAM est lue
	MaxAssetSA  = 200 // comptes de service dont les droits hors du projet sont recherchés (Cloud Asset)
	MaxAssetSA2 = 50  // second niveau : comptes d'autres projets que ces comptes peuvent usurper

	// Valeurs par défaut de la CLI Python (--threads, --max-effective-fw) ; Options ne les applique pas
	// d'elle-même : 0 garde le sens Python (max(1, 0) fil ; aucun pare-feu effectif interrogé).
	DefaultThreads        = 4
	DefaultMaxEffectiveFW = 300
)

// SharedPrefixes : données partagées entre projets d'une même session (collectées une seule fois).
var SharedPrefixes = []string{"crm.iam.folder:", "crm.iam.org:", "crm.org:", "logging.sinks.folder:",
	"logging.sinks.organization:", "iam.role:roles/", "iam.role:organizations/", "cloudidentity.", "acm."}

// OrgConstraints : contraintes d'organisation dont l'état effectif est lu.
var OrgConstraints = []string{
	"iam.disableServiceAccountKeyCreation",
	"iam.disableServiceAccountKeyUpload",
	"iam.allowedPolicyMemberDomains",
	"iam.automaticIamGrantsForDefaultServiceAccounts",
	"compute.requireOsLogin",
	"compute.disableSerialPortAccess",
	"compute.vmExternalIpAccess",
	"compute.skipDefaultNetworkCreation",
	"compute.requireShieldedVm",
	"compute.vmCanIpForward",
	"compute.restrictVpcPeering",
	"storage.uniformBucketLevelAccess",
	"storage.publicAccessPrevention",
	"sql.restrictPublicIp",
	"sql.restrictAuthorizedNetworks",
	"essentialcontacts.allowedContactDomains",
	"gcp.resourceLocations",
	"run.allowedIngress",
	"cloudfunctions.allowedIngressSettings",
	"iam.serviceAccountKeyExpiryHours",
	"iam.disableCrossProjectServiceAccountUsage",
	"compute.disableGuestAttributesAccess",
	"compute.disableNestedVirtualization",
	"compute.trustedImageProjects",
	"compute.restrictProtocolForwardingCreationForTypes",
	"compute.disableVpcExternalIpv6",
	"compute.requireOsConfig",
	"storage.secureHttpTransport",
	"appengine.disableCodeDownload",
}

// API : service -> noms d'API (l'un d'eux activé suffit ; le premier est cité dans « api_off »).
var API = map[string][]string{
	"compute":           {"compute.googleapis.com"},
	"storage":           {"storage.googleapis.com", "storage-api.googleapis.com", "storage-component.googleapis.com"},
	"sql":               {"sqladmin.googleapis.com"},
	"bigquery":          {"bigquery.googleapis.com"},
	"kms":               {"cloudkms.googleapis.com"},
	"secretmanager":     {"secretmanager.googleapis.com"},
	"logging":           {"logging.googleapis.com"},
	"monitoring":        {"monitoring.googleapis.com"},
	"dns":               {"dns.googleapis.com"},
	"gke":               {"container.googleapis.com"},
	"functions":         {"cloudfunctions.googleapis.com"},
	"run":               {"run.googleapis.com"},
	"apikeys":           {"apikeys.googleapis.com"},
	"iam":               {"iam.googleapis.com"},
	"cloudasset":        {"cloudasset.googleapis.com"},
	"policyanalyzer":    {"policyanalyzer.googleapis.com"},
	"recommender":       {"recommender.googleapis.com"},
	"cloudbuild":        {"cloudbuild.googleapis.com"},
	"artifactregistry":  {"artifactregistry.googleapis.com"},
	"pubsub":            {"pubsub.googleapis.com"},
	"appengine":         {"appengine.googleapis.com"},
	"dataproc":          {"dataproc.googleapis.com"},
	"notebooks":         {"notebooks.googleapis.com"},
	"osconfig":          {"osconfig.googleapis.com"},
	"containeranalysis": {"containeranalysis.googleapis.com", "containerscanning.googleapis.com"},
}

// Services : services collectables, dans l'ordre (SERVICES Python).
var Services = []string{"project", "iam", "groups", "governance", "compute", "storage", "sql", "bigquery", "kms",
	"secretmanager", "logging", "dns", "gke", "functions", "run", "appengine", "cloudbuild",
	"artifactregistry", "pubsub", "dataproc", "notebooks", "osconfig", "apikeys", "asset", "scc"}

// SafeID : identifiant de projet accepté. Écart assumé : le « $ » Python accepte aussi un « \n » final,
// pas Go (la CLI découpe et nettoie les identifiants : sans effet).
var SafeID = regexp.MustCompile(`^[a-z][a-z0-9\-:.]{4,62}$`)

// ProjectNumber : numéro de projet, résolu en ID par la CLI (Resource Manager v3).
var ProjectNumber = regexp.MustCompile(`^[0-9]{1,20}$`)

// caractères invisibles laissés par un copier-coller (Teams, Outlook, Excel) et guillemets transmis tels quels par
// cmd.exe (-p 'proj-a,proj-b') ou typographiques
const (
	invisibleRunes = "\u00ad\u200b\u200c\u200d\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2060\u2066\u2067\u2068\u2069\ufeff"
	quoteRunes     = "'\"`\u2018\u2019\u201a\u201b\u201c\u201d\u201e\u201f\u00ab\u00bb"
)

// ProjectRefOK : ID de projet ou numéro de projet.
func ProjectRefOK(s string) bool { return SafeID.MatchString(s) || ProjectNumber.MatchString(s) }

// ProjectRef : projet saisi (--project, saisie guidée) nettoyé : caractères invisibles, espaces et guillemets
// autour ; en minuscules s'il devient ainsi un ID valide (un ID de projet n'a pas de majuscule). Sinon laissé
// tel quel, pour le message d'erreur.
func ProjectRef(s string) string {
	s = strings.Map(func(r rune) rune {
		if strings.ContainsRune(invisibleRunes, r) {
			return -1
		}
		return r
	}, s)
	for {
		t := strings.Trim(j.PyStrip(s), quoteRunes)
		if t == s {
			break
		}
		s = t
	}
	low := s
	if isASCII(s) {
		low = strings.ToLower(s)
	}
	if ProjectRefOK(low) {
		return low
	}
	return s
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// SplitProjects : liste --project (virgules) nettoyée ; éléments vides retirés.
func SplitProjects(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = ProjectRef(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// foreignSA : compte de service d'un autre projet (hors agents de service Google), comme Ctx.IsForeignSA.
func foreignSA(member, project, number string) bool {
	if !strings.HasPrefix(member, "serviceAccount:") || model.IsServiceAgent(member) {
		return false
	}
	h, ok := model.HomeProject(member)
	return ok && h != project && h != "n°"+number
}

// assetSATargets : comptes de service (adresse) sur la politique desquels un compte figure, d'après une recherche
// Cloud Asset.
func assetSATargets(res j.V, email string) []string {
	out := []string{}
	if !eqs(res.Or(j.NewMap()).G("status"), "ok") {
		return out
	}
	for _, x := range res.G("data").L() {
		if !j.Eq(x.G("assetType").X, "iam.googleapis.com/ServiceAccount") {
			continue
		}
		t := j.Last(x.G("resource").Or("").Py())
		if !strings.Contains(t, "@") || j.Contains(out, t) {
			continue
		}
		for _, b := range x.G("policy").Or(j.NewMap()).G("bindings").L() {
			if b.G("members").Or([]any{}).In("serviceAccount:" + email) {
				out = append(out, t)
				break
			}
		}
	}
	return out
}

func utcnow() string { return time.Now().UTC().Format("2006-01-02T15:04:05Z") }

// ------------------------------------------------------------------ cache d'organisation

// Shared : cache des données d'organisation partagé entre les projets d'une session (sûr pour la
// concurrence ; chaque clé n'est demandée qu'une fois, même si plusieurs collecteurs la veulent en même
// temps). Ne sont pas mémorisés (comme le Python : clé absente, nouvel essai pour le projet suivant) : une
// collecte qui panique, et un résultat de statut « error » (erreur transitoire : réseau, 5xx, jeton...).
type Shared struct {
	mu sync.Mutex
	m  map[string]*sharedEntry
}

type sharedEntry struct {
	mu   sync.Mutex
	done bool
	v    *j.OMap
}

func NewShared() *Shared { return &Shared{m: map[string]*sharedEntry{}} }

func (s *Shared) do(key string, fn func() *j.OMap) *j.OMap {
	s.mu.Lock()
	e := s.m[key]
	if e == nil {
		e = &sharedEntry{}
		s.m[key] = e
	}
	s.mu.Unlock()
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.done {
		return e.v
	}
	v := fn()
	if eqs(status(v), "error") {
		return v // erreur transitoire : non mémorisée, retentée par le prochain demandeur
	}
	e.v, e.done = v, true
	return v
}

// Len : nombre de jeux de données mis en cache.
func (s *Shared) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, e := range s.m {
		e.mu.Lock()
		if e.done {
			n++
		}
		e.mu.Unlock()
	}
	return n
}

func sharedKey(k string) bool {
	for _, p := range SharedPrefixes {
		if strings.HasPrefix(k, p) {
			return true
		}
	}
	return false
}

// ------------------------------------------------------------------ collecteur

// Options : Threads (max(1, n), comme le Python), Only (nil ou vide = tout), Skip, Shared (nil = pas de
// cache entre projets), MaxEffectiveFW (interfaces publiques dont le pare-feu effectif est lu ; la CLI passe
// DefaultMaxEffectiveFW), Log (nil = silencieux).
type Options struct {
	Threads        int
	Only, Skip     j.Set
	Shared         *Shared
	MaxEffectiveFW int
	Log            func(string)
}

type Collector struct {
	started   string
	baseStats map[string]int
	c         httpc.API
	p         string
	threads   int
	log       func(string)
	only      j.Set
	skip      j.Set
	shared    *Shared
	maxEff    int

	mu      sync.Mutex
	calls   *j.OMap
	enabled j.Set // nil : liste des API inconnue
	number  string
}

func New(api httpc.API, project string, o Options) *Collector {
	th := o.Threads
	if th < 1 {
		th = 1
	}
	log := o.Log
	if log == nil {
		log = func(string) {}
	}
	skip := o.Skip
	if skip == nil {
		skip = j.Set{}
	}
	return &Collector{c: api, p: project, threads: th, log: log, only: o.Only, skip: skip, shared: o.Shared,
		maxEff: o.MaxEffectiveFW, calls: j.NewMap()}
}

// -- enregistrement --------------------------------------------------------

func (c *Collector) put(key string, res *j.OMap) *j.OMap {
	c.mu.Lock()
	c.calls.Set(key, res)
	c.mu.Unlock()
	return res
}

// once : appel mutualisé entre projets (IAM des ancêtres, rôles prédéfinis, groupes...).
func (c *Collector) once(key string, fn func() *j.OMap) *j.OMap {
	if c.shared != nil && sharedKey(key) {
		return c.put(key, c.shared.do(key, fn))
	}
	return c.put(key, fn())
}

func (c *Collector) get(key, url string, params *j.OMap) *j.OMap {
	return c.put(key, c.c.Get(url, params))
}

func (c *Collector) post(key, url string, body any, params *j.OMap) *j.OMap {
	return c.put(key, c.c.Post(url, body, params))
}

func (c *Collector) paged(url, field string, params *j.OMap, maxPages int) *j.OMap {
	return c.c.Paged(url, field, params, maxPages, "pageToken", "nextPageToken")
}

func (c *Collector) list(key, url, field string, params *j.OMap, maxPages int) *j.OMap {
	return c.put(key, c.paged(url, field, params, maxPages))
}

func (c *Collector) agg(key, path, kind string) *j.OMap {
	return c.put(key, c.c.Aggregated(CE+"/projects/"+c.p+"/aggregated/"+path, kind, 100))
}

// call : self.calls.get(k, {}).
func (c *Collector) call(key string) j.V {
	c.mu.Lock()
	defer c.mu.Unlock()
	if v, ok := c.calls.Get(key); ok {
		return j.Of(v)
	}
	return j.Of(j.NewMap())
}

// snapshot : list(self.calls.items()).
func (c *Collector) snapshot() []j.KV {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.calls.Items()
}

func (c *Collector) apiOn(svc string) bool {
	if c.enabled == nil {
		return true // liste des API inconnue -> on tente
	}
	for _, n := range API[svc] {
		if c.enabled.Has(n) {
			return true
		}
	}
	return false
}

func (c *Collector) off(keys []string, svc string) {
	for _, k := range keys {
		c.put(k, j.M("status", "api_off", "api", API[svc][0]))
	}
}

func (c *Collector) want(svc string) bool {
	if svc == "project" {
		return true
	}
	if len(c.only) > 0 && !c.only.Has(svc) {
		return false
	}
	return !c.skip.Has(svc)
}

// pmap : ThreadPoolExecutor(threads).map : ordre des résultats conservé ; toutes les tâches s'exécutent,
// puis la première exception (dans l'ordre des éléments) est relancée.
func pmap[T, R any](c *Collector, items []T, fn func(T) R) []R {
	out := make([]R, len(items))
	if len(items) == 0 {
		return out
	}
	panics := make([]any, len(items))
	failed := make([]bool, len(items))
	sem := make(chan struct{}, c.threads)
	var wg sync.WaitGroup
	for i, it := range items {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, it T) {
			defer wg.Done()
			defer func() { <-sem }()
			defer func() {
				if r := recover(); r != nil {
					panics[i], failed[i] = r, true
				}
			}()
			out[i] = fn(it)
		}(i, it)
	}
	wg.Wait()
	for i := range items {
		if failed[i] {
			panic(panics[i])
		}
	}
	return out
}

func pdo[T any](c *Collector, items []T, fn func(T)) {
	pmap(c, items, func(x T) struct{} { fn(x); return struct{}{} })
}

// -- aides « à la Python » ---------------------------------------------------------------

func status(r *j.OMap) j.V { return j.Of(r).G("status") }

func isOK(r *j.OMap) bool { return eqs(status(r), "ok") }

func eqs(v j.V, s string) bool { x, ok := v.X.(string); return ok && x == s }

// req : r["data"] (KeyError si absent).
func data(r *j.OMap) j.V { return j.Of(r).Req("data") }

// raw : éléments bruts d'une liste JSON (copie, jamais nil).
func raw(v j.V) []any {
	out := []any{}
	for _, x := range v.L() {
		out = append(out, x.X)
	}
	return out
}

// rlast : s.rsplit("/", 1)[-1].
func rlast(s string) string {
	if i := strings.LastIndex(s, "/"); i >= 0 {
		return s[i+1:]
	}
	return s
}

// slice : bornes Python de l[:n] (n négatif compté depuis la fin).
func cut(n, l int) int {
	if n < 0 {
		n += l
		if n < 0 {
			n = 0
		}
	}
	if n > l {
		n = l
	}
	return n
}

// quote : urllib.parse.quote(s, safe="") (tout sauf lettres, chiffres et « _.-~ »).
func quote(s string) string { return quoteSafe(s, "") }

// quoteSafe : urllib.parse.quote(s, safe=safe) : octets UTF-8 encodés « %XX » (hexadécimal majuscule), sauf
// lettres et chiffres ASCII, « _.-~ » et les caractères ASCII de safe.
func quoteSafe(s, safe string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || strings.IndexByte("_.-~", ch) >= 0 ||
			ch < 0x80 && strings.IndexByte(safe, ch) >= 0 {
			b.WriteByte(ch)
		} else {
			fmt.Fprintf(&b, "%%%02X", ch)
		}
	}
	return b.String()
}

// without : {"location": loc, **{k: v for k, v in r.items() if k != "data"}}.
func failedLoc(loc any, r *j.OMap) *j.OMap {
	o := j.M("location", loc)
	for _, kv := range r.Items() {
		if kv.K != "data" {
			o.Set(kv.K, kv.V.X)
		}
	}
	return o
}

func policyBody() *j.OMap { return j.M("options", j.M("requestedPolicyVersion", 3)) }

func iamParams() *j.OMap { return j.M("options.requestedPolicyVersion", 3) }

// pyErr : f"{type(e).__name__}: {e}" pour une panique (j.V.Req panique déjà « KeyError: 'k' »).
func pyErr(r any) string {
	switch e := r.(type) {
	case string:
		return e
	case runtime.Error:
		return "RuntimeError: " + e.Error()
	case error:
		return fmt.Sprintf("%T: %v", e, e)
	}
	return fmt.Sprint(r)
}

// -- orchestration -------------------------------------------------------

type step struct {
	svc, label string
	fn         func()
}

// Run : collecte complète ; raw = {"meta": {...}, "calls": {...}}.
func (c *Collector) Run() *j.OMap {
	started, base := utcnow(), c.c.Stats()
	c.mu.Lock() // Result peut être appelé d'une autre goroutine (interruption) pendant la collecte
	c.started, c.baseStats = started, base
	c.mu.Unlock()
	steps := []step{
		{"project", "Projet, hiérarchie, IAM, API activées", c.cProject},
		{"governance", "Politiques d'organisation, contacts, Access Approval", c.cGovernance},
		{"iam", "Comptes de service, clés, rôles, Workload Identity", c.cIAM},
		{"groups", "Membres des groupes (Cloud Identity)", c.cGroups},
		{"compute", "Compute Engine & réseau VPC", c.cCompute},
		{"storage", "Cloud Storage", c.cStorage},
		{"sql", "Cloud SQL", c.cSQL},
		{"bigquery", "BigQuery", c.cBigquery},
		{"kms", "Cloud KMS", c.cKMS},
		{"secretmanager", "Secret Manager", c.cSecrets},
		{"logging", "Cloud Logging & Monitoring", c.cLogging},
		{"dns", "Cloud DNS", c.cDNS},
		{"gke", "GKE", c.cGKE},
		{"functions", "Cloud Functions", c.cFunctions},
		{"run", "Cloud Run", c.cRun},
		{"appengine", "App Engine", c.cAppengine},
		{"cloudbuild", "Cloud Build", c.cCloudbuild},
		{"artifactregistry", "Artifact Registry", c.cArtifact},
		{"pubsub", "Pub/Sub", c.cPubsub},
		{"dataproc", "Dataproc", c.cDataproc},
		{"notebooks", "Vertex AI Workbench", c.cNotebooks},
		{"osconfig", "VM Manager (vulnérabilités OS, correctifs)", c.cOsconfig},
		{"apikeys", "Clés d'API", c.cAPIKeys},
		{"asset", "Cloud Asset Inventory", c.cAsset},
		{"scc", "Security Command Center", c.cSCC},
	}
	for _, s := range steps {
		if !c.want(s.svc) {
			continue
		}
		before := len(c.snapshot())
		func() {
			defer func() {
				if r := recover(); r != nil { // un collecteur cassé ne doit pas tuer l'audit
					c.put("_collector_error:"+s.svc, j.M("status", "error", "error", pyErr(r)))
				}
			}()
			s.fn()
		}()
		items := c.snapshot()
		nw := items[min(before, len(items)):]
		bad, off := 0, 0
		for _, kv := range nw {
			switch st := kv.V.G("status"); {
			case eqs(st, "api_off"):
				off++
			case eqs(st, "ok"), eqs(st, "notfound"):
			default:
				bad++
			}
		}
		extra := ""
		if bad > 0 {
			extra = fmt.Sprintf("  (%d erreur(s)/refus)", bad)
		}
		if off > 0 && off == len(nw) {
			extra += "  (API non activée)"
		}
		c.log(fmt.Sprintf("  [+] %-55s %4d appel(s)%s", s.label, len(nw), extra))
	}
	return c.Result(false)
}

// Result : raw.json (aussi en cas d'interruption : collecte partielle, meta.interrupted). Statistiques HTTP propres
// au projet (différence avec le début de Run), clés de calls triées : raw.json identique quel que soit --threads.
// Sûr pendant Run (autre goroutine) : champs lus sous c.mu, résultats jamais modifiés après put.
func (c *Collector) Result(interrupted bool) *j.OMap {
	st := c.c.Stats()
	c.mu.Lock()
	defer c.mu.Unlock()
	stats := j.NewMap()
	for _, k := range j.SetOf(keys(st)...).Sorted() {
		if d := st[k] - c.baseStats[k]; d != 0 {
			stats.Set(k, d)
		}
	}
	meta := j.M("tool", "gcpaudit", "version", version.Version, "project", c.p,
		"project_number", c.number, "collected_at", utcnow(), "started_at", c.started, "http_stats", stats)
	if interrupted {
		meta.Set("interrupted", true)
	}
	calls := j.NewMap()
	for _, k := range j.Sorted(c.calls.Keys()) {
		v, _ := c.calls.Get(k)
		calls.Set(k, v)
	}
	return j.M("meta", meta, "calls", calls)
}

func keys(m map[string]int) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// -- projet & hiérarchie -------------------------------------------------

func (c *Collector) cProject() {
	r := c.get("crm.project", CRM1+"/projects/"+c.p, nil)
	if isOK(r) {
		n := data(r).GD("projectNumber", "").Py()
		c.mu.Lock()
		c.number = n
		c.mu.Unlock()
	}
	anc := c.post("crm.ancestry", CRM1+"/projects/"+c.p+":getAncestry", nil, nil)
	c.post("crm.iam", CRM1+"/projects/"+c.p+":getIamPolicy", policyBody(), nil)
	su := c.list("serviceusage.enabled", SU+"/projects/"+c.p+"/services", "services",
		j.M("filter", "state:ENABLED", "pageSize", 200), 100)
	if isOK(su) {
		en := j.Set{}
		for _, s := range data(su).L() {
			n := s.GD("config", j.NewMap()).G("name")
			if !n.Truthy() {
				n = j.Of(rlast(s.GD("name", "").Str()))
			}
			en.Add(n.Str())
		}
		c.enabled = en
	}
	// ancêtres (IAM hérité, sinks agrégés, audit configs)
	if isOK(anc) {
		ancs := data(anc).GD("ancestor", []any{}).L()
		for _, a := range ancs[min(1, len(ancs)):] {
			rid := a.GD("resourceId", j.NewMap())
			typ, id := rid.G("type"), rid.G("id").Py()
			body := policyBody()
			switch {
			case eqs(typ, "folder"):
				c.once("crm.iam.folder:"+id, func() *j.OMap { return c.c.Post(CRM3+"/folders/"+id+":getIamPolicy", body, nil) })
			case eqs(typ, "organization"):
				c.put("crm.org", c.once("crm.org:"+id, func() *j.OMap { return c.c.Get(CRM3+"/organizations/"+id, nil) }))
				c.once("crm.iam.org:"+id, func() *j.OMap { return c.c.Post(CRM3+"/organizations/"+id+":getIamPolicy", body, nil) })
			}
		}
	}
}

// -- gouvernance ---------------------------------------------------------

func (c *Collector) cGovernance() {
	pdo(c, OrgConstraints, func(con string) {
		r := c.c.Get(OP2+"/projects/"+c.p+"/policies/"+con+":getEffectivePolicy", nil)
		if !isOK(r) { // repli API v1 (legacy)
			r1 := c.c.Post(CRM1+"/projects/"+c.p+":getEffectiveOrgPolicy", j.M("constraint", "constraints/"+con), nil)
			if isOK(r1) {
				r1.Set("api", "v1")
				r = r1
			}
		} else {
			r.Set("api", "v2")
		}
		c.put("orgpolicy:"+con, r)
	})
	c.list("contacts.project", EC+"/projects/"+c.p+"/contacts", "contacts", nil, 100)
	c.list("contacts.computed", EC+"/projects/"+c.p+"/contacts:compute", "contacts",
		j.M("notificationCategories", []string{"SECURITY", "TECHNICAL", "SUSPENSION", "LEGAL", "TECHNICAL_INCIDENTS"}), 100)
	c.get("accessapproval.settings", AA+"/projects/"+c.p+"/accessApprovalSettings", nil)
	if org := c.orgID(); org.Truthy() {
		o := org.Py()
		acm := func() *j.OMap {
			pol := c.paged(ACM+"/accessPolicies", "accessPolicies", j.M("parent", "organizations/"+o), 100)
			if !isOK(pol) {
				return pol
			}
			out := []any{}
			for _, ap := range data(pol).L() {
				r := c.paged(ACM+"/"+ap.Req("name").Py()+"/servicePerimeters", "servicePerimeters", nil, 100)
				if !isOK(r) {
					return r
				}
				out = append(out, raw(data(r))...)
			}
			return j.M("status", "ok", "data", out)
		}
		c.put("acm.perimeters", c.once("acm.perimeters:"+o, acm))
	}
}

// -- IAM -----------------------------------------------------------------

func (c *Collector) cIAM() {
	if !c.apiOn("iam") {
		c.off([]string{"iam.service_accounts", "iam.custom_roles", "iam.wif_pools"}, "iam")
		return
	}
	sas := c.list("iam.service_accounts", IAM+"/projects/"+c.p+"/serviceAccounts", "accounts", j.M("pageSize", 100), 100)
	if isOK(sas) {
		pdo(c, data(sas).L(), func(a j.V) {
			e := a.Req("email").Py()
			c.put("iam.sa_keys:"+e, c.c.Get(IAM+"/projects/"+c.p+"/serviceAccounts/"+e+"/keys",
				j.M("keyTypes", "USER_MANAGED")))
			c.put("iam.sa_iam:"+e, c.c.Post(IAM+"/projects/"+c.p+"/serviceAccounts/"+e+":getIamPolicy", nil, iamParams()))
		})
	}
	c.list("iam.custom_roles", IAM+"/projects/"+c.p+"/roles", "roles", j.M("view", "FULL", "pageSize", 300), 100)

	pools := c.list("iam.wif_pools", IAM+"/projects/"+c.p+"/locations/global/workloadIdentityPools",
		"workloadIdentityPools", nil, 100)
	if isOK(pools) {
		pdo(c, data(pools).L(), func(pl j.V) {
			n := pl.Req("name").Py()
			c.put("iam.wif_providers:"+n, c.paged(IAM+"/"+n+"/providers", "workloadIdentityPoolProviders", nil, 100))
		})
	}

	// comptes de service d'autres projets dotés de droits sur le projet ou ses ancêtres (Terraform, CI/CD d'un
	// projet d'amorçage...) : qui peut les usurper
	if ext := c.foreignSAs(); len(ext) > 0 {
		c.put("iam.ext_sa_scope", j.M("status", "ok", "data", j.M("accounts", len(ext),
			"queried", min(len(ext), MaxExtSA))))
		pdo(c, ext[:min(len(ext), MaxExtSA)], func(e string) {
			c.put("iam.ext_sa_iam:"+e, c.c.Post(IAM+"/projects/-/serviceAccounts/"+e+":getIamPolicy", nil, iamParams()))
		})
	}

	// définitions des rôles utilisés (permissions effectives pour l'analyse d'élévation)
	c.roleDefinitions("crm.iam", "iam.sa_iam:", "iam.ext_sa_iam:")

	if c.apiOn("policyanalyzer") {
		for _, act := range []string{"serviceAccountKeyLastAuthentication", "serviceAccountLastAuthentication"} {
			c.list("policyanalyzer."+act,
				PA+"/projects/"+c.p+"/locations/global/activityTypes/"+act+"/activities:query",
				"activities", j.M("pageSize", 1000), 20)
		}
	} else {
		c.off([]string{"policyanalyzer.serviceAccountKeyLastAuthentication",
			"policyanalyzer.serviceAccountLastAuthentication"}, "policyanalyzer")
	}
	if c.apiOn("recommender") {
		c.list("recommender.iam", REC+"/projects/"+c.p+"/locations/global/recommenders/"+
			"google.iam.policy.Recommender/recommendations", "recommendations", nil, 20)
	} else {
		c.off([]string{"recommender.iam"}, "recommender")
	}
}

// foreignSAs : comptes de service d'autres projets présents dans la politique IAM du projet ou de ses ancêtres (hors
// agents de service Google), par ordre d'adresse.
func (c *Collector) foreignSAs() []string {
	c.mu.Lock()
	number := c.number
	c.mu.Unlock()
	out := j.Set{}
	for _, kv := range c.snapshot() {
		r := kv.V
		if eqs(r.G("status"), "ok") && (kv.K == "crm.iam" || strings.HasPrefix(kv.K, "crm.iam.")) {
			for _, b := range r.Req("data").Or(j.NewMap()).GD("bindings", []any{}).Or([]any{}).L() {
				for _, mv := range b.GD("members", []any{}).Or([]any{}).L() {
					if m := mv.Str(); foreignSA(m, c.p, number) {
						_, rest, _ := strings.Cut(m, ":")
						out.Add(rest)
					}
				}
			}
		}
	}
	return out.Sorted()
}

// roleName : nom d'un rôle (prédéfini, personnalisé d'un projet ou d'une organisation) cité par une condition IAM.
var roleName = regexp.MustCompile(`^(?:roles|(?:projects|organizations)/[A-Za-z0-9._:-]+/roles)/[A-Za-z0-9._-]+$`)

// roleDefinitions : définitions des rôles cités par les politiques IAM collectées sous ces préfixes (politique, ou
// résultats Cloud Asset portant une politique) et non encore lues, rôles qu'une condition permet d'accorder compris
// (privesc.GrantLimit) : permissions effectives de l'analyse d'élévation et des chemins d'accès aux comptes de service.
// Rôles personnalisés du projet exclus (iam.custom_roles).
func (c *Collector) roleDefinitions(prefixes ...string) {
	roles := j.Set{}
	for _, kv := range c.snapshot() {
		r := kv.V
		if !eqs(r.G("status"), "ok") || !hasPrefix(kv.K, prefixes) {
			continue
		}
		d := r.G("data")
		var pols []j.V
		if d.IsList() {
			for _, x := range d.L() {
				if x.IsMap() {
					pols = append(pols, x.G("policy").Or(j.NewMap()))
				}
			}
		} else {
			pols = []j.V{d.Or(j.NewMap())}
		}
		for _, pol := range pols {
			for _, b := range pol.GD("bindings", []any{}).Or([]any{}).L() {
				roles.Add(b.GD("role", "").Str())
				if cond := b.G("condition"); cond.IsMap() {
					if e := cond.G("expression"); e.IsStr() {
						lim, _ := privesc.GrantLimit(e.Str())
						for _, x := range lim {
							if roleName.MatchString(x) {
								roles.Add(x)
							}
						}
					}
				}
			}
		}
	}
	custom := j.Set{}
	if cr := c.call("iam.custom_roles"); eqs(cr.G("status"), "ok") {
		for _, r := range cr.G("data").L() {
			custom.Add(r.Req("name").Str())
		}
	}
	var todo []string
	for _, x := range roles.Sorted() {
		if x != "" && !custom.Has(x) && !c.has("iam.role:"+x) {
			todo = append(todo, x)
		}
	}
	pdo(c, todo, func(rn string) {
		c.once("iam.role:"+rn, func() *j.OMap { return c.c.Get(IAM+"/"+rn, nil) })
	})
}

func hasPrefix(s string, prefixes []string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

// has : key in self.calls.
func (c *Collector) has(key string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.calls.Has(key)
}

// orgID : identifiant de l'organisation (getAncestry) ; nil si inconnue.
func (c *Collector) orgID() j.V {
	anc := c.call("crm.ancestry")
	if !eqs(anc.G("status"), "ok") {
		return j.V{}
	}
	for _, a := range anc.Req("data").GD("ancestor", []any{}).L() {
		if eqs(a.GD("resourceId", j.NewMap()).G("type"), "organization") {
			return a.Req("resourceId").Req("id")
		}
	}
	return j.V{}
}

// assetSAs : comptes de service dont les droits hors du projet sont recherchés : ceux du projet (liste lue, plus le
// compte Cloud Build hérité s'il figure dans la politique du projet), puis ceux d'autres projets dont la politique
// IAM a été lue (iam.ext_sa_iam).
func (c *Collector) assetSAs() []string {
	c.mu.Lock()
	number := c.number
	c.mu.Unlock()
	var out []string
	if r := c.call("iam.service_accounts"); eqs(r.G("status"), "ok") {
		for _, a := range r.Req("data").L() {
			if e := a.G("email"); e.Truthy() {
				out = append(out, e.Py())
			}
		}
	}
	cb := number + "@cloudbuild.gserviceaccount.com"
	if pol := c.call("crm.iam"); number != "" && eqs(pol.G("status"), "ok") {
		for _, b := range pol.Req("data").Or(j.NewMap()).GD("bindings", []any{}).Or([]any{}).L() {
			if b.G("members").Or([]any{}).In("serviceAccount:" + cb) {
				out = append(out, cb)
				break
			}
		}
	}
	var ext []string
	for _, kv := range c.snapshot() {
		if strings.HasPrefix(kv.K, "iam.ext_sa_iam:") && eqs(kv.V.G("status"), "ok") {
			_, rest, _ := strings.Cut(kv.K, ":")
			ext = append(ext, rest)
		}
	}
	out = append(out, j.Sorted(ext)...)
	seen, dedup := j.Set{}, []string{}
	for _, e := range out {
		if !seen.Has(e) {
			seen.Add(e)
			dedup = append(dedup, e)
		}
	}
	return dedup
}

// -- Compute & réseau ----------------------------------------------------

func (c *Collector) cCompute() {
	keys := []string{"compute.project", "compute.instances", "compute.firewalls", "compute.networks",
		"compute.subnetworks", "compute.instance_templates", "compute.disks", "compute.backend_services",
		"compute.target_https_proxies", "compute.target_ssl_proxies", "compute.ssl_policies",
		"compute.forwarding_rules", "compute.network_fw_policies"}
	if !c.apiOn("compute") {
		c.off(keys, "compute")
		return
	}
	pg := CE + "/projects/" + c.p
	jobs := []func(){
		func() { c.get("compute.project", pg, nil) },
		func() { c.agg("compute.instances", "instances", "instances") },
		func() { c.list("compute.firewalls", pg+"/global/firewalls", "items", j.M("maxResults", 500), 100) },
		func() { c.list("compute.networks", pg+"/global/networks", "items", nil, 100) },
		func() { c.agg("compute.subnetworks", "subnetworks", "subnetworks") },
		func() { c.agg("compute.instance_templates", "instanceTemplates", "instanceTemplates") },
		func() { c.agg("compute.disks", "disks", "disks") },
		func() { c.agg("compute.backend_services", "backendServices", "backendServices") },
		func() { c.agg("compute.target_https_proxies", "targetHttpsProxies", "targetHttpsProxies") },
		func() { c.list("compute.target_ssl_proxies", pg+"/global/targetSslProxies", "items", nil, 100) },
		func() { c.agg("compute.ssl_policies", "sslPolicies", "sslPolicies") },
		func() { c.agg("compute.forwarding_rules", "forwardingRules", "forwardingRules") },
		func() { c.list("compute.network_fw_policies", pg+"/global/firewallPolicies", "items", nil, 100) },
		func() { c.list("compute.regions", pg+"/regions", "items", nil, 100) },
		func() { c.agg("compute.addresses", "addresses", "addresses") },
		func() { c.agg("compute.routers", "routers", "routers") },
		func() { c.agg("compute.vpn_tunnels", "vpnTunnels", "vpnTunnels") },
		func() { c.agg("compute.vpn_gateways", "vpnGateways", "vpnGateways") },
		func() { c.agg("compute.migs", "instanceGroupManagers", "instanceGroupManagers") },
		func() { c.list("compute.images", pg+"/global/images", "items", nil, 100) },
		func() { c.list("compute.snapshots", pg+"/global/snapshots", "items", nil, 100) },
	}
	pdo(c, jobs, func(f func()) { f() })
	c.cEffectiveFW()
	if imgs := c.call("compute.images"); eqs(imgs.G("status"), "ok") {
		pdo(c, imgs.Req("data").L(), func(im j.V) {
			n := im.Req("name").Py()
			c.put("compute.image_iam:"+n, c.c.Get(pg+"/global/images/"+n+"/getIamPolicy",
				j.M("optionsRequestedPolicyVersion", 3)))
		})
	}
}

// cEffectiveFW : pare-feu effectif (VPC + politiques hiérarchiques / réseau) des interfaces à IP publique.
func (c *Collector) cEffectiveFW() {
	inst := c.call("compute.instances")
	if !eqs(inst.G("status"), "ok") {
		return
	}
	type nicRef struct{ zone, name, nic string }
	var todo []nicRef
	for _, i := range inst.Req("data").L() {
		for _, nic := range i.GD("networkInterfaces", []any{}).L() {
			ext := false
			for _, ac := range nic.GD("accessConfigs", []any{}).L() {
				if ac.G("natIP").Truthy() {
					ext = true
					break
				}
			}
			if !ext {
				for _, ac := range nic.GD("ipv6AccessConfigs", []any{}).L() {
					if ac.G("externalIpv6").Truthy() {
						ext = true
						break
					}
				}
			}
			if ext {
				todo = append(todo, nicRef{rlast(i.Req("zone").Str()), i.Req("name").Py(), nic.GD("name", "nic0").Py()})
			}
		}
	}
	n := cut(c.maxEff, len(todo))
	skipped := todo[n:]
	todo = todo[:n]
	pdo(c, todo, func(t nicRef) {
		c.put("compute.eff_fw:"+t.zone+"/"+t.name+"/"+t.nic, c.c.Get(
			CE+"/projects/"+c.p+"/zones/"+t.zone+"/instances/"+t.name+"/getEffectiveFirewalls",
			j.M("networkInterface", t.nic)))
	})
	c.put("compute.eff_fw_scope", j.M("status", "ok", "data", j.M("queried", len(todo), "skipped", len(skipped))))
}

// regions : régions du projet (compute.regions, sinon celles des sous-réseaux) ; nil = inconnues.
func (c *Collector) regions() []string {
	if r := c.call("compute.regions"); eqs(r.G("status"), "ok") && r.Req("data").Truthy() {
		out := []string{}
		for _, x := range r.Req("data").L() {
			out = append(out, x.Req("name").Py())
		}
		return out
	}
	if sub := c.call("compute.subnetworks"); eqs(sub.G("status"), "ok") && sub.Req("data").Truthy() {
		s := j.Set{}
		for _, x := range sub.Req("data").L() {
			s.Add(rlast(x.GD("region", "").Str()))
		}
		return s.Sorted()
	}
	return nil
}

// -- Cloud Storage ---------------------------------------------------------

func (c *Collector) cStorage() {
	if !c.apiOn("storage") {
		c.off([]string{"storage.buckets", "storage.hmac_keys"}, "storage")
		return
	}
	b := c.list("storage.buckets", GCS+"/b", "items", j.M("project", c.p, "projection", "noAcl", "maxResults", 1000), 100)
	if isOK(b) {
		pdo(c, data(b).L(), func(bk j.V) {
			n := bk.Req("name").Py()
			c.put("storage.iam:"+n, c.c.Get(GCS+"/b/"+quote(n)+"/iam", j.M("optionsRequestedPolicyVersion", 3)))
			if !bk.GD("iamConfiguration", j.NewMap()).GD("uniformBucketLevelAccess", j.NewMap()).G("enabled").Truthy() {
				c.put("storage.default_acl:"+n, c.c.Get(GCS+"/b/"+quote(n)+"/defaultObjectAcl", nil))
			}
		})
	}
	c.list("storage.hmac_keys", GCS+"/projects/"+c.p+"/hmacKeys", "items", nil, 100)
}

// -- Cloud SQL -------------------------------------------------------------

func (c *Collector) cSQL() {
	if !c.apiOn("sql") {
		c.off([]string{"sql.instances"}, "sql")
		return
	}
	c.list("sql.instances", SQL+"/projects/"+c.p+"/instances", "items", nil, 100)
}

// -- BigQuery --------------------------------------------------------------

func (c *Collector) cBigquery() {
	if !c.apiOn("bigquery") {
		c.off([]string{"bigquery.datasets"}, "bigquery")
		return
	}
	d := c.list("bigquery.datasets", BQ+"/projects/"+c.p+"/datasets", "datasets", j.M("all", "true"), 100)
	if !isOK(d) {
		return
	}
	dsID := func(ds j.V) string { return ds.Req("datasetReference").Req("datasetId").Py() }
	pdo(c, data(d).L(), func(ds j.V) {
		c.put("bigquery.dataset:"+dsID(ds), c.c.Get(BQ+"/projects/"+c.p+"/datasets/"+dsID(ds), nil))
	})
	var ids []string
	for _, ds := range data(d).L() {
		ids = append(ids, dsID(ds))
	}
	type tl struct {
		id string
		r  *j.OMap
	}
	lists := pmap(c, ids, func(i string) tl {
		return tl{i, c.paged(BQ+"/projects/"+c.p+"/datasets/"+i+"/tables", "tables", j.M("maxResults", 1000), 3)}
	})
	type tref struct{ ds, t string }
	var tables []tref
	bad := 0
	for _, x := range lists {
		if isOK(x.r) {
			for _, t := range data(x.r).L() {
				tables = append(tables, tref{x.id, t.Req("tableReference").Req("tableId").Py()})
			}
		} else {
			bad++
		}
	}
	todo := tables[:min(MaxBQTables, len(tables))]
	pdo(c, todo, func(t tref) {
		c.put("bigquery.table:"+t.ds+"."+t.t, c.c.Get(BQ+"/projects/"+c.p+"/datasets/"+t.ds+"/tables/"+t.t,
			j.M("view", "BASIC")))
	})
	st := "ok"
	if bad > 0 && bad == len(ids) {
		st = "denied"
	}
	c.put("bigquery.tables_scope", j.M("status", st,
		"data", j.M("tables", len(tables), "read", len(todo), "datasets_unreadable", bad)))
}

// -- KMS -------------------------------------------------------------------

func (c *Collector) cKMS() {
	if !c.apiOn("kms") {
		c.off([]string{"kms.locations"}, "kms")
		return
	}
	locs := c.list("kms.locations", KMS+"/projects/"+c.p+"/locations", "locations", nil, 100)
	if !isOK(locs) {
		return
	}
	type lr struct {
		loc any
		r   *j.OMap
	}
	byLoc := pmap(c, data(locs).L(), func(l j.V) lr {
		id := l.Req("locationId")
		return lr{id.X, c.paged(KMS+"/projects/"+c.p+"/locations/"+id.Py()+"/keyRings", "keyRings", nil, 100)}
	})
	rings := []any{}
	bad := []any{}
	for _, x := range byLoc {
		if isOK(x.r) {
			rings = append(rings, raw(data(x.r))...)
		} else {
			bad = append(bad, failedLoc(x.loc, x.r))
		}
	}
	if len(bad) > 0 && len(rings) == 0 && len(bad) == len(byLoc) {
		b0 := j.Of(bad[0])
		c.put("kms.keyrings", j.M("status", b0.Req("status").X, "error", b0.G("error").X, "failed_locations", bad))
		return
	}
	kr := j.M("status", "ok", "data", rings)
	if len(bad) > 0 {
		kr.Set("failed_locations", bad)
	}
	c.put("kms.keyrings", kr)

	pdo(c, j.Of(rings).L(), func(ring j.V) {
		n := ring.Req("name").Py()
		c.put("kms.ring_iam:"+n, c.c.Get(KMS+"/"+n+":getIamPolicy", iamParams()))
		ks := c.put("kms.keys:"+n, c.paged(KMS+"/"+n+"/cryptoKeys", "cryptoKeys", nil, 100))
		if isOK(ks) {
			for _, k := range data(ks).L() {
				kn := k.Req("name").Py()
				c.put("kms.key_iam:"+kn, c.c.Get(KMS+"/"+kn+":getIamPolicy", iamParams()))
			}
		}
	})
}

// -- Secret Manager --------------------------------------------------------

func (c *Collector) cSecrets() {
	if !c.apiOn("secretmanager") {
		c.off([]string{"secretmanager.secrets"}, "secretmanager")
		return
	}
	s := c.list("secretmanager.secrets", SM+"/projects/"+c.p+"/secrets", "secrets", j.M("pageSize", 250), 100)
	if isOK(s) {
		pdo(c, data(s).L(), func(x j.V) {
			n := x.Req("name").Py()
			c.put("secretmanager.iam:"+n, c.c.Get(SM+"/"+n+":getIamPolicy", iamParams()))
		})
	}
}

// -- Logging & Monitoring ---------------------------------------------------

func (c *Collector) cLogging() {
	if !c.apiOn("logging") {
		c.off([]string{"logging.sinks", "logging.buckets", "logging.metrics"}, "logging")
	} else {
		c.list("logging.sinks", LOG+"/projects/"+c.p+"/sinks", "sinks", nil, 100)
		c.list("logging.buckets", LOG+"/projects/"+c.p+"/locations/-/buckets", "buckets", nil, 100)
		c.list("logging.metrics", LOG+"/projects/"+c.p+"/metrics", "metrics", nil, 100)
		if anc := c.call("crm.ancestry"); eqs(anc.G("status"), "ok") {
			ancs := anc.Req("data").GD("ancestor", []any{}).L()
			for _, a := range ancs[min(1, len(ancs)):] {
				rid := a.GD("resourceId", j.NewMap())
				kind := ""
				switch {
				case eqs(rid.G("type"), "folder"):
					kind = "folders"
				case eqs(rid.G("type"), "organization"):
					kind = "organizations"
				}
				if kind != "" {
					id := rid.Req("id").Py()
					c.once("logging.sinks."+rid.Req("type").Py()+":"+id,
						func() *j.OMap { return c.paged(LOG+"/"+kind+"/"+id+"/sinks", "sinks", nil, 100) })
				}
			}
		}
	}
	if !c.apiOn("monitoring") {
		c.off([]string{"monitoring.alert_policies"}, "monitoring")
	} else {
		c.list("monitoring.alert_policies", MON+"/projects/"+c.p+"/alertPolicies", "alertPolicies", nil, 100)
	}
}

// -- DNS ---------------------------------------------------------------------

func (c *Collector) cDNS() {
	if !c.apiOn("dns") {
		c.off([]string{"dns.zones", "dns.policies"}, "dns")
		return
	}
	c.list("dns.zones", DNS+"/projects/"+c.p+"/managedZones", "managedZones", nil, 100)
	c.list("dns.policies", DNS+"/projects/"+c.p+"/policies", "policies", nil, 100)
}

// -- GKE ---------------------------------------------------------------------

func (c *Collector) cGKE() {
	if !c.apiOn("gke") {
		c.off([]string{"gke.clusters"}, "gke")
		return
	}
	r := c.c.Get(GKE+"/projects/"+c.p+"/locations/-/clusters", nil)
	if isOK(r) {
		d := data(r).Or(j.NewMap())
		nr := j.M("status", "ok", "data", d.GD("clusters", []any{}).Or([]any{}).X)
		if d.G("missingZones").Truthy() {
			nr.Set("missing_zones", d.Req("missingZones").X)
		}
		r = nr
	}
	c.put("gke.clusters", r)
}

// -- Cloud Functions ---------------------------------------------------------

func (c *Collector) cFunctions() {
	if !c.apiOn("functions") {
		c.off([]string{"functions.list"}, "functions")
		return
	}
	f := c.list("functions.list", GCF+"/projects/"+c.p+"/locations/-/functions", "functions", j.M("pageSize", 500), 100)
	if isOK(f) {
		pdo(c, data(f).L(), func(fn j.V) {
			n := fn.Req("name").Py()
			c.put("functions.iam:"+n, c.c.Get(GCF+"/"+n+":getIamPolicy", iamParams()))
		})
	}
}

// -- Cloud Run ---------------------------------------------------------------

type locRes struct {
	loc any
	r   *j.OMap
}

// perLocation : pmap(lambda l: (l["locationId"], paged(url(l["locationId"]), field)), locs).
func (c *Collector) perLocation(locs []j.V, url func(string) string, field string, params *j.OMap, maxPages int) []locRes {
	return pmap(c, locs, func(l j.V) locRes {
		id := l.Req("locationId")
		return locRes{id.X, c.paged(url(id.Py()), field, params, maxPages)}
	})
}

func (c *Collector) cRun() {
	if !c.apiOn("run") {
		c.off([]string{"run.services"}, "run")
		return
	}
	locs := c.paged(RUN1+"/projects/"+c.p+"/locations", "locations", nil, 100)
	if !isOK(locs) {
		c.put("run.services", locs)
		return
	}
	res := c.perLocation(data(locs).L(), func(l string) string {
		return RUN2 + "/projects/" + c.p + "/locations/" + l + "/services"
	}, "services", nil, 100)
	svcs := []any{}
	bad := []any{}
	for _, x := range res {
		switch {
		case isOK(x.r):
			svcs = append(svcs, raw(data(x.r))...)
		case !eqs(status(x.r), "notfound"):
			bad = append(bad, failedLoc(x.loc, x.r))
		}
	}
	out := j.M("status", "ok", "data", svcs)
	if len(bad) > 0 && len(svcs) == 0 && len(bad) == len(res) {
		b0 := j.Of(bad[0])
		out = j.M("status", b0.Req("status").X, "error", b0.G("error").X, "failed_locations", bad)
	} else if len(bad) > 0 {
		out.Set("failed_locations", bad)
	}
	c.put("run.services", out)
	pdo(c, j.Of(svcs).L(), func(s j.V) {
		n := s.Req("name").Py()
		c.put("run.iam:"+n, c.c.Get(RUN2+"/"+n+":getIamPolicy", iamParams()))
	})
}

// -- groupes (Cloud Identity) -----------------------------------------------

func (c *Collector) cGroups() {
	gs := j.Set{}
	for _, kv := range c.snapshot() {
		k, r := kv.K, kv.V
		if eqs(r.G("status"), "ok") && (k == "crm.iam" || strings.HasPrefix(k, "crm.iam.") || strings.HasPrefix(k, "iam.sa_iam:")) {
			for _, b := range r.Req("data").Or(j.NewMap()).GD("bindings", []any{}).L() {
				for _, m := range b.GD("members", []any{}).L() {
					if s := m.Str(); strings.HasPrefix(s, "group:") {
						gs.Add(strings.SplitN(s, ":", 2)[1])
					}
				}
			}
		}
	}
	groups := gs.Sorted()
	c.put("cloudidentity.scope", j.M("status", "ok", "data", j.M("groups", len(groups),
		"queried", min(len(groups), MaxGroups))))
	pdo(c, groups[:min(len(groups), MaxGroups)], func(g string) {
		c.once("cloudidentity.members:"+g, func() *j.OMap {
			lk := c.c.Get(CI+"/groups:lookup", j.M("groupKey.id", g))
			if !isOK(lk) {
				return lk
			}
			return c.paged(CI+"/"+data(lk).Req("name").Py()+"/memberships", "memberships",
				j.M("pageSize", 500, "view", "FULL"), 10)
		})
	})
	// nature des contacts essentiels (groupe Google ou compte nominatif)
	emails := j.Set{}
	for _, k := range []string{"contacts.computed", "contacts.project"} {
		if r := c.call(k); eqs(r.G("status"), "ok") {
			for _, x := range r.Req("data").L() {
				if e := x.G("email"); e.Truthy() {
					emails.Add(e.Str())
				}
			}
		}
	}
	pdo(c, emails.Sorted(), func(em string) {
		c.once("cloudidentity.lookup:"+em, func() *j.OMap { return c.c.Get(CI+"/groups:lookup", j.M("groupKey.id", em)) })
	})
}

// -- App Engine ----------------------------------------------------------------

func (c *Collector) cAppengine() {
	if !c.apiOn("appengine") {
		c.off([]string{"appengine.app"}, "appengine")
		return
	}
	app := c.get("appengine.app", AE+"/apps/"+c.p, nil)
	if !isOK(app) {
		return
	}
	c.list("appengine.firewall", AE+"/apps/"+c.p+"/firewall/ingressRules", "ingressRules", nil, 100)
	svcs := c.list("appengine.services", AE+"/apps/"+c.p+"/services", "services", nil, 100)
	if isOK(svcs) {
		pdo(c, data(svcs).L(), func(sv j.V) {
			id := sv.Req("id").Py()
			c.put("appengine.versions:"+id, c.paged(AE+"/apps/"+c.p+"/services/"+id+"/versions", "versions",
				j.M("view", "FULL", "pageSize", 200), 5))
		})
	}
}

// -- Cloud Build -----------------------------------------------------------------

func (c *Collector) cCloudbuild() {
	if !c.apiOn("cloudbuild") {
		c.off([]string{"cloudbuild.triggers"}, "cloudbuild")
		return
	}
	c.get("cloudbuild.default_sa", CB+"/projects/"+c.p+"/locations/global/defaultServiceAccount", nil)
	regions := c.regions()
	if regions == nil { // régions Compute inconnues (API désactivée ou illisible) : celles de Cloud Build
		if lr := c.paged(CB2+"/projects/"+c.p+"/locations", "locations", nil, 100); isOK(lr) {
			s := j.Set{}
			for _, x := range data(lr).L() {
				if !x.IsMap() { // x.get(...) Python sur autre chose qu'un objet
					panic(fmt.Sprintf("AttributeError: '%s' object has no attribute 'get'", j.PyType(x)))
				}
				if id := x.G("locationId"); id.Truthy() && !eqs(id, "global") {
					s.Add(id.Py())
				}
			}
			regions = s.Sorted() // jamais nil : liste lue, même vide
		}
	}
	locs := append([]string{"global"}, regions...)
	res := pmap(c, locs, func(l string) locRes {
		return locRes{l, c.paged(CB+"/projects/"+c.p+"/locations/"+l+"/triggers", "triggers", nil, 100)}
	})
	merged := mergeRegional(res)
	if regions == nil && isOK(merged) {
		merged.Set("truncated", true) // déclencheurs régionaux non listés : données partielles
	}
	c.put("cloudbuild.triggers", merged)
}

func mergeRegional(res []locRes) *j.OMap {
	items := []any{}
	bad := []any{}
	for _, x := range res {
		switch {
		case isOK(x.r):
			items = append(items, raw(data(x.r))...)
		case !eqs(status(x.r), "notfound"):
			bad = append(bad, failedLoc(x.loc, x.r))
		}
	}
	if len(bad) > 0 && len(items) == 0 && len(bad) == len(res) {
		b0 := j.Of(bad[0])
		return j.M("status", b0.Req("status").X, "error", b0.G("error").X, "failed_locations", bad)
	}
	out := j.M("status", "ok", "data", items)
	if len(bad) > 0 {
		out.Set("failed_locations", bad)
	}
	return out
}

// -- Artifact Registry -----------------------------------------------------------

func (c *Collector) cArtifact() {
	if !c.apiOn("artifactregistry") {
		c.off([]string{"artifactregistry.repos"}, "artifactregistry")
		return
	}
	locs := c.paged(AR+"/projects/"+c.p+"/locations", "locations", nil, 100)
	if !isOK(locs) {
		c.put("artifactregistry.repos", locs)
		return
	}
	res := c.perLocation(data(locs).L(), func(l string) string {
		return AR + "/projects/" + c.p + "/locations/" + l + "/repositories"
	}, "repositories", nil, 100)
	repos := c.put("artifactregistry.repos", mergeRegional(res))
	if c.apiOn("containeranalysis") {
		vul := c.list("containeranalysis.vulns", CAN+"/projects/"+c.p+"/occurrences", "occurrences",
			j.M("filter", `kind="VULNERABILITY"`, "pageSize", 1000), 10)
		// versions des images (date de publication, étiquettes) : AR-004 juge l'image déployée ou la dernière
		// version, pas les versions antérieures (seulement si des vulnérabilités sont remontées)
		if isOK(vul) && data(vul).Truthy() && isOK(repos) {
			var docker []j.V
			for _, rp := range data(repos).L() {
				if eqs(rp.G("format"), "DOCKER") && !eqs(rp.G("mode"), "VIRTUAL_REPOSITORY") {
					docker = append(docker, rp)
				}
			}
			pdo(c, docker, func(rp j.V) {
				n := rp.Req("name").Py()
				c.put("artifactregistry.images:"+n, c.paged(AR+"/"+n+"/dockerImages", "dockerImages",
					j.M("pageSize", 1000), 10))
			})
		}
	} else {
		c.off([]string{"containeranalysis.vulns"}, "containeranalysis")
	}
	if isOK(repos) {
		pdo(c, data(repos).L(), func(rp j.V) {
			n := rp.Req("name").Py()
			c.put("artifactregistry.iam:"+n, c.c.Get(AR+"/"+n+":getIamPolicy", iamParams()))
		})
	}
}

// -- Pub/Sub ---------------------------------------------------------------------

func (c *Collector) cPubsub() {
	if !c.apiOn("pubsub") {
		c.off([]string{"pubsub.topics", "pubsub.subscriptions"}, "pubsub")
		return
	}
	for _, kind := range []string{"topics", "subscriptions"} {
		r := c.list("pubsub."+kind, PS+"/projects/"+c.p+"/"+kind, kind, j.M("pageSize", 500), 10)
		if isOK(r) {
			pdo(c, data(r).L(), func(x j.V) {
				n := x.Req("name").Py()
				c.put("pubsub.iam:"+n, c.c.Get(PS+"/"+quoteSafe(n, "/:@-._~+")+":getIamPolicy", iamParams()))
			})
		}
	}
}

// -- Dataproc --------------------------------------------------------------------

func (c *Collector) cDataproc() {
	if !c.apiOn("dataproc") {
		c.off([]string{"dataproc.clusters"}, "dataproc")
		return
	}
	regs := c.regions()
	if len(regs) == 0 {
		c.put("dataproc.clusters", j.M("status", "error", "error", "liste des régions indisponible"))
		return
	}
	res := pmap(c, regs, func(r string) locRes {
		return locRes{r, c.paged(DP+"/projects/"+c.p+"/regions/"+r+"/clusters", "clusters", nil, 100)}
	})
	c.put("dataproc.clusters", mergeRegional(res))
}

// -- Vertex AI Workbench -----------------------------------------------------------

func (c *Collector) cNotebooks() {
	if !c.apiOn("notebooks") {
		c.off([]string{"notebooks.instances"}, "notebooks")
		return
	}
	r := c.paged(NB+"/projects/"+c.p+"/locations/-/instances", "instances", nil, 100)
	if !isOK(r) { // repli : zone par zone
		locs := c.paged(NB+"/projects/"+c.p+"/locations", "locations", nil, 10)
		if isOK(locs) {
			r = mergeRegional(c.perLocation(data(locs).L(), func(l string) string {
				return NB + "/projects/" + c.p + "/locations/" + l + "/instances"
			}, "instances", nil, 100))
		}
	}
	c.put("notebooks.instances", r)
}

// -- VM Manager / OS Config -------------------------------------------------------

func (c *Collector) cOsconfig() {
	if !c.apiOn("osconfig") {
		c.off([]string{"osconfig.vulns", "osconfig.inventories", "osconfig.patch_deployments"}, "osconfig")
		return
	}
	c.list("osconfig.patch_deployments", OSC+"/projects/"+c.p+"/patchDeployments", "patchDeployments", nil, 100)
	inst := c.call("compute.instances")
	if st := inst.G("status"); !eqs(st, "ok") && !eqs(st, "api_off") { // VM inconnues : pas de liste vide fabriquée
		for _, k := range []string{"osconfig.vulns", "osconfig.inventories"} {
			c.put(k, j.M("status", "error", "error",
				"inventaire des VM (compute.instances) illisible : zones à interroger inconnues"))
		}
		return
	}
	var zones []string
	if eqs(inst.G("status"), "ok") {
		zs := j.Set{}
		for _, i := range inst.G("data").L() {
			zs.Add(rlast(i.Req("zone").Str()))
		}
		zones = zs.Sorted()
	}
	if len(zones) == 0 {
		c.put("osconfig.vulns", j.M("status", "ok", "data", []any{}))
		c.put("osconfig.inventories", j.M("status", "ok", "data", []any{}))
		return
	}
	for _, x := range []struct {
		key, path, field string
		params           *j.OMap
	}{
		{"osconfig.vulns", "vulnerabilityReports", "vulnerabilityReports", j.M("pageSize", 100)},
		{"osconfig.inventories", "inventories", "inventories", j.M("pageSize", 100, "view", "BASIC")},
	} {
		res := pmap(c, zones, func(z string) locRes {
			return locRes{z, c.paged(OSC+"/projects/"+c.p+"/locations/"+z+"/instances/-/"+x.path, x.field, x.params, 20)}
		})
		c.put(x.key, mergeRegional(res))
	}
}

// -- API keys ----------------------------------------------------------------

func (c *Collector) cAPIKeys() {
	if !c.apiOn("apikeys") {
		c.off([]string{"apikeys.keys"}, "apikeys")
		return
	}
	c.list("apikeys.keys", AK+"/projects/"+c.p+"/locations/global/keys", "keys", j.M("pageSize", 300), 100)
}

// -- Cloud Asset -------------------------------------------------------------

func (c *Collector) cAsset() {
	c.list("asset.public_iam", CA+"/projects/"+c.p+":searchAllIamPolicies", "results",
		j.M("query", "policy:(allUsers OR allAuthenticatedUsers)", "pageSize", 500), 20)
	c.list("asset.resources", CA+"/projects/"+c.p+":searchAllResources", "results",
		j.M("pageSize", 500, "readMask", "name,assetType,location,state,labels,displayName,createTime"), 40)
	// droits des comptes de service hors du projet (autres projets, dossiers, organisation) : recherche des
	// politiques IAM de toute l'organisation qui les citent, puis des comptes d'autres projets qu'ils peuvent usurper
	if org := c.orgID(); org.Truthy() {
		scope, sas := "organizations/"+org.Py(), c.assetSAs()
		one := func(e string) {
			c.put("asset.sa_iam:"+e, c.paged(CA+"/"+scope+":searchAllIamPolicies", "results",
				j.M("query", `policy:"`+e+`"`, "pageSize", 500), 4))
		}
		first := sas[:min(len(sas), MaxAssetSA)]
		pdo(c, first, one)
		in := j.SetOf(sas...)
		nxtSet := j.Set{}
		for _, e := range first {
			for _, t := range assetSATargets(c.call("asset.sa_iam:"+e), e) {
				if !in.Has(t) {
					nxtSet.Add(t)
				}
			}
		}
		nxt := nxtSet.Sorted()
		pdo(c, nxt[:min(len(nxt), MaxAssetSA2)], one)
		c.put("asset.sa_iam_scope", j.M("status", "ok", "data", j.M("scope", scope, "accounts", len(sas),
			"queried", min(len(sas), MaxAssetSA), "second_level", len(nxt),
			"second_level_queried", min(len(nxt), MaxAssetSA2))))
	}
	// rôles cités par les politiques de ressources et les droits hors du projet : définitions
	c.roleDefinitions("asset.sa_iam:", "storage.iam:", "run.iam:", "functions.iam:")
}

// -- Security Command Center -------------------------------------------------

func (c *Collector) cSCC() {
	c.list("scc.findings", SCC+"/projects/"+c.p+"/sources/-/findings", "listFindingsResults",
		j.M("filter", `state="ACTIVE" AND NOT mute="MUTED"`, "pageSize", 1000), 5)
}

// ------------------------------------------------------------------------------------

// ListProjects : projets visibles par l'identité (Resource Manager v3 search, repli v1).
func ListProjects(api httpc.API) *j.OMap {
	r := api.Paged(CRM3+"/projects:search", "projects", j.M("query", "state:ACTIVE", "pageSize", 500), 100,
		"pageToken", "nextPageToken")
	if isOK(r) {
		out := []any{}
		for _, p := range data(r).L() {
			name := p.GD("name", "").Str()
			out = append(out, j.M("id", p.G("projectId").X, "name", p.GD("displayName", "").X,
				"number", name[strings.LastIndex(name, "/")+1:], "parent", p.GD("parent", "").X))
		}
		return j.M("status", "ok", "data", out)
	}
	r1 := api.Paged(CRM1+"/projects", "projects", j.M("filter", "lifecycleState:ACTIVE"), 100,
		"pageToken", "nextPageToken")
	if isOK(r1) {
		out := []any{}
		for _, p := range data(r1).L() {
			parent := ""
			if p.G("parent").Truthy() {
				pa := p.Req("parent")
				parent = pa.Req("type").Py() + "s/" + pa.Req("id").Py()
			}
			out = append(out, j.M("id", p.G("projectId").X, "name", p.GD("name", "").X,
				"number", p.GD("projectNumber", "").X, "parent", parent))
		}
		return j.M("status", "ok", "data", out)
	}
	return r
}
