// Package model : registre des contrôles, contexte d'analyse et moteur (portage de gcpaudit/model.py).
//
// Principes : pas de donnée collectée -> pas de verdict (couverture) ; API non activée -> non applicable ;
// un constat par contrôle ; état effectif (héritage IAM, contraintes d'organisation, défauts GCP).
package model

import (
	"fmt"
	"regexp"
	"runtime"
	"strings"
	"time"

	"gcpaudit/internal/cvss"
	"gcpaudit/internal/j"
	"gcpaudit/internal/privesc"
	"gcpaudit/internal/proofs"
)

var SevOrder = map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
var SevLabel = map[string]string{"critical": "Critique", "high": "Élevée", "medium": "Moyenne", "low": "Faible", "info": "Info"}
var StatusLabel = map[string]string{"FAIL": "Non conforme", "PASS": "Conforme", "INFO": "Observation", "NA": "Non applicable"}

type Section struct{ Key, Name string }

// SectionName : clé de section -> libellé.
func SectionName(k string) string {
	for _, s := range Sections {
		if s.Key == k {
			return s.Name
		}
	}
	return k
}

var PublicMembers = []string{"allUsers", "allAuthenticatedUsers"}
var Primitive = []string{"roles/owner", "roles/editor"}

// Classification des rôles d'administration (colonne « type de rôle » de IAM-006 et score CVSS associé ; colonne
// « rôles élevés » de PE-001, IAM-007 et PE-002) : voir role_tier dans gcpaudit/model.py.
const (
	TierBasic   = "rôle de base"
	TierIAM     = "administration de l'IAM"
	TierLockout = "blocage d'accès ou de services"
	TierObs     = "journalisation et supervision"
	TierService = "administration d'un service"
	TierGuard   = "garde-fous de l'organisation"
)

var IAMAdminRoles = []string{"roles/iam.securityAdmin", "roles/iam.serviceAccountAdmin",
	"roles/iam.serviceAccountKeyAdmin", "roles/iam.workloadIdentityPoolAdmin", "roles/iam.roleAdmin",
	"roles/iam.organizationRoleAdmin", "roles/resourcemanager.projectIamAdmin", "roles/resourcemanager.folderAdmin",
	"roles/resourcemanager.folderIamAdmin", "roles/resourcemanager.organizationAdmin"}
var LockoutRoles = []string{"roles/iam.denyAdmin", "roles/serviceusage.serviceUsageAdmin"}
var ObservabilityRoles = []string{"roles/logging.admin", "roles/monitoring.admin", "roles/cloudtrace.admin",
	"roles/errorreporting.admin", "roles/securitycenter.admin"}
var GuardRoles = []string{"roles/orgpolicy.policyAdmin"}

// HighRoles : rôles de base et d'administration de l'IAM : leur détenteur peut déjà s'accorder n'importe quel droit
// (contexte « privilèges déjà élevés » du score CVSS).
var HighRoles = append(append([]string{}, Primitive...), IAMAdminRoles...)

// Types de rôle hors administration (colonnes « type de rôle » de IAM-002 et « types de rôle » de IAM-014).
const (
	TierPrivesc = "élévation possible"
	TierRead    = "lecture"
	TierOther   = "autre rôle"
)

// KindOrder : types de rôle, du plus large au plus étroit.
var KindOrder = []string{TierBasic, TierIAM, TierPrivesc, TierService, TierRead, TierLockout, TierGuard, TierObs,
	TierOther}

var readRole = regexp.MustCompile(`(?i)(viewer|reader|accessor|browser|getter)`)

// RoleTier : type d'un rôle d'administration.
func RoleTier(role string) string {
	switch {
	case j.Contains(Primitive, role):
		return TierBasic
	case j.Contains(IAMAdminRoles, role):
		return TierIAM
	case j.Contains(LockoutRoles, role):
		return TierLockout
	case j.Contains(GuardRoles, role):
		return TierGuard
	case j.Contains(ObservabilityRoles, role):
		return TierObs
	}
	return TierService
}

// IsPublic : membre allUsers / allAuthenticatedUsers.
func IsPublic(m string) bool { return m == "allUsers" || m == "allAuthenticatedUsers" }

// IsPrimitive : roles/owner ou roles/editor.
func IsPrimitive(r string) bool { return r == "roles/owner" || r == "roles/editor" }

// ------------------------------------------------------------------ Missing / Verdict / registre

// Missing : donnée nécessaire non collectée (équivaut à l'exception Python) ; s'utilise avec panic().
type Missing struct{ Key, Status, Error string }

// Raise : raise Missing(key, status, error).
func Raise(key, status, err string) { panic(Missing{key, status, err}) }

type Verdict struct {
	Status   string // PASS | FAIL | INFO | NA
	Observed string
	Evidence []any // en pratique des *j.OMap (lignes ordonnées)
	Notes    []string
	// Details : lignes de détail (ex. une par CVE) : hors du tableau de preuves, dans le classeur annexe du rapport
	// Word ; clé « details » du résultat, absente si vide
	Details []any
	// Counted : indices des lignes de preuve comptées dans le score d'un contrôle noté ligne par ligne (clé
	// « counted » d'un FAIL) ; nil : toutes. Les autres (droits probablement attendus pour la fonction du compte, sous
	// condition IAM, sans accès effectif) restent listées sans criticité.
	Counted []any
}

func Pass(obs string, ev []any, notes []string) *Verdict {
	return &Verdict{Status: "PASS", Observed: obs, Evidence: ev, Notes: notes}
}
func Fail(obs string, ev []any, notes []string) *Verdict {
	return &Verdict{Status: "FAIL", Observed: obs, Evidence: ev, Notes: notes}
}
func Info(obs string, ev []any, notes []string) *Verdict {
	return &Verdict{Status: "INFO", Observed: obs, Evidence: ev, Notes: notes}
}
func NA(obs string, notes []string) *Verdict {
	return &Verdict{Status: "NA", Observed: obs, Notes: notes}
}

// WithDetails : PASS / FAIL / INFO(..., details=d) Python.
func (v *Verdict) WithDetails(d []any) *Verdict {
	v.Details = d
	return v
}

// WithCounted : FAIL(..., counted=rows) Python : lignes de preuve (mêmes objets) comptées dans le score.
func (v *Verdict) WithCounted(rows []any) *Verdict {
	v.Counted = make([]any, 0, len(rows))
	for i, x := range v.Evidence {
		for _, y := range rows {
			if x == y {
				v.Counted = append(v.Counted, i)
				break
			}
		}
	}
	return v
}

// R : ligne de preuve ordonnée : R("instance", n, "zone", z).
func R(kv ...any) *j.OMap { return j.M(kv...) }

type CheckMeta struct {
	ID, Section, Title, Severity string
	Refs                         []string
	Rationale, Remediation       string
}

type CheckFn func(c *Ctx) *Verdict

var registry = map[string]CheckFn{}

// Register : associe l'implémentation d'un contrôle à ses métadonnées (meta_gen.go).
func Register(id string, fn CheckFn) {
	if _, ok := registry[id]; ok {
		panic("contrôle enregistré deux fois : " + id)
	}
	found := false
	for _, m := range Meta {
		if m.ID == id {
			found = true
			break
		}
	}
	if !found {
		panic("contrôle inconnu des métadonnées : " + id)
	}
	registry[id] = fn
}

// Registered : identifiants implémentés.
func Registered() []string {
	var out []string
	for _, m := range Meta {
		if _, ok := registry[m.ID]; ok {
			out = append(out, m.ID)
		}
	}
	return out
}

func MetaOf(id string) (CheckMeta, bool) {
	for _, m := range Meta {
		if m.ID == id {
			return m, true
		}
	}
	return CheckMeta{}, false
}

// ------------------------------------------------------------------ dates

// PyDigit : caractères de \d Python (catégorie Nd, Unicode 15.1 de Python 3.13).
const PyDigit = `\x{30}-\x{39}\x{660}-\x{669}\x{6f0}-\x{6f9}\x{7c0}-\x{7c9}\x{966}-\x{96f}\x{9e6}-\x{9ef}\x{a66}-\x{a6f}` +
	`\x{ae6}-\x{aef}\x{b66}-\x{b6f}\x{be6}-\x{bef}\x{c66}-\x{c6f}\x{ce6}-\x{cef}\x{d66}-\x{d6f}\x{de6}-\x{def}` +
	`\x{e50}-\x{e59}\x{ed0}-\x{ed9}\x{f20}-\x{f29}\x{1040}-\x{1049}\x{1090}-\x{1099}\x{17e0}-\x{17e9}` +
	`\x{1810}-\x{1819}\x{1946}-\x{194f}\x{19d0}-\x{19d9}\x{1a80}-\x{1a89}\x{1a90}-\x{1a99}\x{1b50}-\x{1b59}` +
	`\x{1bb0}-\x{1bb9}\x{1c40}-\x{1c49}\x{1c50}-\x{1c59}\x{a620}-\x{a629}\x{a8d0}-\x{a8d9}\x{a900}-\x{a909}` +
	`\x{a9d0}-\x{a9d9}\x{a9f0}-\x{a9f9}\x{aa50}-\x{aa59}\x{abf0}-\x{abf9}\x{ff10}-\x{ff19}\x{104a0}-\x{104a9}` +
	`\x{10d30}-\x{10d39}\x{11066}-\x{1106f}\x{110f0}-\x{110f9}\x{11136}-\x{1113f}\x{111d0}-\x{111d9}` +
	`\x{112f0}-\x{112f9}\x{11450}-\x{11459}\x{114d0}-\x{114d9}\x{11650}-\x{11659}\x{116c0}-\x{116c9}` +
	`\x{11730}-\x{11739}\x{118e0}-\x{118e9}\x{11950}-\x{11959}\x{11c50}-\x{11c59}\x{11d50}-\x{11d59}` +
	`\x{11da0}-\x{11da9}\x{11f50}-\x{11f59}\x{16a60}-\x{16a69}\x{16ac0}-\x{16ac9}\x{16b50}-\x{16b59}` +
	`\x{1d7ce}-\x{1d7ff}\x{1e140}-\x{1e149}\x{1e2f0}-\x{1e2f9}\x{1e4f0}-\x{1e4f9}\x{1e950}-\x{1e959}\x{1fbf0}-\x{1fbf9}`

var tsRe = regexp.MustCompile(`^([` + PyDigit + `]{4}-[` + PyDigit + `]{2}-[` + PyDigit + `]{2})[T ]([` + PyDigit +
	`]{2}:[` + PyDigit + `]{2}:[` + PyDigit + `]{2})`)
var dateRe = regexp.MustCompile(`^([` + PyDigit + `]{4}-[` + PyDigit + `]{2}-[` + PyDigit + `]{2})\n?$`)

// ParseTS : parse_ts Python : ok=false si absent ou non reconnu ; panique ValueError (contrôle en « bug », comme
// Python) si reconnu mais invalide (datetime.fromisoformat : chiffres non ASCII, 30 février, année 0...).
func ParseTS(x any) (time.Time, bool) {
	v := j.Of(x)
	if !v.Truthy() {
		return time.Time{}, false
	}
	s, layout := v.Py(), "2006-01-02T15:04:05"
	if g := tsRe.FindStringSubmatch(s); g != nil {
		s = g[1] + "T" + g[2]
	} else if g := dateRe.FindStringSubmatch(s); g != nil {
		s, layout = g[1], "2006-01-02"
	} else {
		return time.Time{}, false
	}
	t, err := time.Parse(layout, s)
	if err != nil || t.Year() < 1 {
		panic(fmt.Sprintf("ValueError: Invalid isoformat string: %s", j.Repr(s)))
	}
	return t.UTC(), true
}

// espaces ASCII (même ensemble que le Python)
const sp = `[ \t\n\r\f\v]*`

var expiryRe = regexp.MustCompile(`request\.time` + sp + `<=?` + sp + `timestamp\(` + sp + `["']([^"']+)["']` + sp + `\)`)

// ConditionExpired : condition IAM qui ne peut plus être vraie : conjonction (ni « || » ni négation) contenant
// « request.time < timestamp(T) » avec T antérieur à la date de collecte (condition_expired Python).
func ConditionExpired(expr j.V, now time.Time) bool {
	s := expr.Or("").Py()
	if s == "" || strings.Contains(s, "||") || strings.Contains(s, "!") {
		return false
	}
	for _, m := range expiryRe.FindAllStringSubmatch(s, -1) {
		if t, ok := safeParseTS(m[1]); ok && !t.After(now) {
			return true
		}
	}
	return false
}

// safeParseTS : ParseTS sans panique (horodatage invalide : non interprété).
func safeParseTS(s string) (t time.Time, ok bool) {
	defer func() {
		if recover() != nil {
			t, ok = time.Time{}, false
		}
	}()
	return ParseTS(s)
}

// QuotaStatus : cause d'un refus obtenu avec le projet de quota (champ quota_project de la collecte) : API non
// activée dans ce projet (qdisabled) ou serviceusage.services.use manquant (qdenied) ; sinon le statut tel quel
// (quota_status Python).
func QuotaStatus(r j.V, status string) string {
	if !r.G("quota_project").Truthy() {
		return status
	}
	if status == "disabled" {
		return "qdisabled"
	}
	if status == "denied" && (r.G("reason").Py() == "USER_PROJECT_DENIED" ||
		strings.Contains(r.G("error").Or("").Py(), "serviceusage.services.use")) {
		return "qdenied"
	}
	return status
}

// Last : url.rstrip("/").rsplit("/", 1)[-1].
func Last(url string) string { return j.Last(url) }

// ------------------------------------------------------------------ Ctx

type Ctx struct {
	Raw         j.V
	Calls       *j.OMap
	MetaV       j.V
	P           string
	ShowSecrets bool
	DomainsArg  j.Set
	Profiles    *j.OMap // comptes à privilèges légitimes déclarés (identity_profiles, voir profiles.go)
	// environnement des projets déclaré dans la fiche de mission (« environments » : {projet: prod, dev...})
	Environments j.V
	Now          time.Time
	cache        map[string]any
}

// NewCtx : contexte d'analyse ; mission : déclarations identity_profiles puis environnement des projets
// (environments) de la fiche de mission (facultatifs).
func NewCtx(raw j.V, showSecrets bool, domains []string, mission ...j.V) *Ctx {
	c := &Ctx{Raw: raw, Calls: raw.G("calls").Map(), MetaV: raw.G("meta"), ShowSecrets: showSecrets,
		DomainsArg: j.Set{}, cache: map[string]any{}}
	if c.Calls == nil {
		c.Calls = j.NewMap()
	}
	c.P = c.MetaV.G("project").Str()
	for _, d := range domains {
		if d != "" {
			c.DomainsArg.Add(strings.TrimLeft(j.PyLower(d), "@"))
		}
	}
	var decl j.V
	if len(mission) > 0 {
		decl = mission[0]
	}
	c.Profiles = ValidProfiles(decl)
	if len(mission) > 1 && mission[1].Map() != nil {
		c.Environments = mission[1]
	}
	if t, ok := ParseTS(c.MetaV.G("collected_at").X); ok {
		c.Now = t
	} else {
		c.Now = time.Now().UTC()
	}
	return c
}

// -- accès bruts -----------------------------------------------------------

func (c *Ctx) call(key string) j.V {
	x, _ := c.Calls.Get(key)
	return j.Of(x)
}

// St : statut d'une clé ("absent" si non collectée).
func (c *Ctx) St(key string) string {
	r := c.call(key)
	if !r.Truthy() {
		return "absent"
	}
	return r.GD("status", "absent").Str()
}

// Res : résultat brut ({"status": "absent"} si non collecté).
func (c *Ctx) Res(key string) j.V {
	r := c.call(key)
	if !r.Truthy() {
		return j.Of(j.M("status", "absent"))
	}
	return r
}

// Get : données d'une clé, panique Missing si le statut n'est pas « ok ».
func (c *Ctx) Get(key string) j.V {
	r := c.call(key)
	if !r.Truthy() || r.G("status").Str() != "ok" {
		st := "absent"
		if r.Truthy() {
			st = r.GD("status", "absent").Str()
		}
		panic(Missing{key, st, r.GD("error", "").Str()})
	}
	return r.G("data")
}

// Opt : données si « ok », sinon None (V nil).
func (c *Ctx) Opt(key string) j.V {
	r := c.call(key)
	if r.Truthy() && r.G("status").Str() == "ok" {
		return r.G("data")
	}
	return j.V{}
}

// OptOK : (données, vrai) si « ok ».
func (c *Ctx) OptOK(key string) (j.V, bool) {
	r := c.call(key)
	if r.Truthy() && r.G("status").Str() == "ok" {
		return r.G("data"), true
	}
	return j.V{}, false
}

func (c *Ctx) Need(keys ...string) {
	for _, k := range keys {
		c.Get(k)
	}
}

// Sub : [(suffixe, résultat)] des clés « prefix:xxx », dans l'ordre de collecte.
func (c *Ctx) Sub(prefix string) []j.KV {
	var out []j.KV
	p := prefix + ":"
	for _, k := range c.Calls.Keys() {
		if strings.HasPrefix(k, p) {
			x, _ := c.Calls.Get(k)
			out = append(out, j.KV{K: k[len(p):], V: j.Of(x)})
		}
	}
	return out
}

func (c *Ctx) Cached(name string, fn func() any) any {
	if v, ok := c.cache[name]; ok {
		return v
	}
	v := fn()
	c.cache[name] = v
	return v
}

// AgeDays : âge en jours (timedelta.days : arrondi vers -inf) ; ok=false si horodatage absent/illisible.
func (c *Ctx) AgeDays(ts any) (int, bool) {
	t, ok := ParseTS(ts)
	if !ok {
		return 0, false
	}
	d := c.Now.Unix() - t.Unix()
	q := d / 86400
	if d%86400 != 0 && d < 0 {
		q--
	}
	return int(q), true
}

// Redact : masque une valeur sensible (sauf --show-secrets).
func (c *Ctx) Redact(s string) string {
	n := j.RuneLen(s)
	if c.ShowSecrets {
		return s
	}
	if n <= 6 {
		return strings.Repeat("*", n)
	}
	pre := ""
	for _, p := range PublicPrefixes {
		if strings.HasPrefix(s, p) {
			pre = p
			break
		}
	}
	return fmt.Sprintf("%s…(%d car.)", pre, n)
}

// PublicPrefixes : préfixes publics des jetons au format connu : ils disent le type du jeton sans rien révéler du
// secret (Redact garde ce préfixe, jamais le début d'un mot de passe).
var PublicPrefixes = []string{"-----BEGIN", "github_pat_", "sk_live_", "rk_live_", "glpat-", "ghp_", "gho_", "ghs_",
	"ghu_", "xoxa-", "xoxb-", "xoxo-", "xoxp-", "xoxr-", "xoxs-", "AIza", "AKIA", "ASIA", "ya29.", "eyJ", "SG."}

// -- projet ------------------------------------------------------------------

var numFromService = regexp.MustCompile(`^projects/([` + PyDigit + `]+)/services/`)
var numFromSA = regexp.MustCompile(`^([` + PyDigit + `]+)-compute@developer\.gserviceaccount\.com\n?$`)

// Number : numéro du projet ; repli si crm.project est illisible : noms des API activées
// (projects/<N>/services/...) puis compte de service Compute par défaut (<N>-compute@developer...).
func (c *Ctx) Number() string {
	pr := c.Opt("crm.project")
	if v := pr.G("projectNumber"); v.Truthy() {
		return v.Py()
	}
	if v := c.MetaV.G("project_number"); v.Truthy() {
		return v.Py()
	}
	for _, x := range c.Opt("serviceusage.enabled").L() {
		name := ""
		if x.IsMap() {
			name = x.G("name").Or("").Py()
		}
		if m := numFromService.FindStringSubmatch(name); m != nil {
			return m[1]
		}
	}
	cp := c.Opt("compute.project")
	if cp.IsMap() {
		if m := numFromSA.FindStringSubmatch(cp.G("defaultServiceAccount").Or("").Py()); m != nil {
			return m[1]
		}
	}
	return ""
}

func (c *Ctx) DefaultCESA() string { return c.Number() + "-compute@developer.gserviceaccount.com" }
func (c *Ctx) DefaultAESA() string { return c.P + "@appspot.gserviceaccount.com" }

// EnabledServices : API activées ; ok=false si non lues.
func (c *Ctx) EnabledServices() (j.Set, bool) {
	d, ok := c.OptOK("serviceusage.enabled")
	if !ok || d.Nil() {
		return nil, false
	}
	s := j.Set{}
	for _, x := range d.L() {
		n := x.P("config", "name")
		if n.Truthy() {
			s.Add(n.Str())
		} else {
			s.Add(Last(x.G("name").Str()))
		}
	}
	return s, true
}

type Anc struct{ Type, ID string }

// Ancestors : [(type, id)] du parent direct à l'organisation ; ok=false si getAncestry illisible.
func (c *Ctx) Ancestors() ([]Anc, bool) {
	anc, ok := c.OptOK("crm.ancestry")
	if !ok || anc.Nil() {
		return nil, false
	}
	var out []Anc
	for i, a := range anc.G("ancestor").L() {
		if i == 0 {
			continue
		}
		rid := a.Req("resourceId")
		out = append(out, Anc{rid.Req("type").Str(), rid.Req("id").Str()})
	}
	return out, true
}

// OrgID : "" si inconnu.
func (c *Ctx) OrgID() string {
	anc, _ := c.Ancestors()
	for _, a := range anc {
		if a.Type == "organization" {
			return a.ID
		}
	}
	return ""
}

// SafeOrgID : OrgID hors contrôle (commande de preuve, synthèse multi-projets) : "" si l'ascendance est illisible
// (Python safe_org_id). Dans un contrôle, OrgID reste strict : « non évalué » plutôt qu'un ancêtre ignoré.
func (c *Ctx) SafeOrgID() (org string) {
	defer func() {
		if recover() != nil {
			org = ""
		}
	}()
	return c.OrgID()
}

// SafeNumber : Number hors contrôle (commande de preuve) : "" si crm.project est malformé (Python safe_number).
func (c *Ctx) SafeNumber() (n string) {
	defer func() {
		if recover() != nil {
			n = ""
		}
	}()
	return c.Number()
}

// OrgDomain : "" si inconnu.
func (c *Ctx) OrgDomain() string { return j.PyLower(c.Opt("crm.org").G("displayName").Str()) }

// AllowedDomains : domaine de l'organisation (displayName = domaine principal du compte Cloud Identity /
// Workspace) et domaines --domain (domaines secondaires, filiales), qui s'y ajoutent (allowed_domains Python).
func (c *Ctx) AllowedDomains() j.Set {
	out := j.Set{}
	if d := c.OrgDomain(); d != "" {
		out = j.SetOf(d)
	}
	return out.Union(c.DomainsArg)
}

// -- IAM -----------------------------------------------------------------------

type Pol struct {
	Scope  string
	Policy j.V // Nil si illisible
	Status string
}

func ancKey(a Anc) string {
	if a.Type == "folder" {
		return "crm.iam.folder:" + a.ID
	}
	return "crm.iam.org:" + a.ID
}

// Policies : [(portée, politique, statut)] : projet puis ancêtres.
func (c *Ctx) Policies() []Pol {
	return c.Cached("policies", func() any {
		out := []Pol{{"projet", c.Opt("crm.iam"), c.St("crm.iam")}}
		anc, _ := c.Ancestors()
		for _, a := range anc {
			k := ancKey(a)
			scope := "organisation " + a.ID
			if a.Type == "folder" {
				scope = "dossier " + a.ID
			}
			out = append(out, Pol{scope, c.Opt(k), c.St(k)})
		}
		return out
	}).([]Pol)
}

func (c *Ctx) InheritedComplete() bool {
	if _, ok := c.Ancestors(); !ok {
		return false
	}
	for _, p := range c.Policies()[1:] {
		if p.Status != "ok" {
			return false
		}
	}
	return true
}

func (c *Ctx) UnreadPolicyKeys() []string {
	anc, ok := c.Ancestors()
	if !ok {
		return []string{"crm.ancestry"}
	}
	var out []string
	for _, a := range anc {
		if k := ancKey(a); c.St(k) != "ok" {
			out = append(out, k)
		}
	}
	return out
}

// MissingFrom : Missing de la première clé (à utiliser avec panic()).
func (c *Ctx) MissingFrom(keys []string) Missing {
	k := keys[0]
	return Missing{k, c.St(k), c.Res(k).GD("error", "").Str()}
}

func (c *Ctx) UnreadScopes() []string {
	var out []string
	for _, p := range c.Policies()[1:] {
		if p.Status != "ok" {
			out = append(out, p.Scope)
		}
	}
	if _, ok := c.Ancestors(); !ok {
		out = append(out, "hiérarchie (getAncestry illisible)")
	}
	return out
}

// Binding : liaison ; Condition : titre de la condition, sinon son expression ; Expr : expression de la condition.
type Binding struct{ Role, Member, Scope, Condition, Expr string }

// Bindings : liaisons (projet + ancêtres lisibles) ; panique Missing si la politique du projet est illisible.
func (c *Ctx) Bindings(inherited bool) []Binding {
	c.Get("crm.iam")
	var out []Binding
	for _, p := range c.Policies() {
		if p.Policy.Nil() || (p.Scope != "projet" && !inherited) {
			continue
		}
		for _, b := range p.Policy.G("bindings").L() {
			if ConditionExpired(b.G("condition").G("expression"), c.Now) {
				continue // liaison expirée : plus aucun droit
			}
			cond := b.G("condition")
			cs := cond.G("title")
			condStr := ""
			if cs.Truthy() {
				condStr = cs.Str()
			} else {
				condStr = cond.GD("expression", "").Str()
			}
			for _, m := range b.G("members").L() {
				out = append(out, Binding{b.GD("role", "").Str(), m.Str(), p.Scope, condStr, cond.G("expression").Str()})
			}
		}
	}
	return out
}

func (c *Ctx) CustomRoles() map[string]j.V {
	return c.Cached("custom_roles", func() any {
		m := map[string]j.V{}
		for _, r := range c.Opt("iam.custom_roles").L() {
			m[r.Req("name").Str()] = r
		}
		return m
	}).(map[string]j.V)
}

// RolePerms : permissions d'un rôle ; ok=false si la définition n'a pas été lue.
func (c *Ctx) RolePerms(role string) (j.Set, bool) {
	if cr, ok := c.CustomRoles()[role]; ok {
		return j.SetOf(cr.G("includedPermissions").Strs()...), true
	}
	d, ok := c.OptOK("iam.role:" + role)
	if !ok || d.Nil() {
		return nil, false
	}
	return j.SetOf(d.G("includedPermissions").Strs()...), true
}

var saRe = regexp.MustCompile(`^service-(org-|folder-)?\d+@`)

// IsServiceAgent : agents de service gérés par Google.
func IsServiceAgent(member string) bool {
	m := member
	if i := strings.Index(m, ":"); i >= 0 {
		m = m[i+1:]
	}
	m = j.PyLower(m)
	dom := m
	if i := strings.LastIndex(m, "@"); i >= 0 {
		dom = m[i+1:]
	}
	switch dom {
	case "cloudservices.gserviceaccount.com", "system.gserviceaccount.com",
		"containerregistry.iam.gserviceaccount.com", "cloud-ml.google.com.iam.gserviceaccount.com":
		return true
	}
	return saRe.MatchString(m) || strings.HasPrefix(dom, "gcp-sa-")
}

type GroupMember struct{ Key, Type string }

// GroupMembers : membres directs d'un groupe ; ok=false si non lus.
func (c *Ctx) GroupMembers(group string) ([]GroupMember, bool) {
	d, ok := c.OptOK("cloudidentity.members:" + group)
	if !ok || d.Nil() {
		return nil, false
	}
	var out []GroupMember
	for _, m := range d.L() {
		out = append(out, GroupMember{m.P("preferredMemberKey").GD("id", "").Str(), m.GD("type", "USER").Str()})
	}
	return out, true
}

// HomeProject : projet d'origine d'un compte de service (id, ou « n°<number> ») ; ok=false si non déductible.
func HomeProject(member string) (string, bool) {
	m := member
	if i := strings.Index(m, ":"); i >= 0 {
		m = m[i+1:]
	}
	m = j.PyLower(m)
	local, dom, ok := strings.Cut(m, "@")
	if !ok {
		return "", false
	}
	if strings.HasSuffix(dom, ".iam.gserviceaccount.com") && !strings.HasPrefix(dom, "gcp-sa-") {
		return strings.TrimSuffix(dom, ".iam.gserviceaccount.com"), true
	}
	if dom == "appspot.gserviceaccount.com" {
		return local, true
	}
	if dom == "developer.gserviceaccount.com" || dom == "cloudbuild.gserviceaccount.com" {
		return "n°" + strings.SplitN(local, "-", 2)[0], true
	}
	return "", false
}

func (c *Ctx) HomeProject(member string) (string, bool) { return HomeProject(member) }

func (c *Ctx) IsForeignSA(member string) bool {
	if !strings.HasPrefix(member, "serviceAccount:") || IsServiceAgent(member) {
		return false
	}
	h, ok := HomeProject(member)
	return ok && h != c.P && h != "n°"+c.Number()
}

func (c *Ctx) MemberRoles(member string) []Binding {
	var out []Binding
	for _, b := range c.Bindings(true) {
		if b.Member == member {
			out = append(out, b)
		}
	}
	return out
}

// RoleKind : type d'un rôle quelconque : type d'administration (RoleTier) pour un rôle de base ou « *Admin », sinon
// élévation possible (permissions d'élévation connues), garde-fous de l'organisation (seule la modification des
// politiques d'organisation), lecture, ou autre rôle.
func (c *Ctx) RoleKind(role string) string {
	if IsPrimitive(role) || IsAdminRole(role) {
		return RoleTier(role)
	}
	perms, _ := c.RolePerms(role)
	guard, other := false, false
	for _, t := range privesc.Techniques(perms) {
		if privesc.Capability(t.Perm) == "garde-fous" {
			guard = true
		} else {
			other = true
		}
	}
	if other {
		return TierPrivesc
	}
	if guard {
		return TierGuard
	}
	if readRole.MatchString(role[strings.LastIndex(role, "/")+1:]) {
		return TierRead
	}
	return TierOther
}

// RoleKinds : types distincts d'un ensemble de rôles, du plus large au plus étroit, séparés par « , ».
func (c *Ctx) RoleKinds(roles []string) string {
	kinds := j.Set{}
	for _, r := range roles {
		kinds.Add(c.RoleKind(r))
	}
	var out []string
	for _, k := range KindOrder {
		if kinds.Has(k) {
			out = append(out, k)
		}
	}
	return strings.Join(out, ", ")
}

// GoogleOwnedSADomains : comptes de service détenus par Google, qui ne sont pas des ressources du projet : l'agent des
// API Google (<numéro>@cloudservices) et le compte Cloud Build hérité (<numéro>@cloudbuild). Ils ne s'usurpent pas
// (documentation Google) ; ils ne s'atteignent que par leur service (Deployment Manager, build : sareach.go).
var GoogleOwnedSADomains = []string{"cloudservices.gserviceaccount.com", "cloudbuild.gserviceaccount.com"}

// GoogleOwnedSA : compte de service détenu par Google (GoogleOwnedSADomains).
func GoogleOwnedSA(email string) bool {
	e := j.PyLower(email)
	return j.Contains(GoogleOwnedSADomains, e[strings.LastIndex(e, "@")+1:])
}

// ProjectSAs : comptes de service du projet que l'on peut usurper : liste lue, plus les comptes par défaut du projet
// présents dans les liaisons (Compute, App Engine), hors comptes détenus par Google (GoogleOwnedSA) ; ok=false si la
// liste des comptes de service est illisible.
func (c *Ctx) ProjectSAs() ([]string, bool) {
	if c.St("iam.service_accounts") != "ok" {
		return nil, false
	}
	out := j.Set{}
	for _, sa := range c.Opt("iam.service_accounts").L() {
		if e := sa.G("email"); e.Truthy() {
			out.Add(e.Str())
		}
	}
	for _, b := range c.Bindings(true) {
		if strings.HasPrefix(b.Member, "serviceAccount:") {
			if h, ok := HomeProject(b.Member); ok && (h == c.P || h == "n°"+c.Number()) {
				out.Add(b.Member[len("serviceAccount:"):])
			}
		}
	}
	res := []string{}
	for _, e := range out.Sorted() {
		if !GoogleOwnedSA(e) {
			res = append(res, e)
		}
	}
	return res, true
}

type privSAs struct {
	sas   []string
	known bool
}

// PrivilegedProjectSAs : comptes de service du projet dotés d'un privilège effectif (SAPrivilege : projet et ancêtres
// lisibles, droits hors projet lus par Cloud Asset, chaînes d'accès) ; known=false si la liste des comptes de service
// est illisible.
func (c *Ctx) PrivilegedProjectSAs() ([]string, bool) {
	v := c.Cached("privileged_project_sas", func() any {
		sas, ok := c.ProjectSAs()
		if !ok {
			return privSAs{nil, false}
		}
		out := []string{}
		for _, e := range sas {
			if _, priv := c.SAPrivilege(e); priv {
				out = append(out, e)
			}
		}
		return privSAs{out, true}
	}).(privSAs)
	return v.sas, v.known
}

// HighRolesOf : rôles de base ou d'administration de l'IAM détenus sans condition par un principal (projet et
// ancêtres lisibles), pour la colonne « rôles élevés » ; « — » s'il n'en a aucun.
func (c *Ctx) HighRolesOf(member string) string {
	roles := j.Set{}
	for _, b := range c.MemberRoles(member) {
		if b.Condition == "" && j.Contains(HighRoles, b.Role) {
			roles.Add(b.Role)
		}
	}
	if len(roles) == 0 {
		return "—"
	}
	return strings.Join(roles.Sorted(), ", ")
}

// SAPrivilege : privilège effectif d'un compte de service (texte) ; ok=false sinon : rôle de base ou d'administration,
// ou rôle comportant une permission d'élévation, dans le projet et ses ancêtres, puis droits hors du projet lus par
// Cloud Asset (« | »), sinon chaîne d'accès vers un compte privilégié (« via compte → privilège ») ; voir sareach.go.
// Une permission qui ne donne que les droits d'un compte de service du projet (jeton, clé, build) n'est pas un
// privilège propre : elle compte par la chaîne.
func (c *Ctx) SAPrivilege(email string) (string, bool) {
	p, ok := c.SAPrivilegeOf(email)
	return p.Text, ok
}

// -- politiques d'organisation ---------------------------------------------------

// Orgpol : (appliquée, lisible).
func (c *Ctx) Orgpol(constraint string) (bool, bool) {
	r := c.Res("orgpolicy:" + constraint)
	if r.G("status").Str() != "ok" {
		return false, false
	}
	d := r.G("data").Or(j.NewMap())
	if r.G("api").Str() == "v1" {
		if d.Has("booleanPolicy") {
			return d.G("booleanPolicy").G("enforced").Truthy(), true
		}
		if lp := d.G("listPolicy"); d.Has("listPolicy") && !lp.Nil() {
			if lp.G("allValues").Str() == "DENY" {
				return true, true
			}
			if lp.G("allowedValues").Truthy() || lp.G("deniedValues").Truthy() {
				return true, true
			}
			return false, true
		}
		return false, true
	}
	for _, rule := range d.G("spec").G("rules").L() {
		if rule.G("condition").Truthy() {
			continue
		}
		if rule.G("enforce").IsTrue() || rule.G("denyAll").IsTrue() {
			return true, true
		}
		vals := rule.G("values")
		if vals.G("allowedValues").Truthy() || vals.G("deniedValues").Truthy() {
			return true, true
		}
	}
	return false, true
}

// OrgpolValues : valeurs autorisées (et « !refusées ») ; ok=false si illisible.
func (c *Ctx) OrgpolValues(constraint string) ([]string, bool) {
	r := c.Res("orgpolicy:" + constraint)
	if r.G("status").Str() != "ok" {
		return nil, false
	}
	d := r.G("data").Or(j.NewMap())
	vals := []string{}
	if r.G("api").Str() == "v1" {
		lp := d.G("listPolicy")
		vals = append(vals, lp.GD("allowedValues", []any{}).Strs()...)
		for _, v := range lp.GD("deniedValues", []any{}).Strs() {
			vals = append(vals, "!"+v)
		}
		return vals, true
	}
	for _, rule := range d.G("spec").G("rules").L() {
		v := rule.G("values")
		vals = append(vals, v.GD("allowedValues", []any{}).Strs()...)
		for _, x := range v.GD("deniedValues", []any{}).Strs() {
			vals = append(vals, "!"+x)
		}
	}
	return vals, true
}

// -- Compute ---------------------------------------------------------------------

func IsGKENode(inst j.V) bool {
	if inst.G("labels").Has("goog-gke-node") {
		return true
	}
	for _, i := range inst.G("metadata").G("items").L() {
		if i.G("key").Str() == "cluster-name" {
			return true
		}
	}
	return false
}

// Instances : VM (hors nœuds GKE sauf includeGKE) ; panique Missing si non collectées.
func (c *Ctx) Instances(includeGKE bool) []j.V {
	var out []j.V
	for _, i := range c.Get("compute.instances").L() {
		if includeGKE || !IsGKENode(i) {
			out = append(out, i)
		}
	}
	return out
}

// MetaItems : {clé: valeur} des métadonnées d'une instance (ou commonInstanceMetadata d'un projet).
func MetaItems(obj j.V) *j.OMap {
	md := obj.G("metadata").Or(obj.G("commonInstanceMetadata")).Or(j.NewMap())
	out := j.NewMap()
	for _, i := range md.G("items").L() {
		out.Set(i.G("key").Str(), i.GD("value", "").X)
	}
	return out
}

// ProjectMeta : métadonnées du projet ; panique Missing si non collectées.
func (c *Ctx) ProjectMeta() *j.OMap {
	pr := c.Get("compute.project")
	out := j.NewMap()
	for _, i := range pr.G("commonInstanceMetadata").G("items").L() {
		out.Set(i.G("key").Str(), i.GD("value", "").X)
	}
	return out
}

// EffMetaBool : valeur effective d'une métadonnée booléenne : instance > projet > défaut.
func (c *Ctx) EffMetaBool(inst j.V, key string, def bool) (bool, string) {
	im := MetaItems(inst)
	if v, ok := im.Get(key); ok {
		if b, ok := ParseBool(v); ok {
			return b, "instance"
		}
	}
	pm := c.ProjectMeta()
	if v, ok := pm.Get(key); ok {
		if b, ok := ParseBool(v); ok {
			return b, "projet"
		}
	}
	return def, "défaut"
}

// ParseBool : booléen de métadonnée lu comme l'agent invité Google (strconv.ParseBool) ; ok=false si invalide.
func ParseBool(x any) (bool, bool) {
	s := ""
	if !j.Of(x).Nil() {
		s = j.Py(x)
	}
	switch s {
	case "1", "t", "T", "TRUE", "true", "True":
		return true, true
	case "0", "f", "F", "FALSE", "false", "False":
		return false, true
	}
	return false, false
}

// ------------------------------------------------------------------ fonctions

func IsAdminRole(role string) bool {
	r := role[strings.LastIndex(role, "/")+1:]
	return strings.HasSuffix(r, "Admin") || strings.HasSuffix(r, "admin") || r == "owner" || r == "editor"
}

type RM struct{ Role, Member string }

// PublicBindings : [(rôle, membre)] publics d'une politique IAM.
func PublicBindings(policy j.V) []RM {
	var out []RM
	for _, b := range policy.G("bindings").L() {
		for _, m := range b.G("members").L() {
			if IsPublic(m.Str()) {
				out = append(out, RM{b.GD("role", "").Str(), m.Str()})
			}
		}
	}
	return out
}

// ProofFor : commande de preuve d'un contrôle, paramétrée.
func ProofFor(id string, c *Ctx) string {
	t := proofs.Proofs[id]
	org := c.SafeOrgID()
	if org == "" {
		org = "<ORG_ID>"
	}
	n := c.SafeNumber()
	if n == "" {
		n = "<N>"
	}
	return strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(t, "{p}", c.P), "{org}", org), "{n}", n)
}

// ------------------------------------------------------------------ moteur

// Run : exécute les contrôles enregistrés (filtrés par only si non nil), dans l'ordre des métadonnées.
// Résultats et couverture sont des objets ordonnés identiques à ceux du moteur Python.
func Run(raw j.V, showSecrets bool, domains []string, only func(string) bool) (*Ctx, []*j.OMap, []*j.OMap) {
	return RunWith(raw, showSecrets, domains, j.V{}, j.V{}, only)
}

// RunWith : Run avec les déclarations identity_profiles (fonction des comptes de service) et l'environnement des
// projets (environments) de la fiche de mission.
func RunWith(raw j.V, showSecrets bool, domains []string, profiles, environments j.V, only func(string) bool) (*Ctx,
	[]*j.OMap, []*j.OMap) {
	c := NewCtx(raw, showSecrets, domains, profiles, environments)
	var results, coverage []*j.OMap
	req := ProjectRequirements(c)
	for _, m := range Meta {
		fn, ok := registry[m.ID]
		if !ok || (only != nil && !only(m.ID)) {
			continue
		}
		base := func() *j.OMap {
			return j.M("id", m.ID, "section", m.Section, "title", m.Title, "severity", m.Severity,
				"refs", append([]string{}, m.Refs...))
		}
		v, miss, bug := runOne(fn, c)
		switch {
		case bug != "":
			coverage = append(coverage, base().Update(j.M("key", "-", "status", "bug", "error", bug)))
			continue
		case miss != nil:
			if miss.Status == "api_off" {
				api := c.Res(miss.Key).GD("api", "").Str()
				v = NA(fmt.Sprintf("API %s non activée dans le projet : aucune ressource de ce type", api), nil)
			} else {
				coverage = append(coverage, base().Update(j.M("key", miss.Key, "status", QuotaStatus(c.Res(miss.Key), miss.Status),
					"error", miss.Error)))
				continue
			}
		}
		if v == nil {
			continue
		}
		ev := v.Evidence
		if ev == nil {
			ev = []any{}
		}
		notes := v.Notes
		if notes == nil {
			notes = []string{}
		}
		r := base().Update(j.M("status", v.Status, "observed", v.Observed, "evidence", ev,
			"notes", notes, "rationale", m.Rationale, "remediation", m.Remediation, "proof", ProofFor(m.ID, c)))
		if len(v.Details) > 0 {
			r.Set("details", v.Details)
		}
		if v.Status == "FAIL" && v.Counted != nil {
			r.Set("counted", v.Counted)
		}
		if v.Status == "FAIL" {
			if cv := cvss.Assess(m.ID, r, req, nil); cv != nil {
				r.Set("cvss", cv)
			}
		}
		results = append(results, r)
	}
	return c, results, coverage
}

// ProjectRequirements : exigences de sécurité CVSS du projet d'après ses labels, son ID et son nom (hors production :
// CR:L/IR:L/AR:L), nil sinon.
func ProjectRequirements(c *Ctx) *cvss.Req {
	return cvss.Requirements(cvss.DetectEnv(c.P, c.MetaV.G("project_name").Or("").Str(),
		c.Opt("crm.project").G("labels")))
}

func runOne(fn CheckFn, c *Ctx) (v *Verdict, miss *Missing, bug string) {
	defer func() {
		if r := recover(); r != nil {
			if m, ok := r.(Missing); ok {
				miss = &m
				return
			}
			buf := make([]byte, 4096)
			n := runtime.Stack(buf, false)
			bug = fmt.Sprintf("%v @ %s", r, firstFrame(string(buf[:n])))
		}
	}()
	return fn(c), nil, ""
}

func firstFrame(stack string) string {
	for _, l := range strings.Split(stack, "\n") {
		l = strings.TrimSpace(l)
		if strings.Contains(l, "/internal/checks/") && strings.Contains(l, ".go:") {
			if i := strings.LastIndex(l, "/internal/"); i >= 0 {
				l = l[i+1:]
			}
			if i := strings.Index(l, " +0x"); i >= 0 {
				l = l[:i]
			}
			return l
		}
	}
	return "?"
}
