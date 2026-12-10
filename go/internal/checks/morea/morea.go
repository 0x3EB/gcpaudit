// Package morea : contrôles complémentaires, première partie de gcpaudit/checks/more.py (jusqu'à NET-022) :
// gouvernance (GOV-009 à GOV-013), IAM (IAM-016 à IAM-019), composants réseau inutilisés et journalisation
// (NET-014 à NET-022), avec leurs aides (TEST_NAME, TEST_ENV, ENV_KEYS, NOT_RESOURCES, GENERIC_WORDS,
// need_readable, resources_with_labels, _activity, _nic_networks, _large_internal...).
package morea

import (
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"gcpaudit/internal/checks/common"
	"gcpaudit/internal/j"
	m "gcpaudit/internal/model"
)

func init() {
	m.Register("GOV-009", govContactsQuality)
	m.Register("GOV-010", govVPCSC)
	m.Register("GOV-011", govTestResources)
	m.Register("GOV-012", govLabels)
	m.Register("GOV-013", govGemini)
	m.Register("IAM-016", iamKeyUnused)
	m.Register("IAM-017", iamSAUnused)
	m.Register("IAM-018", iamDirectUsers)
	m.Register("IAM-019", iamDisabledSA)
	m.Register("NET-014", netAuto)
	m.Register("NET-015", netUnusedIP)
	m.Register("NET-016", netOrphanFW)
	m.Register("NET-017", netEmpty)
	m.Register("NET-018", netUnusedHybrid)
	m.Register("NET-019", netPGA)
	m.Register("NET-020", netInternalAny)
	m.Register("NET-021", netFWLogging)
	m.Register("NET-022", netNATLogging)
}

// ----------------------------------------------------------------- expressions régulières
//
// Équivalence avec le module re de Python 3.13 (motifs str) : \s et \d y sont Unicode (RE2 : ASCII) et
// re.I fait correspondre « i » à İ (U+0130) et ı (U+0131), ce que (?i) de RE2 ne fait pas (ſ et le signe
// kelvin sont communs aux deux) : les textes passent par pyFold avant comparaison. Les lookahead (absents de
// RE2) sont remplacés par un groupe consommant, équivalent pour une simple recherche booléenne.

// pyWS : caractères de \s (str.isspace()).
const pyWS = `\t\n\x0b\f\r\x1c-\x1f \x{85}\x{a0}\x{1680}\x{2000}-\x{200a}\x{2028}\x{2029}\x{202f}\x{205f}\x{3000}`

// testName : TEST_NAME (search).
var testName = regexp.MustCompile(`(?i)(?:^|[-_.` + pyWS + `/])(?:test|tests|testing|tmp|temp|poc|sandbox|debug|` +
	`todelete|to-delete|delete-?me|old|bak|backup-old|essai|recette|draft)(?:$|[-_.` + pyWS + `/` + m.PyDigit + `])`)

// testEnv : TEST_ENV (match ; le $ Python accepte aussi un \n final).
var testEnv = regexp.MustCompile(`(?i)^(?:test|tests|testing|dev|develop|development|qa|uat|staging|stage|sandbox|` +
	`poc|demo|tmp|temp|recette|preprod|pre-prod|integration|int)\n?$`)

var envKeys = []string{"env", "environment", "environnement", "stage", "tier", "lifecycle", "type", "usage"}

// notResources : NOT_RESOURCES (types Cloud Asset qui ne sont pas des ressources déployées).
var notResources = []string{"serviceusage.googleapis.com/Service", "cloudresourcemanager.googleapis.com/Project"}

// genericWords : GENERIC_WORDS.
var genericWords = []string{"secu", "security", "secops", "soc", "cert", "csirt", "cyber", "rssi", "ciso", "cloud", "gcp",
	"google", "admin", "it", "ops", "noc", "infra", "support", "alert", "alerts", "team", "group", "devops",
	"sre", "platform", "billing", "legal", "contact", "info", "dsi", "run", "exploit", "incident",
	"oncall", "astreinte", "notification", "notifications", "noreply", "securite", "equipe"}

// Heuristiques prénom.nom de _contact_nature (fullmatch, re.I).
var nominA = regexp.MustCompile(`^(?i:[a-z]+[._-][a-z]+(?:[` + m.PyDigit + `]+)?)$`)
var nominB = regexp.MustCompile(`^(?i:[a-z]\.?[a-z]{3,})$`)

// pyFold : rend la comparaison insensible à la casse de RE2 identique à re.I (İ, ı ≡ i).
func pyFold(s string) string {
	if !strings.ContainsAny(s, "İı") {
		return s
	}
	return strings.NewReplacer("İ", "i", "ı", "i").Replace(s)
}

func isEnvKey(k string) bool { return j.Contains(envKeys, j.PyLower(k)) }

// ----------------------------------------------------------------- aides (sémantique Python, communes à moreb)

// pstr : valeur sur laquelle Python appelle une méthode de str (split, rsplit, endswith...) ou que str.join
// reçoit : AttributeError / TypeError (remontée comme bug) si ce n'est pas une chaîne.
func pstr(v j.V) string {
	s, ok := v.X.(string)
	if !ok {
		panic(fmt.Sprintf("TypeError: str attendu, %s reçu", j.Repr(v.X)))
	}
	return s
}

// last : last(url) Python : (url or "").rstrip("/").rsplit("/", 1)[-1] (AttributeError sur une valeur vraie
// non chaîne).
func last(v j.V) string {
	if !v.Truthy() {
		return ""
	}
	return m.Last(pstr(v))
}

// head : (x or "")[:n] Python : chaîne découpée en caractères, liste découpée ; TypeError pour les autres types.
func head(v j.V, n int) any {
	if !v.Truthy() {
		return ""
	}
	if l, ok := v.X.([]any); ok {
		if len(l) > n {
			l = l[:n]
		}
		return l
	}
	return j.Head(pstr(v), n)
}

// iter : « for x in v » Python sur une valeur JSON : éléments d'une liste, clés d'un objet, caractères d'une
// chaîne ; TypeError (bug) pour None, un nombre ou un booléen.
func iter(v j.V) []j.V {
	switch x := v.X.(type) {
	case []any, []j.V, []string:
		return v.L()
	case *j.OMap:
		if x != nil {
			var out []j.V
			for _, k := range x.Keys() {
				out = append(out, j.Of(k))
			}
			return out
		}
	case string:
		var out []j.V
		for _, r := range x {
			out = append(out, j.Of(string(r)))
		}
		return out
	}
	panic(fmt.Sprintf("TypeError: %s object is not iterable", j.Repr(v.X)))
}

// iterOr : « for x in v or [] ».
func iterOr(v j.V) []j.V {
	if !v.Truthy() {
		return nil
	}
	return iter(v)
}

// pget : v.get(k, déf) Python : AttributeError (remontée comme bug) si v n'est pas un dict (ex. {"settings": null}
// avec x.get("settings", {}).get(...)).
func pget(v j.V, k string, def any) j.V {
	if !v.IsMap() {
		panic("AttributeError: object has no attribute 'get'")
	}
	return v.GD(k, def)
}

// hkey : clé de dict / set Python d'une valeur (une chaîne ne se confond ni avec None ni avec un nombre ; 1, 1.0
// et True sont une même clé) ; TypeError (bug) si la valeur n'est pas hachable (liste, objet).
func hkey(v j.V) string {
	switch {
	case v.IsStr():
		return v.Str()
	case v.IsList() || v.IsMap():
		panic(fmt.Sprintf("TypeError: unhashable type: %s", j.Repr(v.X)))
	case v.IsNum() || v.IsBool():
		return "\x00#" + j.PyFloat(v.Float())
	}
	return "\x00" + j.Repr(v.X)
}

// pyLen : len(x) Python (liste, objet, chaîne) ; TypeError (bug) pour None, un nombre ou un booléen.
func pyLen(v j.V) int {
	if v.IsList() || v.IsMap() || v.IsStr() {
		return v.Len()
	}
	switch v.X.(type) {
	case []j.V, []string:
		return v.Len()
	}
	panic(fmt.Sprintf("TypeError: object of type %s has no len()", j.Repr(v.X)))
}

// pyContains : « s in v » Python : sous-chaîne d'une chaîne, élément d'une liste, clé d'un objet ; TypeError
// (bug) pour None, un nombre ou un booléen.
func pyContains(v j.V, s string) bool {
	switch x := v.X.(type) {
	case string:
		return strings.Contains(x, s)
	case []any:
		for _, e := range x {
			if j.Eq(e, s) {
				return true
			}
		}
		return false
	case *j.OMap:
		if x != nil {
			return x.Has(s)
		}
	}
	panic(fmt.Sprintf("TypeError: argument of type %s is not iterable", j.Repr(v.X)))
}

// items : d.items() Python (AttributeError si d n'est pas un dict).
func items(v j.V) []j.KV {
	if !v.IsMap() {
		panic("AttributeError: object has no attribute 'items'")
	}
	return v.Items()
}

// joinStrs : sep.join(v or []) Python (TypeError sur un élément non chaîne).
func joinStrs(v j.V, sep string) string {
	var parts []string
	for _, x := range iterOr(v) {
		parts = append(parts, pstr(x))
	}
	return strings.Join(parts, sep)
}

// days : _days(c, ts) : âge en jours (c.age_days), -1 si l'horodatage est absent ou non reconnu.
func days(c *m.Ctx, ts any) int {
	if d, ok := c.AgeDays(ts); ok {
		return d
	}
	return -1
}

// needReadable : need_readable : pas de verdict sur une donnée d'appui illisible (Missing si une clé n'est ni
// lue ni « API non activée »).
func needReadable(c *m.Ctx, keys ...string) {
	for _, k := range keys {
		if st := c.St(k); st != "ok" && st != "api_off" {
			panic(c.MissingFrom([]string{k}))
		}
	}
}

// enabledServices : Ctx.enabled_services Python : ok=false (None) si la liste n'est pas lue ou nulle ;
// AttributeError / TypeError (bug) sur une entrée qui n'est pas un dict, un « config » non dict, un nom de
// repli non chaîne ou un nom non hachable (le socle est tolérant).
func enabledServices(c *m.Ctx) (j.Set, bool) {
	d := c.Opt("serviceusage.enabled")
	if d.Nil() {
		return nil, false
	}
	s := j.Set{}
	for _, x := range iter(d) {
		n := pget(orMap(pget(x, "config", nil)), "name", nil) // service sans configuration : son nom
		if !n.Truthy() {
			n = j.Of(last(x.G("name")))
		}
		s.Add(hkey(n))
	}
	return s, true
}

// tail : s.split("/")[-1] / s.rsplit("/", 1)[-1] (sans rstrip, contrairement à last).
func tail(s string) string { return s[strings.LastIndex(s, "/")+1:] }

// isStr : v == s (comparaison Python : une valeur non chaîne n'est jamais égale).
func isStr(v j.V, s string) bool { return v.IsStr() && v.Str() == s }

// orMap : « x or {} ».
func orMap(v j.V) j.V { return v.Or(j.NewMap()) }

// orLast : x.get(k) or last(x.get("name")) : la valeur brute si vraie, sinon le dernier segment du nom.
func orLast(x j.V, k string) any {
	if d := x.G(k); d.Truthy() {
		return d
	}
	return last(x.G("name"))
}

type resource struct {
	typ    j.V // assetType : typ.split("/") plante côté Python s'il est null
	name   j.V // displayName (valeur brute) ou dernier segment du nom
	labels j.V
}

// typTail : typ.split("/")[-1].
func (r resource) typTail() string { return tail(pstr(r.typ)) }

var labelSources = []struct{ typ, key string }{
	{"compute.googleapis.com/Instance", "compute.instances"}, {"compute.googleapis.com/Disk", "compute.disks"},
	{"storage.googleapis.com/Bucket", "storage.buckets"}, {"sqladmin.googleapis.com/Instance", "sql.instances"},
	{"container.googleapis.com/Cluster", "gke.clusters"}, {"cloudfunctions.googleapis.com/Function", "functions.list"},
	{"run.googleapis.com/Service", "run.services"}, {"pubsub.googleapis.com/Topic", "pubsub.topics"},
	{"compute.googleapis.com/Image", "compute.images"}, {"compute.googleapis.com/Snapshot", "compute.snapshots"},
	{"secretmanager.googleapis.com/Secret", "secretmanager.secrets"},
}

// resourcesWithLabels : resources_with_labels : [(type, nom, labels)] : Cloud Asset si disponible (hors API
// activées, projet et objets Kubernetes), sinon ressources collectées.
func resourcesWithLabels(c *m.Ctx) ([]resource, string) {
	var out []resource
	for _, r := range iterOr(c.Opt("asset.resources")) {
		at := pget(r, "assetType", nil).Or("")
		if (at.IsStr() && j.Contains(notResources, at.Str())) || pyContains(at, "k8s.io/") {
			continue // API activées, objets Kubernetes : pas des ressources déployées dans le projet
		}
		name := r.G("displayName")
		if !name.Truthy() {
			name = j.Of(last(r.G("name")))
		}
		hkey(r.GD("name", name.X)) // seen.add(key) : TypeError si la clé n'est pas hachable
		out = append(out, resource{r.GD("assetType", "?"), name, r.G("labels").Or(j.NewMap())})
	}
	if len(out) > 0 {
		return out, "Cloud Asset Inventory"
	}
	read := 0
	for _, s := range labelSources {
		d := c.Opt(s.key)
		if d.Nil() {
			continue
		}
		read++
		for _, x := range iter(d) {
			name := tail(pstr(pget(x, "name", "")))
			lab := x.G("labels")
			if !lab.Truthy() {
				lab = pget(orMap(x.G("settings")), "userLabels", nil)
			}
			lab = orMap(lab.Or(x.G("resourceLabels")))
			out = append(out, resource{j.Of(s.typ), j.Of(name), lab})
		}
	}
	if read == 0 {
		m.Raise("asset.resources", c.St("asset.resources"), c.Res("asset.resources").GD("error", "").Str())
	}
	return out, "ressources collectées (Cloud Asset indisponible)"
}

// ===================================================================== GOUVERNANCE

// isGeneric : _is_generic : adresse d'équipe / générique : un mot de la partie locale (re.split(r"[^a-z]+",
// local.lower())) est un mot générique, ou commence / finit par un mot générique d'au moins 4 lettres
// (cloudteam, itsupport, administrateur). Pas de recherche en sous-chaîne : « petit » (it), « bruno » (run)
// restent nominatifs.
func isGeneric(local string) bool {
	toks := strings.FieldsFunc(j.PyLower(local), func(r rune) bool { return r < 'a' || r > 'z' })
	for _, t := range toks {
		if j.Contains(genericWords, t) {
			return true
		}
		for _, w := range genericWords {
			if len(w) >= 4 && (strings.HasPrefix(t, w) || strings.HasSuffix(t, w)) {
				return true
			}
		}
	}
	return false
}

// contactNature : _contact_nature.
func contactNature(c *m.Ctx, email j.V) string {
	st := c.St("cloudidentity.lookup:" + email.Py())
	if st == "ok" {
		return "groupe Google"
	}
	local, _, _ := strings.Cut(pstr(email), "@")
	if isGeneric(local) {
		s := "alias / boîte générique (heuristique)"
		if st == "notfound" {
			s += " — pas un groupe Google"
		}
		return s
	}
	if nominA.MatchString(pyFold(local)) || nominB.MatchString(pyFold(local)) {
		return "nominatif (heuristique prénom.nom)"
	}
	return "indéterminé"
}

// GOV-009
func govContactsQuality(c *m.Ctx) *m.Verdict {
	data := c.Opt("contacts.computed")
	if data.Nil() {
		data = c.Get("contacts.project")
	}
	if !data.Truthy() {
		return m.NA("Aucun contact (voir GOV-001)", nil)
	}
	type row struct {
		contact j.V
		nature  string
	}
	var ev []any
	var rows []row
	perCat := map[string]j.Set{}
	for _, x := range iter(data) {
		em := pget(x, "email", "")
		var cats []string
		for _, cat := range iterOr(x.GD("notificationCategorySubscriptions", []any{})) {
			k := hkey(cat)
			if perCat[k] == nil {
				perCat[k] = j.Set{}
			}
			perCat[k].Add(hkey(em))
			cats = append(cats, pstr(cat)) // ", ".join(cats)
		}
		nat := contactNature(c, em)
		name, _, _ := strings.Cut(pstr(x.GD("name", "")), "/contacts")
		ev = append(ev, m.R("contact", em, "catégories", strings.Join(cats, ", "), "nature", nat, "défini sur", name))
		rows = append(rows, row{em, nat})
	}
	var issues []string
	sec := j.Set{}.Union(perCat["SECURITY"]).Union(perCat["ALL"])
	distinct := j.Set{}
	for _, r := range rows {
		distinct.Add(hkey(r.contact))
	}
	if len(distinct) == 1 {
		issues = append(issues, "contact unique")
	} else if len(sec) < 2 {
		issues = append(issues, fmt.Sprintf("%d contact pour la catégorie SECURITY", len(sec)))
	}
	nomin := 0
	for _, r := range rows {
		if strings.HasPrefix(r.nature, "nominatif") {
			nomin++
		}
	}
	if nomin > 0 && nomin == len(rows) {
		issues = append(issues, "uniquement des contacts nominatifs")
	} else if nomin > 0 {
		issues = append(issues, fmt.Sprintf("%d contact(s) nominatif(s)", nomin))
	}
	var notes []string
	known := false
	for _, r := range rows {
		if st := c.St("cloudidentity.lookup:" + r.contact.Py()); st == "ok" || st == "notfound" {
			known = true
			break
		}
	}
	if !known {
		notes = append(notes, "Nature des contacts déduite du format de l'adresse (Cloud Identity non lisible).")
	}
	if len(issues) > 0 {
		return m.Fail(strings.Join(issues, " ; "), ev, notes)
	}
	return m.Pass(fmt.Sprintf("%d contact(s), non nominatifs, ≥ 2 pour SECURITY", len(ev)), ev, notes)
}

// GOV-010
func govVPCSC(c *m.Ctx) *m.Verdict {
	// hiérarchie illisible : organisation inconnue (lue mais vide : NA « hors organisation » ci-dessous)
	if _, ok := c.Ancestors(); !ok && c.St("crm.ancestry") != "ok" {
		panic(c.MissingFrom([]string{"crm.ancestry"}))
	}
	if c.OrgID() == "" {
		return m.NA("Projet hors organisation : VPC-SC indisponible", nil)
	}
	pers := c.Get("acm.perimeters")
	if c.Number() == "" {
		panic(c.MissingFrom([]string{"crm.project"}))
	}
	me := "projects/" + c.Number()
	var ev []any
	pass := false
	for _, p := range iter(pers) {
		st, sp := orMap(pget(p, "status", nil)), orMap(p.G("spec"))
		enf := pyContains(pget(st, "resources", nil).Or([]any{}), me)
		dry := pyContains(pget(sp, "resources", nil).Or([]any{}), me)
		if enf || dry {
			bridge := isStr(p.G("perimeterType"), "PERIMETER_TYPE_BRIDGE")
			mode := "dry-run"
			switch {
			case bridge:
				mode = "pont (bridge)"
			case enf:
				mode = "appliqué"
			}
			from := sp
			if enf {
				from = st
			}
			nrs := pyLen(from.G("restrictedServices").Or([]any{}))
			if mode == "appliqué" && nrs > 0 {
				pass = true
			}
			ev = append(ev, m.R("périmètre", orLast(p, "title"), "mode", mode, "services restreints", nrs))
		}
	}
	if pass {
		return m.Pass("Projet dans un périmètre appliqué", ev, nil)
	}
	if len(ev) > 0 {
		return m.Fail("Projet uniquement dans un périmètre dry-run, pont ou sans service restreint", ev,
			[]string{"Un périmètre pont (bridge) ou sans service restreint ne protège pas contre l'exfiltration."})
	}
	return m.Fail(fmt.Sprintf("Projet hors de tout périmètre (%d périmètre(s) dans l'organisation)", pyLen(pers)), nil, nil)
}

// GOV-011
func govTestResources(c *m.Ctx) *m.Verdict {
	res, src := resourcesWithLabels(c)
	projLabels := orMap(pget(orMap(c.Opt("crm.project")), "labels", nil))
	// projet lui-même de test / hors production (label d'environnement ou nom) : ses ressources de test sont
	// attendues, et celles que Google nomme d'après le projet (<projet>_cloudbuild, <projet>.appspot.com...) en
	// héritent le nom
	env := ""
	for _, kv := range items(projLabels) {
		if v := kv.V.Py(); isEnvKey(kv.K) && testEnv.MatchString(pyFold(v)) {
			env = "label " + kv.K + "=" + v
			break
		}
	}
	// TEST_NAME.search(c.p) puis (paresseusement) sur c.meta["project_name"] : TypeError si non chaîne
	if env == "" && (testName.MatchString(pyFold(pstr(c.MetaV.GD("project", "")))) ||
		testName.MatchString(pyFold(pstr(c.MetaV.G("project_name").Or(""))))) {
		env = "nom du projet"
	}
	if env != "" {
		return m.NA("Projet de test / hors production ("+env+") : ressources de test attendues", nil)
	}
	var ev []any
	for _, r := range res {
		var why []string
		for _, kv := range items(r.labels) {
			k, v := kv.K, kv.V.Py()
			if (isEnvKey(k) && testEnv.MatchString(pyFold(v))) || testName.MatchString(pyFold("-"+k+"-")) ||
				testName.MatchString(pyFold("-"+v+"-")) {
				why = append(why, fmt.Sprintf("label %s=%s", k, v))
			}
		}
		if testName.MatchString(pyFold(pstr(r.name.Or("")))) {
			why = append(why, "nom")
		}
		if len(why) > 0 {
			ev = append(ev, m.R("type", r.typTail(), "ressource", r.name, "motif", strings.Join(why, ", ")))
		}
	}
	note := "Source : " + src
	for _, kv := range items(projLabels) {
		if isEnvKey(kv.K) {
			note += " ; label projet " + kv.K + "=" + kv.V.Py()
			break
		}
	}
	notes := []string{note}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d ressource(s) de test / temporaires", len(ev)), ev, notes)
	}
	return m.Pass(fmt.Sprintf("Aucune ressource de test sur %d", len(res)), nil, notes)
}

var labelable = []string{"Instance", "Disk", "Bucket", "Cluster", "Function", "Service", "Topic", "Dataset", "Secret"}

// GOV-012
func govLabels(c *m.Ctx) *m.Verdict {
	res, _ := resourcesWithLabels(c)
	var lab []resource
	for _, r := range res {
		if j.Contains(labelable, r.typTail()) {
			lab = append(lab, r)
		}
	}
	if len(lab) == 0 {
		return m.NA("Aucune ressource étiquetable", nil)
	}
	var none []j.V
	for _, r := range lab {
		if !r.labels.Truthy() {
			none = append(none, r.name)
		}
	}
	type count struct {
		k j.V
		n int
	}
	var keys []*count
	idx := map[string]*count{}
	for _, r := range lab {
		for _, k := range iter(r.labels) {
			h := hkey(k)
			if idx[h] == nil {
				idx[h] = &count{k: k}
				keys = append(keys, idx[h])
			}
			idx[h].n++
		}
	}
	// Counter.most_common(20) : tri stable par compte décroissant (ordre de première occurrence à égalité).
	sort.SliceStable(keys, func(a, b int) bool { return keys[a].n > keys[b].n })
	if len(keys) > 20 {
		keys = keys[:20]
	}
	var ev []any
	for _, k := range keys {
		ev = append(ev, m.R("label", k.k, "ressources", k.n))
	}
	var notes []string
	if len(none) > 0 {
		var shown []string
		for _, n := range none[:min(len(none), 30)] {
			shown = append(shown, pstr(n)) // ", ".join : TypeError sur un nom non chaîne
		}
		more := ""
		if len(none) > 30 {
			more = " …"
		}
		notes = []string{"Sans label : " + strings.Join(shown, ", ") + more}
	}
	return m.Info(fmt.Sprintf("%d/%d ressource(s) étiquetée(s)", len(lab)-len(none), len(lab)), ev, notes)
}

// GOV-013
func govGemini(c *m.Ctx) *m.Verdict {
	en, ok := enabledServices(c)
	if !ok {
		c.Get("serviceusage.enabled")
		iter(j.V{}) // données lues mais nulles : « for x in None »
	}
	on := en.Inter(j.SetOf("generativelanguage.googleapis.com", "cloudaicompanion.googleapis.com")).Sorted()
	if len(on) > 0 {
		return m.Fail("API activée(s) : "+strings.Join(on, ", "), nil, []string{"À valider selon l'usage métier."})
	}
	return m.Pass("API Gemini (generativelanguage / cloudaicompanion) non activées", nil, nil)
}

// ===================================================================== IAM

// activity : _activity : {identifiant (dernier segment du fullResourceName) : lastAuthenticatedTime}.
func activity(c *m.Ctx, kind string) map[string]j.V {
	k := "policyanalyzer." + kind
	if c.St(k) == "api_off" {
		m.Raise(k, "noapi", "Policy Analyzer non activé : activité des comptes / clés indisponible")
	}
	out := map[string]j.V{}
	for _, a := range iterOr(c.Get(k)) {
		act := pget(a, "activity", j.NewMap())
		sa := pget(act, "serviceAccountKey", nil)
		if !sa.Truthy() {
			sa = pget(act, "serviceAccount", nil)
		}
		fr := pget(orMap(sa), "fullResourceName", "")
		if !fr.IsStr() {
			panic("AttributeError: fullResourceName n'est pas une chaîne") // fr.rstrip(...)
		}
		out[j.Last(fr.Str())] = pget(act, "lastAuthenticatedTime", "")
	}
	return out
}

// lookup : d.get(clé) Python sur un dict à clés chaînes (seule une clé chaîne peut correspondre ; TypeError si la
// clé n'est pas hachable).
func lookup(d map[string]j.V, key j.V) j.V {
	if !key.IsStr() {
		hkey(key)
		return j.V{}
	}
	return d[key.Str()]
}

type saKey struct{ sa, k j.V }

// userKeys : _user_keys (checks/iam.py) : (SA, clés utilisateur, notes) ; Missing si aucune liste de clés
// n'est lisible.
func userKeys(c *m.Ctx) (j.V, []saKey, []string) {
	sas := c.Get("iam.service_accounts")
	var keys []saKey
	var unread []j.V
	for _, sa := range iter(sas) {
		email := sa.Req("email")
		r := c.Res("iam.sa_keys:" + email.Py())
		if r.G("status").Str() != "ok" {
			unread = append(unread, email)
			continue
		}
		for _, k := range iterOr(pget(orMap(r.G("data")), "keys", []any{})) {
			keys = append(keys, saKey{sa, k})
		}
	}
	if sas.Truthy() && len(unread) == sas.Len() {
		k := "iam.sa_keys:" + unread[0].Py()
		m.Raise(k, c.St(k), c.Res(k).GD("error", "").Str())
	}
	var notes []string
	if len(unread) > 0 {
		var shown []string
		for _, u := range unread[:min(len(unread), 10)] {
			shown = append(shown, pstr(u)) // ", ".join : TypeError sur None
		}
		notes = []string{fmt.Sprintf("Clés illisibles pour %d SA : %s", len(unread), strings.Join(shown, ", "))}
	}
	return sas, keys, notes
}

// IAM-016
func iamKeyUnused(c *m.Ctx) *m.Verdict {
	_, keys, notes := userKeys(c)
	var act []saKey
	for _, sk := range keys {
		if !pget(sk.k, "disabled", nil).Truthy() && !common.KeyExpired(c, sk.k) {
			act = append(act, sk)
		}
	}
	if len(act) == 0 {
		return m.NA("Aucune clé utilisateur active", nil)
	}
	la := activity(c, "serviceAccountKeyLastAuthentication")
	var ev []any
	recent := 0
	for _, sk := range act {
		kid := last(sk.k.G("name"))
		t := la[kid]
		created := sk.k.G("validAfterTime").Or("")
		if created.Truthy() {
			if d := days(c, created.X); 0 <= d && d < 90 && !t.Truthy() {
				recent++ // clé créée depuis moins de 90 jours : son inutilisation sur 90 jours n'est pas établie
				continue
			}
		}
		if !t.Truthy() || days(c, t.X) > 90 {
			auth := any("jamais (période d'observation)")
			if t.Truthy() {
				auth = head(t, 10) // seule une date est tronquée
			}
			email := sk.sa.Req("email")
			ev = append(ev, c.WithFunction(m.R("compte de service", email, "clé", j.Head(kid, 12),
				"créée", head(created, 10), "dernière auth.", auth), "compte de service", j.Py(email.X), ""))
		}
	}
	if recent > 0 {
		notes = append(notes, fmt.Sprintf("%d clé(s) créée(s) depuis moins de 90 jours sans authentification "+
			"enregistrée : non retenue(s)", recent))
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d/%d clé(s) inutilisée(s) depuis 90 j", len(ev), len(act)), ev, notes)
	}
	if recent == len(act) {
		return m.Pass(fmt.Sprintf("Les %d clé(s) actives ont moins de 90 jours", len(act)), nil, notes)
	}
	if recent > 0 {
		return m.Pass(fmt.Sprintf("Les %d clé(s) actives ont servi dans les 90 derniers jours ou ont moins de 90 jours",
			len(act)), nil, notes)
	}
	return m.Pass(fmt.Sprintf("Les %d clé(s) actives ont servi dans les 90 derniers jours", len(act)), nil, notes)
}

// rolesOf : sorted({b["role"] for b in c.member_roles(member)}).
func rolesOf(c *m.Ctx, member string) []string {
	s := j.Set{}
	for _, b := range c.MemberRoles(member) {
		s.Add(b.Role)
	}
	return s.Sorted()
}

// orDash : « x or "—" ».
func orDash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}

// saCreated : cache « sa_created » : {dernier segment du nom : createTime} des comptes de service vus par Cloud
// Asset (l'API IAM ne fournit pas la date de création).
func saCreated(c *m.Ctx) map[string]j.V {
	return c.Cached("sa_created", func() any {
		out := map[string]j.V{}
		for _, r := range iterOr(c.Opt("asset.resources")) {
			if isStr(pget(r, "assetType", nil), "iam.googleapis.com/ServiceAccount") {
				if ct := r.G("createTime"); ct.Truthy() {
					out[last(r.G("name"))] = ct
				}
			}
		}
		return out
	}).(map[string]j.V)
}

// IAM-017
func iamSAUnused(c *m.Ctx) *m.Verdict {
	var sas []j.V
	for _, s := range iterOr(c.Get("iam.service_accounts")) {
		if !pget(s, "disabled", nil).Truthy() {
			sas = append(sas, s)
		}
	}
	if len(sas) == 0 {
		return m.NA("Aucun compte de service actif", nil)
	}
	la := activity(c, "serviceAccountLastAuthentication")
	created := saCreated(c)
	var ev []any
	unknown := 0
	for _, s := range sas {
		email := s.Req("email")
		t := lookup(la, email)
		if !t.Truthy() {
			t = lookup(la, s.GD("uniqueId", ""))
		}
		ct := s.G("createTime")
		if !ct.Truthy() {
			ct = lookup(created, s.GD("uniqueId", ""))
		}
		if !ct.Truthy() {
			ct = lookup(created, s.Req("email"))
		}
		if ct.Truthy() {
			if d := days(c, ct.X); 0 <= d && d < 90 {
				continue // SA créé récemment
			}
		}
		if !t.Truthy() || days(c, t.X) > 90 {
			if !ct.Truthy() {
				unknown++
			}
			auth := any("aucune enregistrée")
			if t.Truthy() {
				auth = head(t, 10) // seule une date est tronquée
			}
			ev = append(ev, c.WithFunction(m.R("compte de service", email, "dernière auth.", auth,
				"rôles projet", orDash(strings.Join(rolesOf(c, "serviceAccount:"+email.Py()), ", "))),
				"compte de service", j.Py(email.X), ""))
		}
	}
	var notes []string
	if unknown > 0 {
		notes = []string{fmt.Sprintf("Date de création inconnue pour %d SA signalé(s) (l'API IAM ne la fournit pas ; "+
			"Cloud Asset illisible) : un SA créé depuis moins de 90 jours peut figurer ici.", unknown)}
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d/%d SA sans authentification depuis 90 j", len(ev), len(sas)), ev, notes)
	}
	return m.Pass(fmt.Sprintf("Les %d SA ont été utilisés dans les 90 derniers jours", len(sas)), nil, nil)
}

// IAM-018
func iamDirectUsers(c *m.Ctx) *m.Verdict {
	by := map[string]j.Set{}
	rows := 0
	for _, b := range c.Bindings(false) {
		if !strings.HasPrefix(b.Member, "user:") {
			continue
		}
		rows++
		if by[b.Member] == nil {
			by[b.Member] = j.Set{}
		}
		by[b.Member].Add(b.Role)
	}
	if rows == 0 {
		return m.Pass("Aucun rôle attribué directement à un utilisateur au niveau projet", nil, nil)
	}
	users := make([]string, 0, len(by))
	for u := range by {
		users = append(users, u)
	}
	sort.Strings(users)
	var ev []any
	for _, u := range users {
		ev = append(ev, m.R("utilisateur", u, "rôles", strings.Join(by[u].Sorted(), ", ")))
	}
	return m.Fail(fmt.Sprintf("%d utilisateur(s) avec %d attribution(s) directe(s)", len(by), rows), ev, nil)
}

// IAM-019
func iamDisabledSA(c *m.Ctx) *m.Verdict {
	var sas []j.V
	for _, s := range iterOr(c.Get("iam.service_accounts")) {
		if pget(s, "disabled", nil).Truthy() {
			sas = append(sas, s)
		}
	}
	if len(sas) == 0 {
		return m.NA("Aucun compte de service désactivé", nil)
	}
	var ev []any
	var unread []string
	for _, s := range sas {
		email := s.Req("email")
		roles := rolesOf(c, "serviceAccount:"+email.Py())
		kd := c.Opt("iam.sa_keys:" + email.Py())
		if kd.Nil() {
			unread = append(unread, "iam.sa_keys:"+email.Py())
		}
		keys := pget(orMap(kd), "keys", nil).Or([]any{})
		if len(roles) > 0 || keys.Truthy() {
			var nk any = "illisibles"
			if !kd.Nil() {
				nk = pyLen(keys)
			}
			ev = append(ev, m.R("compte de service", email, "rôles", orDash(strings.Join(roles, ", ")), "clés", nk))
		}
	}
	if len(ev) > 0 {
		var notes []string
		if len(unread) > 0 {
			notes = []string{fmt.Sprintf("Clés illisibles pour %d SA.", len(unread))}
		}
		return m.Fail(fmt.Sprintf("%d/%d SA désactivé(s) avec droits ou clés", len(ev), len(sas)), ev, notes)
	}
	if len(unread) > 0 {
		panic(c.MissingFrom(unread))
	}
	return m.Pass(fmt.Sprintf("%d SA désactivé(s) sans droits ni clés", len(sas)), nil, nil)
}

// ===================================================================== RÉSEAU : composants inutilisés

// nicNetworks : _nic_networks : noms des réseaux et sous-réseaux portant des VM, nœuds GKE ou IP privées Cloud SQL.
func nicNetworks(c *m.Ctx) (j.Set, j.Set) {
	nets, subs := j.Set{}, j.Set{}
	add := func(s j.Set, v j.V) {
		if v.Truthy() {
			s.Add(last(v))
		}
	}
	for _, i := range c.Opt("compute.instances").L() {
		for _, n := range i.G("networkInterfaces").L() {
			add(nets, n.G("network"))
			add(subs, n.G("subnetwork"))
		}
	}
	for _, cl := range c.Opt("gke.clusters").L() {
		if n := cl.G("network"); n.Truthy() {
			add(nets, j.Of("/"+cl.Req("network").Py()))
		}
		if s := cl.G("subnetwork"); s.Truthy() {
			add(subs, j.Of("/"+cl.Req("subnetwork").Py()))
		}
	}
	for _, i := range c.Opt("sql.instances").L() {
		add(nets, pget(orMap(pget(pget(i, "settings", j.NewMap()), "ipConfiguration", nil)), "privateNetwork", nil))
	}
	return nets, subs
}

// NET-014
func netAuto(c *m.Ctx) *m.Verdict {
	nets := c.Get("compute.networks")
	if !nets.Truthy() {
		return m.NA("Aucun réseau VPC", nil)
	}
	subs := c.Opt("compute.subnetworks").L()
	var ev []any
	total := 0
	for _, n := range nets.L() {
		if !n.G("autoCreateSubnetworks").Truthy() {
			continue
		}
		name := n.Req("name")
		var regions []string
		for _, s := range subs {
			if isStr(name, last(s.G("network"))) {
				regions = append(regions, last(s.G("region")))
			}
		}
		sort.Strings(regions)
		total += len(regions)
		ev = append(ev, m.R("réseau", name, "sous-réseaux auto", len(regions), "régions", strings.Join(regions, ", ")))
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d réseau(x) en mode auto, %d sous-réseau(x) par défaut", len(ev), total), ev, nil)
	}
	return m.Pass(fmt.Sprintf("%d réseau(x) en mode custom", nets.Len()), nil, nil)
}

// NET-015
func netUnusedIP(c *m.Ctx) *m.Verdict {
	ad := c.Get("compute.addresses")
	if !ad.Truthy() {
		return m.NA("Aucune adresse réservée", nil)
	}
	var ev []any
	for _, a := range ad.L() {
		if !isStr(a.G("status"), "RESERVED") {
			continue
		}
		region := last(a.G("region"))
		if region == "" {
			region = "global"
		}
		ev = append(ev, m.R("adresse", a.Req("name"), "IP", a.G("address"), "type", a.GD("addressType", "EXTERNAL"),
			"région", region, "créée", head(a.G("creationTimestamp"), 10)))
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d/%d adresse(s) réservée(s) non utilisée(s)", len(ev), ad.Len()), ev, nil)
	}
	return m.Pass(fmt.Sprintf("Les %d adresse(s) réservée(s) sont utilisées", ad.Len()), nil, nil)
}

// meets : a & b non vide.
func meets(a j.Set, b []string) bool {
	for _, x := range b {
		if a[x] {
			return true
		}
	}
	return false
}

// NET-016
func netOrphanFW(c *m.Ctx) *m.Verdict {
	fw := c.Get("compute.firewalls")
	if !fw.Truthy() {
		return m.NA("Aucune règle de pare-feu", nil)
	}
	insts := c.Get("compute.instances")
	needReadable(c, "compute.instance_templates", "gke.clusters")
	tags, sas, nets := j.Set{}, j.Set{}, j.Set{}
	netNone := false // un réseau d'interface None fait partie de l'ensemble Python
	addSAs := func(l j.V) {
		for _, s := range l.L() {
			if e := s.G("email"); e.IsStr() {
				sas.Add(e.Str())
			}
		}
	}
	for _, i := range insts.L() {
		tags.Add(pget(orMap(i.G("tags")), "items", []any{}).Strs()...)
		addSAs(i.G("serviceAccounts"))
		for _, n := range i.G("networkInterfaces").L() {
			if nw := n.G("network"); nw.Nil() {
				netNone = true
			} else if nw.IsStr() {
				nets.Add(nw.Str())
			}
		}
	}
	for _, t := range c.Opt("compute.instance_templates").L() {
		p := orMap(t.G("properties"))
		tags.Add(pget(orMap(pget(p, "tags", nil)), "items", []any{}).Strs()...)
		addSAs(pget(p, "serviceAccounts", []any{}))
	}
	gke := c.Opt("gke.clusters").Truthy()
	inNets := func(v j.V) bool {
		if v.Nil() {
			return netNone
		}
		return v.IsStr() && nets[v.Str()]
	}
	var ev []any
	for _, r := range fw.L() {
		why := ""
		if r.G("disabled").Truthy() {
			why = "règle désactivée"
		} else if tt := r.G("targetTags"); tt.Truthy() && !meets(tags, tt.Strs()) && !(gke && anyGKE(tt.Strs())) {
			why = "tags cibles sans instance : " + strings.Join(tt.Strs(), ", ")
		} else if ts := r.G("targetServiceAccounts"); ts.Truthy() && !meets(sas, ts.Strs()) {
			why = "SA cibles sans instance"
		} else if !inNets(r.G("network")) && !gke {
			why = "réseau sans instance"
		}
		if why != "" {
			ev = append(ev, m.R("règle", r.Req("name"), "réseau", last(r.G("network")), "motif", why))
		}
	}
	notes := []string{"Tags également recherchés dans les templates d'instance ; règles gke-* ignorées si des clusters existent."}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d/%d règle(s) orpheline(s) ou inactive(s)", len(ev), fw.Len()), ev, notes)
	}
	return m.Pass(fmt.Sprintf("Les %d règle(s) s'appliquent à des ressources existantes", fw.Len()), nil, notes)
}

func anyGKE(tags []string) bool {
	for _, t := range tags {
		if strings.HasPrefix(t, "gke-") {
			return true
		}
	}
	return false
}

// privateSubnets : sous-réseaux de purpose PRIVATE / PRIVATE_RFC_1918 (défaut PRIVATE).
func privateSubnets(c *m.Ctx) []j.V {
	var out []j.V
	for _, s := range c.Get("compute.subnetworks").L() {
		if p := s.GD("purpose", "PRIVATE"); isStr(p, "PRIVATE") || isStr(p, "PRIVATE_RFC_1918") {
			out = append(out, s)
		}
	}
	return out
}

// NET-017
func netEmpty(c *m.Ctx) *m.Verdict {
	nets := c.Get("compute.networks")
	subs := privateSubnets(c)
	if !nets.Truthy() {
		return m.NA("Aucun réseau VPC", nil)
	}
	needReadable(c, "compute.instances", "gke.clusters", "sql.instances")
	usedN, usedS := nicNetworks(c)
	var ev []any
	emptyNets := j.Set{}
	nn, ns := 0, 0
	for _, n := range nets.L() {
		name := n.Req("name")
		if usedN.Has(hkey(name)) {
			continue
		}
		nn++
		ev = append(ev, m.R("type", "réseau", "nom", name, "détail", fmt.Sprintf("%d sous-réseau(x)",
			pyLen(n.GD("subnetworks", []any{}).Or([]any{}))), "peerings", pyLen(n.GD("peerings", []any{}).Or([]any{}))))
		emptyNets.Add(hkey(name))
	}
	for _, s := range subs {
		name := s.Req("name")
		if usedS.Has(hkey(name)) || emptyNets.Has(last(s.G("network"))) {
			continue
		}
		ns++
		ev = append(ev, m.R("type", "sous-réseau", "nom", name,
			"détail", last(s.G("region"))+" "+s.G("ipCidrRange").Py(), "peerings", ""))
	}
	notes := []string{"Usage évalué sur les VM, nœuds GKE et IP privées Cloud SQL : connecteurs VPC serverless, Private Service " +
		"Connect, Memorystore, Filestore et peerings ne sont pas inventoriés : à confirmer avant suppression."}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d réseau(x) et %d sous-réseau(x) sans ressource", nn, ns), ev, notes)
	}
	return m.Pass("Tous les réseaux et sous-réseaux portent des ressources", nil, notes)
}

// NET-018
func netUnusedHybrid(c *m.Ctx) *m.Verdict {
	routers := c.Get("compute.routers").L()
	needReadable(c, "compute.vpn_tunnels", "compute.vpn_gateways")
	tunnels := c.Opt("compute.vpn_tunnels").L()
	gws := c.Opt("compute.vpn_gateways").L()
	if len(routers) == 0 && len(tunnels) == 0 && len(gws) == 0 {
		return m.NA("Aucun routeur, tunnel ni passerelle VPN", nil)
	}
	var ev []any
	for _, r := range routers {
		if !r.G("nats").Truthy() && !r.G("bgpPeers").Truthy() && !r.G("interfaces").Truthy() {
			ev = append(ev, m.R("type", "Cloud Router", "nom", r.Req("name"), "région", last(r.G("region")),
				"motif", "ni NAT ni BGP"))
		}
	}
	for _, t := range tunnels {
		if !isStr(t.G("status"), "ESTABLISHED") {
			ev = append(ev, m.R("type", "tunnel VPN", "nom", t.Req("name"), "région", last(t.G("region")),
				"motif", j.PyStrip(fmt.Sprintf("état %s %s", t.G("status").Py(), t.GD("detailedStatus", "").Py()))))
		}
	}
	usedGW := j.Set{}
	for _, t := range tunnels {
		usedGW.Add(last(t.G("vpnGateway")))
	}
	for _, g := range gws {
		if name := g.Req("name"); !usedGW.Has(hkey(name)) {
			ev = append(ev, m.R("type", "passerelle HA VPN", "nom", name, "région", last(g.G("region")),
				"motif", "aucun tunnel"))
		}
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d composant(s) hybride(s) inutilisé(s) ou en échec", len(ev)), ev, nil)
	}
	return m.Pass(fmt.Sprintf("%d routeur(s), %d tunnel(s), %d passerelle(s) en usage", len(routers), len(tunnels), len(gws)), nil, nil)
}

// NET-019
func netPGA(c *m.Ctx) *m.Verdict {
	subs := privateSubnets(c)
	if len(subs) == 0 {
		return m.NA("Aucun sous-réseau", nil)
	}
	var ev []any
	for _, s := range subs {
		if !s.G("privateIpGoogleAccess").Truthy() {
			ev = append(ev, m.R("sous-réseau", s.Req("name"), "région", last(s.G("region"))))
		}
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d/%d sous-réseau(x) sans Private Google Access", len(ev), len(subs)), ev, nil)
	}
	return m.Pass(fmt.Sprintf("Private Google Access actif sur les %d sous-réseau(x)", len(subs)), nil, nil)
}

// asciiDigits : s.isdigit() and s.isascii() (au moins un caractère, tous dans 0-9).
func asciiDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// largeInternal : _large_internal : plage interne large : IPv4 privée (10/8, 172.16/12, 192.168/16, 100.64/10)
// en /16 ou plus large ; IPv6 privée (ULA fc00::/7, lien local fe80::/10) en /48 ou plus large (premier hextet
// lu exactement). Les plages publiques (dont 2000::/3) ne sont pas « internes ». Une valeur non chaîne lève
// TypeError côté Python (« in » sur un ensemble ou une valeur non itérable).
func largeInternal(v j.V) bool {
	cidr, ok := v.X.(string)
	if !ok {
		panic(fmt.Sprintf("TypeError: plage %s non chaîne", j.Repr(v.X)))
	}
	if common.Internet[cidr] || !strings.Contains(cidr, "/") {
		return false
	}
	addr, pfx, _ := strings.Cut(cidr, "/")
	if !asciiDigits(pfx) {
		return false
	}
	n, err := strconv.Atoi(pfx)
	if err != nil {
		n = math.MaxInt // entier Python non borné : plus étroit que toute borne
	}
	if strings.Contains(addr, ":") {
		h, _, _ := strings.Cut(addr, ":")
		if j.RuneLen(h) > 4 || strings.Trim(h, "0123456789abcdefABCDEF") != "" {
			return false
		}
		x := int64(0)
		if h != "" {
			x, _ = strconv.ParseInt(h, 16, 64)
		}
		return n <= 48 && (x&0xFE00 == 0xFC00 || x&0xFFC0 == 0xFE80)
	}
	o := strings.Split(addr, ".")
	if len(o) != 4 {
		return false
	}
	for _, x := range o {
		if !asciiDigits(x) || len(x) > 3 {
			return false
		}
	}
	a, _ := strconv.Atoi(o[0])
	b, _ := strconv.Atoi(o[1])
	private := a == 10 || (a == 172 && 16 <= b && b <= 31) || (a == 192 && b == 168) || (a == 100 && 64 <= b && b <= 127)
	return private && n <= 16
}

// NET-020
func netInternalAny(c *m.Ctx) *m.Verdict {
	fw := c.Get("compute.firewalls")
	var ev []any
	for _, r := range iter(fw) {
		if pget(r, "disabled", nil).Truthy() || !isStr(r.GD("direction", "INGRESS"), "INGRESS") || !r.G("allowed").Truthy() {
			continue
		}
		var src []string
		for _, x := range iterOr(r.GD("sourceRanges", []any{})) {
			if largeInternal(x) {
				src = append(src, x.Str())
			}
		}
		if len(src) > 0 && common.AllOpen(r) {
			ev = append(ev, m.R("règle", r.Req("name"), "réseau", last(r.G("network")), "sources", strings.Join(src, ", "),
				"cibles", orAll(joinStrs(r.GD("targetTags", []any{}), ", "))))
		}
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d règle(s) interne(s) tout trafic", len(ev)), ev, nil)
	}
	if fw.Truthy() {
		return m.Pass("Aucune règle interne « tout trafic » sur une plage ≥ /16", nil, nil)
	}
	return m.NA("Aucune règle", nil)
}

func orAll(s string) string {
	if s == "" {
		return "toutes"
	}
	return s
}

// pySet : clés de set(v or []) Python (TypeError si un élément n'est pas hachable).
func pySet(v j.V) []string {
	var out []string
	for _, x := range iterOr(v) {
		out = append(out, hkey(x))
	}
	return out
}

// internetAllow : partie allow de internet_allow (checks/compute.py) : règles d'entrée actives autorisant
// 0.0.0.0/0 ou ::/0. La partie deny, calculée aussi côté Python, n'est évaluée que pour ses exceptions.
func internetAllow(c *m.Ctx) []j.V {
	fw := iter(c.Get("compute.firewalls"))
	inet := func(r j.V) bool { return meets(common.Internet, pySet(r.GD("sourceRanges", []any{}))) }
	active := func(r j.V) bool {
		return isStr(pget(r, "direction", "INGRESS"), "INGRESS") && !r.G("disabled").Truthy()
	}
	var allow []j.V
	for _, r := range fw {
		if active(r) && r.G("allowed").Truthy() && inet(r) {
			allow = append(allow, r)
		}
	}
	for _, r := range fw {
		if active(r) && r.G("denied").Truthy() {
			inet(r)
		}
	}
	return allow
}

// NET-021
func netFWLogging(c *m.Ctx) *m.Verdict {
	allow := internetAllow(c)
	if len(allow) == 0 {
		return m.NA("Aucune règle allow depuis Internet", nil)
	}
	var ev []any
	for _, r := range allow {
		if !pget(orMap(r.G("logConfig")), "enable", nil).Truthy() {
			ev = append(ev, m.R("règle", r.Req("name"), "réseau", last(r.G("network"))))
		}
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d/%d règle(s) Internet sans journalisation", len(ev), len(allow)), ev, nil)
	}
	return m.Pass(fmt.Sprintf("Journalisation active sur les %d règle(s) Internet", len(allow)), nil, nil)
}

// NET-022
func netNATLogging(c *m.Ctx) *m.Verdict {
	type rn struct{ r, n j.V }
	var nats []rn
	for _, r := range c.Get("compute.routers").L() {
		for _, n := range r.G("nats").L() {
			nats = append(nats, rn{r, n})
		}
	}
	if len(nats) == 0 {
		return m.NA("Aucune passerelle Cloud NAT", nil)
	}
	var ev []any
	for _, x := range nats {
		if !pget(orMap(x.n.G("logConfig")), "enable", nil).Truthy() {
			ev = append(ev, m.R("NAT", x.n.G("name"), "routeur", x.r.Req("name"), "région", last(x.r.G("region"))))
		}
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d/%d NAT sans journalisation", len(ev), len(nats)), ev, nil)
	}
	return m.Pass(fmt.Sprintf("Journalisation active sur les %d NAT", len(nats)), nil, nil)
}
