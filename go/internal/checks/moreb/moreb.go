// Package moreb : contrôles complémentaires, seconde partie de gcpaudit/checks/more.py (à partir de CE-013) :
// Compute (protection, planification, MIG, images, OS en fin de vie, vulnérabilités VM Manager, correctifs,
// composants inutilisés), stockage, Cloud SQL, BigQuery, journalisation, GKE, serverless, Artifact Analysis,
// Workbench, clés d'API.
package moreb

import (
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strings"

	"gcpaudit/internal/checks/common"
	"gcpaudit/internal/j"
	"gcpaudit/internal/lifecycle"
	m "gcpaudit/internal/model"
)

func init() {
	m.Register("CE-013", ceDeleteProtect)
	m.Register("CE-014", ceMultiNIC)
	m.Register("CE-015", cePublicImages)
	m.Register("CE-016", ceScheduling)
	m.Register("CE-017", ceMIGs)
	m.Register("CE-018", ceImageOrigin)
	m.Register("CE-019", ceEOL)
	m.Register("CE-020", ceVulns)
	m.Register("CE-021", ceOSLogin2FA)
	m.Register("CE-022", cePatching)
	m.Register("CE-023", ceUnattached)
	m.Register("CE-024", ceStopped)
	m.Register("CE-025", ceSnapshots)
	m.Register("GCS-005", gcsUsageLogs)
	m.Register("GCS-006", gcsLifecycle)
	m.Register("GCS-007", gcsCMEK)
	m.Register("GCS-008", gcsSoftDelete)
	m.Register("SQL-009", sqlCMEK)
	m.Register("SQL-010", sqlDelProt)
	m.Register("SQL-011", sqlHA)
	m.Register("SQL-012", sqlPrivate)
	m.Register("SQL-013", sqlAuth)
	m.Register("BQ-003", bqTables)
	m.Register("LOG-008", logRetention)
	m.Register("LOG-009", logChannels)
	m.Register("GKE-015", gkePosture)
	m.Register("GKE-016", gkeGroups)
	m.Register("GKE-017", gkeVersions)
	m.Register("SRV-008", srvGen1)
	m.Register("SRV-009", srvAERuntime)
	m.Register("SRV-010", srvVPC)
	m.Register("AR-004", arVulns)
	m.Register("NB-003", nbHardening)
	m.Register("KEY-004", keyExists)
	m.Register("KEY-005", keyGemini)
}

// ----------------------------------------------------------------- aides (sémantique Python, communes à morea)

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

// orLast : x.get(k) or last(x.get("name")) : la valeur brute si vraie, sinon le dernier segment du nom.
func orLast(x j.V, k string) any {
	if d := x.G(k); d.Truthy() {
		return d
	}
	return last(x.G("name"))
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
		n := pget(pget(x, "config", j.NewMap()), "name", nil)
		if !n.Truthy() {
			n = j.Of(last(x.G("name")))
		}
		s.Add(hkey(n))
	}
	return s, true
}

// floorDiv : a // b Python (arrondi vers -inf).
func floorDiv(a, b int) int {
	q := a / b
	if (a%b != 0) && ((a < 0) != (b < 0)) {
		q--
	}
	return q
}

// pyInt : int(x) Python sur une valeur JSON (chaîne stricte, nombre tronqué ; TypeError sinon).
func pyInt(v j.V) int {
	switch x := v.X.(type) {
	case string:
		return j.AtoiStrict(x)
	case bool:
		if x {
			return 1
		}
		return 0
	}
	if v.IsNum() {
		return v.Int()
	}
	panic(fmt.Sprintf("TypeError: int() argument must be a string or a number, not %s", j.Repr(v.X)))
}

func numLike(v j.V) bool { return v.IsNum() || v.IsBool() }

// pyEq / pyLess : == et < Python entre nombres ou chaînes (TypeError pour les comparaisons d'ordre impossibles).
func pyEq(a, b j.V) bool {
	if numLike(a) && numLike(b) {
		return a.Float() == b.Float()
	}
	return j.Eq(a.X, b.X)
}

func pyLess(a, b j.V) bool {
	if numLike(a) && numLike(b) {
		return a.Float() < b.Float()
	}
	sa, oka := a.X.(string)
	sb, okb := b.X.(string)
	if oka && okb {
		return sa < sb
	}
	panic(fmt.Sprintf("TypeError: '<' not supported between %s and %s", j.Repr(a.X), j.Repr(b.X)))
}

// tupleLess : comparaison de tuples Python (premier élément différent).
func tupleLess(a, b []j.V) bool {
	for i := range a {
		if !pyEq(a[i], b[i]) {
			return pyLess(a[i], b[i])
		}
	}
	return false
}

// pyGE : x >= n (x nombre JSON ; TypeError sinon).
func pyGE(x j.V, n float64) bool {
	if !numLike(x) {
		panic(fmt.Sprintf("TypeError: '>=' not supported between %s and int", j.Repr(x.X)))
	}
	return x.Float() >= n
}

// sortedStrs : sorted(set de chaînes) (TypeError si une valeur n'est pas une chaîne).
func sortedStrs(vs []j.V) []string {
	s := j.Set{}
	for _, v := range vs {
		s.Add(pstr(v))
	}
	return s.Sorted()
}

// ===================================================================== COMPUTE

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

// isGKENode : Ctx.is_gke_node Python (le socle m.IsGKENode est tolérant : élément non dict, labels liste ou
// chaîne, metadata ou items non dict).
func isGKENode(inst j.V) bool {
	if pyContains(pget(inst, "labels", nil).Or(j.NewMap()), "goog-gke-node") {
		return true
	}
	for _, it := range iterOr(pget(inst.G("metadata").Or(j.NewMap()), "items", []any{})) {
		if pget(it, "key", nil).X == "cluster-name" {
			return true
		}
	}
	return false
}

// vms : _vms(c) = c.instances() : VM hors nœuds GKE (TypeError / AttributeError Python sur une donnée atypique).
func vms(c *m.Ctx) []j.V {
	var out []j.V
	for _, i := range iterOr(c.Get("compute.instances")) {
		if !isGKENode(i) {
			out = append(out, i)
		}
	}
	return out
}

// row : _row(i, **kw).
func row(i j.V, kw ...any) *j.OMap {
	return m.R(append([]any{"instance", i.Req("name"), "zone", last(i.G("zone"))}, kw...)...)
}

// CE-013
func ceDeleteProtect(c *m.Ctx) *m.Verdict {
	v := vms(c)
	if len(v) == 0 {
		return m.NA("Aucune VM (hors nœuds GKE)", nil)
	}
	var ev []any
	for _, i := range v {
		var ad []j.V
		for _, d := range i.G("disks").L() {
			if d.GD("autoDelete", true).Truthy() {
				ad = append(ad, d.G("deviceName"))
			}
		}
		if !i.G("deletionProtection").Truthy() || len(ad) > 0 {
			dp := "non"
			if i.G("deletionProtection").Truthy() {
				dp = "oui"
			}
			names := make([]string, len(ad))
			for k, x := range ad {
				names[k] = pstr(x.Or("?"))
			}
			joined := strings.Join(names, ", ")
			if joined == "" {
				joined = "—"
			}
			ev = append(ev, row(i, "deletionProtection", dp, "disques autoDelete", joined))
		}
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d/%d VM sans protection complète", len(ev), len(v)), ev,
			[]string{"À arbitrer pour les VM éphémères (MIG)."})
	}
	return m.Pass(fmt.Sprintf("Les %d VM sont protégées", len(v)), nil, nil)
}

// CE-014
func ceMultiNIC(c *m.Ctx) *m.Verdict {
	v := vms(c)
	if len(v) == 0 {
		return m.NA("Aucune VM (hors nœuds GKE)", nil)
	}
	var ev []any
	for _, i := range v {
		nics := i.G("networkInterfaces")
		if nics.Len() > 1 {
			var nets []string
			for _, n := range nics.L() {
				nets = append(nets, last(n.G("network")))
			}
			ev = append(ev, row(i, "interfaces", nics.Len(), "réseaux", strings.Join(nets, ", ")))
		}
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d/%d VM multi-interfaces", len(ev), len(v)), ev,
			[]string{"Légitime pour des appliances (pare-feu, NAT) : à valider."})
	}
	return m.Pass(fmt.Sprintf("Les %d VM ont une seule interface", len(v)), nil, nil)
}

// CE-015
func cePublicImages(c *m.Ctx) *m.Verdict {
	imgs := c.Get("compute.images")
	if !imgs.Truthy() {
		return m.NA("Aucune image personnalisée", nil)
	}
	il := imgs.L()
	var ev []any
	unread := 0
	for _, im := range il {
		name := im.Req("name")
		r := c.Res("compute.image_iam:" + name.Py())
		if r.G("status").X != "ok" {
			unread++
			continue
		}
		for _, b := range m.PublicBindings(r.G("data")) {
			ev = append(ev, m.R("image", name, "rôle", b.Role, "membre", b.Member))
		}
	}
	if unread == imgs.Len() {
		k := "compute.image_iam:" + il[0].Req("name").Py()
		m.Raise(k, c.St(k), c.Res(k).GD("error", "").Str())
	}
	var notes []string
	if unread > 0 {
		notes = []string{fmt.Sprintf("IAM illisible pour %d image(s)", unread)}
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d image(s) publique(s)", len(ev)), ev, notes)
	}
	return m.Pass(fmt.Sprintf("Aucune image publique sur %d", imgs.Len()), nil, notes)
}

// CE-016
func ceScheduling(c *m.Ctx) *m.Verdict {
	v := vms(c)
	if len(v) == 0 {
		return m.NA("Aucune VM (hors nœuds GKE)", nil)
	}
	var ev []any
	for _, i := range v {
		s := i.G("scheduling")
		var issues []string
		if s.G("automaticRestart").IsFalse() {
			issues = append(issues, "automaticRestart=false")
		}
		if s.G("onHostMaintenance").X == "TERMINATE" {
			issues = append(issues, "maintenance TERMINATE")
		}
		if s.G("preemptible").Truthy() || s.G("provisioningModel").X == "SPOT" {
			issues = append(issues, "préemptible / Spot")
		}
		if len(issues) > 0 {
			ev = append(ev, row(i, "planification", strings.Join(issues, ", ")))
		}
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d/%d VM concernée(s)", len(ev), len(v)), ev,
			[]string{"TERMINATE est imposé pour les GPU / certaines Confidential VM."})
	}
	return m.Pass(fmt.Sprintf("Planification standard sur les %d VM (valeurs par défaut incluses)", len(v)), nil, nil)
}

// CE-017
func ceMIGs(c *m.Ctx) *m.Verdict {
	var migs []j.V
	for _, x := range iterOr(c.Get("compute.migs")) {
		if !strings.HasPrefix(pget(x, "name", "").Py(), "gke-") {
			migs = append(migs, x)
		}
	}
	if len(migs) == 0 {
		return m.NA("Aucun groupe d'instances géré (hors GKE)", nil)
	}
	st := c.St("compute.backend_services")
	lbKnown := st == "ok" || st == "api_off"
	used := j.Set{}
	for _, bs := range iterOr(c.Opt("compute.backend_services")) {
		for _, b := range iterOr(pget(bs, "backends", []any{})) {
			used.Add(last(pget(b, "group", nil)))
		}
	}
	var ev []any
	for _, x := range migs {
		var issues []string
		if !x.G("autoHealingPolicies").Truthy() {
			issues = append(issues, "pas d'autohealing")
		}
		zones := pget(x.G("distributionPolicy").Or(j.NewMap()), "zones", nil).Or([]any{})
		if x.G("zone").Truthy() || pyLen(zones) < 2 {
			issues = append(issues, "mono-zone")
		}
		if lbKnown && !used.Has(last(x.G("instanceGroup"))) {
			issues = append(issues, "aucun load balancer")
		}
		if len(issues) > 0 {
			ev = append(ev, m.R("MIG", x.Req("name"), "emplacement", last(x.G("zone").Or(x.G("region"))),
				"problèmes", strings.Join(issues, ", ")))
		}
	}
	var notes []string
	if !lbKnown {
		notes = []string{"Rattachement à un load balancer non évalué (backend services illisibles)."}
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d/%d groupe(s) concerné(s)", len(ev), len(migs)), ev, notes)
	}
	if !lbKnown {
		panic(c.MissingFrom([]string{"compute.backend_services"}))
	}
	return m.Pass(fmt.Sprintf("Les %d groupe(s) sont résilients", len(migs)), nil, nil)
}

var googleImageProjects = j.SetOf(
	"debian-cloud", "ubuntu-os-cloud", "ubuntu-os-pro-cloud", "centos-cloud", "rhel-cloud", "rhel-sap-cloud",
	"rocky-linux-cloud", "suse-cloud", "suse-sap-cloud", "opensuse-cloud", "windows-cloud", "windows-sql-cloud",
	"cos-cloud", "fedora-coreos-cloud", "gke-node-images", "ubuntu-os-accelerator-images", "deeplearning-platform-release",
	"ml-images", "almalinux-cloud", "oracle-linux-cloud", "confidential-vm-images", "cloud-hpc-image-public",
	"serverless-vpc-access-images", "gce-uefi-images", "click-to-deploy-images", "freebsd-org-cloud-dev",
	"ubuntu-os-gke-cloud", "ubuntu-os-cloud-devel", "rhel-byos-cloud", "windows-byol-cloud",
)

type bootImg struct {
	inst j.V // clé Python : nom de l'instance (i.get("name"), valeur brute) ou last(users[])
	src  j.V
}

// bootImages : _boot_images(c) : {instance: sourceImage} : disque de démarrage (disks[].boot) de chaque VM ;
// repli, pour les VM sans disque de démarrage identifié, sur le premier disque attaché portant une image.
// Résultat trié par instance (sorted(imgs.items()) : TypeError si des noms de types incomparables coexistent).
func bootImages(c *m.Ctx) []bootImg {
	disks := iterOr(c.Opt("compute.disks"))
	byLink := map[string]j.V{}
	for _, d := range disks {
		if pget(d, "selfLink", nil).Truthy() && d.G("sourceImage").Truthy() {
			byLink[hkey(d.G("selfLink"))] = d.G("sourceImage")
		}
	}
	out := map[string]bootImg{} // dict Python : la clé d'origine est conservée, la valeur mise à jour
	set := func(k j.V, src j.V) {
		h := hkey(k)
		if b, ok := out[h]; ok {
			b.src = src
			out[h] = b
			return
		}
		out[h] = bootImg{k, src}
	}
	for _, i := range iterOr(c.Opt("compute.instances")) {
		for _, d := range iterOr(pget(i, "disks", []any{})) {
			if !pget(d, "boot", nil).Truthy() {
				continue
			}
			if src := byLink[hkey(d.G("source"))]; src.Truthy() {
				set(i.G("name"), src)
				break
			}
		}
	}
	for _, d := range disks {
		if !pget(d, "sourceImage", nil).Truthy() {
			continue
		}
		for _, u := range iterOr(d.GD("users", []any{})) {
			k, src := last(u), d.Req("sourceImage")
			if _, ok := out[k]; !ok { // out.setdefault(last(u), d["sourceImage"])
				out[k] = bootImg{j.Of(k), src}
			}
		}
	}
	res := make([]bootImg, 0, len(out))
	for _, b := range out {
		res = append(res, b)
	}
	sort.Slice(res, func(a, b int) bool { return pyLess(res[a].inst, res[b].inst) })
	return res
}

// CE-018
func ceImageOrigin(c *m.Ctx) *m.Verdict {
	c.Get("compute.disks")
	imgs := bootImages(c)
	if len(imgs) == 0 {
		return m.NA("Aucun disque de démarrage avec image source", nil)
	}
	var ev []any
	for _, b := range imgs {
		src := pstr(b.src)
		proj := "?"
		if strings.Contains(src, "/projects/") {
			proj, _, _ = strings.Cut(strings.Split(src, "/projects/")[1], "/")
		}
		if !googleImageProjects.Has(proj) && proj != c.P {
			ev = append(ev, m.R("instance", b.inst, "projet de l'image", proj, "image", last(b.src)))
		}
	}
	if len(ev) > 0 {
		return m.Info(fmt.Sprintf("%d/%d VM sur une image tierce", len(ev), len(imgs)), ev, nil)
	}
	return m.Info(fmt.Sprintf("Les %d VM démarrent sur des images Google ou du projet", len(imgs)), nil, nil)
}

// CE-019
func ceEOL(c *m.Ctx) *m.Verdict {
	c.Get("compute.disks")
	imgs := bootImages(c)
	if len(imgs) == 0 {
		return m.NA("Aucun disque de démarrage avec image source", nil)
	}
	now := lifecycle.Today(c.Now)
	var ev []any
	var known [][2]string
	for _, b := range imgs {
		name := last(b.src)
		label, d, ok := lifecycle.OSImageFor(name)
		if !ok {
			continue
		}
		known = append(known, [2]string{label, d})
		if d <= now {
			ev = append(ev, m.R("instance", b.inst, "image", name, "système", label, "fin de support", d))
		}
	}
	notes := append([]string{"Évalué sur le nom de l'image source du disque de démarrage (l'OS a pu être mis à niveau " +
		"depuis) ; voir CE-020 pour l'inventaire réel."}, lifecycle.SoonNote(c.Now, known)...)
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d/%d VM sur un OS en fin de vie", len(ev), len(imgs)), ev, notes)
	}
	return m.Pass(fmt.Sprintf("Aucune des %d VM sur une image en fin de vie connue", len(imgs)), nil, notes)
}

// instancesByID : instances_by_id(c) (toutes les VM, nœuds GKE compris).
func instancesByID(c *m.Ctx) map[string]j.V {
	out := map[string]j.V{}
	for _, i := range iterOr(c.Opt("compute.instances")) {
		out[pget(i, "id", nil).Py()] = i
	}
	return out
}

// instanceID : r.get("name", "").split("/instances/")[1].split("/")[0] si "/instances/" in r.get("name", "")
// (ok=false sinon).
func instanceID(r j.V) (string, bool) {
	name := pget(r, "name", "")
	if !pyContains(name, "/instances/") {
		return "", false
	}
	id, _, _ := strings.Cut(strings.Split(pstr(name), "/instances/")[1], "/")
	return id, true
}

// sevAliases : SEV_ALIASES : échelles propres aux distributions (RHEL / SUSE / Windows : Important, Moderate ;
// Ubuntu / Debian : negligible, unimportant) ramenées à l'échelle commune.
var sevAliases = map[string]string{"IMPORTANT": "HIGH", "MODERATE": "MEDIUM", "NEGLIGIBLE": "LOW", "UNIMPORTANT": "LOW"}

// pyFloat : float(x) Python sur un nombre JSON : OverflowError pour un entier hors de la plage des flottants
// (un littéral décimal ou à exposant trop grand donne ±inf, sans erreur).
func pyFloat(x j.V) float64 {
	f := x.Float()
	if n, ok := x.X.(json.Number); ok && math.IsInf(f, 0) && !strings.ContainsAny(string(n), ".eE") {
		panic("OverflowError: int too large to convert to float")
	}
	return f
}

// vulnSeverity : vuln_severity(d) : sévérité d'une vulnérabilité d'un rapport OS Config : celle de la
// distribution (str(...).upper(), alias ramenés à l'échelle commune), sinon le score CVSS v3 (nombre, booléen
// exclu).
func vulnSeverity(d j.V) string {
	sev := j.PyUpper(pget(d, "severity", nil).Or("").Py())
	if a, ok := sevAliases[sev]; ok {
		sev = a
	}
	switch sev {
	case "CRITICAL", "HIGH", "MEDIUM", "LOW":
		return sev
	}
	x := pget(d.G("cvssV3").Or(j.NewMap()), "baseScore", nil)
	score := 0.0
	if x.IsNum() {
		score = pyFloat(x)
	}
	switch {
	case score >= 9:
		return "CRITICAL"
	case score >= 7:
		return "HIGH"
	case score >= 4:
		return "MEDIUM"
	case score > 0:
		return "LOW"
	}
	if sev == "" {
		return "UNKNOWN"
	}
	return sev
}

// CE-020
func ceVulns(c *m.Ctx) *m.Verdict {
	if c.St("osconfig.vulns") == "api_off" {
		return m.Info("VM Manager (OS Config) non activé : vulnérabilités OS non évaluées (voir CE-022)", nil, nil)
	}
	reps := c.Get("osconfig.vulns")
	if !reps.Truthy() {
		return m.Info("Aucun rapport de vulnérabilité (agent OS Config absent ou inventaire désactivé, voir CE-022)", nil, nil)
	}
	byid := instancesByID(c)
	instOK := c.St("compute.instances") == "ok"
	type vrow struct {
		r          *j.OMap
		crit, high int
	}
	var rows []vrow
	for _, r := range iter(reps) {
		iid, ok := instanceID(r)
		if !ok {
			iid = "?"
		}
		inst, found := byid[iid]
		if !found {
			inst = j.Of(j.NewMap())
		}
		cnt := map[string]int{}
		var top [][]j.V
		for _, v := range iterOr(r.GD("vulnerabilities", []any{})) {
			d := pget(v, "details", nil).Or(j.NewMap())
			cnt[vulnSeverity(d)]++
			top = append(top, []j.V{pget(d.G("cvssV3").Or(j.NewMap()), "baseScore", 0).Or(0), d.GD("cve", "")})
		}
		sort.SliceStable(top, func(a, b int) bool { return tupleLess(top[b], top[a]) })
		var cves []string
		for k, t := range top {
			if k >= 5 {
				break
			}
			if t[1].Truthy() {
				if t[0].Truthy() {
					cves = append(cves, fmt.Sprintf("%s (%s)", t[1].Py(), t[0].Py()))
				} else {
					cves = append(cves, pstr(t[1])) // CVE sans score : identifiant seul (join : TypeError si non chaîne)
				}
			}
		}
		pub := false
		for _, n := range inst.G("networkInterfaces").L() {
			for _, ac := range n.G("accessConfigs").L() {
				if ac.G("natIP").Truthy() {
					pub = true
				}
			}
		}
		ip := "inconnue"
		if instOK {
			ip = "non"
			if pub {
				ip = "oui"
			}
		}
		rows = append(rows, vrow{m.R("instance", inst.GD("name", iid), "IP publique", ip,
			"critiques", cnt["CRITICAL"], "élevées", cnt["HIGH"], "moyennes", cnt["MEDIUM"], "faibles", cnt["LOW"],
			"principales CVE", strings.Join(cves, ", ")), cnt["CRITICAL"], cnt["HIGH"]})
	}
	sort.SliceStable(rows, func(a, b int) bool {
		if rows[a].crit != rows[b].crit {
			return rows[a].crit > rows[b].crit
		}
		return rows[a].high > rows[b].high
	})
	var ev []any
	nbad, scrit, shigh := 0, 0, 0
	for _, r := range rows {
		ev = append(ev, r.r)
		if r.crit != 0 || r.high != 0 {
			nbad++
		}
		scrit += r.crit
		shigh += r.high
	}
	var notes []string
	if len(byid) > pyLen(reps) {
		notes = append(notes, fmt.Sprintf("%d VM sans rapport (agent absent / OS non supporté)", len(byid)-pyLen(reps)))
	}
	if !instOK {
		notes = append(notes, "Liste des VM illisible : noms et exposition (IP publique) des VM inconnus.")
	}
	if fl := c.Res("osconfig.vulns").G("failed_locations"); fl.Truthy() {
		notes = append(notes, fmt.Sprintf("%d zone(s) non lue(s)", fl.Len()))
	}
	if nbad > 0 {
		return m.Fail(fmt.Sprintf("%d/%d VM avec CVE critiques/élevées (%d critiques, %d élevées)", nbad, len(ev), scrit, shigh),
			ev, notes)
	}
	return m.Pass(fmt.Sprintf("Aucune CVE critique/élevée sur %d VM analysée(s)", len(ev)), ev, notes)
}

// CE-021
func ceOSLogin2FA(c *m.Ctx) *m.Verdict {
	var v []j.V
	for _, i := range vms(c) {
		if !common.IsWindows(i) {
			v = append(v, i)
		}
	}
	if len(v) == 0 {
		return m.NA("Aucune VM Linux (hors nœuds GKE)", nil)
	}
	var ev []any
	for _, i := range v {
		on, src := c.EffMetaBool(i, "enable-oslogin-2fa", false)
		if !on {
			ev = append(ev, row(i, "enable-oslogin-2fa", fmt.Sprintf("non (%s)", src)))
		}
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d/%d VM sans 2FA OS Login", len(ev), len(v)), ev, nil)
	}
	return m.Pass(fmt.Sprintf("2FA OS Login actif sur les %d VM", len(v)), nil, nil)
}

// CE-022
func cePatching(c *m.Ctx) *m.Verdict {
	v := vms(c)
	if len(v) == 0 {
		return m.NA("Aucune VM (hors nœuds GKE)", nil)
	}
	if c.St("osconfig.patch_deployments") == "api_off" {
		return m.Fail("VM Manager (osconfig.googleapis.com) non activé", nil,
			[]string{"Un autre outil de gestion des correctifs peut être utilisé (à confirmer en entretien)."})
	}
	pd := c.Get("osconfig.patch_deployments").L()
	invOK := c.St("osconfig.inventories") == "ok"
	withAgent := j.Set{}
	for _, r := range iterOr(c.Opt("osconfig.inventories")) {
		if id, ok := instanceID(r); ok {
			withAgent.Add(id)
		}
	}
	byid := j.NewMap() // dict Python : position de la première clé, valeur de la dernière
	for _, i := range v {
		byid.Set(i.G("id").Py(), i.X)
	}
	var noAgent []j.V
	if invOK { // inventaires illisibles : présence de l'agent non évaluée
		for _, kv := range byid.Items() {
			if !withAgent.Has(kv.K) {
				noAgent = append(noAgent, kv.V.Req("name"))
			}
		}
	}
	var ev []any
	for _, p := range pd {
		ev = append(ev, m.R("déploiement", last(p.G("name")),
			"planification", p.G("recurringSchedule").GD("frequency", "ponctuel"),
			"dernière exécution", head(p.G("lastExecuteTime"), 10)))
	}
	var issues []string
	if len(pd) == 0 {
		issues = append(issues, "aucun déploiement de correctifs planifié")
	}
	if len(noAgent) > 0 {
		issues = append(issues, fmt.Sprintf("%d/%d VM sans inventaire OS Config", len(noAgent), len(v)))
	}
	var notes []string
	if len(noAgent) > 0 {
		var names []string
		for k, n := range noAgent {
			if k >= 30 {
				break
			}
			names = append(names, pstr(n))
		}
		notes = []string{"VM sans agent : " + strings.Join(names, ", ")}
	}
	if !invOK {
		notes = append(notes, "Inventaires OS Config illisibles : présence de l'agent non évaluée.")
	}
	if len(issues) > 0 {
		return m.Fail(strings.Join(issues, " ; "), ev, notes)
	}
	if !invOK {
		panic(c.MissingFrom([]string{"osconfig.inventories"}))
	}
	return m.Pass(fmt.Sprintf("%d déploiement(s) planifié(s), agent présent sur les %d VM", len(pd), len(v)), ev, nil)
}

// CE-023
func ceUnattached(c *m.Ctx) *m.Verdict {
	d := c.Get("compute.disks")
	if !d.Truthy() {
		return m.NA("Aucun disque", nil)
	}
	var ev []any
	for _, x := range iter(d) {
		if pget(x, "users", nil).Truthy() {
			continue
		}
		ev = append(ev, m.R("disque", x.Req("name"), "zone", last(x.G("zone").Or(x.G("region"))),
			"taille (Go)", x.G("sizeGb"), "dernier détachement", head(x.G("lastDetachTimestamp"), 10),
			"créé", head(x.G("creationTimestamp"), 10)))
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d/%d disque(s) non attaché(s)", len(ev), pyLen(d)), ev, nil)
	}
	return m.Pass(fmt.Sprintf("Les %d disque(s) sont attachés", pyLen(d)), nil, nil)
}

// CE-024
func ceStopped(c *m.Ctx) *m.Verdict {
	v := vms(c)
	if len(v) == 0 {
		return m.NA("Aucune VM (hors nœuds GKE)", nil)
	}
	var ev []any
	for _, i := range v {
		st := i.G("status").X
		if st != "TERMINATED" && st != "SUSPENDED" && st != "STOPPED" {
			continue
		}
		ts := i.G("lastStopTimestamp").Or(i.G("lastSuspendedTimestamp"))
		if !ts.Truthy() {
			ev = append(ev, row(i, "état", i.G("status"), "arrêtée depuis (j)", "inconnu"))
			continue
		}
		if age := days(c, ts.X); age > 90 {
			ev = append(ev, row(i, "état", i.G("status"), "arrêtée depuis (j)", age))
		}
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d/%d VM arrêtée(s) depuis plus de 90 jours", len(ev), len(v)), ev, nil)
	}
	return m.Pass("Aucune VM arrêtée depuis plus de 90 jours", nil, nil)
}

// CE-025
func ceSnapshots(c *m.Ctx) *m.Verdict {
	s := c.Get("compute.snapshots")
	if !s.Truthy() {
		return m.NA("Aucun instantané", nil)
	}
	var ev []any
	for _, x := range s.L() {
		if days(c, x.G("creationTimestamp").X) <= 90 {
			continue
		}
		auto := "non"
		if x.G("autoCreated").Truthy() {
			auto = "oui"
		}
		ev = append(ev, m.R("instantané", x.Req("name"), "disque source", last(x.G("sourceDisk")),
			"créé", head(x.G("creationTimestamp"), 10), "âge (j)", days(c, x.G("creationTimestamp").X), "auto", auto))
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d/%d instantané(s) de plus de 90 jours", len(ev), s.Len()), ev, nil)
	}
	return m.Pass(fmt.Sprintf("Les %d instantané(s) ont moins de 90 jours", s.Len()), nil, nil)
}

// ===================================================================== STOCKAGE

func bk(c *m.Ctx) []j.V { return c.Get("storage.buckets").L() }

// GCS-005
func gcsUsageLogs(c *m.Ctx) *m.Verdict {
	b := bk(c)
	if len(b) == 0 {
		return m.NA("Aucun bucket", nil)
	}
	var ev []any
	for _, x := range b {
		if !x.G("logging").G("logBucket").Truthy() {
			ev = append(ev, m.R("bucket", x.Req("name")))
		}
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d/%d bucket(s) sans journaux d'utilisation", len(ev), len(b)), ev,
			[]string{"Compensé si les journaux Data Access Cloud Storage sont actifs (LOG-001)."})
	}
	return m.Pass(fmt.Sprintf("Journaux d'utilisation sur les %d bucket(s)", len(b)), nil, nil)
}

// GCS-006
func gcsLifecycle(c *m.Ctx) *m.Verdict {
	b := bk(c)
	if len(b) == 0 {
		return m.NA("Aucun bucket", nil)
	}
	var ev []any
	for _, x := range b {
		if !x.G("lifecycle").G("rule").Truthy() {
			ev = append(ev, m.R("bucket sans règle", x.Req("name")))
		}
	}
	return m.Info(fmt.Sprintf("%d/%d bucket(s) avec règles de cycle de vie", len(b)-len(ev), len(b)), ev, nil)
}

// GCS-007
func gcsCMEK(c *m.Ctx) *m.Verdict {
	b := bk(c)
	if len(b) == 0 {
		return m.NA("Aucun bucket", nil)
	}
	var ev []any
	for _, x := range b {
		if !x.G("encryption").G("defaultKmsKeyName").Truthy() {
			ev = append(ev, m.R("bucket sans CMEK", x.Req("name")))
		}
	}
	return m.Info(fmt.Sprintf("%d/%d bucket(s) en CMEK", len(b)-len(ev), len(b)), ev, nil)
}

// GCS-008
func gcsSoftDelete(c *m.Ctx) *m.Verdict {
	b := bk(c)
	if len(b) == 0 {
		return m.NA("Aucun bucket", nil)
	}
	var ev []any
	for _, x := range b {
		sd := x.G("softDeletePolicy").Or(j.NewMap())
		def := 0
		if !sd.Truthy() {
			def = 604800
		}
		secs := pyInt(sd.GD("retentionDurationSeconds", def).Or(0))
		if secs < 7*86400 {
			lbl := "désactivé"
			if secs != 0 {
				lbl = fmt.Sprintf("%d j", floorDiv(secs, 86400))
			}
			ev = append(ev, m.R("bucket", x.Req("name"), "soft delete", lbl))
		}
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d/%d bucket(s) avec soft delete < 7 j", len(ev), len(b)), ev, nil)
	}
	return m.Pass(fmt.Sprintf("Soft delete ≥ 7 j sur les %d bucket(s) (défaut GCP : 7 j)", len(b)), nil, nil)
}

// ===================================================================== CLOUD SQL

func sqlInst(c *m.Ctx) []j.V { return c.Get("sql.instances").L() }

// sqlrow : _sqlrow(i, **kw).
func sqlrow(i j.V, kw ...any) *j.OMap {
	return m.R(append([]any{"instance", i.Req("name"), "moteur", i.GD("databaseVersion", "")}, kw...)...)
}

// SQL-009
func sqlCMEK(c *m.Ctx) *m.Verdict {
	ins := sqlInst(c)
	if len(ins) == 0 {
		return m.NA("Aucune instance Cloud SQL", nil)
	}
	var ev []any
	for _, i := range ins {
		if !i.G("diskEncryptionConfiguration").G("kmsKeyName").Truthy() {
			ev = append(ev, sqlrow(i))
		}
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d/%d instance(s) sans CMEK", len(ev), len(ins)), ev, nil)
	}
	return m.Pass(fmt.Sprintf("CMEK sur les %d instance(s)", len(ins)), nil, nil)
}

// SQL-010
func sqlDelProt(c *m.Ctx) *m.Verdict {
	ins := sqlInst(c)
	if len(ins) == 0 {
		return m.NA("Aucune instance Cloud SQL", nil)
	}
	var ev []any
	for _, i := range ins {
		if !i.G("settings").G("deletionProtectionEnabled").Truthy() {
			ev = append(ev, sqlrow(i))
		}
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d/%d instance(s) sans protection", len(ev), len(ins)), ev, nil)
	}
	return m.Pass(fmt.Sprintf("Protection active sur les %d instance(s)", len(ins)), nil, nil)
}

// SQL-011
func sqlHA(c *m.Ctx) *m.Verdict {
	var ins []j.V
	for _, i := range sqlInst(c) {
		if i.G("instanceType").X != "READ_REPLICA_INSTANCE" {
			ins = append(ins, i)
		}
	}
	if len(ins) == 0 {
		return m.NA("Aucune instance primaire Cloud SQL", nil)
	}
	var ev []any
	for _, i := range ins {
		if i.G("settings").GD("availabilityType", "ZONAL").X != "REGIONAL" {
			ev = append(ev, sqlrow(i))
		}
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d/%d instance(s) zonale(s)", len(ev), len(ins)), ev,
			[]string{"À arbitrer selon la criticité (coût)."})
	}
	return m.Pass(fmt.Sprintf("Les %d instance(s) sont régionales", len(ins)), nil, nil)
}

// SQL-012
func sqlPrivate(c *m.Ctx) *m.Verdict {
	ins := sqlInst(c)
	if len(ins) == 0 {
		return m.NA("Aucune instance Cloud SQL", nil)
	}
	var ev []any
	for _, i := range ins {
		if !i.P("settings", "ipConfiguration", "privateNetwork").Truthy() {
			ev = append(ev, sqlrow(i))
		}
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d/%d instance(s) sans IP privée", len(ev), len(ins)), ev, nil)
	}
	return m.Pass(fmt.Sprintf("IP privée sur les %d instance(s)", len(ins)), nil, nil)
}

// SQL-013
func sqlAuth(c *m.Ctx) *m.Verdict {
	var ins []j.V
	for _, i := range sqlInst(c) {
		if !strings.HasPrefix(pstr(i.GD("databaseVersion", "")), "SQLSERVER") {
			ins = append(ins, i)
		}
	}
	if len(ins) == 0 {
		return m.NA("Aucune instance MySQL / PostgreSQL", nil)
	}
	var ev []any
	for _, i := range ins {
		st := i.G("settings")
		pol := st.G("passwordValidationPolicy").G("enablePasswordPolicy").Truthy()
		iam := false
		for _, f := range st.G("databaseFlags").L() {
			n := f.G("name").X
			if (n == "cloudsql.iam_authentication" || n == "cloudsql_iam_authentication") &&
				j.PyLower(f.G("value").Py()) == "on" {
				iam = true
				break
			}
		}
		if !pol && !iam {
			ev = append(ev, sqlrow(i, "politique mdp", "non", "auth IAM", "non"))
		}
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d/%d instance(s) sans politique de mot de passe ni IAM", len(ev), len(ins)), ev, nil)
	}
	return m.Pass(fmt.Sprintf("Politique de mot de passe ou IAM sur les %d instance(s)", len(ins)), nil, nil)
}

// ===================================================================== BIGQUERY

// BQ-003
func bqTables(c *m.Ctx) *m.Verdict {
	if !c.Get("bigquery.datasets").Truthy() {
		return m.NA("Aucun dataset", nil)
	}
	scope := c.Get("bigquery.tables_scope").Or(j.NewMap())
	type tab struct {
		k string
		t j.V
	}
	var tabs []tab
	for _, kv := range c.Sub("bigquery.table") {
		if kv.V.G("status").X == "ok" {
			tabs = append(tabs, tab{kv.K, kv.V.G("data").Or(j.NewMap())})
		}
	}
	if len(tabs) == 0 {
		if !scope.G("tables").Truthy() {
			return m.NA("Aucune table", nil)
		}
		m.Raise("bigquery.table:*", "denied", "tables illisibles")
	}
	var ev []any
	for _, t := range tabs {
		if !t.t.G("encryptionConfiguration").G("kmsKeyName").Truthy() {
			ev = append(ev, m.R("table", t.k))
		}
	}
	var notes []string
	tables := scope.GD("tables", 0)
	if !numLike(tables) {
		panic(fmt.Sprintf("TypeError: '>' not supported between %s and int", j.Repr(tables.X)))
	}
	if tables.Float() > float64(len(tabs)) {
		notes = []string{fmt.Sprintf("%s table(s) lue(s) sur %s", scope.G("read").Py(), scope.G("tables").Py())}
	}
	if len(ev) > 0 {
		obs := fmt.Sprintf("%d/%d table(s) sans CMEK", len(ev), len(tabs))
		if len(ev) > 500 {
			ev = ev[:500]
		}
		return m.Fail(obs, ev, notes)
	}
	return m.Pass(fmt.Sprintf("CMEK sur les %d table(s) lues", len(tabs)), nil, notes)
}

// ===================================================================== LOGGING

// LOG-008
func logRetention(c *m.Ctx) *m.Verdict {
	var d j.V
	found := false
	for _, b := range c.Get("logging.buckets").L() {
		if strings.HasSuffix(pstr(b.GD("name", "")), "/_Default") {
			d, found = b, true
			break
		}
	}
	if !found {
		return m.NA("Bucket _Default non trouvé", nil)
	}
	dd := d.GD("retentionDays", 30)
	var full []j.V
	for _, s := range iterOr(c.Opt("logging.sinks")) {
		n := pget(s, "name", nil).X
		if n != "_Required" && n != "_Default" && !s.G("filter").Truthy() && !s.G("disabled").Truthy() {
			full = append(full, s)
		}
	}
	if pyGE(dd, 90) {
		return m.Pass(fmt.Sprintf("_Default : %s j", dd.Py()), nil, nil)
	}
	if len(full) > 0 {
		return m.Pass(fmt.Sprintf("_Default : %s j, compensé par un export complet (%s)", dd.Py(), full[0].Req("name").Py()), nil, nil)
	}
	needReadable(c, "logging.sinks") // sinks illisibles : export complet inconnu, pas de verdict
	return m.Fail(fmt.Sprintf("_Default : %s j et aucun export complet au niveau projet", dd.Py()), nil,
		[]string{"Un sink agrégé au niveau organisation peut compenser (voir LOG-002)."})
}

// LOG-009
func logChannels(c *m.Ctx) *m.Verdict {
	al := c.Get("monitoring.alert_policies").L()
	if len(al) == 0 {
		return m.NA("Aucune politique d'alerte", nil)
	}
	var ev []any
	for _, a := range al {
		if a.G("notificationChannels").Truthy() {
			continue
		}
		act := "non"
		if a.GD("enabled", true).Truthy() {
			act = "oui"
		}
		ev = append(ev, m.R("politique", orLast(a, "displayName"), "active", act))
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d/%d politique(s) sans canal", len(ev), len(al)), ev, nil)
	}
	return m.Pass(fmt.Sprintf("Les %d politique(s) ont un canal", len(al)), nil, nil)
}

// ===================================================================== GKE

func clusters(c *m.Ctx) []j.V { return c.Get("gke.clusters").L() }

// GKE-015
func gkePosture(c *m.Ctx) *m.Verdict {
	cls := clusters(c)
	if len(cls) == 0 {
		return m.NA("Aucun cluster GKE", nil)
	}
	var ev []any
	for _, cl := range cls {
		sp := cl.G("securityPostureConfig").Or(j.NewMap())
		vm := sp.GD("vulnerabilityMode", "VULNERABILITY_DISABLED")
		if sp.G("mode").X == "DISABLED" || vm.X == "VULNERABILITY_DISABLED" || vm.X == "VULNERABILITY_MODE_UNSPECIFIED" {
			ev = append(ev, m.R("cluster", cl.Req("name"), "posture", sp.GD("mode", "défaut"), "vulnérabilités", vm))
		}
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d/%d cluster(s) sans analyse de vulnérabilités", len(ev), len(cls)), ev,
			[]string{"Valeur absente = défaut GKE (analyse des vulnérabilités désactivée en Standard)."})
	}
	return m.Pass(fmt.Sprintf("Posture et vulnérabilités analysées sur les %d cluster(s)", len(cls)), nil, nil)
}

// GKE-016
func gkeGroups(c *m.Ctx) *m.Verdict {
	cls := clusters(c)
	if len(cls) == 0 {
		return m.NA("Aucun cluster GKE", nil)
	}
	var ev []any
	for _, cl := range cls {
		if !cl.G("authenticatorGroupsConfig").G("enabled").Truthy() {
			ev = append(ev, m.R("cluster", cl.Req("name")))
		}
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d/%d cluster(s) sans Google Groups for RBAC", len(ev), len(cls)), ev, nil)
	}
	return m.Pass(fmt.Sprintf("Google Groups for RBAC sur les %d cluster(s)", len(cls)), nil, nil)
}

// GKE-017
func gkeVersions(c *m.Ctx) *m.Verdict {
	cls := clusters(c)
	if len(cls) == 0 {
		return m.NA("Aucun cluster GKE", nil)
	}
	var mv []j.V
	for _, cl := range cls {
		mv = append(mv, cl.GD("currentMasterVersion", "?"))
	}
	obs := strings.Join(sortedStrs(mv), ", ")
	var ev []any
	for _, cl := range cls {
		var nv []j.V
		for _, p := range cl.G("nodePools").L() {
			nv = append(nv, p.GD("version", "?"))
		}
		ev = append(ev, m.R("cluster", cl.Req("name"), "plan de contrôle", cl.G("currentMasterVersion"),
			"nœuds", strings.Join(sortedStrs(nv), ", "), "canal", cl.G("releaseChannel").GD("channel", "aucun")))
	}
	return m.Info(obs, ev, nil)
}

// ===================================================================== SERVERLESS

// SRV-008
func srvGen1(c *m.Ctx) *m.Verdict {
	fns := c.Get("functions.list").L()
	if len(fns) == 0 {
		return m.NA("Aucune fonction", nil)
	}
	var ev []any
	for _, f := range fns {
		if f.G("environment").X == "GEN_1" {
			ev = append(ev, m.R("fonction gen1", last(f.Req("name"))))
		}
	}
	return m.Info(fmt.Sprintf("%d/%d fonction(s) gen1", len(ev), len(fns)), ev, nil)
}

// SRV-009
func srvAERuntime(c *m.Ctx) *m.Verdict {
	// _ae(c) de checks/extra.py
	if c.St("appengine.app") == "notfound" || c.Get("appengine.app").Nil() {
		return m.NA("Aucune application App Engine", nil)
	}
	type ver struct {
		k string
		v j.V
	}
	subs := c.Sub("appengine.versions")
	var vs []ver
	for _, kv := range subs {
		if pget(kv.V, "status", nil).X != "ok" {
			continue
		}
		for _, v := range iterOr(kv.V.G("data")) {
			if pget(v, "servingStatus", nil).X == "SERVING" {
				vs = append(vs, ver{kv.K, v})
			}
		}
	}
	var unread []string
	for _, kv := range subs {
		if pget(kv.V, "status", nil).X != "ok" {
			unread = append(unread, "appengine.versions:"+kv.K)
		}
	}
	now := lifecycle.Today(c.Now)
	var ev []any
	var known [][2]string
	for _, x := range vs {
		rt := x.v.GD("runtime", "")
		hkey(rt) // APPENGINE_RUNTIMES.get(runtime) : TypeError si non hachable
		d, ok := lifecycle.AppEngineRuntimes[rt.Str()]
		if !ok || !rt.IsStr() {
			continue
		}
		known = append(known, [2]string{rt.Str(), d})
		if d <= now {
			ev = append(ev, m.R("service", x.k, "version", x.v.G("id"), "runtime", x.v.G("runtime"), "fin de support", d))
		}
	}
	notes := append([]string{"Calendrier des runtimes App Engine standard relevé le 2026-12-04."},
		lifecycle.SoonNote(c.Now, known)...)
	if len(unread) > 0 {
		notes = append(notes, fmt.Sprintf("Versions illisibles pour %d service(s).", len(unread)))
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d/%d version(s) sur un runtime déprécié", len(ev), len(vs)), ev, notes)
	}
	if len(unread) > 0 {
		panic(c.MissingFrom(unread))
	}
	if len(vs) == 0 {
		return m.NA("Aucune version en service", nil)
	}
	var rt []j.V
	for _, x := range vs {
		rt = append(rt, x.v.GD("runtime", "?"))
	}
	return m.Pass("Runtimes : "+strings.Join(sortedStrs(rt), ", "), nil, notes)
}

// SRV-010
func srvVPC(c *m.Ctx) *m.Verdict {
	fns := c.Get("functions.list").L()
	if len(fns) == 0 {
		return m.NA("Aucune fonction", nil)
	}
	var ev []any
	for _, f := range fns {
		if !f.G("serviceConfig").G("vpcConnector").Truthy() {
			ev = append(ev, m.R("fonction", last(f.Req("name"))))
		}
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d/%d fonction(s) hors VPC", len(ev), len(fns)), ev, nil)
	}
	return m.Pass(fmt.Sprintf("Les %d fonction(s) sont rattachées à un VPC", len(fns)), nil, nil)
}

// ===================================================================== ARTIFACT / VULNÉRABILITÉS IMAGES

// AR-004
func arVulns(c *m.Ctx) *m.Verdict {
	if c.St("containeranalysis.vulns") == "api_off" {
		return m.Info("Analyse de conteneurs non activée : vulnérabilités des images non évaluées (voir AR-002)", nil, nil)
	}
	occV := c.Get("containeranalysis.vulns")
	if !occV.Truthy() {
		en, ok := enabledServices(c)
		if ok && !en.Has("containerscanning.googleapis.com") {
			return m.Info("Analyse automatique des images (containerscanning) non activée : l'absence de vulnérabilité "+
				"remontée n'est pas significative (voir AR-002)", nil, nil)
		}
		var notes []string
		if !ok {
			notes = []string{"Activation de l'analyse automatique (containerscanning) non vérifiée."}
		}
		return m.Pass("Aucune vulnérabilité remontée par Artifact Analysis", nil, notes)
	}
	occ := iter(occV)
	var order []string
	by := map[string]map[string]int{}
	fix := map[string]int{}
	cves := map[string]j.Set{}
	for _, o := range occ {
		img, _, _ := strings.Cut(pstr(pget(o, "resourceUri", nil).Or("?")), "@")
		v := o.G("vulnerability").Or(j.NewMap())
		sev := j.PyUpper(pstr(pget(v, "effectiveSeverity", nil).Or(v.G("severity")).Or("UNKNOWN")))
		if _, ok := by[img]; !ok {
			by[img] = map[string]int{}
			order = append(order, img)
		}
		by[img][sev]++
		hi := sev == "CRITICAL" || sev == "HIGH"
		if v.G("fixAvailable").Truthy() && hi {
			fix[img]++
		}
		if hi {
			if cves[img] == nil {
				cves[img] = j.Set{}
			}
			var cv string
			if sd := v.G("shortDescription"); sd.Truthy() {
				cv = pstr(sd)
			} else {
				cv = last(o.G("noteName"))
			}
			cves[img].Add(cv)
		}
	}
	type arow struct {
		r          *j.OMap
		crit, high int
	}
	var rows []arow
	for _, img := range order {
		cnt := by[img]
		ex := cves[img].Sorted()
		if len(ex) > 5 {
			ex = ex[:5]
		}
		rows = append(rows, arow{m.R("image", img, "critiques", cnt["CRITICAL"], "élevées", cnt["HIGH"], "moyennes", cnt["MEDIUM"],
			"correctif dispo (crit./élevées)", fix[img], "exemples", strings.Join(ex, ", ")), cnt["CRITICAL"], cnt["HIGH"]})
	}
	sort.SliceStable(rows, func(a, b int) bool {
		if rows[a].crit != rows[b].crit {
			return rows[a].crit > rows[b].crit
		}
		return rows[a].high > rows[b].high
	})
	var ev []any
	nbad := 0
	for _, r := range rows {
		ev = append(ev, r.r)
		if r.crit != 0 || r.high != 0 {
			nbad++
		}
	}
	var notes []string
	if len(occ) >= 10000 {
		notes = []string{"Occurrences plafonnées à 10 000."}
	}
	shown := ev
	if len(shown) > 300 {
		shown = shown[:300]
	}
	if nbad > 0 {
		return m.Fail(fmt.Sprintf("%d/%d image(s) avec CVE critiques/élevées", nbad, len(ev)), shown, notes)
	}
	return m.Pass(fmt.Sprintf("%d image(s) sans CVE critique/élevée", len(ev)), shown, notes)
}

// ===================================================================== WORKBENCH

// NB-003
func nbHardening(c *m.Ctx) *m.Verdict {
	nb := c.Get("notebooks.instances").L()
	if len(nb) == 0 {
		return m.NA("Aucune instance Workbench", nil)
	}
	var ev []any
	for _, x := range nb {
		md := x.G("gceSetup").G("metadata").Or(j.NewMap())
		var issues []string
		if !md.G("notebook-upgrade-schedule").Truthy() {
			issues = append(issues, "pas de mise à jour auto")
		}
		if j.PyLower(md.GD("notebook-disable-downloads", "false").Py()) != "true" {
			issues = append(issues, "téléchargement autorisé")
		}
		if j.PyLower(md.GD("notebook-disable-terminal", "false").Py()) != "true" {
			issues = append(issues, "terminal autorisé")
		}
		if len(issues) > 0 {
			ev = append(ev, m.R("instance", last(x.Req("name")), "problèmes", strings.Join(issues, ", ")))
		}
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d/%d instance(s) à durcir", len(ev), len(nb)), ev, nil)
	}
	return m.Pass(fmt.Sprintf("Les %d instance(s) sont durcies", len(nb)), nil, nil)
}

// ===================================================================== CLÉS D'API

func liveKeys(c *m.Ctx) []j.V {
	var ks []j.V
	for _, k := range c.Get("apikeys.keys").L() {
		if !k.G("deleteTime").Truthy() {
			ks = append(ks, k)
		}
	}
	return ks
}

// KEY-004
func keyExists(c *m.Ctx) *m.Verdict {
	ks := liveKeys(c)
	if len(ks) == 0 {
		return m.Pass("Aucune clé d'API", nil, nil)
	}
	var ev []any
	for _, k := range ks {
		ev = append(ev, m.R("clé", orLast(k, "displayName"), "créée", head(k.G("createTime"), 10)))
	}
	return m.Fail(fmt.Sprintf("%d clé(s) d'API", len(ks)), ev, nil)
}

// KEY-005
func keyGemini(c *m.Ctx) *m.Verdict {
	ks := liveKeys(c)
	if len(ks) == 0 {
		return m.NA("Aucune clé d'API", nil)
	}
	en, known := enabledServices(c)
	gem := known && en.Has("generativelanguage.googleapis.com")
	var ev []any
	openKeys := 0
	for _, k := range ks {
		var tg []j.V
		for _, t := range k.G("restrictions").G("apiTargets").L() {
			tg = append(tg, t.G("service"))
		}
		if len(tg) == 0 {
			openKeys++
		}
		explicit := false
		for _, t := range tg {
			if t.X == "generativelanguage.googleapis.com" {
				explicit = true
				break
			}
		}
		if explicit || (len(tg) == 0 && gem) {
			motif := "aucune restriction d'API alors que Gemini est activée"
			if len(tg) > 0 {
				motif = "Gemini explicitement autorisée"
			}
			ev = append(ev, m.R("clé", orLast(k, "displayName"), "motif", motif))
		}
	}
	if len(ev) > 0 {
		var notes []string
		if !known && openKeys > 0 {
			notes = []string{fmt.Sprintf("%d clé(s) sans restriction d'API : état de l'API Gemini inconnu (liste des API "+
				"illisible).", openKeys)}
		}
		return m.Fail(fmt.Sprintf("%d/%d clé(s) utilisables pour Gemini", len(ev), len(ks)), ev, notes)
	}
	if !known && openKeys > 0 {
		c.Get("serviceusage.enabled") // clés sans restriction et API Gemini d'état inconnu : pas de verdict
	}
	suffix := " (API Gemini non activée)"
	if gem || !known {
		suffix = ""
	}
	return m.Pass(fmt.Sprintf("Aucune des %d clé(s) n'autorise Gemini", len(ks))+suffix, nil, nil)
}
