package moreb

// CVE retenues (CE-020, AR-004) : section « CVE retenues » de gcpaudit/checks/more.py.
//
// Une CVE est retenue si elle est critique ou élevée, et corrigeable (correctif disponible) ou exploitée activement
// (catalogue KEV de la CISA embarqué, internal/kev). Les autres sont comptées à part, hors constat. Le tableau de
// preuves a une ligne par ressource (VM, version d'image) ; la liste complète des CVE retenues est le détail du
// résultat (classeur annexe du rapport Word).

import (
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"gcpaudit/internal/j"
	"gcpaudit/internal/kev"
	m "gcpaudit/internal/model"
)

// sevFR : SEV_FR.
var sevFR = map[string]string{"CRITICAL": "critique", "HIGH": "élevée"}

// vectorFR : VECTOR_FR (vecteur d'accès CVSS v3).
var vectorFR = map[string]string{"ATTACK_VECTOR_NETWORK": "réseau", "ATTACK_VECTOR_ADJACENT": "adjacent",
	"ATTACK_VECTOR_LOCAL": "local", "ATTACK_VECTOR_PHYSICAL": "physique"}

// correctif disponible : rang FIX_RANK Python (True / None : inconnu / False)
const (
	fixNo      = 0
	fixUnknown = 1
	fixYes     = 2
)

const cveTop = 3 // CVE_TOP : CVE citées par ressource dans le tableau de preuves

// unfixedMsg : UNFIXED.format(n).
func unfixedMsg(n int) string {
	return fmt.Sprintf("%d CVE critique(s) ou élevée(s) sans correctif disponible, hors constat", n)
}

// kevNote : KEV_NOTE.
var kevNote = "CVE exploitées activement : catalogue KEV de la CISA du " + kev.Released + " (embarqué)."

// sOf : _s(x) : champ textuel de l'API ; tout autre type (absent, nombre, liste...) -> "".
func sOf(x j.V) string {
	if s, ok := x.X.(string); ok {
		return s
	}
	return ""
}

// dOf : _dict(x).
func dOf(x j.V) j.V {
	if x.IsMap() {
		return x
	}
	return j.Of(j.NewMap())
}

// lOf : _list(x).
func lOf(x j.V) []j.V {
	if x.IsList() {
		return x.L()
	}
	return nil
}

// scoreOf : _score(x) : score CVSS numérique (booléen exclu), sinon None (j.V{}).
func scoreOf(x j.V) j.V {
	if x.IsNum() {
		return x
	}
	return j.V{}
}

// isTrue : x is True.
func isTrue(x j.V) bool {
	b, ok := x.X.(bool)
	return ok && b
}

// cveX : CVE d'une ressource (cve_entry) : sévérité (CRITICAL / HIGH), score (nombre JSON, rendu par str() Python ;
// j.V{} si absent) et vecteur d'accès CVSS v3, exploitée activement, correctif disponible, paquets « installé →
// correctif ».
type cveX struct {
	id, sev, vector string
	score           j.V
	kev             bool
	fix             int
	pkgs            []string
}

func cveEntry(cid, sev string, score, vector j.V, kev bool, fix int, pkgs []string) *cveX {
	return &cveX{id: cid, sev: sev, score: scoreOf(score), vector: vectorFR[sOf(vector)], kev: kev, fix: fix,
		pkgs: pkgs}
}

// scoreF : x["score"] or 0.
func scoreF(x *cveX) float64 {
	if x.score.IsNum() {
		return x.score.Float()
	}
	return 0
}

// cveLess : cve_prio : exploitées activement, critiques, accessibles par le réseau, score décroissant, identifiant.
func cveLess(a, b *cveX) bool {
	if a.kev != b.kev {
		return a.kev
	}
	if ac, bc := a.sev == "CRITICAL", b.sev == "CRITICAL"; ac != bc {
		return ac
	}
	if an, bn := a.vector == "réseau", b.vector == "réseau"; an != bn {
		return an
	}
	if sa, sb := scoreF(a), scoreF(b); sa != sb {
		return sa > sb
	}
	return a.id < b.id
}

// mergeCVEs : merge_cves : CVE distinctes d'une ressource (une CVE citée plusieurs fois compte une fois : sévérité
// et score les plus hauts, correctif disponible si l'une des citations en a un, paquets réunis), triées par
// cve_prio.
func mergeCVEs(xs []*cveX) []*cveX {
	var out []*cveX
	by := map[string]*cveX{}
	for _, x := range xs {
		y, ok := by[x.id]
		if !ok {
			c := *x
			c.pkgs = append([]string{}, x.pkgs...)
			by[x.id] = &c
			out = append(out, &c)
			continue
		}
		if x.sev == "CRITICAL" {
			y.sev = "CRITICAL"
		}
		if x.score.IsNum() && (!y.score.IsNum() || x.score.Float() > y.score.Float()) {
			y.score = x.score
		}
		if y.vector == "" {
			y.vector = x.vector
		}
		y.kev = y.kev || x.kev
		if x.fix > y.fix {
			y.fix = x.fix
		}
		var add []string
		for _, p := range x.pkgs {
			if !slices.Contains(y.pkgs, p) {
				add = append(add, p)
			}
		}
		y.pkgs = append(y.pkgs, add...)
	}
	sort.SliceStable(out, func(a, b int) bool { return cveLess(out[a], out[b]) })
	return out
}

// cveLabel : cve_label : « CVE-… (score, vecteur, KEV) ».
func cveLabel(x *cveX) string {
	var parts []string
	if x.score.IsNum() {
		parts = append(parts, x.score.Py())
	}
	if x.vector != "" {
		parts = append(parts, x.vector)
	}
	if x.kev {
		parts = append(parts, "KEV")
	}
	if len(parts) > 0 {
		return x.id + " (" + strings.Join(parts, ", ") + ")"
	}
	return x.id
}

// cveCount : cve_counts : colonnes d'une ressource du tableau de preuves (CVE retenues triées par cve_prio).
type cveCount struct {
	crit, high, kev int
	top             string
}

func cveCounts(kept []*cveX) cveCount {
	var n cveCount
	var labels []string
	for i, x := range kept {
		switch x.sev {
		case "CRITICAL":
			n.crit++
		case "HIGH":
			n.high++
		}
		if x.kev {
			n.kev++
		}
		if i < cveTop {
			labels = append(labels, cveLabel(x))
		}
	}
	n.top = strings.Join(labels, " ; ")
	return n
}

func (n cveCount) kv() []any {
	return []any{"critiques", n.crit, "élevées", n.high, "exploitées (KEV)", n.kev, "principales CVE", n.top}
}

// cveDetail : cve_detail : colonnes d'une CVE retenue dans le détail.
func cveDetail(x *cveX) []any {
	cv, ex := "", "non"
	if x.score.IsNum() {
		cv = x.score.Py()
	}
	if x.kev {
		ex = "oui"
	}
	return []any{"CVE", x.id, "sévérité", sevFR[x.sev], "CVSS", cv, "vecteur d'attaque", x.vector,
		"exploitée (KEV)", ex, "paquet → correctif", strings.Join(x.pkgs, " ; ")}
}

// cveTail : cve_tail : éléments hors constat, ajoutés au constat (« … ; 3 CVE … sans correctif disponible, hors
// constat »).
func cveTail(extra []string) string {
	var b strings.Builder
	for _, x := range extra {
		b.WriteString(" ; " + x)
	}
	return b.String()
}

// cveRow : ligne du tableau de preuves (clés de la ressource puis cve_counts).
func cveRow(res []any, n cveCount) *j.OMap { return m.R(append(slices.Clone(res), n.kv()...)...) }

// cveDetailRow : ligne du détail (clés de la ressource puis cve_detail).
func cveDetailRow(res []any, x *cveX) *j.OMap {
	return m.R(append(slices.Clone(res), cveDetail(x)...)...)
}

// sortCVERows : tri stable par CVE exploitées, critiques puis élevées décroissantes.
func sortCVERows[T any](rows []T, n func(T) cveCount) {
	sort.SliceStable(rows, func(a, b int) bool {
		x, y := n(rows[a]), n(rows[b])
		if x.kev != y.kev {
			return x.kev > y.kev
		}
		if x.crit != y.crit {
			return x.crit > y.crit
		}
		return x.high > y.high
	})
}

// ----------------------------------------------------------------- VM Manager

// vmStopped : VM_STOPPED.
var vmStopped = j.SetOf("STOPPING", "STOPPED", "SUSPENDING", "SUSPENDED", "TERMINATED")

const reportMaxAge = 30 // REPORT_MAX_AGE : jours : rapport plus ancien signalé (agent arrêté ?), sans être écarté

// osFix : os_fix(v, informed) : correctif d'une vulnérabilité d'un rapport OS Config -> (disponible, paquets).
func osFix(v j.V, informed bool) (int, []string) {
	var pkgs []string
	avail := false
	pkg := func(a, b string) string {
		if a == "" {
			a = "?"
		}
		if b == "" {
			b = "aucun correctif"
		}
		return a + " → " + b
	}
	for _, it := range lOf(v.G("items")) {
		it = dOf(it)
		a := strings.TrimPrefix(sOf(it.G("installedInventoryItemId")), "installedPackage-")
		b := strings.TrimPrefix(sOf(it.G("availableInventoryItemId")), "availablePackage-")
		avail = avail || b != ""
		if a != "" || b != "" {
			pkgs = append(pkgs, pkg(a, b))
		}
	}
	if len(pkgs) == 0 { // champs dépréciés : listes sans correspondance un à un
		var as, bs []string
		for _, x := range lOf(v.G("installedInventoryItemIds")) {
			if s := sOf(x); s != "" {
				as = append(as, strings.TrimPrefix(s, "installedPackage-"))
			}
		}
		for _, x := range lOf(v.G("availableInventoryItemIds")) {
			if s := sOf(x); s != "" {
				bs = append(bs, strings.TrimPrefix(s, "availablePackage-"))
			}
		}
		a, b := strings.Join(as, ", "), strings.Join(bs, ", ")
		avail = b != ""
		if a != "" || b != "" {
			pkgs = append(pkgs, pkg(a, b))
		}
	}
	switch {
	case avail:
		return fixYes, pkgs
	case informed:
		return fixNo, pkgs
	}
	return fixUnknown, pkgs
}

// publicIP : la VM a-t-elle une IP publique (any(ac.get("natIP") ...), court-circuité) ?
func publicIP(inst j.V) bool {
	for _, n := range iterOr(pget(inst, "networkInterfaces", []any{})) {
		for _, ac := range iterOr(pget(n, "accessConfigs", []any{})) {
			if pget(ac, "natIP", nil).Truthy() {
				return true
			}
		}
	}
	return false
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
	type vmFound struct {
		name j.V
		ip   string
		kept []*cveX
		n    cveCount
	}
	var found []vmFound
	var stopped []j.V
	var stale []string
	running, unfixed := 0, 0
	for _, r := range iter(reps) {
		iid, ok := instanceID(r)
		if !ok {
			iid = "?"
		}
		inst, has := byid[iid]
		if !has {
			inst = j.Of(j.NewMap())
		}
		name := inst.GD("name", iid)
		vulns := iterOr(r.GD("vulnerabilities", []any{}))
		// le rapport renseigne-t-il les paquets (et donc l'absence de correctif) ?
		informed := r.Has("highestUpgradableCveSeverity")
		for _, v := range vulns {
			if informed {
				break
			}
			informed = len(lOf(pget(v, "items", nil))) > 0 || len(lOf(pget(v, "installedInventoryItemIds", nil))) > 0 ||
				len(lOf(pget(v, "availableInventoryItemIds", nil))) > 0
		}
		var cs []*cveX
		for _, v := range vulns {
			d := pget(v, "details", nil).Or(j.NewMap())
			sev := vulnSeverity(d)
			if _, ok := sevFR[sev]; !ok {
				continue
			}
			fix, pkgs := osFix(v, informed)
			cid, cv := sOf(d.G("cve")), dOf(d.G("cvssV3"))
			cs = append(cs, cveEntry(cid, sev, cv.G("baseScore"), cv.G("attackVector"), kev.CVEs[cid], fix, pkgs))
		}
		cs = mergeCVEs(cs)
		var kept []*cveX
		for _, x := range cs {
			if x.fix != fixNo || x.kev {
				kept = append(kept, x)
			}
		}
		if st := inst.G("status"); st.IsStr() && vmStopped.Has(st.Str()) {
			if len(kept) > 0 {
				stopped = append(stopped, name)
			}
			continue
		}
		running++
		unfixed += len(cs) - len(kept)
		if age, ok := c.AgeDays(r.G("updateTime").X); ok && age > reportMaxAge {
			stale = append(stale, fmt.Sprintf("%s (%s)", name.Py(), j.Head(r.G("updateTime").Py(), 10)))
		}
		if len(kept) > 0 {
			pub := publicIP(inst)
			ip := "inconnue"
			if instOK {
				ip = "non"
				if pub {
					ip = "oui"
				}
			}
			found = append(found, vmFound{name, ip, kept, cveCounts(kept)})
		}
	}
	sortCVERows(found, func(f vmFound) cveCount { return f.n })
	var ev, details []any
	crit, high, kv := 0, 0, 0
	for _, f := range found {
		res := []any{"instance", f.name, "IP publique", f.ip}
		ev = append(ev, cveRow(res, f.n))
		crit, high, kv = crit+f.n.crit, high+f.n.high, kv+f.n.kev
		for _, x := range f.kept {
			details = append(details, cveDetailRow(res, x))
		}
	}
	var notes []string
	if len(byid) > pyLen(reps) {
		notes = append(notes, fmt.Sprintf("%d VM sans rapport (agent absent / OS non supporté)", len(byid)-pyLen(reps)))
	}
	if !instOK {
		notes = append(notes, "Liste des VM illisible : noms, état et exposition (IP publique) des VM inconnus.")
	}
	if fl := c.Res("osconfig.vulns").G("failed_locations"); fl.Truthy() {
		notes = append(notes, fmt.Sprintf("%d zone(s) non lue(s)", fl.Len()))
	}
	if len(stopped) > 0 {
		notes = append(notes, "VM arrêtée(s) présentant des CVE critiques ou élevées corrigeables, hors constat (à "+
			"corriger avant tout redémarrage) : "+j.PyJoin(", ", stopped))
	}
	if len(stale) > 0 {
		notes = append(notes, fmt.Sprintf("Rapport(s) de plus de %d jours (agent arrêté ou VM inchangée ?), CVE à "+
			"revérifier : %s", reportMaxAge, strings.Join(stale, ", ")))
	}
	notes = append(notes, kevNote)
	var extra []string
	if unfixed > 0 {
		extra = append(extra, unfixedMsg(unfixed))
	}
	if len(stopped) > 0 {
		extra = append(extra, fmt.Sprintf("%d VM arrêtée(s), hors constat", len(stopped)))
	}
	tail := cveTail(extra)
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d/%d VM avec CVE critiques ou élevées corrigeables : %d critique(s), %d élevée(s), "+
			"dont %d exploitée(s) activement", len(ev), running, crit, high, kv)+tail, ev, notes).WithDetails(details)
	}
	if running == 0 {
		return m.Info("Aucune VM en marche : vulnérabilités non évaluées"+tail, nil, notes)
	}
	return m.Pass(fmt.Sprintf("Aucune CVE critique ou élevée corrigeable sur %d VM en marche", running)+tail, nil, notes)
}

// ----------------------------------------------------------------- Artifact Analysis

// kernelPkg : KERNEL_PKG (fullmatch) : paquets du noyau Linux, sans objet dans une image de conteneur (le noyau est
// celui de l'hôte).
var kernelPkg = regexp.MustCompile(`^(?:(linux|kernel)(-(libc-dev|headers|api-headers|image|modules|devel|tools|` +
	`firmware|source)([-.].*)?)?)$`)

// tsMin : TS_MIN (datetime.min UTC, horodatage absent).
var tsMin = time.Time{}

// imageRef : image_ref : référence d'image (URI de ressource Artifact Analysis, image d'un conteneur) -> (chemin
// sans schéma ni étiquette, empreinte, étiquette).
func imageRef(ref string) (string, string, string) {
	for _, p := range []string{"https://", "http://"} {
		ref = strings.TrimPrefix(ref, p)
	}
	path, digest, _ := strings.Cut(ref, "@")
	head, tail := "", path
	if i := strings.LastIndex(path, "/"); i >= 0 {
		head, tail = path[:i+1], path[i+1:]
	}
	name, tag, _ := strings.Cut(tail, ":")
	return head + name, digest, tag
}

// pkgVer : _ver : version d'un paquet (Grafeas) ; "" si absente ou « aucun correctif » (kind MAXIMUM).
func pkgVer(x j.V) string {
	x = dOf(x)
	if sOf(x.G("kind")) == "MAXIMUM" {
		return ""
	}
	full, name, rev := sOf(x.G("fullName")), sOf(x.G("name")), sOf(x.G("revision"))
	switch {
	case full != "":
		return full
	case name != "" && rev != "":
		return name + "-" + rev
	}
	return name
}

// imageCVE : image_cve : CVE critique ou élevée d'une occurrence Artifact Analysis -> (entrée, exclusion), (nil, "")
// sinon ; exclusion : "vex" (déclarée non applicable), "noyau" (paquets du noyau seulement) ou "".
func imageCVE(o j.V) (*cveX, string) {
	v := dOf(o.G("vulnerability"))
	sev := sOf(v.G("effectiveSeverity"))
	if sev == "" {
		sev = sOf(v.G("severity"))
	}
	sev = j.PyUpper(sev)
	if _, ok := sevFR[sev]; !ok {
		return nil, ""
	}
	cid := sOf(v.G("shortDescription"))
	if cid == "" {
		cid = m.Last(sOf(o.G("noteName")))
	}
	var pis []j.V
	for _, p := range lOf(v.G("packageIssue")) {
		pis = append(pis, dOf(p))
	}
	fix := isTrue(v.G("fixAvailable"))
	for _, p := range pis {
		if fix {
			break
		}
		fix = isTrue(p.G("fixAvailable")) || sOf(dOf(p.G("fixedVersion")).G("kind")) == "NORMAL"
	}
	kv := kev.CVEs[cid] || dOf(v.G("risk")).G("cisaKev").IsMap()
	cv := dOf(v.G("cvssv3"))
	score := scoreOf(cv.G("baseScore"))
	if !score.IsNum() {
		score = scoreOf(v.G("cvssScore"))
	}
	var pkgs []string
	for _, p := range pis {
		if name := sOf(p.G("affectedPackage")); name != "" {
			s := name
			if ver := pkgVer(p.G("affectedVersion")); ver != "" {
				s += " " + ver
			}
			fv := pkgVer(p.G("fixedVersion"))
			if fv == "" {
				fv = "aucun correctif"
			}
			pkgs = append(pkgs, s+" → "+fv)
		}
	}
	f := fixNo
	if fix {
		f = fixYes
	}
	x := cveEntry(cid, sev, score, cv.G("attackVector"), kv, f, pkgs)
	if st := sOf(dOf(v.G("vexAssessment")).G("state")); st == "NOT_AFFECTED" || st == "FIXED" { // VEX_DISCARD
		return x, "vex"
	}
	if len(pis) > 0 {
		kern := true
		for _, p := range pis {
			if pt := j.PyUpper(sOf(p.G("packageType"))); !((pt == "" || pt == "OS") &&
				kernelPkg.MatchString(sOf(p.G("affectedPackage")))) {
				kern = false
				break
			}
		}
		if kern {
			return x, "noyau"
		}
	}
	return x, ""
}

// versionCVEs : version_cves : CVE d'une version d'image -> (retenues, sans correctif, nombre de CVE du noyau, de
// CVE déclarées non applicables), CVE distinctes (une CVE écartée pour une occurrence mais retenue pour une autre
// n'est comptée qu'une fois).
func versionCVEs(occs []j.V) (kept, nofix []*cveX, kern, vex int) {
	var cs []*cveX
	ks, vs := j.Set{}, j.Set{}
	for _, o := range occs {
		x, why := imageCVE(o)
		switch {
		case x == nil:
		case why == "vex":
			vs.Add(x.id)
		case why == "noyau":
			ks.Add(x.id)
		default:
			cs = append(cs, x)
		}
	}
	ids := j.Set{}
	for _, x := range mergeCVEs(cs) {
		ids.Add(x.id)
		if x.fix == fixYes || x.kev {
			kept = append(kept, x)
		} else {
			nofix = append(nofix, x)
		}
	}
	for k := range ks {
		if !ids.Has(k) {
			kern++
		}
	}
	for k := range vs {
		if !ids.Has(k) && !ks.Has(k) {
			vex++
		}
	}
	return
}

// ordered : dict Python clé -> valeur (ordre d'insertion des clés).
type ordered[T any] struct {
	keys []string
	by   map[string]T
}

func (o *ordered[T]) at(k string) (T, bool) {
	if o == nil {
		var z T
		return z, false
	}
	v, ok := o.by[k]
	return v, ok
}

func (o *ordered[T]) set(k string, v T) {
	if _, ok := o.by[k]; !ok {
		o.keys = append(o.keys, k)
	}
	o.by[k] = v
}

func newOrdered[T any]() *ordered[T] { return &ordered[T]{by: map[string]T{}} }

// arVersion : version d'une image du registre : date de publication (tsMin si absente), étiquettes.
type arVersion struct {
	t    time.Time
	tags []string
}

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
	// versions des images du registre : date de publication, étiquettes (liste partielle : dates non utilisées)
	listed := map[string]*ordered[arVersion]{}
	partial := j.Set{}
	for _, kv := range c.Sub("artifactregistry.images") {
		res := kv.V
		if st := pget(res, "status", nil); !st.IsStr() || st.Str() != "ok" {
			continue
		}
		for _, im := range lOf(res.G("data")) {
			im = dOf(im)
			path, digest, _ := imageRef(sOf(im.G("uri")))
			if digest == "" {
				continue
			}
			ts := sOf(im.G("uploadTime"))
			if ts == "" {
				ts = sOf(im.G("updateTime"))
			}
			t, ok := m.ParseTS(ts)
			if !ok {
				t = tsMin
			}
			var tags []string
			for _, x := range lOf(im.G("tags")) {
				if s, ok := x.X.(string); ok {
					tags = append(tags, s)
				}
			}
			if listed[path] == nil {
				listed[path] = newOrdered[arVersion]()
			}
			listed[path].set(digest, arVersion{t, tags})
			if res.G("truncated").Truthy() {
				partial.Add(path)
			}
		}
	}
	// versions qui tournent : images des services Cloud Run (et des fonctions, qui en sont) du projet
	type dkey struct{ path, digest string }
	deployed := map[dkey][]string{}
	for _, s := range lOf(c.Opt("run.services")) {
		s = dOf(s)
		kind := "Cloud Run"
		if g := dOf(s.G("labels")).G("goog-managed-by"); g.IsStr() && g.Str() == "cloudfunctions" {
			kind = "Cloud Functions"
		}
		for _, ct := range lOf(dOf(s.G("template")).G("containers")) {
			path, digest, tag := imageRef(sOf(dOf(ct).G("image")))
			if digest == "" {
				if tag == "" {
					tag = "latest"
				}
				if vs := listed[path]; vs != nil {
					for _, d := range vs.keys {
						if slices.Contains(vs.by[d].tags, tag) {
							digest = d
							break
						}
					}
				}
			}
			if digest != "" {
				svc := kind + " : " + m.Last(sOf(s.G("name")))
				if k := (dkey{path, digest}); !slices.Contains(deployed[k], svc) {
					deployed[k] = append(deployed[k], svc)
				}
			}
		}
	}
	var remote []string // dépôts distants (cache d'un registre externe)
	for _, rp := range lOf(c.Opt("artifactregistry.repos")) {
		rp = dOf(rp)
		parts := strings.Split(sOf(rp.G("name")), "/")
		if sOf(rp.G("mode")) == "REMOTE_REPOSITORY" && len(parts) == 6 {
			remote = append(remote, parts[3]+"-docker.pkg.dev/"+parts[1]+"/"+parts[5]+"/")
		}
	}
	images := newOrdered[*ordered[[]j.V]]() // chemin -> {empreinte: [occurrences]}
	for _, o := range occ {
		ru := sOf(pget(o, "resourceUri", nil))
		if ru == "" {
			ru = "?"
		}
		path, digest, _ := imageRef(ru)
		digs, ok := images.at(path)
		if !ok {
			digs = newOrdered[[]j.V]()
			images.set(path, digs)
		}
		l, _ := digs.at(digest)
		digs.set(digest, append(l, o))
	}
	type arFound struct {
		path, ver, dep string
		kept           []*cveX
		n              cveCount
	}
	var found []arFound
	judgedN, old, unfixed, kern, vex, skipped := 0, 0, 0, 0, 0, 0
	estimated := false
	for _, path := range images.keys {
		digs := images.by[path]
		var judged []string
		for k := range deployed {
			if k.path == path {
				judged = append(judged, k.digest)
			}
		}
		sort.Strings(judged)
		switch {
		case len(judged) > 0:
		case slices.ContainsFunc(remote, func(r string) bool { return strings.HasPrefix(path, r) }):
			skipped++
			continue
		case listed[path] != nil && !partial.Has(path): // dernière version publiée
			vers := listed[path]
			top := tsMin
			for _, d := range vers.keys {
				if t := vers.by[d].t; t.After(top) {
					top = t
				}
			}
			for _, d := range vers.keys {
				if vers.by[d].t.Equal(top) {
					judged = append(judged, d)
				}
			}
		default: // dernière version analysée (première analyse la plus récente)
			estimated = true
			first := map[string]time.Time{}
			top := tsMin
			for _, d := range digs.keys {
				mn, have := tsMin, false
				for _, o := range digs.by[d] {
					if t, ok := m.ParseTS(sOf(o.G("createTime"))); ok && (!have || t.Before(mn)) {
						mn, have = t, true
					}
				}
				first[d] = mn
				if mn.After(top) {
					top = mn
				}
			}
			for _, d := range digs.keys {
				if first[d].Equal(top) {
					judged = append(judged, d)
				}
			}
		}
		for _, d := range judged {
			judgedN++
			l, _ := digs.at(d)
			kept, nofix, k, x := versionCVEs(l)
			unfixed, kern, vex = unfixed+len(nofix), kern+k, vex+x
			if len(kept) > 0 {
				var tags []string
				if v, ok := listed[path].at(d); ok {
					tags = v.tags
				}
				ver := j.Head(d, 19)
				if len(tags) > 0 {
					ver = strings.Join(tags, ", ")
				}
				dep := "dernière version"
				if l, ok := deployed[dkey{path, d}]; ok {
					dep = strings.Join(l, ", ")
				}
				found = append(found, arFound{path, ver, dep, kept, cveCounts(kept)})
			}
		}
		for _, d := range digs.keys {
			if !slices.Contains(judged, d) {
				if kept, _, _, _ := versionCVEs(digs.by[d]); len(kept) > 0 {
					old++
				}
			}
		}
	}
	sortCVERows(found, func(f arFound) cveCount { return f.n })
	var ev, details []any
	crit, high, kv := 0, 0, 0
	for _, f := range found {
		res := []any{"image", f.path, "version", f.ver, "déploiement", f.dep}
		ev = append(ev, cveRow(res, f.n))
		crit, high, kv = crit+f.n.crit, high+f.n.high, kv+f.n.kev
		for _, x := range f.kept {
			details = append(details, cveDetailRow(res, x))
		}
	}
	var notes []string
	if len(occ) >= 10000 {
		notes = append(notes, "Occurrences plafonnées à 10 000.")
	}
	if estimated {
		notes = append(notes, "Liste des images du registre non disponible (collecte antérieure à la version 2.8.0 ou "+
			"droits insuffisants) : version la plus récente déduite des dates d'analyse, une version plus récente "+
			"sans vulnérabilité n'est pas visible.")
	}
	if st := c.St("run.services"); st != "ok" && st != "api_off" {
		notes = append(notes, "Services Cloud Run illisibles : images déployées non identifiées (dernière version jugée).")
	}
	notes = append(notes, kevNote)
	var extra []string
	if old > 0 {
		extra = append(extra, fmt.Sprintf("%d version(s) antérieure(s) non déployée(s), hors constat", old))
	}
	if unfixed > 0 {
		extra = append(extra, unfixedMsg(unfixed))
	}
	if kern > 0 {
		extra = append(extra, fmt.Sprintf("%d CVE du noyau Linux, sans objet dans un conteneur", kern))
	}
	if vex > 0 {
		extra = append(extra, fmt.Sprintf("%d CVE déclarée(s) non applicable(s) (VEX)", vex))
	}
	if skipped > 0 {
		extra = append(extra, fmt.Sprintf("%d image(s) de dépôts distants (cache), hors constat", skipped))
	}
	tail := cveTail(extra)
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d/%d image(s) avec CVE critiques ou élevées corrigeables : %d critique(s), "+
			"%d élevée(s), dont %d exploitée(s) activement", len(ev), judgedN, crit, high, kv)+tail, ev, notes).
			WithDetails(details)
	}
	if judgedN == 0 {
		return m.Info("Aucune image jugée"+tail, nil, notes)
	}
	return m.Pass(fmt.Sprintf("Aucune CVE critique ou élevée corrigeable sur %d image(s) déployée(s) ou récente(s)",
		judgedN)+tail, nil, notes)
}
