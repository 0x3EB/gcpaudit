// Package platform : journalisation & supervision, GKE, Cloud Functions / Cloud Run, clés d'API
// (portage de gcpaudit/checks/platform.py).
package platform

import (
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"

	"gcpaudit/internal/j"
	"gcpaudit/internal/lifecycle"
	m "gcpaudit/internal/model"
	"gcpaudit/internal/secrets"
)

func init() {
	m.Register("LOG-001", logAudit)
	m.Register("LOG-002", logSink)
	m.Register("LOG-003", logLock)
	m.Register("LOG-004", logMetrics)
	m.Register("LOG-005", logDNS)
	m.Register("LOG-006", logLB)
	m.Register("LOG-007", logDefault)
	m.Register("GKE-001", gkeEndpoint)
	m.Register("GKE-002", gkeAbac)
	m.Register("GKE-003", gkeBasic)
	m.Register("GKE-004", gkeWI)
	m.Register("GKE-005", gkeNodeSA)
	m.Register("GKE-006", gkePrivateNodes)
	m.Register("GKE-007", gkeNetpol)
	m.Register("GKE-008", gkeShielded)
	m.Register("GKE-009", gkeUpgrade)
	m.Register("GKE-010", gkeDashboard)
	m.Register("GKE-011", gkeBinauthz)
	m.Register("GKE-012", gkeSecretsEnc)
	m.Register("GKE-013", gkeLogging)
	m.Register("GKE-014", gkeCOS)
	m.Register("SRV-001", srvFnPublic)
	m.Register("SRV-002", srvRunPublic)
	m.Register("SRV-003", srvEnv)
	m.Register("SRV-004", srvDefaultSA)
	m.Register("SRV-005", srvRuntime)
	m.Register("KEY-001", keyApp)
	m.Register("KEY-002", keyAPI)
	m.Register("KEY-003", keyAge)
}

// ===================================================================== aides « à la Python »
//
// Les données collectées sont du JSON arbitraire : là où le Python appelle une méthode de str (startswith,
// lower, join, re.match…) sur une valeur qui n'est pas une chaîne (None compris), il lève une exception et
// le contrôle finit en « bug ». Ces aides reproduisent ces échecs au lieu de produire un verdict.

// pyS : la valeur doit être une chaîne (sinon AttributeError / TypeError comme en Python).
func pyS(v j.V) string {
	if s, ok := v.X.(string); ok {
		return s
	}
	panic(fmt.Sprintf("TypeError: chaîne attendue, %s reçu", j.Repr(v.X)))
}

// eqS : v == s (Python : faux si v n'est pas une chaîne).
func eqS(v j.V, s string) bool {
	x, ok := v.X.(string)
	return ok && x == s
}

// inS : v in (s1, s2, …).
func inS(v j.V, ss ...string) bool {
	for _, s := range ss {
		if eqS(v, s) {
			return true
		}
	}
	return false
}

// joinS : ", ".join(xs) (TypeError si un élément n'est pas une chaîne).
func joinS(xs []j.V) string {
	out := make([]string, len(xs))
	for i, x := range xs {
		out[i] = pyS(x)
	}
	return strings.Join(out, ", ")
}

// head : v[:n] (chaîne ou liste ; TypeError sinon, None compris).
func head(v j.V, n int) any {
	switch x := v.X.(type) {
	case string:
		return j.Head(x, n)
	case []any:
		if len(x) > n {
			return x[:n]
		}
		return x
	}
	panic(fmt.Sprintf("TypeError: %s non découpable", j.Repr(v.X)))
}

// lastV : last(url) : (url or "").rstrip("/").rsplit("/", 1)[-1].
func lastV(v j.V) string {
	if !v.Truthy() {
		return ""
	}
	return j.Last(pyS(v))
}

// iter : « for x in v » sans « or [] » (TypeError sur None ; un objet ou une chaîne non vides donnent des
// éléments sur lesquels le Python échoue ensuite).
func iter(v j.V) []j.V {
	switch {
	case v.IsList():
		return v.L()
	case v.Nil():
		panic("TypeError: 'NoneType' object is not iterable")
	case (v.IsMap() || v.IsStr()) && !v.Truthy():
		return nil
	}
	panic(fmt.Sprintf("TypeError: itération sur %s", j.Repr(v.X)))
}

// strOrEmpty : "" si None, sinon str(v) (argument value de scan_kv).
func strOrEmpty(v j.V) string {
	if v.Nil() {
		return ""
	}
	return j.Py(v.X)
}

func yesno(b bool) string {
	if b {
		return "oui"
	}
	return "non"
}

// pyIsSpace : \s des motifs str Python (= str.isspace()) ; le \s de RE2 ne couvre que [\t\n\f\r ].
func pyIsSpace(r rune) bool {
	switch r {
	case '\t', '\n', '\v', '\f', '\r', 0x1c, 0x1d, 0x1e, 0x1f, ' ', 0x85, 0xa0, 0x1680,
		0x2028, 0x2029, 0x202f, 0x205f, 0x3000:
		return true
	}
	return r >= 0x2000 && r <= 0x200a
}

// pubRM : (rôle, membre) public ; le rôle reste la valeur brute (f"{r}" donne « None » si null).
type pubRM struct {
	role   j.V
	member string
}

// publicBindings : public_bindings(policy) (m.PublicBindings convertit un rôle null en "").
func publicBindings(policy j.V) []pubRM {
	var out []pubRM
	for _, b := range policy.G("bindings").L() {
		for _, x := range b.G("members").L() {
			if x.IsStr() && m.IsPublic(x.Str()) {
				out = append(out, pubRM{b.GD("role", ""), x.Str()})
			}
		}
	}
	return out
}

func accessStr(pubs []pubRM) string {
	parts := make([]string, len(pubs))
	for i, p := range pubs {
		parts[i] = fmt.Sprintf("%s (%s)", p.member, p.role.Py())
	}
	return strings.Join(parts, ", ")
}

// ===================================================================== LOGGING

// adminReadNote : ADMIN_READ_NOTE.
const adminReadNote = "ADMIN_READ non activé sur allServices : recommandé (lectures de configuration et de " +
	"métadonnées), mais non exigé par CIS 2.1."

// LOG-001
func logAudit(c *m.Ctx) *m.Verdict {
	c.Get("crm.iam")
	need := []string{"DATA_READ", "DATA_WRITE"} // CIS 2.1 (ordre trié) ; ADMIN_READ est recommandé (note), pas exigé
	types := j.Set{}
	var ev []any
	var exempt []string
	for _, p := range c.Policies() {
		if p.Policy.Nil() {
			continue
		}
		for _, ac := range p.Policy.G("auditConfigs").L() {
			var lt, ex []j.V
			for _, x := range ac.G("auditLogConfigs").L() {
				lt = append(lt, x.G("logType"))
			}
			for _, x := range ac.G("auditLogConfigs").L() {
				ex = append(ex, x.G("exemptedMembers").L()...)
			}
			lts, exs := setOf(lt), setOf(ex)
			ev = append(ev, m.R("portée", p.Scope, "service", ac.G("service"), "types", strings.Join(lts.Sorted(), ", "),
				"exemptés", strings.Join(exs.Sorted(), ", ")))
			if eqS(ac.G("service"), "allServices") {
				types = types.Union(lts)
				exempt = append(exempt, exs.Sorted()...)
			} else { // CIS 2.1 : aucun membre exempté, dans aucune section (pas seulement allServices)
				for _, x := range exs.Sorted() {
					exempt = append(exempt, x+" ("+ac.G("service").Py()+")")
				}
			}
		}
	}
	var missing []string
	for _, n := range need {
		if !types[n] {
			missing = append(missing, n)
		}
	}
	var notes []string
	if !types["ADMIN_READ"] {
		notes = append(notes, adminReadNote)
	}
	if len(missing) == 0 && len(exempt) == 0 {
		if unread := c.UnreadPolicyKeys(); len(unread) > 0 {
			notes = append(notes, fmt.Sprintf("Politique IAM illisible à %d niveau(x) parent(s) : une exemption définie à "+
				"ce niveau n'a pas pu être vérifiée.", len(unread)))
		}
		if types["ADMIN_READ"] {
			return m.Pass("allServices : ADMIN_READ, DATA_READ, DATA_WRITE sans exemption", ev, notes)
		}
		return m.Pass("allServices : DATA_READ, DATA_WRITE sans exemption", ev, notes)
	}
	unread := c.UnreadPolicyKeys()
	if len(missing) > 0 && len(unread) > 0 {
		panic(c.MissingFrom(unread)) // l'activation peut être héritée d'un niveau illisible
	}
	obs := ""
	if len(missing) > 0 {
		obs = "Types manquants pour allServices : " + strings.Join(missing, ", ")
	}
	if len(exempt) > 0 {
		obs += " ; membres exemptés : " + strings.Join(exempt, ", ")
	}
	return m.Fail(strings.Trim(obs, " ;"), ev, notes)
}

// setOf : ensemble de chaînes ; sorted() puis join() échouent en Python sur toute autre valeur.
func setOf(xs []j.V) j.Set {
	s := j.Set{}
	for _, x := range xs {
		s.Add(pyS(x))
	}
	return s
}

type scopedSink struct {
	scope string
	s     j.V
}

// _sinks : sinks du projet + sinks agrégés (includeChildren) des ancêtres ; clés illisibles.
func sinksAll(c *m.Ctx) ([]scopedSink, []string) {
	var out []scopedSink
	for _, s := range c.Get("logging.sinks").L() {
		out = append(out, scopedSink{"projet", s})
	}
	var unread []string
	anc, _ := c.Ancestors()
	for _, a := range anc {
		k := fmt.Sprintf("logging.sinks.%s:%s", a.Type, a.ID)
		d := c.Opt(k)
		if d.Nil() {
			unread = append(unread, k)
			continue
		}
		for _, s := range iter(d) {
			if s.G("includeChildren").Truthy() {
				out = append(out, scopedSink{a.Type + " " + a.ID, s})
			}
		}
	}
	return out, unread
}

// LOG-002
func logSink(c *m.Ctx) *m.Verdict {
	sinks, unread := sinksAll(c)
	var ev []any
	full := 0
	for _, x := range sinks {
		s := x.s
		if inS(s.G("name"), "_Required", "_Default") {
			continue
		}
		filt := s.G("filter").Or("—").X
		dis := yesno(s.G("disabled").Truthy())
		ev = append(ev, m.R("portée", x.scope, "sink", s.G("name"), "destination", s.G("destination"), "filtre", filt,
			"désactivé", dis))
		if f, ok := filt.(string); ok && f == "—" && dis == "non" {
			full++
		}
	}
	if full > 0 {
		return m.Pass(fmt.Sprintf("%d sink(s) exportant tous les journaux", full), ev, nil)
	}
	if len(unread) > 0 {
		panic(c.MissingFrom(unread))
	}
	return m.Fail("Aucun sink sans filtre (projet ni hérité)", ev, nil)
}

// byName : {b["name"]: b} (les noms non textuels ne peuvent correspondre à aucune recherche).
func byName(l j.V) map[string]j.V {
	out := map[string]j.V{}
	for _, b := range l.L() {
		if n := b.Req("name"); n.IsStr() {
			out[n.Str()] = b
		} else if n.IsList() || n.IsMap() {
			panic("TypeError: unhashable type")
		}
	}
	return out
}

// LOG-003
func logLock(c *m.Ctx) *m.Verdict {
	sinks := c.Get("logging.sinks").L()
	bks := byName(c.Opt("storage.buckets"))
	lbs := byName(c.Opt("logging.buckets"))
	bksOK, lbsOK := c.St("storage.buckets") == "ok", c.St("logging.buckets") == "ok"
	unread := j.Set{}
	var ev []any
	var states []string
	n := 0
	for _, s := range sinks {
		d := s.GD("destination", "")
		if s.G("disabled").Truthy() {
			continue
		}
		ds := pyS(d)
		if strings.HasPrefix(ds, "storage.googleapis.com/") {
			n++
			b, ok := bks[strings.SplitN(ds, "/", 2)[1]]
			rp := b.G("retentionPolicy")
			if !ok && !bksOK {
				unread.Add("storage.buckets")
			}
			state := "aucune rétention"
			switch {
			case !ok && !bksOK:
				state = "illisible (liste des buckets non lue)"
			case !ok:
				state = "illisible (autre projet ?)"
			case rp.G("isLocked").Truthy():
				state = "verrouillée"
			case rp.Truthy():
				state = "non verrouillée"
			}
			states = append(states, state)
			ev = append(ev, m.R("sink", s.Req("name"), "destination", d, "rétention", state))
		} else if strings.HasPrefix(ds, "logging.googleapis.com/") && strings.Contains(ds, "/buckets/") {
			name := strings.TrimPrefix(ds, "logging.googleapis.com/")
			if strings.HasSuffix(name, "/_Default") || strings.HasSuffix(name, "/_Required") {
				continue
			}
			n++
			b, ok := lbs[name]
			if !ok && !lbsOK {
				unread.Add("logging.buckets")
			}
			var state string
			switch {
			case !ok && !lbsOK:
				state = "illisible (liste des buckets de logs non lue)"
			case !ok:
				state = "illisible (autre projet ?)"
			case b.G("locked").Truthy():
				state = fmt.Sprintf("verrouillé, %s j", b.G("retentionDays").Py())
			default:
				state = fmt.Sprintf("non verrouillé, %s j", b.G("retentionDays").Py())
			}
			states = append(states, state)
			ev = append(ev, m.R("sink", s.Req("name"), "destination", d, "rétention", state))
		}
	}
	if n == 0 {
		return m.NA("Aucun sink vers un bucket Cloud Storage ou un bucket de logs personnalisé", nil)
	}
	bad := 0
	for _, st := range states {
		if strings.HasPrefix(st, "non") || strings.HasPrefix(st, "aucune") {
			bad++
		}
	}
	if bad > 0 {
		var notes []string
		if len(unread) > 0 {
			notes = []string{"Rétention illisible pour certaines destinations (liste non lue)."}
		}
		return m.Fail(fmt.Sprintf("%d/%d destination(s) sans rétention verrouillée", bad, n), ev, notes)
	}
	if len(unread) > 0 {
		panic(c.MissingFrom(unread.Sorted()))
	}
	return m.Pass(fmt.Sprintf("%d destination(s) avec rétention verrouillée ou hors projet", n), ev, nil)
}

// metrics : METRICS (référence, événement, jeux de jetons : un jeu suffit, tous ses jetons requis).
var metrics = []struct {
	ref, label string
	tokensets  [][]string
}{
	{"CIS 2.4", "Changements de propriétaires du projet", [][]string{{"projectownership", "roles/owner"}}},
	{"CIS 2.5", "Changements de configuration d'audit", [][]string{{"auditconfigdeltas"}}},
	{"CIS 2.6", "Changements de rôles personnalisés", [][]string{{"iam_role", "updaterole"}}},
	{"CIS 2.7", "Changements de règles de pare-feu VPC", [][]string{{"gce_firewall_rule"}}},
	{"CIS 2.8", "Changements de routes VPC", [][]string{{"gce_route"}}},
	{"CIS 2.9", "Changements de réseaux VPC", [][]string{{"gce_network", "compute.networks"}}},
	{"CIS 2.10", "Changements d'IAM Cloud Storage", [][]string{{"gcs_bucket", "storage.setiampermissions"}}},
	{"CIS 2.11", "Changements de configuration Cloud SQL", [][]string{{"cloudsql.instances.update"}}},
	{"Prowler compute", "Changements de configuration Compute Engine", [][]string{{"gce_instance", "compute.instances"}}},
}

// norm : _norm(s) = re.sub(r"[\s\"']", "", s.lower()) (\s Python, pas celui de RE2).
func norm(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '"' || r == '\'' || pyIsSpace(r) {
			return -1
		}
		return r
	}, j.PyLower(s))
}

// normV : _norm sur une valeur brute : (s or "").lower().
func normV(v j.V) string {
	if !v.Truthy() {
		return ""
	}
	return norm(pyS(v))
}

// pyWS : \s des motifs str Python (str.isspace()), en classe RE2 (le \s de RE2 ne couvre que [\t\n\f\r ]).
const pyWS = `\t\n\x0b\f\r\x{1c}-\x{1f} \x{85}\x{a0}\x{1680}\x{2000}-\x{200a}\x{2028}\x{2029}\x{202f}\x{205f}\x{3000}`

// userMetric / promMetric : USER_METRIC / PROM_METRIC.
var (
	userMetric = regexp.MustCompile(`logging\.googleapis\.com/user/([^"'` + pyWS + `)|,]+)`)
	promMetric = regexp.MustCompile(`logging_googleapis_com:user_([A-Za-z0-9_]+)`)
	notWord    = regexp.MustCompile(`[^A-Za-z0-9_]`)
)

// dget : x.get(k) (AttributeError si x n'est pas un dict, None compris).
func dget(x j.V, k string) j.V {
	if !x.IsMap() {
		panic(fmt.Sprintf("AttributeError: %s n'a pas d'attribut 'get'", j.Repr(x.X)))
	}
	return x.G(k)
}

// dgetd : x.get(k, défaut) (AttributeError si x n'est pas un dict).
func dgetd(x j.V, k string, def any) j.V {
	if !x.IsMap() {
		panic(fmt.Sprintf("AttributeError: %s n'a pas d'attribut 'get'", j.Repr(x.X)))
	}
	return x.GD(k, def)
}

// iterOr : « for e in v or [] » suivi de e.get(...) : rien si v est faux, les éléments d'une liste ; échec
// sinon (un dict ou une chaîne non vides donnent des clés / caractères sur lesquels .get échoue).
func iterOr(v j.V) []j.V {
	if !v.Truthy() {
		return nil
	}
	return iter(v)
}

// findAll : ensemble des groupes 1 de re.findall(motif, s).
func findAll(re *regexp.Regexp, s string, into j.Set) {
	for _, g := range re.FindAllStringSubmatch(s, -1) {
		into.Add(g[1])
	}
}

// alertRefs : _alert_refs(alerts) : métriques de journaux référencées par les conditions des politiques
// d'alerte actives : (noms exacts des filtres / requêtes MQL, noms PromQL normalisés).
func alertRefs(alerts j.V) (j.Set, j.Set) {
	names, prom := j.Set{}, j.Set{}
	text := func(cond j.V, key, field string) string { // str((cond.get(key) or {}).get(field) or "")
		return j.Py(dget(dget(cond, key).Or(j.NewMap()), field).Or("").X)
	}
	for _, a := range iterOr(alerts) {
		if !dgetd(a, "enabled", true).Truthy() {
			continue
		}
		for _, cond := range iterOr(dgetd(a, "conditions", []any{})) {
			for _, key := range []string{"conditionThreshold", "conditionAbsent"} {
				findAll(userMetric, text(cond, key, "filter"), names)
			}
			findAll(userMetric, text(cond, "conditionMonitoringQueryLanguage", "query"), names)
			findAll(promMetric, text(cond, "conditionPrometheusQueryLanguage", "query"), prom)
		}
	}
	return names, prom
}

// LOG-004
func logMetrics(c *m.Ctx) *m.Verdict {
	mets := iterOr(c.Get("logging.metrics"))
	st := c.St("monitoring.alert_policies")
	var alerts j.V
	alertsNone := false
	switch st {
	case "ok":
		alerts = c.Opt("monitoring.alert_policies")
		alertsNone = alerts.Nil()
	case "api_off":
		alerts = j.Of([]any{})
	default:
		alertsNone = true
	}
	names, prom := alertRefs(alerts)
	var ev []any
	bad := 0
	for _, mt := range metrics {
		var found []j.V
		for _, x := range mets {
			nf := normV(dget(x, "filter"))
			for _, ts := range mt.tokensets {
				all := true
				for _, t := range ts {
					if !strings.Contains(nf, t) {
						all = false
						break
					}
				}
				if all {
					found = append(found, x)
					break
				}
			}
		}
		var alerted []j.V
		for _, x := range found {
			// m["name"] in names or re.sub(r"[^A-Za-z0-9_]", "_", m["name"]) in prom : un nom non textuel
			// lève TypeError (non hachable, ou re.sub sur autre chose qu'une chaîne).
			nm := pyS(x.Req("name"))
			if names[nm] || prom[notWord.ReplaceAllString(nm, "_")] {
				alerted = append(alerted, x.Req("name"))
			}
		}
		if len(found) == 0 || (!alertsNone && len(alerted) == 0) {
			bad++
		}
		names := make([]j.V, len(found))
		for i, x := range found {
			names[i] = x.Req("name")
		}
		met := joinS(names)
		if met == "" {
			met = "absente"
		}
		alerte := "politiques d'alerte illisibles"
		if !alertsNone {
			if alerte = joinS(alerted); alerte == "" {
				alerte = "aucune alerte"
			}
		}
		ev = append(ev, m.R("réf", mt.ref, "événement", mt.label, "métrique", met, "alerte", alerte))
	}
	var notes []string
	if alertsNone {
		if bad == 0 { // toutes les métriques existent, les alertes ne sont pas lisibles : pas de conclusion
			c.Get("monitoring.alert_policies")
		}
		notes = append(notes, "Politiques d'alerte illisibles : seule la présence des métriques est évaluée.")
	}
	if bad > 0 {
		return m.Fail(fmt.Sprintf("%d/%d événement(s) sans métrique + alerte", bad, len(metrics)), ev, notes)
	}
	return m.Pass(fmt.Sprintf("Métrique et alerte présentes pour les %d événements", len(metrics)), ev, nil)
}

// LOG-005
func logDNS(c *m.Ctx) *m.Verdict {
	nets := c.Get("compute.networks")
	if !nets.Truthy() {
		return m.NA("Aucun réseau VPC", nil)
	}
	var pols []j.V
	if c.St("dns.policies") != "api_off" {
		pols = c.Get("dns.policies").L()
	}
	logged := j.Set{}
	for _, p := range pols {
		if p.G("enableLogging").Truthy() {
			for _, n := range p.G("networks").L() {
				logged.Add(lastV(n.G("networkUrl")))
			}
		}
	}
	var ev []any
	for _, n := range iter(nets) {
		name := n.Req("name")
		if !(name.IsStr() && logged[name.Str()]) {
			ev = append(ev, m.R("réseau", name))
		}
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d/%d réseau(x) sans journalisation DNS", len(ev), nets.Len()), ev, nil)
	}
	return m.Pass(fmt.Sprintf("Journalisation DNS active sur les %d réseau(x)", nets.Len()), nil, nil)
}

// LOG-006
func logLB(c *m.Ctx) *m.Verdict {
	var bs []j.V
	for _, b := range iter(c.Get("compute.backend_services")) {
		if inS(b.G("loadBalancingScheme"), "EXTERNAL", "EXTERNAL_MANAGED") &&
			inS(b.GD("protocol", "HTTP"), "HTTP", "HTTPS", "HTTP2") {
			bs = append(bs, b)
		}
	}
	if len(bs) == 0 {
		return m.NA("Aucun backend HTTP(S) externe", nil)
	}
	var ev []any
	for _, b := range bs {
		lc := b.G("logConfig")
		if !lc.G("enable").Truthy() {
			ev = append(ev, m.R("backend", b.Req("name"), "taux", lc.GD("sampleRate", "")))
		}
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d/%d backend(s) sans journalisation", len(ev), len(bs)), ev, nil)
	}
	return m.Pass(fmt.Sprintf("Journalisation active sur les %d backend(s)", len(bs)), nil, nil)
}

// ws : espaces ASCII (_W Python, même ensemble).
const ws = `[ \t\n\r\f\v]`

// negAudit : _NEG_AUDIT : terme nié (NOT logName:… / -logName:… / NOT LOG_ID(…)) qui vise les journaux d'audit :
// l'exclusion les épargne (motif en ASCII explicite, repris tel quel).
var negAudit = regexp.MustCompile(`(?i)((^|[^a-z0-9_])not` + ws + `+|(^|[ \t\n\r\f\v(])-)\(?` + ws + `*(logname` + ws +
	`*[:=]` + ws + `*\(?|log_id` + ws + `*\()[^()]*cloudaudit`)

// targetsAudit : _targets_audit(flt) : filtre d'exclusion qui vise des journaux d'audit (mention de cloudaudit hors
// d'un terme nié) : "cloudaudit" in _NEG_AUDIT.sub(" ", str(flt or "")).lower().
//
// Sous re.I, Python assimile İ (U+0130) et ı (U+0131) à « i » (littéraux et classe a-z du motif), ce que (?i) de
// RE2 ne fait pas (seuls écarts entre les deux pour ce motif) : les correspondances sont cherchées dans une copie
// où ils valent « i », puis remplacées dans le texte d'origine.
func targetsAudit(flt j.V) bool {
	s := flt.Or("").Py()
	var folded strings.Builder
	orig := make([]int, 0, len(s)+1) // octet de folded -> octet de s
	for i := 0; i < len(s); {
		r, w := utf8.DecodeRuneInString(s[i:])
		if r == 'İ' || r == 'ı' {
			folded.WriteByte('i')
			orig = append(orig, i)
		} else {
			folded.WriteString(s[i : i+w])
			for k := range w {
				orig = append(orig, i+k)
			}
		}
		i += w
	}
	orig = append(orig, len(s))
	var out strings.Builder
	prev := 0
	for _, mt := range negAudit.FindAllStringIndex(folded.String(), -1) {
		out.WriteString(s[prev:orig[mt[0]]])
		out.WriteByte(' ')
		prev = orig[mt[1]]
	}
	out.WriteString(s[prev:])
	return strings.Contains(j.PyLower(out.String()), "cloudaudit")
}

// LOG-007
func logDefault(c *m.Ctx) *m.Verdict {
	var d j.V
	found := false
	for _, s := range c.Get("logging.sinks").L() {
		if eqS(s.G("name"), "_Default") {
			d, found = s, true
			break
		}
	}
	if !found {
		return m.Fail("Sink _Default absent", nil, nil)
	}
	var ev []any
	var filts []any
	var dis []string
	for _, e := range d.G("exclusions").L() {
		f := e.GD("filter", "").X
		ds := yesno(e.G("disabled").Truthy())
		filts, dis = append(filts, f), append(dis, ds)
		ev = append(ev, m.R("exclusion", e.G("name"), "filtre", f, "désactivée", ds))
	}
	bad := 0
	for i := range ev {
		if dis[i] == "non" && targetsAudit(j.Of(filts[i])) {
			bad++
		}
	}
	var notes []string
	for _, b := range c.Opt("logging.buckets").L() {
		if strings.HasSuffix(pyS(b.GD("name", "")), "/_Default") {
			if b.Truthy() {
				notes = []string{fmt.Sprintf("Rétention _Default : %s j", b.GD("retentionDays", 30).Py())}
			}
			break
		}
	}
	if d.G("disabled").Truthy() {
		return m.Fail("Sink _Default désactivé", ev, notes)
	}
	if bad > 0 {
		return m.Fail(fmt.Sprintf("%d exclusion(s) visant des journaux d'audit", bad), ev, notes)
	}
	obs := "_Default actif, aucune exclusion"
	if len(ev) > 0 {
		obs = fmt.Sprintf("_Default actif, %d exclusion(s) hors audit", len(ev))
	}
	return m.Pass(obs, ev, notes)
}

// ===================================================================== GKE

func clusters(c *m.Ctx) []j.V { return c.Get("gke.clusters").L() }

func autopilot(cl j.V) bool { return cl.P("autopilot", "enabled").Truthy() }

// clRow : cl_row(cl, **kw).
func clRow(cl j.V, kw *j.OMap) *j.OMap {
	r := m.R("cluster", cl.Req("name"), "emplacement", cl.G("location"), "autopilot", yesno(autopilot(cl)))
	for _, kv := range kw.Items() {
		r.Set(kv.K, kv.V)
	}
	return r
}

// det : résultat textuel d'un test de cluster ({"détail": s}) ; nil (None) si vide.
func det(s string) *j.OMap {
	if s == "" {
		return nil
	}
	return j.M("détail", s)
}

// gke : _gke(fn_ok, c, label_fail, label_ok) ; bad renvoie nil quand le cluster est conforme.
func gke(c *m.Ctx, bad func(cl j.V) *j.OMap, labelFail, labelOK string) *m.Verdict {
	cls := clusters(c)
	if len(cls) == 0 {
		return m.NA("Aucun cluster GKE", nil)
	}
	var ev []any
	for _, cl := range cls {
		if r := bad(cl); r != nil {
			ev = append(ev, clRow(cl, r))
		}
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d/%d %s", len(ev), len(cls), labelFail), ev, nil)
	}
	return m.Pass(fmt.Sprintf("%d cluster(s) : %s", len(cls), labelOK), nil, nil)
}

// poolNames : [p["name"] for p in cl.get("nodePools", []) or [] if keep(p)] : texte joint par ", " et nombre.
func poolNames(cl j.V, keep func(p j.V) bool) (string, int) {
	var names []j.V
	for _, p := range cl.G("nodePools").L() {
		if keep(p) {
			names = append(names, p.Req("name"))
		}
	}
	return joinS(names), len(names)
}

// GKE-001
func gkeEndpoint(c *m.Ctx) *m.Verdict {
	bad := func(cl j.V) *j.OMap {
		pcc := dget(cl, "privateClusterConfig").Or(j.NewMap())
		ipe := dget(dget(cl, "controlPlaneEndpointsConfig").Or(j.NewMap()), "ipEndpointsConfig").Or(j.NewMap())
		if dget(ipe, "enabled").IsFalse() {
			return nil // accès au plan de contrôle par IP désactivé (point d'accès DNS seul, régi par IAM)
		}
		public := !dget(pcc, "enablePrivateEndpoint").Truthy() && dgetd(ipe, "enablePublicEndpoint", true).Truthy()
		if !public {
			return nil
		}
		man := dget(cl, "masterAuthorizedNetworksConfig").Or(dget(ipe, "authorizedNetworksConfig")).Or(j.NewMap())
		var cidrs []j.V
		for _, b := range iterOr(dgetd(man, "cidrBlocks", []any{})) {
			cidrs = append(cidrs, dget(b, "cidrBlock"))
		}
		if !dget(man, "enabled").Truthy() {
			return j.M("endpoint", dgetd(cl, "endpoint", ""), "réseaux autorisés", "désactivés (tout Internet)")
		}
		for _, x := range cidrs {
			if eqS(x, "0.0.0.0/0") {
				return j.M("endpoint", dgetd(cl, "endpoint", ""), "réseaux autorisés", joinS(cidrs))
			}
		}
		if dget(man, "gcpPublicCidrsAccessEnabled").Truthy() {
			return j.M("endpoint", dgetd(cl, "endpoint", ""), "réseaux autorisés",
				"toutes les IP Google Cloud autorisées (gcpPublicCidrsAccessEnabled)")
		}
		return nil
	}
	return gke(c, bad, "cluster(s) avec API Kubernetes exposée", "endpoint privé ou restreint")
}

// GKE-002
func gkeAbac(c *m.Ctx) *m.Verdict {
	return gke(c, func(cl j.V) *j.OMap {
		if cl.P("legacyAbac", "enabled").Truthy() {
			return det("legacy ABAC activé")
		}
		return nil
	}, "cluster(s) avec ABAC legacy", "ABAC legacy désactivé")
}

// GKE-003
func gkeBasic(c *m.Ctx) *m.Verdict {
	return gke(c, func(cl j.V) *j.OMap {
		ma := cl.G("masterAuth")
		if ma.G("username").Truthy() {
			return det("authentification basique (mot de passe)")
		}
		if ma.G("clientCertificate").Truthy() || ma.P("clientCertificateConfig", "issueClientCertificate").Truthy() {
			return det("certificat client émis")
		}
		return nil
	}, "cluster(s) avec identifiant statique", "ni basic auth ni certificat client")
}

// GKE-004
func gkeWI(c *m.Ctx) *m.Verdict {
	return gke(c, func(cl j.V) *j.OMap {
		if autopilot(cl) {
			return nil
		}
		if !cl.P("workloadIdentityConfig", "workloadPool").Truthy() {
			return det("Workload Identity désactivé")
		}
		pools, n := poolNames(cl, func(p j.V) bool {
			return !eqS(p.P("config", "workloadMetadataConfig", "mode"), "GKE_METADATA")
		})
		if n == 0 {
			return nil
		}
		return det("pools sans GKE_METADATA : " + pools)
	}, "cluster(s) exposant les métadonnées du nœud aux pods", "Workload Identity actif")
}

// GKE-005
func gkeNodeSA(c *m.Ctx) *m.Verdict {
	return gke(c, func(cl j.V) *j.OMap {
		var pools []string
		for _, p := range cl.G("nodePools").L() {
			sa := p.G("config").GD("serviceAccount", "default")
			if !inS(sa, "default", "", c.DefaultCESA()) {
				continue
			}
			cp := ""
			for _, s := range p.G("config").G("oauthScopes").L() {
				if strings.HasSuffix(pyS(s), "/cloud-platform") {
					cp = " (cloud-platform)"
					break
				}
			}
			pools = append(pools, p.Req("name").Py()+cp)
		}
		if len(pools) == 0 {
			return nil
		}
		return det("pools : " + strings.Join(pools, ", "))
	}, "cluster(s) avec nœuds sur le SA par défaut", "SA de nœuds dédiés")
}

// GKE-006
func gkePrivateNodes(c *m.Ctx) *m.Verdict {
	return gke(c, func(cl j.V) *j.OMap {
		if cl.P("privateClusterConfig", "enablePrivateNodes").Truthy() ||
			cl.P("networkConfig", "defaultEnablePrivateNodes").Truthy() {
			return nil
		}
		pools, n := poolNames(cl, func(p j.V) bool { return !p.P("networkConfig", "enablePrivateNodes").Truthy() })
		if n == 0 {
			return nil
		}
		return det("pools avec nœuds publics : " + pools)
	}, "cluster(s) avec nœuds publics", "nœuds privés")
}

// GKE-007
func gkeNetpol(c *m.Ctx) *m.Verdict {
	return gke(c, func(cl j.V) *j.OMap {
		if autopilot(cl) {
			return nil
		}
		if cl.P("networkPolicy", "enabled").Truthy() || eqS(cl.P("networkConfig", "datapathProvider"), "ADVANCED_DATAPATH") {
			return nil
		}
		return det("aucun moteur de Network Policy")
	}, "cluster(s) sans Network Policy", "Network Policy / Dataplane V2")
}

// GKE-008
func gkeShielded(c *m.Ctx) *m.Verdict {
	return gke(c, func(cl j.V) *j.OMap {
		if !cl.P("shieldedNodes", "enabled").Truthy() {
			return det("Shielded Nodes désactivé")
		}
		pools, n := poolNames(cl, func(p j.V) bool {
			return !p.P("config", "shieldedInstanceConfig", "enableSecureBoot").Truthy() && !autopilot(cl)
		})
		if n == 0 {
			return nil
		}
		return det("Secure Boot absent : " + pools)
	}, "cluster(s) sans Shielded Nodes / Secure Boot", "Shielded Nodes + Secure Boot")
}

// GKE-009
func gkeUpgrade(c *m.Ctx) *m.Verdict {
	return gke(c, func(cl j.V) *j.OMap {
		var issues []string
		if inS(cl.G("releaseChannel").GD("channel", "UNSPECIFIED"), "UNSPECIFIED", "") {
			issues = append(issues, "aucun canal")
		}
		for _, p := range cl.G("nodePools").L() {
			mg := p.G("management")
			if !mg.G("autoUpgrade").Truthy() {
				issues = append(issues, p.Req("name").Py()+" sans auto-upgrade")
			}
			if !mg.G("autoRepair").Truthy() {
				issues = append(issues, p.Req("name").Py()+" sans auto-repair")
			}
		}
		if len(issues) == 0 {
			return nil
		}
		return j.M("version", cl.GD("currentMasterVersion", ""), "détail", strings.Join(issues, ", "))
	}, "cluster(s) sans maintenance automatique complète", "maintenance automatique")
}

// GKE-010
func gkeDashboard(c *m.Ctx) *m.Verdict {
	return gke(c, func(cl j.V) *j.OMap {
		var out []string
		kd := cl.G("addonsConfig").G("kubernetesDashboard")
		if !kd.Nil() && !kd.G("disabled").Truthy() {
			out = append(out, "dashboard actif")
		}
		if cl.G("enableKubernetesAlpha").Truthy() {
			out = append(out, "cluster alpha")
		}
		return det(strings.Join(out, ", "))
	}, "cluster(s) concerné(s)", "ni dashboard ni alpha")
}

// GKE-011
func gkeBinauthz(c *m.Ctx) *m.Verdict {
	return gke(c, func(cl j.V) *j.OMap {
		ba := cl.G("binaryAuthorization")
		on := ba.G("enabled").Truthy() ||
			!inS(ba.GD("evaluationMode", "DISABLED"), "DISABLED", "EVALUATION_MODE_UNSPECIFIED")
		if on {
			return nil
		}
		return det("désactivé")
	}, "cluster(s) sans Binary Authorization", "Binary Authorization actif")
}

// GKE-012
func gkeSecretsEnc(c *m.Ctx) *m.Verdict {
	return gke(c, func(cl j.V) *j.OMap {
		if eqS(cl.P("databaseEncryption", "state"), "ENCRYPTED") {
			return nil
		}
		return det("non chiffrés (CMEK)")
	}, "cluster(s) sans chiffrement applicatif des secrets", "secrets chiffrés CMEK")
}

// GKE-013
func gkeLogging(c *m.Ctx) *m.Verdict {
	return gke(c, func(cl j.V) *j.OMap {
		comps := cl.P("loggingConfig", "componentConfig", "enableComponents")
		if eqS(cl.GD("loggingService", ""), "none") || (!comps.Nil() && !comps.Truthy()) {
			return det("journalisation désactivée")
		}
		if eqS(cl.GD("monitoringService", ""), "none") {
			return det("supervision désactivée")
		}
		return nil
	}, "cluster(s) sans journalisation/supervision", "journalisation et supervision actives")
}

// GKE-014
func gkeCOS(c *m.Ctx) *m.Verdict {
	return gke(c, func(cl j.V) *j.OMap {
		var pools []string
		for _, p := range cl.G("nodePools").L() {
			cfg := p.G("config")
			if !strings.HasPrefix(j.PyUpper(cfg.GD("imageType", "COS").Py()), "COS") && !autopilot(cl) {
				pools = append(pools, fmt.Sprintf("%s (%s)", p.Req("name").Py(), cfg.GD("imageType", "?").Py()))
			}
		}
		return det(strings.Join(pools, ", "))
	}, "cluster(s) avec pools hors COS", "COS")
}

// ===================================================================== SERVERLESS

func functions(c *m.Ctx) []j.V { return c.Get("functions.list").L() }

// runServices : _run(c) : services Cloud Run hors fonctions gen2.
func runServices(c *m.Ctx) []j.V {
	var out []j.V
	for _, s := range c.Get("run.services").L() {
		if !eqS(s.P("labels", "goog-managed-by"), "cloudfunctions") {
			out = append(out, s)
		}
	}
	return out
}

// fnIAMUnread : _fn_iam_unread(c, f) : clé illisible de la politique IAM d'une fonction ; gen2 : aussi celle du
// service Cloud Run sous-jacent, qui porte run.invoker. "" (None) si tout est lu.
func fnIAMUnread(c *m.Ctx, f j.V) string {
	k := "functions.iam:" + f.Req("name").Py()
	if c.St(k) != "ok" {
		return k
	}
	if svc := dget(dget(f, "serviceConfig").Or(j.NewMap()), "service"); svc.Truthy() && c.St("run.iam:"+svc.Py()) != "ok" {
		return "run.iam:" + svc.Py()
	}
	return ""
}

// listOrNone : _list_or_none(c, key) : liste collectée ; vide si l'API est désactivée (aucune ressource) ; None
// (V nil) si illisible.
func listOrNone(c *m.Ctx, key string) j.V {
	switch c.St(key) {
	case "api_off":
		return j.Of([]any{})
	case "ok":
		return c.Get(key).Or([]any{})
	}
	return j.V{}
}

// raiseMissing : raise Missing(k, c.st(k), c.res(k).get("error", "")).
func raiseMissing(c *m.Ctx, k string) {
	m.Raise(k, c.St(k), c.Res(k).GD("error", "").Str())
}

// internalEff : INTERNAL_EFF.
const internalEff = "réseaux internes uniquement"

// srvInternalNote : SRV_INTERNAL_NOTE.
const srvInternalNote = "Ingress interne (« réseaux internes uniquement ») : Internet n'atteint pas ces services, ils ne sont pas comptés comme publics. Toute ressource des réseaux VPC du projet ou du périmètre VPC-SC, et les services Google du projet (Pub/Sub, Cloud Scheduler, Eventarc…), peuvent pourtant les appeler sans authentification : un attaquant qui a pris pied dans le réseau s'en servirait pour progresser. Exiger l'IAM (rôle d'invocateur donné aux seuls comptes appelants), sauf si le service est destiné à tout le réseau interne."

// ingressEff : _ingress_eff : « Internet » (tout trafic), « réseaux internes uniquement » (ingress interne), sinon
// « via load balancer » (interne et load balancer : un load balancer externe le rend joignable depuis Internet).
func ingressEff(ing j.V, all, internal string) string {
	switch {
	case eqS(ing, all):
		return "Internet"
	case eqS(ing, internal):
		return internalEff
	}
	return "via load balancer"
}

// SRV-001
func srvFnPublic(c *m.Ctx) *m.Verdict {
	fns := functions(c)
	if len(fns) == 0 {
		return m.NA("Aucune fonction", nil)
	}
	var ev []any
	npub := 0 // lignes hors ingress interne (pub)
	for _, f := range fns {
		sc := dget(f, "serviceConfig").Or(j.NewMap())
		pubs := publicBindings(c.Opt("functions.iam:" + f.Req("name").Py()))
		if dget(sc, "service").Truthy() {
			pubs = append(pubs, publicBindings(c.Opt("run.iam:"+sc.Req("service").Py()))...)
		}
		if len(pubs) == 0 {
			continue
		}
		ing := dgetd(sc, "ingressSettings", "ALLOW_ALL")
		eff := ingressEff(ing, "ALLOW_ALL", "ALLOW_INTERNAL_ONLY")
		if eff != internalEff {
			npub++
		}
		ev = append(ev, m.R("fonction", lastV(f.Req("name")), "génération", f.GD("environment", ""),
			"accès", accessStr(pubs), "ingress", ing, "URL", dget(sc, "uri").Or(f.GD("url", "")), "effectif", eff))
	}
	var unread []string
	for _, f := range fns {
		if k := fnIAMUnread(c, f); k != "" {
			unread = append(unread, k)
		}
	}
	var notes []string
	if len(unread) > 0 {
		notes = []string{fmt.Sprintf("Politique IAM illisible pour %d fonction(s)", len(unread))}
	}
	if len(ev) == 0 && len(unread) > 0 { // une fonction illisible peut être publique : pas de verdict favorable
		raiseMissing(c, unread[0])
	}
	if npub < len(ev) {
		notes = append(notes, srvInternalNote)
	}
	if npub > 0 {
		return m.Fail(fmt.Sprintf("%d/%d fonction(s) publique(s)", npub, len(fns)), ev, notes)
	}
	if len(ev) > 0 {
		return m.Info(fmt.Sprintf("%d/%d fonction(s) sans authentification, joignable(s) seulement depuis les réseaux internes", len(ev), len(fns)), ev, notes)
	}
	return m.Pass(fmt.Sprintf("Aucune fonction publique sur %d", len(fns)), nil, notes)
}

// SRV-002
func srvRunPublic(c *m.Ctx) *m.Verdict {
	svcs := runServices(c)
	if len(svcs) == 0 {
		return m.NA("Aucun service Cloud Run", nil)
	}
	var ev []any
	npub := 0 // lignes hors ingress interne (pub)
	for _, s := range svcs {
		pubs := publicBindings(c.Opt("run.iam:" + s.Req("name").Py()))
		if s.G("invokerIamDisabled").Truthy() {
			pubs = append(pubs, pubRM{j.Of("invokerIamDisabled"), "tout le monde"})
		}
		if len(pubs) == 0 {
			continue
		}
		ing := s.GD("ingress", "INGRESS_TRAFFIC_ALL")
		eff := ingressEff(ing, "INGRESS_TRAFFIC_ALL", "INGRESS_TRAFFIC_INTERNAL_ONLY")
		if eff != internalEff {
			npub++
		}
		svc := lastV(s.Req("name"))
		parts := strings.Split(pyS(s.Req("name")), "/")
		if len(parts) < 4 {
			panic("IndexError: list index out of range")
		}
		ev = append(ev, m.R("service", svc, "région", parts[3], "accès", accessStr(pubs), "ingress", ing,
			"URL", s.GD("uri", ""), "effectif", eff))
	}
	unread := 0
	for _, s := range svcs {
		if c.St("run.iam:"+s.Req("name").Py()) != "ok" {
			unread++
		}
	}
	if unread == len(svcs) {
		c.Get("run.iam:" + svcs[0].Req("name").Py())
	}
	var notes []string
	if unread > 0 {
		notes = []string{fmt.Sprintf("Politique IAM illisible pour %d service(s)", unread)}
	}
	if fl := c.Res("run.services").G("failed_locations"); fl.Truthy() {
		notes = append(notes, fmt.Sprintf("%d région(s) Cloud Run non lues", fl.Len()))
	}
	if npub < len(ev) {
		notes = append(notes, srvInternalNote)
	}
	if npub > 0 {
		return m.Fail(fmt.Sprintf("%d/%d service(s) public(s)", npub, len(svcs)), ev, notes)
	}
	if len(ev) > 0 {
		return m.Info(fmt.Sprintf("%d/%d service(s) sans authentification, joignable(s) seulement depuis les réseaux internes", len(ev), len(svcs)), ev, notes)
	}
	return m.Pass(fmt.Sprintf("Aucun service public sur %d", len(svcs)), nil, notes)
}

// SRV-003
func srvEnv(c *m.Ctx) *m.Verdict {
	fns := c.Opt("functions.list")
	svcs := c.Opt("run.services")
	if fns.Nil() && svcs.Nil() {
		c.Get("functions.list")
	}
	var ev []any
	for _, f := range fns.L() {
		envs := []struct {
			scope string
			env   j.V
		}{{"exécution", f.P("serviceConfig", "environmentVariables")}, {"build", f.P("buildConfig", "environmentVariables")}}
		for _, e := range envs {
			for _, kv := range e.env.Items() {
				for _, h := range secrets.ScanKV(kv.K, strOrEmpty(kv.V)) {
					ev = append(ev, m.R("ressource", "fonction "+lastV(f.Req("name")), "variable", kv.K+" ("+e.scope+")",
						"type", h.Kind, "extrait", c.Redact(h.Value)))
				}
			}
		}
	}
	nRun := 0
	for _, s := range svcs.L() {
		if !fns.Nil() && eqS(dget(dget(s, "labels").Or(j.NewMap()), "goog-managed-by"), "cloudfunctions") {
			continue // service porteur d'une fonction 2e génération : variables déjà analysées avec la fonction
		}
		nRun++
		for _, ct := range s.P("template", "containers").L() {
			for _, e := range ct.G("env").L() {
				if !e.Has("value") {
					continue
				}
				for _, h := range secrets.ScanKV(e.GD("name", "").Str(), strOrEmpty(e.G("value"))) {
					ev = append(ev, m.R("ressource", "Cloud Run "+lastV(s.Req("name")), "variable", e.G("name"),
						"type", h.Kind, "extrait", c.Redact(h.Value)))
				}
			}
		}
	}
	nAE := 0
	for _, kr := range c.Sub("appengine.versions") {
		if !eqS(kr.V.G("status"), "ok") {
			continue
		}
		for _, v := range kr.V.G("data").L() {
			nAE++
			for _, kv := range v.G("envVariables").Items() {
				for _, h := range secrets.ScanKV(kv.K, strOrEmpty(kv.V)) {
					ev = append(ev, m.R("ressource", fmt.Sprintf("App Engine %s/%s", kr.K, v.G("id").Py()),
						"variable", kv.K, "type", h.Kind, "extrait", c.Redact(h.Value)))
				}
			}
		}
	}
	var notes []string
	if fns.Nil() {
		notes = append(notes, fmt.Sprintf("Fonctions non lues (%s)", c.St("functions.list")))
	}
	if svcs.Nil() {
		notes = append(notes, fmt.Sprintf("Services Cloud Run non lus (%s)", c.St("run.services")))
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d secret(s) potentiel(s)", len(ev)), ev, notes)
	}
	n := fns.Or([]any{}).Len() + nRun + nAE
	if n == 0 {
		return m.NA("Aucune fonction, service ni version App Engine", nil)
	}
	return m.Pass(fmt.Sprintf("Aucun secret détecté (%d ressource(s))", n), nil, notes)
}

// SRV-004
func srvDefaultSA(c *m.Ctx) *m.Verdict {
	fns, svcs := listOrNone(c, "functions.list"), listOrNone(c, "run.services")
	if fns.Nil() && svcs.Nil() {
		c.Get("functions.list")
	}
	var ev []any
	for _, f := range iterOr(fns) {
		sa := dgetd(dget(f, "serviceConfig").Or(j.NewMap()), "serviceAccountEmail", "")
		dflt := c.DefaultCESA()
		if eqS(dget(f, "environment"), "GEN_1") {
			dflt = c.DefaultAESA()
		}
		if inS(sa, "", dflt) {
			ev = append(ev, m.R("ressource", "fonction "+lastV(f.Req("name")), "compte de service", sa.Or(dflt+" (implicite)")))
		}
	}
	// services Cloud Run hors fonctions gen2 (déjà vues ci-dessus) ; liste vide si l'API Cloud Run est désactivée
	var run []j.V
	for _, x := range iterOr(svcs) {
		if !eqS(dget(dget(x, "labels").Or(j.NewMap()), "goog-managed-by"), "cloudfunctions") {
			run = append(run, x)
		}
	}
	for _, s := range run {
		sa := dgetd(dget(s, "template").Or(j.NewMap()), "serviceAccount", "")
		if inS(sa, "", c.DefaultCESA()) {
			ev = append(ev, m.R("ressource", "Cloud Run "+lastV(s.Req("name")),
				"compte de service", sa.Or(c.DefaultCESA()+" (implicite)")))
		}
	}
	var unread []string
	if fns.Nil() {
		unread = append(unread, "functions.list")
	}
	if svcs.Nil() {
		unread = append(unread, "run.services")
	}
	var notes []string
	if len(unread) > 0 {
		notes = []string{fmt.Sprintf("Inventaire illisible : %s (verdict partiel)", strings.Join(unread, ", "))}
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d ressource(s) avec SA par défaut", len(ev)), ev, notes)
	}
	if len(unread) > 0 { // l'autre moitié du périmètre n'a pas pu être lue : pas de verdict favorable
		raiseMissing(c, unread[0])
	}
	n := fns.Or([]any{}).Len() + svcs.Or([]any{}).Len()
	if n == 0 {
		return m.NA("Aucune fonction ni service", nil)
	}
	return m.Pass(fmt.Sprintf("SA dédiés sur les %d ressource(s)", n), nil, nil)
}

// SRV-005
func srvRuntime(c *m.Ctx) *m.Verdict {
	fns := functions(c)
	if len(fns) == 0 {
		return m.NA("Aucune fonction", nil)
	}
	now := lifecycle.Today(c.Now)
	var ev []any
	var known [][2]string
	for _, f := range fns {
		rt := f.G("buildConfig").GD("runtime", "")
		if rt.IsList() || rt.IsMap() { // FUNCTIONS_RUNTIMES.get(rt)
			panic("TypeError: unhashable type")
		}
		s, isStr := rt.X.(string) // clé non textuelle : .get(rt) -> None
		d, ok := lifecycle.FunctionsRuntimes[s]
		if !isStr || !ok {
			continue
		}
		known = append(known, [2]string{s, d})
		if d <= now {
			ev = append(ev, m.R("fonction", lastV(f.Req("name")), "runtime", rt, "déprécié depuis", d))
		}
	}
	notes := append([]string{"Calendrier des runtimes Cloud Run functions relevé le 2026-12-04."},
		lifecycle.SoonNote(c.Now, known)...)
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d/%d fonction(s) sur un runtime déprécié", len(ev), len(fns)), ev, notes)
	}
	rts := j.Set{}
	for _, f := range fns {
		rts.Add(pyS(f.G("buildConfig").GD("runtime", "?")))
	}
	return m.Pass("Runtimes : "+strings.Join(rts.Sorted(), ", "), nil, notes)
}

// ===================================================================== API KEYS

func apiKeys(c *m.Ctx) []j.V {
	var out []j.V
	for _, k := range c.Get("apikeys.keys").L() {
		if !k.G("deleteTime").Truthy() {
			out = append(out, k)
		}
	}
	return out
}

// keyRow : key_row(k) (colonnes supplémentaires ajoutées par l'appelant).
func keyRow(k j.V) *j.OMap {
	var cle any = k.G("displayName")
	if !k.G("displayName").Truthy() {
		cle = lastV(k.G("name"))
	}
	return m.R("clé", cle, "uid", head(k.GD("uid", ""), 13), "créée", head(k.G("createTime").Or(""), 10))
}

// Restrictions qui n'en sont pas (CIS 1.13 / 1.14) : un référent générique (*, *.TLD, *.TLD/*) ou une adresse
// « toutes IP » dans la liste autorisée ouvre la clé à tous ; la cible « Google Cloud APIs » couvre toutes les API.
var (
	wildcardReferrer = regexp.MustCompile(`^\*(\.[^./*]+)?(/\*)?$`)
	anyIPs           = j.SetOf("0.0.0.0", "0.0.0.0/0", "::", "::0", "::/0")
)

// keyAppGap : key_app_gap(k) : motif d'une clé sans restriction d'application effective ; "" si restreinte.
func keyAppGap(k j.V) string {
	r := k.G("restrictions").Or(j.NewMap())
	refs := r.G("browserKeyRestrictions").Or(j.NewMap()).G("allowedReferrers").Or([]any{})
	ips := r.G("serverKeyRestrictions").Or(j.NewMap()).G("allowedIps").Or([]any{})
	for _, x := range refs.L() {
		if s, ok := x.X.(string); ok && wildcardReferrer.MatchString(s) {
			return "référent générique (*, *.TLD)"
		}
	}
	for _, x := range ips.L() {
		if s, ok := x.X.(string); ok && anyIPs[s] {
			return "toutes les adresses IP (0.0.0.0/0, ::/0)"
		}
	}
	if refs.Truthy() || ips.Truthy() || r.G("androidKeyRestrictions").Or(j.NewMap()).G("allowedApplications").Truthy() ||
		r.G("iosKeyRestrictions").Or(j.NewMap()).G("allowedBundleIds").Truthy() {
		return ""
	}
	return "aucune restriction"
}

// keyAPIGap : key_api_gap(k) : motif d'une clé sans restriction d'API effective ; "" si restreinte.
func keyAPIGap(k j.V) string {
	targets := k.G("restrictions").Or(j.NewMap()).G("apiTargets").Or([]any{})
	if !targets.Truthy() {
		return "aucune restriction"
	}
	for _, t := range targets.L() {
		if t.Map() != nil && t.G("service").X == "cloudapis.googleapis.com" {
			return "Google Cloud APIs (toutes les API)"
		}
	}
	return ""
}

// KEY-001
func keyApp(c *m.Ctx) *m.Verdict {
	ks := apiKeys(c)
	if len(ks) == 0 {
		return m.NA("Aucune clé d'API", nil)
	}
	var ev []any
	for _, k := range ks {
		if g := keyAppGap(k); g != "" {
			r := keyRow(k)
			r.Set("motif", g)
			ev = append(ev, r)
		}
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d/%d clé(s) sans restriction d'application", len(ev), len(ks)), ev, nil)
	}
	return m.Pass(fmt.Sprintf("Les %d clé(s) ont une restriction d'application", len(ks)), nil, nil)
}

// KEY-002
func keyAPI(c *m.Ctx) *m.Verdict {
	ks := apiKeys(c)
	if len(ks) == 0 {
		return m.NA("Aucune clé d'API", nil)
	}
	var ev []any
	for _, k := range ks {
		if g := keyAPIGap(k); g != "" {
			r := keyRow(k)
			r.Set("motif", g)
			ev = append(ev, r)
		}
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d/%d clé(s) sans restriction d'API", len(ev), len(ks)), ev, nil)
	}
	return m.Pass(fmt.Sprintf("Les %d clé(s) sont restreintes à des API", len(ks)), nil, nil)
}

// KEY-003
func keyAge(c *m.Ctx) *m.Verdict {
	ks := apiKeys(c)
	if len(ks) == 0 {
		return m.NA("Aucune clé d'API", nil)
	}
	var ev []any
	for _, k := range ks {
		if d, ok := c.AgeDays(k.G("createTime").X); ok && d > 90 {
			r := keyRow(k)
			r.Set("âge (j)", d)
			ev = append(ev, r)
		}
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d/%d clé(s) de plus de 90 jours", len(ev), len(ks)), ev, nil)
	}
	return m.Pass(fmt.Sprintf("Les %d clé(s) ont moins de 90 jours", len(ks)), nil, nil)
}
