// Package compute : réseau VPC, exposition Internet, Compute Engine (portage de gcpaudit/checks/compute.py).
//
// INTERNET, SENSITIVE, port_ranges, covers, all_open et is_windows sont dans internal/checks/common ; le
// pare-feu effectif (NET-011) dans internal/fweff. Les autres aides sont portées ici (non exportées).
package compute

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"gcpaudit/internal/checks/common"
	"gcpaudit/internal/fweff"
	"gcpaudit/internal/j"
	m "gcpaudit/internal/model"
	"gcpaudit/internal/secrets"
)

func init() {
	m.Register("NET-001", netDefault)
	m.Register("NET-002", netLegacy)
	m.Register("NET-003", netSSH)
	m.Register("NET-004", netRDP)
	m.Register("NET-005", netSensitive)
	m.Register("NET-006", netAny)
	m.Register("NET-007", netFlow)
	m.Register("NET-008", netSSL)
	m.Register("NET-009", netDNSSEC)
	m.Register("NET-010", netRSASHA1)
	m.Register("NET-011", netExposure)
	m.Register("NET-012", netArmor)
	m.Register("CE-001", ceDefaultSA)
	m.Register("CE-002", ceDefaultFull)
	m.Register("CE-003", ceBlockKeys)
	m.Register("CE-004", ceOSLogin)
	m.Register("CE-005", ceSerial)
	m.Register("CE-006", ceIPFwd)
	m.Register("CE-007", ceShielded)
	m.Register("CE-008", cePublicIP)
	m.Register("CE-009", ceConfidential)
	m.Register("CE-010", ceDiskEnc)
	m.Register("CE-011", ceSecrets)
	m.Register("CE-012", ceProjectKeys)
}

// HIER_NOTE
const hierNote = "Les politiques de pare-feu hiérarchiques (organisation/dossier) ne sont pas évaluées : " +
	"contrôle manuel (gcloud compute firewall-policies list --organization=<ORG>)."

// FW_REMED : remédiation de NET-003 à NET-006 (déjà présente dans les métadonnées générées ; gardée pour
// vérification, voir parity_test.go).
const fwRemed = "Restreindre sourceRanges aux plages d'administration ou à la plage IAP 35.235.240.0/20 (IAP TCP " +
	"forwarding) : gcloud compute firewall-rules update <RÈGLE> --source-ranges=35.235.240.0/20 ; " +
	"ou supprimer la règle."

// ----------------------------------------------------------------- aides « à la Python »

// isStr : v == s (Python : faux si v n'est pas une chaîne).
func isStr(v j.V, s ...string) bool {
	x, ok := v.X.(string)
	if !ok {
		return false
	}
	return j.Contains(s, x)
}

// pstr : valeur sur laquelle Python appelle une méthode de chaîne (endswith, join...) : panique sinon,
// comme l'AttributeError / TypeError Python (le moteur la classe en « bug »).
func pstr(v j.V) string {
	if s, ok := v.X.(string); ok {
		return s
	}
	panic(fmt.Sprintf("TypeError: chaîne attendue, %s reçu", j.Repr(v.X)))
}

// orStr : (v or défaut) utilisé comme chaîne.
func orStr(v j.V, def string) string {
	if v.Truthy() {
		return pstr(v)
	}
	return def
}

// joinV : ", ".join(liste) (éléments chaînes, sinon TypeError).
func joinV(vs []j.V, sep string) string {
	parts := make([]string, len(vs))
	for i, v := range vs {
		parts[i] = pstr(v)
	}
	return strings.Join(parts, sep)
}

// key : identité d'une valeur hachable Python (élément d'ensemble, clé de dict).
func key(v j.V) string { return j.Repr(v.X) }

// keySet : set(liste) sur des valeurs quelconques.
func keySet(vs []j.V) j.Set {
	s := j.Set{}
	for _, v := range vs {
		s.Add(key(v))
	}
	return s
}

// pyFloat : float(x) Python.
func pyFloat(v j.V) float64 {
	switch {
	case v.IsNum():
		return v.Float()
	case v.IsBool():
		if v.IsTrue() {
			return 1
		}
		return 0
	case v.IsStr():
		f, err := strconv.ParseFloat(strings.TrimFunc(v.Str(), isSpace), 64)
		if err != nil {
			panic(fmt.Sprintf("ValueError: could not convert string to float: %s", j.Repr(v.X)))
		}
		return f
	}
	panic(fmt.Sprintf("TypeError: float() argument must be a string or a real number, not %s", j.Repr(v.X)))
}

// isSpace : str.isspace() Python (unicode.IsSpace + séparateurs \x1c-\x1f).
func isSpace(r rune) bool { return unicode.IsSpace(r) || (r >= 0x1c && r <= 0x1f) }

// isLineBreak : séparateurs de str.splitlines().
func isLineBreak(r rune) bool {
	switch r {
	case '\n', '\r', '\v', '\f', 0x1c, 0x1d, 0x1e, 0x85, 0x2028, 0x2029:
		return true
	}
	return false
}

// last : last(url) Python ((url or "").rstrip("/").rsplit("/", 1)[-1] ; AttributeError si non-chaîne).
func last(v j.V) string { return j.Last(orStr(v, "")) }

func yesno(b bool, yes, no string) string {
	if b {
		return yes
	}
	return no
}

// set : ajoute des colonnes (paires clé, valeur) à une ligne (dict.update / **kw).
func set(row *j.OMap, kv ...any) *j.OMap {
	for i := 0; i+1 < len(kv); i += 2 {
		row.Set(kv[i].(string), kv[i+1])
	}
	return row
}

// ----------------------------------------------------------------- aides pare-feu

// fmtPorts : fmt_ports(rule).
func fmtPorts(rule j.V) string {
	var parts []string
	for _, r := range common.PortRanges(rule) {
		switch {
		case r.P == "all":
			parts = append(parts, "tout")
		case !r.HasPorts:
			parts = append(parts, r.P)
		case r.Lo == 0 && r.Hi == 65535:
			parts = append(parts, r.P+":tout")
		case r.Lo == r.Hi:
			parts = append(parts, fmt.Sprintf("%s:%d", r.P, r.Lo))
		default:
			parts = append(parts, fmt.Sprintf("%s:%d-%d", r.P, r.Lo, r.Hi))
		}
	}
	return strings.Join(parts, ", ")
}

// targets : targets(rule).
func targets(rule j.V) string {
	if rule.G("targetTags").Truthy() {
		return "tags " + joinV(rule.Req("targetTags").L(), ", ")
	}
	if rule.G("targetServiceAccounts").Truthy() {
		return "SA " + joinV(rule.Req("targetServiceAccounts").L(), ", ")
	}
	return "toutes les instances"
}

// fromInternet : INTERNET & set(r.get("sourceRanges", []) or []).
func fromInternet(r j.V) bool {
	return len(common.Internet.Inter(keyStrs(r.G("sourceRanges").L()))) > 0
}

// keyStrs : ensemble des chaînes d'une liste (les non-chaînes ne peuvent égaler une chaîne).
func keyStrs(vs []j.V) j.Set {
	s := j.Set{}
	for _, v := range vs {
		if v.IsStr() {
			s.Add(v.Str())
		}
	}
	return s
}

func ingressOn(r j.V) bool {
	return isStr(r.GD("direction", "INGRESS"), "INGRESS") && !r.G("disabled").Truthy()
}

// internetAllow : internet_allow(c) -> (allow, deny).
func internetAllow(c *m.Ctx) (allow, deny []j.V) {
	fw := c.Get("compute.firewalls").L()
	for _, r := range fw {
		if ingressOn(r) && r.G("allowed").Truthy() && fromInternet(r) {
			allow = append(allow, r)
		}
	}
	for _, r := range fw {
		if ingressOn(r) && r.G("denied").Truthy() && fromInternet(r) &&
			!r.G("targetTags").Truthy() && !r.G("targetServiceAccounts").Truthy() {
			deny = append(deny, r)
		}
	}
	return allow, deny
}

// famsOf : fams_of(rule) : familles d'adresses Internet d'une règle : v4 (0.0.0.0/0), v6 (::/0).
func famsOf(rule j.V) j.Set {
	src := rule.GD("sourceRanges", []any{}).Or([]any{})
	out := j.Set{}
	for _, fx := range [][2]string{{"v4", "0.0.0.0/0"}, {"v6", "::/0"}} {
		if src.In(fx[1]) {
			out.Add(fx[0])
		}
	}
	return out
}

// pyNum : valeur numérique Python (nombre ou booléen).
func pyNum(v j.V) (float64, bool) {
	if v.IsNum() || v.IsBool() {
		return v.Float(), true
	}
	return 0, false
}

// le : a <= b Python (nombres ou chaînes ; TypeError sinon).
func le(a, b j.V) bool {
	fa, oka := pyNum(a)
	fb, okb := pyNum(b)
	if oka && okb {
		return fa <= fb
	}
	sa, oka := a.X.(string)
	sb, okb := b.X.(string)
	if oka && okb {
		return sa <= sb
	}
	panic(fmt.Sprintf("TypeError: '<=' entre %s et %s", j.Repr(a.X), j.Repr(b.X)))
}

// blocks : _blocks(deny, rule, fam) : règles deny Internet (toutes instances, même réseau, famille fam)
// prioritaires sur la règle allow : priorité numérique inférieure ou égale (à priorité égale, le refus l'emporte).
func blocks(deny []j.V, rule j.V, fam string) []j.V {
	pr := rule.GD("priority", 1000)
	var out []j.V
	for _, d := range deny {
		if j.Eq(d.G("network").X, rule.G("network").X) && le(d.GD("priority", 1000), pr) && famsOf(d)[fam] {
			out = append(out, d)
		}
	}
	return out
}

// shadowed : shadowed(rule, deny, port, proto) : vrai si des règles deny Internet prioritaires bloquent ce port
// pour toutes les familles d'adresses Internet (IPv4, IPv6) ouvertes par la règle allow (familles triées).
func shadowed(rule j.V, deny []j.V, port int, proto string) bool {
	fams := famsOf(rule)
	if len(fams) == 0 {
		return false
	}
	for _, f := range fams.Sorted() {
		hit := false
		for _, d := range blocks(deny, rule, f) {
			if common.Covers(d, port, proto) {
				hit = true
				break
			}
		}
		if !hit {
			return false
		}
	}
	return true
}

// seg : segment de ports (bas, haut).
type seg = [2]int

// subtract : _subtract(lo, hi, cuts) : segments de [lo, hi] hors des coupes (triées).
func subtract(lo, hi int, cuts []seg) []seg {
	segs := []seg{{lo, hi}}
	for _, c := range cuts {
		clo, chi := c[0], c[1]
		var nxt []seg
		for _, s := range segs {
			a, b := s[0], s[1]
			if chi < a || clo > b {
				nxt = append(nxt, s)
				continue
			}
			if a < clo {
				nxt = append(nxt, seg{a, clo - 1})
			}
			if chi < b {
				nxt = append(nxt, seg{chi + 1, b})
			}
		}
		segs = nxt
	}
	return segs
}

// openRanges : open_ranges(rule, deny, fams) : [(proto, lo, hi)] ouverts par la règle allow pour au moins une
// famille de fams, après retrait des plages bloquées par des deny Internet prioritaires (même protocole, ou
// « all »).
func openRanges(rule j.V, deny []j.V, fams j.Set) []common.Range {
	var out []common.Range
	for _, r := range common.PortRanges(rule) {
		segs := map[seg]bool{} // segs = set() (protocole à ports)
		whole := false         // segs.add((lo, hi)) : protocole « all » ou sans ports
		for _, fam := range fams.Sorted() {
			var dr []common.Range
			for _, d := range blocks(deny, rule, fam) {
				dr = append(dr, common.PortRanges(d)...)
			}
			if hasProto(dr, "all") {
				continue
			}
			if r.P == "all" || !r.HasPorts {
				if !hasProto(dr, r.P) {
					whole = true
				}
				continue
			}
			var cuts []seg
			for _, d := range dr {
				if d.P == r.P && d.HasPorts {
					cuts = append(cuts, seg{d.Lo, d.Hi})
				}
			}
			sortSegs(cuts)
			for _, x := range subtract(r.Lo, r.Hi, cuts) {
				segs[x] = true
			}
		}
		if whole { // seul élément possible de segs : _merge le renvoie tel quel ((0, 65535) ou (None, None))
			out = append(out, r)
			continue
		}
		for _, x := range mergeSegs(segs) {
			out = append(out, common.Range{P: r.P, Lo: x[0], Hi: x[1], HasPorts: true})
		}
	}
	return out
}

// mergeSegs : _merge(segs) : union des plages ouvertes sur les différentes familles : plages triées, fusionnées si
// elles se chevauchent ou se touchent.
func mergeSegs(segs map[seg]bool) []seg {
	l := make([]seg, 0, len(segs))
	for x := range segs {
		l = append(l, x)
	}
	sortSegs(l)
	var out []seg
	for _, x := range l {
		if n := len(out); n > 0 && x[0] <= out[n-1][1]+1 {
			out[n-1][1] = max(out[n-1][1], x[1])
		} else {
			out = append(out, x)
		}
	}
	return out
}

// sortSegs : sorted(liste de couples) (ordre lexicographique).
func sortSegs(l []seg) {
	sort.Slice(l, func(a, b int) bool {
		if l[a][0] != l[b][0] {
			return l[a][0] < l[b][0]
		}
		return l[a][1] < l[b][1]
	})
}

func hasProto(rs []common.Range, p string) bool {
	for _, r := range rs {
		if r.P == p {
			return true
		}
	}
	return false
}

// sharedVPCRe : projet du réseau d'une interface (/projects/<p>/global/networks/).
var sharedVPCRe = regexp.MustCompile(`/projects/([^/]+)/global/networks/`)

// sharedVPCHosts : shared_vpc_hosts(c) : projets hôtes Shared VPC des interfaces des VM (réseaux d'un autre projet).
func sharedVPCHosts(c *m.Ctx) []string {
	hosts := j.Set{}
	for _, i := range c.Opt("compute.instances").L() {
		for _, n := range i.G("networkInterfaces").L() {
			if sm := sharedVPCRe.FindStringSubmatch(orStr(n.G("network"), "")); sm != nil && sm[1] != c.P {
				hosts.Add(sm[1])
			}
		}
	}
	return hosts.Sorted()
}

// sharedVPCNA : shared_vpc_na(c) : NA si le projet n'a aucun réseau propre mais des VM sur un Shared VPC (pare-feu
// dans le projet hôte) ; nil sinon.
func sharedVPCNA(c *m.Ctx) *m.Verdict {
	if hosts := sharedVPCHosts(c); len(hosts) > 0 && !c.Opt("compute.networks").Truthy() {
		return m.NA(fmt.Sprintf("Projet de service Shared VPC (hôte : %s) : les règles de pare-feu sont dans le "+
			"projet hôte, à auditer avec lui", strings.Join(hosts, ", ")), nil)
	}
	return nil
}

// orNA : « shared_vpc_na(c) or PASS(...) » (le PASS n'est construit que si nécessaire).
func orNA(na *m.Verdict, pass func() *m.Verdict) *m.Verdict {
	if na != nil {
		return na
	}
	return pass()
}

// fwRow : fw_row(r, extra).
func fwRow(r j.V, extra ...any) *j.OMap {
	src := keyStrs(r.GD("sourceRanges", []any{}).L())
	row := m.R("règle", r.G("name"), "réseau", last(r.G("network")), "ports", fmtPorts(r),
		"source", strings.Join(common.Internet.Inter(src).Sorted(), ", "), "cibles", targets(r),
		"priorité", r.GD("priority", 1000),
		"journalisation", yesno(r.G("logConfig").G("enable").Truthy(), "oui", "non"))
	return set(row, extra...)
}

// exposedVMs : exposed_vms(c, rule) : VM à IP publique visées par une règle Internet (réseau, tags ou comptes de
// service cibles, famille d'adresses de la règle), nœuds GKE compris ; ok=false si l'inventaire est incomplet
// (instances illisibles ou lues en partie, projet hôte Shared VPC, statut du projet illisible).
func exposedVMs(c *m.Ctx, rule j.V) ([]string, bool) {
	inst := c.Res("compute.instances")
	if inst.G("status").Str() != "ok" || inst.G("truncated").Truthy() || inst.G("unreachable").Truthy() ||
		inst.G("failed_locations").Truthy() {
		return nil, false
	}
	if c.St("compute.project") != "ok" || j.Eq(c.Opt("compute.project").G("xpnProjectStatus").X, "HOST") {
		return nil, false
	}
	fams := famsOf(rule)
	out := []string{}
	for _, i := range c.Instances(true) {
		tags := keySet(i.G("tags").G("items").L())
		sas := j.Set{}
		for _, s := range i.G("serviceAccounts").L() {
			sas.Add(key(s.G("email")))
		}
		for _, nic := range i.G("networkInterfaces").L() {
			if !j.Eq(rule.G("network").X, nic.G("network").X) {
				continue
			}
			if rule.G("targetTags").Truthy() && len(tags.Inter(keySet(rule.Req("targetTags").L()))) == 0 {
				continue
			}
			if rule.G("targetServiceAccounts").Truthy() && len(sas.Inter(keySet(rule.Req("targetServiceAccounts").L()))) == 0 {
				continue
			}
			ip4, ip6 := false, false
			for _, ac := range nic.G("accessConfigs").L() {
				if ac.G("natIP").Truthy() {
					ip4 = true
				}
			}
			for _, ac := range nic.G("ipv6AccessConfigs").L() {
				if ac.G("externalIpv6").Truthy() {
					ip6 = true
				}
			}
			if (fams.Has("v4") && ip4) || (fams.Has("v6") && ip6) {
				out = append(out, i.Req("name").Py())
				break
			}
		}
	}
	return out, true
}

// exposedLabel : colonne « VM exposées » : noms, « aucune », ou « inconnu » (inventaire incomplet).
func exposedLabel(c *m.Ctx, rule j.V) string {
	vms, ok := exposedVMs(c, rule)
	if !ok {
		return "inconnu"
	}
	if len(vms) == 0 {
		return "aucune"
	}
	names := j.Set{}
	names.Add(vms...)
	return strings.Join(names.Sorted(), ", ")
}

// fwNotes : fw_notes(c).
func fwNotes(c *m.Ctx) []string {
	n := []string{hierNote}
	if len(c.Sub("compute.eff_fw")) > 0 {
		n[0] = "Contrôle au niveau des règles VPC ; politiques hiérarchiques et réseau : voir NET-013, exposition effective : NET-011."
	}
	if hosts := sharedVPCHosts(c); len(hosts) > 0 {
		n = append(n, fmt.Sprintf("VM rattachées au Shared VPC de %s : leurs règles de pare-feu sont dans le projet "+
			"hôte et ne sont pas évaluées ici.", strings.Join(hosts, ", ")))
	}
	if pols := c.Opt("compute.network_fw_policies"); pols.Truthy() {
		n = append(n, fmt.Sprintf("%d politique(s) de pare-feu réseau (firewallPolicies) présentes, non évaluées.", pols.Len()))
	}
	return n
}

// portCheck : _port_check(c, port, name).
func portCheck(c *m.Ctx, port int, name string) *m.Verdict {
	allow, deny := internetAllow(c)
	var ev []any
	for _, r := range allow {
		if common.Covers(r, port, "tcp") && !shadowed(r, deny, port, "tcp") {
			ev = append(ev, fwRow(r, "VM exposées", exposedLabel(c, r)))
		}
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d règle(s) autorisant %s (%d/tcp) depuis Internet", len(ev), name, port), ev, fwNotes(c))
	}
	return orNA(sharedVPCNA(c), func() *m.Verdict {
		return m.Pass(fmt.Sprintf("Aucune règle VPC n'autorise %s depuis 0.0.0.0/0", name), nil, fwNotes(c))
	})
}

// ----------------------------------------------------------------- RÉSEAU

// NET-001
func netDefault(c *m.Ctx) *m.Verdict {
	nets := c.Get("compute.networks")
	var d []j.V
	for _, n := range nets.L() {
		if isStr(n.G("name"), "default") {
			d = append(d, n)
		}
	}
	if len(d) > 0 {
		var rules []string
		for _, r := range c.Opt("compute.firewalls").L() {
			if strings.HasSuffix(pstr(r.GD("network", "")), "/default") {
				rules = append(rules, pstr(r.Req("name")))
			}
		}
		return m.Fail("Réseau default présent", []any{m.R("réseau", "default",
			"mode", yesno(d[0].G("autoCreateSubnetworks").Truthy(), "auto", "custom"),
			"règles associées", strings.Join(rules, ", "))}, nil)
	}
	if nets.Truthy() {
		return m.Pass(fmt.Sprintf("%d réseau(x), aucun nommé default", nets.Len()), nil, nil)
	}
	return m.NA("Aucun réseau VPC", nil)
}

// NET-002
func netLegacy(c *m.Ctx) *m.Verdict {
	nets := c.Get("compute.networks")
	var ev []any
	for _, n := range nets.L() {
		if n.G("IPv4Range").Truthy() {
			ev = append(ev, m.R("réseau", n.Req("name"), "plage", n.G("IPv4Range")))
		}
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d réseau(x) legacy", len(ev)), ev, nil)
	}
	if nets.Truthy() {
		return m.Pass("Aucun réseau legacy", nil, nil)
	}
	return m.NA("Aucun réseau VPC", nil)
}

// NET-003
func netSSH(c *m.Ctx) *m.Verdict { return portCheck(c, 22, "SSH") }

// NET-004
func netRDP(c *m.Ctx) *m.Verdict { return portCheck(c, 3389, "RDP") }

// NET-005
func netSensitive(c *m.Ctx) *m.Verdict {
	allow, deny := internetAllow(c)
	var ev []any
	for _, r := range allow {
		var hit []string
		for _, s := range common.SensitiveList {
			if common.Covers(r, s.Port, "tcp") && !shadowed(r, deny, s.Port, "tcp") {
				hit = append(hit, fmt.Sprintf("%d/%s", s.Port, s.Name))
			}
		}
		if len(hit) > 0 && !common.AllOpen(r) {
			ev = append(ev, fwRow(r, "services", strings.Join(hit, ", "), "VM exposées", exposedLabel(c, r)))
		}
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d règle(s) exposant des ports sensibles", len(ev)), ev,
			append(fwNotes(c), "Les règles « tout trafic » sont traitées par NET-006."))
	}
	return orNA(sharedVPCNA(c), func() *m.Verdict {
		return m.Pass("Aucun port sensible exposé par une règle à ports explicites", nil, fwNotes(c))
	})
}

// NET-006
func netAny(c *m.Ctx) *m.Verdict {
	allow, deny := internetAllow(c)
	var every []j.V
	for _, r := range allow {
		if common.AllOpen(r) {
			every = append(every, r)
		}
	}
	// règle entièrement masquée par des deny Internet prioritaires (toutes instances, toutes ses familles) : sans effet
	var ev []any
	for _, r := range every {
		if len(openRanges(r, deny, famsOf(r))) > 0 {
			ev = append(ev, fwRow(r, "VM exposées", exposedLabel(c, r)))
		}
	}
	notes := fwNotes(c)
	if len(ev) < len(every) {
		notes = append(notes, fmt.Sprintf("%d règle(s) « tout trafic » entièrement bloquée(s) par des règles deny "+
			"prioritaires : sans effet, non retenue(s).", len(every)-len(ev)))
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d règle(s) ouvrant tous les ports depuis Internet", len(ev)), ev, notes)
	}
	return orNA(sharedVPCNA(c), func() *m.Verdict {
		return m.Pass("Aucune règle « tout trafic » depuis Internet", nil, notes)
	})
}

// NET-007
func netFlow(c *m.Ctx) *m.Verdict {
	var subs []j.V
	for _, s := range c.Get("compute.subnetworks").L() {
		if isStr(s.GD("purpose", "PRIVATE"), "PRIVATE", "PRIVATE_RFC_1918") {
			subs = append(subs, s)
		}
	}
	if len(subs) == 0 {
		return m.NA("Aucun sous-réseau", nil)
	}
	var off []any
	strict := 0
	for _, s := range subs {
		lc := s.G("logConfig").Or(j.NewMap())
		on := lc.G("enable").Or(s.G("enableFlowLogs"))
		if !on.Truthy() {
			off = append(off, m.R("sous-réseau", s.Req("name"), "région", last(s.G("region")),
				"réseau", last(s.G("network")), "plage", s.G("ipCidrRange")))
		} else if isStr(lc.G("aggregationInterval"), "INTERVAL_5_SEC") && pyFloat(lc.GD("flowSampling", 0)) == 1.0 &&
			isStr(lc.G("metadata"), "INCLUDE_ALL_METADATA") && !lc.G("filterExpr").Truthy() {
			strict++
		}
	}
	var notes []string
	if k := len(subs) - len(off) - strict; k != 0 {
		notes = []string{fmt.Sprintf("%d sous-réseau(x) avec flow logs actifs mais paramétrage différent du "+
			"CIS strict (5 s, échantillonnage 1, toutes métadonnées)", k)}
	}
	if len(off) > 0 {
		return m.Fail(fmt.Sprintf("%d/%d sous-réseau(x) sans flow logs", len(off), len(subs)), off, notes)
	}
	return m.Pass(fmt.Sprintf("Flow logs actifs sur les %d sous-réseau(x)", len(subs)), nil, notes)
}

// NET-008
func netSSL(c *m.Ctx) *m.Verdict {
	proxies := append([]j.V{}, c.Get("compute.target_https_proxies").L()...)
	proxies = append(proxies, c.Get("compute.target_ssl_proxies").L()...)
	if len(proxies) == 0 {
		return m.NA("Aucun proxy HTTPS / SSL", nil)
	}
	pols := map[string]j.V{}
	for _, p := range c.Get("compute.ssl_policies").L() {
		pols[key(p.G("selfLink"))] = p
	}
	var ev []any
	ok := 0
	for _, px := range proxies {
		sp := px.G("sslPolicy")
		why, known := "", true // known=false : why = None (politique non lisible : pas de conclusion)
		switch pol, found := pols[key(sp)]; {
		case !sp.Truthy():
			why = "aucune politique (défaut : COMPATIBLE, TLS 1.0)"
		case !found:
			known = false
		default:
			prof, mtls := pol.GD("profile", "COMPATIBLE"), pol.GD("minTlsVersion", "TLS_1_0")
			var weak []string
			for _, f := range pol.G("enabledFeatures").L() {
				if fs := pstr(f); strings.HasPrefix(fs, "TLS_RSA_") || strings.Contains(fs, "3DES") {
					weak = append(weak, fs)
				}
			}
			switch {
			case isStr(prof, "COMPATIBLE") || isStr(mtls, "TLS_1_0", "TLS_1_1"):
				why = fmt.Sprintf("profil %s, TLS min %s", prof.Py(), mtls.Py())
			case isStr(prof, "CUSTOM") && len(weak) > 0:
				why = "suites faibles : " + strings.Join(weak, ", ")
			}
		}
		if why != "" {
			pname := last(sp)
			if pname == "" {
				pname = "—"
			}
			ev = append(ev, m.R("proxy", px.Req("name"), "politique", pname, "problème", why))
		} else if known {
			ok++
		}
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d/%d proxy(s) avec TLS faible", len(ev), len(proxies)), ev, nil)
	}
	return m.Pass(fmt.Sprintf("%d proxy(s) avec politique TLS robuste", ok), nil, nil)
}

// NET-009
func netDNSSEC(c *m.Ctx) *m.Verdict {
	var zones []j.V
	for _, z := range c.Get("dns.zones").L() {
		if isStr(z.GD("visibility", "public"), "public") {
			zones = append(zones, z)
		}
	}
	if len(zones) == 0 {
		return m.NA("Aucune zone DNS publique", nil)
	}
	var ev []any
	for _, z := range zones {
		if !isStr(z.G("dnssecConfig").GD("state", "off"), "on") {
			ev = append(ev, m.R("zone", z.Req("name"), "domaine", z.G("dnsName")))
		}
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d/%d zone(s) publique(s) sans DNSSEC", len(ev), len(zones)), ev, nil)
	}
	return m.Pass(fmt.Sprintf("DNSSEC actif sur les %d zone(s) publique(s)", len(zones)), nil, nil)
}

// NET-010
func netRSASHA1(c *m.Ctx) *m.Verdict {
	var zones []j.V
	for _, z := range c.Get("dns.zones").L() {
		if isStr(z.G("dnssecConfig").G("state"), "on") {
			zones = append(zones, z)
		}
	}
	if len(zones) == 0 {
		return m.NA("Aucune zone avec DNSSEC actif", nil)
	}
	var ev []any
	names := j.Set{}
	for _, z := range zones {
		for _, ks := range z.G("dnssecConfig").G("defaultKeySpecs").L() {
			if j.PyLower(ks.GD("algorithm", "").Py()) == "rsasha1" {
				ev = append(ev, m.R("zone", z.Req("name"), "type de clé", ks.G("keyType"), "algorithme", "rsasha1"))
				names.Add(key(z.Req("name")))
			}
		}
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d zone(s) utilisant RSASHA1", len(names)), ev, nil)
	}
	return m.Pass("Aucune zone DNSSEC en RSASHA1", nil, nil)
}

type effKey struct{ zone, name, nic string }

// effEntries : eff_entries(c) (checks/extra.py) sous forme de dict {(zone, instance, nic): réponse}.
func effEntries(c *m.Ctx) map[effKey]j.V {
	out := map[effKey]j.V{}
	for _, kv := range c.Sub("compute.eff_fw") {
		if !isStr(kv.V.G("status"), "ok") {
			continue
		}
		p := strings.Split(kv.K, "/")
		if len(p) != 3 {
			panic(fmt.Sprintf("ValueError: too many/not enough values to unpack (%s)", kv.K))
		}
		out[effKey{p[0], p[1], p[2]}] = kv.V.G("data").Or(j.NewMap())
	}
	return out
}

// evaluatorFor : evaluator_for(c, inst, nic_name, eff) (checks/extra.py).
func evaluatorFor(c *m.Ctx, inst, nicName, eff j.V) *fweff.Evaluator {
	nic := j.Of(j.NewMap())
	for _, n := range inst.G("networkInterfaces").L() {
		if j.Eq(n.GD("name", "nic0").X, nicName.X) {
			nic = n
			break
		}
	}
	nets := map[string]j.V{}
	for _, n := range c.Opt("compute.networks").L() {
		nets[key(n.G("selfLink"))] = n
	}
	order := nets[key(nic.G("network"))].GD("networkFirewallPolicyEnforcementOrder", "AFTER_CLASSIC_FIREWALL")
	var sas []string // un e-mail None ne peut égaler aucun SA cible
	for _, s := range inst.G("serviceAccounts").L() {
		if e := s.G("email"); e.IsStr() {
			sas = append(sas, e.Str())
		}
	}
	return fweff.New(eff, sas, nic.GD("network", "").Str(), order.Str())
}

// sameRanges : égalité de listes de plages (rem == port_ranges(r)).
func sameRanges(a, b []common.Range) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// NET-011
func netExposure(c *m.Ctx) *m.Verdict {
	allow, deny := internetAllow(c)
	effs := effEntries(c)
	var ev []any
	nEff, reach := 0, 0
	for _, i := range c.Instances(true) {
		tags := keySet(i.G("tags").G("items").L())
		sas := j.Set{}
		for _, s := range i.G("serviceAccounts").L() {
			sas.Add(key(s.G("email")))
		}
		for _, nic := range i.G("networkInterfaces").L() {
			var ip4, ip6 []j.V
			for _, ac := range nic.G("accessConfigs").L() {
				if ac.G("natIP").Truthy() {
					ip4 = append(ip4, ac.G("natIP"))
				}
			}
			for _, ac := range nic.G("ipv6AccessConfigs").L() {
				if ac.G("externalIpv6").Truthy() {
					ip6 = append(ip6, ac.G("externalIpv6"))
				}
			}
			ips := append(append([]j.V{}, ip4...), ip6...)
			if len(ips) == 0 {
				continue
			}
			fams := j.Set{} // familles d'adresses des IP publiques de l'interface
			if len(ip4) > 0 {
				fams.Add("v4")
			}
			if len(ip6) > 0 {
				fams.Add("v6")
			}
			zone, name, nicName := last(i.G("zone")), i.Req("name"), nic.GD("name", "nic0")
			var eff j.V
			found := false
			if name.IsStr() && nicName.IsStr() { // les clés des réponses effectives sont des chaînes
				eff, found = effs[effKey{zone, name.Str(), nicName.Str()}]
			}
			var open []string
			var src string
			if found {
				nEff++
				opened, everything := evaluatorFor(c, i, nicName, eff).OpenPortsFams(common.SensitivePorts(), fams)
				if everything != "" {
					open = []string{fmt.Sprintf("TOUS PORTS (%s)", everything)}
				} else {
					var labs []string
					by := map[string][]string{}
					for _, o := range opened {
						if _, ok := by[o.Rule]; !ok {
							labs = append(labs, o.Rule)
						}
						by[o.Rule] = append(by[o.Rule], fmt.Sprintf("%s:%d", o.Proto, o.Port))
					}
					for _, k := range labs {
						open = append(open, fmt.Sprintf("%s (%s)", strings.Join(by[k], ", "), k))
					}
				}
				src = "effectif"
			} else {
				for _, r := range allow {
					if !j.Eq(r.G("network").X, nic.G("network").X) {
						continue
					}
					if r.G("targetTags").Truthy() && len(tags.Inter(keySet(r.Req("targetTags").L()))) == 0 {
						continue
					}
					if r.G("targetServiceAccounts").Truthy() && len(sas.Inter(keySet(r.Req("targetServiceAccounts").L()))) == 0 {
						continue
					}
					rf := famsOf(r).Inter(fams)
					if len(rf) == 0 {
						continue // règle Internet d'une autre famille d'adresses que les IP de l'interface
					}
					rem := openRanges(r, deny, rf)
					if common.AllOpen(r) && sameRanges(rem, common.PortRanges(r)) {
						open = append(open, fmt.Sprintf("TOUT (%s)", r.Req("name").Py()))
						continue
					}
					var ports []string
					for _, p := range rem {
						switch {
						case p.P == "all":
							ports = append(ports, "tout")
						case !p.HasPorts:
							ports = append(ports, p.P)
						case p.Hi != p.Lo:
							ports = append(ports, fmt.Sprintf("%s:%d-%d", p.P, p.Lo, p.Hi))
						default:
							ports = append(ports, fmt.Sprintf("%s:%d", p.P, p.Lo))
						}
					}
					if len(ports) > 0 {
						open = append(open, fmt.Sprintf("%s (%s)", strings.Join(ports, ", "), r.Req("name").Py()))
					}
				}
				src = "règles VPC seules"
			}
			reachable := strings.Join(open, " ; ")
			if reachable == "" {
				reachable = "aucun"
			} else {
				reach++
			}
			ev = append(ev, m.R("instance", name, "zone", zone, "état", i.G("status"), "IP publique", joinV(ips, ", "),
				"ports ouverts depuis Internet", reachable, "évaluation", src, "nœud GKE", yesno(m.IsGKENode(i), "oui", "non")))
		}
	}
	if len(ev) == 0 {
		return m.Info("Aucune VM avec IP publique", nil, nil)
	}
	var notes []string
	if nEff < len(ev) {
		notes = []string{fmt.Sprintf("%d interface(s) évaluée(s) sur les seules règles VPC (pare-feu effectif non lu) : ",
			len(ev)-nEff) + hierNote}
	}
	if nEff > 0 {
		notes = append(notes, "Pare-feu effectif : politiques hiérarchiques → règles VPC → politiques réseau ; ports testés : "+
			"ports des règles allow, ports sensibles, 22/80/443/3389, échantillon de ports hauts et UDP courants.")
	}
	return m.Info(fmt.Sprintf("%d interface(s) à IP publique, dont %d joignable(s) sur au moins un port", len(ev), reach), ev, notes)
}

// NET-012
func netArmor(c *m.Ctx) *m.Verdict {
	var bs []j.V
	for _, b := range c.Get("compute.backend_services").L() {
		if isStr(b.G("loadBalancingScheme"), "EXTERNAL", "EXTERNAL_MANAGED") && isStr(b.GD("protocol", "HTTP"), "HTTP", "HTTPS", "HTTP2") {
			bs = append(bs, b)
		}
	}
	if len(bs) == 0 {
		return m.NA("Aucun backend HTTP(S) externe", nil)
	}
	var ev []any
	for _, b := range bs {
		if !b.G("securityPolicy").Truthy() {
			ev = append(ev, m.R("backend", b.Req("name"), "schéma", b.G("loadBalancingScheme"), "protocole", b.G("protocol")))
		}
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d/%d backend(s) externe(s) sans Cloud Armor", len(ev), len(bs)), ev, nil)
	}
	return m.Pass(fmt.Sprintf("Cloud Armor présent sur les %d backend(s) externe(s)", len(bs)), nil, nil)
}

// ----------------------------------------------------------------- COMPUTE

// instRow : inst_row(i, **kw).
func instRow(i j.V, kw ...any) *j.OMap {
	return set(m.R("instance", i.Req("name"), "zone", last(i.G("zone")), "état", i.GD("status", "")), kw...)
}

// osLogin : os_login(c, i) : OS Login effectif d'une VM : métadonnée enable-oslogin (instance > projet), seule lue
// par l'agent invité. La contrainte compute.requireOsLogin pose enable-oslogin=TRUE sur les nouveaux projets et
// interdit ensuite de le désactiver, mais ne modifie pas les valeurs déjà posées ni les projets existants.
func osLogin(c *m.Ctx, i j.V) (bool, string) {
	return c.EffMetaBool(i, "enable-oslogin", false)
}

// osLoginConstraintNote : oslogin_constraint_note(c).
func osLoginConstraintNote(c *m.Ctx) []string {
	if v, ok := c.Orgpol("compute.requireOsLogin"); ok && v {
		return []string{"Contrainte compute.requireOsLogin appliquée : elle active OS Login sur les nouveaux projets et " +
			"empêche de le désactiver, mais ne corrige pas les valeurs enable-oslogin=FALSE déjà posées ni les " +
			"projets existants sans métadonnée."}
	}
	return nil
}

// linuxVMs : [i for i in vms(c) if not is_windows(i)].
func linuxVMs(c *m.Ctx) []j.V {
	var out []j.V
	for _, i := range c.Instances(false) {
		if !common.IsWindows(i) {
			out = append(out, i)
		}
	}
	return out
}

// CE-001
func ceDefaultSA(c *m.Ctx) *m.Verdict {
	v := c.Instances(false)
	if len(v) == 0 {
		return m.NA("Aucune VM (hors nœuds GKE)", nil)
	}
	var ev []any
	for _, i := range v {
		for _, s := range i.G("serviceAccounts").L() {
			if isStr(s.G("email"), c.DefaultCESA()) {
				ev = append(ev, instRow(i, "compte de service", s.G("email")))
			}
		}
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d/%d VM avec le SA par défaut", len(ev), len(v)), ev, nil)
	}
	return m.Pass(fmt.Sprintf("Aucune des %d VM n'utilise le SA par défaut", len(v)), nil, nil)
}

// CE-002
func ceDefaultFull(c *m.Ctx) *m.Verdict {
	v := c.Instances(false)
	if len(v) == 0 {
		return m.NA("Aucune VM (hors nœuds GKE)", nil)
	}
	roles := "?" // politique IAM du projet illisible : rôles inconnus, pas d'ajustement
	if c.St("crm.iam") == "ok" {
		rs := j.Set{} // rôles inconditionnels du SA Compute par défaut (projet + ancêtres lisibles)
		for _, b := range c.MemberRoles("serviceAccount:" + c.DefaultCESA()) {
			if b.Condition == "" {
				rs.Add(b.Role)
			}
		}
		if roles = strings.Join(rs.Sorted(), ", "); roles == "" {
			roles = "aucun"
		}
	}
	var ev []any
	for _, i := range v {
		for _, s := range i.G("serviceAccounts").L() {
			if !isStr(s.G("email"), c.DefaultCESA()) {
				continue
			}
			full := false
			for _, x := range s.G("scopes").L() {
				if strings.HasSuffix(pstr(x), "/cloud-platform") {
					full = true
					break
				}
			}
			if !full {
				continue
			}
			var scopes []string
			for _, x := range s.GD("scopes", []any{}).L() {
				scopes = append(scopes, last(x))
			}
			ev = append(ev, instRow(i, "compte de service", s.G("email"), "scopes", strings.Join(scopes, ", "),
				"rôles du SA", roles))
		}
	}
	if len(ev) > 0 {
		var notes []string
		if roles == "aucun" {
			notes = []string{"Le compte de service par défaut n'a aucun rôle sur le projet ni sur ses dossiers / " +
				"organisation lisibles : risque limité tant qu'aucun rôle ne lui est accordé."}
		}
		return m.Fail(fmt.Sprintf("%d VM avec SA par défaut + cloud-platform", len(ev)), ev, notes)
	}
	return m.Pass("Aucune VM avec SA par défaut et scope complet", nil, nil)
}

// CE-003
func ceBlockKeys(c *m.Ctx) *m.Verdict {
	v := linuxVMs(c)
	if len(v) == 0 {
		return m.NA("Aucune VM Linux (hors nœuds GKE)", nil)
	}
	var ev []any
	for _, i := range v {
		if osl, _ := osLogin(c, i); osl {
			continue
		}
		// block-project-ssh-keys n'est lu par l'agent invité qu'au niveau de l'instance
		blk, valid := false, false // valid=false : parse_bool() -> None (clé absente ou valeur invalide)
		if x, ok := m.MetaItems(i).Get("block-project-ssh-keys"); ok {
			blk, valid = m.ParseBool(x)
		}
		if !blk {
			ev = append(ev, instRow(i, "block-project-ssh-keys", yesno(valid, "non (instance)", "non (non défini)"),
				"OS Login", "non"))
		}
	}
	var notes []string
	if c.ProjectMeta().Has("block-project-ssh-keys") {
		notes = append(notes, "block-project-ssh-keys est posé au niveau du projet : sans effet, l'agent invité ne lit "+
			"cette valeur qu'au niveau de chaque VM.")
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d/%d VM acceptant les clés SSH projet", len(ev), len(v)), ev, notes)
	}
	return m.Pass(fmt.Sprintf("%d VM Linux : clés projet bloquées ou OS Login effectif", len(v)), nil, notes)
}

// CE-004
func ceOSLogin(c *m.Ctx) *m.Verdict {
	v := linuxVMs(c)
	if len(v) == 0 {
		return m.NA("Aucune VM Linux (hors nœuds GKE)", nil)
	}
	var ev []any
	var srcs []string // Counter : ordre d'insertion
	cnt := map[string]int{}
	for _, i := range v {
		osl, src := osLogin(c, i)
		if osl {
			if _, ok := cnt[src]; !ok {
				srcs = append(srcs, src)
			}
			cnt[src]++
		} else {
			ev = append(ev, instRow(i, "enable-oslogin", fmt.Sprintf("non (%s)", src)))
		}
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d/%d VM sans OS Login effectif", len(ev), len(v)), ev, osLoginConstraintNote(c))
	}
	parts := make([]string, len(srcs))
	for k, s := range srcs {
		parts[k] = fmt.Sprintf("%s: %d", s, cnt[s])
	}
	return m.Pass(fmt.Sprintf("OS Login effectif sur les %d VM (%s)", len(v), strings.Join(parts, ", ")), nil, nil)
}

// CE-005
func ceSerial(c *m.Ctx) *m.Verdict {
	v := c.Instances(false)
	if len(v) == 0 {
		return m.NA("Aucune VM (hors nœuds GKE)", nil)
	}
	if on, ok := c.Orgpol("compute.disableSerialPortAccess"); ok && on {
		return m.Pass("Contrainte compute.disableSerialPortAccess appliquée", nil, nil)
	}
	var ev []any
	for _, i := range v {
		if on, src := c.EffMetaBool(i, "serial-port-enable", false); on {
			ev = append(ev, instRow(i, "serial-port-enable", fmt.Sprintf("oui (%s)", src)))
		}
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d/%d VM avec port série activé", len(ev), len(v)), ev, nil)
	}
	return m.Pass(fmt.Sprintf("Port série désactivé sur les %d VM (valeur par défaut ou explicite)", len(v)), nil, nil)
}

// CE-006
func ceIPFwd(c *m.Ctx) *m.Verdict {
	v := c.Instances(false)
	if len(v) == 0 {
		return m.NA("Aucune VM (hors nœuds GKE)", nil)
	}
	var ev []any
	for _, i := range v {
		if i.G("canIpForward").Truthy() {
			ev = append(ev, instRow(i))
		}
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d/%d VM avec IP forwarding", len(ev), len(v)), ev,
			[]string{"Légitime pour des appliances NAT / pare-feu : à valider."})
	}
	return m.Pass(fmt.Sprintf("IP forwarding désactivé sur les %d VM", len(v)), nil, nil)
}

// CE-007
func ceShielded(c *m.Ctx) *m.Verdict {
	v := c.Instances(false)
	if len(v) == 0 {
		return m.NA("Aucune VM (hors nœuds GKE)", nil)
	}
	var ev []any
	nosb := 0
	for _, i := range v {
		s := i.G("shieldedInstanceConfig")
		vtpm, integ, sb := s.G("enableVtpm").Truthy(), s.G("enableIntegrityMonitoring").Truthy(), s.G("enableSecureBoot").Truthy()
		if !sb {
			nosb++
		}
		if !(vtpm && integ) {
			ev = append(ev, instRow(i, "vTPM", yesno(vtpm, "oui", "non"), "intégrité", yesno(integ, "oui", "non"),
				"Secure Boot", yesno(sb, "oui", "non")))
		}
	}
	var notes []string
	if nosb > 0 {
		notes = []string{fmt.Sprintf("Secure Boot désactivé sur %d/%d VM", nosb, len(v))}
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d/%d VM sans vTPM / surveillance d'intégrité", len(ev), len(v)), ev, notes)
	}
	return m.Pass(fmt.Sprintf("vTPM et intégrité actifs sur les %d VM", len(v)), nil, notes)
}

// CE-008
func cePublicIP(c *m.Ctx) *m.Verdict {
	v := c.Instances(false)
	if len(v) == 0 {
		return m.NA("Aucune VM (hors nœuds GKE)", nil)
	}
	var ev []any
	for _, i := range v {
		var ips []string
		for _, n := range i.G("networkInterfaces").L() {
			for _, ac := range n.G("accessConfigs").L() {
				ips = append(ips, orStr(ac.G("natIP"), "(éphémère)"))
			}
		}
		for _, n := range i.G("networkInterfaces").L() {
			for _, ac := range n.G("ipv6AccessConfigs").L() {
				ips = append(ips, orStr(ac.G("externalIpv6"), "(IPv6)"))
			}
		}
		if len(ips) > 0 {
			ev = append(ev, instRow(i, "IP publique", strings.Join(ips, ", ")))
		}
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d/%d VM avec IP publique", len(ev), len(v)), ev, []string{"Voir NET-011 pour les ports joignables."})
	}
	return m.Pass(fmt.Sprintf("Aucune des %d VM n'a d'IP publique", len(v)), nil, nil)
}

// CE-009
func ceConfidential(c *m.Ctx) *m.Verdict {
	v := c.Instances(false)
	if len(v) == 0 {
		return m.NA("Aucune VM (hors nœuds GKE)", nil)
	}
	var ev []any
	for _, i := range v {
		cc := i.G("confidentialInstanceConfig")
		if cc.G("enableConfidentialCompute").Truthy() || cc.G("confidentialInstanceType").Truthy() {
			ev = append(ev, m.R("instance", i.Req("name")))
		}
	}
	return m.Info(fmt.Sprintf("%d/%d VM confidentielle(s)", len(ev), len(v)), ev, nil)
}

// CE-010
func ceDiskEnc(c *m.Ctx) *m.Verdict {
	d := c.Get("compute.disks")
	if !d.Truthy() {
		return m.NA("Aucun disque", nil)
	}
	var kinds []string // Counter : ordre d'insertion
	cnt := map[string]int{}
	for _, x := range d.L() {
		k := x.G("diskEncryptionKey")
		kind := "Google"
		if k.G("kmsKeyName").Truthy() {
			kind = "CMEK"
		} else if k.G("sha256").Truthy() || k.G("rsaEncryptedKey").Truthy() {
			kind = "CSEK"
		}
		if _, ok := cnt[kind]; !ok {
			kinds = append(kinds, kind)
		}
		cnt[kind]++
	}
	var ev []any
	for _, k := range kinds {
		ev = append(ev, m.R("type de clé", k, "disques", cnt[k]))
	}
	byCount := append([]string(nil), kinds...) // most_common() : tri stable par compte décroissant
	sort.SliceStable(byCount, func(a, b int) bool { return cnt[byCount[a]] > cnt[byCount[b]] })
	parts := make([]string, len(byCount))
	for i, k := range byCount {
		parts[i] = fmt.Sprintf("%s : %d", k, cnt[k])
	}
	return m.Info(strings.Join(parts, ", "), ev, nil)
}

// ----------------------------------------------------------------- métadonnées

var skipMeta = j.SetOf("ssh-keys", "sshKeys", "windows-keys", "enable-oslogin", "block-project-ssh-keys",
	"serial-port-enable", "google-logging-enabled", "google-monitoring-enabled", "enable-guest-attributes")

var scriptMeta = j.SetOf("startup-script", "shutdown-script", "user-data", "kube-env", "windows-startup-script-ps1",
	"windows-startup-script-cmd", "sysprep-specialize-script-ps1", "configure-sh")

// metaKV : entrée du dict Python {i.get("key"): i.get("value", "")} (clé quelconque, None comprise).
type metaKV struct{ k, v j.V }

// metaDict : dict Python des items (dernière valeur, position de la première occurrence). Le socle
// (m.MetaItems / c.ProjectMeta) ramène une clé None à "" : porté localement pour garder la clé telle quelle
// dans les preuves de CE-011.
func metaDict(md j.V) []metaKV {
	var out []metaKV
	pos := map[string]int{}
	for _, it := range md.G("items").L() {
		k, v := it.G("key"), it.GD("value", "")
		if p, ok := pos[key(k)]; ok {
			out[p].v = v
			continue
		}
		pos[key(k)] = len(out)
		out = append(out, metaKV{k, v})
	}
	return out
}

// metaItems : Ctx.meta_items(obj).
func metaItems(obj j.V) []metaKV {
	return metaDict(obj.G("metadata").Or(obj.G("commonInstanceMetadata")))
}

// projectMeta : Ctx.project_meta() (panique Missing si compute.project n'est pas lu).
func projectMeta(c *m.Ctx) []metaKV {
	return metaDict(c.Get("compute.project").G("commonInstanceMetadata"))
}

// scanText : scan_text(v) sur une valeur de métadonnée (TypeError si valeur vraie non chaîne).
func scanText(v j.V) []secrets.Hit {
	if !v.Truthy() {
		return nil
	}
	return secrets.ScanText(pstr(v))
}

// scanKV : scan_kv(name, value).
func scanKV(name, value j.V) []secrets.Hit {
	val := ""
	if !value.Nil() {
		val = value.Py()
	}
	n, ok := name.X.(string)
	if !ok && name.Truthy() { // NAME_RE.search(<non-chaîne>) : TypeError, évalué seulement sans résultat
		hits := secrets.ScanText(val)
		if len(hits) == 0 {
			panic(fmt.Sprintf("TypeError: expected string or bytes-like object, got %s", j.Repr(name.X)))
		}
		return hits
	}
	return secrets.ScanKV(n, val)
}

// metaScan : _meta_scan(c, label, items).
// gkeMeta : métadonnées d'amorçage que GKE pose sur ses nœuds et sur les modèles de ses pools (kubelet, cloud-init) :
// les affectations génériques y sont des empreintes de binaires, des numéros de version ou du YAML, pas des secrets du
// client. Seuls les motifs typés (clé privée, jetons au format connu) y sont retenus ; l'exposition de ces métadonnées
// aux pods relève de GKE-004.
var gkeMeta = j.SetOf("kube-env", "kubelet-config", "kubeconfig", "configure-sh", "user-data")

// genericHit : affectation ou nom de variable sensible (motifs génériques, sans format de valeur).
func genericHit(kind string) bool {
	return strings.HasPrefix(kind, "Affectation ") || strings.HasPrefix(kind, "Variable au nom sensible")
}

func metaScan(c *m.Ctx, label string, items []metaKV, gke bool) []any {
	var out []any
	for _, it := range items {
		ks, isS := it.k.X.(string)
		if isS && skipMeta[ks] {
			continue
		}
		var hits []secrets.Hit
		if isS && scriptMeta[ks] {
			hits = scanText(it.v)
		} else {
			hits = scanKV(it.k, it.v)
		}
		if gke && isS && gkeMeta[ks] {
			kept := hits[:0:0]
			for _, h := range hits {
				if !genericHit(h.Kind) {
					kept = append(kept, h)
				}
			}
			hits = kept
		}
		for _, h := range hits {
			out = append(out, m.R("source", label, "clé", it.k, "type", h.Kind, "extrait", c.Redact(h.Value)))
		}
	}
	return out
}

// CE-011
func ceSecrets(c *m.Ctx) *m.Verdict {
	ev := metaScan(c, "projet", projectMeta(c), false)
	for _, i := range c.Instances(true) {
		ev = append(ev, metaScan(c, "VM "+i.Req("name").Py(), metaItems(i), m.IsGKENode(i))...)
	}
	tpl := c.Opt("compute.instance_templates")
	for _, t := range tpl.L() {
		props := t.G("properties").Or(j.NewMap())
		ev = append(ev, metaScan(c, "template "+t.Req("name").Py(), metaItems(props), m.IsGKENode(props))...)
	}
	var notes []string
	if tpl.Nil() {
		notes = []string{"Templates d'instance non lus."}
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d secret(s) potentiel(s) dans les métadonnées", len(ev)), ev, notes)
	}
	return m.Pass("Aucun secret détecté dans les métadonnées", nil, notes)
}

// textOr : (v or "") utilisé dans une concaténation de chaînes.
func textOr(v j.V) string { return orStr(v, "") }

// CE-012
func ceProjectKeys(c *m.Ctx) *m.Verdict {
	pm := projectMeta(c)
	get := func(k string) j.V {
		for _, it := range pm {
			if isStr(it.k, k) {
				return it.v
			}
		}
		return j.V{}
	}
	raw := textOr(get("ssh-keys")) + "\n" + textOr(get("sshKeys"))
	var ev []any
	// splitlines() puis strip() : les lignes vides sont ignorées, un découpage sur chaque séparateur suffit.
	for _, line := range strings.FieldsFunc(raw, isLineBreak) {
		line = strings.TrimFunc(line, isSpace)
		if line == "" || !strings.Contains(line, ":") {
			continue
		}
		user, k, _ := strings.Cut(line, ":")
		parts := strings.FieldsFunc(k, isSpace)
		typ, comment := "", ""
		if len(parts) > 0 {
			typ = parts[0]
		}
		if len(parts) > 2 {
			comment = strings.Join(parts[2:], " ")
		}
		ev = append(ev, m.R("utilisateur", user, "type", typ, "commentaire", comment))
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d clé(s) SSH projet", len(ev)), ev, nil)
	}
	return m.Pass("Aucune clé SSH dans les métadonnées projet", nil, nil)
}
