// Package extra : identités inter-projets, groupes, pare-feu effectif, App Engine, Cloud Build, Artifact
// Registry, Pub/Sub, Dataproc, Vertex AI Workbench (portage de gcpaudit/checks/extra.py).
//
// EffEntries, EvaluatorFor et AE sont exportées : compute.py et more.py les importent depuis extra.py.
package extra

import (
	"fmt"
	"math/big"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"gcpaudit/internal/checks/common"
	"gcpaudit/internal/fweff"
	"gcpaudit/internal/j"
	m "gcpaudit/internal/model"
	"gcpaudit/internal/privesc"
	"gcpaudit/internal/secrets"
)

func init() {
	m.Register("IAM-014", iamForeign)
	m.Register("IAM-015", iamGroups)
	m.Register("NET-013", netPolicies)
	m.Register("SRV-006", aeFirewall)
	m.Register("SRV-007", aeHTTPS)
	m.Register("CB-001", cbSecrets)
	m.Register("CB-002", cbSA)
	m.Register("CB-003", cbPR)
	m.Register("AR-001", arPublic)
	m.Register("AR-002", arScan)
	m.Register("AR-003", arGCR)
	m.Register("PS-001", psPublic)
	m.Register("PS-002", psPush)
	m.Register("DP-001", dpPublic)
	m.Register("DP-002", dpCMEK)
	m.Register("DP-003", dpSA)
	m.Register("NB-001", nbPublic)
	m.Register("NB-002", nbSA)
}

// ------------------------------------------------------------------ aides locales

// pyJoin : sep.join(xs) Python (TypeError si un élément n'est pas une chaîne).
func pyJoin(sep string, xs []j.V) string {
	parts := make([]string, len(xs))
	for i, x := range xs {
		s, ok := x.X.(string)
		if !ok {
			panic(fmt.Sprintf("TypeError: sequence item %d: expected str instance, %s found", i, pyType(x)))
		}
		parts[i] = s
	}
	return strings.Join(parts, sep)
}

func pyType(v j.V) string {
	switch {
	case v.Nil():
		return "NoneType"
	case v.IsBool():
		return "bool"
	case v.IsNum():
		return "int"
	case v.IsList():
		return "list"
	case v.IsMap():
		return "dict"
	}
	return fmt.Sprintf("%T", v.X)
}

// iterOrRaise : « for x in v » sans « or [] » : TypeError si v est None.
func iterOrRaise(v j.V) []j.V {
	if v.Nil() {
		panic("TypeError: 'NoneType' object is not iterable")
	}
	return v.L()
}

// afterSlash : s.split("/")[-1].
func afterSlash(s string) string { return s[strings.LastIndex(s, "/")+1:] }

// hashKey : clé d'égalité Python d'une valeur hachable (1 == 1.0 == True) ; TypeError si non hachable.
func hashKey(v j.V) string {
	switch x := v.X.(type) {
	case nil:
		return "N"
	case bool:
		if x {
			return "n1"
		}
		return "n0"
	case string:
		return "s" + x
	}
	if v.IsNum() {
		return "n" + strconv.FormatFloat(v.Float(), 'g', -1, 64)
	}
	panic(fmt.Sprintf("TypeError: unhashable type: '%s'", pyType(v))) // liste ou dict dans un tuple-clé
}

// enabledOrRaise : c.enabled_services() ; si None, c.get("serviceusage.enabled") (Missing), puis
// TypeError comme Python (« x in None ») quand la clé est « ok » mais sans données.
func enabledOrRaise(c *m.Ctx) j.Set {
	en, ok := c.EnabledServices()
	if !ok {
		c.Get("serviceusage.enabled")
		panic("TypeError: argument of type 'NoneType' is not iterable")
	}
	return en
}

// ------------------------------------------------------------------ pare-feu effectif (aides partagées)

// EffEntry : (zone, instance, interface, réponse getEffectiveFirewalls).
type EffEntry struct {
	Zone, Name, Nic string
	Eff             j.V
}

// EffEntries : eff_entries(c) : interfaces interrogées dont la réponse est lisible.
func EffEntries(c *m.Ctx) []EffEntry {
	var out []EffEntry
	for _, kv := range c.Sub("compute.eff_fw") {
		if kv.V.G("status").Str() != "ok" {
			continue
		}
		parts := strings.Split(kv.K, "/")
		if len(parts) != 3 {
			if len(parts) > 3 {
				panic("ValueError: too many values to unpack (expected 3)")
			}
			panic(fmt.Sprintf("ValueError: not enough values to unpack (expected 3, got %d)", len(parts)))
		}
		out = append(out, EffEntry{parts[0], parts[1], parts[2], kv.V.G("data").Or(j.NewMap())})
	}
	return out
}

// EvaluatorFor : evaluator_for(c, inst, nic_name, eff).
func EvaluatorFor(c *m.Ctx, inst j.V, nicName string, eff j.V) *fweff.Evaluator {
	nic := j.Of(j.NewMap())
	for _, n := range inst.G("networkInterfaces").L() {
		if nm := n.GD("name", "nic0"); nm.IsStr() && nm.Str() == nicName {
			nic = n
			break
		}
	}
	// nets = {n.get("selfLink"): n ...} : en cas de doublon, le dernier l'emporte
	var net j.V
	nw := nic.G("network")
	for _, n := range c.Opt("compute.networks").L() {
		if j.Eq(n.G("selfLink").X, nw.X) {
			net = n
		}
	}
	order := net.Or(j.NewMap()).GD("networkFirewallPolicyEnforcementOrder", "AFTER_CLASSIC_FIREWALL").Str()
	var sas []string
	for _, s := range inst.G("serviceAccounts").L() {
		sas = append(sas, s.G("email").Str())
	}
	return fweff.New(eff, sas, nic.GD("network", "").Str(), order)
}

// ===================================================================== IAM inter-projets / groupes

// IAM-014
func iamForeign(c *m.Ctx) *m.Verdict {
	rows := map[string]j.Set{}
	levels := map[string][]string{}   // retrait des droits attendus (fonction du compte)
	verdicts := map[string][]string{} // verdict de chaque droit au regard de la fonction du compte
	add := func(sa, role, lvl, why string) {
		if rows[sa] == nil {
			rows[sa] = j.Set{}
		}
		rows[sa].Add(role)
		levels[sa] = append(levels[sa], lvl)
		verdicts[sa] = append(verdicts[sa], why)
	}
	for _, b := range c.Bindings(true) {
		if c.IsForeignSA(b.Member) {
			_, email, _ := strings.Cut(b.Member, ":")
			lvl, why := c.Verdict(b.Member, b.Role, b.Scope, "")
			add(email, b.Role, lvl, why)
		}
	}
	for _, kv := range c.Sub("iam.sa_iam") {
		r := kv.V
		if r.G("status").Str() != "ok" {
			continue
		}
		for _, b := range r.G("data").G("bindings").L() {
			for _, mb := range b.G("members").L() {
				if c.IsForeignSA(mb.Str()) {
					_, email, _ := strings.Cut(mb.Str(), ":")
					role := b.Req("role").Py()
					lvl, why := c.Verdict(mb.Str(), role, "", kv.K)
					add(email, role+" sur SA "+kv.K, lvl, why)
				}
			}
		}
	}
	sas := make([]string, 0, len(rows))
	for sa := range rows {
		sas = append(sas, sa)
	}
	sort.Strings(sas)
	var ev []any
	for _, sa := range sas {
		roles := rows[sa]
		perms := j.Set{}
		var projRoles []string
		kinds := j.Set{}
		for _, r := range roles.Sorted() {
			p, _ := c.RolePerms(r)
			for k := range p {
				perms[k] = true
			}
			if !strings.Contains(r, " sur SA ") {
				projRoles = append(projRoles, r)
				kinds.Add(c.RoleKind(r))
			}
		}
		admin := kinds.Has(m.TierBasic) || kinds.Has(m.TierIAM) || kinds.Has(m.TierService)
		// la seule modification des politiques d'organisation (garde-fous) n'est pas une élévation de privilèges
		tech := 0
		for _, t := range privesc.Techniques(perms) {
			if privesc.Capability(t.Perm) != "garde-fous" {
				tech++
			}
		}
		level := "limité"
		switch {
		case admin:
			level = "administration"
		case tech > 0:
			level = "élévation possible"
		case kinds.Has(m.TierLockout) || kinds.Has(m.TierObs) || kinds.Has(m.TierGuard):
			level = "plan de contrôle"
		}
		types := c.RoleKinds(projRoles)
		if types == "" {
			types = "—"
		}
		var home any
		if h, ok := m.HomeProject(sa); ok {
			home = h
		}
		ev = append(ev, m.R("compte de service", sa, "projet d'origine", home,
			"rôles", strings.Join(roles.Sorted(), ", "), "niveau", level, "types de rôle", types))
	}
	if len(ev) == 0 {
		return m.Pass("Aucun compte de service d'un autre projet", nil, inh(c))
	}
	ev, counted, med, n := m.Sift(ev, func(r *j.OMap) string {
		return m.Combine(levels[j.Of(r).G("compte de service").Str()])
	})
	cnt := m.CountedOf(ev, med, nil)
	for i, r := range ev {
		sa := j.Of(r).G("compte de service").Str()
		ev[i] = c.WithFunction(r.(*j.OMap), "compte de service", sa, m.WorstVerdict(verdicts[sa]))
	}
	var medSA []string
	for _, r := range med {
		medSA = append(medSA, j.Of(r).G("compte de service").Str())
	}
	notes := append(inh(c), m.ReliefNotes(n, medSA)...)
	if len(ev) == 0 {
		return m.Pass(fmt.Sprintf("%d SA externe(s), aux droits attendus pour leur fonction (Terraform, CI/CD, outils)", n),
			nil, notes)
	}
	high := func(rows []any) int {
		k := 0
		for _, r := range rows {
			if j.Of(r).G("niveau").Str() != "limité" {
				k++
			}
		}
		return k
	}
	if bad := high(counted); bad > 0 {
		return m.Fail(fmt.Sprintf("%d SA externe(s), dont %d avec droits élevés", len(ev), bad), ev,
			notes).WithCounted(m.Pick(ev, cnt))
	}
	if mh := high(med); mh > 0 {
		return m.Info(fmt.Sprintf("%d SA externe(s), dont %d avec droits élevés probablement attendus pour leur "+
			"fonction (à confirmer)", len(ev), mh), ev, notes)
	}
	return m.Info(fmt.Sprintf("%d SA externe(s) aux droits limités", len(ev)), ev, notes)
}

func inh(c *m.Ctx) []string {
	if miss := c.UnreadScopes(); len(miss) > 0 {
		return []string{"Politiques héritées non lues : " + strings.Join(miss, ", ")}
	}
	return nil
}

type groupMember struct{ key, typ string }

// groupMembers : c.group_members(g) avec str() Python du membre (None -> « None »).
func groupMembers(c *m.Ctx, g string) ([]groupMember, bool) {
	d, ok := c.OptOK("cloudidentity.members:" + g)
	if !ok || d.Nil() {
		return nil, false
	}
	out := []groupMember{}
	for _, x := range d.L() {
		// null : chaîne vide (group_members Python)
		out = append(out, groupMember{x.G("preferredMemberKey").Or(j.NewMap()).GD("id", "").Str(), x.GD("type", "USER").Str()})
	}
	return out, true
}

// IAM-015
func iamGroups(c *m.Ctx) *m.Verdict {
	priv := map[string]j.Set{}
	for _, b := range c.Bindings(true) {
		if !strings.HasPrefix(b.Member, "group:") {
			continue
		}
		perms, _ := c.RolePerms(b.Role)
		if m.IsPrimitive(b.Role) || m.IsAdminRole(b.Role) || len(privesc.Techniques(perms)) > 0 {
			g := strings.TrimPrefix(b.Member, "group:")
			if priv[g] == nil {
				priv[g] = j.Set{}
			}
			priv[g].Add(b.Role)
		}
	}
	if len(priv) == 0 {
		return m.NA("Aucun groupe avec rôle élevé", nil)
	}
	groups := make([]string, 0, len(priv))
	for g := range priv {
		groups = append(groups, g)
	}
	sort.Strings(groups)
	var ev []any
	var unread []string
	total := 0
	for _, g := range groups {
		mem, ok := groupMembers(c, g)
		if !ok {
			unread = append(unread, g)
			continue
		}
		var parts []string
		for _, x := range mem {
			s := x.key
			if x.typ == "GROUP" {
				s += " (groupe)"
			}
			parts = append(parts, s)
		}
		detail := strings.Join(parts, ", ")
		total += len(mem)
		ev = append(ev, m.R("groupe", g, "rôles", strings.Join(priv[g].Sorted(), ", "), "membres", len(mem), "détail", detail))
	}
	if len(ev) == 0 {
		k := "cloudidentity.members:" + unread[0]
		panic(m.Missing{Key: k, Status: c.St(k), Error: c.Res(k).GD("error", "").Str()})
	}
	var notes []string
	if len(unread) > 0 {
		notes = []string{fmt.Sprintf("Membres non lisibles pour %d groupe(s) : %s", len(unread), strings.Join(unread, ", "))}
	}
	return m.Info(fmt.Sprintf("%d groupe(s) privilégié(s), %d membre(s) directs", len(ev), total), ev, notes)
}

// ===================================================================== pare-feu effectif

// NET-013
func netPolicies(c *m.Ctx) *m.Verdict {
	effs := EffEntries(c)
	scope := c.Opt("compute.eff_fw_scope").Or(j.NewMap())
	if len(effs) == 0 {
		insts := c.Get("compute.instances")
		if !scope.G("queried").Truthy() && !anyNatIP(insts) {
			return m.NA("Aucune VM avec IP publique : pare-feu effectif non interrogé", nil)
		}
		if subs := c.Sub("compute.eff_fw"); len(subs) > 0 {
			k := "compute.eff_fw:" + subs[0].K
			panic(m.Missing{Key: k, Status: c.St(k), Error: c.Res(k).GD("error", "").Str()})
		}
		panic(m.Missing{Key: "compute.eff_fw:*", Status: "absent", Error: "pare-feu effectif non collecté (--max-effective-fw 0 ?)"})
	}
	exposing := exposingRules(c, effs)
	seen := map[string]bool{}
	pols := j.Set{}
	var ev []any
	var other []string
	for _, e := range effs {
		eff := e.Eff
		for _, pol := range eff.G("firewallPolicys").Or(eff.G("firewallPolicies")).L() {
			pname := pol.G("displayName").Or(pol.G("shortName")).Or(pol.GD("name", ""))
			pols.Add(pol.GD("type", "").Py() + ":" + pname.Py())
			for _, r := range pol.G("rules").L() {
				mt := r.G("match").Or(j.NewMap())
				if r.G("disabled").Truthy() || r.GD("direction", "INGRESS").Str() != "INGRESS" || r.G("action").Str() != "allow" {
					continue
				}
				internet := false
				for _, s := range mt.G("srcIpRanges").L() {
					if s.IsStr() && common.Internet[s.Str()] {
						internet = true
					}
				}
				if !internet {
					continue
				}
				key := hashKey(pname) + "\x00" + hashKey(r.G("priority"))
				if seen[key] {
					continue
				}
				seen[key] = true
				if !exposing[fweff.PolicyRuleLabel(pol, r)] {
					other = append(other, pname.Py()+" / "+r.G("ruleName").Or(r.G("priority")).Py())
					continue
				}
				var ports []string
				for _, x := range mt.G("layer4Configs").L() {
					pl := x.G("ports").L()
					if len(pl) == 0 {
						pl = []j.V{{X: "tout"}}
					}
					ports = append(ports, x.G("ipProtocol").Py()+":"+pyJoin(",", pl))
				}
				var restr []string
				for _, k := range []string{"srcRegionCodes", "srcFqdns", "srcThreatIntelligences"} {
					if mt.G(k).Truthy() {
						restr = append(restr, k)
					}
				}
				rs := strings.Join(restr, ", ")
				if rs == "" {
					rs = "aucune"
				}
				ev = append(ev, m.R("politique", pname, "type", pol.GD("type", ""), "priorité", r.G("priority"),
					"règle", r.GD("ruleName", ""), "ports", strings.Join(ports, ", "), "restrictions", rs))
			}
		}
	}
	notes := []string{fmt.Sprintf("%d interface(s) à IP publique analysée(s) ; %d politique(s) vue(s)", len(effs), len(pols))}
	if sk := scope.G("skipped"); sk.Truthy() {
		notes = append(notes, fmt.Sprintf("%s interface(s) non interrogée(s) (plafond --max-effective-fw)", scope.Req("skipped").Py()))
	}
	unread := 0
	for _, kv := range c.Sub("compute.eff_fw") {
		if kv.V.G("status").Str() != "ok" {
			unread++
		}
	}
	if unread > 0 {
		notes = append(notes, fmt.Sprintf("%d interface(s) dont le pare-feu effectif n'a pas pu être lu : verdict partiel", unread))
	}
	if len(other) > 0 {
		shown := j.Sorted(other)
		more := ""
		if len(shown) > 10 {
			shown, more = shown[:10], " …"
		}
		notes = append(notes, fmt.Sprintf("%d autre(s) règle(s) de politique autorisant Internet sans ouvrir de port "+
			"d'administration ou de données sur les interfaces analysées (ports applicatifs comme 443, ou "+
			"règle masquée par une règle prioritaire) : ", len(other))+strings.Join(shown, ", ")+more)
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d règle(s) de politique exposant des services d'administration ou de données à Internet",
			len(ev)), ev, notes)
	}
	if len(other) > 0 {
		return m.Pass("Aucune règle de politique de pare-feu n'expose de service d'administration ou de données à "+
			"Internet", nil, notes)
	}
	if len(pols) > 0 {
		return m.Pass("Aucune règle de politique de pare-feu n'autorise Internet", nil, notes)
	}
	return m.Pass("Aucune politique de pare-feu hiérarchique ou réseau appliquée", nil, notes)
}

// adminPorts : ADMIN_PORTS = {22: "SSH", 3389: "RDP", **SENSITIVE} (seule l'appartenance sert).
var adminPorts = func() map[int]bool {
	out := map[int]bool{22: true, 3389: true}
	for _, p := range common.SensitivePorts() {
		out[p] = true
	}
	return out
}()

// exposingRules : _exposing_rules(c, effs) : libellés des règles décisives qui ouvrent depuis Internet un port
// d'administration ou de données (ou tous les ports) sur au moins une interface analysée : une règle masquée par
// une règle prioritaire n'en fait pas partie.
func exposingRules(c *m.Ctx, effs []EffEntry) j.Set {
	// insts = {(last(i.get("zone")), i.get("name")): i ...} : le dernier l'emporte ; les clés des réponses
	// effectives sont des chaînes, un nom non chaîne ne peut donc pas être retrouvé (mais doit être hachable).
	type instKey struct{ zone, name string }
	insts := map[instKey]j.V{}
	for _, i := range c.Opt("compute.instances").L() {
		if !i.IsMap() { // i.get(...) : AttributeError
			panic(fmt.Sprintf("AttributeError: '%s' object has no attribute 'get'", j.PyType(i)))
		}
		zone, name := lastOf(i.G("zone")), i.G("name")
		hashKey(name)
		if name.IsStr() {
			insts[instKey{zone, name.Str()}] = i
		}
	}
	labels := j.Set{}
	for _, e := range effs {
		var opened []fweff.Open
		var everything string
		if inst, ok := insts[instKey{e.Zone, e.Name}]; !ok {
			opened, everything = fweff.New(e.Eff, nil, "", "AFTER_CLASSIC_FIREWALL").OpenPorts(common.SensitivePorts())
		} else {
			nic := j.Of(j.NewMap())
			for _, n := range inst.G("networkInterfaces").L() {
				if nm := n.GD("name", "nic0"); nm.IsStr() && nm.Str() == e.Nic {
					nic = n
					break
				}
			}
			fams := j.Set{} // familles d'adresses des IP publiques de l'interface
			for _, ac := range nic.G("accessConfigs").L() {
				if ac.G("natIP").Truthy() {
					fams.Add("v4")
					break
				}
			}
			for _, ac := range nic.G("ipv6AccessConfigs").L() {
				if ac.G("externalIpv6").Truthy() {
					fams.Add("v6")
					break
				}
			}
			evaluator := EvaluatorFor(c, inst, e.Nic, e.Eff)
			if len(fams) == 0 { // fams or None
				opened, everything = evaluator.OpenPorts(common.SensitivePorts())
			} else {
				opened, everything = evaluator.OpenPortsFams(common.SensitivePorts(), fams)
			}
		}
		if everything != "" {
			labels.Add(everything)
		}
		for _, o := range opened {
			if o.Proto == "tcp" && adminPorts[o.Port] {
				labels.Add(o.Rule)
			}
		}
	}
	return labels
}

// lastOf : last(url) Python ((url or "").rstrip("/").rsplit("/", 1)[-1] ; AttributeError si valeur vraie non
// chaîne).
func lastOf(v j.V) string {
	if !v.Truthy() {
		return ""
	}
	s, ok := v.X.(string)
	if !ok {
		panic(fmt.Sprintf("AttributeError: '%s' object has no attribute 'rstrip'", j.PyType(v)))
	}
	return j.Last(s)
}

func anyNatIP(insts j.V) bool {
	for _, i := range iterOrRaise(insts) {
		for _, n := range i.G("networkInterfaces").L() {
			for _, ac := range n.G("accessConfigs").L() {
				if ac.G("natIP").Truthy() {
					return true
				}
			}
		}
	}
	return false
}

// ===================================================================== App Engine

// AE : _ae(c) : application App Engine (V nil = aucune : statut « notfound » ou données nulles).
func AE(c *m.Ctx) j.V {
	if c.St("appengine.app") == "notfound" {
		return j.V{}
	}
	return c.Get("appengine.app")
}

// SRV-006
func aeFirewall(c *m.Ctx) *m.Verdict {
	if AE(c).Nil() {
		return m.NA("Aucune application App Engine", nil)
	}
	rules := c.Get("appengine.firewall").L()
	defAllow := true // défaut implicite : {"action": "ALLOW", "sourceRange": "*"}
	for _, r := range rules {
		if r.G("priority").Py() == "2147483647" {
			defAllow = r.G("action").Str() == "ALLOW"
			break
		}
	}
	allowAll := false
	var ev []any
	for _, r := range rules {
		if src := r.G("sourceRange").Str(); r.G("action").Str() == "ALLOW" && r.G("sourceRange").IsStr() && (src == "*" || src == "0.0.0.0/0") {
			allowAll = true
		}
		ev = append(ev, m.R("priorité", r.G("priority"), "action", r.G("action"), "source", r.G("sourceRange"),
			"description", r.GD("description", "")))
	}
	if defAllow || allowAll {
		return m.Fail("Trafic Internet autorisé (règle par défaut ALLOW ou allow *)", ev,
			[]string{"À valider : légitime pour une application publique."})
	}
	return m.Pass("Refus par défaut", ev, nil)
}

// SRV-007
func aeHTTPS(c *m.Ctx) *m.Verdict {
	if AE(c).Nil() {
		return m.NA("Aucune application App Engine", nil)
	}
	svcs := c.Get("appengine.services").L()
	var ev []any
	n := 0
	var unread []string
	for _, sv := range svcs {
		if k := "appengine.versions:" + sv.Req("id").Py(); c.St(k) != "ok" {
			unread = append(unread, k)
		}
	}
	for _, sv := range svcs {
		for _, v := range c.Opt("appengine.versions:" + sv.Req("id").Py()).L() {
			if v.G("servingStatus").Str() != "SERVING" || v.GD("env", "standard").Str() == "flexible" {
				continue
			}
			n++
			var bad []j.V
			for _, h := range v.G("handlers").L() {
				if h.G("securityLevel").Str() != "SECURE_ALWAYS" {
					bad = append(bad, h.GD("urlRegex", ""))
				}
			}
			if len(bad) > 0 {
				ev = append(ev, m.R("service", sv.Req("id"), "version", v.G("id"), "handlers non forcés", pyJoin(", ", bad)))
			}
		}
	}
	if len(ev) > 0 {
		var notes []string
		if len(unread) > 0 {
			notes = []string{fmt.Sprintf("Versions illisibles pour %d service(s).", len(unread))}
		}
		return m.Fail(fmt.Sprintf("%d/%d version(s) acceptant HTTP", len(ev), n), ev, notes)
	}
	if len(unread) > 0 {
		panic(c.MissingFrom(unread))
	}
	if n == 0 {
		return m.NA("Aucune version standard en service", nil)
	}
	return m.Pass(fmt.Sprintf("HTTPS imposé sur les %d version(s)", n), nil, nil)
}

// ===================================================================== Cloud Build

func triggers(c *m.Ctx) []j.V { return c.Get("cloudbuild.triggers").L() }

type trigText struct {
	where string
	txt   j.V
}

// triggerTexts : _trigger_texts(t) : [(emplacement, texte)] à analyser dans un trigger.
func triggerTexts(t j.V) []trigText {
	var out []trigText
	for _, kv := range t.G("substitutions").Items() {
		out = append(out, trigText{"substitution " + kv.K, j.Of(kv.K + "=" + kv.V.Py())})
	}
	b := t.G("build")
	for i, st := range b.G("steps").L() {
		for _, e := range st.G("env").L() {
			out = append(out, trigText{fmt.Sprintf("étape %d env", i), e})
		}
		out = append(out, trigText{fmt.Sprintf("étape %d args", i), j.Of(pyJoin(" ", st.G("args").L()))})
		if st.G("script").Truthy() {
			out = append(out, trigText{fmt.Sprintf("étape %d script", i), st.Req("script")})
		}
	}
	return out
}

const cbNote = "Les fichiers cloudbuild.yaml des dépôts ne sont pas analysés."

// CB-001
func cbSecrets(c *m.Ctx) *m.Verdict {
	ts := triggers(c)
	if len(ts) == 0 {
		return m.NA("Aucun déclencheur Cloud Build", nil)
	}
	var ev []any
	for _, t := range ts {
		for _, tt := range triggerTexts(t) {
			txt, ok := tt.txt.X.(string)
			if !ok { // partition() / re.finditer() sur une valeur non textuelle
				panic(fmt.Sprintf("TypeError: expected string, %s found (%s)", pyType(tt.txt), tt.where))
			}
			k, v := "", txt
			if strings.HasPrefix(tt.where, "substitution") || strings.Contains(tt.where, "env") {
				k, v, _ = strings.Cut(txt, "=")
			}
			var hits []secrets.Hit
			if k != "" {
				hits = secrets.ScanKV(k, v)
			} else {
				hits = secrets.ScanText(txt)
			}
			for _, h := range hits {
				ev = append(ev, m.R("déclencheur", t.G("name").Or(t.G("id")), "emplacement", tt.where, "type", h.Kind,
					"extrait", c.Redact(h.Value)))
			}
		}
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d secret(s) potentiel(s)", len(ev)), ev, []string{cbNote})
	}
	return m.Pass(fmt.Sprintf("Aucun secret dans %d déclencheur(s)", len(ts)), nil, []string{cbNote})
}

// getm : « x or {} » suivi d'un appel .get() (AttributeError si x est vrai sans être un objet).
func getm(v j.V) j.V {
	if !v.Truthy() {
		return j.Of(j.NewMap())
	}
	if !v.IsMap() {
		panic(fmt.Sprintf("AttributeError: '%s' object has no attribute 'get'", j.PyType(v)))
	}
	return v
}

// CB-002
func cbSA(c *m.Ctx) *m.Verdict {
	ts := triggers(c)
	if len(ts) == 0 {
		return m.NA("Aucun déclencheur Cloud Build", nil)
	}
	d := c.Opt("cloudbuild.default_sa").G("serviceAccountEmail")
	ds := c.Number() + "@cloudbuild.gserviceaccount.com"
	if d.Truthy() {
		ds = d.Str()
	}
	dflt := afterSlash(ds)
	var ev []any
	for _, t := range ts {
		sa := afterSlash(t.G("serviceAccount").Str())
		if !t.G("serviceAccount").Truthy() || sa == "" {
			sa = dflt
		}
		if priv, ok := c.SAPrivilege(sa); ok && priv != "" {
			dis := "non"
			if t.G("disabled").Truthy() {
				dis = "oui"
			}
			ev = append(ev, m.R("déclencheur", t.G("name").Or(t.G("id")), "déclenchement", m.TriggerEvent(t),
				"compte de service", sa, "privilège", priv, "désactivé", dis))
		}
	}
	ev, counted, med, n := m.Sift(ev, func(r *j.OMap) string {
		return c.AccountExpectation(j.Of(r).G("compte de service").Str())
	})
	cnt := m.CountedOf(ev, med, nil)
	for i, r := range ev {
		sa := j.Of(r).G("compte de service").Str()
		ev[i] = c.WithFunction(r.(*j.OMap), "compte de service", sa, c.AccountVerdict(sa))
	}
	var medSA []string
	for _, r := range med {
		medSA = append(medSA, j.Of(r).G("compte de service").Str())
	}
	notes := m.ReliefNotes(n, medSA)
	if len(counted) > 0 {
		return m.Fail(fmt.Sprintf("%d/%d déclencheur(s) avec SA privilégié", len(counted), len(ts)), ev,
			notes).WithCounted(m.Pick(ev, cnt))
	}
	if len(med) > 0 {
		return m.Info(fmt.Sprintf("%d/%d déclencheur(s) avec SA privilégié, privilèges probablement attendus pour sa "+
			"fonction (à confirmer)", len(med), len(ts)), ev, notes)
	}
	if n > 0 {
		return m.Pass(fmt.Sprintf("%d/%d déclencheur(s) avec SA privilégié, aux privilèges attendus pour sa fonction "+
			"(Terraform, déploiement : voir PE-006 et PE-007)", n, len(ts)), nil, notes)
	}
	return m.Pass(fmt.Sprintf("SA non privilégiés sur les %d déclencheur(s)", len(ts)), nil, nil)
}

// CB-003
func cbPR(c *m.Ctx) *m.Verdict {
	var ts []j.V
	for _, t := range triggers(c) {
		if t.P("github", "pullRequest").Truthy() || t.P("repositoryEventConfig", "pullRequest").Truthy() ||
			t.P("bitbucketServerTriggerConfig", "pullRequest").Truthy() {
			ts = append(ts, t)
		}
	}
	if len(ts) == 0 {
		return m.NA("Aucun déclencheur sur pull request", nil)
	}
	var ev []any
	for _, t := range ts {
		pr := t.P("github", "pullRequest").Or(t.P("repositoryEventConfig", "pullRequest")).
			Or(t.P("bitbucketServerTriggerConfig", "pullRequest")).Or(j.NewMap())
		cc := pr.GD("commentControl", "COMMENTS_DISABLED")
		appr := t.P("approvalConfig", "approvalRequired")
		if cc.IsStr() && cc.Str() == "COMMENTS_DISABLED" && !appr.Truthy() {
			ev = append(ev, m.R("déclencheur", t.G("name").Or(t.G("id")), "branche", pr.GD("branch", ""),
				"commentControl", cc, "approbation", "non"))
		}
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d/%d déclencheur(s) PR exécutés sans contrôle", len(ev), len(ts)), ev, nil)
	}
	return m.Pass(fmt.Sprintf("Contrôle des PR actif sur les %d déclencheur(s)", len(ts)), nil, nil)
}

// ===================================================================== Artifact Registry

// repoShort : r["name"].split("/repositories/")[-1].
func repoShort(name string) string {
	p := strings.Split(name, "/repositories/")
	return p[len(p)-1]
}

// AR-001
func arPublic(c *m.Ctx) *m.Verdict {
	repos := c.Get("artifactregistry.repos").L()
	if len(repos) == 0 {
		return m.NA("Aucun dépôt", nil)
	}
	ok, notes := common.PerResource(c, repos, func(r j.V) string { return "artifactregistry.iam:" + r.Req("name").Py() }, "Politique IAM")
	var ev []any
	names := j.Set{}
	for _, p := range ok {
		for _, b := range m.PublicBindings(p.Data) {
			name := p.Item.Req("name").Str()
			short := repoShort(name)
			parts := strings.Split(name, "/")
			if len(parts) < 4 {
				panic("IndexError: list index out of range")
			}
			names.Add(short)
			ev = append(ev, m.R("dépôt", short, "emplacement", parts[3], "format", p.Item.GD("format", ""),
				"rôle", b.Role, "membre", b.Member))
		}
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d dépôt(s) public(s)", len(names)), ev, notes)
	}
	return m.Pass(fmt.Sprintf("Aucun dépôt public sur %d", len(repos)), nil, notes)
}

// AR-002
func arScan(c *m.Ctx) *m.Verdict {
	var repos []j.V
	for _, r := range c.Get("artifactregistry.repos").L() {
		if r.G("format").Str() == "DOCKER" {
			repos = append(repos, r)
		}
	}
	if len(repos) == 0 {
		return m.NA("Aucun dépôt Docker", nil)
	}
	api := enabledOrRaise(c)["containerscanning.googleapis.com"]
	var ev []any
	off := 0
	for _, r := range repos {
		st := r.G("vulnerabilityScanningConfig").GD("enablementState", "inconnu")
		if st.IsStr() && (st.Str() == "SCANNING_DISABLED" || (!api && st.Str() == "inconnu")) {
			off++
		}
		ev = append(ev, m.R("dépôt", repoShort(r.Req("name").Str()), "état", st))
	}
	if !api || off > 0 {
		obs := "API containerscanning non activée"
		if api {
			obs = fmt.Sprintf("%d dépôt(s) sans analyse", off)
		}
		return m.Fail(obs, ev, nil)
	}
	return m.Pass(fmt.Sprintf("Analyse active (%d dépôt(s) Docker)", len(repos)), ev, nil)
}

// AR-003
func arGCR(c *m.Ctx) *m.Verdict {
	en, ok := c.EnabledServices()
	if !ok {
		c.Get("serviceusage.enabled")
	}
	var bk []string
	for _, b := range c.Opt("storage.buckets").L() {
		if n := b.Req("name").Str(); strings.HasSuffix(n, "artifacts."+c.P+".appspot.com") {
			bk = append(bk, n)
		}
	}
	if !ok {
		panic("TypeError: argument of type 'NoneType' is not iterable")
	}
	if en["containerregistry.googleapis.com"] || len(bk) > 0 {
		obs := "Container Registry activé"
		if len(bk) > 0 {
			obs += " (buckets : " + strings.Join(bk, ", ") + ")"
		}
		return m.Info(obs, nil, nil)
	}
	return m.Info("Container Registry non utilisé", nil, nil)
}

// ===================================================================== Pub/Sub

type psItem struct {
	kind string
	x    j.V
}

// PS-001
func psPublic(c *m.Ctx) *m.Verdict {
	var items []psItem
	for _, t := range c.Get("pubsub.topics").L() {
		items = append(items, psItem{"topic", t})
	}
	for _, s := range c.Opt("pubsub.subscriptions").L() {
		items = append(items, psItem{"abonnement", s})
	}
	if len(items) == 0 {
		return m.NA("Aucun topic ni abonnement", nil)
	}
	ok, notes := common.PerResource(c, items, func(it psItem) string { return "pubsub.iam:" + it.x.Req("name").Py() }, "Politique IAM")
	var ev []any
	for _, p := range ok {
		for _, b := range m.PublicBindings(p.Data) {
			ev = append(ev, m.R("type", p.Item.kind, "ressource", j.Last(p.Item.x.Req("name").Str()), "rôle", b.Role, "membre", b.Member))
		}
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d liaison(s) publique(s)", len(ev)), ev, notes)
	}
	return m.Pass(fmt.Sprintf("Aucun accès public (%d ressource(s))", len(items)), nil, notes)
}

// pushURL : _push_url(c, url) : URL push sans sa chaîne de requête (souvent ?token=… : un secret partagé), masquée
// comme un secret.
func pushURL(c *m.Ctx, url j.V) any {
	base, query, sep := strings.Cut(url.Py(), "?")
	if sep && !c.ShowSecrets {
		return base + "?" + c.Redact(query)
	}
	return url
}

// PS-002
func psPush(c *m.Ctx) *m.Verdict {
	var subs []j.V
	for _, s := range c.Get("pubsub.subscriptions").L() {
		if s.P("pushConfig", "pushEndpoint").Truthy() {
			subs = append(subs, s)
		}
	}
	if len(subs) == 0 {
		return m.NA("Aucun abonnement push", nil)
	}
	var ev []any
	for _, s := range subs {
		pc := s.Req("pushConfig")
		if !pc.G("oidcToken").Truthy() {
			ev = append(ev, m.R("abonnement", j.Last(s.Req("name").Str()), "endpoint", pushURL(c, pc.Req("pushEndpoint"))))
		}
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d/%d abonnement(s) push sans OIDC", len(ev), len(subs)), ev, nil)
	}
	return m.Pass(fmt.Sprintf("OIDC sur les %d abonnement(s) push", len(subs)), nil, nil)
}

// ===================================================================== Dataproc / Workbench

func dataprocClusters(c *m.Ctx) []j.V { return c.Get("dataproc.clusters").L() }

// DP-001
func dpPublic(c *m.Ctx) *m.Verdict {
	cl := dataprocClusters(c)
	if len(cl) == 0 {
		return m.NA("Aucun cluster Dataproc", nil)
	}
	var ev []any
	for _, x := range cl {
		if !dpInternalOnly(x) {
			ev = append(ev, m.R("cluster", x.Req("clusterName"), "région", x.G("labels").GD("goog-dataproc-location", ""),
				"image", x.P("config", "softwareConfig").GD("imageVersion", "")))
		}
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d/%d cluster(s) avec IP publique", len(ev), len(cl)), ev, nil)
	}
	return m.Pass(fmt.Sprintf("IP internes uniquement sur les %d cluster(s)", len(cl)), nil, nil)
}

// dpImageRe : re.match(r"([0-9]+)\.([0-9]+)", ...) (ancré au début de la chaîne).
var dpImageRe = regexp.MustCompile(`^([0-9]+)\.([0-9]+)`)

// dpInternalOnly : _dp_internal_only(x) : internalIpOnly effectif : valeur explicite, sinon défaut de l'image (vrai
// à partir des images 2.2).
func dpInternalOnly(x j.V) bool {
	cfg := x.G("config")
	if v := cfg.G("gceClusterConfig").G("internalIpOnly"); !v.Nil() {
		return v.Truthy()
	}
	img := ""
	if iv := cfg.G("softwareConfig").G("imageVersion"); iv.Truthy() {
		img = iv.Py()
	}
	sm := dpImageRe.FindStringSubmatch(img)
	if sm == nil {
		return false
	}
	major, minor, two := j.PyInt(sm[1]), j.PyInt(sm[2]), big.NewInt(2) // (int(g1), int(g2)) >= (2, 2)
	if d := major.Cmp(two); d != 0 {
		return d > 0
	}
	return minor.Cmp(two) >= 0
}

// DP-002
func dpCMEK(c *m.Ctx) *m.Verdict {
	cl := dataprocClusters(c)
	if len(cl) == 0 {
		return m.NA("Aucun cluster Dataproc", nil)
	}
	var ev []any
	for _, x := range cl {
		if !x.P("config", "encryptionConfig", "gcePdKmsKeyName").Truthy() {
			ev = append(ev, m.R("cluster", x.Req("clusterName")))
		}
	}
	return m.Info(fmt.Sprintf("%d/%d cluster(s) en CMEK", len(cl)-len(ev), len(cl)), ev, []string{cmekNote})
}

// cmekNote : CMEK_NOTE (checks/more.py).
const cmekNote = "Google chiffre ces données par défaut (AES-256, clés gérées par Google) : CMEK est un choix de " +
	"maîtrise des clés, à exiger seulement si une contrainte d'organisation l'impose " +
	"(gcp.restrictNonCmekServices, non collectée à ce jour)."

// DP-003
func dpSA(c *m.Ctx) *m.Verdict {
	cl := dataprocClusters(c)
	if len(cl) == 0 {
		return m.NA("Aucun cluster Dataproc", nil)
	}
	dflt := c.DefaultCESA()
	var ev []any
	for _, x := range cl {
		sa := x.P("config", "gceClusterConfig", "serviceAccount")
		if !sa.Truthy() || (sa.IsStr() && sa.Str() == dflt) {
			ev = append(ev, m.R("cluster", x.Req("clusterName"), "compte de service", sa.Or("défaut")))
		}
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d/%d cluster(s) avec le SA par défaut", len(ev), len(cl)), ev, nil)
	}
	return m.Pass(fmt.Sprintf("SA dédiés sur les %d cluster(s)", len(cl)), nil, nil)
}

func notebooks(c *m.Ctx) []j.V { return c.Get("notebooks.instances").L() }

// NB-001
func nbPublic(c *m.Ctx) *m.Verdict {
	nb := notebooks(c)
	if len(nb) == 0 {
		return m.NA("Aucune instance Workbench", nil)
	}
	var ev []any
	for _, x := range nb {
		if !x.P("gceSetup", "disablePublicIp").Truthy() {
			ev = append(ev, m.R("instance", j.Last(x.Req("name").Str()), "état", x.GD("state", "")))
		}
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d/%d instance(s) avec IP publique", len(ev), len(nb)), ev, nil)
	}
	return m.Pass(fmt.Sprintf("Aucune IP publique sur les %d instance(s)", len(nb)), nil, nil)
}

// NB-002
func nbSA(c *m.Ctx) *m.Verdict {
	nb := notebooks(c)
	if len(nb) == 0 {
		return m.NA("Aucune instance Workbench", nil)
	}
	dflt := c.DefaultCESA()
	var ev []any
	for _, x := range nb {
		g := x.G("gceSetup")
		var sas []j.V
		for _, s := range g.G("serviceAccounts").L() {
			sas = append(sas, s.G("email"))
		}
		if len(sas) == 0 {
			sas = []j.V{j.Of(dflt)}
		}
		root := j.PyLower(g.G("metadata").GD("notebook-disable-root", "false").Py()) != "true"
		hasDflt := false
		for _, s := range sas {
			if s.IsStr() && s.Str() == dflt {
				hasDflt = true
			}
		}
		if hasDflt || root {
			r := "non"
			if root {
				r = "oui"
			}
			ev = append(ev, m.R("instance", j.Last(x.Req("name").Str()), "compte de service", pyJoin(", ", sas), "root", r))
		}
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d/%d instance(s) concernée(s)", len(ev), len(nb)), ev, nil)
	}
	return m.Pass(fmt.Sprintf("SA dédié et root désactivé sur les %d instance(s)", len(nb)), nil, nil)
}
