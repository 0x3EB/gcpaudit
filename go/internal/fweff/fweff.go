// Package fweff : pare-feu EFFECTIF d'une interface de VM depuis Internet (portage de gcpaudit/fweff.py).
//
// Ordre GCP : politiques hiérarchiques (allow / deny / goto_next), puis règles VPC et politiques réseau
// (selon networkFirewallPolicyEnforcementOrder), puis refus implicite. Prudence : un deny restreint
// (géo, FQDN, tags...) ne bloque pas tout Internet ; un allow ciblant des secure tags est supposé s'appliquer.
package fweff

import (
	"fmt"
	"sort"
	"strings"

	"gcpaudit/internal/j"
)

var Internet = j.SetOf("0.0.0.0/0", "::/0")
var proto = map[string]string{"6": "tcp", "17": "udp", "132": "sctp"}
var HighProbes = []int{1, 8443, 31337, 50000, 65535}
var UDPProbes = []int{53, 123, 161, 500, 1194, 1900, 11211, 51820}

// family : FAMILY (famille d'adresses d'une plage source Internet).
var family = map[string]string{"0.0.0.0/0": "v4", "::/0": "v6"}

// famsOf : _fams(src) : familles d'adresses Internet ("v4", "v6") des plages sources.
func famsOf(src j.V) j.Set {
	out := j.Set{}
	for _, s := range src.Strs() {
		if f, ok := family[s]; ok {
			out.Add(f)
		}
	}
	return out
}

// Range : (protocole, port bas, port haut) ; HasPorts=false pour les protocoles sans port (icmp...).
type Range struct {
	P        string
	Lo, Hi   int
	HasPorts bool
}

func ranges(l4 j.V) []Range {
	var out []Range
	for _, a := range l4.L() {
		p := j.PyLower(a.G("IPProtocol").Or(a.G("ipProtocol")).Or("").Py())
		if m, ok := proto[p]; ok {
			p = m
		}
		switch p {
		case "all":
			out = append(out, Range{"all", 0, 65535, true})
		case "tcp", "udp", "sctp":
			ports := a.G("ports").L()
			if len(ports) == 0 {
				out = append(out, Range{p, 0, 65535, true})
			}
			for _, x := range ports {
				lo, hi, _ := strings.Cut(x.Py(), "-")
				if hi == "" {
					hi = lo
				}
				out = append(out, Range{p, j.AtoiStrict(lo), j.AtoiStrict(hi), true})
			}
		default:
			out = append(out, Range{P: p})
		}
	}
	return out
}

func covers(rs []Range, pr string, port int) bool {
	for _, r := range rs {
		if r.P == "all" || (r.P == pr && r.HasPorts && r.Lo <= port && port <= r.Hi) {
			return true
		}
	}
	return false
}

type Rule struct {
	Label      string
	Priority   float64
	Action     string
	Ranges     []Range
	Fams       j.Set // familles d'adresses Internet de la source : {"v4", "v6"}
	Internet   bool  // bool(fams)
	Restricted bool
	TargetsOK  bool
}

func newRule(label string, priority float64, action string, rs []Range, fs j.Set, restricted, targetsOK bool) Rule {
	return Rule{Label: label, Priority: priority, Action: action, Ranges: rs, Fams: fs, Internet: len(fs) > 0,
		Restricted: restricted, TargetsOK: targetsOK}
}

// Matches : matches(proto, port, fam) ; fam : famille d'adresses de la source ("v4" / "v6"), "" = None (Internet
// sans distinction).
func (r Rule) Matches(pr string, port int, fam string) bool {
	if !r.TargetsOK || !r.Internet || !covers(r.Ranges, pr, port) {
		return false
	}
	if fam != "" && !r.Fams[fam] {
		return false
	}
	if r.Action == "deny" && r.Restricted {
		return false // deny partiel : ne bloque pas tout Internet
	}
	return true
}

func sortRules(rs []Rule) {
	sort.SliceStable(rs, func(a, b int) bool {
		if rs[a].Priority != rs[b].Priority {
			return rs[a].Priority < rs[b].Priority
		}
		return rank(rs[a]) < rank(rs[b])
	})
}

func rank(r Rule) int {
	if r.Action == "deny" {
		return 0
	}
	return 1
}

func vpcRules(fws j.V) []Rule {
	var out []Rule
	for _, r := range fws.L() {
		if r.G("disabled").Truthy() || r.GD("direction", "INGRESS").Str() != "INGRESS" {
			continue
		}
		act := "deny"
		if r.G("allowed").Truthy() {
			act = "allow"
		}
		out = append(out, newRule("VPC "+r.G("name").Py(), r.GD("priority", 1000).Float(), act,
			ranges(r.G("allowed").Or(r.G("denied"))), famsOf(r.G("sourceRanges")),
			(r.G("sourceTags").Truthy() || r.G("sourceServiceAccounts").Truthy()) && act == "deny", true))
	}
	return out
}

var kinds = map[string]string{"HIERARCHY": "hiérarchique", "NETWORK": "réseau", "NETWORK_REGIONAL": "réseau régionale"}

// PolicyRuleLabel : policy_rule_label(pol, r) : libellé d'une règle de politique de pare-feu (celui que renvoie
// Decide). pol.get("type", "").lower() est évalué même pour un type connu : un type présent mais non chaîne (None
// compris) lève AttributeError, comme en Python.
func PolicyRuleLabel(pol, r j.V) string {
	t := pol.GD("type", "")
	typ, isStr := t.X.(string)
	if !isStr {
		panic(fmt.Sprintf("AttributeError: '%s' object has no attribute 'lower'", j.PyType(t)))
	}
	kind, ok := kinds[typ]
	if !ok {
		kind = j.PyLower(typ)
	}
	pname := pol.G("displayName").Or(pol.G("shortName")).Or(pol.GD("name", "")).Py()
	name := r.G("ruleName").Or("prio " + r.G("priority").Py()).Py()
	return "politique " + kind + " " + pname + " / " + name
}

func policyRules(pol j.V, sas j.Set, network string) []Rule {
	var out []Rule
	for _, r := range pol.G("rules").L() {
		if r.G("disabled").Truthy() || r.GD("direction", "INGRESS").Str() != "INGRESS" {
			continue
		}
		m := r.G("match").Or(j.NewMap())
		restricted := false
		for _, k := range []string{"srcFqdns", "srcRegionCodes", "srcThreatIntelligences", "srcAddressGroups", "srcSecureTags"} {
			if m.G(k).Truthy() {
				restricted = true
			}
		}
		ok := true
		if ts := r.G("targetServiceAccounts"); ts.Truthy() && len(sas.Inter(j.SetOf(ts.Strs()...))) == 0 {
			ok = false
		}
		if tr := r.G("targetResources"); tr.Truthy() && network != "" && !j.Contains(tr.Strs(), network) {
			ok = false
		}
		act := r.GD("action", "allow").Str()
		if act == "apply_security_profile_group" {
			act = "allow"
		}
		out = append(out, newRule(PolicyRuleLabel(pol, r), r.GD("priority", 0).Float(), act,
			ranges(m.G("layer4Configs")), famsOf(m.G("srcIpRanges")), restricted, ok))
	}
	sortRules(out)
	return out
}

type Evaluator struct {
	hier     [][]Rule
	tail     [][]Rule
	AllRules []Rule
}

// New : eff = réponse getEffectiveFirewalls ; order = networkFirewallPolicyEnforcementOrder du réseau.
func New(eff j.V, instanceSAs []string, network, order string) *Evaluator {
	sas := j.SetOf(instanceSAs...)
	pols := eff.G("firewallPolicys").Or(eff.G("firewallPolicies")).L()
	e := &Evaluator{}
	var netG, netR []Rule
	for _, p := range pols {
		switch p.G("type").Str() {
		case "HIERARCHY":
			e.hier = append(e.hier, policyRules(p, sas, network))
		case "NETWORK":
			netG = append(netG, policyRules(p, sas, network)...)
		case "NETWORK_REGIONAL":
			netR = append(netR, policyRules(p, sas, network)...)
		}
	}
	vpc := vpcRules(eff.G("firewalls"))
	sortRules(vpc)
	if order == "BEFORE_CLASSIC_FIREWALL" {
		e.tail = [][]Rule{netG, netR, vpc}
	} else {
		e.tail = [][]Rule{vpc, netG, netR}
	}
	for _, lvl := range append(append([][]Rule{}, e.hier...), e.tail...) {
		e.AllRules = append(e.AllRules, lvl...)
	}
	return e
}

// Decide : decide(proto, port, fam) : ("open"|"closed", libellé de la règle décisive) ; fam : famille d'adresses
// de la source ("v4" / "v6"), "" = None (Internet sans distinction).
func (e *Evaluator) Decide(pr string, port int, fam string) (string, string) {
	for _, level := range append(append([][]Rule{}, e.hier...), e.tail...) {
		for _, r := range level {
			if r.Matches(pr, port, fam) {
				if r.Action == "allow" {
					return "open", r.Label
				}
				if r.Action == "deny" {
					return "closed", r.Label
				}
				break // goto_next : niveau suivant
			}
		}
	}
	return "closed", "refus implicite"
}

// Open : (protocole, port, règle) ouvert depuis Internet.
type Open struct {
	Proto string
	Port  int
	Rule  string
}

// OpenPorts : open_ports(extra_ports) (fams=None : Internet sans distinction de famille d'adresses) : ports
// ouverts depuis Internet + libellé de la règle si « tous ports » ("" sinon).
func (e *Evaluator) OpenPorts(extra []int) ([]Open, string) { return e.openPorts(extra, []string{""}) }

// OpenPortsFams : open_ports(extra_ports, fams) ; fams : familles d'adresses des IP publiques de l'interface
// ({"v4"}, {"v6"} ou les deux), évaluées dans l'ordre sorted(fams) : un port est ouvert s'il l'est pour au moins
// une famille (règle décisive de la première), « tous ports » si une famille ouvre tout par une même règle.
func (e *Evaluator) OpenPortsFams(extra []int, fams j.Set) ([]Open, string) {
	return e.openPorts(extra, fams.Sorted())
}

// openPorts : passes = familles évaluées successivement ("" = None).
func (e *Evaluator) openPorts(extra []int, passes []string) ([]Open, string) {
	cand := map[int]bool{22: true, 80: true, 443: true, 3389: true}
	for _, p := range extra {
		cand[p] = true
	}
	for _, r := range e.AllRules {
		if r.Action == "allow" && r.Internet {
			for _, x := range r.Ranges {
				if x.HasPorts && !(x.Lo == 0 && x.Hi == 65535) {
					cand[x.Lo], cand[x.Hi] = true, true
				}
			}
		}
	}
	everyLab := ""
	for _, f := range passes {
		allOpen := true
		labels := map[string]bool{}
		first := ""
		for i, p := range HighProbes {
			st, lab := e.Decide("tcp", p, f)
			if i == 0 {
				first = lab
			}
			if st != "open" {
				allOpen = false
			}
			labels[lab] = true
		}
		if allOpen && len(labels) == 1 {
			everyLab = first
			break
		}
	}
	tcp := make([]int, 0, len(cand))
	for p := range cand {
		tcp = append(tcp, p)
	}
	sort.Ints(tcp)
	var res []Open
	for _, pp := range []struct {
		proto string
		ports []int
	}{{"tcp", tcp}, {"udp", UDPProbes}} {
		for _, port := range pp.ports {
			for _, f := range passes {
				if st, lab := e.Decide(pp.proto, port, f); st == "open" {
					res = append(res, Open{pp.proto, port, lab})
					break
				}
			}
		}
	}
	return res, everyLab
}
