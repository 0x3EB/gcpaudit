// Package cvss : scores CVSS 3.1 et 4.0 (métriques de base) et score de chaque non-conformité (portage de
// gcpaudit/cvss.py et gcpaudit/cvss_map.py ; tables, libellés et spécifications générés : cvss_gen.go).
//
// Mêmes opérations flottantes, dans le même ordre que le Python (pas de math.Pow) : scores identiques au bit près.
package cvss

import (
	"math"
	"regexp"
	"strings"
	"sync"

	"gcpaudit/internal/j"
)

var (
	Order31  = []string{"AV", "AC", "PR", "UI", "S", "C", "I", "A"}
	Order40  = []string{"AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA"}
	values31 = map[string]string{"AV": "NALP", "AC": "LH", "PR": "NLH", "UI": "NR", "S": "UC", "C": "HLN", "I": "HLN", "A": "HLN"}
	values40 = map[string]string{"AV": "NALP", "AC": "LH", "AT": "NP", "PR": "NLH", "UI": "NPA", "VC": "HLN", "VI": "HLN",
		"VA": "HLN", "SC": "HLN", "SI": "HLN", "SA": "HLN"}
)

// Rule : règle d'ajustement déclarative (voir cvss_map.py).
type Rule struct {
	HasCol            bool
	Col, Re           string
	Set31, Set40, Why string
	HasWhere          bool
	WhereCol, WhereRe string
	HasObs            bool
	Obs               string
	Every             bool
}

// Spec : vecteur de base d'un contrôle (ou motif de non-score NA).
type Spec struct {
	NA, V31, V40, Scenario string
	Adj                    []Rule
}

// ValueLabel : libellé français d'une valeur de métrique.
func ValueLabel(metric, value string) string {
	t, ok := valueLabel[metric]
	if !ok {
		t = valueLabel["IMPACT"]
	}
	if l, ok := t[value]; ok {
		return l
	}
	return value
}

// Parse : « CVSS:3.1/AV:N/... » ou « AV:N/... » -> {métrique: valeur}.
func Parse(vector string) map[string]string {
	out := map[string]string{}
	for _, part := range strings.Split(vector, "/") {
		if !strings.Contains(part, ":") || strings.HasPrefix(part, "CVSS:") {
			continue
		}
		k, v, _ := strings.Cut(part, ":")
		out[k] = v
	}
	return out
}

func Fmt(m map[string]string, version string) string {
	order := Order31
	if version != "3.1" {
		order = Order40
	}
	parts := make([]string, len(order))
	for i, k := range order {
		parts[i] = k + ":" + m[k]
	}
	return "CVSS:" + version + "/" + strings.Join(parts, "/")
}

func Valid(m map[string]string, version string) bool {
	vals := values31
	if version != "3.1" {
		vals = values40
	}
	for k, allowed := range vals {
		v, ok := m[k]
		if !ok || len(v) != 1 || !strings.Contains(allowed, v) {
			return false
		}
	}
	return true
}

func Rating(score float64) string {
	switch {
	case score == 0:
		return "none"
	case score < 4.0:
		return "low"
	case score < 7.0:
		return "medium"
	case score < 9.0:
		return "high"
	}
	return "critical"
}

// roundHalfUp : entier le plus proche, égalité vers +inf (Math.round JavaScript).
func roundHalfUp(x float64) float64 {
	r := math.Floor(x)
	if x-r >= 0.5 {
		r++
	}
	return r
}

// ------------------------------------------------------------------ CVSS 3.1

var (
	av31  = map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
	ac31  = map[string]float64{"L": 0.77, "H": 0.44}
	ui31  = map[string]float64{"N": 0.85, "R": 0.62}
	cia31 = map[string]float64{"H": 0.56, "L": 0.22, "N": 0.0}
	pr31  = map[string]map[string]float64{"U": {"N": 0.85, "L": 0.62, "H": 0.27}, "C": {"N": 0.85, "L": 0.68, "H": 0.5}}
)

func roundup31(x float64) float64 {
	i := int64(roundHalfUp(x * 100000))
	if i%10000 == 0 {
		return float64(i) / 100000.0
	}
	return (math.Floor(float64(i)/10000) + 1) / 10.0
}

func Score31(m map[string]string) float64 {
	iss := 1 - ((1 - cia31[m["C"]]) * (1 - cia31[m["I"]]) * (1 - cia31[m["A"]]))
	var impact float64
	if m["S"] == "U" {
		impact = 6.42 * iss
	} else {
		b := iss - 0.02
		p := 1.0
		for k := 0; k < 15; k++ {
			p = p * b
		}
		impact = 7.52*(iss-0.029) - 3.25*p
	}
	expl := 8.22 * av31[m["AV"]] * ac31[m["AC"]] * pr31[m["S"]][m["PR"]] * ui31[m["UI"]]
	if impact <= 0 {
		return 0.0
	}
	if m["S"] == "U" {
		return roundup31(math.Min(impact+expl, 10))
	}
	return roundup31(math.Min(1.08*(impact+expl), 10))
}

// ------------------------------------------------------------------ CVSS 4.0

var levels = map[string]map[string]float64{
	"AV": {"N": 0.0, "A": 0.1, "L": 0.2, "P": 0.3}, "PR": {"N": 0.0, "L": 0.1, "H": 0.2},
	"UI": {"N": 0.0, "P": 0.1, "A": 0.2}, "AC": {"L": 0.0, "H": 0.1}, "AT": {"N": 0.0, "P": 0.1},
	"VC": {"H": 0.0, "L": 0.1, "N": 0.2}, "VI": {"H": 0.0, "L": 0.1, "N": 0.2}, "VA": {"H": 0.0, "L": 0.1, "N": 0.2},
	"SC": {"H": 0.1, "L": 0.2, "N": 0.3}, "SI": {"S": 0.0, "H": 0.1, "L": 0.2, "N": 0.3},
	"SA": {"S": 0.0, "H": 0.1, "L": 0.2, "N": 0.3},
	"CR": {"H": 0.0, "M": 0.1, "L": 0.2}, "IR": {"H": 0.0, "M": 0.1, "L": 0.2}, "AR": {"H": 0.0, "M": 0.1, "L": 0.2},
}

var distKeys = []string{"AV", "PR", "UI", "AC", "AT", "VC", "VI", "VA", "SC", "SI", "SA", "CR", "IR", "AR"}

func macro40(m map[string]string) [6]int {
	av, pr, ui := m["AV"], m["PR"], m["UI"]
	var e [6]int
	switch {
	case av == "N" && pr == "N" && ui == "N":
		e[0] = 0
	case (av == "N" || pr == "N" || ui == "N") && av != "P":
		e[0] = 1
	default:
		e[0] = 2
	}
	if !(m["AC"] == "L" && m["AT"] == "N") {
		e[1] = 1
	}
	vc, vi, va := m["VC"], m["VI"], m["VA"]
	switch {
	case vc == "H" && vi == "H":
		e[2] = 0
	case vc == "H" || vi == "H" || va == "H":
		e[2] = 1
	default:
		e[2] = 2
	}
	if m["SC"] == "H" || m["SI"] == "H" || m["SA"] == "H" {
		e[3] = 1
	} else {
		e[3] = 2
	}
	e[4] = 0
	if !(vc == "H" || vi == "H" || va == "H") {
		e[5] = 1
	}
	return e
}

func key40(e [6]int) string {
	b := make([]byte, 6)
	for i, x := range e {
		b[i] = byte('0' + x)
	}
	return string(b)
}

func Score40(base map[string]string) float64 {
	m := map[string]string{}
	for k, v := range base {
		m[k] = v
	}
	for _, k := range []string{"CR", "IR", "AR"} {
		if _, ok := m[k]; !ok {
			m[k] = "H"
		}
	}
	allN := true
	for _, k := range []string{"VC", "VI", "VA", "SC", "SI", "SA"} {
		if m[k] != "N" {
			allN = false
		}
	}
	if allN {
		return 0.0
	}
	e := macro40(m)
	value := lookup40[key40(e)]
	lk := func(d [6]int) (float64, bool) {
		for _, x := range d {
			if x > 9 {
				return 0, false
			}
		}
		v, ok := lookup40[key40(d)]
		return v, ok
	}
	add := func(i, n int) [6]int { d := e; d[i] += n; return d }
	s1, ok1 := lk(add(0, 1))
	s2, ok2 := lk(add(1, 1))
	var s36 float64
	var ok36 bool
	switch {
	case e[2] == 1 && e[5] == 1, e[2] == 0 && e[5] == 1:
		s36, ok36 = lk(add(2, 1))
	case e[2] == 1 && e[5] == 0:
		s36, ok36 = lk(add(5, 1))
	case e[2] == 0 && e[5] == 0:
		left, okl := lk(add(5, 1))
		right, okr := lk(add(2, 1))
		if okl && okr && left > right {
			s36, ok36 = left, true
		} else {
			s36, ok36 = right, okr
		}
	default:
		d := e
		d[2]++
		d[5]++
		s36, ok36 = lk(d)
	}
	s4, ok4 := lk(add(3, 1))
	s5, ok5 := lk(add(4, 1))

	var maxes []string
	for _, a := range maxComposed["eq1"][e[0]] {
		for _, b := range maxComposed["eq2"][e[1]] {
			for _, c := range maxComposedEq3[e[2]][string(rune('0'+e[5]))] {
				for _, d := range maxComposed["eq4"][e[3]] {
					for _, f := range maxComposed["eq5"][e[4]] {
						maxes = append(maxes, a+b+c+d+f)
					}
				}
			}
		}
	}
	dist := map[string]float64{}
	for _, mv := range maxes {
		mx := Parse(mv)
		neg := false
		for _, k := range distKeys {
			dist[k] = levels[k][m[k]] - levels[k][mx[k]]
			if dist[k] < 0 {
				neg = true
			}
		}
		if neg {
			continue
		}
		break
	}
	cur1 := dist["AV"] + dist["PR"] + dist["UI"]
	cur2 := dist["AC"] + dist["AT"]
	cur36 := dist["VC"] + dist["VI"] + dist["VA"] + dist["CR"] + dist["IR"] + dist["AR"]
	cur4 := dist["SC"] + dist["SI"] + dist["SA"]
	step := 0.1
	ms1 := float64(maxSeverity["eq1"][e[0]]) * step
	ms2 := float64(maxSeverity["eq2"][e[1]]) * step
	ms36 := float64(maxSeverityEq36[e[2]][e[5]]) * step
	ms4 := float64(maxSeverity["eq4"][e[3]]) * step
	n := 0
	var n1, n2, n36, n4, n5 float64
	if ok1 {
		n++
		n1 = (value - s1) * (cur1 / ms1)
	}
	if ok2 {
		n++
		n2 = (value - s2) * (cur2 / ms2)
	}
	if ok36 {
		n++
		n36 = (value - s36) * (cur36 / ms36)
	}
	if ok4 {
		n++
		n4 = (value - s4) * (cur4 / ms4)
	}
	if ok5 {
		n++
		n5 = (value - s5) * 0
	}
	mean := 0.0
	if n != 0 {
		mean = (n1 + n2 + n36 + n4 + n5) / float64(n)
	}
	value = value - mean
	if value < 0 {
		value = 0.0
	}
	if value > 10 {
		value = 10.0
	}
	return roundHalfUp(value*10) / 10
}

// Score : (version, score, niveau) d'un vecteur complet.
func Score(vector string) (string, float64, string) {
	m := Parse(vector)
	if strings.HasPrefix(vector, "CVSS:4.0/") {
		s := Score40(m)
		return "4.0", s, Rating(s)
	}
	s := Score31(m)
	return "3.1", s, Rating(s)
}

// ------------------------------------------------------------------ score d'un constat

var (
	rxMu    sync.Mutex
	rxCache = map[string]*regexp.Regexp{}
)

func rx(p string) *regexp.Regexp {
	rxMu.Lock()
	defer rxMu.Unlock()
	r, ok := rxCache[p]
	if !ok {
		r = regexp.MustCompile(p)
		rxCache[p] = r
	}
	return r
}

// cell : _s() Python : None -> "", booléens True/False, sinon str().
func cell(x any) string {
	v := j.Of(x)
	if v.Nil() {
		return ""
	}
	return v.Py()
}

func match(rl Rule, result *j.OMap) bool {
	r := j.Of(result)
	if rl.HasObs && !rx(rl.Obs).MatchString(r.G("observed").Str()) {
		return false
	}
	if !rl.HasCol {
		return rl.HasObs
	}
	var rows []j.V
	for _, x := range r.G("evidence").L() {
		if x.IsMap() {
			rows = append(rows, x)
		}
	}
	if rl.HasWhere {
		var kept []j.V
		for _, x := range rows {
			if rx(rl.WhereRe).MatchString(cell(x.G(rl.WhereCol).X)) {
				kept = append(kept, x)
			}
		}
		rows = kept
	}
	hits := 0
	for _, x := range rows {
		if rx(rl.Re).MatchString(cell(x.G(rl.Col).X)) {
			hits++
		}
	}
	if rl.Every {
		return len(rows) > 0 && hits == len(rows)
	}
	return hits > 0
}

func apply(m map[string]string, changes string) {
	for k, v := range Parse(changes) {
		m[k] = v
	}
}

// To40 : correspondance 3.1 -> 4.0 avant surcharges (voir cvss_map.py).
func To40(m31 map[string]string) map[string]string {
	at := "N"
	if m31["AC"] == "H" {
		at = "P"
	}
	ui := "P"
	if m31["UI"] == "N" {
		ui = "N"
	}
	m := map[string]string{"AV": m31["AV"], "AC": "L", "AT": at, "PR": m31["PR"], "UI": ui,
		"VC": m31["C"], "VI": m31["I"], "VA": m31["A"]}
	if m31["S"] == "C" {
		m["SC"], m["SI"], m["SA"] = m31["C"], m31["I"], m31["A"]
	} else {
		m["SC"], m["SI"], m["SA"] = "N", "N", "N"
	}
	return m
}

// Assess : bloc « cvss » d'un constat non conforme (nil si le contrôle n'a pas de spécification).
func Assess(id string, result *j.OMap) *j.OMap {
	spec, ok := Specs[id]
	if !ok {
		return nil
	}
	if spec.NA != "" {
		return j.M("applicable", false, "reason", spec.NA)
	}
	m31 := Parse(spec.V31)
	var applied []Rule
	for _, rl := range spec.Adj {
		if rl.Set31 == "" && rl.Set40 == "" {
			continue
		}
		if match(rl, result) {
			apply(m31, rl.Set31)
			applied = append(applied, rl)
		}
	}
	m40 := To40(m31)
	apply(m40, spec.V40)
	for _, rl := range applied {
		apply(m40, rl.Set40)
	}
	s31, s40 := Score31(m31), Score40(m40)
	adjustments := []any{}
	for _, rl := range applied {
		var what []string
		if rl.Set31 != "" {
			what = append(what, "3.1 "+rl.Set31)
		}
		if rl.Set40 != "" {
			what = append(what, "4.0 "+rl.Set40)
		}
		adjustments = append(adjustments, strings.Join(what, " ; ")+" : "+rl.Why)
	}
	return j.M("applicable", true,
		"v3.1", j.M("vector", Fmt(m31, "3.1"), "score", s31, "rating", Rating(s31)),
		"v4.0", j.M("vector", Fmt(m40, "4.0"), "score", s40, "rating", Rating(s40)),
		"scenario", spec.Scenario, "adjustments", adjustments)
}
