// Package cvss : scores CVSS 3.1 et 4.0 (métriques de base et environnementales) et score de chaque non-conformité
// (portage de gcpaudit/cvss.py et gcpaudit/cvss_map.py ; tables, libellés et spécifications générés : cvss_gen.go).
//
// Mêmes opérations flottantes, dans le même ordre que le Python (pas de math.Pow) : scores identiques au bit près.
package cvss

import (
	"fmt"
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
	// métriques environnementales, dans l'ordre des vecteurs FIRST : exigences de sécurité puis métriques de base
	// modifiées (M + nom de la métrique de base) ; X (non défini) n'est jamais écrit dans un vecteur
	Reqs        = []string{"CR", "IR", "AR"}
	Env31       = envKeys(Order31)
	Env40       = envKeys(Order40)
	valuesEnv31 = envValues(values31, false)
	valuesEnv40 = envValues(values40, true)
)

func envKeys(order []string) []string {
	out := append([]string(nil), Reqs...)
	for _, k := range order {
		out = append(out, "M"+k)
	}
	return out
}

func envValues(base map[string]string, v40 bool) map[string]string {
	out := map[string]string{"CR": "HML", "IR": "HML", "AR": "HML"}
	for k, v := range base {
		out["M"+k] = v
	}
	if v40 {
		out["MSI"], out["MSA"] = "SHLN", "SHLN"
	}
	return out
}

// Rule : règle d'ajustement (ou de contexte) déclarative (voir cvss_map.py).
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

// Spec : vecteur de base d'un contrôle (ou motif de non-score NA), ajustements de base (Adj) et règles de contexte
// (Env : métriques de base modifiées, notation des métriques de base) ; Rows : contrôle noté ligne par ligne (chaque
// ligne de preuve comptée scorée seule, la plus grave fixe le score).
type Spec struct {
	NA, V31, V40, Scenario string
	Adj, Env               []Rule
	Rows                   bool
}

// ValueLabel : libellé français d'une valeur de métrique (exigence de sécurité, métrique modifiée comprises).
func ValueLabel(metric, value string) string {
	if metric == "CR" || metric == "IR" || metric == "AR" {
		metric = "REQ"
	} else if _, ok := valueLabel[metric]; !ok && strings.HasPrefix(metric, "M") && len(metric) > 1 {
		metric = metric[1:]
	}
	t, ok := valueLabel[metric]
	if !ok {
		t = valueLabel["IMPACT"]
	}
	if l, ok := t[value]; ok {
		return l
	}
	return value
}

// MetricLabelOf : libellé d'une métrique ; une métrique modifiée (MAV, MPR...) reprend celui de la métrique de base.
func MetricLabelOf(metric string) string {
	if l, ok := MetricLabel[metric]; ok {
		return l
	}
	if strings.HasPrefix(metric, "M") {
		if l, ok := MetricLabel[metric[1:]]; ok {
			return l + modifiedSuffix
		}
	}
	return metric
}

// pairs : « a:b/c:d » -> [[a b] [c d]] dans l'ordre (parse() Python : dernière valeur d'une clé répétée, à la place
// de sa première occurrence).
func pairs(vector string) [][2]string {
	var out [][2]string
	idx := map[string]int{}
	for _, part := range strings.Split(vector, "/") {
		if !strings.Contains(part, ":") || strings.HasPrefix(part, "CVSS:") {
			continue
		}
		k, v, _ := strings.Cut(part, ":")
		if i, ok := idx[k]; ok {
			out[i][1] = v
			continue
		}
		idx[k] = len(out)
		out = append(out, [2]string{k, v})
	}
	return out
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

// Fmt : vecteur de base, suivi des métriques environnementales définies (ni absentes ni X), dans l'ordre FIRST.
func Fmt(m map[string]string, version string) string {
	order, env := Order31, Env31
	if version != "3.1" {
		order, env = Order40, Env40
	}
	parts := make([]string, len(order))
	for i, k := range order {
		parts[i] = k + ":" + m[k]
	}
	out := "CVSS:" + version + "/" + strings.Join(parts, "/")
	for _, k := range env {
		if v, ok := m[k]; ok && v != "X" {
			out += "/" + k + ":" + v
		}
	}
	return out
}

// HasEnv : au moins une métrique environnementale définie.
func HasEnv(m map[string]string, version string) bool {
	env := Env31
	if version != "3.1" {
		env = Env40
	}
	for _, k := range env {
		if v, ok := m[k]; ok && v != "X" {
			return true
		}
	}
	return false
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

var req31 = map[string]float64{"H": 1.5, "M": 1.0, "L": 0.5}

// eff : valeur effective d'une métrique de base : la métrique modifiée si elle est définie.
func eff(m map[string]string, k string) string {
	if v, ok := m["M"+k]; ok && v != "X" {
		return v
	}
	return m[k]
}

// Score31Env : score environnemental CVSS 3.1 (spécification FIRST, section 7.3), métriques temporelles non
// définies ; v30 : équation de la version 3.0 pour une portée modifiée.
func Score31Env(m map[string]string, v30 bool) float64 {
	av, ac, pr, ui, sc := eff(m, "AV"), eff(m, "AC"), eff(m, "PR"), eff(m, "UI"), eff(m, "S")
	c, i, a := eff(m, "C"), eff(m, "I"), eff(m, "A")
	rq := func(k string) float64 {
		if w, ok := req31[m[k]]; ok {
			return w
		}
		return 1.0
	}
	cr, ir, ar := rq("CR"), rq("IR"), rq("AR")
	miss := math.Min(1-((1-cr*cia31[c])*(1-ir*cia31[i])*(1-ar*cia31[a])), 0.915)
	var impact float64
	if sc == "U" {
		impact = 6.42 * miss
	} else {
		b, n := miss*0.9731-0.02, 13
		if v30 {
			b, n = miss-0.02, 15
		}
		p := 1.0
		for k := 0; k < n; k++ {
			p = p * b
		}
		impact = 7.52*(miss-0.029) - 3.25*p
	}
	expl := 8.22 * av31[av] * ac31[ac] * pr31[sc][pr] * ui31[ui]
	if impact <= 0 {
		return 0.0
	}
	if sc == "U" {
		return roundup31(roundup31(math.Min(impact+expl, 10)))
	}
	return roundup31(roundup31(math.Min(1.08*(impact+expl), 10)))
}

// Score30Env : score environnemental CVSS 3.0 (équation d'impact modifié propre à 3.0).
func Score30Env(m map[string]string) float64 { return Score31Env(m, true) }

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
	switch {
	case m["SI"] == "S" || m["SA"] == "S": // MSI:S / MSA:S (sûreté)
		e[3] = 0
	case m["SC"] == "H" || m["SI"] == "H" || m["SA"] == "H":
		e[3] = 1
	default:
		e[3] = 2
	}
	e[4] = map[string]int{"A": 0, "P": 1, "U": 2}[m["E"]]
	if !((m["CR"] == "H" && vc == "H") || (m["IR"] == "H" && vi == "H") || (m["AR"] == "H" && va == "H")) {
		e[5] = 1
	}
	return e
}

// eff40 : valeurs effectives du calculateur FIRST (fonction m()) : métrique modifiée si elle est définie, E:X -> A,
// CR/IR/AR:X -> H.
func eff40(base map[string]string) map[string]string {
	m := map[string]string{}
	for _, k := range Order40 {
		m[k] = eff(base, k)
	}
	m["E"] = "A"
	if v, ok := base["E"]; ok && v != "X" {
		m["E"] = v
	}
	for _, k := range Reqs {
		m[k] = "H"
		if v, ok := base[k]; ok && v != "X" {
			m[k] = v
		}
	}
	return m
}

func key40(e [6]int) string {
	b := make([]byte, 6)
	for i, x := range e {
		b[i] = byte('0' + x)
	}
	return string(b)
}

// Score40 : score CVSS 4.0 : CVSS-B (métriques de base seules) ou CVSS-BE (avec métriques environnementales).
func Score40(base map[string]string) float64 {
	m := eff40(base)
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

// Score : (version, score, niveau) d'un vecteur complet, métriques environnementales comprises.
func Score(vector string) (string, float64, string) {
	m := Parse(vector)
	if strings.HasPrefix(vector, "CVSS:4.0/") {
		s := Score40(m)
		return "4.0", s, Rating(s)
	}
	var s float64
	if HasEnv(m, "3.1") {
		s = Score31Env(m, false)
	} else {
		s = Score31(m)
	}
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

// Req : exigences de sécurité d'un projet (« CR:L/IR:L/AR:L ») et leur raison.
type Req struct{ Metrics, Why string }

// Override : surcharge de la fiche de mission applicable à un constat (voir OverridesFor).
type Override struct{ Set31, Req, Label, Why string }

func copyMap(m map[string]string) map[string]string {
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func sameMap(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if w, ok := b[k]; !ok || w != v {
			return false
		}
	}
	return true
}

// mods : « AV:A/PR:H » -> « MAV:A/MPR:H ».
func mods(changes string) string {
	var out []string
	for _, kv := range pairs(changes) {
		out = append(out, "M"+kv[0]+":"+kv[1])
	}
	return strings.Join(out, "/")
}

// environmental : bloc « env » (exigences du projet, règles de contexte, surcharges) ; nil sans métrique
// environnementale.
func environmental(spec Spec, result *j.OMap, m31, m40 map[string]string, applied []Rule, req *Req,
	extra []Override) *j.OMap {
	e31, reqs := copyMap(m31), map[string]string{}
	factors := []any{}
	var env40 []string
	if req != nil {
		for _, kv := range pairs(req.Metrics) {
			reqs[kv[0]] = kv[1]
		}
		factors = append(factors, req.Metrics+" : "+req.Why)
	}
	for _, rl := range spec.Env {
		if match(rl, result) {
			before := copyMap(e31)
			apply(e31, rl.Set31)
			if !sameMap(e31, before) {
				env40 = append(env40, rl.Set40)
				factors = append(factors, mods(rl.Set31)+" : "+rl.Why)
			}
		}
	}
	for _, o := range extra {
		for _, kv := range pairs(o.Set31) {
			if kv[1] == "X" {
				e31[kv[0]] = m31[kv[0]]
			} else {
				e31[kv[0]] = kv[1]
			}
		}
		for _, kv := range pairs(o.Req) {
			reqs[kv[0]] = kv[1]
		}
		factors = append(factors, o.Label+" : "+o.Why)
	}
	e40 := To40(e31)
	apply(e40, spec.V40)
	for _, rl := range applied {
		apply(e40, rl.Set40)
	}
	for _, x := range env40 {
		apply(e40, x)
	}
	v31, v40 := copyMap(m31), copyMap(m40)
	for k, v := range reqs {
		v31[k], v40[k] = v, v
	}
	for _, k := range Order31 {
		if e31[k] != m31[k] {
			v31["M"+k] = e31[k]
		}
	}
	for _, k := range Order40 {
		if e40[k] != m40[k] {
			v40["M"+k] = e40[k]
		}
	}
	if !HasEnv(v31, "3.1") && !HasEnv(v40, "4.0") {
		return nil
	}
	s31 := Score31(m31)
	if HasEnv(v31, "3.1") {
		s31 = Score31Env(v31, false)
	}
	s40 := Score40(v40)
	return j.M("v3.1", j.M("vector", Fmt(v31, "3.1"), "score", s31, "rating", Rating(s31)),
		"v4.0", j.M("vector", Fmt(v40, "4.0"), "score", s40, "rating", Rating(s40)),
		"factors", factors)
}

// Assess : bloc « cvss » d'un constat non conforme (nil si le contrôle n'a pas de spécification). req : exigences de
// sécurité du projet (nil : non définies) ; extra : surcharges de la fiche de mission d'une partie scorée (ScoredParts
// : le constat, ou chacune de ses lignes comptées ; nil : aucune). Le bloc « env » n'est présent que si au moins une
// métrique environnementale est définie.
//
// Contrôle noté ligne par ligne (Rows) : chaque ligne de preuve comptée (« counted », toutes à défaut) est scorée
// seule ; le bloc est celui de la ligne la plus grave (score affiché en 3.1, puis en 4.0 ; la première en cas
// d'égalité), suivi de « rows » : par ligne de preuve, score affiché en 3.1 et 4.0, null pour une ligne non comptée.
func Assess(id string, result *j.OMap, req *Req, extra func(*j.OMap) []Override) *j.OMap {
	spec, ok := Specs[id]
	if !ok {
		return nil
	}
	if spec.NA != "" {
		return j.M("applicable", false, "reason", spec.NA)
	}
	ex := func(r *j.OMap) []Override {
		if extra == nil {
			return nil
		}
		return extra(r)
	}
	parts := ScoredParts(id, result)
	if parts == nil {
		return assess(spec, result, req, ex(result))
	}
	rows := make([]any, len(j.Of(result).G("evidence").L()))
	var best *j.OMap
	for _, p := range parts {
		b := assess(spec, p.Result, req, ex(p.Result))
		row := j.NewMap()
		for _, v := range []string{"v3.1", "v4.0"} {
			s := Shown(b, v)
			row.Set(v, j.M("vector", s.G("vector").X, "score", s.G("score").X))
		}
		rows[p.Index] = row
		if best == nil || shownScore(b, "v3.1") > shownScore(best, "v3.1") ||
			(shownScore(b, "v3.1") == shownScore(best, "v3.1") && shownScore(b, "v4.0") > shownScore(best, "v4.0")) {
			best = b
		}
	}
	best.Set("rows", rows)
	return best
}

// Part : partie d'un constat scorée seule : indice de la ligne de preuve, constat réduit à cette ligne.
type Part struct {
	Index  int
	Result *j.OMap
}

// ScoredParts : parties scorées seules d'un constat d'un contrôle noté ligne par ligne, une par ligne de preuve
// comptée (« counted », toutes à défaut) ; nil pour un contrôle noté globalement ou sans ligne comptée lisible (le
// constat entier est alors scoré).
func ScoredParts(id string, result *j.OMap) []Part {
	spec, ok := Specs[id]
	if !ok || !spec.Rows {
		return nil
	}
	r := j.Of(result)
	var counted map[int]bool
	if c := r.G("counted"); !c.Nil() {
		counted = map[int]bool{}
		for _, x := range c.L() {
			counted[x.Int()] = true
		}
	}
	var out []Part
	for i, x := range r.G("evidence").L() {
		if !x.IsMap() || (counted != nil && !counted[i]) {
			continue
		}
		one := result.Copy()
		one.Set("evidence", []any{x.X})
		out = append(out, Part{i, one})
	}
	return out
}

// Shown : score affiché d'un bloc « cvss » dans une version (« v3.1 », « v4.0 ») : environnemental s'il existe, de
// base sinon.
func Shown(block *j.OMap, version string) j.V {
	b := j.Of(block)
	if env := b.G("env"); !env.Nil() {
		return env.G(version)
	}
	return b.G(version)
}

func shownScore(block *j.OMap, version string) float64 {
	return Shown(block, version).G("score").Float()
}

func assess(spec Spec, result *j.OMap, req *Req, extra []Override) *j.OMap {
	m31 := Parse(spec.V31)
	var applied []Rule
	for _, rl := range spec.Adj {
		if rl.Set31 == "" && rl.Set40 == "" {
			continue
		}
		if match(rl, result) {
			before := copyMap(m31)
			apply(m31, rl.Set31)
			if !sameMap(m31, before) || rl.Set40 != "" { // un ajustement sans effet n'est pas cité
				applied = append(applied, rl)
			}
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
	out := j.M("applicable", true,
		"v3.1", j.M("vector", Fmt(m31, "3.1"), "score", s31, "rating", Rating(s31)),
		"v4.0", j.M("vector", Fmt(m40, "4.0"), "score", s40, "rating", Rating(s40)),
		"scenario", spec.Scenario, "adjustments", adjustments)
	if env := environmental(spec, result, m31, m40, applied, req, extra); env != nil {
		out.Set("env", env)
	}
	return out
}

// ------------------------------------------------------------------ contexte du projet

var envKeysSet = map[string]bool{"env": true, "environment": true, "environnement": true, "stage": true, "tier": true,
	"lifecycle": true, "type": true, "usage": true}
var prodTokens = j.SetOf("prod", "prd", "production", "live", "prod1", "prod2")
var nonprodTokens = j.SetOf("dev", "develop", "development", "test", "tests", "testing", "qa", "uat", "staging",
	"stage", "sandbox", "sbx", "poc", "demo", "tmp", "temp", "rec", "recette", "preprod", "pprod", "int",
	"integration", "hml", "homol", "homologation", "lab", "nonprod", "np", "qualif", "qualification")
var preprodRe = regexp.MustCompile(`pre[-_.]prod`)

// EnvWords : mots d'environnement (PROD_TOKENS et NONPROD_TOKENS Python), triés.
func EnvWords() []string {
	return j.SetOf(append(prodTokens.Sorted(), nonprodTokens.Sorted()...)...).Sorted()
}

func tokens(s string) []string {
	s = preprodRe.ReplaceAllString(j.PyLower(s), "preprod")
	return strings.FieldsFunc(s, func(r rune) bool { return r == '-' || r == '_' || r == '.' || r == '/' || j.IsPySpace(r) })
}

// ClassifyEnv : "prod", "nonprod" ou "".
func ClassifyEnv(value string) string {
	toks := tokens(value)
	for _, t := range toks {
		if prodTokens.Has(t) {
			return "prod"
		}
	}
	for _, t := range toks {
		if nonprodTokens.Has(t) {
			return "nonprod"
		}
	}
	return ""
}

// DetectEnv : (prod | nonprod | unknown, source) d'après les labels du projet, puis son ID et son nom.
func DetectEnv(project, name string, labels j.V) (string, string) {
	for _, kv := range labels.Items() {
		if envKeysSet[j.PyLower(kv.K)] {
			v := j.Py(kv.V)
			if e := ClassifyEnv(v); e != "" {
				return e, fmt.Sprintf("label %s=%s", kv.K, v)
			}
		}
	}
	for _, src := range []string{project, name} {
		if e := ClassifyEnv(src); e != "" {
			return e, "nom du projet"
		}
	}
	return "unknown", ""
}

var prodValues = j.SetOf("prod", "production", "prd", "live")
var nonprodValues = j.SetOf("nonprod", "non-prod", "non prod", "non-production", "non production", "hors-prod",
	"hors prod", "horsprod", "hors-production", "hors production", "preprod", "pre-prod", "préprod", "pré-prod",
	"preproduction", "pre-production", "préproduction", "pré-production")

// EnvValue : environnement indiqué dans la fiche de mission : prod / nonprod (synonymes et jetons usuels : dev,
// test, recette...), "" si non reconnu.
func EnvValue(v j.V) string {
	f := j.PyLower(j.PyStrip(v.Py()))
	switch {
	case prodValues.Has(f):
		return "prod"
	case nonprodValues.Has(f):
		return "nonprod"
	}
	return ClassifyEnv(f)
}

// Requirements : exigences de sécurité déduites de l'environnement : hors production -> CR:L/IR:L/AR:L ; production
// ou inconnu -> non définies (nil).
func Requirements(env, src string) *Req {
	if env != "nonprod" {
		return nil
	}
	return &Req{reqNonprod, "projet hors production (" + src + "), exigences de sécurité basses"}
}

// ------------------------------------------------------------------ fiche de mission

// ParseOverride : métriques d'une surcharge en notation CVSS 3.1 (« MAV:A/CR:L », « AV:A » vaut « MAV:A ») ->
// (métriques de base modifiées, exigences, libellé normalisé) ; erreur si une métrique ou une valeur est inconnue.
func ParseOverride(metrics j.V) (string, string, string, error) {
	text := ""
	if metrics.Truthy() {
		text = metrics.Py()
	}
	var parts []string
	for _, x := range strings.Split(strings.ReplaceAll(text, " ", ""), "/") {
		if x != "" && !strings.HasPrefix(x, "CVSS:") {
			parts = append(parts, x)
		}
	}
	if len(parts) == 0 {
		return "", "", "", fmt.Errorf("aucune métrique")
	}
	var mk, rk []string
	mv, rv := map[string]string{}, map[string]string{}
	for _, part := range parts {
		if !strings.Contains(part, ":") {
			return "", "", "", fmt.Errorf("métrique illisible : %s", part)
		}
		k, v, _ := strings.Cut(part, ":")
		k, v = j.PyUpper(k), j.PyUpper(v)
		if k == "CR" || k == "IR" || k == "AR" {
			if j.RuneLen(v) != 1 || !strings.Contains("HMLX", v) {
				return "", "", "", fmt.Errorf("valeur inconnue : %s", part)
			}
			if _, ok := rv[k]; !ok {
				rk = append(rk, k)
			}
			rv[k] = v
			continue
		}
		base := k
		if strings.HasPrefix(k, "M") {
			if _, ok := values31[k[1:]]; ok {
				base = k[1:]
			}
		}
		allowed, ok := values31[base]
		if !ok || j.RuneLen(v) != 1 || (v != "X" && !strings.Contains(allowed, v)) {
			return "", "", "", fmt.Errorf("métrique ou valeur inconnue : %s", part)
		}
		if _, ok := mv[base]; !ok {
			mk = append(mk, base)
		}
		mv[base] = v
	}
	var set31, req, label []string
	for _, k := range mk {
		set31 = append(set31, k+":"+mv[k])
		label = append(label, "M"+k+":"+mv[k])
	}
	for _, k := range rk {
		req = append(req, k+":"+rv[k])
		label = append(label, k+":"+rv[k])
	}
	return strings.Join(set31, "/"), strings.Join(req, "/"), strings.Join(label, "/"), nil
}

// resourceText : texte des colonnes d'une ligne de preuve, pour la correspondance avec « resources » (minuscules).
func resourceText(row j.V) string {
	var parts []string
	for _, kv := range row.Items() {
		parts = append(parts, cell(kv.V))
	}
	return j.PyLower(strings.Join(parts, " "))
}

// OverridesFor : surcharges de la fiche de mission applicables à un constat : même contrôle, projet absent ou
// identique, et, si « resources » est donné, chaque ressource du constat dans la liste. Entrées déjà validées.
func OverridesFor(overrides j.V, project, checkID string, result *j.OMap) []Override {
	var out []Override
	for _, o := range overrides.L() {
		if c := o.G("check"); !(c.IsStr() && c.Str() == checkID) {
			continue
		}
		if p := o.G("project"); p.Truthy() && !(p.IsStr() && p.Str() == project) {
			continue
		}
		var res []string
		for _, x := range o.G("resources").L() {
			res = append(res, j.PyLower(j.Py(x.X)))
		}
		if len(res) > 0 {
			var rows []j.V
			for _, x := range j.Of(result).G("evidence").L() {
				if x.IsMap() {
					rows = append(rows, x)
				}
			}
			ok := len(rows) > 0
			for _, row := range rows {
				n := resourceText(row)
				hit := false
				for _, r := range res {
					if strings.Contains(n, r) {
						hit = true
						break
					}
				}
				if n == "" || !hit {
					ok = false
					break
				}
			}
			if !ok {
				continue
			}
		}
		set31, req, label, _ := ParseOverride(o.G("metrics"))
		out = append(out, Override{set31, req, label, j.PyStrip(j.Py(o.G("why").X))})
	}
	return out
}

// CheckOverrides : erreurs de la clé « cvss_overrides » de la fiche de mission.
func CheckOverrides(items j.V) []string {
	var errs []string
	if !items.IsList() {
		return []string{"cvss_overrides : liste attendue"}
	}
	for i, o := range items.L() {
		n := i + 1
		if !o.IsMap() {
			errs = append(errs, fmt.Sprintf("cvss_overrides n°%d : objet attendu", n))
			continue
		}
		c := o.G("check")
		spec, ok := Specs[c.Str()]
		if !c.IsStr() || !ok || spec.NA != "" {
			errs = append(errs, fmt.Sprintf("cvss_overrides n°%d : contrôle scoré attendu dans « check » (%s)", n,
				j.Repr(c.X)))
		}
		why := ""
		if o.G("why").Truthy() {
			why = j.PyStrip(o.G("why").Py())
		}
		if why == "" {
			errs = append(errs, fmt.Sprintf("cvss_overrides n°%d : justification obligatoire (« why »)", n))
		}
		if _, _, _, err := ParseOverride(o.G("metrics")); err != nil {
			errs = append(errs, fmt.Sprintf("cvss_overrides n°%d : « metrics » %s", n, err))
		}
		if r := o.G("resources"); !r.Nil() && !r.IsList() {
			errs = append(errs, fmt.Sprintf("cvss_overrides n°%d : « resources » doit être une liste", n))
		}
	}
	return errs
}

// TrustedChecks : contrôles concernés par les identités de confiance et colonnes de preuve comparées.
var TrustedChecks = map[string][]string{"IAM-002": {"membre"}, "IAM-014": {"compte de service", "projet d'origine"}}

var memberPrefixes = []string{"user", "group", "domain", "serviceaccount"}

func stripMember(v string) string {
	if k, rest, ok := strings.Cut(v, ":"); ok && j.Contains(memberPrefixes, k) {
		return rest
	}
	return v
}

// identForms : formes comparables d'une identité (minuscules) : adresse sans préfixe, son domaine ; un projet tel quel.
func identForms(value any) []string {
	v := stripMember(j.PyLower(j.PyStrip(cell(value))))
	var out []string
	if v != "" {
		out = append(out, v)
	}
	if _, dom, ok := strings.Cut(v, "@"); ok {
		out = append(out, dom)
	}
	return out
}

// TrustedMatch : une déclaration (domaine, adresse ou projet) couvre une identité : égalité, ou sous-domaine du
// domaine déclaré.
func TrustedMatch(key string, value any) bool {
	k := stripMember(j.PyLower(j.PyStrip(key)))
	if k == "" {
		return false
	}
	for _, f := range identForms(value) {
		if f == k || strings.HasSuffix(f, "."+k) {
			return true
		}
	}
	return false
}

// TrustedFor : surcharge MPR:H d'un constat IAM-002 / IAM-014 dont toutes les identités sont déclarées de confiance
// dans la fiche de mission (« trusted_identities »).
func TrustedFor(mission j.V, checkID string, result *j.OMap) []Override {
	cols, ok := TrustedChecks[checkID]
	trusted := mission.G("trusted_identities")
	var rows []j.V
	for _, x := range j.Of(result).G("evidence").L() {
		if x.IsMap() {
			rows = append(rows, x)
		}
	}
	if !ok || !trusted.Truthy() || len(rows) == 0 {
		return nil
	}
	var used []string
	for _, row := range rows {
		found := ""
		for _, kv := range trusted.Items() {
			for _, col := range cols {
				if TrustedMatch(kv.K, row.G(col).X) {
					found = kv.K
					break
				}
			}
			if found != "" {
				break
			}
		}
		if found == "" {
			return nil
		}
		if !j.Contains(used, found) {
			used = append(used, found)
		}
	}
	parts := make([]string, len(used))
	for i, k := range used {
		parts[i] = k + " : " + j.PyStrip(cell(trusted.G(k).X))
	}
	return []Override{{Set31: "PR:H", Req: "", Label: "MPR:H",
		Why: "identités de confiance déclarées dans la fiche de mission (" + strings.Join(parts, " ; ") +
			"), traitées comme des identités internes"}}
}

// CheckTrusted : erreurs de la clé « trusted_identities » de la fiche de mission.
func CheckTrusted(items j.V) []string {
	if !items.IsMap() {
		return []string{"« trusted_identities » : objet attendu"}
	}
	var errs []string
	for _, kv := range items.Items() {
		if j.PyStrip(kv.K) == "" || !kv.V.IsStr() || j.PyStrip(kv.V.Str()) == "" {
			errs = append(errs, "« trusted_identities » / "+kv.K+" : justification obligatoire")
		}
	}
	return errs
}

// MissionRequirements : exigences de sécurité fixées par la fiche de mission pour un projet (clé du projet, sinon
// « * ») ; nil si absentes ; erreur si la valeur est invalide.
func MissionRequirements(mission j.V, project string) (*Req, error) {
	sr := mission.G("security_requirements")
	v := sr.G("*")
	if sr.Has(project) {
		v = sr.G(project)
	}
	if !v.Truthy() {
		return nil, nil
	}
	set31, req, _, err := ParseOverride(v)
	if err != nil {
		return nil, err
	}
	if set31 != "" {
		return nil, fmt.Errorf("seules CR, IR et AR sont admises (%s)", v.Py())
	}
	return &Req{req, "exigences de sécurité fixées dans la fiche de mission"}, nil
}
