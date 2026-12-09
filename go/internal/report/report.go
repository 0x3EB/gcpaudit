// Package report : rapports findings.json et report.html autonome (portage de gcpaudit/report.py), et
// synthèse multi-projets index.html + consolidated.json (portage de gcpaudit/report_multi.py).
//
// Sortie identique octet pour octet à celle du Python (hors chaîne de version) : html.escape Python,
// str()/repr() Python des valeurs, json.dump(ensure_ascii=False, indent=2), ordre des dict, tris stables.
package report

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"gcpaudit/internal/cvss"
	"gcpaudit/internal/j"
	"gcpaudit/internal/model"
	"gcpaudit/internal/prowler"
	"gcpaudit/internal/version"
)

// MaxRows : lignes de preuve affichées par tableau.
const MaxRows = 500

// sevKeys : clés de SEV_ORDER dans l'ordre.
var sevKeys = []string{"critical", "high", "medium", "low", "info"}

var covLabel = map[string]string{"denied": "accès refusé", "disabled": "API désactivée dans le projet audité",
	"qdisabled": "API désactivée côté projet de quota",
	"qdenied":   "projet de quota refusé (serviceusage.services.use)", "notfound": "introuvable", "error": "erreur",
	"absent": "non collecté", "bug": "erreur d'analyse", "noapi": "API source non activée dans le projet"}

// covLab : COV_LABEL.get(status, status).
func covLab(st j.V) j.V {
	if s, ok := st.X.(string); ok {
		if l, ok := covLabel[s]; ok {
			return j.V{X: l}
		}
	}
	return st
}

func keyError(k string) { panic(fmt.Sprintf("KeyError: '%s'", k)) }

func sevOrder(s string) int {
	v, ok := model.SevOrder[s]
	if !ok {
		keyError(s)
	}
	return v
}

func sevLabel(s string) string {
	v, ok := model.SevLabel[s]
	if !ok {
		keyError(s)
	}
	return v
}

func statusLabel(s string) string {
	v, ok := model.StatusLabel[s]
	if !ok {
		keyError(s)
	}
	return v
}

// sectionName : dict(SECTIONS)[k].
func sectionName(k string) string {
	for _, s := range model.Sections {
		if s.Key == k {
			return s.Name
		}
	}
	keyError(k)
	return ""
}

// sectionIndex : {k: i for i, (k, _) in enumerate(SECTIONS)}[k].
func sectionIndex(k string) int {
	for i, s := range model.Sections {
		if s.Key == k {
			return i
		}
	}
	keyError(k)
	return 0
}

// ------------------------------------------------------------------ summary

type summ struct {
	controls, pass, fail, info, na, notEvaluated int
	fbs                                          map[string]int
	rate                                         string // repr(float) ; "" si None
}

func summarize(results, coverage []*j.OMap) summ {
	st := map[string]int{}
	sev := map[string]int{}
	for _, r := range results {
		rv := j.Of(r)
		s := rv.Req("status").Str()
		st[s]++
		if s == "FAIL" {
			sev[rv.Req("severity").Str()]++
		}
	}
	s := summ{controls: len(results) + len(coverage), pass: st["PASS"], fail: st["FAIL"], info: st["INFO"],
		na: st["NA"], notEvaluated: len(coverage), fbs: map[string]int{}}
	for _, k := range sevKeys {
		s.fbs[k] = sev[k]
	}
	if ev := st["PASS"] + st["FAIL"]; ev > 0 {
		s.rate = pyRound1(float64(100*st["PASS"]) / float64(ev))
	}
	return s
}

// pyRound1 : repr(round(x, 1)) (arrondi correct de la valeur binaire exacte, demi-pair).
func pyRound1(x float64) string {
	f, _ := strconv.ParseFloat(strconv.FormatFloat(x, 'f', 1, 64), 64)
	return j.PyFloat(f)
}

func (s summ) omap() *j.OMap {
	fbs := j.NewMap()
	for _, k := range sevKeys {
		fbs.Set(k, s.fbs[k])
	}
	var rate any
	if s.rate != "" {
		rate = json.Number(s.rate)
	}
	return j.M("controls", s.controls, "pass", s.pass, "fail", s.fail, "info", s.info, "na", s.na,
		"not_evaluated", s.notEvaluated, "fail_by_severity", fbs, "compliance_rate", rate)
}

// Summary : synthèse chiffrée (compliance_rate : json.Number au format repr(float) Python, ou nil).
func Summary(results, coverage []*j.OMap) *j.OMap { return summarize(results, coverage).omap() }

// ------------------------------------------------------------------ findings.json

func mergedMeta(c *model.Ctx, extraMeta *j.OMap) *j.OMap {
	m := j.NewMap()
	m.Update(c.MetaV.Map())
	if extraMeta != nil {
		m.Update(extraMeta)
	}
	return m
}

// WriteJSON : findings.json.
func WriteJSON(path string, c *model.Ctx, results, coverage []*j.OMap, extraMeta *j.OMap) error {
	meta := mergedMeta(c, extraMeta)
	meta.Set("report_version", version.Version)
	out := j.M("meta", meta, "summary", Summary(results, coverage), "results", results, "coverage", coverage)
	return writeText(path, pyJSON(out, 2))
}

// ------------------------------------------------------------------ HTML : briques

// rowsOf : liste de lignes (dict) d'une valeur de preuve.
func rowsOf(v j.V) []*j.OMap {
	if rs, ok := v.X.([]*j.OMap); ok {
		return rs
	}
	var out []*j.OMap
	for _, x := range v.L() {
		m := j.Of(x.X).Map()
		if m == nil {
			m = j.NewMap()
		}
		out = append(out, m)
	}
	return out
}

func table(rows []*j.OMap, maxRows int) string {
	if len(rows) == 0 {
		return ""
	}
	var cols []string
	seen := map[string]bool{}
	for _, r := range rows {
		for _, k := range r.Keys() {
			if !seen[k] {
				seen[k] = true
				cols = append(cols, k)
			}
		}
	}
	var b strings.Builder
	b.WriteString("<div class='tw'><table><thead><tr>")
	for _, c := range cols {
		b.WriteString("<th>" + e(c) + "</th>")
	}
	b.WriteString("</tr></thead><tbody>")
	for i, r := range rows {
		if i >= maxRows {
			break
		}
		b.WriteString("<tr>")
		for _, c := range cols {
			v, ok := r.Get(c)
			if !ok {
				v = ""
			}
			if c == "id" {
				b.WriteString("<td class='id'>" + e(v) + "</td>")
			} else {
				b.WriteString("<td>" + e(v) + "</td>")
			}
		}
		b.WriteString("</tr>")
	}
	b.WriteString("</tbody></table></div>")
	if len(rows) > maxRows {
		fmt.Fprintf(&b, "<p class='muted'>… %d ligne(s) supplémentaire(s) dans findings.json</p>", len(rows)-maxRows)
	}
	return b.String()
}

func badge(sev, status string) string {
	switch status {
	case "PASS":
		return "<span class='b pass'>Conforme</span>"
	case "NA":
		return "<span class='b na'>N/A</span>"
	case "INFO":
		return "<span class='b info'>Observation</span>"
	}
	return "<span class='b " + sev + "'>" + e(sevLabel(sev)) + "</span>"
}

// ------------------------------------------------------------------ CVSS

// ratingLabel : RATING_LABEL[x] (KeyError si inconnu).
func ratingLabel(x j.V) string {
	if s, ok := x.X.(string); ok {
		if l, ok := cvss.RatingLabel[s]; ok {
			return l
		}
	}
	keyError(x.Py())
	return ""
}

// metricLabel : METRIC_LABEL[k].
func metricLabel(k string) string {
	l, ok := cvss.MetricLabel[k]
	if !ok {
		keyError(k)
	}
	return l
}

// score1 : f"{x:.1f}".
func score1(x j.V) string { return fmt.Sprintf("%.1f", x.Float()) }

// cvssScoreTxt : « 7.5 (Élevée) » ; « — » si absent (cvss_score_txt).
func cvssScoreTxt(c j.V) string {
	if !c.Truthy() {
		return "—"
	}
	return score1(c.Req("score")) + " (" + ratingLabel(c.Req("rating")) + ")"
}

// cvssBadge : cvss_badge.
func cvssBadge(c j.V) string {
	rating := c.Req("rating")
	cls := pyStr(rating)
	if rating.X == "none" {
		cls = "na"
	}
	return "<span class='b " + cls + "'>" + score1(c.Req("score")) + " " + e(ratingLabel(rating)) + "</span>"
}

// cvssRows : CVSS_ROWS, (métrique 3.1, métrique 4.0) ; "" : sans équivalent dans cette version.
var cvssRows = [][2]string{{"AV", "AV"}, {"AC", "AC"}, {"", "AT"}, {"PR", "PR"}, {"UI", "UI"}, {"S", ""},
	{"C", "VC"}, {"I", "VI"}, {"A", "VA"}, {"", "SC"}, {"", "SI"}, {"", "SA"}}

// cvssMetric : f"{k}:{m[k]} ({value_label(k, m[k])})" ; « — » si la métrique n'existe pas dans cette version.
func cvssMetric(m map[string]string, k string) string {
	if k == "" {
		return "—"
	}
	v, ok := m[k]
	if !ok {
		keyError(k)
	}
	return k + ":" + v + " (" + cvss.ValueLabel(k, v) + ")"
}

// cvssBlock : scores CVSS d'une non-conformité : badges, vecteurs, détail métrique par métrique, scénario,
// ajustements (cvss_block).
func cvssBlock(cv j.V) string {
	if !cv.Truthy() {
		return ""
	}
	if !cv.G("applicable").Truthy() {
		return "<p class='muted'><b>CVSS :</b> non scoré. " + e(cv.GD("reason", "")) + "</p>"
	}
	a, b := cv.Req("v3.1"), cv.Req("v4.0")
	m31, m40 := cvss.Parse(a.Req("vector").Str()), cvss.Parse(b.Req("vector").Str())
	rows := make([]*j.OMap, 0, len(cvssRows))
	for _, k := range cvssRows {
		label := metricLabel(iif(k[0] != "", k[0], k[1]))
		rows = append(rows, j.M("métrique", label, "CVSS 3.1", cvssMetric(m31, k[0]), "CVSS 4.0", cvssMetric(m40, k[1])))
	}
	var adj strings.Builder
	for _, x := range cv.G("adjustments").L() {
		adj.WriteString("<li>" + e(x) + "</li>")
	}
	env := cv.G("env")
	head := "<p><b>CVSS 3.1 :</b> " + cvssBadge(a) + " <code>" + e(a.Req("vector")) + "</code><br>" +
		"<b>CVSS 4.0 :</b> " + cvssBadge(b) + " <code>" + e(b.Req("vector")) + "</code></p>"
	ctx := ""
	if env.Truthy() {
		ea, eb := env.Req("v3.1"), env.Req("v4.0")
		e31, e40 := cvss.Parse(ea.Req("vector").Str()), cvss.Parse(eb.Req("vector").Str())
		head = "<p><b>CVSS 3.1 environnemental :</b> " + cvssBadge(ea) + " <code>" + e(ea.Req("vector")) + "</code><br>" +
			"<b>CVSS 4.0 (CVSS-BE) :</b> " + cvssBadge(eb) + " <code>" + e(eb.Req("vector")) + "</code><br>" +
			"<span class='muted'>Score de base (majorant) : " + score1(a.Req("score")) + " en 3.1, " +
			score1(b.Req("score")) + " en 4.0.</span></p>"
		var erows []*j.OMap
		seen := map[string]bool{}
		for _, k := range append(append([]string{}, cvss.Env31...), cvss.Env40...) {
			_, in31 := e31[k]
			_, in40 := e40[k]
			if seen[k] || !(in31 || in40) {
				continue
			}
			seen[k] = true
			c31, c40 := "—", "—"
			if in31 {
				c31 = k + ":" + e31[k] + " (" + cvss.ValueLabel(k, e31[k]) + ")"
			}
			if in40 {
				c40 = k + ":" + e40[k] + " (" + cvss.ValueLabel(k, e40[k]) + ")"
			}
			erows = append(erows, j.M("métrique", cvss.MetricLabelOf(k), "CVSS 3.1", c31, "CVSS 4.0", c40))
		}
		var facts strings.Builder
		for _, x := range env.G("factors").L() {
			facts.WriteString("<li>" + e(x) + "</li>")
		}
		ctx = "<p><b>Contexte (score environnemental) :</b></p><ul>" + facts.String() + "</ul>" + table(erows, MaxRows)
	}
	var o strings.Builder
	o.WriteString(head)
	o.WriteString("<details class='cv'><summary>Détail du calcul CVSS</summary><div class='cvd'>")
	o.WriteString("<p><b>Scénario :</b> " + e(cv.GD("scenario", "")) + "</p>" + table(rows, MaxRows))
	if adj.Len() > 0 {
		o.WriteString("<p><b>Ajustements selon les preuves :</b></p><ul>" + adj.String() + "</ul>")
	} else {
		o.WriteString("<p class='muted'>Aucun ajustement : vecteur de base du contrôle.</p>")
	}
	o.WriteString(ctx)
	o.WriteString("<p class='muted'>Métriques de base (CVSS 3.1, CVSS-B 4.0)")
	if env.Truthy() {
		o.WriteString(" et environnementales (CVSS 3.1 environnemental, CVSS-BE 4.0)")
	}
	o.WriteString(" ; calcul identique aux calculateurs officiels FIRST. Méthode : annexe D.</p></div></details>")
	return o.String()
}

// cvssOf : score affiché d'une version (« v3.1 », « v4.0 ») d'un constat scoré : environnemental s'il existe, de
// base sinon ; None si le constat n'est pas scoré (cvss_of).
func cvssOf(r j.V, version string) j.V {
	cv := r.G("cvss").Or(j.NewMap())
	if !cv.G("applicable").Truthy() {
		return j.V{}
	}
	if env := cv.G("env"); env.Truthy() {
		return env.G(version)
	}
	return cv.G(version)
}

// cvssPair : colonne « CVSS 3.1 / 4.0 » de la matrice (cvss_pair).
func cvssPair(r j.V) string {
	a, b := cvssOf(r, "v3.1"), cvssOf(r, "v4.0")
	if !a.Truthy() || !b.Truthy() {
		return iif(r.G("cvss").Truthy(), "non scoré", "")
	}
	return score1(a.Req("score")) + " / " + score1(b.Req("score"))
}

// cvssAnnex : annexe D, scores CVSS des non-conformités (tri : score 3.1 puis 4.0 décroissants, puis id) et
// non-conformités non scorées avec leur motif (cvss_annex).
var vecCellRe = regexp.MustCompile(`<td>(CVSS:[0-9.]+/[^<]*)</td>`)

// wrapVectors : cellules de vecteur CVSS : coupure possible après chaque « / » (<wbr>, sans effet sur le
// copier-coller), pour que le tableau tienne dans la largeur de la page au lieu de cacher ses dernières colonnes.
func wrapVectors(html string) string {
	return vecCellRe.ReplaceAllStringFunc(html, func(m string) string {
		v := vecCellRe.FindStringSubmatch(m)[1]
		return "<td>" + strings.ReplaceAll(v, "/", "/<wbr>") + "</td>"
	})
}

func cvssAnnex(results []*j.OMap) string {
	type scoredRow struct {
		s31, s40 float64
		id       string
		r        j.V
	}
	var fails []j.V
	for _, x := range results {
		r := j.Of(x)
		if r.Req("status").X == "FAIL" && r.G("cvss").Truthy() {
			fails = append(fails, r)
		}
	}
	var scored []scoredRow
	for _, r := range fails {
		if cv := r.Req("cvss"); cv.G("applicable").Truthy() {
			scored = append(scored, scoredRow{cvssOf(r, "v3.1").Req("score").Float(), cvssOf(r, "v4.0").Req("score").Float(),
				r.Req("id").Str(), r})
		}
	}
	sort.SliceStable(scored, func(a, b int) bool {
		x, y := scored[a], scored[b]
		if x.s31 != y.s31 {
			return x.s31 > y.s31
		}
		if x.s40 != y.s40 {
			return x.s40 > y.s40
		}
		return x.id < y.id
	})
	out := []string{"<h3>D. Scores CVSS des non-conformités</h3><p class='syn'>" + e(cvss.Method) + "</p>"}
	if len(scored) > 0 {
		rows := make([]*j.OMap, len(scored))
		for i, x := range scored {
			r := x.r
			a, b := cvssOf(r, "v3.1"), cvssOf(r, "v4.0")
			base := ""
			if cv := r.Req("cvss"); cv.G("env").Truthy() {
				base = score1(cv.Req("v3.1").Req("score")) + " / " + score1(cv.Req("v4.0").Req("score"))
			}
			rows[i] = j.M("id", r.Req("id"), "contrôle", r.Req("title"), "sévérité (outil)", sevLabel(r.Req("severity").Str()),
				"CVSS 3.1", cvssScoreTxt(a), "vecteur 3.1", a.Req("vector"),
				"CVSS 4.0", cvssScoreTxt(b), "vecteur 4.0", b.Req("vector"), "base 3.1 / 4.0", base)
		}
		out = append(out, wrapVectors(table(rows, 1000)))
	} else {
		out = append(out, "<p>Aucune non-conformité scorée.</p>")
	}
	var nos []*j.OMap
	for _, r := range fails {
		if cv := r.Req("cvss"); !cv.G("applicable").Truthy() {
			nos = append(nos, j.M("id", r.Req("id"), "contrôle", r.Req("title"),
				"sévérité (outil)", sevLabel(r.Req("severity").Str()), "motif", cv.GD("reason", "")))
		}
	}
	if len(nos) > 0 {
		out = append(out, "<p>Non-conformités non scorées (motif) :</p>"+table(nos, 1000))
	}
	return strings.Join(out, "")
}

func iif(c bool, a, b string) string {
	if c {
		return a
	}
	return b
}

func findingBlock(rm *j.OMap, open bool) string {
	r := j.Of(rm)
	var notes strings.Builder
	for _, n := range r.G("notes").L() {
		notes.WriteString("<li>" + e(n) + "</li>")
	}
	refs := strings.Join(r.G("refs").Strs(), ", ")
	status := pyStr(r.Req("status"))
	sev := pyStr(r.Req("severity"))
	cls := iif(status == "FAIL", sev, j.PyLower(status))
	obs := r.Req("observed")
	var b strings.Builder
	b.WriteString("\n<details class=\"f " + cls + "\" id=\"" + e(r.Req("id")) + "\"" + iif(open, " open", "") + ">\n")
	b.WriteString("<summary>" + badge(sev, status) + " <b>" + e(r.Req("id")) + "</b> " + e(r.Req("title")) +
		"<span class=\"obs\">" + e(obs) + "</span></summary>\n<div class=\"fb\">\n")
	if obs.Truthy() {
		b.WriteString("<p><b>Constat :</b> " + e(obs) + "</p>")
	}
	b.WriteString("\n")
	if status == "FAIL" {
		b.WriteString(cvssBlock(r.G("cvss")))
	}
	b.WriteString("\n" + table(rowsOf(r.G("evidence")), MaxRows) + "\n")
	if notes.Len() > 0 {
		b.WriteString("<ul class='notes'>" + notes.String() + "</ul>")
	}
	b.WriteString("\n")
	if r.G("rationale").Truthy() && status != "PASS" {
		b.WriteString("<p><b>Risque :</b> " + e(r.Req("rationale")) + "</p>")
	}
	b.WriteString("\n")
	if r.G("remediation").Truthy() && status == "FAIL" {
		b.WriteString("<p><b>Recommandation :</b> <code>" + e(r.Req("remediation")) + "</code></p>")
	}
	b.WriteString("\n")
	if r.G("proof").Truthy() && status != "NA" {
		b.WriteString("<p><b>Commande de preuve :</b> <code>" + e(r.Req("proof")) + "</code></p>")
	}
	b.WriteString("\n")
	if refs != "" {
		b.WriteString("<p class='muted'>Référentiel : " + e(refs) + "</p>")
	}
	b.WriteString("\n</div></details>")
	return b.String()
}

// CSS : feuille de style des rapports.
const CSS = `
:root{--c:#7a0019;--h:#c2410c;--m:#b45309;--l:#1d4ed8;--i:#475569;--p:#15803d;--bg:#f8fafc;--bd:#e2e8f0}
*{box-sizing:border-box}body{font:14px/1.5 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;margin:0;background:var(--bg);color:#0f172a}
header{background:#0f172a;color:#fff;padding:24px 40px}header h1{margin:0 0 6px;font-size:22px}header .m{opacity:.8;font-size:13px}
main{max-width:1280px;margin:0 auto;padding:24px 40px}h2{border-bottom:2px solid #0f172a;padding-bottom:4px;margin-top:40px}
h3{margin:22px 0 8px;font-size:15px}.muted{color:#64748b;font-size:12px}td.id{white-space:nowrap}
.cards{display:flex;flex-wrap:wrap;gap:12px;margin:16px 0}.card{background:#fff;border:1px solid var(--bd);border-radius:8px;padding:12px 18px;min-width:120px}
.card .n{font-size:26px;font-weight:700}.card.critical .n{color:var(--c)}.card.high .n{color:var(--h)}.card.medium .n{color:var(--m)}
.card.low .n{color:var(--l)}.card.pass .n{color:var(--p)}
.b{display:inline-block;padding:1px 8px;border-radius:10px;font-size:11px;font-weight:600;color:#fff;min-width:74px;text-align:center}
.b.critical{background:var(--c)}.b.high{background:var(--h)}.b.medium{background:var(--m)}.b.low{background:var(--l)}.b.info{background:var(--i)}
.b.pass{background:var(--p)}.b.na{background:#94a3b8}
details.f{background:#fff;border:1px solid var(--bd);border-left:4px solid var(--i);border-radius:6px;margin:6px 0}
details.f.critical{border-left-color:var(--c)}details.f.high{border-left-color:var(--h)}details.f.medium{border-left-color:var(--m)}
details.f.low{border-left-color:var(--l)}details.f.pass{border-left-color:var(--p)}
summary{cursor:pointer;padding:8px 12px;list-style:none}summary::-webkit-details-marker{display:none}
summary .obs{display:block;color:#475569;font-size:12px;margin-left:84px}.fb{padding:0 14px 12px}
.tw{overflow-x:auto;max-height:480px;overflow-y:auto;border:1px solid var(--bd);border-radius:4px;margin:8px 0}
table{border-collapse:collapse;width:100%;font-size:12px;background:#fff}th{background:#f1f5f9;position:sticky;top:0;text-align:left}
th,td{border-bottom:1px solid var(--bd);padding:4px 8px;vertical-align:top;overflow-wrap:break-word}
td{white-space:pre-line}
code{background:#f1f5f9;padding:1px 4px;border-radius:3px;font-size:12px;white-space:pre-wrap}
.syn{background:#fff;border:1px solid var(--bd);border-radius:6px;padding:10px 14px}ul.notes{color:#92400e;font-size:12px}
nav a{margin-right:12px;font-size:13px}.warn{background:#fff7ed;border:1px solid #fdba74;padding:10px 14px;border-radius:6px}
details.cv{margin:4px 0 8px}details.cv summary{padding:2px 0;font-size:12px;color:#334155}
@media print{details{break-inside:avoid}details:not([open]) .fb{display:block}details:not([open]) .cvd{display:block}.tw{max-height:none}}
`

// cut : (x or "")[:n] (chaîne : n caractères ; liste : n éléments).
func cut(v j.V, n int) any {
	if !v.Truthy() {
		return ""
	}
	switch t := v.X.(type) {
	case string:
		return j.Head(t, n)
	case []any:
		if len(t) > n {
			return t[:n]
		}
	}
	return v.X
}

// joinRefs : ", ".join(r["refs"]).
func joinRefs(r j.V) string { return strings.Join(r.Req("refs").Strs(), ", ") }

// counter : collections.Counter ordonné (ordre de première apparition).
type counter struct {
	keys []string
	disp map[string]j.V
	n    map[string]int
}

func newCounter() *counter { return &counter{disp: map[string]j.V{}, n: map[string]int{}} }

func (c *counter) add(v j.V) {
	k := pyRepr(v.X)
	if _, ok := c.n[k]; !ok {
		c.keys = append(c.keys, k)
		c.disp[k] = v
	}
	c.n[k]++
}

// mostCommon : tri par effectif décroissant, stable.
func (c *counter) mostCommon() []string {
	out := append([]string(nil), c.keys...)
	sort.SliceStable(out, func(a, b int) bool { return c.n[out[a]] > c.n[out[b]] })
	return out
}

// ------------------------------------------------------------------ report.html

// WriteHTML : report.html autonome (aucune ressource externe).
func WriteHTML(path string, c *model.Ctx, results, coverage []*j.OMap, extraMeta *j.OMap) error {
	return writeText(path, []byte(renderHTML(c, results, coverage, extraMeta)))
}

func renderHTML(c *model.Ctx, results, coverage []*j.OMap, extraMeta *j.OMap) string {
	s := summarize(results, coverage)
	m := j.Of(mergedMeta(c, extraMeta))
	bySec := map[string][]*j.OMap{}
	for _, r := range results {
		k := j.Of(r).Req("section").Str()
		bySec[k] = append(bySec[k], r)
	}
	covSec := map[string][]*j.OMap{}
	for _, cv := range coverage {
		k := j.Of(cv).Req("section").Str()
		covSec[k] = append(covSec[k], cv)
	}
	str := func(r *j.OMap, k string) string { return j.Of(r).Req(k).Str() }
	sortSK := func(rs []*j.OMap) []*j.OMap {
		out := append([]*j.OMap(nil), rs...)
		sort.SliceStable(out, func(a, b int) bool {
			sa, sb := sevOrder(str(out[a], "severity")), sevOrder(str(out[b], "severity"))
			if sa != sb {
				return sa < sb
			}
			return str(out[a], "id") < str(out[b], "id")
		})
		return out
	}
	filter := func(rs []*j.OMap, status string) []*j.OMap {
		var out []*j.OMap
		for _, r := range rs {
			if str(r, "status") == status {
				out = append(out, r)
			}
		}
		return out
	}
	fails := sortSK(filter(results, "FAIL"))
	var top []*j.OMap
	for _, r := range fails {
		if sv := str(r, "severity"); sv == "critical" || sv == "high" {
			top = append(top, r)
		}
	}

	var nav strings.Builder
	for _, sec := range model.Sections {
		if len(bySec[sec.Key]) > 0 || len(covSec[sec.Key]) > 0 {
			nav.WriteString(`<a href="#sec-` + sec.Key + `">` + e(sec.Name) + `</a>`)
		}
	}
	pct := iif(s.rate != "", "%", "")
	var parts []string
	parts = append(parts, fmt.Sprintf(`<!DOCTYPE html><html lang="fr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Audit GCP — %s</title>
<style>%s</style></head><body>
<header><h1>Audit de configuration Google Cloud — %s</h1>
<div class="m">Projet n° %s · %s · collecte %s ·
identité %s (%s) · gcpaudit %s</div></header><main>
<nav>%s<a href="#annexe">Annexes</a></nav>
<h2>Synthèse</h2>
<div class="cards">
<div class="card critical"><div class="n">%d</div>Critiques</div>
<div class="card high"><div class="n">%d</div>Élevées</div>
<div class="card medium"><div class="n">%d</div>Moyennes</div>
<div class="card low"><div class="n">%d</div>Faibles</div>
<div class="card pass"><div class="n">%d</div>Conformes</div>
<div class="card"><div class="n">%d</div>Observations</div>
<div class="card"><div class="n">%d</div>Non applicables</div>
<div class="card"><div class="n">%d</div>Non évalués</div>
<div class="card"><div class="n">%s%s</div>Taux de conformité</div>
</div>
<p class="muted">Taux de conformité = conformes / (conformes + non conformes). Les contrôles non évalués (données non
collectées) n'ont reçu aucun verdict ; voir l'annexe « Couverture ».</p>`,
		e(m.G("project")), CSS, e(m.G("project")), e(c.Number()), e(m.GD("project_name", "")), e(m.G("collected_at")),
		e(m.GD("identity", "?")), e(m.GD("auth", "?")), e(version.Version), nav.String(),
		s.fbs["critical"], s.fbs["high"], s.fbs["medium"], s.fbs["low"], s.pass, s.info, s.na, s.notEvaluated,
		e(s.rate), pct))
	if m.G("show_secrets").Truthy() {
		parts = append(parts, "<p class='warn'><b>Attention :</b> rapport généré avec --show-secrets, des secrets apparaissent en clair.</p>")
	}
	if m.G("interrupted").Truthy() {
		parts = append(parts, "<p class='warn'><b>Collecte interrompue</b> (Ctrl+C) : données partielles, les contrôles sans "+
			"donnée sont « non évalués ».</p>")
	}
	if m.G("auth_failed").Truthy() {
		parts = append(parts, "<p class='warn'><b>Jeton indisponible pendant la collecte</b> (session expirée ?) : données "+
			"partielles. "+e(m.G("auth_failed"))+"</p>")
	}
	if trunc := PartialCalls(c.Calls); len(trunc) > 0 {
		head := trunc
		if len(head) > 20 {
			head = head[:20]
		}
		parts = append(parts, fmt.Sprintf("<p class='warn'><b>Données partielles</b> (plafond de pages, jeton de page "+
			"répété, régions ou zones injoignables) pour %d jeu(x) de données : %s%s. ", len(trunc),
			e(strings.Join(head, ", ")), iif(len(trunc) > 20, " …", ""))+
			"Les verdicts qui en dépendent portent sur des données partielles.</p>")
	}
	if len(top) > 0 {
		parts = append(parts, "<h3>Constats prioritaires (critiques et élevés)</h3>")
		var rows []*j.OMap
		for _, r := range top {
			rv := j.Of(r)
			rows = append(rows, j.M("id", rv.Req("id"), "sévérité", sevLabel(str(r, "severity")),
				"section", sectionName(str(r, "section")), "contrôle", rv.Req("title"), "constat", rv.Req("observed"),
				"CVSS 3.1", cvssScoreTxt(cvssOf(rv, "v3.1")), "CVSS 4.0", cvssScoreTxt(cvssOf(rv, "v4.0"))))
		}
		parts = append(parts, table(rows, MaxRows))
	}

	// synthèse par section
	var rows []*j.OMap
	count := func(rs []*j.OMap) map[string]int {
		n := map[string]int{}
		for _, r := range rs {
			n[str(r, "status")]++
		}
		return n
	}
	for _, sec := range model.Sections {
		rs := bySec[sec.Key]
		if len(rs) == 0 && len(covSec[sec.Key]) == 0 {
			continue
		}
		n := count(rs)
		rows = append(rows, j.M("section", sec.Name, "conformes", n["PASS"], "non conformes", n["FAIL"],
			"observations", n["INFO"], "N/A", n["NA"], "non évalués", len(covSec[sec.Key])))
	}
	parts = append(parts, "<h3>Par domaine</h3>"+table(rows, MaxRows))

	for _, sec := range model.Sections {
		k, label := sec.Key, sec.Name
		rs, cv := bySec[k], covSec[k]
		if len(rs) == 0 && len(cv) == 0 {
			continue
		}
		n := count(rs)
		f := sortSK(filter(rs, "FAIL"))
		ok, info, na := filter(rs, "PASS"), filter(rs, "INFO"), filter(rs, "NA")
		var syn strings.Builder
		fmt.Fprintf(&syn, "%d contrôle(s) : <b>%d conforme(s)</b>, <b>%d non conforme(s)</b>", len(rs)+len(cv), n["PASS"], n["FAIL"])
		if len(f) > 0 {
			// Counter des sévérités (ordre d'apparition), trié par SEV_ORDER (stable)
			var sevs []string
			sn := map[string]int{}
			for _, r := range f {
				sv := str(r, "severity")
				if _, seen := sn[sv]; !seen {
					sevs = append(sevs, sv)
				}
				sn[sv]++
			}
			sort.SliceStable(sevs, func(a, b int) bool { return sevOrder(sevs[a]) < sevOrder(sevs[b]) })
			var ps []string
			for _, sv := range sevs {
				ps = append(ps, fmt.Sprintf("%d %s", sn[sv], j.PyLower(sevLabel(sv))))
			}
			syn.WriteString(" (" + strings.Join(ps, ", ") + ")")
		}
		if n["INFO"] > 0 {
			fmt.Fprintf(&syn, ", %d observation(s)", n["INFO"])
		}
		if len(na) > 0 {
			fmt.Fprintf(&syn, ", %d non applicable(s)", n["NA"])
		}
		if len(cv) > 0 {
			fmt.Fprintf(&syn, ", %d non évalué(s) faute de données", len(cv))
		}
		syn.WriteString(".")
		if len(ok) > 0 {
			var ts []string
			for i, r := range ok {
				if i >= 6 {
					break
				}
				ts = append(ts, e(j.Of(r).Req("title")))
			}
			syn.WriteString(" Points conformes : " + strings.Join(ts, "; ") + iif(len(ok) > 6, "…", "") + ".")
		}
		parts = append(parts, "<h2 id='sec-"+k+"'>"+e(label)+"</h2><p class='syn'>"+syn.String()+"</p>")
		blocks := func(rs []*j.OMap) string {
			var b strings.Builder
			for _, r := range rs {
				b.WriteString(findingBlock(r, false))
			}
			return b.String()
		}
		if len(f) > 0 {
			parts = append(parts, "<h3>Non-conformités</h3>"+blocks(f))
		}
		if len(info) > 0 {
			parts = append(parts, "<h3>Observations</h3>"+blocks(info))
		}
		if len(ok) > 0 {
			var t []*j.OMap
			for _, r := range ok {
				rv := j.Of(r)
				t = append(t, j.M("id", rv.Req("id"), "contrôle", rv.Req("title"), "valeur observée", rv.Req("observed"),
					"réf.", joinRefs(rv)))
			}
			parts = append(parts, "<h3>Points conformes</h3>"+table(t, MaxRows))
			parts = append(parts, "<p class='muted'>Détail et commande de preuve des points conformes :</p>"+blocks(ok))
		}
		if len(na) > 0 {
			var t []*j.OMap
			for _, r := range na {
				rv := j.Of(r)
				t = append(t, j.M("id", rv.Req("id"), "contrôle", rv.Req("title"), "motif", rv.Req("observed")))
			}
			parts = append(parts, "<h3>Non applicables</h3>"+table(t, MaxRows))
		}
		if len(cv) > 0 {
			parts = append(parts, "<h3>Non évalués</h3>"+table(covRows(cv, 200), MaxRows))
		}
	}

	// annexes
	parts = append(parts, "<h2 id='annexe'>Annexes</h2>")
	parts = append(parts, "<h3>A. Couverture de la collecte</h3>")
	if len(coverage) > 0 {
		by := newCounter()
		for _, x := range coverage {
			by.add(covLab(j.Of(x).Req("status")))
		}
		var ps []string
		for _, k := range by.keys {
			ps = append(ps, fmt.Sprintf("%d %s", by.n[k], pyStr(by.disp[k])))
		}
		parts = append(parts, fmt.Sprintf("<p>%d contrôle(s) non évalué(s) : ", len(coverage))+strings.Join(ps, ", ")+
			". Aucun verdict n'est émis sans donnée collectée.</p>")
		parts = append(parts, table(covRows(coverage, 240), MaxRows))
	} else {
		parts = append(parts, "<p>Tous les contrôles ont pu être évalués.</p>")
	}
	calls := c.Calls
	st := newCounter()
	for _, kv := range calls.Items() {
		st.add(kv.V.G("status"))
	}
	var ps []string
	for _, k := range st.mostCommon() {
		ps = append(ps, fmt.Sprintf("%s : %d", pyStr(st.disp[k]), st.n[k]))
	}
	parts = append(parts, fmt.Sprintf("<p>%d jeu(x) de données collecté(s) : ", calls.Len())+strings.Join(ps, ", ")+".</p>")
	var denied []*j.OMap
	for _, kv := range calls.Items() {
		v := kv.V
		switch v.G("status").X {
		case "denied", "error", "disabled":
			denied = append(denied, j.M("donnée", kv.K, "statut", v.G("status"), "HTTP", v.GD("http", ""),
				"détail", cut(v.G("error"), 200)))
		}
	}
	if len(denied) > 0 {
		parts = append(parts, "<details class='f'><summary>Appels refusés / en erreur</summary><div class='fb'>"+
			table(denied, 2000)+"</div></details>")
	}
	if en, ok := c.EnabledServices(); ok {
		parts = append(parts, fmt.Sprintf("<details class='f'><summary>API activées dans le projet (%d)</summary><div class='fb'><p>", len(en))+
			e(strings.Join(en.Sorted(), ", "))+"</p></div></details>")
	}
	parts = append(parts, "<h3>B. Matrice des contrôles</h3>")
	type keyed struct {
		si  int
		id  string
		row *j.OMap
	}
	var allr []keyed
	for _, r := range results {
		rv := j.Of(r)
		status := str(r, "status")
		sv, pair := "", ""
		if status == "FAIL" {
			sv, pair = sevLabel(str(r, "severity")), cvssPair(rv)
		}
		allr = append(allr, keyed{sectionIndex(str(r, "section")), str(r, "id"), j.M(
			"id", rv.Req("id"), "domaine", sectionName(str(r, "section")), "contrôle", rv.Req("title"),
			"statut", statusLabel(status), "sévérité", sv, "CVSS 3.1 / 4.0", pair, "réf.", joinRefs(rv),
			"observé", rv.Req("observed"))})
	}
	for _, x := range coverage {
		xv := j.Of(x)
		allr = append(allr, keyed{sectionIndex(str(x, "section")), str(x, "id"), j.M(
			"id", xv.Req("id"), "domaine", sectionName(str(x, "section")), "contrôle", xv.Req("title"),
			"statut", "Non évalué", "sévérité", "", "CVSS 3.1 / 4.0", "", "réf.", joinRefs(xv),
			"observé", covLab(xv.Req("status")))})
	}
	sort.SliceStable(allr, func(a, b int) bool {
		if allr[a].si != allr[b].si {
			return allr[a].si < allr[b].si
		}
		return allr[a].id < allr[b].id
	})
	matrix := make([]*j.OMap, len(allr))
	for i, x := range allr {
		matrix[i] = x.row
	}
	parts = append(parts, table(matrix, 1000))
	stBy := map[string]string{}
	for _, r := range results {
		status := str(r, "status")
		lab := statusLabel(status)
		if status == "FAIL" {
			lab += " (" + sevLabel(str(r, "severity")) + ")"
		}
		stBy[str(r, "id")] = lab
	}
	for _, x := range coverage {
		stBy[str(x, "id")] = "Non évalué"
	}
	var prow []*j.OMap
	for _, p := range prowler.Map {
		var st string
		if p.ID != "" {
			st = stBy[p.ID]
		} else {
			st = prowler.NotCovered[p.Name]
		}
		prow = append(prow, j.M("contrôle Prowler", p.Name, "gcpaudit", iif(p.ID != "", p.ID, "—"), "statut sur ce projet", st))
	}
	parts = append(parts, fmt.Sprintf("<h3>C. Correspondance avec Prowler (%d contrôles GCP)</h3>", len(prowler.Map))+
		"<details class='f'><summary>Afficher la correspondance</summary><div class='fb'>"+table(prow, 200)+"</div></details>")
	parts = append(parts, cvssAnnex(results))
	parts = append(parts, "<p class='muted'>Références CIS : CIS Google Cloud Platform Foundation Benchmark v3.x et CIS GKE "+
		"Benchmark — numérotation indicative, à vérifier contre la version de référence de la mission.</p>")
	parts = append(parts, "</main></body></html>")
	return strings.Join(parts, "\n")
}

// truncatedCalls : sorted(k for k, v in ctx.calls.items() if v.get("truncated")).
// PartialCalls : jeux de données lus en partie : pagination tronquée, emplacements injoignables ou en échec
// (partial_calls Python).
func PartialCalls(calls *j.OMap) []string {
	var out []string
	for _, kv := range calls.Items() {
		v := j.Of(kv.V.X)
		if v.IsMap() && v.G("status").Py() == "ok" && (v.G("truncated").Truthy() || v.G("unreachable").Truthy() ||
			v.G("failed_locations").Truthy()) {
			out = append(out, kv.K)
		}
	}
	sort.Strings(out)
	return out
}

// covRows : lignes « non évalués » (détail tronqué à n caractères).
func covRows(cv []*j.OMap, n int) []*j.OMap {
	var out []*j.OMap
	for _, x := range cv {
		xv := j.Of(x)
		out = append(out, j.M("id", xv.Req("id"), "contrôle", xv.Req("title"), "cause", covLab(xv.Req("status")),
			"donnée", xv.Req("key"), "détail", cut(xv.G("error"), n)))
	}
	return out
}

// CovLabel : libellé de la cause d'un contrôle non évalué (COV_LABEL Python).
var CovLabel = covLabel
