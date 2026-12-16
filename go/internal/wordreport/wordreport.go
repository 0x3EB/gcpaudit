// Package wordreport : rapport Word (sous-commande report), portage de gcpaudit/report_word.py.
//
// Styles, page de garde et pieds de page du modèle ; contenu produit à partir des collectes (sélection contextuelle
// des vulnérabilités : paquet vln, thèmes : paquet themes). L'outil n'est jamais nommé dans le rapport ; un point de
// contrôle non évalué ne produit aucun constat ; chaque domaine audité figure dans les observations, avec ce qui
// est bien fait ; ton factuel, scénarios d'attaque au conditionnel.
package wordreport

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"gcpaudit/internal/cvss"
	"gcpaudit/internal/docx"
	"gcpaudit/internal/i18n"
	"gcpaudit/internal/j"
	"gcpaudit/internal/model"
	"gcpaudit/internal/plain"
	"gcpaudit/internal/report"
	"gcpaudit/internal/themes"
	"gcpaudit/internal/vln"
)

var riskLabel = map[string]string{"critical": "Critique", "high": "Élevé", "medium": "Moyen", "low": "Faible",
	"info": "Info", "none": "Aucun"}
var riskFill = map[string][2]string{"critical": {"000000", "FFFFFF"}, "high": {"FF0000", "FFFFFF"},
	"medium": {"FFC000", "000000"}, "low": {"92D050", "000000"}, "info": {"BFBFBF", "000000"}, "none": {"BFBFBF", "000000"}}
var prioColor = map[string]string{"+++": "FF0000", "++": "FFC000", "+": "451DC7"}
var effortSym = map[int]string{1: "¢££", 2: "¢¢£", 3: "¢¢¢"}
var levelColor = map[string]string{"Satisfaisant": "04F06A", "Correct": "92D050", "Faible": "FFC000",
	"Insuffisant": "FF2A49", "Non déterminé": "D9D9D9"}
var status = map[string][2]string{"ok": {"Satisfaisant", "CAFEE0"}, "partial": {"Partiellement satisfaisant", "FFF2CC"},
	"ko": {"Non satisfaisant", "FFC7CE"}, "obs": {"Observations", "DDEBF7"}, "pe": {"Évaluation partielle", "EDEDED"},
	"ne": {"Non évalué", "D9D9D9"}, "na": {"Non applicable", "E7E6E6"}}
var envLabel = map[string]string{"prod": "Production", "nonprod": "Hors production", "unknown": "Non déterminé"}
var months = []string{"janvier", "février", "mars", "avril", "mai", "juin", "juillet", "août", "septembre",
	"octobre", "novembre", "décembre"}

// MaxRows : lignes montrées par tableau de constats (--max-rows ; 0 : toutes), les plus graves d'abord ; au-delà,
// classeur annexe.
const MaxRows = 10

// wordCols : colonnes d'un tableau de constats du rapport Word (qui, quoi, où, jugement) ; les autres : classeur
// annexe.
const wordCols = 4

// projectsFill : fond de la ligne qui nomme les projets des lignes suivantes d'un tableau de constats.
const projectsFill = "F2F2F2"

// tableSz : taille du texte des tableaux de constats (demi-points).
const tableSz = 18

// AnnexPrefix : préfixe par défaut des classeurs annexes (« <rapport>-VLN03.xlsx », à côté du rapport Word).
const AnnexPrefix = "rapport-audit-gcp"

// AnnexPrefixOf : préfixe des classeurs annexes d'un rapport Word : son nom, sans dossier ni extension .docx
// (annex_prefix Python : os.path.basename, vide pour un chemin terminé par un séparateur).
func AnnexPrefixOf(path string) string {
	name := ""
	if path != "" && !os.IsPathSeparator(path[len(path)-1]) {
		name = filepath.Base(path)
	}
	if strings.HasSuffix(strings.ToLower(name), ".docx") {
		return name[:len(name)-5]
	}
	return name
}

var sectionOrder = func() map[string]int {
	m := map[string]int{}
	for i, s := range model.Sections {
		m[s.Key] = i
	}
	return m
}()

// MissionSkeleton : fiche de mission à compléter (--init-mission), dans l'ordre des clés Python.
func MissionSkeleton() *j.OMap {
	return j.M("client", "", "scope", "", "auditor_company", "", "title", "", "report_date", "", "start", "",
		"end", "", "version", "1.0", "authors", []any{j.M("name", "", "role", "", "email", "")},
		"versions", []any{}, "distribution", []any{j.M("company", "", "name", "", "purpose", "Diffusion")},
		"context", []any{}, "workstation", "", "source_ip", "", "identity", "", "limits", []any{},
		"environments", j.NewMap(), "security_requirements", j.NewMap(), "trusted_identities", j.NewMap(),
		"identity_profiles", j.NewMap(), "cvss_overrides", []any{},
		"exclude_checks", []any{}, "themes", j.NewMap(), "global_level", "", "cover", j.NewMap(), "cover_images",
		j.NewMap())
}

// ------------------------------------------------------------------ aides

// FrDate : « 10 décembre 2026 », « 1er décembre 2026 » ; texte inchangé s'il ne commence pas par une date ISO
// (date.fromisoformat Python).
func FrDate(s string) string {
	t, ok := i18n.FromISOFormat(j.Head(s, 10))
	if !ok {
		return s
	}
	day := strconv.Itoa(t.Day())
	if t.Day() == 1 {
		day = "1er"
	}
	return fmt.Sprintf("%s %s %d", day, months[t.Month()-1], t.Year())
}

// txt : valeur textuelle d'un champ de la fiche de mission (null -> vide).
func txt(r j.V, k string) string {
	v := r.G(k)
	if v.Nil() {
		return ""
	}
	return v.Py()
}

var plural = vln.Plural

func pyIsUpper(s string) bool {
	cased := false
	for _, r := range s {
		if unicode.IsLower(r) || unicode.IsTitle(r) {
			return false
		}
		if unicode.IsUpper(r) {
			cased = true
		}
	}
	return cased
}

func lcfirst(s string) string {
	if s == "" || pyIsUpper(j.Head(s, 2)) {
		return s
	}
	_, n := utf8.DecodeRuneInString(s)
	return j.PyLower(s[:n]) + s[n:]
}

func ucfirst(s string) string {
	if s == "" {
		return s
	}
	_, n := utf8.DecodeRuneInString(s)
	return j.PyUpper(s[:n]) + s[n:]
}

var (
	pgWRe  = regexp.MustCompile(`<w:pgSz w:w="(\d+)"`)
	pgMRe  = regexp.MustCompile(`<w:pgMar [^>]*w:right="(\d+)"[^>]*w:left="(\d+)"`)
	titleR = regexp.MustCompile(`(?s)<dc:title>(.*?)</dc:title>`)
)

func textWidth(sect string, def int) int {
	w := pgWRe.FindStringSubmatch(sect)
	m := pgMRe.FindStringSubmatch(sect)
	if w == nil || m == nil {
		return def
	}
	a, _ := strconv.Atoi(w[1])
	b, _ := strconv.Atoi(m[1])
	c, _ := strconv.Atoi(m[2])
	return a - b - c
}

// Cut : valeur affichée dans une cellule, coupée à n caractères.
func Cut(s string, n int) string {
	if j.RuneLen(s) <= n {
		return s
	}
	return strings.TrimRightFunc(j.Head(s, n-1), j.IsPySpace) + "…"
}

// ColWidths : largeurs (twips, police 8 pt) : un mot entier tient sur une ligne, le reste au prorata du texte.
func ColWidths(total int, cols []string, rows []map[string]string) []int {
	const char, pad = 88, 180
	need := make([]int, len(cols))
	weight := make([]float64, len(cols))
	for i, c := range cols {
		tok := 0
		found := false
		vals := make([]string, len(rows))
		for k, r := range rows {
			vals[k] = r[c]
		}
		for _, v := range append(append([]string{}, vals...), c) {
			for _, x := range strings.FieldsFunc(v, j.IsPySpace) {
				if n := j.RuneLen(x); !found || n > tok {
					tok, found = n, true
				}
			}
		}
		if !found {
			tok = 4
		}
		need[i] = min(tok, 18)*char + pad
		sum := 0
		for _, v := range vals {
			sum += j.RuneLen(v)
		}
		avg := float64(sum) / float64(max(1, len(vals)))
		weight[i] = max(float64(j.RuneLen(c)), avg)
	}
	sn := 0
	for _, n := range need {
		sn += n
	}
	out := make([]int, len(cols))
	if sn >= total {
		for i, n := range need {
			out[i] = int(float64(total*n) / float64(sn))
		}
		return out
	}
	rest := total - sn
	sw := 0.0
	for _, w := range weight {
		sw += w
	}
	s := 0
	for i, n := range need {
		out[i] = n + int(float64(rest)*weight[i]/sw)
		s += out[i]
	}
	out[len(out)-1] += total - s
	return out
}

func joinFr(items []string) string {
	switch len(items) {
	case 0:
		return ""
	case 1:
		return items[0]
	}
	return strings.Join(items[:len(items)-1], ", ") + " et " + items[len(items)-1]
}

func covCause(st string) string {
	if v, ok := report.CovLabel[st]; ok {
		return ucfirst(v)
	}
	return st
}

// ------------------------------------------------------------------ agrégation

type agg struct {
	ID, Section, Title string
	st                 map[string]string
	missing            *j.OMap // projet -> statut de la collecte
	results            []vln.Item
	Status             string // fail | info | partial | ne | pass | na
	Rating             string
}

func (a *agg) missingKeys() []string {
	ks := append([]string{}, a.missing.Keys()...)
	sort.Strings(ks)
	return ks
}

// aggregate : statut de chaque point de contrôle sur l'ensemble du périmètre (ordre de première apparition).
func aggregate(entries []vln.Entry, cvss string) ([]*agg, map[string]*agg) {
	by := map[string]*agg{}
	var order []*agg
	slot := func(x *j.OMap) *agg {
		id := vln.Str(x, "id")
		if a, ok := by[id]; ok {
			return a
		}
		a := &agg{ID: id, Section: vln.Str(x, "section"), Title: vln.Str(x, "title"), st: map[string]string{},
			missing: j.NewMap()}
		by[id] = a
		order = append(order, a)
		return a
	}
	for _, e := range entries {
		p := e.Ctx.P
		for _, r := range e.Results {
			a := slot(r)
			a.st[p] = vln.Str(r, "status")
			a.results = append(a.results, vln.Item{P: p, R: r})
		}
		for _, c := range e.Coverage {
			slot(c).missing.Set(p, vln.Str(c, "status"))
		}
	}
	for _, a := range order {
		sts := map[string]bool{}
		for _, s := range a.st {
			sts[s] = true
		}
		switch {
		case sts["FAIL"]:
			a.Status = "fail"
		case sts["INFO"]:
			a.Status = "info"
		case a.missing.Len() > 0 && len(sts) > 0:
			a.Status = "partial"
		case a.missing.Len() > 0:
			a.Status = "ne"
		case sts["PASS"]:
			a.Status = "pass"
		default:
			a.Status = "na"
		}
		var worst *j.OMap
		for _, it := range a.results {
			if vln.Str(it.R, "status") == "FAIL" && (worst == nil || vln.BaseOf(it.R, cvss) > vln.BaseOf(worst, cvss)) {
				worst = it.R
			}
		}
		if worst != nil {
			a.Rating = vln.DisplayRisk(worst, cvss).Rating
		}
	}
	return order, by
}

// ------------------------------------------------------------------ rapport

// Options : réglages de la sélection.
type Options struct {
	Threshold float64
	MaxVLN    int
	MaxRows   int
	Lang      string // "" : fr
	CVSS      string // version du classement et du risque affiché ; "" : 3.1
	Annex     string // préfixe des classeurs annexes (AnnexPrefixOf du rapport Word) ; "" : AnnexPrefix
}

type Report struct {
	m           j.V
	tr          *i18n.Tr
	cvss        string
	Entries     []vln.Entry
	Tpl         *docx.Template
	d           *docx.Doc
	maxRows     int
	annex       string            // préfixe des classeurs annexes
	names       map[string]string // numéro -> identifiant des projets audités (« projet <numéro> » nommé)
	audited     []string          // projets audités
	tablesOf    map[*vln.VLN][]table
	VLNs        []*vln.VLN
	Envs        map[string]vln.Env
	basisRule   string     // règle du niveau global (vln.LevelBasis)
	basisVLNs   []*vln.VLN // vulnérabilités déterminantes
	aggs        []*agg
	agg         map[string]*agg
	Unevaluated float64
	missing     []*agg
	nEvaluated  int
	obsInfo     []*agg
	Level       string
	client      string
	scope       string
	company     string
	start, end  string
	date        string
	portrait    string
	landscape   string
	wp, wl      int
	nTab        int
	chapters    []string
	chap        map[string]int
}

func truthyOr(v j.V, def string) string {
	if v.Truthy() {
		return v.Py()
	}
	return def
}

// New : rapport sur les collectes analysées (entries), avec la fiche de mission et le modèle (vide : neutre).
func New(entries []vln.Entry, edges []*j.OMap, mission j.V, template string, o Options) (*Report, error) {
	if mission.Nil() {
		mission = j.Of(j.NewMap())
	}
	lang := o.Lang
	if lang == "" {
		lang = "fr"
	}
	tr, err := i18n.New(lang)
	if err != nil {
		return nil, err
	}
	cvss := o.CVSS
	if cvss == "" {
		cvss = vln.DefaultCVSS
	}
	annex := o.Annex
	if annex == "" {
		annex = AnnexPrefix
	}
	r := &Report{m: mission, maxRows: o.MaxRows, annex: annex, tr: tr, cvss: cvss}
	// contrôles et thèmes exclus par la fiche de mission : retirés de tout le rapport (hors périmètre ou faux
	// positif), y compris des points forts, des observations et de la couverture
	excl := j.SetOf(mission.G("exclude_checks").Strs()...)
	for _, kv := range mission.G("themes").Items() {
		if kv.V.G("decision").Str() == "exclude" {
			if t := themes.ByID[kv.K]; t != nil {
				excl.Add(t.Checks()...)
			}
		}
	}
	for _, e := range entries {
		ne := vln.Entry{Ctx: e.Ctx}
		for _, x := range e.Results {
			if !excl.Has(vln.Str(x, "id")) {
				ne.Results = append(ne.Results, x)
			}
		}
		for _, x := range e.Coverage {
			if !excl.Has(vln.Str(x, "id")) {
				ne.Coverage = append(ne.Coverage, x)
			}
		}
		r.Entries = append(r.Entries, ne)
	}
	r.names = map[string]string{}
	r.tablesOf = map[*vln.VLN][]table{}
	for _, e := range r.Entries {
		r.audited = append(r.audited, e.Ctx.P)
	}
	for _, e := range r.Entries {
		if n := e.Ctx.Number(); n != "" {
			r.names[n] = e.Ctx.P
		}
	}
	tpl, err := docx.NewTemplate(template)
	if err != nil {
		return nil, err
	}
	r.Tpl = tpl
	r.d = docx.NewDoc(tpl)
	r.d.TypoFR = tr.IsFR() // espaces insécables de la typographie française
	r.d.BodyJc = "both"    // texte justifié, quel que soit le style Normal du modèle
	r.VLNs, r.Envs = vln.Build(r.Entries, mission, edges, o.Threshold, o.MaxVLN, tr, cvss)
	r.aggs, r.agg = aggregate(r.Entries, cvss)
	nRes, nCov := 0, 0
	for _, e := range r.Entries {
		nRes += len(e.Results)
		nCov += len(e.Coverage)
	}
	r.Unevaluated = 1.0
	if nRes+nCov > 0 {
		r.Unevaluated = float64(nCov) / float64(nRes+nCov)
	}
	for _, a := range r.aggs {
		if a.missing.Len() > 0 {
			r.missing = append(r.missing, a)
		}
		if a.Status != "ne" {
			r.nEvaluated++
		}
		if a.Status == "info" {
			r.obsInfo = append(r.obsInfo, a)
		}
	}
	byOrder := func(xs []*agg) {
		sort.SliceStable(xs, func(a, b int) bool {
			oa, ob := secOrder(xs[a].Section), secOrder(xs[b].Section)
			if oa != ob {
				return oa < ob
			}
			return xs[a].ID < xs[b].ID
		})
	}
	byOrder(r.missing)
	byOrder(r.obsInfo)
	r.basisRule, r.basisVLNs = vln.LevelBasis(r.VLNs, r.Envs)
	r.Level = vln.GlobalLevel(r.VLNs, mission, r.Unevaluated, r.Envs)
	r.client = truthyOr(mission.G("client"), tr.T("le client"))
	r.scope = truthyOr(mission.G("scope"), tr.T("l'environnement Google Cloud"))
	r.company = truthyOr(mission.G("auditor_company"), "")
	var dates []string
	for _, e := range r.Entries {
		if c := e.Ctx.MetaV.G("collected_at"); c.Truthy() {
			dates = append(dates, j.Head(c.Py(), 10))
		}
	}
	sort.Strings(dates)
	first, last := "", ""
	if len(dates) > 0 {
		first, last = dates[0], dates[len(dates)-1]
	}
	r.start = truthyOr(mission.G("start"), first)
	r.end = truthyOr(mission.G("end"), last)
	r.date = truthyOr(mission.G("report_date"), time.Now().Format("2006-01-02"))
	r.portrait = docx.PlainSect(tpl.FinalSect)
	if tpl.LandscapeSect != "" {
		r.landscape = docx.PlainSect(tpl.LandscapeSect)
	} else {
		r.landscape = docx.LandscapeOf(r.portrait)
	}
	r.wp = textWidth(r.portrait, 9000)
	r.wl = textWidth(r.landscape, 14000)
	// chapitres présents (numérotation automatique des titres 1) : référencés dans le texte
	r.chapters = []string{"intro", "exec", "summary"}
	if len(r.VLNs) > 0 {
		r.chapters = append(r.chapters, "vulns")
	}
	r.chapters = append(r.chapters, "obs")
	if len(r.missing) > 0 || len(r.obsInfo) > 0 {
		r.chapters = append(r.chapters, "annex")
	}
	r.chap = map[string]int{}
	for i, c := range r.chapters {
		r.chap[c] = i + 1
	}
	return r, nil
}

func secOrder(s string) int {
	if i, ok := sectionOrder[s]; ok {
		return i
	}
	return 99
}

func (r *Report) caption(text string) {
	r.nTab++
	T := r.tr.T
	r.d.P([]string{docx.Run(T("Tableau")+" ", docx.RunOpt{}),
		fmt.Sprintf(`<w:fldSimple w:instr=" SEQ %s \* ARABIC "><w:r><w:t>%d</w:t></w:r></w:fldSimple>`, T("Tableau"), r.nTab),
		docx.Run(T(" : {text}", "text", text), docx.RunOpt{})}, docx.PPr{Style: "caption", Jc: "center", Ind0: true})
}

func cols(total int, ratios ...float64) []int {
	s := 0.0
	for _, x := range ratios {
		s += x
	}
	w := make([]int, len(ratios))
	sum := 0
	for i, x := range ratios {
		w[i] = int(float64(total) * x / s)
		sum += w[i]
	}
	w[len(w)-1] += total - sum
	return w
}

// RiskLabel : « 8.1 Élevé » (ou la sévérité seule).
func (r *Report) RiskLabel(v *vln.VLN) string {
	lab := r.tr.T(riskLabel[v.Risk.Rating])
	if v.Risk.HasScore {
		return fmt.Sprintf("%.1f %s", v.Risk.Score, lab)
	}
	return lab
}

// showsRisk : VLN retenue, ou thème relégué en informatif par la seule limite --max-vln.
func showsRisk(v *vln.VLN) bool { return v.Decision == "vln" || v.Capped }

// Tag : étiquette du titre d'une VLN.
func (r *Report) Tag(v *vln.VLN) string {
	if v.Decision == "vln" {
		return r.RiskLabel(v)
	}
	if v.Capped {
		return r.tr.T("INFORMATIF, {risk}", "risk", r.RiskLabel(v))
	}
	return r.tr.T("INFORMATIF")
}

func (r *Report) projectsLabel(projects []string) string {
	if len(projects) <= 3 && !r.allAudited(projects) {
		return strings.Join(projects, ", ")
	}
	k := 0
	for _, p := range projects {
		if r.Envs[p].Env == "prod" {
			k++
		}
	}
	s := r.tr.T("{n} projets", "n", len(projects))
	if r.allAudited(projects) {
		s = r.listing(projects)
	}
	if k > 0 {
		s += r.tr.T(" (dont {k} en production)", "k", k)
	}
	return s
}

func (r *Report) hcells(w []int, labels ...string) []string {
	out := make([]string, len(labels))
	for i, x := range labels {
		out[i] = r.d.HCell(r.tr.T(x), w[i], 1, "", 0)
	}
	return out
}

// passTitle : titre d'un contrôle conforme, formulé positivement quand le titre du contrôle décrit l'écart.
func (r *Report) passTitle(a *agg) string {
	if fr, ok := themes.PassTitles[a.ID]; ok {
		return r.tr.PassTitle(a.ID, fr)
	}
	return r.ck(a.ID, "title", a.Title)
}

// ck : titre (ou justification, remédiation) d'un contrôle dans la langue du rapport.
func (r *Report) ck(id, field, fr string) string { return r.tr.Check(id, field, fr) }

func (r *Report) ckRes(x *j.OMap, field string) string {
	v, _ := x.Get(field)
	s := ""
	if j.Truthy(v) {
		s = j.Py(v)
	}
	return r.tr.Check(vln.Str(x, "id"), field, s)
}

// ------------------------------------------------------------------ sections

func (r *Report) authors() string {
	var names []string
	for _, a := range r.m.G("authors").L() {
		if a.G("name").Truthy() {
			names = append(names, txt(a, "name"))
		}
	}
	return strings.Join(names, ", ")
}

func (r *Report) docControl() {
	d, T := r.d, r.tr.T
	d.H(1, T("Suivi du document"), false, false)
	d.H(2, T("Versions"), false, false)
	rows := r.m.G("versions").L()
	if !r.m.G("versions").Truthy() {
		rows = []j.V{j.Of(j.M("version", truthyOr(r.m.G("version"), "1.0"), "date", r.date, "author", r.authors(),
			"change", T("Création du document")))}
	}
	w := cols(r.wp, 1.1, 2.2, 3, 3.3)
	t := [][]string{r.hcells(w, "Version", "Date", "Auteur", "Modification")}
	for _, x := range rows {
		t = append(t, []string{d.Cell(txt(x, "version"), w[0], docx.CellOpt{Jc: "center"}),
			d.Cell(r.tr.Date(txt(x, "date")), w[1], docx.CellOpt{Jc: "center"}),
			d.Cell(txt(x, "author"), w[2], docx.CellOpt{}), d.Cell(txt(x, "change"), w[3], docx.CellOpt{})})
	}
	d.Table(w, t, 1, "", false)
	d.H(2, T("Liste de diffusion"), false, false)
	w = cols(r.wp, 3, 3, 2.5)
	t = [][]string{r.hcells(w, "Société / Direction", "Nom", "Objet")}
	dist := r.m.G("distribution").L()
	if !r.m.G("distribution").Truthy() {
		dist = []j.V{j.Of(j.NewMap())}
	}
	for _, x := range dist {
		t = append(t, []string{d.Cell(txt(x, "company"), w[0], docx.CellOpt{}),
			d.Cell(txt(x, "name"), w[1], docx.CellOpt{}), d.Cell(txt(x, "purpose"), w[2], docx.CellOpt{})})
	}
	d.Table(w, t, 1, "", false)
}

func run(s string) string        { return docx.Run(s, docx.RunOpt{}) }
func emph(s string) string       { return docx.EmphRun(s) }
func runs(xs ...string) []string { return xs }

var keep = docx.PPr{KeepNext: 1}

func (r *Report) introduction() {
	d, tr, T := r.d, r.tr, r.tr.T
	d.H(1, T("Introduction"), true, true)
	d.H(2, T("Contexte et périmètre"), false, true)
	review := T("revue de configuration de sécurité de {scope}", "scope", r.scope)
	if r.company != "" {
		d.P(runs(run(T("{client} a mandaté {company} pour réaliser une ", "client", ucfirst(r.client), "company", r.company)),
			emph(review), run(T(", hébergé sur Google Cloud."))), docx.PPr{})
	} else {
		d.P(runs(run(T("Ce document présente la ")), emph(review),
			run(T(", hébergé sur Google Cloud, réalisée pour {client}.", "client", r.client))), docx.PPr{})
	}
	ctx := r.m.G("context")
	paras := ctx.L()
	if ctx.IsStr() {
		paras = []j.V{ctx}
	}
	for _, p := range paras {
		if p.Truthy() {
			d.PText(p.Py(), docx.PPr{})
		}
	}
	n := len(r.Entries)
	d.PText(T("Le périmètre comprend {projects} :", "projects", tr.Plural(n, "projet Google Cloud", "projets Google Cloud")), keep)
	w := cols(r.wp, 3, 3, 1.9, 2.1)
	t := [][]string{r.hcells(w, "Projet", "Nom", "Environnement", "Date de collecte")}
	for _, e := range r.Entries {
		c := e.Ctx
		col := ""
		if x := c.MetaV.G("collected_at"); x.Truthy() {
			col = x.Py()
		}
		t = append(t, []string{d.Cell(c.P, w[0], docx.CellOpt{}),
			d.Cell(truthyOr(c.MetaV.G("project_name"), ""), w[1], docx.CellOpt{}),
			d.Cell(T(envLabel[r.Envs[c.P].Env]), w[2], docx.CellOpt{Jc: "center"}),
			d.Cell(tr.Date(j.Head(col, 10)), w[3], docx.CellOpt{Jc: "center"})})
	}
	d.Table(w, t, 1, "", len(t) <= 12)
	r.caption(T("Projets audités"))

	d.H(2, T("Organisation du document"), false, true)
	var annex []string
	if len(r.missing) > 0 {
		annex = append(annex, T("points de contrôle non évalués"))
	}
	if len(r.obsInfo) > 0 {
		annex = append(annex, T("observations complémentaires"))
	}
	parts := map[string]string{"intro": T("la présente introduction"), "exec": T("la synthèse managériale"),
		"summary": T("la synthèse des vulnérabilités et des recommandations"), "vulns": T("le détail des vulnérabilités"),
		"obs":   T("les observations par domaine, y compris les points conformes"),
		"annex": T("les annexes : {items}", "items", strings.Join(annex, T(" et ")))}
	words := map[int]string{3: "trois", 4: "quatre", 5: "cinq", 6: "six"}
	nw := strconv.Itoa(len(r.chapters))
	if x, ok := words[len(r.chapters)]; ok {
		nw = T(x)
	}
	d.PText(T("Ce document est organisé en {n} parties :", "n", nw), keep)
	for i, c := range r.chapters {
		end := T(" ;")
		if i == len(r.chapters)-1 {
			end = "."
		}
		d.BulletText(T("Chapitre {n} : {part}", "n", r.chap[c], "part", parts[c]) + end)
	}

	d.H(2, T("Moyens d'intervention"), false, true)
	d.H(3, T("Logistique"), false, true)
	when := ""
	switch {
	case r.start != "" && r.end != "" && r.start != r.end:
		when = T("du {start} au {end}", "start", tr.Date(r.start), "end", tr.Date(r.end))
	case r.start != "":
		when = T("le {start}", "start", tr.Date(r.start))
	}
	where := ""
	if x := r.m.G("workstation"); x.Truthy() {
		where = T(", depuis {where}", "where", x.Py())
	}
	if when != "" {
		d.PText(T("Les travaux ont été menés {when}{where}.", "when", when, "where", where), docx.PPr{})
	}
	if x := r.m.G("source_ip"); x.Truthy() {
		d.PText(T("Les requêtes vers les API Google Cloud ont été émises depuis l'adresse IP publique {ip}.", "ip", x.Py()),
			docx.PPr{})
	}
	d.H(3, T("Compte utilisé"), false, true)
	var ids []string
	if x := r.m.G("identity"); x.Truthy() {
		ids = []string{x.Py()}
	} else {
		set := j.Set{}
		for _, e := range r.Entries {
			if x := e.Ctx.MetaV.G("identity"); x.Truthy() {
				set.Add(x.Py())
			}
		}
		ids = set.Sorted()
	}
	if len(ids) > 0 {
		if len(ids) == 1 {
			d.PText(T("La configuration a été lue avec l'identité suivante, dotée de droits en lecture seule :"), keep)
		} else {
			d.PText(T("La configuration a été lue avec les identités suivantes, dotées de droits en lecture seule :"), keep)
		}
		for _, i := range ids {
			d.BulletText(i)
		}
	}
	d.H(3, T("Méthodologie"), false, true)
	d.PText(T("La revue repose sur la lecture de la configuration des projets au moyen des API Google Cloud, **sans "+
		"modification de l'environnement**. Les points de contrôle couvrent le référentiel **CIS Google Cloud "+
		"Platform Foundations Benchmark**, complété par des contrôles issus de retours d'audit : chemins "+
		"d'élévation de privilèges, exposition effective à Internet, mouvements latéraux entre projets et "+
		"ressources inutilisées."), docx.PPr{})
	d.PText(T("L'appréciation porte sur **l'état effectif** : droits hérités des dossiers et de l'organisation, "+
		"contraintes d'organisation et valeurs par défaut de Google Cloud. Un point de contrôle dont les données "+
		"n'ont pas pu être lues n'est pas jugé."), docx.PPr{})
	d.PText(T("Les constats sont **regroupés par cause racine**. L'ordre des vulnérabilités tient compte du **contexte "+
		"relevé pendant l'audit** : exposition à Internet, enchaînement avec d'autres faiblesses, environnement de "+
		"production, données hébergées et nombre de ressources concernées. Le risque affiché correspond au score "+
		"de base {cvss} lorsque le constat repose sur un scénario d'exploitation, et à la sévérité du point de "+
		"contrôle dans les autres cas. Lorsque le contexte le justifie, il correspond au **score "+
		"environnemental** : projet hors production, absence d'exposition effective à Internet, privilèges déjà "+
		"détenus par les identités concernées, exigences de sécurité ou appréciation de l'auditeur ; le score de "+
		"base et la raison de chaque écart sont alors indiqués.", "cvss",
		vln.CVSSLabel(r.cvss)), docx.PPr{})
	d.PText(T("Pour les droits et les comptes (élévation de privilèges, comptes de service, identités externes), le "+
		"**score CVSS de la vulnérabilité** est celui du droit le plus grave relevé. Il tient compte de **qui "+
		"détient le droit** : un compte de service n'agit que si ce qui l'utilise (pipeline, charge de travail, "+
		"clé) est compromis, une personne à volonté ; et de **ce que le droit atteint** : la seule modification "+
		"des garde-fous de l'organisation ou des clés d'API pèse moins qu'un droit d'administration. Un droit "+
		"probablement attendu pour la fonction du compte, sous condition IAM ou à vérifier n'est pas compté."),
		docx.PPr{})
	limit := T("Les tableaux de ce rapport ne montrent que les **écarts avérés**, les plus graves d'abord, avec leurs " +
		"colonnes essentielles.")
	if r.maxRows > 0 {
		limit = T("Les tableaux de ce rapport ne montrent que les **écarts avérés**, au plus {n} par point de contrôle, "+
			"les plus graves d'abord, avec leurs colonnes essentielles.", "n", tr.Number(r.maxRows))
	}
	for _, v := range r.VLNs {
		if r.Annexed(v) {
			limit += " " + T("Le **classeur annexe** de chaque vulnérabilité donne la liste complète : toutes les "+
				"colonnes, les constats à vérifier et les lignes de contexte (droits attendus pour la fonction du "+
				"compte ou non sensibles), les adresses exactes des comptes et les commandes qui permettent de "+
				"vérifier chaque constat, en lecture seule.")
			break
		}
	}
	d.PText(limit, docx.PPr{})
	d.H(3, T("Limites"), false, true)
	d.PText(T("**Aucun test intrusif** n'a été réalisé : les constats reposent sur la configuration lue pendant "+
		"l'audit, sans tentative d'exploitation."), docx.PPr{})
	if len(r.missing) > 0 {
		d.PText(T("**{n}** sur tout ou partie du périmètre (droits insuffisants, API inaccessible ou données non "+
			"collectées). Ils ne donnent lieu à **aucun constat** et sont listés en annexe (chapitre {chap}).",
			"n", r.missingPhrase(), "chap", r.chap["annex"]), docx.PPr{})
	}
	var cutShort, partial []string
	for _, e := range r.Entries {
		if cutShortOf(e.Ctx) {
			cutShort = append(cutShort, e.Ctx.P)
		}
		if len(report.PartialCalls(e.Ctx.Calls)) > 0 {
			partial = append(partial, e.Ctx.P)
		}
	}
	if len(cutShort) > 0 {
		d.PText(T("La collecte a été **interrompue avant son terme** pour {projects} (interruption ou session "+
			"expirée) : les données qui n'ont pas pu être lues relèvent des points de contrôle non évalués.",
			"projects", tr.Join(cutShort)), docx.PPr{})
	}
	if len(partial) > 0 {
		d.PText(T("Pour {projects}, certaines listes de ressources n'ont pu être lues **qu'en partie** (plafond de "+
			"pages, régions ou zones injoignables) : les verdicts qui en dépendent portent sur des données "+
			"partielles.", "projects", tr.Join(partial)), docx.PPr{})
	}
	for _, x := range r.m.G("limits").L() {
		d.BulletText(x.Py())
	}
}

// cutShortOf : collecte interrompue (Ctrl+C) ou à session expirée.
func cutShortOf(c *model.Ctx) bool {
	return c.MetaV.G("interrupted").Truthy() || c.MetaV.G("auth_failed").Truthy()
}

// Strengths : points forts (chaque contrôle concerné conforme ou sans objet partout, et évalué partout).
func (r *Report) Strengths() []string {
	var out []string
	for _, s := range themes.Strengths {
		pass, ok := false, true
		for _, id := range s.IDs {
			if a := r.agg[id]; a != nil {
				pass = pass || a.Status == "pass"
				ok = ok && (a.Status == "pass" || a.Status == "na")
			}
		}
		if pass && ok {
			out = append(out, r.tr.Strength(s.Phrase))
		}
	}
	return out
}

func (r *Report) domainOK(sid string) bool {
	pass, ok := false, true
	for _, a := range r.aggs {
		if a.Section == sid {
			pass = pass || a.Status == "pass"
			ok = ok && (a.Status == "pass" || a.Status == "na")
		}
	}
	return pass && ok
}

func (r *Report) missingPhrase() string {
	return r.tr.Plural(len(r.missing), "point de contrôle n'a pas pu être évalué", "points de contrôle n'ont pas pu être évalués")
}

func (r *Report) coverageSentence() string {
	if len(r.missing) == 0 {
		return ""
	}
	return r.tr.T(" Par ailleurs, **{n}** sur tout ou partie du périmètre, faute de droits ou de données, si bien "+
		"que l'appréciation ne porte que sur les points évalués.", "n", r.missingPhrase())
}

func (r *Report) retained() (ret, info []*vln.VLN) {
	for _, v := range r.VLNs {
		if v.Decision == "vln" {
			ret = append(ret, v)
		} else {
			info = append(info, v)
		}
	}
	return
}

// executiveSummary : structure du modèle (introduction, points forts, axes d'amélioration, niveau de sécurité
// global), rédigée en phrases de haut niveau, sans puce ni référence de vulnérabilité, sur une page : points forts en
// une phrase, message des thèmes des vulnérabilités les plus graves, mesures prioritaires et mesures à faible effort.
func (r *Report) executiveSummary() {
	d, tr, T := r.d, r.tr, r.tr.T
	d.H(1, T("Synthèse managériale"), true, true)
	retained, info := r.retained()
	by := map[string]int{}
	for _, v := range retained {
		by[v.Risk.Rating]++
	}
	var detail []string
	for _, x := range [][3]string{{"critical", "critique", "critiques"}, {"high", "de risque élevé", "de risque élevé"},
		{"medium", "de risque moyen", "de risque moyen"}, {"low", "de risque faible", "de risque faible"}} {
		if by[x[0]] > 0 {
			detail = append(detail, tr.Plural(by[x[0]], x[1], x[2]))
		}
	}
	s := T("Ce document présente les résultats de la revue de configuration de sécurité de {scope} ({projects}). ",
		"scope", r.scope, "projects", r.projectsPhrase())
	signaled := tr.Plural(len(info), "point est signalé", "points sont signalés")
	switch {
	case len(retained) > 0:
		s += T("Au total, ") + "**" + tr.Plural(len(retained), "vulnérabilité a été retenue",
			"vulnérabilités ont été retenues") + "**"
		if len(detail) > 0 {
			s += " (" + tr.Join(detail) + ")"
		}
		if len(info) > 0 {
			s += T(", et {signaled} à titre informatif.", "signaled", signaled)
		} else {
			s += "."
		}
	case len(info) > 0:
		s += T("Aucune vulnérabilité significative n'a été retenue, mais {signaled} à titre informatif.",
			"signaled", signaled)
	case r.nEvaluated == 0:
		s += T("**Aucun point de contrôle n'a pu être évalué**, faute de droits de lecture ou de données, si bien " +
			"que ce document ne formule aucun constat.")
	default:
		s += T("Aucun écart n'a été relevé sur les points de contrôle évalués.")
	}
	intro := docx.PPr{}
	if r.nEvaluated > 0 {
		s += r.coverageSentence() + T(" Les points forts et axes d'amélioration suivants ont été relevés :")
		intro = keep
	}
	d.PText(s, intro)
	if r.Level == "Non déterminé" && r.nEvaluated > 0 {
		d.PText(T("Plus d'un quart des points de contrôle n'ayant pas pu être évalué, le niveau de sécurité global "+
			"**ne peut pas être déterminé** à partir des seules données collectées. Les droits de lecture manquants "+
			"sont listés en annexe."), docx.PPr{})
	}
	d.H(2, T("Points forts"), false, true)
	st := r.Strengths()
	if len(st) > ExecStrengths {
		st = st[:ExecStrengths]
	}
	if len(st) > 0 {
		first := st
		if len(first) > 3 {
			first = first[:3]
		}
		txt := ucfirst(tr.Join(first)) + "."
		if len(st) > 3 {
			txt += " " + T("Par ailleurs, ") + tr.Join(st[3:]) + "."
		}
		d.PText(txt, docx.PPr{})
	} else {
		var clean []string
		for _, s := range model.Sections {
			if r.domainOK(s.Key) {
				clean = append(clean, tr.Typo("« "+tr.Section(s.Key, s.Name)+" »"))
			}
		}
		var txt string
		switch len(clean) {
		case 0:
			txt = T("Aucun point fort n'a été relevé sur l'ensemble du périmètre. ")
		case 1:
			txt = T("Le domaine {items} n'appelle pas de remarque. ", "items", clean[0])
		default:
			txt = T("Les domaines {items} n'appellent pas de remarque. ", "items", tr.Join(clean))
		}
		d.PText(txt+T("Le détail des points conformes, domaine par domaine, figure au chapitre {chap}.", "chap",
			r.chap["obs"]), docx.PPr{})
	}
	d.H(2, T("Axes d'amélioration"), false, true)
	switch {
	case len(retained) > 0:
		top := retained
		if len(top) > ExecAxes {
			top = top[:ExecAxes]
		}
		var parts []string
		if len(top) == 1 {
			parts = []string{tr.Message(top[0].Theme)}
		} else {
			links := []string{T("En premier lieu, "), T("Par ailleurs, "), ""}
			if len(top) == 3 {
				links[2] = T("Enfin, ")
			}
			for i, v := range top {
				parts = append(parts, links[i]+lowerDet(tr.Message(v.Theme)))
			}
		}
		if others := len(retained) - len(top); others == 1 {
			parts = append(parts, T("Une autre vulnérabilité retenue est détaillée au chapitre {chap}.", "chap",
				r.chap["vulns"]))
		} else if others > 1 {
			parts = append(parts, T("Les {n} autres vulnérabilités retenues sont détaillées au chapitre {chap}.",
				"n", tr.Number(others), "chap", r.chap["vulns"]))
		}
		d.PText(strings.Join(parts, " "), docx.PPr{})
		var recs, quick []string
		for _, v := range top {
			recs = append(recs, lcfirst(v.RecTitle))
		}
		for _, v := range retained[len(top):] {
			sum := 0
			for _, x := range v.Effort {
				sum += x
			}
			if sum <= 5 && (v.Priority == "+++" || v.Priority == "++") && len(quick) < ExecQuick {
				quick = append(quick, lcfirst(v.RecTitle))
			}
		}
		txt := tr.De(T("Il est recommandé en priorité de "), tr.Infinitives(recs, "de")) + "."
		if len(quick) == 1 {
			txt += " " + T("Une autre mesure, qui vise à {item}, demande un effort limité pour un gain important "+
				"et peut être engagée rapidement.", "item", quick[0])
		} else if len(quick) > 1 {
			txt += " " + T("D'autres mesures, qui visent à {items}, demandent un effort limité pour un gain "+
				"important et peuvent être engagées rapidement.", "items", tr.Infinitives(quick, "à"))
		}
		d.PText(txt, docx.PPr{})
	case len(info) > 0:
		d.PText(T("Les points signalés à titre informatif (chapitre {chap}) peuvent être traités lors des évolutions "+
			"courantes de l'environnement.", "chap", r.chap["vulns"]), docx.PPr{})
	case r.nEvaluated > 0:
		txt := T("Aucun axe d'amélioration n'est à signaler sur les points de contrôle évalués.")
		if len(r.obsInfo) > 0 {
			txt += T(" Les observations complémentaires présentées en annexe peuvent être examinées.")
		}
		d.PText(txt, docx.PPr{})
	}
	if r.Level == "Non déterminé" {
		d.PText(T("**Accorder les droits de lecture manquants** (annexe) puis renouveler la collecte permettrait de "+
			"compléter l'évaluation."), docx.PPr{})
	}
	w := r.wp
	col, ok := levelColor[r.Level]
	if !ok {
		col = "FFFFFF"
	}
	verb := T("est jugé ")
	if r.Level == "Non déterminé" {
		verb = T("est ")
	}
	lvl := r.Level
	if ok {
		lvl = j.PyLower(tr.Level(r.Level))
	}
	note := T("Échelle : Satisfaisant, Correct, Faible, Insuffisant. Le niveau est insuffisant lorsqu'une " +
		"vulnérabilité retenue est critique, ou élevée et aggravée par le contexte (exposition à Internet, " +
		"enchaînement avec d'autres faiblesses, mouvement latéral) sur un environnement de production ou non " +
		"déterminé ; faible lorsqu'une vulnérabilité retenue est élevée, ou qu'au moins trois vulnérabilités de " +
		"risque moyen sont aggravées par le contexte ; correct sinon.")
	if r.Level == "Non déterminé" {
		note += T(" Le niveau est « non déterminé » lorsque plus d'un quart des points de contrôle n'a pas pu être " +
			"évalué et qu'aucune vulnérabilité majeure n'a été relevée.")
	}
	if reason := r.levelReason(); reason != "" {
		note += " " + reason
	}
	white := docx.RunOpt{Color: "FFFFFF", Font: docx.Font}
	box := d.Para(runs(docx.Run(T("Le niveau de sécurité global ")+verb, white),
		docx.Run(lvl, docx.RunOpt{B: true, Color: col, Font: docx.Font}), d.FootnoteRef(note), docx.Run(".", white)),
		docx.PPr{Jc: "center", Ind0: true, Spacing: &docx.Spacing{Before: 160, After: 160}, KeepNext: -1})
	d.Table([]int{w}, [][]string{{d.Cell(nil, w, docx.CellOpt{Fill: docx.HeaderFill, Paras: []string{box}})}}, 1, "", false)
}

// projectsPhrase : « 2 projets », ou leur répartition par environnement quand l'environnement d'au moins un projet
// est connu.
func (r *Report) projectsPhrase() string {
	tr := r.tr
	count := map[string]int{}
	for _, e := range r.Envs {
		count[e.Env]++
	}
	if len(r.Envs) == 0 || count["unknown"] == len(r.Envs) {
		return tr.Plural(len(r.Entries), "projet", "projets")
	}
	var parts []string
	for _, x := range [][3]string{{"prod", "projet de production", "projets de production"},
		{"nonprod", "projet hors production", "projets hors production"},
		{"unknown", "projet d'environnement non déterminé", "projets d'environnement non déterminé"}} {
		if count[x[0]] > 0 {
			parts = append(parts, tr.Plural(count[x[0]], x[1], x[2]))
		}
	}
	return tr.Join(parts)
}

// levelReason : justification du niveau global (note de bas de page de l'encadré) : nombre et nature des
// vulnérabilités déterminantes, sans leur référence (synthèse managériale de haut niveau).
func (r *Report) levelReason() string {
	tr, T := r.tr, r.tr.T
	if r.m.G("global_level").Truthy() {
		return T("Ce niveau a été fixé par l'auditeur.")
	}
	if r.Level == "Non déterminé" {
		return ""
	}
	dec := r.basisVLNs
	basis := func(one, many string) string {
		if len(dec) == 1 {
			return T(one)
		}
		return T(many, "n", tr.Number(len(dec)))
	}
	var s string
	switch r.basisRule {
	case "critical":
		s = basis("Niveau retenu au vu d'une vulnérabilité de risque critique.",
			"Niveau retenu au vu de {n} vulnérabilités de risque critique.")
	case "high_context":
		s = basis("Niveau retenu au vu d'une vulnérabilité de risque élevé aggravée par le contexte sur un "+
			"environnement de production ou non déterminé.",
			"Niveau retenu au vu de {n} vulnérabilités de risque élevé aggravées par le contexte sur un "+
				"environnement de production ou non déterminé.")
	case "high":
		s = basis("Niveau retenu au vu d'une vulnérabilité de risque élevé, sans facteur aggravant, sur un "+
			"environnement de production.",
			"Niveau retenu au vu de {n} vulnérabilités de risque élevé, sans facteur aggravant, sur un "+
				"environnement de production.")
	case "medium_context":
		s = basis("Niveau retenu au vu d'une vulnérabilité de risque moyen aggravée par le contexte.",
			"Niveau retenu au vu de {n} vulnérabilités de risque moyen aggravées par le contexte.")
	case "medium":
		s = T("Les vulnérabilités retenues sont de risque moyen ou faible, sans cumul de facteurs aggravants " +
			"justifiant un niveau inférieur.")
	default:
		return ""
	}
	if r.basisRule == "high" || r.basisRule == "medium_context" || r.basisRule == "medium" {
		for _, v := range r.VLNs {
			if v.Decision == "vln" && vln.RiskScore(v) >= 7.0 && vln.Aggravated(v) && vln.NonprodOnly(v, r.Envs) {
				s += T(" Les vulnérabilités élevées et aggravées qui ne concernent que des projets hors production " +
					"ne suffisent pas, seules, à rendre le niveau insuffisant.")
				break
			}
		}
	}
	return s
}

func (r *Report) summaryTables() {
	d, T := r.d, r.tr.T
	if len(r.VLNs) == 0 {
		d.H(1, T("Synthèse des observations"), true, true)
		d.PText(T("Aucune vulnérabilité n'a été relevée sur les points de contrôle évalués. Les points conformes sont "+
			"détaillés au chapitre {chap}.", "chap", r.chap["obs"]), docx.PPr{})
		return
	}
	d.Section(r.portrait)
	d.H(1, T("Synthèse des observations"), false, true)
	d.H(2, T("Synthèse des vulnérabilités"), false, true)
	w := cols(r.wl, 1.1, 6, 4, 1.4, 1)
	t := [][]string{r.hcells(w, "Réf.", "Vulnérabilité", "Projets concernés", "Risque", "CVSS")}
	for _, v := range r.VLNs {
		shown := showsRisk(v)
		key := "info"
		if shown {
			key = v.Risk.Rating
		}
		fill := riskFill[key]
		label, score := T("Info"), "N/A"
		if shown {
			label = T(riskLabel[v.Risk.Rating])
			if v.Risk.HasScore {
				score = fmt.Sprintf("%.1f", v.Risk.Score)
			}
		}
		t = append(t, []string{d.Cell(v.Ref, w[0], docx.CellOpt{B: true, Jc: "center"}), d.Cell(v.Title, w[1], docx.CellOpt{}),
			d.Cell(r.listing(v.Projects), w[2], docx.CellOpt{}),
			d.Cell(label, w[3], docx.CellOpt{Fill: fill[0], Color: fill[1], B: true, Jc: "center"}),
			d.Cell(score, w[4], docx.CellOpt{B: true, Jc: "center"})})
	}
	d.Table(w, t, 1, "", false)
	r.caption(T("Synthèse des vulnérabilités"))
	retained, _ := r.retained()
	if len(retained) > 0 {
		d.H(2, T("Synthèse des recommandations"), true, true)
		w := cols(r.wl, 1.1, 6.2, 1.6, 1.5, 1.2, 1.2, 1.2)
		t := [][]string{r.hcells(w, "Réf.", "Recommandation", "Vulnérabilité", "Complexité", "Charge", "Coût", "Priorité")}
		for _, v := range retained {
			row := []string{d.Cell(v.RecRef, w[0], docx.CellOpt{B: true, Jc: "center"}),
				d.Cell(v.RecTitle, w[1], docx.CellOpt{}), d.Cell(v.Ref, w[2], docx.CellOpt{Jc: "center"})}
			for i, x := range v.Effort {
				e, ok := effortSym[x]
				if !ok {
					e = "¢¢£"
				}
				if 3+i < len(w) {
					row = append(row, d.Cell([][]string{{docx.Run(e, docx.RunOpt{Font: "Wingdings 2"})}}, w[3+i],
						docx.CellOpt{Jc: "center"}))
				}
			}
			row = append(row, d.Cell(v.Priority, w[6], docx.CellOpt{B: true, Color: prioColor[v.Priority], Jc: "center"}))
			t = append(t, row)
		}
		d.Table(w, t, 1, "", false)
		r.caption(T("Synthèse des recommandations"))
		sz := docx.RunOpt{Sz: 18}
		wd := docx.RunOpt{Font: "Wingdings 2", Sz: 18}
		pr := func(p string) docx.RunOpt { return docx.RunOpt{B: true, Color: prioColor[p], Sz: 18} }
		d.P(runs(docx.Run(T("Complexité, charge et coût : "), sz), docx.Run("¢££", wd), docx.Run(T(" faible, "), sz),
			docx.Run("¢¢£", wd), docx.Run(T(" moyen, "), sz), docx.Run("¢¢¢", wd), docx.Run(T(" élevé. Priorité : "), sz),
			docx.Run("+++", pr("+++")), docx.Run(T(" à traiter en priorité, "), sz), docx.Run("++", pr("++")),
			docx.Run(T(" à planifier, "), sz), docx.Run("+", pr("+")), docx.Run(T(" selon les ressources disponibles."), sz)),
			docx.PPr{})
	}
	d.Section(r.landscape)
}

// projectRows : lignes de preuve d'un projet.
type projectRows struct {
	p    string
	rows []*j.OMap
}

// RankedKey : lignes de preuve (« evidence ») ou de détail (« details ») de chaque projet, dans l'ordre des projets,
// ressources exposées ou liées à un chemin de privilèges en tête.
func RankedKey(group []vln.Item, hot j.Set, key string) []projectRows {
	var ps []projectRows
	for _, it := range group {
		rows := append([]*j.OMap{}, vln.RowsOf(it.R, key)...)
		rank := func(row *j.OMap) int {
			for _, n := range vln.ResNames(row) {
				if hot.Has(n) {
					return 0
				}
			}
			return 1
		}
		sort.SliceStable(rows, func(a, b int) bool { return rank(rows[a]) < rank(rows[b]) })
		ps = append(ps, projectRows{it.P, rows})
	}
	return ps
}

// ConstatsOf : constats d'un point de contrôle : lignes de preuve regroupées en blocs exacts, une cause par ligne,
// projets audités nommés (constats.go) ; contrôle noté ligne par ligne : criticité de chaque ligne en première
// colonne, les plus graves d'abord (vln.WithCriticality).
func (r *Report) ConstatsOf(group []vln.Item, hot j.Set) []*Constat {
	return r.constatsKey(group, hot, "evidence")
}

// allAudited : liste qui couvre tous les projets audités (plus d'un).
func (r *Report) allAudited(projects []string) bool {
	if len(r.audited) < 2 {
		return false
	}
	a, b := j.SetOf(r.audited...), j.SetOf(projects...)
	if len(a) != len(b) {
		return false
	}
	for x := range b {
		if !a.Has(x) {
			return false
		}
	}
	return true
}

// listing : projets d'une vulnérabilité ou d'un constat : « les N projets audités » s'ils le sont tous, sinon leur
// liste.
func (r *Report) listing(projects []string) string {
	if r.allAudited(projects) {
		return r.tr.T("les {n} projets audités", "n", len(projects))
	}
	return strings.Join(projects, ", ")
}

// table : constats montrés d'un point de contrôle (tables) : montrés, nombre masqué (--max-rows), projets absents,
// constats non repris par point de contrôle précédent (dans l'ordre d'apparition), lignes de contexte (non comptées :
type table struct {
	shown  []*Constat
	hidden int
	unseen []string
	rep    []repeatCount
	// lignes laissées au classeur annexe (off_rows) : à vérifier, de contexte
	check, context int
}

type repeatCount struct {
	id string
	n  int
}

// tables : lignes montrées de chaque point de contrôle d'une vulnérabilité, dans l'ordre du rapport. Un constat dont
// chaque droit précis (même compte, même droit au même endroit, même jugement) est déjà montré par un point de contrôle
// précédent, avec une criticité au moins égale, n'est pas repris (repeatOf) ; seuls les écarts avérés (wordKind) sont
// des lignes du rapport (forWord), les lignes à vérifier ou de contexte restent au classeur annexe (check, context).
func (r *Report) tables(v *vln.VLN) []table {
	if t, ok := r.tablesOf[v]; ok {
		return t
	}
	order := make([]string, len(v.Checks))
	for i, g := range v.Checks {
		order[i] = vln.Str(g[0].R, "id")
	}
	seen := granted{}
	out := make([]table, len(v.Checks))
	for i, g := range v.Checks {
		var kept []*Constat
		var rep []repeatCount
		for _, c := range r.ConstatsOf(g, v.Hot) {
			by := repeatOf(c, seen, order)
			if by == "" {
				kept = append(kept, c)
				continue
			}
			found := false
			for n := range rep {
				if rep[n].id == by {
					rep[n].n++
					found = true
				}
			}
			if !found {
				rep = append(rep, repeatCount{by, 1})
			}
		}
		var rows []*Constat
		check, context := 0, 0
		for _, c := range forWord(kept) {
			switch wordKind(c) {
			case "risk":
				rows = append(rows, c)
			case "check":
				check++
			default:
				context++
			}
		}
		shown, hidden, unseen := r.PickConstats(g, rows)
		var members []*Constat
		for _, c := range shown {
			members = append(members, c.Members...)
		}
		remember(members, seen)
		out[i] = table{shown, hidden, unseen, rep, check, context}
	}
	r.tablesOf[v] = out
	return out
}

// constatsKey : constats_of(group, hot, key) : lignes de preuve (« evidence ») ou de détail (« details ») regroupées.
func (r *Report) constatsKey(group []vln.Item, hot j.Set, key string) []*Constat {
	if key == "evidence" {
		g := make([]vln.Item, len(group))
		for i, it := range group {
			g[i] = vln.Item{P: it.P, R: vln.WithCriticality(it.R, r.cvss)}
		}
		group = g
	}
	cs := ofCheck(group, hot, key, r.names)
	if key == "evidence" {
		// les plus graves d'abord ; à égalité (et sans criticité), ordre d'apparition ; ligne comptée sans jugement
		// d'un point de contrôle qui juge : « non justifié » (judged)
		sort.SliceStable(cs, func(a, b int) bool {
			return vln.CritOf(causeValue(cs[a], vln.CritCol)) > vln.CritOf(causeValue(cs[b], vln.CritCol))
		})
		judged(cs)
	}
	return cs
}

// causeValue : dict(c["cause"]).get(k) : valeur d'une colonne de la cause d'un constat ("" si absente).
func causeValue(c *Constat, k string) string {
	v := ""
	for _, p := range c.Cause {
		if p.k == k {
			v = p.v
		}
	}
	return v
}

// PickConstats : constats affichés (--max-rows ; 0 : tous) : répartis entre les projets (production d'abord) selon le premier
// projet de chacun, les plus graves (criticité) puis ressources exposées ou liées à un chemin de privilèges en tête ;
// restitués dans l'ordre de ConstatsOf. -> (constats, masqués, projets absents)
func (r *Report) PickConstats(group []vln.Item, cs []*Constat) ([]*Constat, int, []string) {
	per := map[string][]int{}
	var firsts []string
	for i, c := range cs {
		p := c.Projects[0]
		if _, ok := per[p]; !ok {
			firsts = append(firsts, p)
		}
		per[p] = append(per[p], i)
	}
	order := make([]int, len(firsts))
	for i := range order {
		order[i] = i
	}
	sort.SliceStable(order, func(a, b int) bool {
		pa, pb := r.Envs[firsts[order[a]]].Env != "prod", r.Envs[firsts[order[b]]].Env != "prod"
		if pa != pb {
			return !pa
		}
		return order[a] < order[b]
	})
	limit := len(cs)
	if r.maxRows > 0 {
		limit = min(r.maxRows, len(cs))
	}
	idx := make([]int, len(firsts))
	var picked []int
	for len(picked) < limit {
		for _, k := range order {
			if idx[k] < len(per[firsts[k]]) && len(picked) < limit {
				picked = append(picked, per[firsts[k]][idx[k]])
				idx[k]++
			}
		}
	}
	sort.Ints(picked)
	shown := make([]*Constat, len(picked))
	seen := j.Set{}
	for n, i := range picked {
		shown[n] = cs[i]
		seen.Add(cs[i].Projects...)
	}
	var unseen []string
	for _, it := range group {
		if x, _ := it.R.Get("evidence"); j.Truthy(x) && !seen.Has(it.P) {
			unseen = append(unseen, it.P)
		}
	}
	return shown, len(cs) - len(shown), unseen
}

// cellFlags : ce que le tableau du rapport ne montre pas d'une ligne : adresse raccourcie, attributs d'un compte omis
// (écrits dans le classeur annexe).
type cellFlags struct {
	names bool
	attrs j.Set
}

func (f cellFlags) any() bool { return f.names || len(f.attrs) > 0 }

// constatCells : cellules d'une ligne du tableau du rapport (forWord) : éléments un par ligne de texte, tous, écrits
// court, sans les attributs des comptes (wordCell) ; textes entiers ; colonne des projets si multi.
func (r *Report) constatCells(c *Constat, multi bool) (map[string][]string, cellFlags) {
	tr := r.tr
	cells, f := map[string][]string{}, cellFlags{attrs: j.Set{}}
	if multi {
		ps := c.Projects
		if r.allAudited(ps) {
			cells["projets"] = []string{r.listing(ps)}
		} else {
			for _, p := range ps {
				cells["projets"] = append(cells["projets"], tr.Value(p))
			}
		}
	}
	for _, k := range c.Cols {
		if plain.Technical(c.ID, k) || k == vln.CritCol {
			continue
		}
		lines, short, dropped := wordCell(tr, c, k, r.names)
		f.names = f.names || short
		for _, a := range dropped {
			f.attrs.Add(a)
		}
		cells[k] = lines
	}
	return cells, f
}

// byRow : projets écrits ligne par ligne (colonne « projets ») : rapport multi-projets dont les lignes du tableau n'ont
// pas toutes les mêmes projets.
func byRow(shown []*Constat, multi bool) bool {
	if !multi {
		return false
	}
	seen := j.Set{}
	for _, c := range shown {
		seen.Add(enc(c.Projects...))
	}
	return len(seen) > 1
}

// technicalCols : colonnes techniques d'un point de contrôle (plain) présentes dans ses lignes de preuve : classeur
// annexe seulement (sauf la fonction d'un compte, écrite nulle part : plain.AnnexCol).
func technicalCols(group []vln.Item) []string {
	cid := vln.Str(group[0].R, "id")
	var out []string
	for _, it := range group {
		for _, row := range vln.RowsOf(it.R, "evidence") {
			for _, kv := range row.Items() {
				if plain.Technical(cid, kv.K) && plain.AnnexCol(cid, kv.K) && !containsStr(out, kv.K) {
					out = append(out, kv.K)
				}
			}
		}
	}
	return out
}

// Truncated : tableau de constats incomplet (--max-rows, lignes réunies, comptes écrits court ou sans leurs attributs,
// colonnes du classeur annexe seulement) : preuve complète dans le classeur annexe.
func (r *Report) Truncated(v *vln.VLN, i int, multi bool) bool {
	group := v.Checks[i]
	t := r.tables(v)[i]
	shown, hidden := t.shown, t.hidden
	if hidden > 0 || t.check > 0 || t.context > 0 || len(technicalCols(group)) > 0 {
		return true
	}
	for _, c := range shown {
		if len(c.Members) > 1 {
			return true
		}
	}
	rows := byRow(shown, multi)
	for _, c := range shown {
		if _, f := r.constatCells(c, rows); f.any() {
			return true
		}
	}
	return false
}

// Detailed : lignes de détail d'un point de contrôle (ex. une par CVE retenue) : classeur annexe seulement.
func Detailed(group []vln.Item) int {
	n := 0
	for _, it := range group {
		x, _ := it.R.Get("details")
		if l, ok := x.([]any); ok {
			n += len(l)
		}
	}
	return n
}

// Condensed : constats des projets résumés en une ligne (plus de deux constats différents) : le tableau des constats
// suit, une cause par ligne avec ses projets.
func Condensed(group []vln.Item, multi bool) bool {
	if !multi {
		return false
	}
	obs, evidence := j.Set{}, false
	for _, it := range group {
		obs.Add(vln.Str(it.R, "observed"))
		x, _ := it.R.Get("evidence")
		evidence = evidence || j.Truthy(x)
	}
	return len(obs) > 2 && evidence
}

// Annexed : vulnérabilité dotée d'un classeur annexe (WriteAnnexes) : commandes de vérification, tableau de
// constats incomplet ou détail.
func (r *Report) Annexed(v *vln.VLN) bool {
	multi := len(v.Projects) > 1
	for i, g := range v.Checks {
		if r.Truncated(v, i, multi) || Detailed(g) > 0 {
			return true
		}
		for _, it := range g {
			if x, _ := it.R.Get("proof"); j.Truthy(x) {
				return true
			}
		}
	}
	return false
}

// DetailsSheet : feuille du détail d'un point de contrôle dans le classeur annexe.
func (r *Report) DetailsSheet(group []vln.Item) string {
	return r.tr.T("{id} détail", "id", vln.Str(group[0].R, "id"))
}

// AnnexFile : nom du classeur annexe d'une vulnérabilité (WriteAnnexes).
func (r *Report) AnnexFile(v *vln.VLN) string { return r.annex + "-" + v.Ref + ".xlsx" }

// wordColsOf : word_cols : colonnes d'un tableau de constats du rapport Word : celles des lignes montrées, hors colonnes
// techniques (plain.Technical) et colonnes vides, au plus wordCols (le jugement gardé, puis les premières dans l'ordre
// de la preuve). -> (colonnes, vrai si d'autres sont laissées au classeur annexe)
func wordColsOf(shown []*Constat, cells []map[string][]string) ([]string, bool) {
	var cols []string
	for _, c := range shown {
		var add []string
		for _, k := range c.Cols {
			if !containsStr(cols, k) && !containsStr(add, k) && k != vln.CritCol && !plain.Technical(c.ID, k) {
				add = append(add, k)
			}
		}
		cols = append(cols, add...)
	}
	// colonne vide sur toutes les lignes (condition absente...) : omise
	var nonEmpty []string
	for _, k := range cols {
		for _, m := range cells {
			if containsNonEmpty(m[k]) {
				nonEmpty = append(nonEmpty, k)
				break
			}
		}
	}
	cols = nonEmpty
	if len(cols) <= wordCols {
		return cols, false
	}
	var judge, others []string
	for _, k := range cols {
		if containsStr(judgeKeys, k) {
			judge = append(judge, k)
		} else {
			others = append(others, k)
		}
	}
	keep := j.SetOf(judge...)
	for _, k := range others[:wordCols-len(judge)] {
		keep.Add(k)
	}
	var out []string
	for _, k := range cols {
		if keep.Has(k) {
			out = append(out, k)
		}
	}
	return out, true
}

// evidenceTable : tableau des constats d'un point de contrôle : ses écarts avérés seulement (tables), au plus
// --max-rows lignes, les plus graves d'abord, wordCols colonnes essentielles (wordColsOf), comptes écrits court, listes
// à puces entières, sans score par ligne ; jugement sur fond coloré (tone) ; projets nommés au-dessus du tableau, ou
// sur une ligne qui précède les leurs quand ils diffèrent d'une ligne à l'autre. Le classeur annexe garde chaque bloc,
// toutes ses colonnes, valeurs exactes : la phrase qui le cite suit les constats de la vulnérabilité (annexNote) ;
// notes (complété) : notes de lecture déjà écrites pour la vulnérabilité.
func (r *Report) evidenceTable(i int, multi bool, v *vln.VLN, notes j.Set) {
	d, tr, T := r.d, r.tr, r.tr.T
	group := v.Checks[i]
	tb := r.tables(v)[i]
	shown := tb.shown
	if len(shown) == 0 {
		if tb.check > 0 || tb.context > 0 {
			d.P(runs(docx.Run(T("Ces constats restent à vérifier ou relèvent du contexte : ils figurent dans le "+
				"classeur annexe {file} (feuille {sheet}).", "file", r.AnnexFile(v), "sheet", vln.Str(group[0].R, "id")),
				docx.RunOpt{I: true, Sz: 18})), docx.PPr{})
		}
		r.repeatedNote(v, tb.rep)
		return
	}
	rows := byRow(shown, multi)
	if multi && !rows {
		inGroup := j.Set{}
		for _, it := range group {
			inGroup.Add(it.P)
		}
		ps := shown[0].Projects
		if same := j.SetOf(ps...); len(same.Minus(inGroup)) > 0 || len(inGroup.Minus(same)) > 0 {
			d.P(runs(docx.Run(T("Ce tableau porte sur {projects}.", "projects", r.projectsProse(ps, true)),
				docx.RunOpt{I: true, Sz: 18})), keep)
		}
	}
	cells := make([]map[string][]string, len(shown))
	for n, c := range shown {
		cells[n], _ = r.constatCells(c, false)
	}
	colsList, _ := wordColsOf(shown, cells)
	heads := make([]string, len(colsList))
	for i, c := range colsList {
		heads[i] = tr.Column(c)
	}
	empty := []string{tr.Value("")}
	get := func(m map[string][]string, c string) []string {
		if x := m[c]; len(x) > 0 {
			return x
		}
		return empty
	}
	byHead := make([]map[string]string, len(cells))
	for n, m := range cells {
		x := map[string]string{}
		for i, c := range colsList {
			x[heads[i]] = strings.Join(get(m, c), "\n")
		}
		byHead[n] = x
	}
	w := ColWidths(r.wp-300, heads, byHead)
	total := 0
	for _, x := range w {
		total += x
	}
	t := make([][]string, 0, len(cells)+1)
	hdr := make([]string, len(colsList))
	for i, h := range heads {
		hdr[i] = d.Cell(h, w[i], docx.CellOpt{Fill: docx.HeaderFill, Color: "FFFFFF", B: true, Sz: tableSz})
	}
	t = append(t, hdr)
	order := make([]int, len(shown))
	for n := range shown {
		order[n] = n
	}
	if rows {
		// lignes de mêmes projets réunies, dans l'ordre de la première de chacun, sous la ligne qui les nomme
		var keys []string
		at := map[string][]int{}
		for n, c := range shown {
			k := strings.Join(c.Projects, "\x00")
			if _, ok := at[k]; !ok {
				keys = append(keys, k)
			}
			at[k] = append(at[k], n)
		}
		order = order[:0]
		for _, k := range keys {
			order = append(order, at[k]...)
		}
	}
	prev := "\x01"
	for _, n := range order {
		c := shown[n]
		if k := strings.Join(c.Projects, "\x00"); rows && k != prev {
			prev = k
			t = append(t, []string{d.Cell(ucfirst(r.projectsProse(c.Projects, true)), total,
				docx.CellOpt{Fill: projectsFill, B: true, Sz: tableSz, Span: len(colsList)})})
		}
		row := make([]string, len(colsList))
		for i, col := range colsList {
			o := docx.CellOpt{Sz: tableSz, VAlign: "top", Bullets: true}
			if tn := tone(c, col); tn != "" {
				o.Fill, o.Color, o.B = toneColors[tn][0], toneColors[tn][1], true
			}
			row[i] = d.Cell(get(cells[n], col), w[i], o)
		}
		t = append(t, row)
	}
	d.Table(w, t, 1, "", false)
	marks, itemPs := false, false
	for _, m := range cells {
		for _, ls := range m {
			for _, l := range ls {
				marks = marks || strings.Contains(l, ProjectID) || strings.Contains(l, ProjectNumber)
			}
		}
	}
	for _, c := range shown {
		itemPs = itemPs || hasItemProjects(c)
	}
	if !notes.Has("marks") && marks {
		notes.Add("marks")
		notes.Add("items")
		d.P(runs(docx.Run(T("PROJECT_ID et PROJECT_NUMBER désignent l'identifiant et le numéro de chaque projet de la "+
			"ligne (notation de la documentation Google Cloud), et un élément suivi de ses projets n'est relevé que "+
			"dans ceux-ci."),
			docx.RunOpt{I: true, Sz: 18})), docx.PPr{})
	} else if !notes.Has("items") && itemPs {
		notes.Add("items")
		d.P(runs(docx.Run(T("Un élément suivi de ses projets n'est relevé que dans ceux-ci."),
			docx.RunOpt{I: true, Sz: 18})), docx.PPr{})
	}
	r.repeatedNote(v, tb.rep)
}

// annexNote : phrase unique qui cite le classeur annexe d'une vulnérabilité, après ses constats, avec ce que ses
// tableaux ne reprennent pas : constats au-delà de --max-rows, à vérifier, lignes de contexte, liste détaillée (le
// contenu commun des classeurs annexes est décrit une fois, dans la méthodologie).
func (r *Report) annexNote(v *vln.VLN) {
	d, tr, T := r.d, r.tr, r.tr.T
	if !r.Annexed(v) {
		return
	}
	hidden, check, context, detailed := 0, 0, 0, 0
	for i, g := range v.Checks {
		t := r.tables(v)[i]
		hidden += t.hidden
		check += t.check
		context += t.context
		detailed += Detailed(g)
	}
	count := func(n int, one, many string) string {
		if n == 1 {
			return T(one)
		}
		return tr.Number(n) + " " + T(many)
	}
	var parts []string
	if hidden > 0 {
		parts = append(parts, count(hidden, "un autre constat", "autres constats"))
	}
	if check > 0 {
		parts = append(parts, count(check, "un constat à vérifier", "constats à vérifier"))
	}
	if context > 0 {
		parts = append(parts, count(context, "une ligne de contexte", "lignes de contexte"))
	}
	if detailed > 0 {
		parts = append(parts, T("la liste détaillée ({rows})", "rows", tr.Plural(detailed, "ligne", "lignes")))
	}
	txt := T("Le classeur annexe {file} donne le détail complet de ces constats.", "file", r.AnnexFile(v))
	if len(parts) > 0 {
		txt = T("Le classeur annexe {file} donne le détail complet de ces constats, dont {parts} que les tableaux ne "+
			"reprennent pas.", "file", r.AnnexFile(v), "parts", tr.Join(parts))
	}
	d.P(runs(docx.Run(txt, docx.RunOpt{I: true, Sz: 18})), docx.PPr{})
}

// containsNonEmpty : une ligne non vide.
func containsNonEmpty(xs []string) bool {
	for _, x := range xs {
		if x != "" {
			return true
		}
	}
	return false
}

// repeatedNote : constats non repris : déjà montrés par un point de contrôle précédent de la vulnérabilité (tables).
func (r *Report) repeatedNote(v *vln.VLN, rep []repeatCount) {
	d, tr, T := r.d, r.tr, r.tr.T
	for _, x := range rep {
		var title string
		for _, g := range v.Checks {
			if vln.Str(g[0].R, "id") == x.id {
				title = tr.Typo("« " + r.gapLabel(v, g[0].R) + " »")
				break
			}
		}
		var txt string
		if x.n == 1 {
			txt = T("Un constat de ce point de contrôle figure déjà dans le tableau {title} (même compte, même "+
				"droit, même endroit) et n'est donc pas repris ici.", "title", title)
		} else {
			txt = T("{n} constats de ce point de contrôle figurent déjà dans le tableau {title} (mêmes comptes, "+
				"mêmes droits, mêmes endroits) et ne sont donc pas repris ici.", "n", x.n, "title", title)
		}
		d.P(runs(docx.Run(txt, docx.RunOpt{I: true, Sz: 18})), docx.PPr{})
	}
}

// LeadMax : écarts cités dans le paragraphe d'ouverture d'une vulnérabilité ; ExamplesLead : éléments cités en exemple
// pour chacun ; ExamplesRec : éléments à traiter en premier, par mesure recommandée.
const (
	LeadMax      = 3
	ExamplesLead = 2
	ExamplesRec  = 3
)

// ExecStrengths, ExecAxes, ExecQuick : synthèse managériale (une page, sans puce ni référence) : points forts cités,
// thèmes des vulnérabilités les plus graves, mesures à faible effort citées en plus des mesures prioritaires.
const (
	ExecStrengths = 5
	ExecAxes      = 3
	ExecQuick     = 2
)

// determiners : premier mot d'une phrase qui peut passer en minuscule après un mot de liaison (« En effet, le
// compte… ») : déterminant, mot outil ou nom commun ; un autre premier mot (nom de produit, de rôle, sigle) garde sa
// capitale.
var determiners = j.SetOf(
	"Le", "La", "Les", "L", "Un", "Une", "Des", "Du", "De", "D", "Ce", "Cet", "Cette", "Ces", "Chaque", "Tout", "Toute",
	"Tous", "Toutes", "Aucun", "Aucune", "Sans", "Si", "Il", "Elle", "Ils", "Elles", "Seul", "Seuls", "Seule", "Seules",
	"Leur", "Leurs", "Son", "Sa", "Ses", "Plusieurs", "En", "Dans", "Pour", "Par", "Avec", "Lorsque", "Quand",
	"Certains", "Certaines", "Même", "Sur", "À", "Au", "Aux", "Attribués", "Croisement", "Désactiver", "Mises", "Mot",
	"Quiconque", "Rapports", "Reprise", "Règles", "Réseaux", "Substitutions", "Versions", "Volumétrie",
	"The", "A", "An", "This", "These", "That", "Those", "Each", "Every", "Any", "All", "No", "Without", "If", "When",
	"Its", "Their", "Some", "Only", "In", "On", "For", "With", "By", "Even", "Several", "Once", "At", "To", "Of",
	"Alerts", "Anyone", "Control", "Cross", "Data", "Default", "Direct", "Disabled", "Disabling", "Empty", "Encrypting",
	"Environment", "Exposed", "External", "Flow", "Hierarchical", "Labels", "Legacy", "Lifecycle", "Load", "Metadata",
	"Missing", "Nodes", "Old", "Organization", "Personal", "Project", "Resource", "Resources", "Rotation", "Scheduled",
	"Soft", "Summary", "Table", "Usage", "Versioning", "Vulnerability", "Workload", "Resources", "Services",
	"Application", "Identities", "Accounts", "Workloads", "Service", "Secrets", "Virtual", "Components", "Logging",
	"Encryption", "Traffic", "Unused")

// lowerDet : phrase placée après un mot de liaison : première lettre en minuscule si le premier mot est un déterminant,
// un mot outil ou un nom commun (determiners), sinon inchangée.
func lowerDet(s string) string {
	i := 0
	for i < len(s) {
		c, n := utf8.DecodeRuneInString(s[i:])
		if !unicode.IsLetter(c) {
			break
		}
		i += n
	}
	if !determiners.Has(s[:i]) || s == "" {
		return s
	}
	_, n := utf8.DecodeRuneInString(s)
	return j.PyLower(s[:n]) + s[n:]
}

// gapLabel : écart d'un point de contrôle en clair (libellé du thème, capitale initiale) ; à défaut, son titre.
func (r *Report) gapLabel(v *vln.VLN, r0 *j.OMap) string {
	if lab, ok := r.tr.Theme(v.Theme).Gaps[vln.Str(r0, "id")]; ok && lab != "" {
		first, n := utf8.DecodeRuneInString(lab)
		return string(unicode.ToUpper(first)) + lab[n:]
	}
	return r.ckRes(r0, "title")
}

// passTitleRes : titre du contrôle conforme (passTitle) d'un résultat.
func (r *Report) passTitleRes(r0 *j.OMap) string {
	id := vln.Str(r0, "id")
	if fr, ok := themes.PassTitles[id]; ok {
		return r.tr.PassTitle(id, fr)
	}
	return r.ckRes(r0, "title")
}

// gapClause : écart d'un point de contrôle rédigé en proposition, à placer après un mot de liaison (themes.Prose) ; à
// défaut, le contrôle conforme cité.
func (r *Report) gapClause(r0 *j.OMap) string {
	if p, ok := r.tr.Prose(vln.Str(r0, "id")); ok {
		return p.Gap
	}
	return r.tr.Typo(r.tr.T("le point de contrôle « {title} » n'est pas respecté", "title", r.passTitleRes(r0)))
}

// expectedSentence : situation attendue d'un point de contrôle, en phrase (themes.Prose) ; à défaut, le titre du
// contrôle conforme.
func (r *Report) expectedSentence(r0 *j.OMap) string {
	x := ""
	if p, ok := r.tr.Prose(vln.Str(r0, "id")); ok {
		x = p.Expected
	} else {
		x = r.passTitleRes(r0)
	}
	if strings.HasSuffix(x, ".") || strings.HasSuffix(x, "!") || strings.HasSuffix(x, "?") {
		return x
	}
	return x + "."
}

// projectsProse : projets d'un constat dans une phrase : « le projet p », « les projets p et q », « les N projets
// audités », « N projets » au-delà de trois, sauf liste complète demandée (full : note d'un tableau).
func (r *Report) projectsProse(ps []string, full bool) string {
	tr, T := r.tr, r.tr.T
	switch {
	case r.allAudited(ps):
		return T("les {n} projets audités", "n", len(ps))
	case len(ps) == 1:
		return T("le projet {project}", "project", ps[0])
	case len(ps) > 3 && !full:
		return T("{n} projets", "n", len(ps))
	}
	return T("les projets {projects}", "projects", tr.Join(ps))
}

// proseName : élément d'un constat écrit court et précédé de son article, pour une phrase : « le groupe g », « le
// compte Compute Engine par défaut », « les identités du pool p… » ; un autre élément tel quel.
func (r *Report) proseName(it constatItem, c *Constat) string {
	T := r.tr.T
	raw := it.name
	head, body, sep := strings.Cut(raw, ":")
	if f, ok := namedHeads[head]; sep && ok && body != "" {
		return T("le "+f, "name", body)
	}
	x, _ := shortName(r.tr, raw, itemProjectsOf(it, c), r.names)
	for _, d := range defaultAccounts {
		if x == T(d.name) {
			return T("le compte {name}", "name", x)
		}
	}
	if head == "principalSet" && !strings.HasPrefix(x, T("toutes les identités du pool {pool}", "pool", "")) {
		if x != raw {
			return T("les {name}", "name", x)
		}
		return x
	}
	if head == "principal" && x != raw {
		return T("l'{name}", "name", x)
	}
	return x
}

// example : ligne d'un tableau de constats écrite dans une phrase : « le groupe g sur c » (le premier élément de chaque
// côté), sinon chacun de ses éléments -> (textes, vrai si un côté en a d'autres).
func (r *Report) example(c *Constat) ([]string, bool) {
	if len(c.Whos) > 0 && len(c.Whats) > 0 {
		x := r.tr.T("{who} sur {what}", "who", r.proseName(c.Whos[0], c), "what", r.proseName(c.Whats[0], c))
		return []string{x}, len(c.Whos) > 1 || len(c.Whats) > 1
	}
	items := c.Whos
	if len(items) == 0 {
		items = c.Whats
	}
	var out []string
	for _, it := range items {
		out = append(out, r.proseName(it, c))
	}
	return out, false
}

// examples : éléments des écarts avérés (wordKind : lignes des tableaux du rapport) des constats d'un point de
// contrôle, de la plus grave à la moins grave, écrits dans une phrase (example) : les n premiers, distincts, hors ceux
// déjà cités pour la même vulnérabilité (seen, complété) -> (éléments, vrai s'il y en a d'autres).
func (r *Report) examples(v *vln.VLN, group []vln.Item, n int, seen *[]string) ([]string, bool) {
	var out []string
	more := false
	for _, c := range forWord(r.ConstatsOf(group, v.Hot)) {
		if wordKind(c) != "risk" {
			continue
		}
		xs, cut := r.example(c)
		more = more || cut
		for _, x := range xs {
			if containsStr(*seen, x) {
				more = true
			} else if !containsStr(out, x) {
				out = append(out, x)
			}
		}
	}
	if len(out) > n {
		out, more = out[:n], true
	}
	*seen = append(*seen, out...)
	return out, more
}

// examplesNote : exemples d'un point de contrôle entre parenthèses, après son écart : « (web-1 et db-legacy) », « (par
// exemple, le groupe g sur c) » quand il y en a d'autres ; vide sans élément.
func (r *Report) examplesNote(v *vln.VLN, group []vln.Item, n int, seen *[]string) string {
	xs, more := r.examples(v, group, n, seen)
	if len(xs) == 0 {
		return ""
	}
	pre := ""
	if more {
		pre = r.tr.T("par exemple, ")
	}
	return " (" + pre + r.tr.Join(xs) + ")"
}

// lead : paragraphe d'ouverture d'une vulnérabilité : le message du thème, en gras, puis les écarts des points de
// contrôle les plus graves (LeadMax) avec des exemples tirés des tableaux, le nombre des autres et le risque, en
// phrases liées.
func (r *Report) lead(v *vln.VLN) {
	d, tr, T := r.d, r.tr, r.tr.T
	links := []string{T("En particulier, "), T("Par ailleurs, "), T("De plus, ")}
	var parts, seen []string
	for i, group := range v.Checks {
		if i >= LeadMax {
			break
		}
		parts = append(parts, links[i]+r.gapClause(group[0].R)+r.examplesNote(v, group, ExamplesLead, &seen)+".")
	}
	if others := len(v.Checks) - LeadMax; others == 1 {
		parts = append(parts, T("Un autre écart est détaillé plus bas."))
	} else if others > 1 {
		parts = append(parts, T("Les {n} autres écarts sont détaillés plus bas.", "n", tr.Number(others)))
	}
	parts = append(parts, strings.ReplaceAll(tr.Theme(v.Theme).Risk, "**", ""))
	d.P(runs(docx.Run(tr.Message(v.Theme), docx.RunOpt{B: true}), run(" "+strings.Join(parts, " "))),
		docx.PPr{})
}

// finding : constat d'un point de contrôle en phrases : situation attendue, « Or, » l'écart relevé avec son constat
// (par projet : les projets au constat identique regroupés ; au-delà de deux constats différents, un tableau par
// projet, ou le nombre de constats distincts quand le tableau des constats les montre), puis sa raison.
func (r *Report) finding(gi int, multi bool, v *vln.VLN) {
	group := v.Checks[gi]
	d, tr, T := r.d, r.tr, r.tr.T
	r0 := group[0].R
	gap := r.gapClause(r0)
	obs := func(x string) string {
		x = tr.Observed(x)
		if x == "" {
			return ""
		}
		return " (" + x + ")"
	}
	var order []string
	same := map[string][]string{}
	table := false
	var found string
	if !multi {
		found = T("Or, {gap}", "gap", gap) + obs(vln.Str(r0, "observed")) + "."
	} else {
		ps := make([]string, len(group))
		for i, it := range group {
			ps[i] = it.P
			o := vln.Str(it.R, "observed")
			if _, ok := same[o]; !ok {
				order = append(order, o)
			}
			same[o] = append(same[o], it.P)
		}
		switch {
		case Condensed(group, multi):
			tb := r.tables(v)[gi]
			n := len(tb.shown) + tb.hidden
			if n == 0 {
				n = len(r.ConstatsOf(group, v.Hot))
			}
			found = T("Or, dans {projects}, {gap} ({constats}, présentés dans le tableau ci-dessous).", "projects",
				r.projectsProse(ps, false), "gap", gap, "constats",
				tr.Plural(n, "constat distinct", "constats distincts"))
		case len(order) == 1:
			found = T("Or, dans {projects}, {gap}", "projects", r.projectsProse(ps, false), "gap", gap) +
				obs(vln.Str(r0, "observed")) + "."
		case len(order) == 2:
			found = T("Or, {gap} dans {first} et dans {second}.", "gap", gap,
				"first", r.projectsProse(same[order[0]], false)+obs(order[0]),
				"second", r.projectsProse(same[order[1]], false)+obs(order[1]))
		default:
			found = T("Or, {gap} dans plusieurs projets, avec un constat propre à chacun, présenté ci-dessous.",
				"gap", gap)
			table = true
		}
	}
	text := r.expectedSentence(r0) + " " + found
	if x, _ := r0.Get("rationale"); j.Truthy(x) {
		text += " " + T("En effet, ") + lowerDet(r.ckRes(r0, "rationale"))
	}
	d.PText(text, keep)
	if table {
		w := cols(r.wp-300, 3, 7)
		t := [][]string{{d.Cell(T("Projet"), w[0], docx.CellOpt{Fill: docx.HeaderFill, Color: "FFFFFF", B: true,
			Sz: 16}), d.Cell(T("Constat"), w[1], docx.CellOpt{Fill: docx.HeaderFill, Color: "FFFFFF", B: true, Sz: 16})}}
		for _, o := range order {
			t = append(t, []string{d.Cell(same[o], w[0], docx.CellOpt{Sz: 16, VAlign: "top"}),
				d.Cell(tr.Observed(o), w[1], docx.CellOpt{Sz: 16, VAlign: "top"})})
		}
		d.Table(w, t, 1, "", false)
	}
}

// observation : paragraphe d'ouverture (lead), fonctionnement normal, contexte du score, puis le constat de chaque
// point de contrôle (écart en titre court, constat rédigé, tableau des constats), enfin la phrase qui cite le classeur
// annexe (annexNote).
func (r *Report) observation(v *vln.VLN) {
	d, tr, T := r.d, r.tr, r.tr.T
	r.lead(v)
	for _, x := range tr.Normal(v.Theme, v.Failed) {
		d.P(docx.Rich(x, docx.RunOpt{}), docx.PPr{})
	}
	var ctx []string
	for _, f := range v.Factors {
		ctx = append(ctx, f.Text)
	}
	if len(ctx) > 0 {
		d.P(docx.Rich(strings.Join(ctx, " "), docx.RunOpt{}), docx.PPr{})
	}
	if adj := adjustments(v); len(adj) > 0 {
		var facts []string
		for _, a := range adj {
			facts = append(facts, tr.CvssFactor(a))
		}
		d.P(docx.Rich(T("Le score de base ({id}) a été ajusté pour tenir compte des éléments suivants : {factors}.",
			"id", vln.Str(v.Rep, "id"), "factors", strings.Join(facts, T(" ; "))), docx.RunOpt{}),
			docx.PPr{})
	}
	if v.Risk.Env && showsRisk(v) {
		var facts []string
		for _, f := range v.Risk.Factors {
			facts = append(facts, tr.CvssFactor(f))
		}
		d.P(docx.Rich(T("Le score CVSS environnemental s'établit à {score}, pour un score de base de {base}, compte "+
			"tenu des éléments de contexte suivants : {factors}.", "score", fmt.Sprintf("%.1f", v.Risk.Score),
			"base", fmt.Sprintf("%.1f", v.Risk.BaseScore), "factors", strings.Join(facts, T(" ; "))),
			docx.RunOpt{}), docx.PPr{})
	}
	multi := len(v.Projects) > 1
	d.P(runs(emph(T("Constats détaillés"))), docx.PPr{KeepNext: 1, Spacing: &docx.Spacing{Before: 240, After: 0}})
	notes := j.Set{}
	for gi, group := range v.Checks {
		d.P(runs(docx.Run(r.gapLabel(v, group[0].R), docx.RunOpt{B: true})),
			docx.PPr{KeepNext: 1, Spacing: &docx.Spacing{Before: 200, After: 60}})
		r.finding(gi, multi, v)
		r.evidenceTable(gi, multi, v, notes)
	}
	r.annexNote(v)
}

// ProofSheet : feuille des commandes de vérification du classeur annexe d'une vulnérabilité.
func (r *Report) ProofSheet() string { return r.tr.T("Vérification") }

// recommendation : recommandation en phrases impersonnelles : une mesure par point de contrôle, du plus grave au moins
// grave, avec les éléments à traiter en premier, chacun cité une fois ; sans mesure propre aux points de contrôle, le
// modèle cible du thème. Vulnérabilité informative : mesures envisageables, sans élément.
func (r *Report) recommendation(v *vln.VLN, info bool) {
	d, tr, T := r.d, r.tr, r.tr.T
	type act struct {
		group  []vln.Item
		action string
	}
	var acts []act
	for _, g := range v.Checks {
		if p, ok := tr.Prose(vln.Str(g[0].R, "id")); ok {
			acts = append(acts, act{g, p.Action})
		}
	}
	n := len(acts)
	var seen []string
	middles := []string{T("Il convient ensuite de "), T("Il est également recommandé de "),
		T("Par ailleurs, il convient de "), T("Il est en outre recommandé de "), T("Il convient aussi de ")}
	for i, a := range acts {
		var lead string
		var xs []string
		if info {
			switch {
			case i == 0:
				lead = T("Ce point est signalé à titre informatif. Il peut toutefois être envisagé de ")
			case i == n-1:
				lead = T("Enfin, il peut être envisagé de ")
			default:
				lead = T("Il peut également être envisagé de ")
			}
		} else {
			switch {
			case i == 0:
				lead = T("Il est recommandé en priorité de ")
			case i == n-1:
				lead = T("Enfin, il est recommandé de ")
			default:
				lead = middles[(i-1)%len(middles)]
			}
			xs, _ = r.examples(v, a.group, ExamplesRec, &seen)
		}
		text := tr.De(lead, a.action)
		if len(xs) > 0 {
			text += T(", en commençant par {items}", "items", tr.Join(xs))
		}
		d.PText(text+".", docx.PPr{})
	}
	if len(acts) == 0 && !info {
		rec := tr.Theme(v.Theme).RecText
		if strings.HasPrefix(rec, "**") {
			rec = "**" + lcfirst(rec[2:])
		} else {
			rec = lcfirst(rec)
		}
		d.P(docx.Rich(tr.De(T("Il est recommandé de "), rec), docx.RunOpt{}), docx.PPr{})
	}
}

func (r *Report) vulnerabilities() {
	d, T := r.d, r.tr.T
	if len(r.VLNs) == 0 {
		return
	}
	d.H(1, T("Vulnérabilités détaillées"), false, true)
	for n, v := range r.VLNs {
		info := v.Decision != "vln"
		d.H(2, v.Ref+" ["+r.Tag(v)+"]"+T(" : ")+v.Title, n > 0, true)
		d.H(3, T("Observation"), false, true)
		r.observation(v)
		d.H(3, T("Recommandation"), false, true)
		r.recommendation(v, info)
		d.H(3, T("Synthèse de la vulnérabilité"), false, true)
		r.mapping(v, info)
	}
}

// adjustments : ajustements du score de base du contrôle qui porte le risque affiché (scoré, risque montré).
func adjustments(v *vln.VLN) []string {
	if v.Risk.Source != "cvss" || !showsRisk(v) {
		return nil
	}
	x, _ := v.Rep.Get("cvss")
	var out []string
	for _, a := range j.Of(x).G("adjustments").L() {
		out = append(out, a.Str())
	}
	return out
}

func (r *Report) mapping(v *vln.VLN, info bool) {
	d, T := r.d, r.tr.T
	w := cols(r.wp-300, 5.1, 4)
	var cv string
	if !showsRisk(v) {
		cv = d.Cell(T("N/A (INFO)"), w[1], docx.CellOpt{Fill: riskFill["info"][0], Jc: "center"})
	} else {
		fill := riskFill[v.Risk.Rating]
		lines := []string{T("N/A (sévérité {level})", "level", j.PyLower(T(riskLabel[v.Risk.Rating])))}
		if v.Risk.HasScore {
			lines = []string{fmt.Sprintf("%.1f (%s)", v.Risk.Score, T(riskLabel[v.Risk.Rating])), v.Risk.Vector}
		}
		if v.Risk.Env {
			lines = append(lines, T("score de base : {score}", "score", fmt.Sprintf("%.1f", v.Risk.BaseScore)))
		}
		cv = d.Cell(lines, w[1], docx.CellOpt{Fill: fill[0], Color: fill[1], Jc: "center"})
	}
	recText, prioText, prioOpt := "N/A", "N/A", docx.CellOpt{Jc: "center"}
	if !info {
		recText = v.RecRef + T(" : ") + v.RecTitle
		prioText = v.Priority
		prioOpt = docx.CellOpt{B: true, Jc: "center", Color: prioColor[v.Priority]}
	}
	// liste complète : un projet par ligne, au-delà de 8 à la suite ; tous les projets audités : leur nombre
	var scope any = append([]string{}, v.Projects...)
	if r.allAudited(v.Projects) {
		scope = r.listing(v.Projects)
	} else if len(v.Projects) > 8 {
		scope = strings.Join(v.Projects, ", ")
	}
	rows := [][]string{{d.HCell(v.Ref+T(" : ")+v.Title, w[0]+w[1], 2, "", 0)},
		{d.HCell(T("Périmètre"), w[0], 1, "", 0), d.HCell("CVSS", w[1], 1, "", 0)},
		{d.Cell(scope, w[0], docx.CellOpt{}), cv},
		{d.HCell(T("Recommandation"), w[0], 1, "", 0), d.HCell(T("Priorité"), w[1], 1, "", 0)},
		{d.Cell(recText, w[0], docx.CellOpt{}), d.Cell(prioText, w[1], prioOpt)}}
	d.Table(w, rows, 1, "", true)
}

func (r *Report) observations() {
	d, tr, T := r.d, r.tr, r.tr.T
	d.H(1, T("Observations par domaine"), true, true)
	intro := T("Cette section présente, pour chaque domaine audité, les points de contrôle conformes et l'appréciation " +
		"d'ensemble, y compris lorsque aucune vulnérabilité n'a été relevée. Un point de contrôle n'est jugé " +
		"conforme que s'il l'est sur l'ensemble des projets où il s'applique.")
	if n, ok := r.chap["annex"]; ok {
		intro += T(" Les annexes (chapitre {chap}) détaillent les points de contrôle non évalués et les observations "+
			"complémentaires.", "chap", n)
	}
	d.PText(intro, docx.PPr{})
	vref := map[string]*vln.VLN{}
	for _, v := range r.VLNs {
		for _, g := range v.Checks {
			id := vln.Str(g[0].R, "id")
			if _, ok := vref[id]; !ok {
				vref[id] = v
			}
		}
	}
	w := cols(r.wp, 2.4, 6, 1.8)
	t := [][]string{r.hcells(w, "Domaine", "Observation", "Statut")}
	for _, sec := range model.Sections {
		var items []*agg
		for _, a := range r.aggs {
			if a.Section == sec.Key {
				items = append(items, a)
			}
		}
		sort.SliceStable(items, func(a, b int) bool { return items[a].ID < items[b].ID })
		var ok, ko, obs, miss []*agg
		for _, a := range items {
			switch a.Status {
			case "pass":
				ok = append(ok, a)
			case "fail":
				ko = append(ko, a)
			case "info":
				obs = append(obs, a)
			}
			if a.missing.Len() > 0 {
				miss = append(miss, a)
			}
		}
		nEval := len(ok) + len(ko)
		var st, text string
		if nEval == 0 && len(obs) == 0 {
			if len(miss) > 0 {
				st, text = "ne", T("Les données de ce domaine n'ont pas pu être lues (voir annexe) ; aucun constat n'est formulé.")
			} else {
				st, text = "na", T("Aucune ressource de ce domaine sur le périmètre.")
			}
		} else {
			hi := false
			for _, a := range ko {
				if (a.Rating == "critical" || a.Rating == "high") && vref[a.ID] != nil && vref[a.ID].Decision == "vln" {
					hi = true
				}
			}
			switch {
			case hi:
				st = "ko"
			case len(ko) > 0:
				st = "partial"
			case len(miss) > 0:
				st = "pe"
			case nEval > 0:
				st = "ok"
			default:
				st = "obs"
			}
			var parts []string
			if nEval > 0 {
				conf := T("Aucun point de contrôle conforme")
				if len(ok) > 0 {
					conf = tr.Plural(len(ok), "point de contrôle conforme", "points de contrôle conformes")
				}
				parts = append(parts, T("{conf} sur {n}.", "conf", conf, "n", nEval))
			}
			if len(ok) > 0 {
				var titles []string
				for _, a := range ok {
					titles = append(titles, r.passTitle(a))
				}
				items := strings.Join(titles[:min(6, len(titles))], T(" ; "))
				if len(titles) > 6 {
					items += T(" ; …")
				}
				parts = append(parts, T("Conformes : {items}.", "items", items))
			}
			if len(ko) > 0 {
				refs := j.Set{}
				for _, a := range ko {
					if v := vref[a.ID]; v != nil {
						refs.Add(v.Ref)
					}
				}
				if len(refs) > 0 {
					parts = append(parts, T("Écarts : voir {refs}.", "refs", strings.Join(refs.Sorted(), ", ")))
				}
			}
			if len(obs) > 0 {
				parts = append(parts, T("{obs} en annexe.", "obs",
					tr.Plural(len(obs), "observation complémentaire", "observations complémentaires")))
			}
			if len(miss) > 0 {
				parts = append(parts, T("{miss} sur tout ou partie du périmètre (voir annexe).", "miss",
					tr.Plural(len(miss), "point de contrôle non évalué", "points de contrôle non évalués")))
			}
			text = strings.Join(parts, " ")
		}
		lab := status[st]
		t = append(t, []string{d.Cell(tr.Section(sec.Key, sec.Name), w[0], docx.CellOpt{B: true, Color: docx.Accent, Font: docx.Font}),
			d.Cell(text, w[1], docx.CellOpt{}), d.Cell(T(lab[0]), w[2], docx.CellOpt{Fill: lab[1], Jc: "center", B: true, Font: docx.Font})})
	}
	d.Table(w, t, 1, "", false)
	r.caption(T("Observations par domaine"))
}

// projectLines : [(projet, texte)] -> lignes « projet : texte », projets au texte identique regroupés.
func (r *Report) projectLines(pairs [][2]string) []string {
	if len(r.Entries) == 1 {
		out := make([]string, len(pairs))
		for i, p := range pairs {
			out[i] = p[1]
		}
		return out
	}
	var order []string
	same := map[string][]string{}
	for _, p := range pairs {
		if _, ok := same[p[1]]; !ok {
			order = append(order, p[1])
		}
		same[p[1]] = append(same[p[1]], p[0])
	}
	out := make([]string, len(order))
	for i, txt := range order {
		out[i] = strings.Join(same[txt], ", ") + r.tr.T(" : ") + txt
	}
	return out
}

func (r *Report) annexes() {
	if _, ok := r.chap["annex"]; !ok {
		return
	}
	d, tr, T := r.d, r.tr, r.tr.T
	d.H(1, T("Annexes"), true, true)
	if len(r.missing) > 0 {
		d.H(2, T("Points de contrôle non évalués"), false, true)
		d.PText(T("Les points de contrôle suivants n'ont pas pu être évalués, faute de droits de lecture ou de données. "+
			"Ils ne donnent lieu à **aucun constat**, ni conforme ni en écart. Leur évaluation nécessite les "+
			"droits de lecture ou l'activation des API indiquées dans la colonne « Cause »."), docx.PPr{})
		w := cols(r.wp, 2.3, 4.2, 2.6, 2.2)
		t := [][]string{r.hcells(w, "Domaine", "Point de contrôle", "Projets", "Cause")}
		type row struct {
			title   string
			missing *j.OMap
		}
		for _, sec := range model.Sections {
			var rows []row
			var as []*agg
			for _, a := range r.missing {
				if a.Section == sec.Key {
					rows = append(rows, row{r.ck(a.ID, "title", a.Title), a.missing})
					as = append(as, a)
				}
			}
			if len(rows) == 0 {
				continue
			}
			nSec := 0
			for _, a := range r.aggs {
				if a.Section == sec.Key {
					nSec++
				}
			}
			same := map[string]bool{}
			allNE := true
			for _, a := range as {
				vals := j.Set{}
				for _, kv := range a.missing.Items() {
					vals.Add(j.Py(kv.V))
				}
				same[strings.Join(a.missingKeys(), "\x00")+"\x01"+strings.Join(vals.Sorted(), "\x00")] = true
				allNE = allNE && a.Status == "ne"
			}
			if len(rows) > 3 && len(rows) == nSec && len(same) == 1 && allNE {
				// domaine entièrement non évalué, pour les mêmes projets et la même cause : une seule ligne
				rows = []row{{T("Ensemble du domaine ({n} points de contrôle)", "n", len(rows)), rows[0].missing}}
			}
			for i, x := range rows {
				causes := j.Set{}
				for _, kv := range x.missing.Items() {
					causes.Add(T(covCause(j.Py(kv.V))))
				}
				vm := ""
				if len(rows) > 1 {
					vm = "continue"
					if i == 0 {
						vm = "restart"
					}
				}
				keys := append([]string{}, x.missing.Keys()...)
				sort.Strings(keys)
				t = append(t, []string{d.Cell(tr.Section(sec.Key, sec.Name), w[0], docx.CellOpt{B: true, Color: docx.Accent,
					Font: docx.Font, VAlign: "top", VMerge: vm}), d.Cell(x.title, w[1], docx.CellOpt{}),
					d.Cell(r.projectsLabel(keys), w[2], docx.CellOpt{}),
					d.Cell(strings.Join(causes.Sorted(), ", "), w[3], docx.CellOpt{})})
			}
		}
		d.Table(w, t, 1, "", false)
		r.caption(T("Points de contrôle non évalués"))
	}
	if len(r.obsInfo) > 0 {
		d.H(2, T("Observations complémentaires"), len(r.missing) > 0, true)
		d.PText(T("Les points suivants ne constituent pas des écarts. Ils décrivent des éléments relevés pendant "+
			"l'audit, **à examiner par les équipes** : inventaires, findings d'outils de sécurité, éléments dont "+
			"l'appréciation dépend du contexte."), docx.PPr{})
		w := cols(r.wp, 2.3, 3.6, 5.4)
		t := [][]string{r.hcells(w, "Domaine", "Point de contrôle", "Observation")}
		prev := "\x00"
		for i, a := range r.obsInfo {
			var pairs [][2]string
			for _, it := range a.results {
				if vln.Str(it.R, "status") == "INFO" {
					pairs = append(pairs, [2]string{it.P, tr.Observed(vln.Str(it.R, "observed"))})
				}
			}
			nxt := "\x00"
			if i+1 < len(r.obsInfo) {
				nxt = r.obsInfo[i+1].Section
			}
			vm := ""
			if a.Section == prev {
				vm = "continue"
			} else if a.Section == nxt {
				vm = "restart"
			}
			name := tr.Section(a.Section, model.SectionName(a.Section))
			t = append(t, []string{d.Cell(name, w[0], docx.CellOpt{B: true, Color: docx.Accent, Font: docx.Font,
				VAlign: "top", VMerge: vm}), d.Cell(r.ck(a.ID, "title", a.Title), w[1], docx.CellOpt{}),
				d.Cell(r.projectLines(pairs), w[2], docx.CellOpt{})})
			prev = a.Section
		}
		d.Table(w, t, 1, "", false)
		r.caption(T("Observations complémentaires"))
	}
}

// ------------------------------------------------------------------ assemblage

func (r *Report) coverFallback() []string {
	d, tr, T := r.d, r.tr, r.tr.T
	title := truthyOr(r.m.G("title"), T("Rapport d'audit"))
	out := []string{d.Para(runs(run(title)), docx.PPr{Style: "title"}),
		d.Para(runs(docx.Run(T("Revue de configuration de sécurité de {scope}", "scope", r.scope), docx.RunOpt{Sz: 32})), docx.PPr{}),
		d.Para(runs(docx.Run(ucfirst(r.client), docx.RunOpt{B: true})), docx.PPr{}),
		d.Para(runs(run(tr.Date(r.date))), docx.PPr{})}
	for _, a := range r.m.G("authors").L() {
		if a.G("name").Truthy() {
			var xs []string
			for _, k := range []string{"name", "role", "email"} {
				if x := a.G(k); x.Truthy() {
					xs = append(xs, x.Py())
				}
			}
			out = append(out, d.Para(runs(run(strings.Join(xs, " – "))), docx.PPr{}))
		}
	}
	return append(out, `<w:p><w:r><w:br w:type="page"/></w:r></w:p>`)
}

// Build : parties du paquet .docx.
func (r *Report) Build() (*docx.Parts, error) {
	tr, T := r.tr, r.tr.T
	r.docControl()
	r.d.Section(r.Tpl.FirstSect)
	r.d.TOC(T("Sommaire"), T("Sommaire à mettre à jour : clic droit, puis « Mettre à jour les champs »."))
	r.introduction()
	r.executiveSummary()
	r.summaryTables()
	r.vulnerabilities()
	r.observations()
	r.annexes()
	var repl []docx.KV
	for _, kv := range r.m.G("cover").Items() {
		if s, ok := kv.V.X.(string); ok {
			repl = append(repl, docx.KV{K: kv.K, V: s})
		}
	}
	tokens := []docx.KV{{K: "[APPNAME]", V: r.scope}, {K: "[APP NAME]", V: r.scope}, {K: "[CLIENT]", V: r.client},
		{K: docx.DateToken, V: tr.Date(r.date)}}
	core := string(r.Tpl.Parts["docProps/core.xml"])
	title := ""
	if x := r.m.G("title"); x.Truthy() {
		title = x.Py()
	} else if m := titleR.FindStringSubmatch(core); m != nil {
		title = docx.ReplacePlain(docx.ReplacePlain(m[1], repl), tokens)
	}
	t := docx.Unesc(title)
	if t == "" {
		t = T("Rapport d'audit")
	}
	subject := T("Revue de configuration de sécurité de {scope}", "scope", r.scope)
	date := j.Head(r.date, 10) + "T00:00:00Z"
	props := docx.Props{Title: &t, Subject: &subject, Date: &date, Publish: j.Head(r.date, 10) + "T00:00:00"}
	if a := r.authors(); a != "" {
		props.Author = &a
	}
	var images []docx.KV
	for _, kv := range r.m.G("cover_images").Items() {
		v := ""
		if j.Truthy(kv.V) {
			v = j.Py(kv.V)
		}
		images = append(images, docx.KV{K: kv.K, V: v})
	}
	return r.d.Build(repl, props, r.coverFallback(), images, tokens)
}

// Write : écrit le rapport.
func (r *Report) Write(path string) error {
	parts, err := r.Build()
	if err != nil {
		return err
	}
	return docx.Write(path, parts, r.Tpl.Order)
}

// Warnings : points à vérifier avant diffusion : couverture, limite --max-vln, page de garde, traduction.
func (r *Report) Warnings() []string {
	var out []string
	if len(r.missing) > 0 {
		out = append(out, fmt.Sprintf("%d point(s) de contrôle non évalué(s) faute de droits ou de données (%.0f%% "+
			"des évaluations) : listés en annexe du rapport", len(r.missing), r.Unevaluated*100))
	}
	if r.Level == "Non déterminé" {
		out = append(out, "niveau global non déterminé : plus d'un quart des points de contrôle n'a pas pu être évalué")
	}
	var capped []string
	for _, v := range r.VLNs {
		if v.Capped {
			capped = append(capped, v.Ref)
		}
	}
	if len(capped) > 0 {
		out = append(out, fmt.Sprintf("--max-vln : %d thème(s) au-dessus du seuil relégué(s) en informatif, risque "+
			"conservé : %s", len(capped), strings.Join(capped, ", ")))
	}
	imgs := r.m.G("cover_images")
	var kept []string
	for _, i := range r.Tpl.CoverImages() {
		if !imgs.Has(i) || j.Eq(imgs.G(i).X, i) {
			kept = append(kept, i)
		}
	}
	if len(kept) > 0 {
		out = append(out, "page de garde : image(s) du modèle conservée(s), à vérifier (logo client ?) : "+
			strings.Join(kept, ", ")+" ; dans « cover_images » de mission.json : chemin d'une autre image, "+
			`"" pour la retirer ou "garder"`)
	}
	if labels := r.Tpl.Labels(); len(labels) > 0 {
		var names []string
		for _, x := range labels {
			if x != "" {
				names = append(names, x)
			}
		}
		s := "étiquette de sensibilité du modèle conservée"
		if len(names) > 0 {
			s += " (« " + strings.Join(names, " », « ") + " »)"
		}
		out = append(out, s+" : la changer dans Word (Accueil > Confidentialité) si elle ne correspond pas au client")
	}
	cov := r.m.G("cover")
	var same []string
	for _, t := range r.Tpl.CoverTexts() {
		if !cov.Has(t) || j.Eq(cov.G(t).X, t) {
			same = append(same, t)
		}
	}
	if len(same) > 0 {
		where := "(aucune clé « cover » dans la fiche de mission : gcpaudit report --init-mission <fiche> -t <modèle>)"
		if cov.Truthy() {
			where = "dans « cover »"
		}
		s := fmt.Sprintf("page de garde : %d texte(s) du modèle laissé(s) tel(s) quel(s) %s : ", len(same), where) +
			strings.Join(same[:min(6, len(same))], " | ")
		if len(same) > 6 {
			s += " | …"
		}
		out = append(out, s)
	}
	for i, o := range r.m.G("cvss_overrides").L() {
		hit := false
		for _, e := range r.Entries {
			for _, res := range e.Results {
				if vln.Str(res, "status") != "FAIL" {
					continue
				}
				// contrôle noté ligne par ligne : la surcharge s'applique à chaque ligne comptée
				parts := []*j.OMap{res}
				if ps := cvss.ScoredParts(vln.Str(res, "id"), res); ps != nil {
					parts = parts[:0]
					for _, p := range ps {
						parts = append(parts, p.Result)
					}
				}
				for _, x := range parts {
					if len(cvss.OverridesFor(j.Of([]any{o.X}), e.Ctx.P, vln.Str(res, "id"), x)) > 0 {
						hit = true
					}
				}
			}
		}
		if !hit {
			out = append(out, fmt.Sprintf("cvss_overrides n°%d (%s) : aucun constat concerné (contrôle conforme, "+
				"autre projet ou ressource non couverte par « resources ») ; surcharge sans effet", i+1, j.Py(o.G("check").X)))
		}
	}
	for _, k := range r.m.G("trusted_identities").Keys() {
		hit := false
		for _, e := range r.Entries {
			for _, res := range e.Results {
				cols, ok := cvss.TrustedChecks[vln.Str(res, "id")]
				if !ok || vln.Str(res, "status") != "FAIL" {
					continue
				}
				for _, row := range j.Of(res).G("evidence").L() {
					if !row.IsMap() {
						continue
					}
					for _, col := range cols {
						if cvss.TrustedMatch(k, row.G(col).X) {
							hit = true
						}
					}
				}
			}
		}
		if !hit {
			out = append(out, "trusted_identities : "+k+" ne correspond à aucune identité externe ni à aucun compte de "+
				"service d'un autre projet relevé ; déclaration sans effet")
		}
	}
	for _, k := range model.PendingProfiles(r.m.G("identity_profiles")) {
		out = append(out, "identity_profiles : "+k+" sans justification (« why ») : déclaration ignorée")
	}
	for _, k := range model.ValidProfiles(r.m.G("identity_profiles")).Keys() {
		matched := len(r.Entries) == 0
		for _, e := range r.Entries {
			if !j.Contains(e.Ctx.Unmatched(), k) {
				matched = true
			}
		}
		if !matched {
			out = append(out, "identity_profiles : "+k+" ne correspond à aucun compte de service des collectes ; "+
				"déclaration sans effet")
		}
	}
	for _, p := range r.m.G("security_requirements").Keys() {
		if _, ok := r.Envs[p]; p != "*" && !ok {
			out = append(out, "security_requirements : projet "+p+" absent des collectes ; exigences sans effet")
		}
	}
	seen := map[string]bool{}
	for _, e := range r.Entries { // ordre du dictionnaire Python des environnements : ordre des projets
		p := e.Ctx.P
		if seen[p] {
			continue
		}
		seen[p] = true
		if src := r.Envs[p].Source; strings.HasPrefix(src, "mission (valeur") {
			out = append(out, "environnement de "+p+" : "+src+" ; valeurs reconnues : prod, nonprod et leurs "+
				"synonymes (production, dev, test, recette, preprod, hors production...)")
		}
	}
	for _, e := range r.Entries {
		c := e.Ctx
		if cutShortOf(c) {
			out = append(out, c.P+" : collecte interrompue (Ctrl+C ou session expirée) : données partielles, "+
				"signalées dans les limites du rapport")
		}
		if pc := report.PartialCalls(c.Calls); len(pc) > 0 {
			s := fmt.Sprintf("%s : %d jeu(x) de données lu(s) en partie : ", c.P, len(pc)) +
				strings.Join(pc[:min(5, len(pc))], ", ")
			if len(pc) > 5 {
				s += " …"
			}
			out = append(out, s)
		}
	}
	if miss := r.tr.MissingSorted(); len(miss) > 0 {
		s := fmt.Sprintf("traduction (%s) : %d texte(s) laissé(s) en français : ", r.tr.Lang, len(miss)) +
			strings.Join(miss[:min(4, len(miss))], " | ")
		if len(miss) > 4 {
			s += " | …"
		}
		out = append(out, s)
	}
	return out
}

// Explain : calcul du classement de chaque thème (--explain).
func (r *Report) Explain() []string {
	var out []string
	for _, v := range r.VLNs {
		dec := "INFO"
		if v.Decision == "vln" {
			dec = "VLN "
		} else if v.Capped {
			dec = "CAP "
		}
		base := ""
		if v.Risk.Env {
			base = fmt.Sprintf(", CVSS de base %.1f", v.Risk.BaseScore)
		}
		out = append(out, fmt.Sprintf("%s %s %-8s score %5.1f (risque %.1f%s) %s", v.Ref, dec, v.Theme.ID, v.Score, v.Base,
			base, v.Title))
		for _, f := range v.Factors {
			out = append(out, fmt.Sprintf("        %+.2f %s", f.Delta, f.Name))
		}
		var cs []string
		for _, g := range v.Checks {
			id := vln.Str(g[0].R, "id")
			if len(g) > 1 {
				cs = append(cs, fmt.Sprintf("%s×%d", id, len(g)))
			} else {
				cs = append(cs, id)
			}
		}
		out = append(out, "        contrôles : "+strings.Join(cs, ", "))
	}
	return out
}

// Retained : nombre de VLN retenues.
func (r *Report) Retained() int {
	ret, _ := r.retained()
	return len(ret)
}

// InitMission : fiche de mission à compléter (avec un modèle : textes et images de sa page de garde ; proposals :
// fonctions des comptes de service à confirmer, identity_profiles).
func InitMission(path, template string, proposals *j.OMap) (*j.OMap, error) {
	m := MissionSkeleton()
	if proposals != nil && proposals.Len() > 0 {
		m.Set("identity_profiles", proposals)
	}
	if template != "" {
		tpl, err := docx.NewTemplate(template)
		if err != nil {
			return nil, err
		}
		cover, imgs := j.NewMap(), j.NewMap()
		for _, t := range tpl.CoverTexts() {
			cover.Set(t, t)
		}
		for _, i := range tpl.CoverImages() {
			imgs.Set(i, i)
		}
		m.Set("cover", cover)
		m.Set("cover_images", imgs)
	}
	if err := report.WriteText(path, append(report.PyJSON(m, 2), '\n')); err != nil {
		return nil, err
	}
	return m, nil
}
