// Package vln : sélection contextuelle des vulnérabilités (VLN) du rapport Word (portage de gcpaudit/vln.py).
//
//  1. Les contrôles non conformes sont regroupés par thème (cause racine, voir le paquet themes).
//  2. Chaque thème reçoit un risque : le CVSS le plus élevé de ses contrôles, environnemental lorsque le contexte en
//     définit un (projet hors production, joignabilité, privilèges déjà détenus, fiche de mission), de base sinon,
//     à défaut la sévérité de l'outil. Le score de classement part de ce risque, corrigé par le contexte collecté
//     (exposition Internet, chaînage, environnement, données hébergées et ampleur ; un périmètre VPC Service
//     Controls atténue les thèmes de données) ; il sert seulement à l'ordre, à la sélection et à la priorité.
//  3. Les thèmes au-dessus du seuil deviennent des VLN ; les autres sont des VLN informatives. Une limite maxVLN
//     (0 = aucune) relègue les suivants en informatif, mais leur risque reste affiché (Capped).
package vln

import (
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"

	"gcpaudit/internal/cvss"
	"gcpaudit/internal/i18n"
	"gcpaudit/internal/j"
	"gcpaudit/internal/model"
	"gcpaudit/internal/themes"
)

var SevBase = map[string]float64{"critical": 9.0, "high": 7.0, "medium": 5.0, "low": 3.0, "info": 1.0}

const (
	DefaultThreshold = 5.0
	DefaultMaxVLN    = 0 // aucune limite : un thème au-dessus du seuil est toujours retenu
	UnevaluatedMax   = 0.25
)

// ResKeys : colonnes de preuve qui nomment une ressource ou une identité.
var ResKeys = []string{"instance", "bucket", "cluster", "service", "fonction", "dataset", "dépôt", "image",
	"compte de service", "principal", "membre", "SA cible", "MIG", "backend", "abonnement", "table", "disque",
	"topic", "secret"}

var noIP = map[string]bool{"": true, "non": true, "—": true, "-": true, "?": true, "None": true}

type dataStore struct{ key, one, many string }

var dataStores = []dataStore{{"sql.instances", "instance Cloud SQL", "instances Cloud SQL"},
	{"storage.buckets", "bucket", "buckets"}, {"bigquery.datasets", "dataset BigQuery", "datasets BigQuery"},
	{"secretmanager.secrets", "secret", "secrets"}}

// Entry : un projet analysé.
type Entry struct {
	Ctx      *model.Ctx
	Results  []*j.OMap
	Coverage []*j.OMap
}

// Item : (projet, résultat).
type Item struct {
	P string
	R *j.OMap
}

type Factor struct {
	Name  string
	Delta float64
	Text  string
}

// Risk : risque affiché (CVSS de la version choisie, environnemental s'il existe, sinon sévérité de l'outil), avec
// le score de base et les facteurs de contexte d'un score environnemental.
type Risk struct {
	Rating     string
	Score      float64
	HasScore   bool
	Vector     string
	Source     string
	Env        bool
	BaseScore  float64
	BaseVector string
	Factors    []string
}

type Env struct{ Env, Source string }

type VLN struct {
	Theme    *themes.Theme
	Title    string
	RecTitle string
	Checks   [][]Item // un groupe par contrôle
	Failed   []string
	Hot      j.Set
	Capped   bool
	Projects []string
	NItems   int // éléments concernés (lignes de preuve, au moins une par constat)
	Rep      *j.OMap
	Risk     Risk
	Base     float64
	Factors  []Factor
	Score    float64
	Forced   string
	Effort   []int
	Priority string
	OnlyInfo bool
	Decision string
	Ref      string
	RecRef   string
}

// ------------------------------------------------------------------ accès aux résultats

func Str(r *j.OMap, k string) string {
	x, _ := r.Get(k)
	return j.Of(x).Str()
}

// Rows : lignes de preuve d'un résultat.
func Rows(r *j.OMap) []*j.OMap { return RowsOf(r, "evidence") }

// RowsOf : lignes (objets) de la liste r[key] (« evidence » : preuves ; « details » : lignes de détail).
func RowsOf(r *j.OMap, key string) []*j.OMap {
	x, _ := r.Get(key)
	var out []*j.OMap
	for _, e := range j.Of(x).L() {
		if m := e.Map(); m != nil {
			out = append(out, m)
		}
	}
	return out
}

func rowGet(row *j.OMap, k string) any {
	x, _ := row.Get(k)
	return x
}

// Norm : identifiant normalisé (préfixes serviceAccount:, user:... retirés, minuscules).
func Norm(v any) string {
	s := ""
	if j.Truthy(v) {
		s = j.PyStrip(j.Py(v))
	}
	if i := strings.Index(s, ":"); i >= 0 {
		switch s[:i] {
		case "serviceAccount", "user", "group", "principal", "principalSet", "domain":
			s = s[i+1:]
		}
	}
	return j.PyLower(s)
}

// ResNames : ressources nommées par une ligne de preuve.
func ResNames(row *j.OMap) []string {
	var out []string
	for _, k := range ResKeys {
		if x, ok := row.Get(k); ok {
			if n := Norm(x); n != "" {
				out = append(out, n)
			}
		}
	}
	return out
}

func stripped(row *j.OMap, k string) string {
	v := rowGet(row, k)
	if !j.Truthy(v) {
		return ""
	}
	return j.PyStrip(j.Py(v))
}

// ------------------------------------------------------------------ environnement

// ClassifyEnv : "prod", "nonprod" ou "" (voir cvss.ClassifyEnv).
func ClassifyEnv(value string) string { return cvss.ClassifyEnv(value) }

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

// ProjectEnv : (prod | nonprod | unknown, source) : mission.json, puis labels du projet, puis ID et nom du projet.
func ProjectEnv(c *model.Ctx, mission j.V) Env {
	if forced := mission.G("environments").G(c.P); forced.Truthy() {
		if e := EnvValue(forced); e != "" {
			return Env{e, "mission"}
		}
		return Env{"unknown", "mission (valeur « " + forced.Py() + " » non reconnue)"}
	}
	e, src := cvss.DetectEnv(c.P, c.MetaV.G("project_name").Or("").Str(), c.Opt("crm.project").G("labels"))
	return Env{e, src}
}

// Contextualize : recalcule le score environnemental de chaque non-conformité scorée selon la fiche de mission :
// environnement forcé (« environments »), exigences de sécurité (« security_requirements », par projet ou « * ») et
// surcharges justifiées (« cvss_overrides »). Sans ces clés, le résultat est celui de l'analyse.
func Contextualize(entries []Entry, mission j.V) {
	ov := mission.G("cvss_overrides")
	for _, e := range entries {
		env := ProjectEnv(e.Ctx, mission)
		req, err := cvss.MissionRequirements(mission, e.Ctx.P)
		if err != nil {
			panic("ValueError: " + err.Error())
		}
		if req == nil {
			src := env.Source
			if src == "mission" {
				src = "fiche de mission"
			}
			req = cvss.Requirements(env.Env, src)
		}
		for _, r := range e.Results {
			if Str(r, "status") != "FAIL" || !j.Of(r).G("cvss").G("applicable").Truthy() {
				continue
			}
			id, p := Str(r, "id"), e.Ctx.P
			// surcharges et identités de confiance : par ligne, pour un contrôle noté ligne par ligne
			r.Set("cvss", cvss.Assess(id, r, req, func(x *j.OMap) []cvss.Override {
				return append(cvss.OverridesFor(ov, p, id, x), cvss.TrustedFor(mission, id, x)...)
			}))
		}
	}
}

// ------------------------------------------------------------------ signaux de contexte

type store struct {
	n         int
	one, many string
}

type signals struct {
	exposed, chain map[string]j.Set
	lateral        []*j.OMap
	stores         []store
	vpcsc          bool
}

func add(d map[string]j.Set, name, src string) {
	if name == "" {
		return
	}
	if d[name] == nil {
		d[name] = j.Set{}
	}
	d[name].Add(src)
}

// projectSignals : ressources exposées et ressources liées à un chemin de privilèges d'un projet.
func projectSignals(e Entry, edges []*j.OMap) signals {
	c := e.Ctx
	res := map[string]*j.OMap{}
	for _, r := range e.Results {
		res[Str(r, "id")] = r
	}
	s := signals{exposed: map[string]j.Set{}, chain: map[string]j.Set{}}
	net := res["NET-011"]
	if net != nil {
		for _, row := range Rows(net) {
			if !noIP[stripped(row, "ports ouverts depuis Internet")] {
				add(s.exposed, Norm(rowGet(row, "instance")), "NET-011")
			}
		}
	}
	for _, r := range e.Results {
		if Str(r, "status") != "FAIL" {
			continue
		}
		id := Str(r, "id")
		t := themes.ByID[themes.Of[id]]
		for _, row := range Rows(r) {
			if t.Exposure {
				for _, n := range ResNames(row) {
					if !strings.HasSuffix(n, ".gserviceaccount.com") {
						add(s.exposed, n, id)
					}
				}
			}
			if net == nil && !noIP[stripped(row, "IP publique")] {
				add(s.exposed, Norm(rowGet(row, "instance")), id)
			}
		}
	}
	for _, ck := range []struct {
		id   string
		keys []string
	}{{"PE-003", []string{"instance", "compte de service"}}, {"PE-001", []string{"principal"}},
		{"PE-002", []string{"SA cible", "principal"}}, {"PE-005", []string{"compte de service", "principal"}},
		{"PE-006", []string{"compte"}}, {"PE-007", []string{"compte"}}, {"IAM-006", []string{"compte de service"}},
		{"IAM-009", []string{"compte de service"}}} {
		r := res[ck.id]
		if r != nil && Str(r, "status") == "FAIL" {
			for _, row := range Rows(r) {
				for _, k := range ck.keys {
					add(s.chain, Norm(rowGet(row, k)), ck.id)
				}
			}
		}
	}
	for _, ed := range edges {
		if Str(ed, "projet source") == c.P && Str(ed, "niveau") != "limité" {
			s.lateral = append(s.lateral, ed)
		}
	}
	for _, d := range dataStores {
		if n := c.Opt(d.key).Len(); n > 0 {
			s.stores = append(s.stores, store{n, d.one, d.many})
		}
	}
	if g := res["GOV-010"]; g != nil {
		s.vpcsc = Str(g, "status") == "PASS"
	}
	return s
}

// ------------------------------------------------------------------ risque

// CVSSVersions : versions CVSS du rapport Word ; 3.0 reprend les métriques et les équations de base de 3.1 (seuls
// le libellé et le préfixe du vecteur changent ; le score environnemental suit l'équation propre à 3.0).
var CVSSVersions = []string{"3.0", "3.1", "4.0"}

// DefaultCVSS : version par défaut du classement et du risque affiché.
const DefaultCVSS = "3.1"

// CVSSLabel : nom du score dans le rapport ; CVSS-B / CVSS-BE : nomenclature FIRST d'un score 4.0 de base seul, ou
// avec métriques environnementales.
func CVSSLabel(version string, env ...bool) string {
	if version == "4.0" {
		if len(env) > 0 && env[0] {
			return "CVSS 4.0 (CVSS-BE)"
		}
		return "CVSS 4.0 (CVSS-B)"
	}
	return "CVSS " + version
}

type scored struct {
	score          float64
	rating, vector string
}

// cvssOf : score CVSS du constat dans la version demandée : environnemental s'il existe (risque affiché), de base
// sinon ou si base ; ok faux s'il n'est pas scoré. En 3.0, le score environnemental est recalculé avec l'équation
// de la version 3.0.
func cvssOf(r *j.OMap, version string, base bool) (scored, bool) {
	x, _ := r.Get("cvss")
	c := j.Of(x)
	if !c.G("applicable").Truthy() {
		return scored{}, false
	}
	key := "v3.1"
	if version == "4.0" {
		key = "v4.0"
	}
	src := c
	env := j.V{}
	if !base {
		env = c.G("env")
	}
	if env.Truthy() {
		src = env
	}
	v := src.G(key)
	if !v.Truthy() {
		return scored{}, false
	}
	out := scored{v.G("score").Float(), v.G("rating").Str(), v.G("vector").Str()}
	if version == "3.0" && strings.HasPrefix(out.vector, "CVSS:3.1/") {
		out.vector = "CVSS:3.0/" + strings.TrimPrefix(out.vector, "CVSS:3.1/")
		if env.Truthy() {
			out.score = cvss.Score30Env(cvss.Parse(out.vector))
			out.rating = cvss.Rating(out.score)
		}
	}
	return out, true
}

// CritCol, NotCounted : colonne de criticité des lignes d'un contrôle noté ligne par ligne (tableaux du rapport Word,
// classeur annexe) et valeur d'une ligne non comptée.
const (
	CritCol    = "criticité"
	NotCounted = "non comptée"
)

// RowScore : score affiché d'une ligne (élément de cvss["rows"]) dans la version demandée ; ok faux pour une ligne
// non comptée. En 3.0, un score environnemental est recalculé avec les équations de la version 3.0.
func RowScore(x j.V, version string) (float64, bool) {
	if x.Nil() {
		return 0, false
	}
	key := "v3.1"
	if version == "4.0" {
		key = "v4.0"
	}
	v := x.G(key)
	if version == "3.0" {
		m := cvss.Parse("CVSS:3.0/" + strings.TrimPrefix(v.G("vector").Str(), "CVSS:3.1/"))
		if cvss.HasEnv(m, "3.1") {
			return cvss.Score30Env(m), true
		}
	}
	return v.G("score").Float(), true
}

// CritOf : valeur de tri d'une criticité de ligne (« 7.5 (Élevée) ») : son score ; -1 pour une ligne non comptée ou
// un contrôle noté globalement (pas de criticité).
func CritOf(label string) float64 {
	if label == "" || label == NotCounted {
		return -1
	}
	f, _ := strconv.ParseFloat(strings.SplitN(label, " ", 2)[0], 64)
	return f
}

// WithCriticality : résultat dont chaque ligne de preuve porte sa criticité en première colonne (« 7.5 (Élevée) »,
// « non comptée »), lignes de la plus grave à la moins grave, non comptées en dernier : contrôle noté ligne par ligne
// (cvss["rows"]) ; sinon le résultat tel quel.
func WithCriticality(r *j.OMap, version string) *j.OMap {
	rows := j.Of(r).G("cvss").G("rows").L()
	if len(rows) == 0 {
		return r
	}
	type item struct {
		s   float64
		has bool
		row any
	}
	var out []item
	for i, row := range j.Of(r).G("evidence").L() {
		if i >= len(rows) {
			break
		}
		if !row.IsMap() {
			out = append(out, item{0, false, row.X})
			continue
		}
		s, ok := RowScore(rows[i], version)
		label := NotCounted
		if ok {
			label = fmt.Sprintf("%.1f (%s)", s, cvss.RatingLabel[cvss.Rating(s)])
		}
		out = append(out, item{s, ok, j.M(CritCol, label).Update(row.Map())})
	}
	sort.SliceStable(out, func(a, b int) bool {
		if out[a].has != out[b].has {
			return out[a].has
		}
		return out[a].s > out[b].s
	})
	ev := make([]any, len(out))
	for i, x := range out {
		ev[i] = x.row
	}
	c := r.Copy()
	c.Set("evidence", ev)
	return c
}

// BaseOf : risque d'un constat (score affiché) : CVSS environnemental ou de base, sinon sévérité de l'outil.
func BaseOf(r *j.OMap, version string) float64 {
	if v, ok := cvssOf(r, version, false); ok {
		return v.score
	}
	return SevBase[Str(r, "severity")]
}

// DisplayRisk : risque affiché : CVSS de la version choisie (environnemental s'il existe, avec le score de base et
// les facteurs de contexte), sinon sévérité de l'outil.
func DisplayRisk(r *j.OMap, version string) Risk {
	if v, ok := cvssOf(r, version, false); ok {
		b, _ := cvssOf(r, version, true)
		x, _ := r.Get("cvss")
		env := j.Of(x).G("env")
		var factors []string
		for _, f := range env.G("factors").L() {
			factors = append(factors, f.Str())
		}
		return Risk{Rating: v.rating, Score: v.score, HasScore: true, Vector: v.vector, Source: "cvss",
			Env: env.Truthy(), BaseScore: b.score, BaseVector: b.vector, Factors: factors}
	}
	return Risk{Rating: Str(r, "severity"), Source: "severity"}
}

func Plural(n int, one, many string) string {
	if n <= 1 {
		return fmt.Sprintf("%d %s", n, one)
	}
	return fmt.Sprintf("%d %s", n, many)
}

func short(names j.Set) string {
	s := names.Sorted()
	if len(s) > 4 {
		return strings.Join(s[:4], ", ") + fmt.Sprintf(" (+%d)", len(s)-4)
	}
	return strings.Join(s, ", ")
}

func shortList(names []string) string {
	return short(j.SetOf(names...))
}

// ------------------------------------------------------------------ sélection

// Build : VLN ordonnées (retenues d'abord, puis informatives) et environnement de chaque projet. tr : langue des
// titres et des phrases de contexte (nil : français).
func Build(entries []Entry, mission j.V, edges []*j.OMap, threshold float64, maxVLN int, tr *i18n.Tr,
	cvss string) ([]*VLN, map[string]Env) {
	if tr == nil {
		tr = i18n.FR()
	}
	if cvss == "" {
		cvss = DefaultCVSS
	}
	Contextualize(entries, mission) // score environnemental selon la fiche de mission (risque affiché)
	excl := j.SetOf(mission.G("exclude_checks").Strs()...)
	over := mission.G("themes")
	envs := map[string]Env{}
	sig := map[string]signals{}
	for _, e := range entries {
		envs[e.Ctx.P] = ProjectEnv(e.Ctx, mission)
	}
	for _, e := range entries {
		sig[e.Ctx.P] = projectSignals(e, edges)
	}
	var vlns []*VLN
	for _, t := range themes.Themes {
		var items []Item
		for _, e := range entries {
			for _, r := range e.Results {
				id := Str(r, "id")
				if Str(r, "status") == "FAIL" && themes.Of[id] == t.ID && !excl.Has(id) {
					items = append(items, Item{e.Ctx.P, r})
				}
			}
		}
		if len(items) == 0 {
			continue
		}
		o := over.G(t.ID)
		if o.G("decision").Str() == "exclude" {
			continue
		}
		var order []string
		byCheck := map[string][]Item{}
		for _, it := range items {
			id := Str(it.R, "id")
			if _, ok := byCheck[id]; !ok {
				order = append(order, id)
			}
			byCheck[id] = append(byCheck[id], it)
		}
		checks := make([][]Item, 0, len(order))
		for _, id := range order {
			checks = append(checks, byCheck[id])
		}
		key := func(g []Item) (float64, int, string) {
			mb, ms := math.Inf(-1), 99
			for _, it := range g {
				mb = math.Max(mb, BaseOf(it.R, cvss))
				if so := model.SevOrder[Str(it.R, "severity")]; so < ms {
					ms = so
				}
			}
			return -mb, ms, Str(g[0].R, "id")
		}
		sort.SliceStable(checks, func(a, b int) bool {
			a1, a2, a3 := key(checks[a])
			b1, b2, b3 := key(checks[b])
			if a1 != b1 {
				return a1 < b1
			}
			if a2 != b2 {
				return a2 < b2
			}
			return a3 < b3
		})
		rep := items[0].R
		for _, it := range items[1:] { // max() Python : le premier des maximums
			b, rb := BaseOf(it.R, cvss), BaseOf(rep, cvss)
			if b > rb || (b == rb && -model.SevOrder[Str(it.R, "severity")] > -model.SevOrder[Str(rep, "severity")]) {
				rep = it.R
			}
		}
		base := BaseOf(rep, cvss)
		pset := j.Set{}
		for _, it := range items {
			pset.Add(it.P)
		}
		projects := pset.Sorted()
		var factors []Factor
		failed := make([]string, len(checks))
		for i, g := range checks {
			failed[i] = Str(g[0].R, "id")
		}
		own := j.SetOf(t.Checks()...)
		hits := func(kind string) j.Set {
			out := j.Set{}
			for _, it := range items {
				d := sig[it.P].exposed
				if kind == "chain" {
					d = sig[it.P].chain
				}
				for _, row := range Rows(it.R) {
					names := ResNames(row)
					if inst := rowGet(row, "instance"); j.Truthy(inst) {
						names = append(names, Norm(inst))
					}
					for _, n := range names {
						if srcs, ok := d[n]; ok && len(srcs.Minus(own)) > 0 {
							out.Add(n)
						}
					}
				}
			}
			return out
		}
		if t.Amplifies("exposure") {
			if ex := hits("exposure"); len(ex) > 0 {
				factors = append(factors, Factor{"exposition", 1.0, tr.T("Certaines ressources concernées sont "+
					"**joignables depuis Internet** ({names}).", "names", short(ex))})
			}
		}
		if t.Amplifies("chain") {
			if ch := hits("chain"); len(ch) > 0 {
				factors = append(factors, Factor{"chaînage", 1.0, tr.T("Certaines ressources concernées sont liées à un "+
					"**compte de service privilégié ou à un chemin d'élévation de privilèges** ({names}).", "names", short(ch))})
			}
		}
		names := j.Set{}
		for _, it := range items {
			for _, row := range Rows(it.R) {
				names.Add(ResNames(row)...)
			}
		}
		var lat []*j.OMap
		for _, p := range projects {
			for _, ed := range sig[p].lateral {
				x, _ := ed.Get("compte de service")
				if names.Has(Norm(x)) {
					lat = append(lat, ed)
				}
			}
		}
		if len(lat) > 0 {
			var txt []string
			for i, ed := range lat {
				if i == 3 {
					break
				}
				txt = append(txt, tr.T("{sa}, du projet {src}, dispose de droits de niveau « {level} » dans {dst}",
					"sa", pyGet(ed, "compte de service"), "src", pyGet(ed, "projet source"),
					"level", tr.T(pyGet(ed, "niveau")), "dst", pyGet(ed, "projet cible")))
			}
			delta := 1.0
			for _, f := range factors {
				if f.Name == "chaînage" {
					delta = 0.5
				}
			}
			factors = append(factors, Factor{"latéral", delta, tr.T("Un **mouvement latéral vers un autre projet "+
				"audité** serait possible ({txt}).", "txt", strings.Join(txt, tr.T(" ; ")))})
		}
		var prod []string
		allNon := len(projects) > 0
		for _, p := range projects {
			switch envs[p].Env {
			case "prod":
				prod = append(prod, p)
				allNon = false
			case "nonprod":
			default:
				allNon = false
			}
		}
		if len(prod) > 0 {
			factors = append(factors, Factor{"environnement", 0.5, tr.T("Les projets concernés comprennent des "+
				"**environnements de production** ({names}).", "names", shortList(prod))})
		} else if allNon {
			if DisplayRisk(rep, cvss).Source == "cvss" {
				factors = append(factors, Factor{"environnement", 0.0, tr.T("Les projets concernés sont **hors "+
					"production** ({names}) : le score CVSS environnemental en tient compte.", "names", shortList(projects))})
			} else {
				factors = append(factors, Factor{"environnement", -1.0, tr.T("Les projets concernés sont **hors "+
					"production** ({names}), ce qui limite l'impact.", "names", shortList(projects))})
			}
		}
		if t.Data {
			type tot struct {
				one, many string
				n         int
			}
			var tots []*tot
			for _, p := range projects {
				for _, s := range sig[p].stores {
					var f *tot
					for _, x := range tots {
						if x.one == s.one && x.many == s.many {
							f = x
						}
					}
					if f == nil {
						f = &tot{one: s.one, many: s.many}
						tots = append(tots, f)
					}
					f.n += s.n
				}
			}
			if len(tots) > 0 {
				var parts []string
				for _, x := range tots {
					parts = append(parts, tr.Plural(x.n, x.one, x.many))
				}
				factors = append(factors, Factor{"données", 0.5, tr.T("Les projets concernés **hébergent des "+
					"données** ({stores}).", "stores", strings.Join(parts, ", "))})
			}
			all := len(projects) > 0
			for _, p := range projects {
				all = all && sig[p].vpcsc
			}
			if all {
				factors = append(factors, Factor{"VPC-SC", -0.5, tr.T("Les projets concernés sont inclus dans un " +
					"**périmètre VPC Service Controls**, qui limite l'exfiltration de données.")})
			}
		}
		nRes := 0
		for _, it := range items {
			if n := len(Rows(it.R)); n > 1 {
				nRes += n
			} else {
				nRes++
			}
		}
		extra := 0.0
		if len(projects) > 1 {
			extra = 0.25
		}
		breadth := j.PyRound(math.Min(0.75, 0.15*math.Log2(float64(1+nRes)))+extra, 2)
		factors = append(factors, Factor{"ampleur", breadth, tr.T("Le constat porte sur **{items}** dans {projects}.",
			"items", tr.Plural(nRes, "élément", "éléments"), "projects", tr.Plural(len(projects), "projet", "projets"))})
		hot := j.Set{}
		for _, it := range items {
			for _, row := range Rows(it.R) {
				for _, n := range ResNames(row) {
					if _, ok := sig[it.P].exposed[n]; ok {
						hot.Add(n)
					} else if _, ok := sig[it.P].chain[n]; ok {
						hot.Add(n)
					}
				}
			}
		}
		sum := 0.0
		for _, f := range factors {
			sum += f.Delta
		}
		score := j.PyRound(math.Max(0.0, base+sum), 1) // classement seulement : pas de plafond
		title := tr.ThemeTitle(t, failed)
		if x := o.G("title"); x.Truthy() {
			title = x.Py()
		}
		recTitle := tr.Theme(t).Rec
		if x := o.G("rec"); x.Truthy() {
			recTitle = x.Py()
		}
		effort := append([]int{}, t.Effort...)
		if x := o.G("effort"); x.Truthy() {
			effort = nil
			for _, e := range x.L() {
				effort = append(effort, pyIntOf(e))
			}
		}
		onlyInfo := true
		for _, it := range items {
			onlyInfo = onlyInfo && Str(it.R, "severity") == "info"
		}
		prio := ""
		if x := o.G("priority"); x.Truthy() {
			prio = x.Py()
		}
		vlns = append(vlns, &VLN{Theme: t, Title: title, RecTitle: recTitle, Checks: checks, Failed: failed, Hot: hot,
			Projects: projects, NItems: nRes, Rep: rep, Risk: DisplayRisk(rep, cvss), Base: base, Factors: factors,
			Score: score, Forced: o.G("decision").Str(), Effort: effort, Priority: prio, OnlyInfo: onlyInfo})
	}
	pos := map[string]int{}
	for i, t := range themes.Themes {
		pos[t.ID] = i
	}
	sort.SliceStable(vlns, func(a, b int) bool {
		x, y := vlns[a], vlns[b]
		if x.Score != y.Score {
			return x.Score > y.Score
		}
		if x.Base != y.Base {
			return x.Base > y.Base
		}
		return pos[x.Theme.ID] < pos[y.Theme.ID]
	})
	n := 0
	for _, v := range vlns {
		switch {
		case v.Forced == "vln" || v.Forced == "info":
			v.Decision = v.Forced
		case v.Score >= threshold && !v.OnlyInfo:
			v.Decision = "info"
			if maxVLN == 0 || n < maxVLN {
				v.Decision = "vln"
			}
			v.Capped = v.Decision == "info"
		default:
			v.Decision = "info"
		}
		if v.Decision == "vln" {
			n++
		}
	}
	sort.SliceStable(vlns, func(a, b int) bool {
		x, y := vlns[a], vlns[b]
		if (x.Decision != "vln") != (y.Decision != "vln") {
			return x.Decision == "vln"
		}
		if x.Score != y.Score {
			return x.Score > y.Score
		}
		if x.Base != y.Base {
			return x.Base > y.Base
		}
		return pos[x.Theme.ID] < pos[y.Theme.ID]
	})
	rec := 0
	for i, v := range vlns {
		v.Ref = fmt.Sprintf("VLN%02d", i+1)
		if v.Decision == "vln" {
			rec++
			v.RecRef = fmt.Sprintf("REC%02d", rec)
			if v.Priority == "" {
				switch {
				case v.Score >= 8:
					v.Priority = "+++"
				case v.Score >= 6.5:
					v.Priority = "++"
				default:
					v.Priority = "+"
				}
			}
		}
	}
	return vlns, envs
}

func pyGet(m *j.OMap, k string) string {
	x, _ := m.Get(k)
	return j.Py(x)
}

// pyIntOf : int(x) Python sur une valeur JSON (nombre tronqué, chaîne numérique) ; 0 sinon.
func pyIntOf(v j.V) int {
	if v.IsStr() {
		if b := j.PyInt(v.Str()); b != nil {
			return int(b.Int64())
		}
		return 0
	}
	if v.IsNum() {
		return int(v.Float())
	}
	return v.Int()
}

// amplifiers : facteurs de contexte qui aggravent une vulnérabilité élevée jusqu'au niveau global « Insuffisant ».
var amplifiers = map[string]bool{"exposition": true, "chaînage": true, "latéral": true}

// Amplifier : facteur de contexte qui aggrave une vulnérabilité (exposition, chaînage, mouvement latéral).
func Amplifier(name string) bool { return amplifiers[name] }

// RiskScore : risque affiché d'une VLN, en nombre : score CVSS, sinon valeur de la sévérité de l'outil.
func RiskScore(v *VLN) float64 {
	if v.Risk.HasScore {
		return v.Risk.Score
	}
	return SevBase[v.Risk.Rating]
}

// NonprodOnly : tous les projets concernés par la VLN sont hors production.
func NonprodOnly(v *VLN, envs map[string]Env) bool {
	if len(v.Projects) == 0 {
		return false
	}
	for _, p := range v.Projects {
		if envs[p].Env != "nonprod" {
			return false
		}
	}
	return true
}

// Aggravated : la VLN est aggravée par l'exposition, le chaînage ou un mouvement latéral.
func Aggravated(v *VLN) bool {
	for _, f := range v.Factors {
		if amplifiers[f.Name] {
			return true
		}
	}
	return false
}

// LevelBasis : (règle, VLN déterminantes) du niveau global d'après le risque affiché des VLN retenues, pondéré par
// le contexte (voir level_basis dans gcpaudit/vln.py).
func LevelBasis(vlns []*VLN, envs map[string]Env) (string, []*VLN) {
	var kept, crit, hctx, high, mctx []*VLN
	for _, v := range vlns {
		if v.Decision == "vln" {
			kept = append(kept, v)
		}
	}
	for _, v := range kept {
		if RiskScore(v) >= 9.0 {
			crit = append(crit, v)
		}
	}
	if len(crit) > 0 {
		return "critical", crit
	}
	for _, v := range kept {
		if RiskScore(v) >= 7.0 && Aggravated(v) && !NonprodOnly(v, envs) {
			hctx = append(hctx, v)
		}
	}
	if len(hctx) > 0 {
		return "high_context", hctx
	}
	for _, v := range kept {
		if RiskScore(v) >= 7.0 {
			high = append(high, v)
		}
	}
	if len(high) > 0 {
		return "high", high
	}
	for _, v := range kept {
		if RiskScore(v) >= 4.0 && Aggravated(v) {
			mctx = append(mctx, v)
		}
	}
	if len(mctx) >= 3 {
		return "medium_context", mctx
	}
	if len(kept) > 0 {
		return "medium", kept
	}
	return "none", nil
}

var levelOf = map[string]string{"critical": "Insuffisant", "high_context": "Insuffisant", "high": "Faible",
	"medium_context": "Faible", "medium": "Correct", "none": "Satisfaisant"}

// GlobalLevel : Satisfaisant / Correct / Faible / Insuffisant d'après le risque affiché des VLN retenues, pondéré
// par le contexte (LevelBasis). unevaluated : part des évaluations (projet × contrôle) manquantes ; un constat
// négatif reste établi quelle que soit la couverture, un niveau favorable exige une couverture suffisante, sinon
// « Non déterminé ».
func GlobalLevel(vlns []*VLN, mission j.V, unevaluated float64, envs map[string]Env) string {
	if f := mission.G("global_level"); f.Truthy() {
		return f.Py()
	}
	rule, _ := LevelBasis(vlns, envs)
	level := levelOf[rule]
	if (level == "Correct" || level == "Satisfaisant") && unevaluated > UnevaluatedMax {
		return "Non déterminé"
	}
	return level
}
