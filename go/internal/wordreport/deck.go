package wordreport

// Support de restitution intermédiaire (report --pptx, gcpaudit/report_deck.py) : une idée par diapositive, titre
// qui la porte, sur les dispositions du modèle PowerPoint (couverture, agenda, intercalaires numérotés, contexte,
// « titre seul » avec fil d'Ariane, contacts, page de fin).
//
// Contexte et avancement (périmètre, objectifs ; démarche par phase et chiffres clés), premiers constats (niveau de
// sécurité global provisoire, points forts et axes d'amélioration ; répartition des vulnérabilités par niveau de
// risque et par environnement, puis leur liste ; une diapositive par vulnérabilité principale : constat, risque,
// recommandation), plan d'action (matrice gain × coût, mesures à engager en premier), prochaines étapes (étapes
// jusqu'au rapport final, points à confirmer), contacts, puis en annexe les preuves de chaque vulnérabilité retenue (les
// lignes des tableaux du rapport Word). Les couleurs sont celles du thème du modèle (bg2 : couleur principale,
// accent3 : foncée, accent1 : vive, accent6 : gris clair), sauf celles des niveaux de risque.

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"

	"gcpaudit/internal/docx"
	"gcpaudit/internal/i18n"
	"gcpaudit/internal/j"
	"gcpaudit/internal/model"
	"gcpaudit/internal/plain"
	"gcpaudit/internal/pptx"
	"gcpaudit/internal/vln"
)

const (
	in        = pptx.EMU
	dGap      = in * 3 / 10 // entre deux blocs
	dBrand    = "bg2"
	dDark     = "accent3"
	dVivid    = "accent1"
	dGrey     = "accent6"
	dTint     = "bg2:20:80"
	dInk      = "tx1"
	dWhite    = "bg1"
	dMuted    = "595959"
	dRule     = "C0C0C0"
	headFont  = "+mj-lt"
	szTitle   = 2000
	szHead    = 1600
	szText    = 1400
	szSmall   = 1200
	szNote    = 1000
	szCell    = 1000
	listed    = 5 // éléments cités par rubrique du périmètre et des points à confirmer
	cellLines = 4 // lignes d'une cellule de preuve ; au-delà, leur nombre
	round     = `<a:gd name="adj" fmla="val 8000"/>`
)

// riskColor : niveaux de risque, comme l'échelle de criticité des supports de restitution (critique, majeur,
// important, mineur).
var riskColor = map[string]string{"critical": "FF2A49", "high": "FFCA4A", "medium": "FFFF61", "low": "accent1",
	"info": "D9D9D9", "none": "D9D9D9"}

var deckPrio = map[string]string{"+++": "FF2A49", "++": "FFC000", "+": dBrand}

// prioOrder : ordre des priorités au tableau des mesures (les plus prioritaires d'abord).
var prioOrder = map[string]int{"+++": 0, "++": 1, "+": 2}

var deckLevels = []string{"critical", "high", "medium", "low"}

// DeckRoles : dispositions du support nommées par la fiche de mission (deck_layouts).
var DeckRoles = []string{"cover", "agenda", "divider", "context", "content", "contacts", "end"}

var (
	zeroIns = [4]int{0, 0, 0, 0}
	boxIns  = [4]int{in / 10, in / 20, in / 10, in / 20}
	pad     = pptx.CellMar[0] * 2 // marges horizontales d'une cellule
)

func effortSum(v *vln.VLN) int {
	n := 0
	for _, x := range v.Effort {
		n += x
	}
	return n
}

// effortWord : effort d'une mesure (complexité + charge + coût, de 3 à 9) : limité, modéré ou important.
func effortWord(v *vln.VLN) string {
	switch s := effortSum(v); {
	case s <= 4:
		return "limité"
	case s <= 6:
		return "modéré"
	}
	return "important"
}

func head[T any](xs []T, n int) []T {
	if len(xs) > n {
		return xs[:n]
	}
	return xs
}

func p0(runs string) string { return pptx.Para(runs, pptx.ParaOpt{}) }

func pc(runs string) string { return pptx.Para(runs, pptx.ParaOpt{Algn: "ctr"}) }

func orStr(m map[string]string, k, def string) string {
	if v, ok := m[k]; ok {
		return v
	}
	return def
}

type deckRow struct {
	cells []pptx.Cell
	h     int
}

type deckStep struct{ head, text string }

// Deck : support de restitution intermédiaire d'un rapport.
type Deck struct {
	r                                    *Report
	tr                                   *i18n.Tr
	t                                    *pptx.Template
	content, cover, agenda, divider, end *pptx.Layout
	contextLayout, contacts              *pptx.Layout
	lang                                 string
	X, Y, W, H                           int
	slides                               []*pptx.Slide
	retained, info                       []*vln.VLN
	vulns                                []*vln.VLN // support exhaustif : retenues puis informatives
}

// NewDeck : support du rapport sur le modèle PowerPoint (chemin vide : modèle neutre intégré).
func NewDeck(r *Report, template string) (*Deck, error) {
	t, err := pptx.NewTemplate(template)
	if err != nil {
		return nil, err
	}
	forced := map[string]string{}
	for _, kv := range r.m.G("deck_layouts").Items() {
		if s, ok := kv.V.X.(string); ok {
			forced[kv.K] = s
		}
	}
	d := &Deck{r: r, tr: r.tr, t: t}
	if d.content, err = t.Role("content", forced, nil); err != nil {
		return nil, err
	}
	if d.cover, err = t.Role("cover", forced, nil); err != nil {
		return nil, err
	}
	if d.cover == nil {
		d.cover = d.content
	}
	if d.agenda, err = t.Role("agenda", forced, nil); err != nil {
		return nil, err
	}
	if d.divider, err = t.Role("divider", forced, nil); err != nil {
		return nil, err
	}
	if d.contextLayout, err = t.Role("context", forced, nil); err != nil {
		return nil, err
	}
	if d.contacts, err = t.Role("contacts", forced, d.cover); err != nil {
		return nil, err
	}
	if d.end, err = t.Role("end", forced, d.cover); err != nil {
		return nil, err
	}
	d.lang = "en-US"
	if r.tr.IsFR() {
		d.lang = "fr-FR"
	}
	f := t.Frame
	if d.content.Title() == nil {
		return nil, errors.New("modèle PowerPoint : aucune disposition avec un titre")
	}
	tf := d.content.Title().Frame
	top := max(f.Y, tf.Y+tf.H+in/20)
	d.X, d.Y, d.W, d.H = f.X, top, f.W, f.Y+f.H-top
	for _, v := range r.VLNs {
		if v.Decision == "vln" {
			d.retained = append(d.retained, v)
		} else {
			d.info = append(d.info, v)
		}
	}
	d.vulns = append(append([]*vln.VLN{}, d.retained...), d.info...)
	return d, nil
}

// ------------------------------------------------------------- briques

func (d *Deck) run(text string, o pptx.RunOpt) string {
	if d.tr.IsFR() {
		text = docx.Nbsp(text)
	}
	o.Lang = d.lang
	return pptx.Run(text, o)
}

func (d *Deck) rich(text string, o pptx.RunOpt) string {
	if d.tr.IsFR() {
		text = docx.Nbsp(text)
	}
	o.Lang = d.lang
	return pptx.Rich(text, o)
}

func (d *Deck) slide(l *pptx.Layout) *pptx.Slide {
	s := pptx.NewSlide(l)
	d.slides = append(d.slides, s)
	return s
}

// tops : espaces réservés situés au-dessus du titre (fil d'Ariane, chapitre), de gauche à droite.
func tops(l *pptx.Layout, title *pptx.Placeholder) []*pptx.Placeholder {
	var out []*pptx.Placeholder
	for _, p := range l.Texts() {
		if p.Frame.Y+p.Frame.H <= title.Frame.Y+in/20 {
			out = append(out, p)
		}
	}
	pptx.SortStable(out, func(a, b *pptx.Placeholder) bool { return a.Frame.X < b.Frame.X })
	return out
}

// contentSlide : diapositive « titre seul » : fil d'Ariane (premier espace réservé au-dessus du titre) et titre, réduit
// à titleW (0 : tel quel) pour laisser place à un repère en haut à droite.
func (d *Deck) contentSlide(crumb, title string, titleW int) *pptx.Slide {
	s := d.slide(d.content)
	t := s.Layout.Title()
	var frame *pptx.Frame
	if titleW != 0 {
		frame = &pptx.Frame{X: t.Frame.X, Y: t.Frame.Y, W: titleW, H: t.Frame.H}
	}
	s.Placeholder(t, p0(d.run(title, pptx.RunOpt{})), frame)
	if crumb != "" {
		for _, ph := range head(tops(s.Layout, t), 1) {
			s.Placeholder(ph, p0(d.run(crumb, pptx.RunOpt{})), nil)
		}
	}
	return s
}

func (d *Deck) textName(s *pptx.Slide, x, y, w, h int, paras, anchor, name string) {
	ins := zeroIns
	s.Shape(x, y, w, h, paras, pptx.ShapeOpt{Anchor: anchor, Ins: &ins, Name: name})
}

func (d *Deck) text(s *pptx.Slide, x, y, w, h int, paras, anchor string) {
	d.textName(s, x, y, w, h, paras, anchor, "Text")
}

// heading : intertitre (police des titres, couleur principale) ; -> y sous l'intertitre.
func (d *Deck) heading(s *pptx.Slide, x, y, w int, text string) int {
	h := pptx.LineH(szHead) + in/20
	d.textName(s, x, y, w, h, p0(d.run(text, pptx.RunOpt{Sz: szHead, Color: dBrand, Font: headFont})), "t", "Heading")
	return y + h
}

// note : note en bas de la zone de contenu (échelle, renvois au rapport).
func (d *Deck) note(s *pptx.Slide, texts []string) {
	if len(texts) == 0 {
		return
	}
	h := 0
	var b strings.Builder
	for _, t := range texts {
		h += pptx.Height(t, d.W, szNote)
		b.WriteString(p0(d.run(t, pptx.RunOpt{Sz: szNote, I: true, Color: dMuted})))
	}
	d.textName(s, d.X, d.Y+d.H-h, d.W, h, b.String(), "b", "Note")
}

type boxOpt struct{ bg, anchor, name, ln, fx, vert string }

// box : rectangle arrondi (fond gris clair, texte centré verticalement par défaut).
func (d *Deck) box(s *pptx.Slide, x, y, w, h int, paras string, o boxOpt) {
	if o.bg == "" {
		o.bg = dGrey
	}
	if o.anchor == "" {
		o.anchor = "ctr"
	}
	if o.name == "" {
		o.name = "Box"
	}
	ins := boxIns
	s.Shape(x, y, w, h, paras, pptx.ShapeOpt{BG: o.bg, LN: o.ln, Geom: "roundRect", Adj: round, Anchor: o.anchor,
		Ins: &ins, Name: o.name, Fx: o.fx, Vert: o.vert})
}

func (d *Deck) bullets(texts []string, sz int, after int) string {
	var b strings.Builder
	for _, t := range texts {
		b.WriteString(pptx.Para(d.rich(t, pptx.RunOpt{Sz: sz, Color: dInk}), pptx.ParaOpt{After: after, Bullet: dBrand}))
	}
	return b.String()
}

// fit : lignes qui tiennent dans room (EMU), la dernière remplacée au besoin par more(nombre de lignes omises).
func fit(texts []string, w, sz, room int, more func(int) string) []string {
	var out []string
	used := 0
	for _, t := range texts {
		h := pptx.Height(strings.ReplaceAll(t, "**", ""), w, sz) + 300*pptx.PT/100
		if used+h > room {
			rest := len(texts) - len(out)
			if len(out) > 0 && used+pptx.LineH(sz) > room {
				out = out[:len(out)-1]
				rest++
			}
			return append(out, more(rest))
		}
		out = append(out, t)
		used += h
	}
	return out
}

// rail : rubrique jalonnée : pastille, intertitre, puces ; trait vertical sous la pastille, le long de la rubrique.
// -> y atteint.
func (d *Deck) rail(s *pptx.Slide, y int, glyph, hd string, items []string, bottom int) int {
	dm := in * 45 / 100
	x := d.X + dm + in/5
	w := d.X + d.W - x
	ins := zeroIns
	s.Shape(d.X, y, dm, dm, pc(d.run(glyph, pptx.RunOpt{Sz: szHead, B: true, Color: dWhite})), pptx.ShapeOpt{BG: dBrand,
		Geom: "ellipse", Anchor: "ctr", Ins: &ins, Name: "Marker"})
	d.textName(s, x, y, w, dm, p0(d.run(hd, pptx.RunOpt{Sz: szHead, Color: dBrand, Font: headFont})), "ctr", "Heading")
	top := y + dm + in/10
	h := 0
	for _, t := range items {
		h += pptx.Height(strings.ReplaceAll(t, "**", ""), w-in/4, szHead) + 600*pptx.PT/100
	}
	h = min(h, bottom-top)
	d.text(s, x, top, w, h, d.bullets(items, szHead, 600), "t")
	s.Shape(d.X+dm/2-in/100, y+dm+in/20, in/50, max(h, in/10), "", pptx.ShapeOpt{BG: dBrand, Name: "Rail"})
	return top + h + in/8
}

func (d *Deck) period() string {
	T, r := d.tr.T, d.r
	if r.start != "" && r.end != "" && r.start != r.end {
		return T("du {start} au {end}", "start", d.tr.Date(r.start), "end", d.tr.Date(r.end))
	}
	day := r.start
	if day == "" {
		day = r.date
	}
	return T("le {date}", "date", d.tr.Date(day))
}

// rowsOf : espaces réservés groupés par ligne (même hauteur, à une demi-hauteur près), dans l'ordre donné.
func rowsOf(phs []*pptx.Placeholder) [][]*pptx.Placeholder {
	var rows [][]*pptx.Placeholder
	for _, p := range phs {
		if n := len(rows); n > 0 {
			last := rows[n-1][0]
			dy := p.Frame.Y - last.Frame.Y
			if dy < 0 {
				dy = -dy
			}
			if dy < max(last.Frame.H/2, 1) {
				rows[n-1] = append(rows[n-1], p)
				continue
			}
		}
		rows = append(rows, []*pptx.Placeholder{p})
	}
	for _, row := range rows {
		pptx.SortStable(row, func(a, b *pptx.Placeholder) bool { return a.Frame.X < b.Frame.X })
	}
	return rows
}

// ------------------------------------------------------------- diapositives

func (d *Deck) build() {
	T := d.tr.T
	var annexed []*vln.VLN
	tabs := map[*vln.VLN][]table{}
	for _, v := range d.vulns {
		ts := d.r.tables(v)
		for _, tb := range ts {
			if len(tb.shown) > 0 {
				annexed = append(annexed, v)
				tabs[v] = ts
				break
			}
		}
	}
	chapters := []string{T("Contexte et avancement"), T("Premiers constats"), T("Plan d'action"), T("Prochaines étapes")}
	parts := []func(){d.context, d.findings, d.actionPlan, d.nextSteps}
	if len(annexed) > 0 {
		chapters = append(chapters, T("Annexes : preuves"))
		parts = append(parts, func() {
			for _, v := range annexed {
				d.evidenceSlide(v, tabs[v])
			}
		})
	}
	d.coverSlide()
	var agenda *pptx.Slide
	if d.agenda != nil {
		agenda = d.slide(d.agenda)
	} else {
		agenda = d.contentSlide("", T("Agenda"), 0)
	}
	for i, chapter := range chapters {
		if len(annexed) > 0 && i == len(chapters)-1 {
			d.contactsSlide()
		}
		d.dividerSlide(i+1, chapter)
		parts[i]()
	}
	if len(annexed) == 0 {
		d.contactsSlide()
	}
	if d.end != nil {
		d.slide(d.end)
	}
	d.agendaFill(agenda, chapters)
}

func (d *Deck) coverSlide() {
	T, r := d.tr.T, d.r
	s := d.slide(d.cover)
	if t := s.Layout.Title(); t != nil {
		paras := p0(d.run(T("Audit de sécurité Google Cloud"), pptx.RunOpt{}))
		if client := txt(r.m, "client"); client != "" {
			paras += p0(d.run(client, pptx.RunOpt{Color: dVivid}))
		}
		s.Placeholder(t, paras, nil)
	}
	texts := []string{T("Restitution intermédiaire"), d.tr.Date(r.date) + " · " + T("Document provisoire")}
	for i, ph := range head(s.Layout.Texts(), len(texts)) {
		s.Placeholder(ph, p0(d.run(texts[i], pptx.RunOpt{})), nil)
	}
}

// agendaFill : agenda : lignes de la disposition (numéro, chapitre), sinon dessinées.
func (d *Deck) agendaFill(s *pptx.Slide, chapters []string) {
	if d.agenda != nil && s.Layout == d.agenda {
		if t := s.Layout.Title(); t != nil {
			s.Placeholder(t, p0(d.run("AGENDA", pptx.RunOpt{})), nil)
		}
		rows := rowsOf(s.Layout.Texts())
		for i := 0; i < len(rows) && i < len(chapters); i++ {
			row := rows[i]
			var texts []string
			if len(row) > 1 {
				texts = append(texts, fmt.Sprintf("%02d", i+1))
			}
			texts = append(texts, chapters[i])
			for k := 0; k < len(row) && k < len(texts); k++ {
				s.Placeholder(row[k], p0(d.run(texts[k], pptx.RunOpt{})), nil)
			}
		}
		return
	}
	rh := min(in*8/10, d.H/len(chapters))
	nw := in * 12 / 10
	for i, chapter := range chapters {
		y := d.Y + i*rh
		d.text(s, d.X, y, nw, rh, p0(d.run(fmt.Sprintf("%02d", i+1), pptx.RunOpt{Sz: 2800, B: true, Color: dBrand,
			Font: headFont})), "ctr")
		d.text(s, d.X+nw, y, d.W-nw, rh, p0(d.run(chapter, pptx.RunOpt{Sz: szTitle, Color: dInk})), "ctr")
		if i > 0 {
			s.Shape(d.X, y, d.W, in/100, "", pptx.ShapeOpt{BG: dRule, Name: "Rule"})
		}
	}
}

func (d *Deck) dividerSlide(n int, title string) {
	if d.divider == nil {
		return
	}
	s := d.slide(d.divider)
	if t := s.Layout.Title(); t != nil {
		s.Placeholder(t, p0(d.run(title, pptx.RunOpt{})), nil)
	}
	if texts := s.Layout.Texts(); len(texts) > 0 {
		s.Placeholder(texts[0], p0(d.run(fmt.Sprintf("%d.", n), pptx.RunOpt{})), nil)
	}
}

// 1. contexte et avancement

// context : périmètre (projets et leur environnement) et objectifs, sur la disposition « contexte, enjeux et
// objectifs » du modèle s'il en a une ; bandeau : résultats à confirmer.
func (d *Deck) context() {
	T, r := d.tr.T, d.r
	title := T("Une revue de la configuration de sécurité de {projects}, menée en lecture seule",
		"projects", r.projectsPhrase())
	lead := T("{client} a souhaité faire évaluer la configuration de sécurité de {scope}.",
		"client", ucfirst(r.client), "scope", r.scope)
	var projects []string
	for _, p := range r.audited {
		if e, ok := r.Envs[p]; ok {
			projects = append(projects, p+" · "+T(envLabel[e.Env]))
		} else {
			projects = append(projects, p)
		}
	}
	if n := len(projects); n > listed+1 {
		projects = append(projects[:listed:listed], T("et {n} autres projets", "n", n-listed))
	}
	goals := []string{T("Évaluer la configuration de sécurité au regard des bonnes pratiques de Google Cloud et du CIS " +
		"Benchmark"),
		T("Identifier les vulnérabilités et apprécier leur risque dans le contexte de l'environnement"),
		T("Proposer un plan d'action priorisé")}
	band := T("Ce document présente les premiers résultats de l'audit, à confirmer d'ici au rapport final.")
	if r.company != "" {
		band = T("{company} présente ici les premiers résultats de l'audit, à confirmer d'ici au rapport final.",
			"company", r.company)
	}
	if lay := d.contextLayout; lay != nil {
		s := d.slide(lay)
		t := lay.Title()
		s.Placeholder(t, p0(d.run(title, pptx.RunOpt{})), nil)
		top := tops(lay, t)
		for _, ph := range head(top, 1) {
			s.Placeholder(ph, p0(d.run(T("Contexte et avancement"), pptx.RunOpt{})), nil)
		}
		var rest []*pptx.Placeholder
		for _, p := range lay.Texts() {
			found := false
			for _, q := range top {
				found = found || q == p
			}
			if !found {
				rest = append(rest, p)
			}
		}
		pptx.SortStable(rest, func(a, b *pptx.Placeholder) bool {
			if a.Frame.Y != b.Frame.Y {
				return a.Frame.Y < b.Frame.Y
			}
			return a.Frame.X < b.Frame.X
		})
		var scopeP, goalsP strings.Builder
		scopeP.WriteString(pptx.Para(d.rich(lead, pptx.RunOpt{}), pptx.ParaOpt{After: 600}))
		for _, x := range projects {
			scopeP.WriteString(pptx.Para(d.rich(x, pptx.RunOpt{}), pptx.ParaOpt{After: 300, Bullet: dBrand}))
		}
		for _, x := range goals {
			goalsP.WriteString(pptx.Para(d.rich(x, pptx.RunOpt{}), pptx.ParaOpt{After: 300, Bullet: dBrand}))
		}
		fills := [][]string{{p0(d.run(T("Périmètre"), pptx.RunOpt{})), p0(d.run(T("Objectifs"), pptx.RunOpt{}))},
			{scopeP.String(), goalsP.String()}, {p0(d.run(band, pptx.RunOpt{}))}}
		rows := rowsOf(rest)
		for i := 0; i < len(rows) && i < len(fills); i++ {
			for k := 0; k < len(rows[i]) && k < len(fills[i]); k++ {
				s.Placeholder(rows[i][k], fills[i][k], nil)
			}
		}
	} else {
		s := d.contentSlide(T("Contexte et avancement"), title, 0)
		cw := (d.W - dGap) / 2
		bh := in * 9 / 10
		ph := d.H - bh - dGap
		blocks := [][2]string{
			{T("Périmètre"), pptx.Para(d.rich(lead, pptx.RunOpt{Sz: szText, Color: dInk}), pptx.ParaOpt{After: 600}) +
				d.bullets(projects, szText, 300)},
			{T("Objectifs"), d.bullets(goals, szText, 300)}}
		for i, b := range blocks {
			x := d.X + i*(cw+dGap)
			d.box(s, x, d.Y, cw, ph, "", boxOpt{name: "Panel"})
			y := d.heading(s, x+in/5, d.Y+in/5, cw-in*2/5, b[0])
			s.Shape(x+in/5, y, cw-in*2/5, in/80, "", pptx.ShapeOpt{BG: dBrand, Name: "Rule"})
			d.text(s, x+in/5, y+in/8, cw-in*2/5, d.Y+ph-y-in/4, b[1], "t")
		}
		d.box(s, d.X, d.Y+d.H-bh, d.W, bh, p0(d.run(band, pptx.RunOpt{Sz: szHead, Color: dWhite})),
			boxOpt{bg: dBrand, name: "Band"})
	}
	d.progress()
}

type phase struct {
	head       string
	lines      []string
	big, label string
}

// phases : phases côte à côte : en-tête foncé, carte, chiffre clé en bas.
func (d *Deck) phases(s *pptx.Slide, cols []phase, bottom int) {
	n := len(cols)
	weights := make([]int, n)
	for i := range weights {
		weights[i] = 1
	}
	if n == 3 {
		weights = []int{3, 4, 3}
	}
	total := 0
	for _, w := range weights {
		total += w
	}
	avail := d.W - (n-1)*dGap/2
	hh, fh := in*6/10, in*13/10
	x := d.X
	for i, c := range cols {
		w := avail * weights[i] / total
		d.box(s, x, d.Y, w, hh, pc(d.run(c.head, pptx.RunOpt{Sz: szTitle, B: true, Color: dWhite})),
			boxOpt{bg: dDark, name: "Phase"})
		top := d.Y + hh + in/8
		fy := bottom - fh
		d.box(s, x, top, w, fy-in/8-top, d.bullets(c.lines, szSmall, 600), boxOpt{bg: dWhite, ln: dRule, anchor: "t",
			name: "Card"})
		d.box(s, x, fy, w, fh, pc(d.run(c.big, pptx.RunOpt{Sz: 3600, B: true, Color: dBrand, Font: headFont}))+
			pc(d.run(c.label, pptx.RunOpt{Sz: szSmall, Color: dInk})), boxOpt{bg: dTint, name: "Figure"})
		x += w + dGap/2
	}
}

// progress : démarche par phase (collecte, analyse, restitution), chacune avec son chiffre clé : projets collectés,
// points de contrôle évalués, vulnérabilités retenues.
func (d *Deck) progress() {
	T, tr, r := d.tr.T, d.tr, d.r
	total, missing := len(r.agg), len(r.missing)
	var title string
	switch {
	case missing == 0:
		title = T("Les {total} points de contrôle ont pu être évalués", "total", total)
	case r.nEvaluated < total:
		title = T("{n} points de contrôle sur {total} ont pu être évalués à ce stade", "n", r.nEvaluated, "total", total)
	default:
		title = T("Les {total} points de contrôle ont pu être évalués, {n} sur une partie du périmètre seulement",
			"total", total, "n", missing)
	}
	s := d.contentSlide(T("Contexte et avancement"), title, 0)
	collect := []string{T("Collecte des configurations en lecture seule, {period}", "period", d.period())}
	if missing > 0 {
		collect = append(collect, T("{n}, faute de droits de lecture ou de données", "n",
			tr.Plural(missing, "point de contrôle non évalué sur tout ou partie du périmètre",
				"points de contrôle non évalués sur tout ou partie du périmètre")))
	}
	analyse := []string{T("Analyse hors ligne de {n} points de contrôle", "n", total),
		T("Référentiels : bonnes pratiques de Google Cloud et CIS Benchmark"),
		T("Risque apprécié selon le contexte : exposition, chaînage, environnement, données")}
	restit := []string{T("**Restitution intermédiaire** : premiers constats (ce document)"),
		T("Rapport final : synthèse managériale, vulnérabilités, plan d'action priorisé"),
		T("Classeurs de preuves, un par vulnérabilité")}
	n, ne := len(d.retained), len(r.Entries)
	notes := []string{T("Tous les points de contrôle ont pu être évalués sur l'ensemble du périmètre.")}
	if missing > 0 {
		notes[0] = T("Les points non évalués tiennent à des droits de lecture ou à des API manquants ; les droits à " +
			"accorder figurent dans la partie « Prochaines étapes ».")
	}
	if r.Level == "Non déterminé" {
		notes = append(notes, T("Plus d'un quart des points de contrôle n'ayant pas pu être évalué, le niveau de sécurité "+
			"global ne peut pas encore être déterminé."))
	}
	bottom := d.Y + d.H - in/8
	for _, t := range notes {
		bottom -= pptx.Height(t, d.W, szNote)
	}
	collected := T("projets collectés")
	if ne == 1 {
		collected = T("projet collecté")
	}
	kept := T("vulnérabilités retenues à ce stade")
	if n == 1 {
		kept = T("vulnérabilité retenue à ce stade")
	}
	d.phases(s, []phase{{T("Collecte"), collect, fmt.Sprint(ne), collected},
		{T("Analyse"), analyse, fmt.Sprintf("%d/%d", r.nEvaluated, total), T("points de contrôle évalués")},
		{T("Restitution"), restit, fmt.Sprint(n), kept}}, bottom)
	d.note(s, notes)
}

// 2. premiers constats
func (d *Deck) findings() {
	d.synthesis()
	d.distribution()
	for _, v := range d.vulns {
		d.risk(v)
	}
}

// titleOf : titre d'une vulnérabilité, marqué s'il est signalé à titre informatif.
func (d *Deck) titleOf(v *vln.VLN) string {
	if v.Decision != "vln" {
		return v.Title + d.tr.T(" (à titre informatif)")
	}
	return v.Title
}

// levelTag : repère du niveau global, en haut à droite : étiquette, pastille de couleur, niveau.
func (d *Deck) levelTag(s *pptx.Slide, w int) {
	T, r := d.tr.T, d.r
	t := d.content.Title().Frame
	px, py, ph := d.X+d.W-w, t.Y-in/5, in*85/100
	d.box(s, px, py, w, ph, "", boxOpt{name: "Level"})
	tw := in * 22 / 10
	d.box(s, px+in/8, py+in/8, tw, ph-in/4, pc(d.run(T("Niveau provisoire"), pptx.RunOpt{Sz: szHead, B: true,
		Color: dWhite})), boxOpt{bg: dBrand, name: "Tag"})
	chip := in * 22 / 100
	cx := px + in/8 + tw + in/5
	s.Shape(cx, py+(ph-chip)/2, chip, chip, "", pptx.ShapeOpt{BG: orStr(levelColor, r.Level, "D9D9D9"), Geom: "ellipse",
		Name: "Chip"})
	d.text(s, cx+chip+in/10, py, px+w-cx-chip-in/5, ph,
		p0(d.run(d.tr.Level(r.Level)+"*", pptx.RunOpt{Sz: szTitle, B: true, Color: dInk})), "ctr")
}

// synthesis : niveau global provisoire (repère en haut à droite), points forts et axes d'amélioration (les
// vulnérabilités les plus graves et leur risque), échelle en note.
func (d *Deck) synthesis() {
	T, r := d.tr.T, d.r
	pw := in * 5
	title := T("À ce stade, le niveau de sécurité global est jugé {level}", "level", j.PyLower(d.tr.Level(r.Level)))
	if r.Level == "Non déterminé" {
		title = T("À ce stade, le niveau de sécurité global ne peut pas être déterminé")
	}
	s := d.contentSlide(T("Premiers constats"), title, d.W-pw-dGap)
	d.levelTag(s, pw)
	foot := "*" + T("Échelle : Satisfaisant, Correct, Faible, Insuffisant.")
	if reason := r.levelReason(); reason != "" {
		foot += " " + reason
	}
	bottom := d.Y + d.H - pptx.Height(foot, d.W, szNote) - in/10
	var strengths []string
	for _, x := range head(r.Strengths(), 4) {
		strengths = append(strengths, ucfirst(x))
	}
	if len(strengths) == 0 {
		strengths = []string{T("Aucun point fort n'a été relevé à ce stade.")}
	}
	var axes []string
	for _, v := range head(d.retained, ExecAxes) {
		axes = append(axes, "**"+v.Title+"** ("+T("risque {risk}", "risk", j.PyLower(T(riskLabel[v.Risk.Rating])))+")")
	}
	if len(axes) == 0 {
		axes = []string{T("Aucune vulnérabilité significative n'a été retenue à ce stade.")}
	}
	y := d.rail(s, d.Y+in/10, "+", T("Points forts"), strengths, bottom)
	d.rail(s, y+in/10, "!", T("Axes d'amélioration"), axes, bottom)
	d.note(s, []string{foot})
}

type bar struct {
	label string
	n     int
	color string
}

// bars : intertitre et barres horizontales ; -> y atteint.
func (d *Deck) bars(s *pptx.Slide, x, y, w int, hd string, rows []bar, top int) int {
	y = d.heading(s, x, y, w, hd) + in/10
	lab, num := in*25/10, in*5/10
	bw0 := w - lab - num - in/10
	rh := in * 36 / 100
	for _, b := range rows {
		d.text(s, x, y, lab, rh, p0(d.run(b.label, pptx.RunOpt{Sz: szSmall, Color: dInk})), "ctr")
		s.Shape(x+lab, y+rh/5, bw0, rh*3/5, "", pptx.ShapeOpt{BG: dGrey, Name: "Track"})
		if b.n > 0 {
			s.Shape(x+lab, y+rh/5, max(bw0*b.n/top, in/20), rh*3/5, "", pptx.ShapeOpt{BG: b.color, Name: "Bar"})
		}
		d.text(s, x+lab+bw0+in/10, y, num, rh, p0(d.run(fmt.Sprint(b.n), pptx.RunOpt{Sz: szSmall, B: true, Color: dInk})),
			"ctr")
		y += rh + in/20
	}
	return y
}

// distribution : répartition des vulnérabilités retenues par niveau de risque et par environnement concerné
// (barres), puis leur liste, sur une ou deux colonnes, en réduisant au besoin la taille du texte.
func (d *Deck) distribution() {
	T, tr, r := d.tr.T, d.tr, d.r
	by := map[string]int{}
	for _, v := range d.vulns {
		k := v.Risk.Rating
		if k == "none" {
			k = "info"
		}
		by[k]++
	}
	var detail []string
	for _, x := range [][3]string{{"critical", "critique", "critiques"}, {"high", "de risque élevé", "de risque élevé"},
		{"medium", "de risque moyen", "de risque moyen"}, {"low", "de risque faible", "de risque faible"}} {
		if by[x[0]] > 0 {
			detail = append(detail, tr.Plural(by[x[0]], x[1], x[2]))
		}
	}
	kept := tr.Plural(len(d.retained), "vulnérabilité retenue", "vulnérabilités retenues")
	found := tr.Plural(len(d.vulns), "vulnérabilité relevée", "vulnérabilités relevées")
	var title string
	switch {
	case len(d.info) > 0 && len(d.retained) > 0:
		title = T("{found} à ce stade, dont {kept}", "found", found, "kept", tr.Plural(len(d.retained), "retenue", "retenues"))
	case len(d.info) > 0:
		title = T("{found} à ce stade, à titre informatif", "found", found)
	case len(detail) > 1:
		title = T("{kept} à ce stade, dont {top}", "kept", kept, "top", detail[0])
	case len(d.retained) > 0:
		title = T("{kept} à ce stade", "kept", kept)
	default:
		title = T("Aucune vulnérabilité significative retenue à ce stade")
	}
	s := d.contentSlide(T("Premiers constats"), title, 0)
	if len(d.vulns) == 0 {
		d.text(s, d.X, d.Y, d.W, pptx.LineH(szText), p0(d.run(T("Aucune vulnérabilité significative n'a été retenue à ce stade."),
			pptx.RunOpt{Sz: szText, Color: dInk})), "t")
		return
	}
	envs := map[string]int{}
	for _, v := range d.vulns {
		ks := map[string]bool{}
		for _, p := range v.Projects {
			e := "unknown"
			if x, ok := r.Envs[p]; ok {
				e = x.Env
			}
			ks[e] = true
		}
		switch {
		case ks["prod"]:
			envs["prod"]++
		case ks["unknown"]:
			envs["unknown"]++
		default:
			envs["nonprod"]++
		}
	}
	levels := deckLevels
	if by["info"] > 0 {
		levels = append(append([]string{}, deckLevels...), "info")
	}
	var risks []bar
	for _, k := range levels {
		risks = append(risks, bar{T(riskLabel[k]), by[k], riskColor[k]})
	}
	groups := []struct {
		head string
		rows []bar
	}{{T("Par niveau de risque"), risks},
		{T("Par environnement concerné"), []bar{{T("Production"), envs["prod"], dDark},
			{T("Hors production uniquement"), envs["nonprod"], dBrand}, {T("Non déterminé"), envs["unknown"], "BFBFBF"}}}}
	top := 1
	for _, g := range groups {
		for _, b := range g.rows {
			top = max(top, b.n)
		}
	}
	gw := (d.W - dGap) / 2
	y := 0
	for i, g := range groups {
		y = max(y, d.bars(s, d.X+i*(gw+dGap), d.Y, gw, g.head, g.rows, top))
	}
	y += in / 8
	notes := []string{T("Niveau de risque CVSS, apprécié dans le contexte de l'environnement.")}
	head := T("Vulnérabilités retenues")
	if len(d.info) > 0 {
		notes = append(notes, T("Les vulnérabilités signalées à titre informatif ne sont pas prises en compte dans le niveau de sécurité global."))
		head = T("Vulnérabilités relevées")
	}
	y = d.heading(s, d.X, y, d.W, head) + in/20
	rest := d.vulnList(s, y, d.Y+d.H-pptx.LineH(szNote)-in/10, d.vulns)
	d.note(s, []string{strings.Join(notes, " ")})
	for len(rest) > 0 {
		s = d.contentSlide(T("Premiers constats"), T("{title} (suite)", "title", title), 0)
		rest = d.vulnList(s, d.Y, d.Y+d.H, rest)
	}
}

// vulnList : liste des vulnérabilités vs (référence sur la couleur de son niveau de risque, titre) de y à bottom, sur
// une ou deux colonnes, en réduisant au besoin la taille du texte ; au-delà, colonnes remplies dans l'ordre ->
// vulnérabilités qui restent à lister (diapositive suivante).
func (d *Deck) vulnList(s *pptx.Slide, y, bottom int, vs []*vln.VLN) []*vln.VLN {
	n := len(vs)
	cols := 1
	if n > 6 {
		cols = 2
	}
	tw := (d.W - (cols-1)*dGap/2) / cols
	widths := []int{in * 9 / 10, tw - in*9/10}
	per := (n + cols - 1) / cols
	var hs []int
	var spans [][2]int
	sz := szSmall
	for _, sz = range []int{szSmall, 1100, szNote} {
		hs = hs[:0]
		for _, v := range vs {
			hs = append(hs, max(pptx.Height(d.titleOf(v), widths[1]-pad, sz), pptx.LineH(sz))+pptx.CellMar[1]*2)
		}
		ok := true
		for c := 0; c < cols; c++ {
			ok = ok && y+sumSlice(hs, c*per, (c+1)*per) <= bottom
		}
		if ok {
			for c := 0; c < cols; c++ {
				spans = append(spans, [2]int{c * per, min((c+1)*per, n)})
			}
			break
		}
	}
	if spans == nil {
		i := 0
		for c := 0; c < cols; c++ {
			j, used := i, 0
			for j < n && (j == 0 || y+used+hs[j] <= bottom) {
				used += hs[j]
				j++
			}
			spans = append(spans, [2]int{i, j})
			i = j
		}
	}
	for c, sp := range spans {
		if sp[0] >= sp[1] {
			continue
		}
		var rows [][]pptx.Cell
		for _, v := range vs[sp[0]:sp[1]] {
			rows = append(rows, []pptx.Cell{
				{Paras: pc(d.run(v.Ref, pptx.RunOpt{Sz: sz, B: true, Color: dInk})), BG: riskColor[v.Risk.Rating]},
				{Paras: p0(d.run(d.titleOf(v), pptx.RunOpt{Sz: sz, Color: dInk})), BG: dWhite}})
		}
		s.Table(d.X+c*(tw+dGap/2), y, widths, rows, hs[sp[0]:sp[1]], "Vulnerabilities")
	}
	return vs[spans[len(spans)-1][1]:]
}

func sliceRange[T any](xs []T, a, b int) []T {
	a, b = min(a, len(xs)), min(b, len(xs))
	return xs[a:b]
}

func sumSlice(xs []int, a, b int) int {
	n := 0
	for _, x := range sliceRange(xs, a, b) {
		n += x
	}
	return n
}

// risk : vulnérabilité principale : niveau de risque (repère en haut à droite), projets et éléments concernés,
// constat (message du thème et écarts relevés), risque, recommandation.
func (d *Deck) risk(v *vln.VLN) {
	T, tr, r := d.tr.T, d.tr, d.r
	tw, th := in*233/100, in*102/100
	s := d.contentSlide(T("Premiers constats"), v.Ref+T(" : ")+d.titleOf(v), d.W-tw-dGap)
	k := v.Risk.Rating
	t := d.content.Title().Frame
	tag := pc(d.run(T(riskLabel[k]), pptx.RunOpt{Sz: 2400, B: true, Color: dInk}))
	if v.Risk.HasScore {
		tag += pc(d.run(fmt.Sprintf("CVSS %.1f", v.Risk.Score), pptx.RunOpt{Sz: szSmall, Color: dInk}))
	}
	d.box(s, d.X+d.W-tw, t.Y-in/7, tw, th, tag, boxOpt{bg: riskColor[k], name: "Criticality", fx: pptx.Shadow})
	// projets et éléments concernés
	x, w := d.X+in/5, d.W-in/5
	chips := []string{Cut(tr.Plural(len(v.Projects), "projet concerné", "projets concernés")+T(" : ")+r.listing(v.Projects), 90),
		tr.Plural(v.NItems, "élément concerné", "éléments concernés")}
	cx, ch := x, in*36/100
	for _, text := range chips {
		cw := j.RuneLen(text)*szSmall*pptx.Char + in*3/10
		d.box(s, cx, d.Y, cw, ch, pc(d.run(text, pptx.RunOpt{Sz: szSmall, B: true, Color: dInk})), boxOpt{name: "Chip"})
		cx += cw + in/8
	}
	y := d.Y + ch + in/6
	notes := []string{T("Priorité des recommandations : +++ haute, ++ moyenne, + faible."),
		T("Détail : rapport, chapitre {chap} ; preuves : annexe {ref}.", "chap", r.chap["vulns"], "ref", v.Ref)}
	notesH := 0
	for _, n := range notes {
		notesH += pptx.Height(n, d.W, szNote)
	}
	// recommandation en bas, risque au-dessus, constat entre les deux
	tbw := []int{in * 12 / 10, w - in*36/10, in * 10 / 10, in * 14 / 10}
	rh := max(pptx.Height(v.RecTitle, tbw[1]-pad, szSmall), pptx.LineH(szSmall)) + in/8
	recY := d.Y + d.H - notesH - in/8 - rh - pptx.LineH(szHead) - in/20
	risk := tr.Theme(v.Theme).Risk
	riskH := pptx.Height(strings.ReplaceAll(risk, "**", ""), w, szText)
	riskY := recY - in/6 - riskH - pptx.LineH(szHead) - in/20
	y = d.heading(s, x, y, w, T("Constat"))
	msg := tr.Message(v.Theme)
	mh := pptx.Height(strings.ReplaceAll(msg, "**", ""), w, szText)
	d.text(s, x, y, w, mh, pptx.Para(d.rich(msg, pptx.RunOpt{Sz: szText, Color: dInk}), pptx.ParaOpt{Algn: "just"}), "t")
	y += mh + in/10
	var items []string
	for _, g := range v.Checks {
		items = append(items, "**"+vln.Str(g[0].R, "id")+"** – "+r.gapLabel(v, g[0].R))
	}
	// tous les points de contrôle : texte réduit, puis sur deux colonnes ; en dernier recours, les derniers comptés
	room := riskY - in/8 - y
	more := func(n int) string {
		if n > 1 {
			return T("et {n} autres points de contrôle", "n", n)
		}
		return T("et un autre point de contrôle")
	}
	var layouts [][2]int
	for _, z := range []int{szSmall, 1100, 1000} {
		layouts = append(layouts, [2]int{1, z})
	}
	for _, z := range []int{szSmall, 1100, 1000, 900, 800} {
		layouts = append(layouts, [2]int{2, z})
	}
	var fitted [][]string
	cw, sz := w, szSmall
	for _, l := range layouts {
		cols := l[0]
		sz = l[1]
		cw = (w - (cols-1)*dGap/2) / cols
		per := (len(items) + cols - 1) / cols
		fitted = fitted[:0]
		all := true
		for i := 0; i < cols; i++ {
			part := sliceRange(items, i*per, (i+1)*per)
			f := fit(part, cw-in/4, sz, room, more)
			all = all && slices.Equal(f, part)
			fitted = append(fitted, f)
		}
		if all {
			break
		}
	}
	for i, part := range fitted {
		if len(part) > 0 {
			d.text(s, x+i*(cw+dGap/2), y, cw, room, d.bullets(part, sz, 300), "t")
		}
	}
	y = d.heading(s, x, riskY, w, T("Risque"))
	d.text(s, x, y, w, riskH, pptx.Para(d.rich(risk, pptx.RunOpt{Sz: szText, Color: dInk}), pptx.ParaOpt{Algn: "just"}), "t")
	info := v.Decision != "vln"
	recHead, prio, recRef := T("Recommandation"), v.Priority, v.RecRef
	if prio == "" {
		prio = "+"
	}
	if info {
		recHead, prio = T("Mesure envisageable"), "—"
	}
	if recRef == "" {
		recRef = "—"
	}
	y = d.heading(s, x, recY, w, recHead)
	s.Table(x, y, tbw, [][]pptx.Cell{{
		{Paras: pc(d.run(recRef, pptx.RunOpt{Sz: szSmall, Color: dInk})), BG: dGrey},
		{Paras: p0(d.run(v.RecTitle, pptx.RunOpt{Sz: szSmall, Color: dInk})), BG: dWhite},
		{Paras: pc(d.run(prio, pptx.RunOpt{Sz: szSmall, B: true, Color: orStr(deckPrio, prio, dInk)})), BG: dWhite},
		{Paras: pc(d.run(ucfirst(T("effort {e}", "e", T(effortWord(v)))), pptx.RunOpt{Sz: szSmall, Color: dInk})),
			BG: dWhite}}},
		[]int{rh}, "Recommendation")
	d.note(s, notes)
}

// 3. plan d'action
func (d *Deck) actionPlan() {
	d.recMap()
	d.actions()
}

// recMap : matrice gain × coût des mesures : réduction du risque (priorité +++ : importante) et coût de mise en œuvre
// (complexité + charge + coût d'au plus 5 : faible).
func (d *Deck) recMap() {
	T, tr := d.tr.T, d.tr
	recs := d.vulns
	quick := 0
	for _, v := range d.retained {
		if v.Priority == "+++" && effortSum(v) <= 5 {
			quick++
		}
	}
	title := ucfirst(tr.Plural(len(d.retained), "mesure recommandée", "mesures recommandées"))
	if quick > 0 {
		title += T(", dont {quick}", "quick", tr.Plural(quick, "gain rapide", "gains rapides"))
	}
	if len(d.info) > 0 {
		extra := tr.Plural(len(d.info), "mesure envisageable", "mesures envisageables")
		if len(d.retained) > 0 {
			title = T("{title}, et {extra}", "title", title, "extra", extra)
		} else {
			title = ucfirst(extra)
		}
	}
	if len(recs) == 0 {
		title = T("Aucune mesure recommandée à ce stade")
	}
	s := d.contentSlide(T("Plan d'action"), title, 0)
	if len(recs) == 0 {
		d.text(s, d.X, d.Y, d.W, pptx.LineH(szText), p0(d.run(T("Aucune mesure n'est recommandée à ce stade."),
			pptx.RunOpt{Sz: szText, Color: dInk})), "t")
		return
	}
	lw, bh, capH, g := in/2, in*45/100, pptx.LineH(1100)+in/20, in/10
	qx := d.X + lw + g
	qw := (d.X + d.W - qx - g) / 2
	qh := (d.H - bh - 2*g - 2*capH) / 2
	for cy, label := range []string{T("Réduction importante du risque"), T("Réduction limitée du risque")} {
		d.box(s, d.X, d.Y+cy*(qh+capH+g), lw, qh, pc(d.run(label, pptx.RunOpt{Sz: 1100, B: true, Color: dInk})),
			boxOpt{name: "Axis", vert: "vert270"})
	}
	quads := []struct {
		cx, cy    int
		label, bg string
	}{{0, 0, T("« Quick wins »"), "896BE9"}, {1, 0, T("Projets importants"), dDark},
		{0, 1, T("Actions mineures"), "B09DF1"}, {1, 1, T("Actions à considérer en dernier lieu"), dBrand}}
	texts := make([][]string, len(quads))
	for i, q := range quads {
		for _, v := range recs {
			if (effortSum(v) > 5) == (q.cx == 1) && (v.Priority != "+++") == (q.cy == 1) {
				ref := v.RecRef
				if ref == "" {
					ref = v.Ref
				}
				texts[i] = append(texts[i], ref+" – "+v.RecTitle)
			}
		}
	}
	// toutes les mesures, en réduisant au besoin la taille du texte ; en dernier recours, les dernières comptées
	more := func(n int) string {
		if n > 1 {
			return T("et {n} autres recommandations", "n", n)
		}
		return T("et une autre recommandation")
	}
	var fitted [][]string
	sz := 1100
	for _, sz = range []int{1100, 1000, 900, 800} {
		fitted = fitted[:0]
		all := true
		for _, ts := range texts {
			f := fit(ts, qw-in/5, sz, qh-in/5, more)
			all = all && slices.Equal(f, ts)
			fitted = append(fitted, f)
		}
		if all {
			break
		}
	}
	for i, q := range quads {
		x, y := qx+q.cx*(qw+g), d.Y+q.cy*(qh+capH+g)
		var b strings.Builder
		for _, t := range fitted[i] {
			b.WriteString(pptx.Para(d.run(t, pptx.RunOpt{Sz: sz, B: true, Color: dWhite}), pptx.ParaOpt{After: 300}))
		}
		d.box(s, x, y, qw, qh, b.String(), boxOpt{bg: q.bg, anchor: "t", name: "Quadrant"})
		d.text(s, x, y+qh+in/40, qw, capH, pc(d.run(q.label, pptx.RunOpt{Sz: 1100, Color: dInk})), "t")
	}
	for cx, label := range []string{T("Faible coût de mise en œuvre"), T("Coût de mise en œuvre important")} {
		d.box(s, qx+cx*(qw+g), d.Y+d.H-bh, qw, bh, pc(d.run(label, pptx.RunOpt{Sz: 1100, B: true, Color: dInk})),
			boxOpt{name: "Axis"})
	}
}

// actions : toutes les mesures recommandées, les plus prioritaires d'abord (puis dans l'ordre des vulnérabilités) :
// mesure, vulnérabilité traitée, risque, priorité, effort ; tableau poursuivi au besoin sur d'autres diapositives.
func (d *Deck) actions() {
	T, tr := d.tr.T, d.tr
	if len(d.vulns) == 0 {
		return
	}
	recs := append([]*vln.VLN{}, d.retained...)
	rank := func(v *vln.VLN) int {
		p := v.Priority
		if p == "" {
			p = "+"
		}
		if o, ok := prioOrder[p]; ok {
			return o
		}
		return len(prioOrder)
	}
	sort.SliceStable(recs, func(a, b int) bool { return rank(recs[a]) < rank(recs[b]) })
	recs = append(recs, d.info...)
	nPrio := 0
	for _, v := range d.retained {
		if v.Priority == "+++" {
			nPrio++
		}
	}
	prio := tr.Plural(nPrio, "mesure prioritaire", "mesures prioritaires")
	title := T("Mesures envisageables")
	switch {
	case nPrio > 0 && nPrio == len(d.retained):
		title = T("{prio} à engager en premier", "prio", prio)
	case nPrio > 0:
		title = T("{prio} à engager en premier, sur {total}", "prio", prio, "total",
			tr.Plural(len(d.retained), "mesure recommandée", "mesures recommandées"))
	case len(d.retained) > 0:
		title = T("Mesures recommandées")
	}
	heads := []string{T("Réf."), T("Mesure"), T("Vulnérabilité traitée"), T("Risque"), T("Priorité"), T("Effort")}
	fixed := []int{in * 9 / 10, in * 12 / 10, in * 10 / 10, in * 11 / 10}
	flex := d.W - fixed[0] - fixed[1] - fixed[2] - fixed[3]
	widths := []int{fixed[0], flex * 55 / 100, flex - flex*55/100, fixed[1], fixed[2], fixed[3]}
	var hrow []pptx.Cell
	for _, h := range heads {
		hrow = append(hrow, pptx.Cell{Paras: pc(d.run(h, pptx.RunOpt{Sz: 1100, B: true, Color: dWhite})), BG: dDark})
	}
	hh := pptx.LineH(1100) + in/10
	type page struct {
		rows [][]pptx.Cell
		hs   []int
	}
	pages := []*page{{[][]pptx.Cell{hrow}, []int{hh}}}
	bottom := d.H - pptx.LineH(szNote) - in/8
	for _, v := range recs {
		k := v.Risk.Rating
		prio, recRef := v.Priority, v.RecRef
		if prio == "" {
			prio = "+"
		}
		if v.Decision != "vln" {
			prio = "—"
		}
		if recRef == "" {
			recRef = "—"
		}
		texts := []string{recRef, v.RecTitle, v.Ref + " – " + d.titleOf(v), T(riskLabel[k]), prio, ucfirst(T(effortWord(v)))}
		h := 0
		for c, t := range texts {
			h = max(h, max(pptx.Height(t, widths[c]-pad, szSmall), pptx.LineH(szSmall)))
		}
		h += in / 10
		pg := pages[len(pages)-1]
		if sumSlice(pg.hs, 0, len(pg.hs))+h > bottom && len(pg.rows) > 1 {
			pg = &page{[][]pptx.Cell{hrow}, []int{hh}}
			pages = append(pages, pg)
		}
		pg.rows = append(pg.rows, []pptx.Cell{
			{Paras: pc(d.run(texts[0], pptx.RunOpt{Sz: szSmall, B: true, Color: dDark})), BG: dTint},
			{Paras: p0(d.run(texts[1], pptx.RunOpt{Sz: szSmall, Color: dInk})), BG: dWhite},
			{Paras: p0(d.run(texts[2], pptx.RunOpt{Sz: szSmall, Color: dInk})), BG: dWhite},
			{Paras: pc(d.run(texts[3], pptx.RunOpt{Sz: szSmall, B: true, Color: dInk})), BG: riskColor[k]},
			{Paras: pc(d.run(prio, pptx.RunOpt{Sz: szSmall, B: true, Color: orStr(deckPrio, prio, dInk)})), BG: dWhite},
			{Paras: pc(d.run(texts[5], pptx.RunOpt{Sz: szSmall, Color: dInk})), BG: dWhite}})
		pg.hs = append(pg.hs, h)
	}
	for i, pg := range pages {
		t := title
		if i > 0 {
			t = T("{title} (suite)", "title", title)
		}
		s := d.contentSlide(T("Plan d'action"), t, 0)
		s.Table(d.X, d.Y, widths, pg.rows, pg.hs, "Actions")
		legend := T("Priorité des recommandations : +++ haute, ++ moyenne, + faible.")
		if len(d.info) > 0 {
			legend += " " + T("« — » : mesure envisageable d'une vulnérabilité signalée à titre informatif.")
		}
		d.note(s, []string{legend})
	}
}

// 4. prochaines étapes

// nextSteps : étapes jusqu'au rapport final (flèches), puis points à confirmer avec les équipes (cartes).
func (d *Deck) nextSteps() {
	T, tr, r := d.tr.T, d.tr, d.r
	type section struct {
		head string
		xs   []string
	}
	var sections []section
	if len(r.missing) > 0 {
		var xs []string
		for _, a := range head(r.missing, listed) {
			causes := j.Set{}
			for _, kv := range a.missing.Items() {
				causes.Add(T(covCause(j.Py(kv.V))))
			}
			xs = append(xs, fmt.Sprintf("**%s** – %s (%s)", a.ID, Cut(r.ck(a.ID, "title", a.Title), 70),
				lcfirst(strings.Join(causes.Sorted(), ", "))))
		}
		if len(r.missing) > listed {
			xs = append(xs, T("et {n} autres points de contrôle", "n", len(r.missing)-listed))
		}
		sections = append(sections, section{T("Droits de lecture à accorder"), xs})
	}
	var ctxs []*model.Ctx
	for _, e := range r.Entries {
		ctxs = append(ctxs, e.Ctx)
	}
	if props := model.Proposals(ctxs).Keys(); len(props) > 0 {
		var xs []string
		for _, p := range head(props, listed) {
			xs = append(xs, Cut(p, 60))
		}
		if len(props) > listed {
			xs = append(xs, T("et {n} autres comptes", "n", len(props)-listed))
		}
		sections = append(sections, section{T("Fonction de comptes de service, déduite de la configuration"), xs})
	}
	var envs []string
	for _, p := range r.audited {
		if r.Envs[p].Source != "mission" {
			envs = append(envs, p)
		}
	}
	if len(envs) > 0 {
		var xs []string
		for _, p := range head(envs, listed) {
			e := "unknown"
			if x, ok := r.Envs[p]; ok {
				e = x.Env
			}
			xs = append(xs, p+T(" : ")+lcfirst(T(envLabel[e])))
		}
		if len(envs) > listed {
			xs = append(xs, T("et {n} autres projets", "n", len(envs)-listed))
		}
		sections = append(sections, section{T("Environnement des projets, déduit de la configuration"), xs})
	}
	var steps []deckStep
	if len(r.missing) > 0 {
		text := T("Rôle de lecture ou API à activer pour évaluer le point restant")
		if len(r.missing) > 1 {
			text = T("Rôles de lecture ou API à activer pour évaluer les {n} restants", "n",
				tr.Plural(len(r.missing), "point", "points"))
		}
		steps = append(steps, deckStep{T("Droits"), text})
	}
	steps = append(steps,
		deckStep{T("Confirmation"), T("Fonction des comptes, environnement des projets et lignes à vérifier, avec les équipes")},
		deckStep{T("Analyse complète"), T("Nouvelle collecte, puis consolidation des constats et des risques")},
		deckStep{T("Rapport final"), T("Rapport détaillé, plan d'action priorisé et classeurs de preuves")})
	title := T("Prochaines étapes jusqu'au rapport final")
	if len(sections) > 0 {
		title = T("Quelques points sont à confirmer pour finaliser l'analyse")
	}
	s := d.contentSlide(T("Prochaines étapes"), title, 0)
	ah, tip := in*6/10, in*3/10
	aw := (d.W + (len(steps)-1)*(tip-in/20)) / len(steps)
	th := 0
	for _, st := range steps {
		th = max(th, pptx.Height(st.text, aw-tip-in/5, szSmall))
	}
	for i, st := range steps {
		x := d.X + i*(aw-tip+in/20)
		geom, left := "chevron", tip
		if i == 0 {
			geom, left = "homePlate", in/10
		}
		ins := [4]int{left, 0, tip, 0}
		s.Shape(x, d.Y, aw, ah, pc(d.run(fmt.Sprintf("%d. %s", i+1, st.head), pptx.RunOpt{Sz: szText, B: true, Color: dWhite})),
			pptx.ShapeOpt{BG: dDark, Geom: geom, Anchor: "ctr", Ins: &ins, Name: "Step"})
		off := tip
		if i == 0 {
			off = 0
		}
		d.text(s, x+off, d.Y+ah+in/10, aw-tip-in/10, th, p0(d.run(st.text, pptx.RunOpt{Sz: szSmall, Color: dInk})), "t")
	}
	y := d.Y + ah + in/10 + th + dGap
	y = d.heading(s, d.X, y, d.W, T("Points à confirmer"))
	if len(sections) == 0 {
		d.text(s, d.X, y+in/20, d.W, pptx.LineH(szText), p0(d.run(T("Les droits de lecture, la fonction des comptes de "+
			"service et l'environnement des projets sont établis."), pptx.RunOpt{Sz: szText, Color: dInk})), "t")
		return
	}
	y += in / 10
	cw := (d.W - (len(sections)-1)*dGap/2) / len(sections)
	hh := in / 2
	for i, sec := range sections {
		x := d.X + i*(cw+dGap/2)
		d.box(s, x, y, cw, hh, pc(d.run(sec.head, pptx.RunOpt{Sz: szSmall, B: true, Color: dWhite})),
			boxOpt{bg: dBrand, name: "Topic"})
		top := y + hh + in/16
		d.box(s, x, top, cw, d.Y+d.H-top, d.bullets(sec.xs, szSmall, 600), boxOpt{bg: dWhite, ln: dRule, anchor: "t",
			name: "Card"})
	}
}

// contactsSlide : contacts (disposition du modèle) : nom, fonction et adresse des auteurs de la fiche de mission ; une
// personne par paire de lignes (nom et téléphone, fonction et adresse).
func (d *Deck) contactsSlide() {
	var authors []j.V
	for _, a := range d.r.m.G("authors").L() {
		if a.G("name").Truthy() {
			authors = append(authors, a)
		}
	}
	if d.contacts == nil || len(authors) == 0 {
		return
	}
	s := d.slide(d.contacts)
	phs := append([]*pptx.Placeholder{}, s.Layout.Texts()...)
	pptx.SortStable(phs, func(a, b *pptx.Placeholder) bool {
		if a.Frame.Y != b.Frame.Y {
			return a.Frame.Y < b.Frame.Y
		}
		return a.Frame.X < b.Frame.X
	})
	rows := rowsOf(phs)
	for i, a := range authors {
		if 2*i+1 >= len(rows) {
			break
		}
		first, second := rows[2*i], rows[2*i+1]
		var email *pptx.Placeholder
		if len(second) > 1 {
			email = second[len(second)-1]
		}
		for _, x := range []struct {
			ph   *pptx.Placeholder
			text string
		}{{first[0], txt(a, "name")}, {second[0], txt(a, "role")}, {email, txt(a, "email")}} {
			if x.ph != nil && x.text != "" {
				s.Placeholder(x.ph, p0(d.run(x.text, pptx.RunOpt{})), nil)
			}
		}
	}
}

// 5. annexes : preuves

// evidenceRows : tableau des constats d'un point de contrôle comme dans le rapport Word (colonnes essentielles, comptes
// écrits court, jugement sur fond coloré, contexte en gris) : largeurs et lignes (en-tête d'abord) ; aucune sans
// colonne.
func (d *Deck) evidenceRows(shown []*Constat, multi bool) ([]int, []deckRow) {
	T, tr, r := d.tr.T, d.tr, d.r
	by := byRow(shown, multi)
	var cols []string
	if by {
		cols = []string{"projets"}
	}
	for _, c := range shown {
		var add []string
		for _, k := range c.Cols {
			if !containsStr(cols, k) && k != vln.CritCol && !plain.Technical(c.ID, k) {
				add = append(add, k)
			}
		}
		cols = append(cols, add...)
	}
	cells := make([]map[string][]string, len(shown))
	for i, c := range shown {
		cells[i], _ = r.constatCells(c, by)
	}
	var kept []string
	for _, k := range cols {
		found := false
		for _, m := range cells {
			for _, x := range m[k] {
				found = found || x != ""
			}
		}
		if found {
			kept = append(kept, k)
		}
	}
	cols = kept
	if len(cols) == 0 {
		return nil, nil
	}
	var heads []string
	for _, c := range cols {
		heads = append(heads, tr.Column(c))
	}
	empty := []string{tr.Value("")}
	or := func(m map[string][]string, k string) []string {
		if len(m[k]) == 0 {
			return empty
		}
		return m[k]
	}
	var texts []map[string]string
	for _, m := range cells {
		row := map[string]string{}
		for i, h := range heads {
			row[h] = strings.Join(or(m, cols[i]), "\n")
		}
		texts = append(texts, row)
	}
	var widths []int
	total := 0
	for _, w := range ColWidths(d.W/635, heads, texts) {
		widths = append(widths, w*635)
		total += w * 635
	}
	widths[len(widths)-1] += d.W - total
	lh := in / 10
	rowH := func(texts [][]string) int {
		h := 0
		for i, ts := range texts {
			s := 0
			for _, t := range ts {
				s += pptx.Height(t, widths[i]-pad, szCell)
			}
			h = max(h, s)
		}
		return h + lh
	}
	var hcells []pptx.Cell
	var htexts [][]string
	for _, h := range heads {
		hcells = append(hcells, pptx.Cell{Paras: p0(d.run(h, pptx.RunOpt{Sz: szCell, B: true, Color: dWhite})), BG: dDark})
		htexts = append(htexts, []string{h})
	}
	rows := []deckRow{{hcells, rowH(htexts)}}
	for i, c := range shown {
		grey := dInk
		if isContext(c) {
			grey = contextColor
		}
		var out []pptx.Cell
		var ts [][]string
		for _, k := range cols {
			ls := append([]string{}, or(cells[i], k)...)
			if len(ls) > cellLines {
				ls = append(ls[:cellLines-1:cellLines-1], T("et {n} autres", "n", len(ls)-cellLines+1))
			}
			ls = bulleted(ls)
			for x := range ls {
				ls[x] = Cut(ls[x], 160)
			}
			tn := tone(c, k)
			bg, color := dWhite, grey
			if tn != "" {
				bg, color = toneColors[tn][0], toneColors[tn][1]
			}
			var b strings.Builder
			for _, x := range ls {
				b.WriteString(p0(d.run(x, pptx.RunOpt{Sz: szCell, B: tn != "", Color: color})))
			}
			out = append(out, pptx.Cell{Paras: b.String(), BG: bg})
			ts = append(ts, ls)
		}
		rows = append(rows, deckRow{out, rowH(ts)})
	}
	return widths, rows
}

// evidenceSlide : preuves d'une vulnérabilité : pour chaque point de contrôle, son tableau des constats du rapport
// Word, en entier ; poursuivi au besoin sur d'autres diapositives « (suite) », l'en-tête du tableau répété.
func (d *Deck) evidenceSlide(v *vln.VLN, tabs []table) {
	T, r := d.tr.T, d.r
	title := v.Ref + T(" : ") + d.titleOf(v)
	multi := len(v.Projects) > 1
	bottom := d.Y + d.H - 2*pptx.LineH(szNote) - in/10
	capH := pptx.LineH(szText) + in/16
	full := T("Liste complète : rapport, {ref}.", "ref", v.Ref)
	if r.Annexed(v) {
		full = T("Liste complète : rapport, {ref}, et classeur annexe {file}.", "ref", v.Ref, "file", r.AnnexFile(v))
	}
	type page struct {
		s    *pptx.Slide
		more int // lignes hors du rapport Word
	}
	var pages []*page
	closePage := func() {
		pg := pages[len(pages)-1]
		var notes []string
		switch {
		case pg.more == 1:
			notes = append(notes, T("Une autre ligne n'est pas reprise ici."))
		case pg.more != 0:
			notes = append(notes, T("{n} autres lignes ne sont pas reprises ici.", "n", pg.more))
		}
		d.note(pg.s, append(notes, full))
	}
	y := d.Y
	for i, g := range v.Checks {
		tb := tabs[i]
		if len(tb.shown) == 0 {
			continue
		}
		widths, rows := d.evidenceRows(tb.shown, multi)
		if rows == nil {
			continue
		}
		label := vln.Str(g[0].R, "id") + " – " + r.gapLabel(v, g[0].R)
		head, body, part := rows[0], rows[1:], 0
		for len(body) > 0 {
			// nouvelle diapositive si le titre du tableau, son en-tête et une ligne ne tiennent plus
			if len(pages) == 0 || y > d.Y && y+capH+head.h+body[0].h > bottom {
				t := title
				if len(pages) > 0 {
					closePage()
					t = T("{title} (suite)", "title", title)
				}
				pages = append(pages, &page{s: d.contentSlide(T("Annexes : preuves"), t, 0)})
				y = d.Y
			}
			pg := pages[len(pages)-1]
			if part == 0 {
				pg.more += tb.hidden
			}
			capT := label
			if part > 0 {
				capT = T("{title} (suite)", "title", label)
			}
			d.text(pg.s, d.X, y, d.W, capH, p0(d.run(capT, pptx.RunOpt{Sz: szText, Color: dBrand, Font: headFont})), "t")
			y += capH
			cells, hs := [][]pptx.Cell{head.cells, body[0].cells}, []int{head.h, body[0].h}
			used := head.h + body[0].h
			for _, row := range body[1:] {
				if y+used+row.h > bottom {
					break
				}
				cells = append(cells, row.cells)
				hs = append(hs, row.h)
				used += row.h
			}
			pg.s.Table(d.X, y, widths, cells, hs, "Evidence")
			body, part = body[len(cells)-1:], part+1
			y += used + dGap/2
		}
	}
	if len(pages) > 0 {
		closePage()
	}
}

// ------------------------------------------------------------- écriture

// Parts : parties du support et leur ordre dans l'archive.
func (d *Deck) Parts() (map[string][]byte, []string) {
	T, r := d.tr.T, d.r
	d.build()
	title := T("Audit de sécurité Google Cloud") + " · " + T("Restitution intermédiaire")
	subject := T("Revue de configuration de sécurité de {scope}", "scope", r.scope)
	date := j.Head(r.date, 10) + "T00:00:00Z"
	props := pptx.Props{Title: &title, Subject: &subject, Date: &date, Company: r.company}
	if a := r.authors(); a != "" {
		props.Author = &a
	}
	if d.t.CX*9 == d.t.CY*16 {
		props.Format = T("Grand écran")
	}
	return pptx.Build(d.t, d.slides, props)
}

// Write : support .pptx.
func (d *Deck) Write(path string) error {
	parts, order := d.Parts()
	return pptx.Write(path, parts, order)
}
