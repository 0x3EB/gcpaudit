// Package pptx : écriture d'une présentation PowerPoint (OOXML) sans dépendance externe (gcpaudit/pptx.py).
//
// Le modèle facultatif (.pptx, .potx, .potm) fournit le masque, les dispositions, le thème (couleurs, polices) et les
// propriétés du document ; ses diapositives d'exemple et ce qu'elles seules utilisent (notes, graphiques, images) sont
// retirées, les macros aussi. Les diapositives produites reposent sur ses dispositions, reconnues par leur nom ou leur
// type (couverture, sommaire, intercalaire, titre seul, page de fin) et remplissent leurs espaces réservés ; le reste
// est dessiné (formes, tableaux) dans la zone de contenu du masque. Sans modèle, un modèle neutre intégré est utilisé.
// Les parties XML sont traitées comme du texte, comme pour le rapport Word.
package pptx

import (
	"archive/zip"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"gcpaudit/internal/docx"
)

const (
	EMU     = 914400 // par pouce
	PT      = 12700  // EMU par point
	Char    = 66     // largeur moyenne d'un caractère, en EMU par centième de point (0,52 em)
	SlideW  = 12192000
	SlideH  = 6858000
	relNS   = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/"
	pkgRel  = "http://schemas.openxmlformats.org/package/2006/relationships"
	ns      = `xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"`
	head    = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n"
	presCT  = "application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"
	slideCT = "application/vnd.openxmlformats-officedocument.presentationml.slide+xml"
	appCT   = "application/vnd.openxmlformats-officedocument.extended-properties+xml"
	// sections (p14:sectionLst) : diapositives retirées
	sectionsExt = "{521415D9-36F7-43E2-AB2F-B90AF26B5E84}"
	Font        = "Aptos"
	FontHead    = "Aptos SemiBold"
	// Symbol : symboles de l'effort (¢ plein, £ vide), comme dans le rapport Word
	Symbol = "Wingdings 2"
	// Border : bordures des tableaux
	Border = "C0C0C0"
	// Shadow : ombre portée légère (repère du niveau de risque)
	Shadow = `<a:effectLst><a:outerShdw blurRad="177800" dist="127000" dir="5400000" algn="t" rotWithShape="0">` +
		`<a:srgbClr val="000000"><a:alpha val="15000"/></a:srgbClr></a:outerShdw></a:effectLst>`
)

// CellMar : marges des cellules : gauche et droite, haut et bas (EMU).
var CellMar = [2]int{72000, 36000}

// roleWords : rôles des dispositions : mots du nom (minuscules, sans accents ni ponctuation) par ordre de préférence.
var roleWords = map[string][]string{
	"cover":    {"cover", "couverture", "title slide", "diapositive de titre", "page de garde"},
	"agenda":   {"agenda", "sommaire", "table of contents", "contents", "ordre du jour"},
	"divider":  {"chapter", "chapitre", "section header", "en tete de section", "divider", "intercalaire", "section"},
	"content":  {"headline only", "title only", "titre seul", "titre uniquement"},
	"end":      {"end page", "page de fin", "closing", "thank you", "merci", "end"},
	"context":  {"context stakes", "contexte enjeux", "context", "contexte"},
	"contacts": {"contacts", "contact"},
}

var roleTypes = map[string]string{"cover": "title", "divider": "secHead", "content": "titleOnly"}

var (
	fold     = strings.NewReplacer("à", "a", "â", "a", "ä", "a", "é", "e", "è", "e", "ê", "e", "ë", "e", "î", "i", "ï", "i", "ô", "o", "ö", "o", "ù", "u", "û", "u", "ü", "u", "ç", "c", "œ", "o", "æ", "a")
	wordRe   = regexp.MustCompile(`[a-z0-9]+`)
	spRe     = regexp.MustCompile(`(?s)<p:sp\b[^>]*>(.*?)</p:sp>`)
	phRe     = regexp.MustCompile(`<p:ph\b[^>]*>`)
	nvNameRe = regexp.MustCompile(`<p:cNvPr\b[^>]*\bname="([^"]*)"`)
	spPrRe   = regexp.MustCompile(`(?s)<p:spPr\b[^>]*>(.*?)</p:spPr>`)
	frameRe  = regexp.MustCompile(`<a:off x="(-?\d+)" y="(-?\d+)"\s*/>\s*<a:ext cx="(\d+)" cy="(\d+)"\s*/>`)
	cSldRe   = regexp.MustCompile(`<p:cSld\b[^>]*\bname="([^"]*)"`)
	layRe    = regexp.MustCompile(`<p:sldLayout\b[^>]*>`)
	sldSzRe  = regexp.MustCompile(`<p:sldSz\b[^>]*>`)
	masterRe = regexp.MustCompile(`<p:sldMasterId\b[^>]*\br:id="([^"]+)"`)
	layIDRe  = regexp.MustCompile(`<p:sldLayoutId\b[^>]*\br:id="([^"]+)"`)
	relRe    = regexp.MustCompile(`<Relationship\b[^>]*>`)
	presOvRe = regexp.MustCompile(`(<Override\b[^>]*\bPartName="/ppt/presentation\.xml"[^>]*\bContentType=")[^"]*(")`)
	vbaRe    = regexp.MustCompile(`^ppt/(vbaProject\.bin|vbaData\.xml|_rels/vbaProject\.bin\.rels)$`)
	vbaOvRe  = regexp.MustCompile(`<Override\b[^>]*\bPartName="/ppt/vba(?:Project\.bin|Data\.xml)"[^>]*/>`)
	vbaDefRe = regexp.MustCompile(`<Default\b[^>]*\bContentType="application/vnd\.ms-office\.vbaProject"[^>]*/>`)
	vbaRelRe = regexp.MustCompile(`<Relationship\b[^>]*\bType="[^"]*/vbaProject"[^>]*/>`)
	sldRelRe = regexp.MustCompile(`<Relationship\b[^>]*\bType="[^"]*/relationships/slide"[^>]*/>`)
	sldLstRe = regexp.MustCompile(`(?s)<p:sldIdLst\s*/>|<p:sldIdLst>.*?</p:sldIdLst>`)
	custRe   = regexp.MustCompile(`(?s)<p:custShowLst\s*/>|<p:custShowLst>.*?</p:custShowLst>`)
	secRe    = regexp.MustCompile(`(?s)<p:ext uri="` + regexp.QuoteMeta(sectionsExt) + `">.*?</p:ext>`)
	extLstRe = regexp.MustCompile(`<p:extLst>\s*</p:extLst>`)
	slidePRe = regexp.MustCompile(`^ppt/slides/(_rels/)?slide\d+\.xml(\.rels)?$`)
	relsRe   = regexp.MustCompile(`^(.*?)_rels/([^/]*)\.rels$`)
	ovRe     = regexp.MustCompile(`<Override\b[^>]*\bPartName="/([^"]+)"[^>]*/>`)
	ridRe    = regexp.MustCompile(`\bId="rId(\d+)"`)
	customRe = regexp.MustCompile(`^customXml/item\d+\.xml$`)
	boldRe   = regexp.MustCompile(`\*\*(.+?)\*\*`)
	hexRe    = regexp.MustCompile(`^[0-9A-Fa-f]{6}$`)
)

// Words : nom d'une disposition ramené à ses mots : « Cover full blue – without picture » -> « cover full blue
// without picture ».
func Words(name string) string {
	return strings.Join(wordRe.FindAllString(fold.Replace(strings.ToLower(name)), -1), " ")
}

var (
	attrMu  sync.Mutex
	attrRes = map[string]*regexp.Regexp{}
)

// attrRe : motif d'un attribut (compilé une fois).
func attrRe(name string) *regexp.Regexp {
	attrMu.Lock()
	defer attrMu.Unlock()
	re, ok := attrRes[name]
	if !ok {
		re = regexp.MustCompile(`\b` + name + `="([^"]*)"`)
		attrRes[name] = re
	}
	return re
}

func attr(tag, name, def string) string {
	m := attrRe(name).FindStringSubmatch(tag)
	if m == nil {
		return def
	}
	return docx.Unesc(m[1])
}

func hasAttr(tag, name string) bool { return attrRe(name).MatchString(tag) }

// Frame : position et taille (EMU).
type Frame struct{ X, Y, W, H int }

type Placeholder struct {
	Type, Idx, Name string
	attrs           string // type, orientation, taille et index de celui de la disposition
	Frame           Frame
	hasFrame        bool
}

func (p *Placeholder) textLike() bool {
	switch p.Type {
	case "body", "obj", "subTitle", "title", "ctrTitle":
		return true
	}
	return false
}

func isTitle(t string) bool { return t == "title" || t == "ctrTitle" }

func placeholders(xml string) []*Placeholder {
	var out []*Placeholder
	for _, m := range spRe.FindAllStringSubmatch(xml, -1) {
		body := m[1]
		tag := phRe.FindString(body)
		if tag == "" {
			continue
		}
		p := &Placeholder{Type: attr(tag, "type", "obj"), Idx: attr(tag, "idx", "0")}
		if n := nvNameRe.FindStringSubmatch(body); n != nil {
			p.Name = docx.Unesc(n[1])
		}
		var keep []string
		for _, k := range []string{"type", "orient", "sz", "idx"} {
			if hasAttr(tag, k) {
				keep = append(keep, k+`="`+attr(tag, k, "")+`"`)
			}
		}
		if len(keep) > 0 {
			p.attrs = " " + strings.Join(keep, " ")
		}
		if sp := spPrRe.FindStringSubmatch(body); sp != nil {
			if f := frameRe.FindStringSubmatch(sp[1]); f != nil {
				p.Frame = Frame{atoi(f[1]), atoi(f[2]), atoi(f[3]), atoi(f[4])}
				p.hasFrame = true
			}
		}
		out = append(out, p)
	}
	return out
}

func atoi(s string) int {
	n, _ := strconv.Atoi(s)
	return n
}

type Layout struct {
	Path, Name, Type string
	Phs              []*Placeholder
	pics             int
}

func newLayout(path, xml string, master []*Placeholder) *Layout {
	l := &Layout{Path: path}
	if m := cSldRe.FindStringSubmatch(xml); m != nil {
		l.Name = docx.Unesc(m[1])
	}
	if root := layRe.FindString(xml); root != "" {
		l.Type = attr(root, "type", "")
	}
	l.Phs = placeholders(xml)
	for _, p := range l.Phs { // position héritée du masque (titre, corps)
		if p.hasFrame {
			continue
		}
		var src *Placeholder
		for _, q := range master {
			if isTitle(q.Type) == isTitle(p.Type) && q.hasFrame {
				src = q
				break
			}
		}
		if src != nil {
			p.Frame = src.Frame
		}
		p.hasFrame = true
	}
	for _, p := range l.Phs {
		if p.Type == "pic" {
			l.pics++
		}
	}
	return l
}

func (l *Layout) Title() *Placeholder {
	for _, p := range l.Phs {
		if isTitle(p.Type) {
			return p
		}
	}
	return nil
}

// Texts : espaces réservés de texte autres que le titre, de haut en bas puis de gauche à droite.
func (l *Layout) Texts() []*Placeholder {
	var out []*Placeholder
	for _, p := range l.Phs {
		if p.textLike() && !isTitle(p.Type) {
			out = append(out, p)
		}
	}
	sortStable(out, func(a, b *Placeholder) bool {
		if a.Frame.Y != b.Frame.Y {
			return a.Frame.Y < b.Frame.Y
		}
		return a.Frame.X < b.Frame.X
	})
	return out
}

// sortStable : tri par insertion (stable, comme sorted Python).
func sortStable[T any](xs []T, less func(a, b T) bool) {
	for i := 1; i < len(xs); i++ {
		for k := i; k > 0 && less(xs[k], xs[k-1]); k-- {
			xs[k], xs[k-1] = xs[k-1], xs[k]
		}
	}
}

// SortStable : tri stable exporté (contenu du support).
func SortStable[T any](xs []T, less func(a, b T) bool) { sortStable(xs, less) }

type Template struct {
	Parts     map[string][]byte
	Order     []string
	CX, CY    int
	master    string
	masterPhs []*Placeholder
	Layouts   []*Layout
	Frame     Frame // zone de contenu : corps du masque
}

func NewTemplate(path string) (*Template, error) {
	t := &Template{Parts: map[string][]byte{}}
	if path != "" {
		z, err := zip.OpenReader(path)
		if err != nil {
			return nil, err
		}
		defer z.Close()
		for _, f := range z.File {
			if strings.HasSuffix(f.Name, "/") {
				continue
			}
			rc, err := f.Open()
			if err != nil {
				return nil, err
			}
			data, err := io.ReadAll(rc)
			rc.Close()
			if err != nil {
				return nil, err
			}
			t.Order = append(t.Order, f.Name)
			t.Parts[f.Name] = data
		}
	} else {
		for _, n := range BuiltinOrder {
			t.Order = append(t.Order, n)
			t.Parts[n] = []byte(Builtin[n])
		}
	}
	if _, ok := t.Parts["ppt/presentation.xml"]; !ok {
		return nil, fmt.Errorf("modèle PowerPoint invalide : ppt/presentation.xml absent")
	}
	if _, ok := t.Parts["[Content_Types].xml"]; !ok {
		return nil, fmt.Errorf("modèle PowerPoint invalide : [Content_Types].xml absent")
	}
	t.asPresentation()
	t.dropSlides()
	pres := t.Text("ppt/presentation.xml")
	t.CX, t.CY = SlideW, SlideH
	if m := sldSzRe.FindString(pres); m != "" {
		if v := attr(m, "cx", ""); v != "" {
			t.CX = atoi(v)
		}
		if v := attr(m, "cy", ""); v != "" {
			t.CY = atoi(v)
		}
	}
	prels := t.rels("ppt/presentation.xml")
	mid := masterRe.FindStringSubmatch(pres)
	if mid == nil || prels[mid[1]] == "" {
		return nil, fmt.Errorf("modèle PowerPoint invalide : masque des diapositives introuvable")
	}
	t.master = prels[mid[1]]
	if _, ok := t.Parts[t.master]; !ok {
		return nil, fmt.Errorf("modèle PowerPoint invalide : masque des diapositives introuvable")
	}
	mx := t.Text(t.master)
	t.masterPhs = placeholders(mx)
	mrels := t.rels(t.master)
	for _, m := range layIDRe.FindAllStringSubmatch(mx, -1) {
		p, ok := mrels[m[1]]
		if !ok {
			continue
		}
		if _, ok := t.Parts[p]; ok {
			t.Layouts = append(t.Layouts, newLayout(p, t.Text(p), t.masterPhs))
		}
	}
	if len(t.Layouts) == 0 {
		return nil, fmt.Errorf("modèle PowerPoint invalide : aucune disposition")
	}
	w := t.CX / 24
	t.Frame = Frame{w, t.CY / 5, t.CX - 2*w, t.CY * 7 / 10}
	for _, p := range t.masterPhs {
		if (p.Type == "body" || p.Type == "obj") && p.hasFrame {
			t.Frame = p.Frame
			break
		}
	}
	return t, nil
}

func (t *Template) Text(name string) string { return string(t.Parts[name]) }

// relsPath : partie des relations d'une partie.
func relsPath(part string) string {
	d, b := split(part)
	if d == "" {
		return "_rels/" + b + ".rels"
	}
	return d + "/_rels/" + b + ".rels"
}

func split(p string) (string, string) {
	i := strings.LastIndex(p, "/")
	if i < 0 {
		return "", p
	}
	return p[:i], p[i+1:]
}

func resolve(dir, target string) string {
	if strings.HasPrefix(target, "/") {
		return strings.TrimLeft(target, "/")
	}
	if dir == "" {
		return docx.PyNormpath(target)
	}
	return docx.PyNormpath(dir + "/" + target)
}

// rels : relations internes d'une partie : {rId: partie visée}.
func (t *Template) rels(part string) map[string]string {
	out := map[string]string{}
	x, ok := t.Parts[relsPath(part)]
	if !ok {
		return out
	}
	d, _ := split(part)
	for _, r := range relRe.FindAllString(string(x), -1) {
		if strings.Contains(r, `TargetMode="External"`) {
			continue
		}
		out[attr(r, "Id", "")] = resolve(d, attr(r, "Target", ""))
	}
	return out
}

// asPresentation : modèle .potx / .potm, présentation .pptm : présentation .pptx sans macro.
func (t *Template) asPresentation() {
	ct := t.Text("[Content_Types].xml")
	ct = presOvRe.ReplaceAllString(ct, "${1}"+presCT+"${2}")
	for _, n := range append([]string{}, t.Order...) {
		if vbaRe.MatchString(n) {
			delete(t.Parts, n)
		}
	}
	ct = vbaOvRe.ReplaceAllLiteralString(ct, "")
	ct = vbaDefRe.ReplaceAllLiteralString(ct, "")
	t.Parts["[Content_Types].xml"] = []byte(ct)
	rk := "ppt/_rels/presentation.xml.rels"
	if x, ok := t.Parts[rk]; ok {
		t.Parts[rk] = []byte(vbaRelRe.ReplaceAllLiteralString(string(x), ""))
	}
	t.filterOrder()
}

func (t *Template) filterOrder() {
	var o []string
	for _, n := range t.Order {
		if _, ok := t.Parts[n]; ok {
			o = append(o, n)
		}
	}
	t.Order = o
}

// dropSlides : diapositives d'exemple du modèle retirées, avec leurs sections et diaporamas personnalisés, puis ce
// qu'elles seules utilisaient (notes, graphiques, images, étiquettes).
func (t *Template) dropSlides() {
	rk := "ppt/_rels/presentation.xml.rels"
	if x, ok := t.Parts[rk]; ok {
		t.Parts[rk] = []byte(sldRelRe.ReplaceAllLiteralString(string(x), ""))
	}
	pres := t.Text("ppt/presentation.xml")
	pres = sldLstRe.ReplaceAllLiteralString(pres, "")
	pres = custRe.ReplaceAllLiteralString(pres, "")
	pres = secRe.ReplaceAllLiteralString(pres, "")
	pres = extLstRe.ReplaceAllLiteralString(pres, "")
	t.Parts["ppt/presentation.xml"] = []byte(pres)
	for _, n := range append([]string{}, t.Order...) {
		if slidePRe.MatchString(n) {
			delete(t.Parts, n)
		}
	}
	dropUnreachable(t.Parts)
	t.filterOrder()
}

// Role : disposition d'un rôle : nommée par la fiche de mission (deck_layouts), sinon reconnue par son nom ou son
// type ; parmi plusieurs, la moins chargée d'images, et pour la page de fin celle qui partage le plus de mots avec la
// couverture (même déclinaison de couleur). nil : aucune.
func (t *Template) Role(role string, forced map[string]string, cover *Layout) (*Layout, error) {
	if want := forced[role]; want != "" {
		for _, l := range t.Layouts {
			if l.Name == want {
				return l, nil
			}
		}
		var names []string
		for _, l := range t.Layouts {
			names = append(names, l.Name)
		}
		return nil, fmt.Errorf("fiche de mission, « deck_layouts » / %s : disposition « %s » absente du modèle (parmi : %s)",
			role, want, strings.Join(names, ", "))
	}
	type cand struct {
		key [5]int
		l   *Layout
	}
	var best *cand
	for i, l := range t.Layouts {
		w := " " + Words(l.Name) + " "
		rank := -1
		for k, kw := range roleWords[role] {
			if strings.Contains(w, " "+kw+" ") {
				rank = k
				break
			}
		}
		if rank < 0 && roleTypes[role] != "" && l.Type == roleTypes[role] {
			rank = len(roleWords[role])
		}
		if rank < 0 {
			continue
		}
		if (role == "cover" || role == "divider" || role == "content" || role == "agenda" || role == "context") &&
			l.Title() == nil {
			continue
		}
		if (role == "context" && len(l.Texts()) < 4) || (role == "contacts" && len(l.Texts()) < 2) {
			continue
		}
		if role == "cover" && l.Type == "titleOnly" {
			continue
		}
		shared := 0
		if (role == "end" || role == "contacts") && cover != nil {
			cw := map[string]bool{}
			for _, x := range strings.Fields(Words(cover.Name)) {
				cw[x] = true
			}
			seen := map[string]bool{}
			for _, x := range strings.Fields(Words(l.Name)) {
				if cw[x] && !seen[x] {
					seen[x] = true
					shared--
				}
			}
		}
		phs := 0
		if role == "content" {
			phs = len(l.Phs)
		}
		c := &cand{[5]int{rank, l.pics, shared, phs, i}, l}
		if best == nil || less5(c.key, best.key) {
			best = c
		}
	}
	if best != nil {
		return best.l, nil
	}
	if role == "content" { // disposition avec un titre et le moins d'autres espaces réservés
		var pick *Layout
		n := 0
		for _, l := range t.Layouts {
			if l.Title() != nil && (pick == nil || len(l.Phs) < n) {
				pick, n = l, len(l.Phs)
			}
		}
		if pick == nil {
			pick = t.Layouts[0]
		}
		return pick, nil
	}
	return nil, nil
}

func less5(a, b [5]int) bool {
	for i := range a {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return false
}

// dropUnreachable : parties que plus aucune relation ne vise, depuis la racine du paquet (_rels/.rels), et types de
// contenu des parties retirées.
func dropUnreachable(parts map[string][]byte) {
	seen := map[string]bool{}
	todo := []string{"_rels/.rels"}
	for len(todo) > 0 {
		rk := todo[len(todo)-1]
		todo = todo[:len(todo)-1]
		data, ok := parts[rk]
		if seen[rk] || !ok {
			continue
		}
		seen[rk] = true
		m := relsRe.FindStringSubmatch(rk)
		srcDir := strings.TrimRight(m[1], "/")
		for _, r := range relRe.FindAllString(string(data), -1) {
			if strings.Contains(r, `TargetMode="External"`) {
				continue
			}
			p := resolve(srcDir, attr(r, "Target", ""))
			if _, ok := parts[p]; ok && !seen[p] {
				seen[p] = true
				todo = append(todo, relsPath(p))
			}
		}
	}
	for n := range parts {
		if n != "[Content_Types].xml" && !seen[n] {
			delete(parts, n)
		}
	}
	ct := string(parts["[Content_Types].xml"])
	ct = ovRe.ReplaceAllStringFunc(ct, func(o string) string {
		if _, ok := parts[ovRe.FindStringSubmatch(o)[1]]; ok {
			return o
		}
		return ""
	})
	parts["[Content_Types].xml"] = []byte(ct)
}

// ----------------------------------------------------------------- texte

// Lines : lignes estimées d'un texte (sauts de ligne compris) dans une largeur (EMU) à une taille (centièmes de
// point).
func Lines(text string, width, sz int) int {
	cpl := width / (sz * Char)
	if cpl < 1 {
		cpl = 1
	}
	n := 0
	for _, line := range strings.Split(text, "\n") {
		n += wrap(line, cpl)
	}
	return n
}

func wrap(line string, cpl int) int {
	count, cur := 1, 0
	for _, w := range strings.Split(line, " ") {
		k := utf8.RuneCountInString(w)
		if cur > 0 && cur+1+k <= cpl {
			cur += 1 + k
			continue
		}
		if cur > 0 {
			count++
		}
		if k > cpl {
			count += (k - 1) / cpl
		}
		switch {
		case k > cpl && k%cpl != 0:
			cur = k % cpl
		case k < cpl:
			cur = k
		default:
			cur = cpl
		}
	}
	return count
}

// LineH : hauteur d'une ligne (interligne simple) en EMU.
func LineH(sz int) int { return sz * PT * 6 / 500 }

func Height(text string, width, sz int) int { return Lines(text, width, sz) * LineH(sz) }

// Clr : couleur : « RRGGBB », ou couleur du thème du modèle (« bg2 », « accent3 »...), éventuellement éclaircie :
// « bg2:20:80 » (luminosité ramenée à 20 %, plus 80 %).
func Clr(color string) string {
	if hexRe.MatchString(color) {
		return `<a:srgbClr val="` + color + `"/>`
	}
	parts := strings.Split(color, ":")
	if len(parts) == 1 {
		return `<a:schemeClr val="` + color + `"/>`
	}
	return fmt.Sprintf(`<a:schemeClr val="%s"><a:lumMod val="%d"/><a:lumOff val="%d"/></a:schemeClr>`, parts[0],
		atoi(parts[1])*1000, atoi(parts[2])*1000)
}

// fontTag : police d'un run : « +mj-lt » (titres du thème), « +mn-lt » (texte du thème) ou police à symboles.
func fontTag(font string) string {
	if font == Symbol {
		return `<a:latin typeface="` + Symbol + `" panose="05020102010507070707" pitchFamily="18" charset="2"/>`
	}
	if font == "" {
		return ""
	}
	return `<a:latin typeface="` + font + `"/>`
}

// RunOpt : taille (centièmes de point), gras, italique, couleur, langue, police ; couleur des passages en gras d'un
// texte rédigé (Rich).
type RunOpt struct {
	Sz                           int
	B, I                         bool
	Color, Lang, Font, BoldColor string
}

func Run(text string, o RunOpt) string {
	lang := o.Lang
	if lang == "" {
		lang = "fr-FR"
	}
	a := ` lang="` + lang + `"`
	if o.Sz != 0 {
		a += fmt.Sprintf(` sz="%d"`, o.Sz)
	}
	if o.B {
		a += ` b="1"`
	}
	if o.I {
		a += ` i="1"`
	}
	fill := ""
	if o.Color != "" {
		fill = `<a:solidFill>` + Clr(o.Color) + `</a:solidFill>`
	}
	return `<a:r><a:rPr` + a + ` dirty="0">` + fill + fontTag(o.Font) + `</a:rPr><a:t>` + docx.Esc(text) + `</a:t></a:r>`
}

// Rich : runs d'un texte rédigé par l'outil : les passages **entre doubles astérisques** en gras (dans la couleur
// BoldColor, s'il y en a une).
func Rich(text string, o RunOpt) string {
	var parts []string
	last := 0
	for _, m := range boldRe.FindAllStringSubmatchIndex(text, -1) {
		parts = append(parts, text[last:m[0]], text[m[2]:m[3]])
		last = m[1]
	}
	parts = append(parts, text[last:])
	var b strings.Builder
	for i, p := range parts {
		if p == "" {
			continue
		}
		ro := RunOpt{Sz: o.Sz, B: o.B || i%2 == 1, Color: o.Color, Lang: o.Lang}
		if i%2 == 1 && o.BoldColor != "" {
			ro.Color = o.BoldColor
		}
		b.WriteString(Run(p, ro))
	}
	return b.String()
}

// ParaOpt : alignement (l, ctr, r, just), espacements avant et après (centièmes de point, 0 : aucun), couleur de la
// puce ("" : sans puce).
type ParaOpt struct {
	Algn          string
	After, Before int
	Bullet        string
}

func Para(runs string, o ParaOpt) string {
	a := ""
	if o.Algn != "" {
		a = ` algn="` + o.Algn + `"`
	}
	if o.Bullet != "" {
		a = ` marL="228600" indent="-228600"` + a
	}
	sp := ""
	if o.Before != 0 {
		sp += fmt.Sprintf(`<a:spcBef><a:spcPts val="%d"/></a:spcBef>`, o.Before)
	}
	if o.After != 0 {
		sp += fmt.Sprintf(`<a:spcAft><a:spcPts val="%d"/></a:spcAft>`, o.After)
	}
	bu := ""
	if o.Bullet != "" {
		bu = `<a:buClr>` + Clr(o.Bullet) + `</a:buClr><a:buFont typeface="Arial"/><a:buChar char="•"/>`
	}
	ppr := ""
	if a != "" || sp != "" {
		ppr = "<a:pPr" + a + ">" + sp + bu + "</a:pPr>"
	}
	return "<a:p>" + ppr + runs + "</a:p>"
}

func Fill(color string) string {
	if color == "" {
		return "<a:noFill/>"
	}
	return `<a:solidFill>` + Clr(color) + `</a:solidFill>`
}

func line(color string, w int) string {
	if color == "" {
		return "<a:ln><a:noFill/></a:ln>"
	}
	return fmt.Sprintf(`<a:ln w="%d">%s</a:ln>`, w, Fill(color))
}

type Slide struct {
	Layout *Layout
	shapes []string
	next   int
}

func NewSlide(l *Layout) *Slide { return &Slide{Layout: l, next: 2} }

func (s *Slide) id() int {
	i := s.next
	s.next++
	return i
}

// Placeholder : espace réservé de la disposition, à sa place (frame nil) ou à une autre.
func (s *Slide) Placeholder(ph *Placeholder, paras string, frame *Frame) {
	i := s.id()
	name := ph.Name
	if name == "" {
		name = "Placeholder"
	}
	sp := "<p:spPr/>"
	if frame != nil {
		sp = fmt.Sprintf(`<p:spPr><a:xfrm><a:off x="%d" y="%d"/><a:ext cx="%d" cy="%d"/></a:xfrm></p:spPr>`,
			frame.X, frame.Y, frame.W, frame.H)
	}
	s.shapes = append(s.shapes, fmt.Sprintf(`<p:sp><p:nvSpPr><p:cNvPr id="%d" name="%s %d"/><p:cNvSpPr>`+
		`<a:spLocks noGrp="1"/></p:cNvSpPr><p:nvPr><p:ph%s/></p:nvPr></p:nvSpPr>%s`+
		`<p:txBody><a:bodyPr/><a:lstStyle/>%s</p:txBody></p:sp>`, i, docx.Esc(name), i, ph.attrs, sp, paras))
}

// ShapeOpt : fond, trait (et son épaisseur, 12700 par défaut), forme prédéfinie (rect par défaut), ancrage (t par
// défaut), marges intérieures (nil : celles de PowerPoint), nom, ajustements, orientation du texte, effets.
type ShapeOpt struct {
	BG, LN, Geom, Anchor, Name, Adj, Vert, Fx string
	Ins                                       *[4]int
	LW                                        int
}

// Shape : forme (rectangle, rectangle arrondi, ellipse, pentagone...) ou zone de texte (sans fond ni trait).
func (s *Slide) Shape(x, y, w, h int, paras string, o ShapeOpt) {
	i := s.id()
	geom, anchor, name := o.Geom, o.Anchor, o.Name
	if geom == "" {
		geom = "rect"
	}
	if anchor == "" {
		anchor = "t"
	}
	if name == "" {
		name = "Shape"
	}
	lw := o.LW
	if lw == 0 {
		lw = 12700
	}
	ins := [4]int{91440, 45720, 91440, 45720}
	if o.Ins != nil {
		ins = *o.Ins
	}
	nv := "<p:cNvSpPr/>"
	if o.BG == "" && o.LN == "" && geom == "rect" {
		nv = `<p:cNvSpPr txBox="1"/>`
	}
	v := ""
	if o.Vert != "" {
		v = ` vert="` + o.Vert + `"`
	}
	if paras == "" {
		paras = "<a:p/>"
	}
	body := fmt.Sprintf(`<a:bodyPr%s wrap="square" lIns="%d" tIns="%d" rIns="%d" bIns="%d" rtlCol="0" anchor="%s">`+
		`<a:noAutofit/></a:bodyPr><a:lstStyle/>%s`, v, ins[0], ins[1], ins[2], ins[3], anchor, paras)
	s.shapes = append(s.shapes, fmt.Sprintf(`<p:sp><p:nvSpPr><p:cNvPr id="%d" name="%s %d"/>%s<p:nvPr/></p:nvSpPr><p:spPr>`+
		`<a:xfrm><a:off x="%d" y="%d"/><a:ext cx="%d" cy="%d"/></a:xfrm><a:prstGeom prst="%s">`+
		`<a:avLst>%s</a:avLst></a:prstGeom>%s%s</p:spPr><p:txBody>%s</p:txBody></p:sp>`,
		i, docx.Esc(name), i, nv, x, y, w, h, geom, o.Adj, Fill(o.BG), line(o.LN, lw)+o.Fx, body))
}

// Cell : paragraphes et fond d'une cellule de tableau.
type Cell struct{ Paras, BG string }

// Table : tableau : bordures fines grises, texte centré verticalement, sans style de tableau (fonds explicites) ;
// heights : hauteur de chaque ligne (EMU).
func (s *Slide) Table(x, y int, widths []int, rows [][]Cell, heights []int, name string) {
	i := s.id()
	if name == "" {
		name = "Table"
	}
	var border, grid, trs strings.Builder
	for _, side := range []string{"lnL", "lnR", "lnT", "lnB"} {
		border.WriteString(`<a:` + side + ` w="12700">` + Fill(Border) + `</a:` + side + `>`)
	}
	total, th := 0, 0
	for _, w := range widths {
		grid.WriteString(fmt.Sprintf(`<a:gridCol w="%d"/>`, w))
		total += w
	}
	for _, h := range heights {
		th += h
	}
	for k, row := range rows {
		if k >= len(heights) {
			break
		}
		trs.WriteString(fmt.Sprintf(`<a:tr h="%d">`, heights[k]))
		for _, c := range row {
			trs.WriteString(fmt.Sprintf(`<a:tc><a:txBody><a:bodyPr/><a:lstStyle/>%s</a:txBody><a:tcPr marL="%d" `+
				`marR="%d" marT="%d" marB="%d" anchor="ctr">%s%s</a:tcPr></a:tc>`, c.Paras, CellMar[0], CellMar[0],
				CellMar[1], CellMar[1], border.String(), Fill(c.BG)))
		}
		trs.WriteString(`</a:tr>`)
	}
	s.shapes = append(s.shapes, fmt.Sprintf(`<p:graphicFrame><p:nvGraphicFramePr><p:cNvPr id="%d" name="%s %d"/><p:cNvGraphicFramePr>`+
		`<a:graphicFrameLocks noGrp="1"/></p:cNvGraphicFramePr><p:nvPr/></p:nvGraphicFramePr><p:xfrm>`+
		`<a:off x="%d" y="%d"/><a:ext cx="%d" cy="%d"/></p:xfrm><a:graphic>`+
		`<a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/table"><a:tbl>`+
		`<a:tblPr firstRow="1"><a:effectLst/></a:tblPr><a:tblGrid>%s</a:tblGrid>%s</a:tbl></a:graphicData></a:graphic>`+
		`</p:graphicFrame>`, i, docx.Esc(name), i, x, y, total, th, grid.String(), trs.String()))
}

func (s *Slide) XML() string {
	return head + `<p:sld ` + ns + `><p:cSld><p:spTree><p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/>` +
		`<p:nvPr/></p:nvGrpSpPr><p:grpSpPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="0" cy="0"/>` +
		`<a:chOff x="0" y="0"/><a:chExt cx="0" cy="0"/></a:xfrm></p:grpSpPr>` + strings.Join(s.shapes, "") +
		`</p:spTree></p:cSld><p:clrMapOvr><a:masterClrMapping/></p:clrMapOvr></p:sld>`
}

// Props : propriétés du document (nil : inchangée).
type Props struct {
	Title, Author, Subject, Date *string
	Company, Format              string
}

// relpath : posixpath.relpath(target, start) entre deux parties du paquet.
func relpath(target, start string) string {
	t, s := strings.Split(target, "/"), strings.Split(start, "/")
	i := 0
	for i < len(t) && i < len(s) && t[i] == s[i] {
		i++
	}
	var out []string
	for range s[i:] {
		out = append(out, "..")
	}
	out = append(out, t[i:]...)
	if len(out) == 0 {
		return "."
	}
	return strings.Join(out, "/")
}

// Build : paquet de la présentation : parties du modèle (sans ses diapositives) et diapositives produites, et l'ordre
// des parties dans l'archive.
func Build(t *Template, slides []*Slide, props Props) (map[string][]byte, []string) {
	parts := map[string][]byte{}
	for k, v := range t.Parts {
		parts[k] = v
	}
	order := append([]string{}, t.Order...)
	ct := string(parts["[Content_Types].xml"])
	rk := "ppt/_rels/presentation.xml.rels"
	prels := head + `<Relationships xmlns="` + pkgRel + `"></Relationships>`
	if x, ok := parts[rk]; ok {
		prels = string(x)
	}
	nxt := 0
	for _, m := range ridRe.FindAllStringSubmatch(prels, -1) {
		if n := atoi(m[1]); n > nxt {
			nxt = n
		}
	}
	nxt++
	var ids, rels strings.Builder
	for k0, s := range slides {
		k := k0 + 1
		name := fmt.Sprintf("ppt/slides/slide%d.xml", k)
		parts[name] = []byte(s.XML())
		rn := fmt.Sprintf("ppt/slides/_rels/slide%d.xml.rels", k)
		order = append(order, name, rn)
		parts[rn] = []byte(head + `<Relationships xmlns="` + pkgRel + `"><Relationship Id="rId1" Type="` + relNS +
			`slideLayout" Target="` + relpath(s.Layout.Path, "ppt/slides") + `"/></Relationships>`)
		ct = strings.ReplaceAll(ct, "</Types>", `<Override PartName="/`+name+`" ContentType="`+slideCT+`"/></Types>`)
		rid := fmt.Sprintf("rId%d", nxt+k-1)
		rels.WriteString(`<Relationship Id="` + rid + `" Type="` + relNS + `slide" Target="slides/slide` + strconv.Itoa(k) + `.xml"/>`)
		ids.WriteString(fmt.Sprintf(`<p:sldId id="%d" r:id="%s"/>`, 255+k, rid))
	}
	parts[rk] = []byte(strings.ReplaceAll(prels, "</Relationships>", rels.String()+"</Relationships>"))
	pres := string(parts["ppt/presentation.xml"])
	lst := ""
	if len(slides) > 0 {
		lst = "<p:sldIdLst>" + ids.String() + "</p:sldIdLst>"
	}
	pres = strings.Replace(pres, "<p:sldSz", lst+"<p:sldSz", 1)
	parts["ppt/presentation.xml"] = []byte(pres)
	parts["docProps/app.xml"] = []byte(head + `<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties" ` +
		`xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes"><TotalTime>0</TotalTime>` +
		`<Application>Microsoft Office PowerPoint</Application><PresentationFormat>` + docx.Esc(props.Format) +
		`</PresentationFormat><Slides>` + strconv.Itoa(len(slides)) + `</Slides><Notes>0</Notes><HiddenSlides>0</HiddenSlides>` +
		`<Company>` + docx.Esc(props.Company) + `</Company><AppVersion>16.0000</AppVersion></Properties>`)
	if !contains(order, "docProps/app.xml") {
		order = append(order, "docProps/app.xml")
	}
	if !strings.Contains(ct, `PartName="/docProps/app.xml"`) {
		ct = strings.ReplaceAll(ct, "</Types>", `<Override PartName="/docProps/app.xml" ContentType="`+appCT+`"/></Types>`)
		if !contains(t.Order, "docProps/app.xml") {
			root := string(parts["_rels/.rels"])
			if !strings.Contains(root, "docProps/app.xml") {
				n := 0
				for _, m := range ridRe.FindAllStringSubmatch(root, -1) {
					if v := atoi(m[1]); v > n {
						n = v
					}
				}
				root = strings.ReplaceAll(root, "</Relationships>", fmt.Sprintf(`<Relationship Id="rId%d" Type="%sextended-properties" `+
					`Target="docProps/app.xml"/></Relationships>`, n+1, relNS))
				parts["_rels/.rels"] = []byte(root)
			}
		}
	}
	parts["[Content_Types].xml"] = []byte(ct)
	if x, ok := parts["docProps/core.xml"]; ok {
		parts["docProps/core.xml"] = []byte(docx.CoreProps(string(x), docx.Props{Title: props.Title,
			Author: props.Author, Subject: props.Subject, Date: props.Date}))
	}
	for _, name := range t.Order {
		if x, ok := parts[name]; ok && customRe.MatchString(name) && strings.Contains(string(x), "_dlc_DocId") {
			parts[name] = []byte(docx.StripSharepointIDs(string(x)))
		}
	}
	if x, ok := parts["docProps/custom.xml"]; ok {
		parts["docProps/custom.xml"] = []byte(docx.StripDocIDProps(string(x)))
	}
	return parts, order
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

// Write : archive .pptx (dates fixes : sortie reproductible), [Content_Types].xml d'abord.
func Write(path string, parts map[string][]byte, order []string) error {
	return docx.Write(path, &docx.Parts{M: parts}, order)
}
