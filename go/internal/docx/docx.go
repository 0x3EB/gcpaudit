// Package docx : écriture d'un document Word (OOXML) sans dépendance externe (portage de gcpaudit/docx.py).
//
// Le modèle .docx facultatif fournit les styles, la page de garde (éléments placés avant le premier titre de
// niveau 1), les en-têtes et pieds de page et les propriétés du document ; tout le reste du corps est produit par
// le code. Sans modèle, un modèle neutre intégré est utilisé (builtin_gen.go). Les parties XML sont traitées comme
// du texte (jamais réécrites par un analyseur XML) pour conserver intacts les espaces de noms et les extensions.
//
// Les positions sont des index d'octets (Python : de caractères) : les découpages tombent aux mêmes caractères.
package docx

import (
	"archive/zip"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"gcpaudit/internal/j"
)

const (
	HeaderFill = "451DC7"
	Accent     = "451DC7" // couleur d'accent : mises en valeur, titres et en-têtes de tableau
	BoxFill    = "EFEBFC" // fond de l'encadré (message clé d'une vulnérabilité) : teinte claire de la couleur d'accent
	BoxBar     = 24       // épaisseur du filet gauche de l'encadré (huitièmes de point)
	Font       = "Aptos"
	FontLight  = "Aptos Light"
	FontMono   = "Aptos Mono"
	DateToken  = "[DATE]"
)

// styleNames : clé interne -> noms de style possibles (minuscules), par ordre de préférence ; « nom* » : premier
// style de paragraphe dont le nom, sans les espaces, commence par ce préfixe (styles propres à un modèle).
var styleNames = []struct {
	key   string
	names []string
}{
	{"normal", []string{"normal"}}, {"title", []string{"title"}}, {"h1", []string{"heading 1"}},
	{"h2", []string{"heading 2"}}, {"h3", []string{"heading 3"}}, {"h4", []string{"heading 4"}},
	{"bullet", []string{"bulleted list*", "liste à puces*", "list bullet"}}, {"code", []string{"code", "plain text"}},
	{"cell", []string{"table text"}}, {"caption", []string{"titre tableau*", "table title*", "caption"}},
	{"toch", []string{"toc heading"}}, {"grid", []string{"table grid"}}, {"fn_text", []string{"footnote text"}},
	{"fn_ref", []string{"footnote reference"}},
}

// KV : couple ordonné (dictionnaire Python).
type KV struct{ K, V string }

var escaper = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;")

// Esc : texte -> XML : caractères interdits en XML 1.0 retirés (contrôles C0 -> espace : saut de ligne manuel copié
// depuis Word, séquence ANSI...), puis échappement. Sans ce filtre, Word refuse d'ouvrir le document.
func Esc(s string) string { return escaper.Replace(xmlClean(s)) }

// xmlBadC0 : contrôle C0 interdit en XML 1.0 (tabulation, saut de ligne et retour chariot permis).
func xmlBadC0(c rune) bool { return c < 0x20 && c != '\t' && c != '\n' && c != '\r' }

// xmlClean : _XML_BAD Python ([^\t\n\r\x20-\ud7ff\ue000-\ufffd\U00010000-\U0010ffff]) : contrôle C0 -> espace ;
// U+FFFE, U+FFFF et substituts retirés. Une chaîne Go ne contient pas de substitut isolé : son équivalent, un octet
// UTF-8 invalide (substitut encodé compris), est retiré de même.
func xmlClean(s string) string {
	bad := -1
	for i := 0; i < len(s) && bad < 0; {
		if c := s[i]; c < utf8.RuneSelf {
			if xmlBadC0(rune(c)) {
				bad = i
			}
			i++
			continue
		}
		r, n := utf8.DecodeRuneInString(s[i:])
		if (r == utf8.RuneError && n == 1) || r == 0xFFFE || r == 0xFFFF {
			bad = i
		}
		i += n
	}
	if bad < 0 {
		return s
	}
	var b strings.Builder
	b.WriteString(s[:bad])
	for i := bad; i < len(s); {
		r, n := utf8.DecodeRuneInString(s[i:])
		switch {
		case xmlBadC0(r):
			b.WriteByte(' ')
		case (r == utf8.RuneError && n == 1) || r == 0xFFFE || r == 0xFFFF:
		default:
			b.WriteString(s[i : i+n])
		}
		i += n
	}
	return b.String()
}

var (
	hexEnt = regexp.MustCompile(`&#x([0-9a-fA-F]+);`)
	decEnt = regexp.MustCompile(`&#([0-9]+);`)
)

func Unesc(s string) string {
	s = hexEnt.ReplaceAllStringFunc(s, func(m string) string {
		n, _ := strconv.ParseInt(m[3:len(m)-1], 16, 32)
		return string(rune(n))
	})
	s = decEnt.ReplaceAllStringFunc(s, func(m string) string {
		n, _ := strconv.ParseInt(m[2:len(m)-1], 10, 32)
		return string(rune(n))
	})
	// remplacements successifs de Python (&amp; en dernier) : équivalents à un remplacement en une passe, aucun
	// résultat ne pouvant former une entité traitée ensuite
	return strings.NewReplacer("&lt;", "<", "&gt;", ">", "&quot;", `"`, "&apos;", "'", "&amp;", "&").Replace(s)
}

// ------------------------------------------------------------------ analyse textuelle du XML

var tagRe = regexp.MustCompile(`<(/?)([\w:.-]+)((?:[^>"']|"[^"]*"|'[^']*')*?)(/?)>`)

type tag struct {
	start, end int
	close      bool
	name       string
	attrs      string
	self       bool
}

func tags(xml string, from int) []tag {
	idx := tagRe.FindAllStringSubmatchIndex(xml[from:], -1)
	out := make([]tag, len(idx))
	for i, m := range idx {
		out[i] = tag{start: m[0] + from, end: m[1] + from, close: m[3] > m[2], name: xml[from+m[4] : from+m[5]],
			attrs: xml[from+m[6] : from+m[7]], self: m[9] > m[8]}
	}
	return out
}

// TopLevel : éléments de premier niveau d'un fragment XML (le texte entre éléments est ignoré).
func TopLevel(body string) []string {
	var out []string
	depth, start := 0, 0
	for _, t := range tags(body, 0) {
		switch {
		case t.close:
			depth--
			if depth == 0 {
				out = append(out, body[start:t.end])
			}
		case t.self:
			if depth == 0 {
				out = append(out, body[t.start:t.end])
			}
		default:
			if depth == 0 {
				start = t.start
			}
			depth++
		}
	}
	return out
}

var (
	pPrRe    = regexp.MustCompile(`(?s)^<w:p\b[^>]*>\s*<w:pPr>(.*?)</w:pPr>`)
	pStyleRe = regexp.MustCompile(`<w:pStyle w:val="([^"]+)"`)
)

func PStyle(el string) string {
	m := pPrRe.FindStringSubmatch(el)
	if m == nil {
		return ""
	}
	s := pStyleRe.FindStringSubmatch(m[1])
	if s == nil {
		return ""
	}
	return s[1]
}

type lineKey struct{ para, line int }

type textNode struct {
	key       lineKey
	tagStart  int
	textStart int
	textEnd   int
}

var fldTypeRe = regexp.MustCompile(`w:fldCharType="(\w+)"`)

// textNodes : chaque w:t visible, avec sa ligne (paragraphe le plus proche, n° de ligne : w:br / w:cr séparent deux
// lignes). Les résultats de champs (date, numéro de page...) sont exclus : ils sont recalculés par Word.
func textNodes(xml string) []textNode {
	type ent struct {
		name string
		pos  int
	}
	var stack []ent
	var out []textNode
	var cur *textNode
	var fld []bool
	lines := map[int]int{}
	for _, t := range tags(xml, 0) {
		para := -1
		for i := len(stack) - 1; i >= 0; i-- {
			if stack[i].name == "w:p" {
				para = stack[i].pos
				break
			}
		}
		switch {
		case t.name == "w:fldChar":
			ft := ""
			if m := fldTypeRe.FindStringSubmatch(t.attrs); m != nil {
				ft = m[1]
			}
			switch {
			case ft == "begin":
				fld = append(fld, false)
			case ft == "separate" && len(fld) > 0:
				fld[len(fld)-1] = true
			case ft == "end" && len(fld) > 0:
				fld = fld[:len(fld)-1]
			}
		case (t.name == "w:br" || t.name == "w:cr") && t.self:
			lines[para]++
		case t.name == "w:t" && !t.close && !t.self:
			cur = nil
			anyF := false
			for _, f := range fld {
				anyF = anyF || f
			}
			if !anyF {
				cur = &textNode{key: lineKey{para, lines[para]}, tagStart: t.start, textStart: t.end}
			}
		case t.name == "w:t" && t.close && cur != nil:
			cur.textEnd = t.start
			out = append(out, *cur)
			cur = nil
		}
		if t.self {
			continue
		}
		if t.close {
			for len(stack) > 0 {
				n := stack[len(stack)-1].name
				stack = stack[:len(stack)-1]
				if n == t.name {
					break
				}
			}
		} else {
			stack = append(stack, ent{t.name, t.start})
		}
	}
	return out
}

// groupNodes : nœuds regroupés par ligne, dans l'ordre de première apparition.
func groupNodes(nodes []textNode) [][]textNode {
	pos := map[lineKey]int{}
	var groups [][]textNode
	for _, n := range nodes {
		i, ok := pos[n.key]
		if !ok {
			i = len(groups)
			pos[n.key] = i
			groups = append(groups, nil)
		}
		groups[i] = append(groups[i], n)
	}
	return groups
}

// byLen : clés triées par longueur décroissante (en caractères), ordre d'origine conservé à égalité.
func byLen(mapping []KV) []KV {
	out := append([]KV{}, mapping...)
	sort.SliceStable(out, func(a, b int) bool { return j.RuneLen(out[a].K) > j.RuneLen(out[b].K) })
	return out
}

var highlightRe = regexp.MustCompile(`<w:highlight w:val="[^"]*"/>`)

func lastRunStart(xml string, before int) int {
	return max(strings.LastIndex(xml[:before], "<w:r>"), strings.LastIndex(xml[:before], "<w:r "))
}

// ReplaceText : remplace des chaînes du texte visible, y compris réparties sur plusieurs runs ; le reste est conservé.
func ReplaceText(xml string, mapping []KV) string {
	var keys []KV
	for _, kv := range byLen(mapping) {
		if kv.K != "" && kv.K != kv.V {
			keys = append(keys, kv)
		}
	}
	if len(keys) == 0 {
		return xml
	}
	type edit struct {
		end  int
		text string
	}
	edits := map[int]edit{}
	for _, grp := range groupNodes(textNodes(xml)) {
		texts := make([]string, len(grp))
		for i, n := range grp {
			texts[i] = Unesc(xml[n.textStart:n.textEnd])
		}
		changed := map[int]bool{}
		for _, kv := range keys {
			pos := 0
			for {
				joined := strings.Join(texts, "")
				if pos > len(joined) {
					break
				}
				i := strings.Index(joined[pos:], kv.K)
				if i < 0 {
					break
				}
				i += pos
				type bound struct{ a, b int }
				bounds := make([]bound, len(texts))
				acc := 0
				for k, t := range texts {
					bounds[k] = bound{acc, acc + len(t)}
					acc += len(t)
				}
				jEnd := i + len(kv.K)
				i0, i1 := -1, -1
				for k, b := range bounds {
					if i0 < 0 && b.a <= i && i < b.b {
						i0 = k
					}
					if i1 < 0 && b.a < jEnd && jEnd <= b.b {
						i1 = k
					}
				}
				off0, off1 := i-bounds[i0].a, jEnd-bounds[i1].a
				if i0 == i1 {
					texts[i0] = texts[i0][:off0] + kv.V + texts[i0][off1:]
				} else {
					texts[i0] = texts[i0][:off0] + kv.V
					for k := i0 + 1; k < i1; k++ {
						texts[k] = ""
					}
					texts[i1] = texts[i1][off1:]
				}
				for k := i0; k <= i1; k++ {
					changed[k] = true
				}
				pos = i + len(kv.V)
			}
		}
		for k := range changed {
			edits[grp[k].tagStart] = edit{grp[k].textEnd, texts[k]}
		}
	}
	starts := make([]int, 0, len(edits))
	for s := range edits {
		starts = append(starts, s)
	}
	sort.Ints(starts)
	var b strings.Builder
	last := 0
	for _, ts := range starts {
		e := edits[ts]
		r0 := max(last, lastRunStart(xml, ts))
		b.WriteString(xml[last:r0])
		b.WriteString(highlightRe.ReplaceAllString(xml[r0:ts], "")) // marqueur du modèle surligné
		b.WriteString(`<w:t xml:space="preserve">` + Esc(e.text))
		last = e.end
	}
	b.WriteString(xml[last:])
	return b.String()
}

// RemoveEnclosing : supprime le plus externe des éléments <tag> qui contiennent chaque occurrence de marker.
func RemoveEnclosing(xml, marker, tagName string) string {
	for {
		i := strings.Index(xml, marker)
		if i < 0 {
			return xml
		}
		type ent struct {
			name string
			pos  int
		}
		var stack []ent
		for _, t := range tags(xml, 0) {
			if t.start >= i {
				break
			}
			if t.self {
				continue
			}
			if t.close {
				for len(stack) > 0 {
					n := stack[len(stack)-1].name
					stack = stack[:len(stack)-1]
					if n == t.name {
						break
					}
				}
			} else {
				stack = append(stack, ent{t.name, t.start})
			}
		}
		outer := -1
		for _, e := range stack {
			if e.name == tagName {
				outer = e.pos
				break
			}
		}
		if outer < 0 {
			return xml
		}
		depth, done := 0, false
		for _, t := range tags(xml, outer) {
			if t.name != tagName || t.self {
				continue
			}
			if t.close {
				depth--
			} else {
				depth++
			}
			if depth == 0 {
				xml = xml[:outer] + xml[t.end:]
				done = true
				break
			}
		}
		if !done {
			return xml
		}
	}
}

var (
	fldSimpleDateRe = regexp.MustCompile(`(?s)<w:fldSimple w:instr="\s*(?:DATE|TIME)\b[^"]*"[^>]*>.*?</w:fldSimple>`)
	fldBeginEndRe   = regexp.MustCompile(`w:fldCharType="(begin|end)"`)
	instrRe         = regexp.MustCompile(`<w:instrText[^>]*>([^<]*)</w:instrText>`)
	dateInstrRe     = regexp.MustCompile(`^\s*(DATE|TIME)\b`)
	rPrRe           = regexp.MustCompile(`(?s)<w:rPr>.*?</w:rPr>`)
)

// FreezeDateFields : remplace les champs DATE / TIME (date du jour à chaque ouverture) par un texte fixe.
func FreezeDateFields(xml, text string) string {
	xml = fldSimpleDateRe.ReplaceAllLiteralString(xml, `<w:r><w:t xml:space="preserve">`+Esc(text)+`</w:t></w:r>`)
	pos := 0
	for {
		if pos > len(xml) {
			return xml
		}
		b := strings.Index(xml[pos:], `w:fldCharType="begin"`)
		if b < 0 {
			return xml
		}
		b += pos
		depth, e := 0, -1
		for _, m := range fldBeginEndRe.FindAllStringSubmatchIndex(xml[b:], -1) {
			if xml[b+m[2]:b+m[3]] == "begin" {
				depth++
			} else {
				depth--
			}
			if depth == 0 {
				e = b + m[0]
				break
			}
		}
		if e < 0 {
			return xml
		}
		var instr strings.Builder
		for _, m := range instrRe.FindAllStringSubmatch(xml[b:e], -1) {
			instr.WriteString(m[1])
		}
		rs := lastRunStart(xml, b)
		re := strings.Index(xml[e:], "</w:r>")
		if re >= 0 {
			re += e
		}
		if !dateInstrRe.MatchString(instr.String()) || rs < 0 || re < 0 {
			pos = e + 1
			continue
		}
		rpr := rPrRe.FindString(xml[rs:b])
		repl := "<w:r>" + rpr + `<w:t xml:space="preserve">` + Esc(text) + "</w:t></w:r>"
		xml = xml[:rs] + repl + xml[re+len("</w:r>"):]
		pos = rs + len(repl)
	}
}

func TextOf(xml string) string {
	var b strings.Builder
	for _, n := range textNodes(xml) {
		b.WriteString(Unesc(xml[n.textStart:n.textEnd]))
	}
	return b.String()
}

// ------------------------------------------------------------------ modèle

type Rel struct{ ID, Target string }

type Template struct {
	Parts         map[string][]byte
	Order         []string
	Head, Tail    string
	Styles        map[string]string // clé interne -> styleId ("" si absent)
	FinalSect     string
	FirstSect     string
	LandscapeSect string
	Cover         []string
	added         []string // parties créées hors de Order (dictionnaire Python : après les parties lues)
}

var (
	sectRe     = regexp.MustCompile(`(?s)<w:sectPr\b.*?</w:sectPr>`)
	hdrFtrRe   = regexp.MustCompile(`^word/(header|footer)\d*\.xml$`)
	customRe   = regexp.MustCompile(`^customXml/item\d+\.xml$`)
	styleRe    = regexp.MustCompile(`(?s)<w:style\b([^>]*)>(.*?)</w:style>`)
	styleIDRe  = regexp.MustCompile(`w:styleId="([^"]+)"`)
	styleNmRe  = regexp.MustCompile(`<w:name w:val="([^"]+)"`)
	relRe      = regexp.MustCompile(`<Relationship\b[^>]*/?>`)
	relIDRe    = regexp.MustCompile(`\bId="([^"]+)"`)
	relTgtRe   = regexp.MustCompile(`\bTarget="([^"]+)"`)
	coverRidRe = regexp.MustCompile(`r:(?:embed|id)="([^"]+)"`)
)

// NewTemplate : modèle .docx (path) ou modèle neutre intégré (path vide).
func NewTemplate(path string) (*Template, error) {
	t := &Template{Parts: map[string][]byte{}}
	if path != "" {
		z, err := zip.OpenReader(path)
		if err != nil {
			if errors.Is(err, zip.ErrFormat) {
				return nil, fmt.Errorf("File is not a zip file")
			}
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
			if _, ok := t.Parts[f.Name]; !ok {
				t.Order = append(t.Order, f.Name)
			}
			t.Parts[f.Name] = data
		}
	} else {
		for _, n := range BuiltinOrder {
			t.Order = append(t.Order, n)
			t.Parts[n] = []byte(Builtin[n])
		}
	}
	if _, ok := t.Parts["word/document.xml"]; !ok {
		return nil, errors.New("modèle .docx invalide : word/document.xml absent")
	}
	t.asDocument()
	doc := t.Text("word/document.xml")
	b0 := strings.Index(doc, "<w:body>")
	b1 := strings.LastIndex(doc, "</w:body>")
	if b0 < 0 || b1 < 0 {
		return nil, errors.New("modèle .docx invalide : corps du document introuvable")
	}
	b0 += len("<w:body>")
	t.Head, t.Tail = doc[:b0], doc[b1:]
	var els []string
	if b0 <= b1 {
		els = TopLevel(doc[b0:b1])
	}
	t.Styles = t.styles()
	for i := len(els) - 1; i >= 0; i-- {
		if strings.HasPrefix(els[i], "<w:sectPr") {
			t.FinalSect = els[i]
			break
		}
	}
	var sectParas []string
	for _, e := range els {
		if strings.HasPrefix(e, "<w:p") && strings.Contains(e, "<w:sectPr") {
			if m := sectRe.FindString(e); m != "" {
				sectParas = append(sectParas, m)
			}
		}
	}
	t.FirstSect = t.FinalSect
	if len(sectParas) > 0 {
		t.FirstSect = sectParas[0]
	}
	for _, s := range sectParas {
		if strings.Contains(s, `w:orient="landscape"`) {
			t.LandscapeSect = s
			break
		}
	}
	h1 := t.Styles["h1"]
	var cover []string
	for _, e := range els {
		if strings.HasPrefix(e, "<w:sectPr") || (h1 != "" && strings.HasPrefix(e, "<w:p") && PStyle(e) == h1) {
			break
		}
		if strings.HasPrefix(e, "<w:p") && strings.Contains(e, "<w:sectPr") {
			break
		}
		cover = append(cover, e)
	}
	hasH1 := false
	for _, e := range els {
		if h1 != "" && strings.HasPrefix(e, "<w:p") && PStyle(e) == h1 {
			hasH1 = true
			break
		}
	}
	if hasH1 {
		t.Cover = cover
	}
	return t, nil
}

func (t *Template) Text(name string) string { return string(t.Parts[name]) }

// DocMain : type de contenu du corps d'un document .docx.
const DocMain = "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"

const ctName = "[Content_Types].xml"

var (
	docCTRe      = regexp.MustCompile(`(<Override\b[^>]*\bPartName="/word/document\.xml"[^>]*\bContentType=")[^"]*(")`)
	vbaOvrRe     = regexp.MustCompile(`<Override\b[^>]*\bPartName="/word/vba(?:Project\.bin|Data\.xml)"[^>]*/>`)
	vbaDefRe     = regexp.MustCompile(`<Default\b[^>]*\bContentType="application/vnd\.ms-office\.vbaProject"[^>]*/>`)
	vbaRelRe     = regexp.MustCompile(`<Relationship\b[^>]*\bType="[^"]*/vbaProject"[^>]*/>`)
	macroParts   = []string{"word/vbaProject.bin", "word/vbaData.xml", "word/_rels/vbaProject.bin.rels"}
	docMainRepl  = "${1}" + DocMain + "${2}"
	attachedTpRe = regexp.MustCompile(`<w:attachedTemplate\b[^>]*\br:id="([^"]+)"[^>]*/>`)
)

// asDocument : modèle .dotx / .dotm : le document produit est un .docx sans macro (sinon Word refuse le fichier,
// dont le type de contenu ne correspond pas à l'extension).
func (t *Template) asDocument() {
	ct := string(t.Parts[ctName])
	nw := docCTRe.ReplaceAllString(ct, docMainRepl)
	var macros []string
	for _, n := range macroParts {
		if _, ok := t.Parts[n]; ok {
			macros = append(macros, n)
		}
	}
	if len(macros) == 0 && nw == ct {
		return
	}
	for _, n := range macros {
		delete(t.Parts, n)
	}
	order := t.Order[:0:0]
	for _, n := range t.Order {
		if _, ok := t.Parts[n]; ok {
			order = append(order, n)
		}
	}
	t.Order = order
	nw = vbaOvrRe.ReplaceAllLiteralString(nw, "")
	nw = vbaDefRe.ReplaceAllLiteralString(nw, "")
	if _, ok := t.Parts[ctName]; !ok {
		t.added = append(t.added, ctName)
	}
	t.Parts[ctName] = []byte(nw)
	if x, ok := t.Parts[relsName]; ok {
		t.Parts[relsName] = []byte(vbaRelRe.ReplaceAllLiteralString(string(x), ""))
	}
}

func (t *Template) styles() map[string]string {
	xml := ""
	if _, ok := t.Parts["word/styles.xml"]; ok {
		xml = t.Text("word/styles.xml")
	}
	byName := map[string]string{}
	type para struct{ name, id string }
	var paras []para
	for _, m := range styleRe.FindAllStringSubmatch(xml, -1) {
		sid := styleIDRe.FindStringSubmatch(m[1])
		nm := styleNmRe.FindStringSubmatch(m[2])
		if sid != nil && nm != nil {
			k := j.PyLower(nm[1])
			if _, ok := byName[k]; !ok {
				byName[k] = sid[1]
			}
			if strings.Contains(m[1], `w:type="paragraph"`) {
				paras = append(paras, para{strings.ReplaceAll(k, " ", ""), sid[1]})
			}
		}
	}
	find := func(n string) string {
		if strings.HasSuffix(n, "*") {
			pre := strings.ReplaceAll(strings.TrimSuffix(n, "*"), " ", "")
			for _, p := range paras {
				if strings.HasPrefix(p.name, pre) {
					return p.id
				}
			}
			return ""
		}
		return byName[n]
	}
	out := map[string]string{}
	for _, s := range styleNames {
		out[s.key] = ""
		for _, n := range s.names {
			if id := find(n); id != "" {
				out[s.key] = id
				break
			}
		}
	}
	return out
}

// Rels : rId -> partie cible (chemin complet dans le paquet) des relations de word/document.xml, dans l'ordre.
func (t *Template) Rels() []Rel {
	x := string(t.Parts["word/_rels/document.xml.rels"])
	var out []Rel
	seen := map[string]int{}
	for _, m := range relRe.FindAllString(x, -1) {
		rid := relIDRe.FindStringSubmatch(m)
		tgt := relTgtRe.FindStringSubmatch(m)
		if rid != nil && tgt != nil && !strings.Contains(m, `TargetMode="External"`) {
			tg := tgt[1]
			if strings.HasPrefix(tg, "/") {
				tg = strings.TrimLeft(tg, "/")
			} else {
				tg = "word/" + tg
			}
			if i, ok := seen[rid[1]]; ok { // dict Python : la dernière valeur l'emporte, à la première place
				out[i].Target = tg
				continue
			}
			seen[rid[1]] = len(out)
			out = append(out, Rel{rid[1], tg})
		}
	}
	return out
}

func relTarget(rels []Rel, id string) string {
	for _, r := range rels {
		if r.ID == id {
			return r.Target
		}
	}
	return ""
}

// CoverImages : images de la page de garde (logos) : parties word/media/... référencées par la page de garde.
func (t *Template) CoverImages() []string {
	rels := t.Rels()
	var out []string
	for _, el := range t.Cover {
		for _, m := range coverRidRe.FindAllStringSubmatch(el, -1) {
			tg := relTarget(rels, m[1])
			if strings.HasPrefix(tg, "word/media/") && !j.Contains(out, tg) {
				out = append(out, tg)
			}
		}
	}
	return out
}

// Labels : étiquette de sensibilité du modèle, conservée dans le rapport : textes de ses marquages.
func (t *Template) Labels() []string {
	if _, ok := t.Parts["docProps/custom.xml"]; !ok {
		return nil
	}
	return LabelTexts(t.Text("docProps/custom.xml"))
}

// CoverTexts : textes de la page de garde, des en-têtes / pieds de page (pour --init-mission).
func (t *Template) CoverTexts() []string {
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		s = j.PyStrip(s)
		if j.RuneLen(s) >= 3 && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, el := range t.Cover {
		for _, g := range paragraphTexts(el) {
			add(g)
		}
	}
	for _, name := range t.Order {
		if hdrFtrRe.MatchString(name) {
			for _, g := range paragraphTexts(RemoveClassification(t.Text(name))) {
				add(g)
			}
		}
	}
	return out
}

func paragraphTexts(xml string) []string {
	xml = FreezeDateFields(xml, DateToken)
	var out []string
	for _, grp := range groupNodes(textNodes(xml)) {
		var b strings.Builder
		for _, n := range grp {
			b.WriteString(Unesc(xml[n.textStart:n.textEnd]))
		}
		out = append(out, b.String())
	}
	return out
}

// RemoveClassification : retire les marquages de classification (étiquettes de sensibilité).
func RemoveClassification(xml string) string {
	return RemoveEnclosing(xml, "classificationOutcomeType", "w:r")
}

// ------------------------------------------------------------------ construction du corps

// RunOpt : mise en forme d'un run.
type RunOpt struct {
	B, I      bool
	Color     string
	Font      string
	Sz        int
	Sup       bool
	Highlight string
}

// Emph : mise en valeur (Aptos gras, couleur d'accent).
func Emph(o RunOpt) RunOpt {
	o.B, o.Color, o.Font = true, Accent, Font
	return o
}

// Spacing : espacement avant / après (twips).
type Spacing struct{ Before, After int }

// PPr : propriétés de paragraphe. KeepNext : 0 absent, 1 « solidaire », -1 neutralise un « solidaire » hérité.
type PPr struct {
	Style           string
	Jc              string
	KeepNext        int
	Ind0            bool
	Spacing         *Spacing
	PageBreakBefore bool
	KeepLines       bool
	Extra           string
	Hang            int // retrait négatif de première ligne (twips, puce suivie d'une tabulation) à la place de Ind0
}

type Doc struct {
	T         *Template
	S         map[string]string
	Body      []string
	footnotes []footnote
	fn        int
	TypoFR    bool // espaces insécables de la typographie française dans le texte produit
}

type footnote struct {
	id   int
	text string
}

func NewDoc(t *Template) *Doc { return &Doc{T: t, S: t.Styles, fn: 100} }

func Run(text string, o RunOpt) string {
	rpr := ""
	if o.Font != "" {
		rpr += fmt.Sprintf(`<w:rFonts w:ascii="%s" w:hAnsi="%s" w:cs="%s"/>`, o.Font, o.Font, o.Font)
	}
	if o.B {
		rpr += "<w:b/><w:bCs/>"
	}
	if o.I {
		rpr += "<w:i/><w:iCs/>"
	}
	if o.Color != "" {
		rpr += fmt.Sprintf(`<w:color w:val="%s"/>`, o.Color)
	}
	if o.Sz != 0 {
		rpr += fmt.Sprintf(`<w:sz w:val="%d"/><w:szCs w:val="%d"/>`, o.Sz, o.Sz)
	}
	if o.Highlight != "" {
		rpr += fmt.Sprintf(`<w:highlight w:val="%s"/>`, o.Highlight)
	}
	if o.Sup {
		rpr += `<w:vertAlign w:val="superscript"/>`
	}
	if rpr != "" {
		rpr = "<w:rPr>" + rpr + "</w:rPr>"
	}
	parts := strings.Split(text, "\n")
	for i, p := range parts {
		parts[i] = `<w:t xml:space="preserve">` + Esc(p) + "</w:t>"
	}
	return "<w:r>" + rpr + strings.Join(parts, "<w:br/>") + "</w:r>"
}

func (d *Doc) PPr(o PPr) string {
	x := ""
	if o.Style != "" {
		if sid := d.S[o.Style]; sid != "" {
			x += fmt.Sprintf(`<w:pStyle w:val="%s"/>`, sid)
		}
	}
	switch o.KeepNext {
	case 1:
		x += "<w:keepNext/>"
	case -1:
		x += `<w:keepNext w:val="0"/>`
	}
	if o.KeepLines {
		x += "<w:keepLines/>"
	}
	if o.PageBreakBefore {
		x += "<w:pageBreakBefore/>"
	}
	x += o.Extra
	if o.Spacing != nil {
		x += fmt.Sprintf(`<w:spacing w:before="%d" w:after="%d"/>`, o.Spacing.Before, o.Spacing.After)
	}
	if o.Hang != 0 {
		x += fmt.Sprintf(`<w:ind w:left="%d" w:hanging="%d"/>`, o.Hang, o.Hang)
	} else if o.Ind0 {
		x += `<w:ind w:left="0" w:firstLine="0"/>`
	}
	if o.Jc != "" {
		x += fmt.Sprintf(`<w:jc w:val="%s"/>`, o.Jc)
	}
	if x == "" {
		return ""
	}
	return "<w:pPr>" + x + "</w:pPr>"
}

var richRe = regexp.MustCompile(`\*\*(.+?)\*\*`)

// Rich : runs d'un texte rédigé par l'outil : les passages **entre doubles astérisques** sont mis en valeur.
func Rich(text string, o RunOpt) []string {
	var out []string
	last := 0
	for _, m := range richRe.FindAllStringSubmatchIndex(text, -1) {
		if m[0] > last {
			out = append(out, Run(text[last:m[0]], o))
		}
		if m[3] > m[2] {
			out = append(out, Run(text[m[2]:m[3]], Emph(o)))
		}
		last = m[1]
	}
	if last < len(text) {
		out = append(out, Run(text[last:], o))
	}
	return out
}

func EmphRun(text string) string { return Run(text, Emph(RunOpt{})) }

// Para : paragraphe de runs.
func (d *Doc) Para(runs []string, o PPr) string {
	return "<w:p>" + d.PPr(o) + strings.Join(runs, "") + "</w:p>"
}

// ParaText : paragraphe d'un texte de l'outil (balisage **...** interprété).
func (d *Doc) ParaText(text string, o PPr) string {
	var runs []string
	if text != "" {
		runs = Rich(text, RunOpt{})
	}
	return d.Para(runs, o)
}

func (d *Doc) Add(els ...string) { d.Body = append(d.Body, els...) }

func (d *Doc) H(level int, text string, pageBreak, numbered bool) {
	extra := ""
	if !numbered {
		extra = `<w:numPr><w:ilvl w:val="0"/><w:numId w:val="0"/></w:numPr>`
	}
	d.Add(d.Para([]string{Run(text, RunOpt{})}, PPr{Style: fmt.Sprintf("h%d", level), PageBreakBefore: pageBreak, Extra: extra}))
}

func (d *Doc) P(runs []string, o PPr)   { d.Add(d.Para(runs, o)) }
func (d *Doc) PText(text string, o PPr) { d.Add(d.ParaText(text, o)) }
func (d *Doc) BulletText(text string)   { d.Bullet(Rich(text, RunOpt{})) }
func (d *Doc) PageBreak()               { d.Add(`<w:p><w:r><w:br w:type="page"/></w:r></w:p>`) }
func (d *Doc) Section(sect string)      { d.Add("<w:p><w:pPr>" + sect + "</w:pPr></w:p>") }

func (d *Doc) Bullet(runs []string) {
	if d.S["bullet"] != "" {
		d.Add(d.Para(runs, PPr{Style: "bullet"}))
		return
	}
	d.Add(d.Para(append([]string{Run("• ", RunOpt{})}, runs...), PPr{}))
}

func (d *Doc) Code(text string) {
	mono := RunOpt{Font: FontMono, Sz: 17} // le style Code d'un modèle peut imposer une autre police
	var runs []string
	for i, ln := range strings.Split(text, "\n") {
		if i > 0 {
			runs = append(runs, "<w:r><w:br/></w:r>")
		}
		runs = append(runs, Run(ln, mono))
	}
	d.Add(d.Para(runs, PPr{Style: "code", KeepLines: true, Jc: "left"}))
}

func (d *Doc) TOC(title, placeholder string) {
	if title != "" {
		st := "title"
		if d.S["toch"] != "" {
			st = "toch"
		}
		d.Add(d.Para([]string{Run(title, RunOpt{})}, PPr{Style: st}))
	}
	d.Add("<w:p>" +
		`<w:r><w:fldChar w:fldCharType="begin" w:dirty="true"/></w:r>` +
		`<w:r><w:instrText xml:space="preserve"> TOC \o "1-3" \h \z \u </w:instrText></w:r>` +
		`<w:r><w:fldChar w:fldCharType="separate"/></w:r>` +
		Run(placeholder, RunOpt{I: true}) +
		`<w:r><w:fldChar w:fldCharType="end"/></w:r></w:p>`)
}

// FootnoteRef : run d'appel de note de bas de page (chaîne vide si le modèle n'a pas de notes).
func (d *Doc) FootnoteRef(text string) string {
	if _, ok := d.T.Parts["word/footnotes.xml"]; !ok {
		return ""
	}
	d.fn++
	d.footnotes = append(d.footnotes, footnote{d.fn, text})
	rpr := `<w:vertAlign w:val="superscript"/>`
	if st := d.S["fn_ref"]; st != "" {
		rpr = fmt.Sprintf(`<w:rStyle w:val="%s"/>`, st)
	}
	return fmt.Sprintf(`<w:r><w:rPr>%s</w:rPr><w:footnoteReference w:id="%d"/></w:r>`, rpr, d.fn)
}

// CellOpt : mise en forme d'une cellule. VMerge : "restart" (première cellule d'une fusion verticale) ou
// "continue" (cellules suivantes, contenu ignoré).
type CellOpt struct {
	Fill, Color string
	B           bool
	Jc          string
	Span        int
	Sz          int
	VAlign      string // "" : center ; "-" : aucun
	Paras       []string
	Font        string
	VMerge      string
	Bullets     bool // une liste de deux textes ou plus devient une liste à puces (Bullet, tabulation, BulletHang)
}

// Bullet, BulletHang : liste à puces d'une cellule de tableau : puce, retrait négatif (twips).
const (
	Bullet     = "•"
	BulletHang = 170
)

// Cell : cellule. content : texte brut (jamais de balisage, les valeurs collectées pouvant contenir « ** »),
// []string (un paragraphe par texte) ou [][]string (un paragraphe par liste de runs).
func (d *Doc) Cell(content any, width int, o CellOpt) string {
	tcpr := fmt.Sprintf(`<w:tcW w:w="%d" w:type="dxa"/>`, width)
	if o.Span > 1 {
		tcpr += fmt.Sprintf(`<w:gridSpan w:val="%d"/>`, o.Span)
	}
	paras := o.Paras
	if o.VMerge != "" {
		if o.VMerge == "restart" {
			tcpr += `<w:vMerge w:val="restart"/>`
		} else {
			tcpr += "<w:vMerge/>"
			content, paras = "", nil
		}
	}
	if o.Fill != "" {
		tcpr += fmt.Sprintf(`<w:shd w:val="clear" w:color="auto" w:fill="%s"/>`, o.Fill)
	}
	va := o.VAlign
	if va == "" {
		va = "center"
	}
	if va != "-" {
		tcpr += fmt.Sprintf(`<w:vAlign w:val="%s"/>`, va)
	}
	if paras == nil {
		jc := o.Jc
		if jc == "" {
			jc = "left"
		}
		pp := PPr{Style: "cell", Jc: jc, Ind0: true, Spacing: &Spacing{40, 40}, KeepNext: -1}
		ro := RunOpt{B: o.B, Color: o.Color, Sz: o.Sz, Font: o.Font}
		mk := func(s string) []string {
			return []string{Run(s, ro)}
		}
		// puce puis tabulation : le texte s'aligne sur le retrait, lignes suivantes comprises
		bullet := func(runs []string) []string {
			if pp.Hang == 0 {
				return runs
			}
			b := Run(Bullet, ro)
			return append([]string{strings.TrimSuffix(b, "</w:r>") + "<w:tab/></w:r>"}, runs...)
		}
		switch c := content.(type) {
		case []string:
			if o.Bullets && len(c) > 1 {
				pp.Hang = BulletHang
			}
			for _, s := range c {
				paras = append(paras, d.Para(bullet(mk(s)), pp))
			}
		case [][]string:
			if o.Bullets && len(c) > 1 {
				pp.Hang = BulletHang
			}
			for _, runs := range c {
				paras = append(paras, d.Para(bullet(runs), pp))
			}
		case string:
			paras = append(paras, d.Para(mk(c), pp))
		default:
			paras = append(paras, d.Para(mk(j.Py(c)), pp))
		}
	}
	body := strings.Join(paras, "")
	if body == "" {
		body = d.Para(nil, PPr{Style: "cell", Ind0: true, KeepNext: -1})
	}
	return "<w:tc><w:tcPr>" + tcpr + "</w:tcPr>" + body + "</w:tc>"
}

// BoxPara : paragraphe d'un encadré (Box) : sans style ni retrait hérités, aligné à gauche ; hang : puce suivie d'une
// tabulation (BulletHang) ; spacing nil : 40 avant et après.
func (d *Doc) BoxPara(runs []string, hang int, spacing *Spacing) string {
	if hang > 0 {
		runs = append([]string{strings.TrimSuffix(Run(Bullet, RunOpt{}), "</w:r>") + "<w:tab/></w:r>"}, runs...)
	}
	if spacing == nil {
		spacing = &Spacing{40, 40}
	}
	return d.Para(runs, PPr{Ind0: true, Spacing: spacing, KeepNext: 1, Jc: "left", Hang: hang})
}

// Box : encadré d'une seule cellule (message clé d'une vulnérabilité) : fond clair, filet épais de la couleur
// d'accent à gauche, sans autre bordure ; sans style de tableau (le style du modèle mettrait la ligne en en-tête).
// paras : paragraphes XML (BoxPara).
func (d *Doc) Box(paras []string, width int) {
	nil_ := ""
	for _, e := range []string{"top", "left", "bottom", "right", "insideH", "insideV"} {
		nil_ += fmt.Sprintf(`<w:%s w:val="nil"/>`, e)
	}
	tblpr := fmt.Sprintf(`<w:tblW w:w="%d" w:type="dxa"/><w:jc w:val="center"/><w:tblBorders>%s</w:tblBorders>`,
		width, nil_) + `<w:tblLayout w:type="fixed"/><w:tblLook w:val="0000" w:firstRow="0" w:lastRow="0" ` +
		`w:firstColumn="0" w:lastColumn="0" w:noHBand="1" w:noVBand="1"/>`
	borders := fmt.Sprintf(`<w:tcBorders><w:top w:val="nil"/><w:left w:val="single" w:sz="%d" w:space="0" `+
		`w:color="%s"/><w:bottom w:val="nil"/><w:right w:val="nil"/></w:tcBorders>`, BoxBar, Accent)
	tcpr := fmt.Sprintf(`<w:tcW w:w="%d" w:type="dxa"/>%s<w:shd w:val="clear" w:color="auto" w:fill="%s"/>`,
		width, borders, BoxFill) + `<w:tcMar><w:top w:w="100" w:type="dxa"/><w:left w:w="220" w:type="dxa"/>` +
		`<w:bottom w:w="100" w:type="dxa"/><w:right w:w="160" w:type="dxa"/></w:tcMar>`
	d.Add(fmt.Sprintf(`<w:tbl><w:tblPr>%s</w:tblPr><w:tblGrid><w:gridCol w:w="%d"/></w:tblGrid>`, tblpr, width) +
		"<w:tr><w:tc><w:tcPr>" + tcpr + "</w:tcPr>" + strings.Join(paras, "") + "</w:tc></w:tr></w:tbl>")
	d.Add(d.Para(nil, PPr{Spacing: &Spacing{0, 120}}))
}

// HCell : cellule d'en-tête (blanc gras Aptos sur la couleur d'accent).
func (d *Doc) HCell(text string, width, span int, jc string, sz int) string {
	if jc == "" {
		jc = "center"
	}
	return d.Cell(text, width, CellOpt{Fill: HeaderFill, Color: "FFFFFF", B: true, Jc: jc, Span: span, Font: Font, Sz: sz})
}

// Table : rows = listes de cellules XML ; les lignes d'en-tête se répètent sur chaque page.
func (d *Doc) Table(widths []int, rows [][]string, headerRows int, jc string, keep bool) {
	if jc == "" {
		jc = "center"
	}
	var grid strings.Builder
	total := 0
	for _, w := range widths {
		fmt.Fprintf(&grid, `<w:gridCol w:w="%d"/>`, w)
		total += w
	}
	st := d.S["grid"]
	tblpr := ""
	if st != "" {
		tblpr = fmt.Sprintf(`<w:tblStyle w:val="%s"/>`, st)
	}
	tblpr += fmt.Sprintf(`<w:tblW w:w="%d" w:type="dxa"/>`, total)
	tblpr += fmt.Sprintf(`<w:jc w:val="%s"/>`, jc)
	if st == "" {
		tblpr += "<w:tblBorders>"
		for _, s := range []string{"top", "left", "bottom", "right", "insideH", "insideV"} {
			tblpr += fmt.Sprintf(`<w:%s w:val="single" w:sz="4" w:space="0" w:color="808080"/>`, s)
		}
		tblpr += "</w:tblBorders>"
	}
	tblpr += `<w:tblLayout w:type="fixed"/><w:tblLook w:val="04A0" w:firstRow="1" w:lastRow="0" ` +
		`w:firstColumn="0" w:lastColumn="0" w:noHBand="0" w:noVBand="1"/>`
	var trs strings.Builder
	for i, r := range rows {
		trpr := "<w:cantSplit/>"
		if i < headerRows {
			trpr += "<w:tblHeader/>"
		}
		cells := strings.Join(r, "")
		if keep && i < len(rows)-1 {
			cells = strings.ReplaceAll(cells, `<w:keepNext w:val="0"/>`, "<w:keepNext/>")
		}
		trs.WriteString("<w:tr><w:trPr>" + trpr + "</w:trPr>" + cells + "</w:tr>")
	}
	d.Add("<w:tbl><w:tblPr>" + tblpr + "</w:tblPr><w:tblGrid>" + grid.String() + "</w:tblGrid>" + trs.String() + "</w:tbl>")
	d.Add(d.Para(nil, PPr{Spacing: &Spacing{0, 120}}))
}

// ------------------------------------------------------------------ sortie

// Props : propriétés du document (core.xml) ; nil = inchangé. Publish : date de publication de la page de garde
// (CoverPageProperties), "" = inchangée.
type Props struct {
	Title, Author, Subject, Date *string
	Publish                      string
}

// Parts : parties du paquet, dans l'ordre (parties du modèle, puis parties ajoutées).
type Parts struct {
	M     map[string][]byte
	Extra []string
}

var (
	relsName = "word/_rels/document.xml.rels"
	mimes    = map[string]string{"jpg": "image/jpeg", "jpeg": "image/jpeg", "png": "image/png", "gif": "image/gif",
		"emf": "image/x-emf", "svg": "image/svg+xml"}
)

func splitExt(p string) (string, string) {
	i := strings.LastIndex(p, ".")
	if i < 0 {
		return p, p
	}
	return p[:i], p[i+1:]
}

// Build : replacements = textes du modèle -> textes voulus ; tokens = jetons ([APPNAME], [DATE]...) remplacés
// ensuite, y compris dans les textes de remplacement. Les champs DATE deviennent le jeton [DATE].
func (d *Doc) Build(replacements []KV, props Props, coverExtra []string, images []KV, tokens []KV) (*Parts, error) {
	fix := func(x string) string {
		return ReplaceText(ReplaceText(FreezeDateFields(x, DateToken), replacements), tokens)
	}
	t := d.T
	parts := &Parts{M: map[string][]byte{}, Extra: append([]string{}, t.added...)}
	for k, v := range t.Parts {
		parts.M[k] = v
	}
	cover := append([]string{}, t.Cover...)
	rels := t.Rels()
	for _, im := range images {
		part, nw := im.K, im.V
		var rids []string
		for _, r := range rels {
			if r.Target == part {
				rids = append(rids, r.ID)
			}
		}
		if len(rids) == 0 || nw == part || nw == "garder" || nw == "keep" {
			continue
		}
		if nw == "" { // image retirée de la page de garde
			for _, rid := range rids {
				for i, e := range cover {
					cover[i] = RemoveEnclosing(RemoveEnclosing(e, `r:embed="`+rid+`"`, "w:r"), `r:id="`+rid+`"`, "w:r")
				}
			}
			continue
		}
		data, err := os.ReadFile(nw)
		if err != nil {
			return nil, err
		}
		_, ext := splitExt(nw)
		ext = j.PyLower(ext)
		stem, pext := splitExt(part)
		if ext == j.PyLower(pext) {
			parts.M[part] = data
			continue
		}
		np := stem + "." + ext
		if _, ok := parts.M[np]; !ok {
			parts.Extra = append(parts.Extra, np)
		}
		parts.M[np] = data
		rx := string(parts.M[relsName])
		for _, rid := range rids {
			re := regexp.MustCompile(`(<Relationship\b[^>]*\bId="` + regexp.QuoteMeta(rid) + `"[^>]*\bTarget=")[^"]+"`)
			rx = re.ReplaceAllStringFunc(rx, func(m string) string {
				g := re.FindStringSubmatch(m)
				return g[1] + strings.TrimPrefix(np, "word/") + `"`
			})
		}
		parts.M[relsName] = []byte(rx)
		ctx := string(parts.M["[Content_Types].xml"])
		if !strings.Contains(ctx, `Extension="`+ext+`"`) {
			mime := mimes[ext]
			if mime == "" {
				mime = "application/octet-stream"
			}
			ctx = strings.Replace(ctx, "<Default ", `<Default Extension="`+ext+`" ContentType="`+mime+`"/><Default `, 1)
			parts.M["[Content_Types].xml"] = []byte(ctx)
		}
	}
	for i, e := range cover {
		cover[i] = UnwrapHyperlinks(fix(e))
	}
	src := cover
	if len(cover) == 0 {
		src = coverExtra
	}
	produced := strings.Join(d.Body, "")
	if d.TypoFR {
		produced = FrTypo(produced)
	}
	body := strings.Join(src, "") + produced + t.FinalSect
	parts.M["word/document.xml"] = []byte(t.Head + body + t.Tail)
	for _, name := range t.Order {
		switch {
		case hdrFtrRe.MatchString(name):
			parts.M[name] = []byte(fix(t.Text(name))) // marquage de classification conservé
		case customRe.MatchString(name) && bytes.Contains(t.Parts[name], []byte("CoverPageProperties")):
			x := ReplacePlain(ReplacePlain(t.Text(name), replacements), tokens)
			if props.Publish != "" { // date de publication de la page de garde : date du rapport
				x = publishRe.ReplaceAllLiteralString(x, "<PublishDate>"+props.Publish+"</PublishDate>")
			}
			parts.M[name] = []byte(x)
		case customRe.MatchString(name) && bytes.Contains(t.Parts[name], []byte("_dlc_DocId")):
			parts.M[name] = []byte(StripSharepointIDs(t.Text(name)))
		}
	}
	if _, ok := parts.M["docProps/custom.xml"]; ok {
		parts.M["docProps/custom.xml"] = []byte(StripDocIDProps(t.Text("docProps/custom.xml")))
	}
	if _, ok := parts.M["docProps/core.xml"]; ok {
		parts.M["docProps/core.xml"] = []byte(CoreProps(t.Text("docProps/core.xml"), props))
	}
	if _, ok := parts.M["word/settings.xml"]; ok {
		parts.M["word/settings.xml"] = []byte(SettingsUpdateFields(t.Text("word/settings.xml")))
		DropAttachedTemplate(parts.M)
	}
	if err := DropOrphans(parts.M); err != nil {
		return nil, err
	}
	if _, ok := parts.M["word/footnotes.xml"]; ok {
		fn, err := d.footnotesXML(t.Text("word/footnotes.xml"))
		if err != nil {
			return nil, err
		}
		parts.M["word/footnotes.xml"] = []byte(fn)
	}
	return parts, nil
}

func (d *Doc) footnotesXML(xml string) (string, error) {
	i0 := strings.Index(xml, "<w:footnotes")
	if i0 < 0 {
		return "", errors.New("substring not found")
	}
	i1 := strings.Index(xml[i0:], ">")
	i2 := strings.LastIndex(xml, "</w:footnotes>")
	if i1 < 0 || i2 < 0 {
		return "", errors.New("substring not found")
	}
	i1 += i0
	head := xml[:i1+1]
	var notes []string
	if i1+1 <= i2 {
		for _, n := range TopLevel(xml[i1+1 : i2]) {
			if strings.Contains(strings.SplitN(n, ">", 2)[0], `w:type="`) {
				notes = append(notes, n)
			}
		}
	}
	ppr, rpr := "", `<w:rPr><w:vertAlign w:val="superscript"/></w:rPr>`
	if st := d.S["fn_text"]; st != "" {
		ppr = fmt.Sprintf(`<w:pPr><w:pStyle w:val="%s"/></w:pPr>`, st)
	}
	if st := d.S["fn_ref"]; st != "" {
		rpr = fmt.Sprintf(`<w:rPr><w:rStyle w:val="%s"/></w:rPr>`, st)
	}
	var mine strings.Builder
	for _, f := range d.footnotes {
		fmt.Fprintf(&mine, `<w:footnote w:id="%d"><w:p>%s<w:r>%s<w:footnoteRef/></w:r>%s</w:p></w:footnote>`,
			f.id, ppr, rpr, Run(" "+f.text, RunOpt{}))
	}
	m := mine.String()
	if d.TypoFR {
		m = FrTypo(m)
	}
	return head + strings.Join(notes, "") + m + "</w:footnotes>", nil
}

var hyperlinkRe = regexp.MustCompile(`</?w:hyperlink\b[^>]*>`)

func UnwrapHyperlinks(xml string) string { return hyperlinkRe.ReplaceAllString(xml, "") }

func ReplacePlain(xml string, mapping []KV) string {
	for _, kv := range byLen(mapping) {
		if kv.K != "" {
			xml = strings.ReplaceAll(xml, Esc(kv.K), Esc(kv.V))
		}
	}
	return xml
}

var (
	dlcIDRe      = regexp.MustCompile(`(<_dlc_DocId\b[^>]*>)[^<]*(</_dlc_DocId>)`)
	dlcPersistRe = regexp.MustCompile(`(<_dlc_DocIdPersistId\b[^>]*>)[^<]*(</_dlc_DocIdPersistId>)`)
	dlcURLRe     = regexp.MustCompile(`(?s)(<_dlc_DocIdUrl\b[^>]*>.*?</_dlc_DocIdUrl>)`)
	urlRe        = regexp.MustCompile(`(<Url>)[^<]*(</Url>)`)
	descRe       = regexp.MustCompile(`(<Description>)[^<]*(</Description>)`)
	docIDPropRe  = regexp.MustCompile(`(?s)<property [^>]*name="_dlc_DocIdItemGuid"[^>]*>.*?</property>`)
	labelTextRe  = regexp.MustCompile(`(?s)<property [^>]*name="ClassificationContentMarking(?:Header|Footer|Watermark)Text"[^>]*>(.*?)</property>`)
	labelOnRe    = regexp.MustCompile(`<property [^>]*name="MSIP_Label_[^"]*_Enabled"`)
	anyTagRe     = regexp.MustCompile(`<[^>]+>`)
	lastPrinted  = regexp.MustCompile(`<cp:lastPrinted>.*?</cp:lastPrinted>`)
	updFieldsRe  = regexp.MustCompile(`<w:updateFields\b[^>]*/>`)
	pgSzRe       = regexp.MustCompile(`<w:pgSz w:w="(\d+)" w:h="(\d+)"`)
	pgSzTagRe    = regexp.MustCompile(`<w:pgSz\b[^>]*/>`)
	hfRefRe      = regexp.MustCompile(`<w:(header|footer)Reference\b[^>]*/>`)
	sectTypeRe   = regexp.MustCompile(`<w:type w:val="[^"]*"/>`)
)

// publishRe : date de publication de la page de garde (CoverPageProperties) ; \s Python (espaces Unicode, contrôles
// 0x1c-0x1f) écrit en classe explicite, la classe \s de RE2 étant ASCII.
var publishRe = regexp.MustCompile(`<PublishDate[\t\n\x0b\x0c\r\x{1c}-\x{1f} \x{85}\x{a0}\x{1680}\x{2000}-\x{200a}\x{2028}\x{2029}\x{202f}\x{205f}\x{3000}]*/>|<PublishDate>[^<]*</PublishDate>`)

// StripSharepointIDs : vide l'identifiant et le lien SharePoint du document d'origine du modèle.
func StripSharepointIDs(xml string) string {
	xml = dlcIDRe.ReplaceAllString(xml, "${1}${2}")
	xml = dlcPersistRe.ReplaceAllString(xml, "${1}${2}")
	return dlcURLRe.ReplaceAllStringFunc(xml, func(m string) string {
		return descRe.ReplaceAllString(urlRe.ReplaceAllString(m, "${1}${2}"), "${1}${2}")
	})
}

// StripDocIDProps : retire l'identifiant SharePoint du document d'origine. L'étiquette de sensibilité (MSIP_Label_*,
// ClassificationContentMarking*) est conservée, comme Word le fait pour un document créé depuis un modèle étiqueté.
func StripDocIDProps(xml string) string { return docIDPropRe.ReplaceAllLiteralString(xml, "") }

// LabelTexts : textes des marquages de l'étiquette de sensibilité (ClassificationContentMarking*Text de
// docProps/custom.xml), ou « » si une étiquette est posée sans marquage.
func LabelTexts(xml string) []string {
	var out []string
	for _, m := range labelTextRe.FindAllStringSubmatch(xml, -1) {
		t := j.PyStrip(Unesc(anyTagRe.ReplaceAllLiteralString(m[1], "")))
		if t != "" && !j.Contains(out, t) {
			out = append(out, t)
		}
	}
	if len(out) == 0 && labelOnRe.MatchString(xml) {
		out = append(out, "")
	}
	return out
}

// relations du corps du modèle sans objet une fois ce corps remplacé (images, liens, graphiques, objets incorporés)
var droppable = map[string]bool{"image": true, "hyperlink": true, "chart": true, "oleObject": true, "package": true,
	"diagramData": true, "diagramLayout": true, "diagramQuickStyle": true, "diagramColors": true, "diagramDrawing": true,
	"video": true, "audio": true, "media": true}

var orphanDirs = []string{"word/media/", "word/charts/", "word/embeddings/", "word/diagrams/"}

var (
	relsPartRe = regexp.MustCompile(`^(.*?)_rels/([^/]+)\.rels\n?$`) // $ Python : fin ou avant un \n final
	relTypeRe  = regexp.MustCompile(`\bType="[^"]*/([^"/]+)"`)
	overrideRe = regexp.MustCompile(`<Override\b[^>]*\bPartName="/([^"]+)"[^>]*/>`)
)

// pyNormpath : posixpath.normpath (une ou deux barres initiales conservées, trois ou plus réduites à une).
func pyNormpath(p string) string {
	if p == "" {
		return "."
	}
	initial := 0
	if strings.HasPrefix(p, "/") {
		initial = 1
		if strings.HasPrefix(p, "//") && !strings.HasPrefix(p, "///") {
			initial = 2
		}
	}
	var comps []string
	for _, c := range strings.Split(p, "/") {
		switch {
		case c == "" || c == ".":
		case c != ".." || (initial == 0 && len(comps) == 0) || (len(comps) > 0 && comps[len(comps)-1] == ".."):
			comps = append(comps, c)
		case len(comps) > 0:
			comps = comps[:len(comps)-1]
		}
	}
	out := strings.Repeat("/", initial) + strings.Join(comps, "/")
	if out == "" {
		return "."
	}
	return out
}

// relTargets : parties visées par les relations internes de toutes les parties .rels du paquet.
func relTargets(parts map[string][]byte) map[string]bool {
	out := map[string]bool{}
	for name, data := range parts {
		m := relsPartRe.FindStringSubmatch(name)
		if m == nil {
			continue
		}
		srcDir := strings.TrimRight(m[1], "/")
		for _, r := range relRe.FindAllString(string(data), -1) {
			tg := relTgtRe.FindStringSubmatch(r)
			if tg == nil || strings.Contains(r, `TargetMode="External"`) {
				continue
			}
			t := tg[1]
			switch {
			case strings.HasPrefix(t, "/"):
				out[strings.TrimLeft(t, "/")] = true
			case srcDir == "":
				out[pyNormpath(t)] = true
			default:
				out[pyNormpath(srcDir+"/"+t)] = true
			}
		}
	}
	return out
}

// pySplit : posixpath.split.
func pySplit(p string) (string, string) {
	i := strings.LastIndex(p, "/") + 1
	head, tail := p[:i], p[i:]
	if head != "" && strings.Trim(head, "/") != "" {
		head = strings.TrimRight(head, "/")
	}
	return head, tail
}

// DropOrphans : relations du document que plus rien ne référence (images, liens, graphiques du corps et de la page
// de garde du modèle : ancien logo client, adresse e-mail de l'auteur du modèle...) et parties qu'elles seules
// visaient. Erreur (KeyError Python) sans [Content_Types].xml.
func DropOrphans(parts map[string][]byte) error {
	rels, ok := parts[relsName]
	if !ok {
		return nil
	}
	doc := string(parts["word/document.xml"])
	parts[relsName] = []byte(relRe.ReplaceAllStringFunc(string(rels), func(r string) string {
		rid := relIDRe.FindStringSubmatch(r)
		typ := relTypeRe.FindStringSubmatch(r)
		if rid != nil && typ != nil && droppable[typ[1]] && !strings.Contains(doc, `"`+rid[1]+`"`) {
			return ""
		}
		return r
	}))
	for {
		used := relTargets(parts)
		var gone []string
		for n := range parts {
			orphanDir := false
			for _, d := range orphanDirs {
				orphanDir = orphanDir || strings.HasPrefix(n, d)
			}
			if orphanDir && !strings.Contains(n, "/_rels/") && !used[n] {
				gone = append(gone, n)
			}
		}
		if len(gone) == 0 {
			break
		}
		for _, n := range gone {
			delete(parts, n)
			d, b := pySplit(n)
			delete(parts, d+"/_rels/"+b+".rels")
		}
	}
	ct, ok := parts[ctName]
	if !ok {
		return errors.New(j.Repr(ctName))
	}
	parts[ctName] = []byte(replaceSubmatch(overrideRe, string(ct), func(o string, g []int) string {
		if _, ok := parts[o[g[2]:g[3]]]; ok {
			return o
		}
		return ""
	}))
	return nil
}

// DropAttachedTemplate : modèle attaché du document d'origine (chemin local de son auteur :
// C:\Users\<nom>\...) retiré.
func DropAttachedTemplate(parts map[string][]byte) {
	st := string(parts["word/settings.xml"])
	m := attachedTpRe.FindStringSubmatch(st)
	if m == nil {
		return
	}
	parts["word/settings.xml"] = []byte(strings.ReplaceAll(st, m[0], ""))
	const rk = "word/_rels/settings.xml.rels"
	if x, ok := parts[rk]; ok {
		re := regexp.MustCompile(`<Relationship\b[^>]*\bId="` + regexp.QuoteMeta(m[1]) + `"[^>]*/>`)
		parts[rk] = []byte(re.ReplaceAllLiteralString(string(x), ""))
	}
}

var (
	frRunRe   = regexp.MustCompile(`(?s)<w:r>(<w:rPr>.*?</w:rPr>)?(.*?)</w:r>`)
	frTextRe  = regexp.MustCompile(`(<w:t(?: [^>]*)?>)([^<]*)(</w:t>)`)
	frPunctRe = regexp.MustCompile(` ([;:!?»])`)
)

// FrTypo : typographie française du texte produit : espace insécable avant « ; : ! ? » et à l'intérieur des
// guillemets (le signe ne se retrouve jamais seul en début de ligne) ; commandes (police à chasse fixe) inchangées.
func FrTypo(xml string) string {
	return replaceSubmatch(frRunRe, xml, func(run string, m []int) string {
		if m[2] >= 0 && strings.Contains(run[m[2]:m[3]], FontMono) {
			return run
		}
		return replaceSubmatch(frTextRe, run, func(t string, g []int) string {
			return t[g[2]:g[3]] + nbsp(t[g[4]:g[5]]) + t[g[6]:g[7]]
		})
	})
}

func nbsp(s string) string {
	return strings.ReplaceAll(frPunctRe.ReplaceAllString(s, "\u00a0${1}"), "« ", "«\u00a0")
}

// replaceSubmatch : re.sub(motif, fonction, s) : fn reçoit la correspondance et ses groupes (index relatifs à la
// correspondance, -1 pour un groupe absent).
func replaceSubmatch(re *regexp.Regexp, s string, fn func(match string, groups []int) string) string {
	idx := re.FindAllStringSubmatchIndex(s, -1)
	if idx == nil {
		return s
	}
	var b strings.Builder
	last := 0
	for _, m := range idx {
		b.WriteString(s[last:m[0]])
		rel := make([]int, len(m))
		for i, x := range m {
			rel[i] = x
			if x >= 0 {
				rel[i] = x - m[0]
			}
		}
		b.WriteString(fn(s[m[0]:m[1]], rel))
		last = m[1]
	}
	b.WriteString(s[last:])
	return b.String()
}

// CoreProps : titre, auteur, sujet, dates et révision du document.
func CoreProps(xml string, p Props) string {
	put := func(tagName string, val *string, attrs string) {
		if val == nil {
			return
		}
		re := regexp.MustCompile(`(?s)<` + regexp.QuoteMeta(tagName) + `\b[^>]*?(?:/>|>.*?</` + regexp.QuoteMeta(tagName) + `>)`)
		nw := "<" + tagName + attrs + ">" + Esc(*val) + "</" + tagName + ">"
		if loc := re.FindStringIndex(xml); loc != nil {
			xml = xml[:loc[0]] + nw + xml[loc[1]:]
		} else {
			xml = strings.ReplaceAll(xml, "</cp:coreProperties>", nw+"</cp:coreProperties>")
		}
	}
	one := "1"
	put("dc:title", p.Title, "")
	put("dc:creator", p.Author, "")
	put("cp:lastModifiedBy", p.Author, "")
	put("cp:revision", &one, "")
	put("dc:subject", p.Subject, "")
	if p.Date != nil && *p.Date != "" {
		put("dcterms:created", p.Date, ` xsi:type="dcterms:W3CDTF"`)
		put("dcterms:modified", p.Date, ` xsi:type="dcterms:W3CDTF"`)
	}
	return lastPrinted.ReplaceAllLiteralString(xml, "")
}

var settingsAfter = []string{"w:hdrShapeDefaults", "w:footnotePr", "w:endnotePr", "w:compat", "w:docVars", "w:rsids",
	"m:mathPr", "w:attachedSchema", "w:themeFontLang", "w:clrSchemeMapping", "w:doNotIncludeSubdocsInStats",
	"w:doNotAutoCompressPictures", "w:forceUpgrade", "w:captions", "w:readModeInkLockDown", "w:smartTagType",
	"sl:schemaLibrary", "w:shapeDefaults", "w:doNotEmbedSmartTags", "w:decimalSymbol", "w:listSeparator"}

// SettingsUpdateFields : demande à Word de mettre à jour les champs (sommaire) à l'ouverture.
func SettingsUpdateFields(xml string) string {
	const upd = `<w:updateFields w:val="true"/>`
	if strings.Contains(xml, "<w:updateFields") {
		return updFieldsRe.ReplaceAllLiteralString(xml, upd)
	}
	for _, t := range settingsAfter {
		if i := strings.Index(xml, "<"+t); i >= 0 {
			return xml[:i] + upd + xml[i:]
		}
	}
	return strings.ReplaceAll(xml, "</w:settings>", upd+"</w:settings>")
}

func LandscapeOf(sect string) string {
	m := pgSzRe.FindStringSubmatch(sect)
	if m == nil {
		return sect
	}
	loc := pgSzTagRe.FindStringIndex(sect)
	if loc == nil {
		return sect
	}
	return sect[:loc[0]] + fmt.Sprintf(`<w:pgSz w:w="%s" w:h="%s" w:orient="landscape"/>`, m[2], m[1]) + sect[loc[1]:]
}

// PlainSect : propriétés de section sans renvoi d'en-tête / pied (hérités) ni première page distincte.
func PlainSect(sect string) string {
	sect = hfRefRe.ReplaceAllLiteralString(sect, "")
	sect = strings.ReplaceAll(sect, "<w:titlePg/>", "")
	return sectTypeRe.ReplaceAllLiteralString(sect, "")
}

// Names : ordre d'écriture : [Content_Types].xml d'abord, puis l'ordre du modèle et les parties ajoutées (parties
// retirées ignorées).
func (p *Parts) Names(order []string) []string {
	var names []string
	inOrder := map[string]bool{}
	for _, n := range order {
		inOrder[n] = true
		if _, ok := p.M[n]; ok {
			names = append(names, n)
		}
	}
	seen := map[string]bool{}
	for _, n := range p.Extra {
		if _, ok := p.M[n]; ok && !inOrder[n] && !seen[n] {
			seen[n] = true
			names = append(names, n)
		}
	}
	sort.SliceStable(names, func(a, b int) bool {
		return names[a] == "[Content_Types].xml" && names[b] != "[Content_Types].xml"
	})
	return names
}

// Write : paquet .docx (dates fixes : sortie reproductible).
func Write(path string, p *Parts, order []string) error {
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	for _, n := range p.Names(order) {
		w, err := z.CreateHeader(&zip.FileHeader{Name: n, Method: zip.Deflate,
			Modified: time.Date(1980, 1, 1, 0, 0, 0, 0, time.UTC)})
		if err != nil {
			return err
		}
		if _, err := w.Write(p.M[n]); err != nil {
			return err
		}
	}
	if err := z.Close(); err != nil {
		return err
	}
	return os.WriteFile(path, buf.Bytes(), 0o644)
}
