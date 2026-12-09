package wordreport

// Export tabulaire des vulnérabilités du rapport (portage de gcpaudit/export.py) : CSV et classeur Excel, une ligne
// par vulnérabilité, avec le vecteur CVSS décomposé selon la version choisie (--cvss) ; classeurs annexes, un par
// vulnérabilité dont un tableau de preuves est tronqué (--max-rows), avec toutes les lignes de preuve. Sorties
// identiques au Python (CSV octet pour octet, parties des classeurs vérifiées par empreinte : testdata/cases.json).

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"gcpaudit/internal/cvss"
	"gcpaudit/internal/docx"
	"gcpaudit/internal/j"
	"gcpaudit/internal/vln"
)

// Cell : cellule de l'export ; Kind "str" (Str, vide si ""), "int" (éléments concernés) ou "float" (score).
type Cell struct {
	Kind  string
	Str   string
	Int   int
	Float float64
}

type column struct {
	head  string
	width int
	style string
}

type exportRow struct {
	cells  []Cell
	rating string // risque affiché ("info" pour une vulnérabilité informative)
	prio   string
}

// colonnes fixes (avant et après les métriques CVSS) : en-tête, largeur Excel, style de cellule
var exportHead = []column{{"Réf.", 8, "center"}, {"Vulnérabilité", 48, "text"}, {"Statut", 12, "center"},
	{"Périmètre", 28, "text"}, {"Éléments concernés", 11, "center"}, {"Risque", 10, "risk"},
	{"Origine du risque", 16, "text"}, {"Version CVSS", 13, "center"}, {"Score CVSS", 8, "score"},
	{"Vecteur CVSS", 46, "text"}, {"Score de base", 8, "score"}, {"Ajustements CVSS", 48, "text"},
	{"Contexte CVSS", 48, "text"}}
var exportTail = []column{{"Contrôle de référence", 12, "center"}, {"Contrôles concernés", 24, "text"},
	{"Recommandation", 48, "text"}, {"Priorité", 9, "prio"}}

const (
	metricWidth  = 16
	formulaStart = "=+-@\t\r"
	xmlHead      = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n"
	nsMain       = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
	nsRel        = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
	nsPkg        = "http://schemas.openxmlformats.org/package/2006/relationships"
)

var (
	ratings = []string{"critical", "high", "medium", "low", "info", "none"}
	prios   = []string{"+++", "++", "+"}
)

func str(s string) Cell { return Cell{Kind: "str", Str: s} }

// metricsOf : métriques décomposées : métriques de base de la version, puis exigences de sécurité.
func metricsOf(version string) []string {
	order := cvss.Order31
	if version == "4.0" {
		order = cvss.Order40
	}
	return append(append([]string{}, order...), cvss.Reqs...)
}

// metricCell : valeur effective d'une métrique : « Réseau (N) », valeur modifiée par le contexte « Adjacent (MAV:A) »,
// exigence « Basse (L) » ; vide si la métrique n'est pas définie.
func metricCell(T func(string, ...any) string, m map[string]string, k string) string {
	if mod, ok := m["M"+k]; ok && mod != "X" {
		return T(cvss.ValueLabel(k, mod)) + " (M" + k + ":" + mod + ")"
	}
	v, ok := m[k]
	if !ok || v == "X" {
		return ""
	}
	return T(cvss.ValueLabel(k, v)) + " (" + v + ")"
}

func (r *Report) exportColumns() []column {
	T := r.tr.T
	var out []column
	for _, c := range exportHead {
		out = append(out, column{T(c.head), c.width, c.style})
	}
	for _, m := range metricsOf(r.cvss) {
		out = append(out, column{m + T(" : ") + T(cvss.MetricLabel[m]), metricWidth, "center"})
	}
	for _, c := range exportTail {
		out = append(out, column{T(c.head), c.width, c.style})
	}
	return out
}

func (r *Report) exportRows() []exportRow {
	T := r.tr.T
	order := metricsOf(r.cvss)
	var out []exportRow
	for _, v := range r.VLNs {
		retained := v.Decision == "vln"
		shown := showsRisk(v)
		scored := shown && v.Risk.HasScore
		var m map[string]string
		if scored {
			m = cvss.Parse(v.Risk.Vector)
		}
		env := scored && v.Risk.Env
		status, risk, source, version, vector, score, base, context := T("Informative"), T("Info"), "", "", "",
			str(""), str(""), ""
		if retained {
			status = T("Retenue")
		}
		if shown {
			risk = T(riskLabel[v.Risk.Rating])
			source = T("Sévérité du point de contrôle")
		}
		if scored {
			source, version, vector = T("CVSS"), vln.CVSSLabel(r.cvss, env), v.Risk.Vector
			if env {
				source = T("CVSS environnemental")
			}
			score = Cell{Kind: "float", Float: v.Risk.Score}
			base = Cell{Kind: "float", Float: v.Risk.BaseScore}
		}
		if env {
			var facts []string
			for _, f := range v.Risk.Factors {
				facts = append(facts, r.tr.CvssFactor(f))
			}
			context = strings.Join(facts, T(" ; "))
		}
		var adjs []string
		for _, a := range adjustments(v) {
			adjs = append(adjs, r.tr.CvssFactor(a))
		}
		cells := []Cell{str(v.Ref), str(v.Title), str(status), str(strings.Join(v.Projects, ", ")),
			{Kind: "int", Int: v.NItems}, str(risk), str(source), str(version), score, str(vector), base,
			str(strings.Join(adjs, T(" ; "))), str(context)}
		for _, k := range order {
			cells = append(cells, str(metricCell(T, m, k)))
		}
		ref, rec, prio, rating := "", "", "", "info"
		if shown {
			ref, rating = vln.Str(v.Rep, "id"), v.Risk.Rating
		}
		if retained {
			rec, prio = v.RecRef+T(" : ")+v.RecTitle, v.Priority
		}
		cells = append(cells, str(ref), str(strings.Join(v.Failed, ", ")), str(rec), str(prio))
		out = append(out, exportRow{cells, rating, prio})
	}
	return out
}

// ------------------------------------------------------------------ CSV

func csvCell(c Cell, sep, decimal string) string {
	var s string
	switch c.Kind {
	case "float":
		s = strings.ReplaceAll(fmt.Sprintf("%.1f", c.Float), ".", decimal)
	case "int":
		s = strconv.Itoa(c.Int)
	default:
		s = c.Str
		// « +++ » (priorité) ne forme aucune formule
		if first, _ := utf8.DecodeRuneInString(s); s != "" && strings.ContainsRune(formulaStart, first) &&
			strings.Trim(s, "+") != "" {
			s = "'" + s
		}
	}
	if strings.Contains(s, sep) || strings.ContainsAny(s, "\"\r\n") {
		s = `"` + strings.ReplaceAll(s, `"`, `""`) + `"`
	}
	return s
}

// CSV : export CSV (UTF-8 avec BOM, CRLF ; « ; » et virgule décimale en français, « , » et point en anglais).
func (r *Report) CSV() []byte {
	sep, decimal := ",", "."
	if r.tr.IsFR() {
		sep, decimal = ";", ","
	}
	var head []string
	for _, c := range r.exportColumns() {
		head = append(head, csvCell(str(c.head), sep, decimal))
	}
	lines := []string{strings.Join(head, sep)}
	for _, row := range r.exportRows() {
		var cs []string
		for _, c := range row.cells {
			cs = append(cs, csvCell(c, sep, decimal))
		}
		lines = append(lines, strings.Join(cs, sep))
	}
	return []byte("\ufeff" + strings.Join(lines, "\r\n") + "\r\n")
}

// WriteCSV : écrit l'export CSV.
func (r *Report) WriteCSV(path string) error {
	return os.WriteFile(path, r.CSV(), 0o644)
}

// ------------------------------------------------------------------ classeur Excel

// colLetter : 0 -> A, 25 -> Z, 26 -> AA.
func colLetter(i int) string {
	s := ""
	for i++; i > 0; i = (i - 1) / 26 {
		s = string(rune('A'+(i-1)%26)) + s
	}
	return s
}

func xlsxStyle(key string) int {
	switch key {
	case "header":
		return 1
	case "text":
		return 2
	case "center":
		return 3
	case "score":
		return 4
	}
	for i, x := range ratings {
		if key == "risk:"+x {
			return 5 + i
		}
	}
	for i, x := range prios {
		if key == "prio:"+x {
			return 5 + len(ratings) + i
		}
	}
	if key == "title" { // titre d'une feuille annexe (classeurs annexes seulement)
		return 5 + len(ratings) + len(prios)
	}
	panic(fmt.Sprintf("KeyError: '%s'", key))
}

func xlsxFont(color string) string {
	return `<sz val="11"/>` + color + `<name val="Aptos Narrow"/><family val="2"/>`
}

// stylesXML : feuille de styles ; title : style du titre des feuilles annexes, en dernier.
func stylesXML(title bool) string {
	fonts := []string{xlsxFont(""), "<b/>" + xlsxFont(`<color rgb="FFFFFFFF"/>`), "<b/>" + xlsxFont(`<color rgb="FF000000"/>`)}
	for _, p := range prios {
		fonts = append(fonts, "<b/>"+xlsxFont(`<color rgb="FF`+prioColor[p]+`"/>`))
	}
	fills := []string{`<patternFill patternType="none"/>`, `<patternFill patternType="gray125"/>`,
		`<patternFill patternType="solid"><fgColor rgb="FF451DC7"/><bgColor indexed="64"/></patternFill>`}
	for _, x := range ratings {
		fills = append(fills, `<patternFill patternType="solid"><fgColor rgb="FF`+riskFill[x][0]+
			`"/><bgColor indexed="64"/></patternFill>`)
	}
	side := func(s string) string { return "<" + s + ` style="thin"><color rgb="FFBFBFBF"/></` + s + ">" }
	border := side("left") + side("right") + side("top") + side("bottom") + "<diagonal/>"
	top, center := `<alignment vertical="top" wrapText="1"/>`, `<alignment horizontal="center" vertical="top"/>`
	xfs := []string{`<xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>`,
		`<xf numFmtId="0" fontId="1" fillId="2" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" ` +
			`applyAlignment="1"><alignment horizontal="center" vertical="center" wrapText="1"/></xf>`,
		`<xf numFmtId="0" fontId="0" fillId="0" borderId="1" xfId="0" applyBorder="1" applyAlignment="1">` + top + `</xf>`,
		`<xf numFmtId="0" fontId="0" fillId="0" borderId="1" xfId="0" applyBorder="1" applyAlignment="1">` + center +
			`</xf>`,
		`<xf numFmtId="164" fontId="2" fillId="0" borderId="1" xfId="0" applyNumberFormat="1" applyFont="1" ` +
			`applyBorder="1" applyAlignment="1">` + center + `</xf>`}
	for i, x := range ratings {
		f := 2
		if riskFill[x][1] == "FFFFFF" {
			f = 1
		}
		xfs = append(xfs, fmt.Sprintf(`<xf numFmtId="0" fontId="%d" fillId="%d" borderId="1" xfId="0" applyFont="1" `+
			`applyFill="1" applyBorder="1" applyAlignment="1">%s</xf>`, f, 3+i, center))
	}
	for i := range prios {
		xfs = append(xfs, fmt.Sprintf(`<xf numFmtId="0" fontId="%d" fillId="0" borderId="1" xfId="0" applyFont="1" `+
			`applyBorder="1" applyAlignment="1">%s</xf>`, 3+i, center))
	}
	if title {
		xfs = append(xfs, `<xf numFmtId="0" fontId="2" fillId="0" borderId="0" xfId="0" applyFont="1"/>`)
	}
	var b strings.Builder
	b.WriteString(xmlHead + `<styleSheet xmlns="` + nsMain + `"><numFmts count="1"><numFmt numFmtId="164" ` +
		`formatCode="0.0"/></numFmts><fonts count="` + strconv.Itoa(len(fonts)) + `">`)
	for _, f := range fonts {
		b.WriteString("<font>" + f + "</font>")
	}
	b.WriteString(`</fonts><fills count="` + strconv.Itoa(len(fills)) + `">`)
	for _, f := range fills {
		b.WriteString("<fill>" + f + "</fill>")
	}
	b.WriteString(`</fills><borders count="2"><border><left/><right/><top/><bottom/><diagonal/></border>` +
		`<border>` + border + `</border></borders><cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" ` +
		`borderId="0"/></cellStyleXfs><cellXfs count="` + strconv.Itoa(len(xfs)) + `">`)
	for _, x := range xfs {
		b.WriteString(x)
	}
	b.WriteString(`</cellXfs><cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles>` +
		"</styleSheet>")
	return b.String()
}

func cellXML(ref string, c Cell, style int) string {
	head := `<c r="` + ref + `" s="` + strconv.Itoa(style) + `"`
	switch {
	case c.Kind == "float":
		return head + "><v>" + fmt.Sprintf("%.1f", c.Float) + "</v></c>"
	case c.Kind == "int":
		return head + "><v>" + strconv.Itoa(c.Int) + "</v></c>"
	case c.Str == "":
		return head + "/>"
	}
	return head + ` t="inlineStr"><is><t xml:space="preserve">` + docx.Esc(c.Str) + "</t></is></c>"
}

// sheetXML : feuille et plage absolue du filtre automatique.
func (r *Report) sheetXML() (string, string) {
	cols := r.exportColumns()
	data := r.exportRows()
	last, n := colLetter(len(cols)-1), strconv.Itoa(len(data)+1)
	span := "A1:" + last + n
	var b strings.Builder
	b.WriteString(xmlHead + `<worksheet xmlns="` + nsMain + `" xmlns:r="` + nsRel + `"><sheetPr><pageSetUpPr ` +
		`fitToPage="1"/></sheetPr><dimension ref="` + span + `"/><sheetViews><sheetView workbookViewId="0"><pane ` +
		`ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews>` +
		`<sheetFormatPr defaultRowHeight="15"/><cols>`)
	for i, c := range cols {
		k := strconv.Itoa(i + 1)
		b.WriteString(`<col min="` + k + `" max="` + k + `" width="` + strconv.Itoa(c.width) + `" customWidth="1"/>`)
	}
	b.WriteString(`</cols><sheetData><row r="1">`)
	for i, c := range cols {
		b.WriteString(cellXML(colLetter(i)+"1", str(c.head), xlsxStyle("header")))
	}
	b.WriteString("</row>")
	for k, row := range data {
		rn := strconv.Itoa(k + 2)
		b.WriteString(`<row r="` + rn + `">`)
		for i, c := range row.cells {
			if i >= len(cols) {
				break // zip() Python : s'arrête à la plus courte
			}
			var style int
			switch kind := cols[i].style; kind {
			case "risk":
				style = xlsxStyle("risk:" + row.rating)
			case "prio":
				if containsStr(prios, row.prio) {
					style = xlsxStyle("prio:" + row.prio)
				} else {
					style = xlsxStyle("center")
				}
			default:
				style = xlsxStyle(kind)
			}
			b.WriteString(cellXML(colLetter(i)+rn, c, style))
		}
		b.WriteString("</row>")
	}
	// impression : A4 paysage, toutes les colonnes sur la largeur de la page
	b.WriteString(`</sheetData><autoFilter ref="` + span + `"/><pageMargins left="0.4" right="0.4" top="0.5" ` +
		`bottom="0.5" header="0.3" footer="0.3"/><pageSetup paperSize="9" orientation="landscape" fitToWidth="1" ` +
		`fitToHeight="0"/></worksheet>`)
	return b.String(), "$A$1:$" + last + "$" + n
}

func containsStr(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

// bookSheet : feuille d'un classeur, avec la plage absolue de son filtre automatique.
type bookSheet struct{ name, xml, absolute string }

// bookParts : parties d'un classeur et leur ordre dans l'archive.
func bookParts(sheets []bookSheet, styles string) (*docx.Parts, []string) {
	n := len(sheets)
	var ct, names, defs, rels strings.Builder
	order := []string{"[Content_Types].xml", "_rels/.rels", "xl/workbook.xml", "xl/_rels/workbook.xml.rels"}
	p := &docx.Parts{M: map[string][]byte{}}
	for i, sh := range sheets {
		k := strconv.Itoa(i + 1)
		ct.WriteString(`<Override PartName="/xl/worksheets/sheet` + k + `.xml" ` +
			`ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>`)
		names.WriteString(`<sheet name="` + docx.Esc(sh.name) + `" sheetId="` + k + `" r:id="rId` + k + `"/>`)
		defs.WriteString(`<definedName name="_xlnm._FilterDatabase" localSheetId="` + strconv.Itoa(i) + `" hidden="1">` +
			docx.Esc("'"+strings.ReplaceAll(sh.name, "'", "''")+"'") + "!" + sh.absolute + "</definedName>")
		rels.WriteString(`<Relationship Id="rId` + k + `" Type="` + nsRel + `/worksheet" Target="worksheets/sheet` + k +
			`.xml"/>`)
		order = append(order, "xl/worksheets/sheet"+k+".xml")
		p.M["xl/worksheets/sheet"+k+".xml"] = []byte(sh.xml)
	}
	order = append(order, "xl/styles.xml")
	p.M["[Content_Types].xml"] = []byte(xmlHead + `<Types xmlns="http://schemas.openxmlformats.org/package/2006/` +
		`content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>` +
		`<Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ` +
		`ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>` + ct.String() +
		`<Override PartName="/xl/styles.xml" ` +
		`ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/></Types>`)
	p.M["_rels/.rels"] = []byte(xmlHead + `<Relationships xmlns="` + nsPkg + `"><Relationship Id="rId1" ` +
		`Type="` + nsRel + `/officeDocument" Target="xl/workbook.xml"/></Relationships>`)
	p.M["xl/workbook.xml"] = []byte(xmlHead + `<workbook xmlns="` + nsMain + `" xmlns:r="` + nsRel + `"><bookViews>` +
		`<workbookView/></bookViews><sheets>` + names.String() + `</sheets><definedNames>` + defs.String() +
		"</definedNames></workbook>")
	p.M["xl/_rels/workbook.xml.rels"] = []byte(xmlHead + `<Relationships xmlns="` + nsPkg + `">` + rels.String() +
		`<Relationship Id="rId` + strconv.Itoa(n+1) + `" Type="` + nsRel + `/styles" Target="styles.xml"/>` +
		`</Relationships>`)
	p.M["xl/styles.xml"] = []byte(styles)
	return p, order
}

// XLSXParts : parties du classeur et leur ordre dans l'archive.
func (r *Report) XLSXParts() (*docx.Parts, []string) {
	sheet, absolute := r.sheetXML()
	return bookParts([]bookSheet{{r.tr.T("Vulnérabilités"), sheet, absolute}}, stylesXML(false))
}

// WriteXLSX : écrit le classeur Excel (dates fixes : sortie reproductible).
func (r *Report) WriteXLSX(path string) error {
	p, order := r.XLSXParts()
	return docx.Write(path, p, order)
}

// ------------------------------------------------------------------ classeurs annexes (preuves complètes)

const annexCellMax = 32767 // caractères d'une cellule Excel

var annexWidth = [2]int{10, 60} // largeur d'une colonne : minimale, maximale (texte renvoyé à la ligne au-delà)

// AnnexVLNs : vulnérabilités dont un tableau de constats du rapport Word est incomplet (--max-rows, listes coupées),
// dont le constat des projets est résumé ou dont un point de contrôle a un détail (ex. une ligne par CVE retenue) : un
// classeur annexe chacune, cité par le rapport.
func (r *Report) AnnexVLNs() []*vln.VLN {
	var out []*vln.VLN
	for _, v := range r.VLNs {
		if r.Annexed(v) {
			out = append(out, v)
		}
	}
	return out
}

// annexSheet : feuille du classeur annexe.
type annexSheet struct {
	name, title string
	heads       []string
	data        [][]Cell
}

// annexTable : annex_table : en-têtes et cellules d'une feuille (lignes préfixées du projet) : colonnes dans l'ordre
// d'apparition, traduites comme dans le rapport, sans troncature.
func (r *Report) annexTable(prs []projectRows) ([]string, [][]Cell) {
	tr := r.tr
	var colsList []string
	seen := map[string]bool{}
	addCol := func(k string) {
		if !seen[k] {
			seen[k] = true
			colsList = append(colsList, k)
		}
	}
	var rows []map[string]string
	for _, pr := range prs {
		for _, row := range pr.rows {
			m := map[string]string{"projet": tr.Value(Cut(pr.p, annexCellMax))}
			addCol("projet")
			for _, kv := range row.Items() {
				addCol(kv.K)
				s := ""
				if x := j.Of(kv.V.X); !x.Nil() {
					s = x.Py()
				}
				m[kv.K] = tr.Value(Cut(s, annexCellMax))
			}
			rows = append(rows, m)
		}
	}
	if len(rows) == 0 {
		return nil, nil
	}
	heads := make([]string, len(colsList))
	for i, c := range colsList {
		heads[i] = tr.Column(c)
	}
	data := make([][]Cell, len(rows))
	for n, row := range rows {
		cells := make([]Cell, len(colsList))
		for i, c := range colsList {
			x, ok := row[c]
			if !ok {
				x = tr.Value("")
			}
			cells[i] = str(x)
		}
		data[n] = cells
	}
	return heads, data
}

// constatsCols : colonnes de la feuille « Constats ».
var constatsCols = []string{"contrôle", "projets", "constat", "type d'élément", "nombre", "éléments", "lignes de preuve"}

// constatsTable : feuille « Constats » : une ligne par constat (mergedConstats), éléments et projets un par ligne de
// texte, cause décrite colonne par colonne (précédée du point de contrôle quand la ligne en réunit plusieurs).
func (r *Report) constatsTable(lines []*constatLine) ([]string, [][]Cell) {
	tr := r.tr
	var data [][]Cell
	for _, line := range lines {
		c0 := line.cs[0]
		var desc, ids []string
		rows := 0
		for _, c := range line.cs {
			ids = append(ids, c.ID)
			rows += c.Rows
			if len(line.cs) > 1 {
				desc = append(desc, c.ID+tr.T(" :"))
			}
			for _, e := range c.Cause {
				if !emptyVals.Has(j.PyStrip(e.v)) {
					desc = append(desc, tr.Column(e.k)+tr.T(" : ")+tr.Value(e.v))
				}
			}
		}
		ps := make([]string, len(c0.Projects))
		for i, p := range c0.Projects {
			ps[i] = tr.Value(p)
		}
		items := lineItems(line)
		labels := make([]string, len(items))
		for i, it := range items {
			labels[i] = label(tr, it)
		}
		kind, count := str(""), str("")
		if c0.Item != "" {
			kind, count = str(tr.Column(c0.Item)), Cell{Kind: "int", Int: len(items)}
		}
		data = append(data, []Cell{str(strings.Join(ids, "\n")), str(strings.Join(ps, "\n")),
			str(Cut(strings.Join(desc, "\n"), annexCellMax)), kind, count,
			str(Cut(strings.Join(labels, "\n"), annexCellMax)), {Kind: "int", Int: rows}})
	}
	heads := make([]string, len(constatsCols))
	for i, c := range constatsCols {
		heads[i] = tr.Column(c)
	}
	return heads, data
}

// perProjectTable : feuille « Constat par projet » : constat de chaque point de contrôle dans chaque projet, les
// projets au constat identique réunis.
func (r *Report) perProjectTable(v *vln.VLN) ([]string, [][]Cell) {
	tr := r.tr
	var data [][]Cell
	for _, group := range v.Checks {
		var order []string
		same := map[string][]string{}
		for _, it := range group {
			o := vln.Str(it.R, "observed")
			if _, ok := same[o]; !ok {
				order = append(order, o)
			}
			same[o] = append(same[o], tr.Value(it.P))
		}
		for _, o := range order {
			data = append(data, []Cell{str(vln.Str(group[0].R, "id")), str(strings.Join(same[o], "\n")),
				str(Cut(tr.Observed(o), annexCellMax))})
		}
	}
	return []string{tr.Column("contrôle"), tr.Column("projets"), tr.Column("constat")}, data
}

// annexSheets : feuilles du classeur annexe d'une vulnérabilité : « Constats » (une cause par ligne, tous les points
// de contrôle), « Constat par projet » si le rapport résume le constat des projets, puis les preuves : une feuille par
// point de contrôle ayant des lignes de preuve, dans l'ordre du rapport, suivie de celle de son détail s'il en a un ;
// toutes les lignes, projets dans l'ordre du rapport, ressources exposées ou liées à un chemin de privilèges en tête ;
// colonnes et valeurs traduites comme dans le rapport, sans troncature.
func (r *Report) annexSheets(v *vln.VLN) []annexSheet {
	tr := r.tr
	head := v.Ref + tr.T(" : ") + v.Title
	var out []annexSheet
	per := make([][]*Constat, len(v.Checks))
	for i, g := range v.Checks {
		per[i] = r.ConstatsOf(g, v.Hot)
	}
	if lines := mergedConstats(per); len(lines) > 0 {
		title := head + tr.T(" — un constat par ligne ; preuves : une feuille par point de contrôle.")
		tokens := false
		for _, line := range lines {
			for _, c := range line.cs {
				tokens = tokens || c.Tokens
			}
		}
		if tokens {
			title += tr.T(" PROJECT_ID et PROJECT_NUMBER désignent l'identifiant et le numéro de chacun des projets " +
				"de la ligne.")
		}
		heads, data := r.constatsTable(lines)
		out = append(out, annexSheet{tr.T("Constats"), title, heads, data})
	}
	multi := len(v.Projects) > 1
	for _, g := range v.Checks {
		if Condensed(g, multi) {
			heads, data := r.perProjectTable(v)
			out = append(out, annexSheet{tr.T("Constat par projet"), head + tr.T(" — constat de chaque projet."), heads,
				data})
			break
		}
	}
	for _, group := range v.Checks {
		id := vln.Str(group[0].R, "id")
		title := id + tr.T(" : ") + r.ckRes(group[0].R, "title")
		if heads, data := r.annexTable(Ranked(group, v.Hot)); len(data) > 0 {
			out = append(out, annexSheet{id, title, heads, data})
		}
		if heads, data := r.annexTable(RankedKey(group, v.Hot, "details")); len(data) > 0 {
			out = append(out, annexSheet{r.DetailsSheet(group), title + tr.T(" (liste détaillée)"), heads, data})
		}
	}
	return out
}

// cellText : texte d'une cellule (largeur de colonne).
func cellText(c Cell) string {
	switch c.Kind {
	case "int":
		return strconv.Itoa(c.Int)
	case "float":
		return fmt.Sprintf("%.1f", c.Float)
	}
	return c.Str
}

// annexColWidth : largeur d'une colonne : texte le plus long (sa ligne la plus longue s'il en a plusieurs), bornée.
func annexColWidth(texts []string) int {
	longest := 0
	for _, t := range texts {
		for _, x := range strings.Split(t, "\n") {
			longest = max(longest, j.RuneLen(x))
		}
	}
	return min(annexWidth[1], max(annexWidth[0], longest+2))
}

// annexSheetXML : titre (ligne 1), en-tête figé avec filtre automatique (ligne 2), une ligne par élément ; feuille et
// plage absolue du filtre.
func annexSheetXML(sh annexSheet) (string, string) {
	last, n := colLetter(len(sh.heads)-1), strconv.Itoa(len(sh.data)+2)
	var b strings.Builder
	b.WriteString(xmlHead + `<worksheet xmlns="` + nsMain + `" xmlns:r="` + nsRel + `"><sheetPr><pageSetUpPr ` +
		`fitToPage="1"/></sheetPr><dimension ref="A1:` + last + n + `"/><sheetViews><sheetView workbookViewId="0">` +
		`<pane ySplit="2" topLeftCell="A3" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews>` +
		`<sheetFormatPr defaultRowHeight="15"/><cols>`)
	for i, h := range sh.heads {
		texts := []string{h}
		for _, row := range sh.data {
			texts = append(texts, cellText(row[i]))
		}
		k := strconv.Itoa(i + 1)
		b.WriteString(`<col min="` + k + `" max="` + k + `" width="` + strconv.Itoa(annexColWidth(texts)) +
			`" customWidth="1"/>`)
	}
	b.WriteString(`</cols><sheetData><row r="1">` + cellXML("A1", str(sh.title), xlsxStyle("title")) +
		`</row><row r="2">`)
	for i, h := range sh.heads {
		b.WriteString(cellXML(colLetter(i)+"2", str(h), xlsxStyle("header")))
	}
	b.WriteString("</row>")
	for k, row := range sh.data {
		rn := strconv.Itoa(k + 3)
		b.WriteString(`<row r="` + rn + `">`)
		for i, x := range row {
			b.WriteString(cellXML(colLetter(i)+rn, x, xlsxStyle("text")))
		}
		b.WriteString("</row>")
	}
	// impression : A4 paysage, toutes les colonnes sur la largeur de la page
	b.WriteString(`</sheetData><autoFilter ref="A2:` + last + n + `"/><pageMargins left="0.4" right="0.4" top="0.5" ` +
		`bottom="0.5" header="0.3" footer="0.3"/><pageSetup paperSize="9" orientation="landscape" fitToWidth="1" ` +
		`fitToHeight="0"/></worksheet>`)
	return b.String(), "$A$2:$" + last + "$" + n
}

// AnnexParts : parties du classeur annexe d'une vulnérabilité et leur ordre dans l'archive.
func (r *Report) AnnexParts(v *vln.VLN) (*docx.Parts, []string) {
	var sheets []bookSheet
	for _, sh := range r.annexSheets(v) {
		x, absolute := annexSheetXML(sh)
		sheets = append(sheets, bookSheet{sh.name, x, absolute})
	}
	return bookParts(sheets, stylesXML(true))
}

// Annex : classeur annexe écrit.
type Annex struct {
	VLN  *vln.VLN
	Path string
}

// WriteAnnexes : écrit les classeurs annexes dans le dossier du rapport Word.
func (r *Report) WriteAnnexes(dir string) ([]Annex, error) {
	var out []Annex
	for _, v := range r.AnnexVLNs() {
		path := filepath.Join(dir, r.AnnexFile(v))
		p, order := r.AnnexParts(v)
		if err := docx.Write(path, p, order); err != nil {
			return out, err
		}
		out = append(out, Annex{v, path})
	}
	return out, nil
}

// StaleAnnexes : classeurs annexes laissés par un rapport précédent du même nom et non cités par celui-ci
// (numérotation des vulnérabilités changée) : signalés, jamais supprimés.
func (r *Report) StaleAnnexes(dir string, written []Annex) []string {
	pat := regexp.MustCompile(`^` + regexp.QuoteMeta(r.annex) + `-VLN[0-9]+\.xlsx$`)
	names := map[string]bool{}
	for _, a := range written {
		names[filepath.Base(a.Path)] = true
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		if n := e.Name(); pat.MatchString(n) && !names[n] {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}
