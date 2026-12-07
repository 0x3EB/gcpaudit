package wordreport

// Export tabulaire des vulnérabilités du rapport (portage de gcpaudit/export.py) : CSV et classeur Excel, une ligne
// par vulnérabilité, avec le vecteur CVSS décomposé selon la version choisie (--cvss). Sorties identiques au Python
// (CSV octet pour octet, parties du classeur vérifiées par empreinte : testdata/cases.json).

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"unicode/utf8"

	"gcpaudit/internal/cvss"
	"gcpaudit/internal/docx"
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
	panic(fmt.Sprintf("KeyError: '%s'", key))
}

func xlsxFont(color string) string {
	return `<sz val="11"/>` + color + `<name val="Aptos Narrow"/><family val="2"/>`
}

func stylesXML() string {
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

// XLSXParts : parties du classeur et leur ordre dans l'archive.
func (r *Report) XLSXParts() (*docx.Parts, []string) {
	name := r.tr.T("Vulnérabilités")
	sheet, absolute := r.sheetXML()
	order := []string{"[Content_Types].xml", "_rels/.rels", "xl/workbook.xml", "xl/_rels/workbook.xml.rels",
		"xl/worksheets/sheet1.xml", "xl/styles.xml"}
	parts := map[string]string{
		"[Content_Types].xml": xmlHead + `<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">` +
			`<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>` +
			`<Default Extension="xml" ContentType="application/xml"/>` +
			`<Override PartName="/xl/workbook.xml" ` +
			`ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>` +
			`<Override PartName="/xl/worksheets/sheet1.xml" ` +
			`ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>` +
			`<Override PartName="/xl/styles.xml" ` +
			`ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/></Types>`,
		"_rels/.rels": xmlHead + `<Relationships xmlns="` + nsPkg + `"><Relationship Id="rId1" ` +
			`Type="` + nsRel + `/officeDocument" Target="xl/workbook.xml"/></Relationships>`,
		"xl/workbook.xml": xmlHead + `<workbook xmlns="` + nsMain + `" xmlns:r="` + nsRel + `"><bookViews>` +
			`<workbookView/></bookViews><sheets><sheet name="` + docx.Esc(name) + `" sheetId="1" r:id="rId1"/>` +
			`</sheets><definedNames><definedName name="_xlnm._FilterDatabase" localSheetId="0" hidden="1">` +
			docx.Esc("'"+strings.ReplaceAll(name, "'", "''")+"'") + "!" + absolute + "</definedName></definedNames>" +
			"</workbook>",
		"xl/_rels/workbook.xml.rels": xmlHead + `<Relationships xmlns="` + nsPkg + `"><Relationship Id="rId1" ` +
			`Type="` + nsRel + `/worksheet" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Type="` + nsRel +
			`/styles" Target="styles.xml"/></Relationships>`,
		"xl/worksheets/sheet1.xml": sheet,
		"xl/styles.xml":            stylesXML(),
	}
	p := &docx.Parts{M: map[string][]byte{}}
	for k, v := range parts {
		p.M[k] = []byte(v)
	}
	return p, order
}

// WriteXLSX : écrit le classeur Excel (dates fixes : sortie reproductible).
func (r *Report) WriteXLSX(path string) error {
	p, order := r.XLSXParts()
	return docx.Write(path, p, order)
}
