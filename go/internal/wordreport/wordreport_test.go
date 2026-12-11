package wordreport

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gcpaudit/internal/demo"
	"gcpaudit/internal/docx"
	"gcpaudit/internal/i18n"
	"gcpaudit/internal/j"
	"gcpaudit/internal/lateral"
	"gcpaudit/internal/model"
	"gcpaudit/internal/vln"

	_ "gcpaudit/internal/checks/all"
)

// Parité avec le gcpaudit Python : testdata/cases.json (gen_wordreport.py) donne, pour chaque cas, l'empreinte de
// chaque partie du .docx produit par Python. En cas d'écart, WORDREPORT_DUMP=<dossier> écrit les parties produites
// par Go, à comparer avec celles du rapport Python (même collecte, même fiche de mission).

type rawSpec struct {
	Base    string `json:"base"`
	File    string `json:"file"` // collecte go/testdata/raw_<file>.json
	Rename  string `json:"rename"`
	Deny    bool   `json:"deny"`
	Ctrl    bool   `json:"ctrl"`    // caractères interdits en XML 1.0 dans les noms des clés d'API
	Partial bool   `json:"partial"` // session expirée, liste de pare-feu tronquée
	Editors int    `json:"editors"` // membres ajoutés au rôle Editor du projet
}

type wcase struct {
	Name     string          `json:"name"`
	Raws     []rawSpec       `json:"raws"`
	Post     string          `json:"post"`
	Mission  json.RawMessage `json:"mission"`
	Options  map[string]any
	Template bool `json:"template"`
	Dotx     bool `json:"template_dotx"`
	DeckTpl  bool `json:"deck_template"` // support sur le modèle PowerPoint synthétique
	Expected struct {
		Order     []string          `json:"order"`
		Parts     map[string]string `json:"parts"`
		Level     string            `json:"level"`
		VLNs      []string          `json:"vlns"`
		Warnings  []string          `json:"warnings"`
		Explain   []string          `json:"explain"`
		Strengths []string          `json:"strengths"`
		Missing   []string          `json:"untranslated"`
		CSV       string            `json:"csv"`  // empreinte de l'export CSV
		XLSX      tplParts          `json:"xlsx"` // empreinte de chaque partie du classeur Excel
		Annexes   []struct {        // classeurs annexes : nom et empreinte de chaque partie
			File  string            `json:"file"`
			Order []string          `json:"order"`
			Parts map[string]string `json:"parts"`
		} `json:"annexes"`
		Deck tplParts `json:"deck"` // support de restitution intermédiaire : empreinte de chaque partie
	} `json:"expected"`
}

type tplParts struct {
	Order []string          `json:"order"`
	Parts map[string]string `json:"parts"`
}

type fixture struct {
	Template tplParts          `json:"template"`
	Dotx     tplParts          `json:"template_dotx"` // variante .dotm : type de contenu « modèle », macros
	Potm     tplParts          `json:"template_pptx"` // modèle PowerPoint synthétique (.potm)
	Image    string            `json:"image"`
	Cases    []wcase           `json:"cases"`
	Init     map[string]string `json:"init"`
}

func load(t *testing.T) fixture {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "cases.json"))
	if err != nil {
		t.Fatal(err)
	}
	var f fixture
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	return f
}

// writeTemplate : modèle synthétique, parties dans l'ordre de Python.
func writeTemplate(t *testing.T, f fixture, dir string) string {
	t.Helper()
	return writeParts(t, f.Template, filepath.Join(dir, "t.docx"))
}

func writeParts(t *testing.T, tp tplParts, p string) string {
	t.Helper()
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	for _, n := range tp.Order {
		data, _ := base64.StdEncoding.DecodeString(tp.Parts[n])
		w, err := z.CreateHeader(&zip.FileHeader{Name: n, Method: zip.Deflate})
		if err != nil {
			t.Fatal(err)
		}
		w.Write(data)
	}
	z.Close()
	if err := os.WriteFile(p, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func decode(t *testing.T, b []byte) j.V {
	t.Helper()
	v, err := j.DecodeBytes(b)
	if err != nil {
		t.Fatal(err)
	}
	return j.Of(v)
}

// ctrlChars : caractères interdits en XML 1.0 (saut de ligne manuel Word, ANSI, NUL), CTRL de gen_wordreport.py.
const ctrlChars = "\x0b\x1b[31m\x00\ufffe"

// makeRaw : mêmes transformations que make_raw (gen_wordreport.py), dans le même ordre : collecte de go/testdata,
// caractères interdits, collecte partielle, membres ajoutés au rôle Editor, renommage du projet, droits refusés.
func makeRaw(t *testing.T, s rawSpec) j.V {
	t.Helper()
	var raw j.V
	if s.File != "" {
		b, err := os.ReadFile(filepath.Join("..", "..", "testdata", "raw_"+s.File+".json"))
		if err != nil {
			t.Fatal(err)
		}
		raw = decode(t, b)
	} else {
		raws := demo.Raws()
		raw = raws[0]
		if s.Base == "dev" {
			raw = raws[1]
		}
	}
	if s.Ctrl {
		for _, k := range raw.G("calls").G("apikeys.keys").G("data").L() {
			name := "clé"
			if x := k.G("displayName"); x.Truthy() {
				name = x.Str()
			}
			k.Map().Set("displayName", name+ctrlChars+" fin")
		}
	}
	if s.Partial {
		raw.G("meta").Map().Set("auth_failed", "invalid_grant: session expirée")
		raw.G("calls").G("compute.firewalls").Map().Set("truncated", true)
	}
	if s.Editors > 0 {
		for _, b := range raw.G("calls").G("crm.iam").G("data").G("bindings").L() {
			if b.G("role").Str() == "roles/editor" {
				members, _ := b.G("members").X.([]any)
				for k := 0; k < s.Editors; k++ {
					members = append(members, fmt.Sprintf("user:ops-%d@example.com", k))
				}
				b.Map().Set("members", members)
			}
		}
	}
	if s.Rename != "" {
		b, err := j.Marshal(raw.X, 0)
		if err != nil {
			t.Fatal(err)
		}
		raw = decode(t, []byte(strings.ReplaceAll(string(b), raw.G("meta").G("project").Str(), s.Rename)))
	}
	if s.Deny {
		calls := raw.G("calls").Map()
		for _, k := range calls.Keys() {
			if k != "crm.project" {
				calls.Set(k, j.M("status", "denied", "error", "403 PERMISSION_DENIED"))
			}
		}
	}
	return raw
}

func sha(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func TestParity(t *testing.T) {
	f := load(t)
	dir := t.TempDir()
	tpl := writeTemplate(t, f, dir)
	dotx := writeParts(t, f.Dotx, filepath.Join(dir, "t.dotm"))
	potm := writeParts(t, f.Potm, filepath.Join(dir, "t.potm"))
	img := filepath.Join(dir, "logo.png")
	data, _ := base64.StdEncoding.DecodeString(f.Image)
	os.WriteFile(img, data, 0o644)
	imgJSON, _ := json.Marshal(img)
	imgEsc := strings.Trim(string(imgJSON), `"`)
	for _, c := range f.Cases {
		t.Run(c.Name, func(t *testing.T) {
			var entries []vln.Entry
			var ctxs []*model.Ctx
			for _, s := range c.Raws {
				ctx, res, cov := model.Run(makeRaw(t, s), false, nil, nil)
				if c.Post == "allpass" {
					for _, r := range res {
						if st := vln.Str(r, "status"); st == "FAIL" || st == "INFO" {
							r.Set("status", "PASS")
							r.Delete("cvss")
						}
					}
					cov = nil
				}
				entries = append(entries, vln.Entry{Ctx: ctx, Results: res, Coverage: cov})
				ctxs = append(ctxs, ctx)
			}
			mission := decode(t, []byte(strings.ReplaceAll(string(c.Mission), "@IMAGE@", imgEsc)))
			o := Options{Threshold: 5.0, MaxVLN: 0, MaxRows: 10}
			if v, ok := c.Options["threshold"].(float64); ok {
				o.Threshold = v
			}
			if v, ok := c.Options["max_vln"].(float64); ok {
				o.MaxVLN = int(v)
			}
			if v, ok := c.Options["max_rows"].(float64); ok {
				o.MaxRows = int(v)
			}
			if v, ok := c.Options["lang"].(string); ok {
				o.Lang = v
			}
			if v, ok := c.Options["cvss"].(string); ok {
				o.CVSS = v
			}
			if v, ok := c.Options["annex"].(string); ok {
				o.Annex = v
			}
			path := ""
			switch {
			case c.Dotx:
				path = dotx
			case c.Template:
				path = tpl
			}
			r, err := New(entries, lateral.Lateral(ctxs), mission, path, o)
			if err != nil {
				t.Fatal(err)
			}
			parts, err := r.Build()
			if err != nil {
				t.Fatal(err)
			}
			// export CSV / Excel : avant le relevé des textes non traduits (comme gen_wordreport.py)
			csvData := r.CSV()
			xparts, xorder := r.XLSXParts()
			if got := sha(csvData); got != c.Expected.CSV {
				t.Errorf("export CSV différent du Python")
			}
			// classeurs annexes : avant le relevé des textes non traduits, comme le CSV et le classeur
			annexVLNs := r.AnnexVLNs()
			if len(annexVLNs) != len(c.Expected.Annexes) {
				t.Errorf("%d classeur(s) annexe(s), attendu %d", len(annexVLNs), len(c.Expected.Annexes))
			}
			for i, v := range annexVLNs {
				ap, aorder := r.AnnexParts(v)
				if i >= len(c.Expected.Annexes) {
					break
				}
				ea := c.Expected.Annexes[i]
				if r.AnnexFile(v) != ea.File {
					t.Errorf("classeur annexe %q, attendu %q", r.AnnexFile(v), ea.File)
				}
				if strings.Join(aorder, "|") != strings.Join(ea.Order, "|") {
					t.Errorf("ordre des parties de %s : %v, attendu %v", ea.File, aorder, ea.Order)
				}
				for _, n := range ea.Order {
					if got := sha(ap.M[n]); got != ea.Parts[n] {
						t.Errorf("partie %s du classeur annexe %s différente du Python", n, ea.File)
					}
				}
				if d := os.Getenv("WORDREPORT_DUMP"); d != "" {
					for n, b := range ap.M {
						p := filepath.Join(d, c.Name, "annex-"+v.Ref, filepath.FromSlash(n))
						os.MkdirAll(filepath.Dir(p), 0o755)
						os.WriteFile(p, b, 0o644)
					}
				}
			}
			// support de restitution intermédiaire : avant le relevé des textes non traduits
			deckTpl := ""
			if c.DeckTpl {
				deckTpl = potm
			}
			deck, err := NewDeck(r, deckTpl)
			if err != nil {
				t.Fatal(err)
			}
			kparts, korder := deck.Parts()
			if strings.Join(korder, "|") != strings.Join(c.Expected.Deck.Order, "|") {
				t.Errorf("ordre des parties du support : %v, attendu %v", korder, c.Expected.Deck.Order)
			}
			for _, n := range c.Expected.Deck.Order {
				if got := sha(kparts[n]); got != c.Expected.Deck.Parts[n] {
					t.Errorf("partie %s du support différente du Python", n)
				}
			}
			if d := os.Getenv("WORDREPORT_DUMP"); d != "" {
				for n, b := range kparts {
					p := filepath.Join(d, c.Name, "pptx", filepath.FromSlash(n))
					os.MkdirAll(filepath.Dir(p), 0o755)
					os.WriteFile(p, b, 0o644)
				}
			}
			if strings.Join(xorder, "|") != strings.Join(c.Expected.XLSX.Order, "|") {
				t.Errorf("ordre des parties du classeur : %v, attendu %v", xorder, c.Expected.XLSX.Order)
			}
			for _, n := range c.Expected.XLSX.Order {
				if got := sha(xparts.M[n]); got != c.Expected.XLSX.Parts[n] {
					t.Errorf("partie %s du classeur différente du Python", n)
				}
			}
			if d := os.Getenv("WORDREPORT_DUMP"); d != "" {
				os.MkdirAll(filepath.Join(d, c.Name), 0o755)
				os.WriteFile(filepath.Join(d, c.Name, "export.csv"), csvData, 0o644)
				for n, b := range xparts.M {
					p := filepath.Join(d, c.Name, "xlsx", filepath.FromSlash(n))
					os.MkdirAll(filepath.Dir(p), 0o755)
					os.WriteFile(p, b, 0o644)
				}
				for n, b := range parts.M {
					p := filepath.Join(d, c.Name, filepath.FromSlash(n))
					os.MkdirAll(filepath.Dir(p), 0o755)
					os.WriteFile(p, b, 0o644)
				}
			}
			e := c.Expected
			if got := parts.Names(r.Tpl.Order); strings.Join(got, "|") != strings.Join(e.Order, "|") {
				t.Errorf("ordre des parties : %v, attendu %v", got, e.Order)
			}
			for _, n := range e.Order {
				if got := sha(parts.M[n]); got != e.Parts[n] {
					t.Errorf("partie %s différente du Python (WORDREPORT_DUMP=<dossier> pour l'examiner)", n)
				}
			}
			if r.Level != e.Level {
				t.Errorf("niveau %q, attendu %q", r.Level, e.Level)
			}
			var vl []string
			for _, v := range r.VLNs {
				vl = append(vl, v.Ref+"|"+v.Decision+"|"+map[bool]string{true: "True", false: "False"}[v.Capped]+"|"+
					j.PyFloat(v.Score)+"|"+v.Title)
			}
			eq(t, "VLN", vl, e.VLNs)
			var ws []string
			for _, w := range r.Warnings() {
				ws = append(ws, strings.ReplaceAll(w, img, "@IMAGE@"))
			}
			eq(t, "avertissements", ws, e.Warnings)
			eq(t, "--explain", r.Explain(), e.Explain)
			eq(t, "points forts", r.Strengths(), e.Strengths)
			eq(t, "textes non traduits", r.tr.MissingSorted(), e.Missing)
			if len(e.Missing) > 0 {
				t.Errorf("textes non traduits (gcpaudit/i18n_en.py) : %v", e.Missing)
			}
		})
	}
}

func eq(t *testing.T, what string, got, want []string) {
	t.Helper()
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("%s :\n%s\nattendu :\n%s", what, strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestInitMission(t *testing.T) {
	f := load(t)
	dir := t.TempDir()
	tpl := writeTemplate(t, f, dir)
	for name, path := range map[string]string{"builtin": "", "template": tpl} {
		out := filepath.Join(dir, "m_"+name+".json")
		if _, err := InitMission(out, path, nil); err != nil {
			t.Fatal(err)
		}
		b, _ := os.ReadFile(out)
		if got := strings.ReplaceAll(string(b), "\r\n", "\n"); got != f.Init[name] {
			t.Errorf("fiche de mission %s :\n%s\nattendu :\n%s", name, got, f.Init[name])
		}
	}
}

// TestWriteReproducible : deux écritures du même rapport donnent le même fichier ; l'outil n'est jamais nommé.
func TestWriteReproducible(t *testing.T) {
	raws := demo.Raws()
	var outs [][]byte
	for i := 0; i < 2; i++ {
		var entries []vln.Entry
		var ctxs []*model.Ctx
		for _, raw := range raws {
			ctx, res, cov := model.Run(raw, false, nil, nil)
			entries = append(entries, vln.Entry{Ctx: ctx, Results: res, Coverage: cov})
			ctxs = append(ctxs, ctx)
		}
		r, err := New(entries, lateral.Lateral(ctxs), j.Of(j.M("report_date", "2026-12-10")), "",
			Options{Threshold: 5.0, MaxRows: 10})
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(t.TempDir(), "r.docx")
		if err := r.Write(p); err != nil {
			t.Fatal(err)
		}
		b, _ := os.ReadFile(p)
		outs = append(outs, b)
		zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
		if err != nil {
			t.Fatal(err)
		}
		if zr.File[0].Name != "[Content_Types].xml" {
			t.Errorf("première partie : %s", zr.File[0].Name)
		}
		for _, zf := range zr.File {
			rc, _ := zf.Open()
			var buf bytes.Buffer
			buf.ReadFrom(rc)
			rc.Close()
			if strings.Contains(strings.ToLower(buf.String()), "gcpaudit") {
				t.Errorf("%s nomme l'outil", zf.Name)
			}
		}
	}
	if !bytes.Equal(outs[0], outs[1]) {
		t.Error("deux écritures différentes")
	}
}

func TestHelpers(t *testing.T) {
	for in, want := range map[string]string{"2026-12-10": "10 décembre 2026", "2026-02-30": "2026-02-30",
		"": "", "pas une date": "pas une date", "2026-12-10T08:00:00Z": "10 décembre 2026"} {
		if got := FrDate(in); got != want {
			t.Errorf("FrDate(%q) = %q, attendu %q", in, got, want)
		}
	}
	if got := Cut(strings.Repeat("é", 10)+"  x", 12); got != strings.Repeat("é", 10)+"…" {
		t.Errorf("Cut : %q", got)
	}
	if got := lcfirst("VM exposées"); got != "VM exposées" {
		t.Errorf("lcfirst : %q", got)
	}
	if got := lcfirst("Chemins"); got != "chemins" {
		t.Errorf("lcfirst : %q", got)
	}
	if _, err := docx.NewTemplate(filepath.Join(t.TempDir(), "absent.docx")); err == nil {
		t.Error("modèle absent accepté")
	}
}

// TestDates : fr_date, Tr.date (fr, en) : date.fromisoformat de CPython 3.13 (semaines ISO, forme compacte, suite
// ignorée après une date complète, année 0 refusée) et « 1er » en français ; valeurs relevées avec le Python.
func TestDates(t *testing.T) {
	fr, _ := i18n.New("fr")
	en, _ := i18n.New("en")
	for _, c := range [][4]string{
		{"2026-12-01", "1er décembre 2026", "1er décembre 2026", "1 December 2026"},
		{"2026-12-10", "10 décembre 2026", "10 décembre 2026", "10 December 2026"},
		{"2026-12-01T08:00:00Z", "1er décembre 2026", "1er décembre 2026", "1 December 2026"},
		{"20261201", "1er décembre 2026", "1er décembre 2026", "1 December 2026"},
		{"2026120100", "1er décembre 2026", "1er décembre 2026", "1 December 2026"},
		{"2026-W48-1", "23 novembre 2026", "23 novembre 2026", "23 November 2026"},
		{"2026W481", "23 novembre 2026", "23 novembre 2026", "23 November 2026"},
		{"2026-W48", "23 novembre 2026", "23 novembre 2026", "23 November 2026"},
		{"2026W48", "23 novembre 2026", "23 novembre 2026", "23 November 2026"},
		{"2026-W53-7", "3 janvier 2027", "3 janvier 2027", "3 January 2027"},
		{"2025-W53-1", "2025-W53-1", "2025-W53-1", "2025-W53-1"},
		{"2020-W53-7", "3 janvier 2021", "3 janvier 2021", "3 January 2021"},
		{"2026-W00-1", "2026-W00-1", "2026-W00-1", "2026-W00-1"},
		{"2026-W48-8", "2026-W48-8", "2026-W48-8", "2026-W48-8"},
		{"0000-01-01", "0000-01-01", "0000-01-01", "0000-01-01"},
		{"0001-01-01", "1er janvier 1", "1er janvier 1", "1 January 1"},
		{"9999-12-31", "31 décembre 9999", "31 décembre 9999", "31 December 9999"},
		{"9999-W52-5", "31 décembre 9999", "31 décembre 9999", "31 December 9999"},
		{"9999-W52-6", "9999-W52-6", "9999-W52-6", "9999-W52-6"},
		{"2026-02-29", "2026-02-29", "2026-02-29", "2026-02-29"},
		{"2024-02-29", "29 février 2024", "29 février 2024", "29 February 2024"},
		{"2026-12-1", "2026-12-1", "2026-12-1", "2026-12-1"},
		{"2026-12-01é", "1er décembre 2026", "1er décembre 2026", "1 December 2026"},
		{"20261201é", "1er décembre 2026", "1er décembre 2026", "1 December 2026"},
		{"", "", "", ""},
		{"pas une date", "pas une date", "pas une date", "pas une date"},
		{"2026-13-01", "2026-13-01", "2026-13-01", "2026-13-01"},
		{"2026-1201xx", "2026-1201xx", "2026-1201xx", "2026-1201xx"},
		{"2026-W48x1", "2026-W48x1", "2026-W48x1", "2026-W48x1"},
		{"２０２６-12-01", "２０２６-12-01", "２０２６-12-01", "２０２６-12-01"},
		{"2026-12-0x", "2026-12-0x", "2026-12-0x", "2026-12-0x"},
		{"2026-W48-1x", "23 novembre 2026", "23 novembre 2026", "23 November 2026"},
		{"0001-W01-1", "1er janvier 1", "1er janvier 1", "1 January 1"},
		{"0001-W52-7", "30 décembre 1", "30 décembre 1", "30 December 1"},
		{"2026W4812", "2026W4812", "2026W4812", "2026W4812"},
	} {
		if got := [3]string{FrDate(c[0]), fr.Date(c[0]), en.Date(c[0])}; got != [3]string{c[1], c[2], c[3]} {
			t.Errorf("%q : %q, attendu %q", c[0], got, c[1:])
		}
	}
}

// TestXMLText : caractères interdits en XML 1.0 (esc) et typographie française (fr_typo) ; valeurs du Python.
func TestXMLText(t *testing.T) {
	for in, want := range map[string]string{
		"Clé maps\x0bcopiée\x1b[31m depuis Word\x00\ufffe": "Clé maps copiée [31m depuis Word ",
		"a\tb\nc\rd\x7f\u0085\ufffd😀\uffff":                "a\tb\nc\rd\x7f\u0085\ufffd😀",
		"&<>\"'":                                           "&amp;&lt;&gt;&quot;'",
		"x\xed\xa0\x80y\xffz":                              "xyz", // substitut encodé, octet invalide : retirés
	} {
		if got := docx.Esc(in); got != want {
			t.Errorf("Esc(%q) = %q, attendu %q", in, got, want)
		}
	}
	x := `<w:p><w:r><w:t xml:space="preserve">Constat : « valeur » ; fin ! ok ? x»</w:t></w:r>` +
		`<w:r><w:rPr><w:rFonts w:ascii="Aptos Mono" w:hAnsi="Aptos Mono" w:cs="Aptos Mono"/></w:rPr><w:t xml:space="preserve">gcloud a : b</w:t></w:r>` +
		`<w:r><w:rPr><w:b/></w:rPr><w:t>T :</w:t><w:br/><w:t xml:space="preserve"> ; « x</w:t></w:r><w:r><w:t>a  :b :</w:t></w:r></w:p>`
	want := "<w:p><w:r><w:t xml:space=\"preserve\">Constat\u00a0: \u00ab\u00a0valeur\u00a0\u00bb\u00a0; fin\u00a0! ok\u00a0? x\u00bb</w:t></w:r>" +
		"<w:r><w:rPr><w:rFonts w:ascii=\"Aptos Mono\" w:hAnsi=\"Aptos Mono\" w:cs=\"Aptos Mono\"/></w:rPr><w:t xml:space=\"preserve\">gcloud a : b</w:t></w:r>" +
		"<w:r><w:rPr><w:b/></w:rPr><w:t>T\u00a0:</w:t><w:br/><w:t xml:space=\"preserve\">\u00a0; \u00ab\u00a0x</w:t></w:r><w:r><w:t>a \u00a0:b\u00a0:</w:t></w:r></w:p>"
	if got := docx.FrTypo(x); got != want {
		t.Errorf("FrTypo :\n%q\nattendu :\n%q", got, want)
	}
}

// TestTemplateCleanup : modèle .dotm (macros, type de contenu « modèle »), modèle attaché, logo et lien de la page
// de garde retirés du paquet ; paquet sans [Content_Types].xml : erreur KeyError comme Python.
func TestTemplateCleanup(t *testing.T) {
	f := load(t)
	dir := t.TempDir()
	tpl, err := docx.NewTemplate(writeParts(t, f.Dotx, filepath.Join(dir, "t.dotm")))
	if err != nil {
		t.Fatal(err)
	}
	ct := string(tpl.Parts["[Content_Types].xml"])
	if !strings.Contains(ct, docx.DocMain) || strings.Contains(ct, "template.main") || strings.Contains(ct, "vbaProject") ||
		j.Contains(tpl.Order, "word/vbaProject.bin") || strings.Contains(string(tpl.Parts["word/_rels/document.xml.rels"]), "vbaProject") {
		t.Errorf("modèle .dotm non converti : %s", ct)
	}
	d := docx.NewDoc(tpl)
	parts, err := d.Build(nil, docx.Props{}, nil, []docx.KV{{K: "word/media/image1.jpeg", V: ""}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := parts.M["word/media/image1.jpeg"]; ok {
		t.Error("ancien logo conservé dans le paquet")
	}
	rels := string(parts.M["word/_rels/document.xml.rels"])
	if strings.Contains(rels, "mailto:") || strings.Contains(rels, `"rId20"`) || !strings.Contains(rels, `"rId21"`) {
		t.Errorf("relations : %s", rels)
	}
	if strings.Contains(string(parts.M["word/settings.xml"]), "attachedTemplate") ||
		strings.Contains(string(parts.M["word/_rels/settings.xml.rels"]), "jdoe") {
		t.Error("modèle attaché conservé")
	}
	if names := parts.Names(tpl.Order); j.Contains(names, "word/media/image1.jpeg") || names[0] != "[Content_Types].xml" {
		t.Errorf("parties : %v", names)
	}
	delete(tpl.Parts, "[Content_Types].xml")
	if _, err := docx.NewDoc(tpl).Build(nil, docx.Props{}, nil, nil, nil); err == nil || err.Error() != "'[Content_Types].xml'" {
		t.Errorf("paquet sans [Content_Types].xml : %v", err)
	}
}

// TestShortName : comptes écrits court dans le rapport Word (mêmes cas que tests/test_constats.py, Word).
func TestShortName(t *testing.T) {
	fr, _ := i18n.New("fr")
	en, _ := i18n.New("en")
	names := map[string]string{"123": "demo-prod"}
	pool := "//iam.googleapis.com/projects/555/locations/global/workloadIdentityPools/gh/"
	for _, c := range []struct {
		tr       *i18n.Tr
		in       string
		projects []string
		out      string
		short    bool
	}{
		{fr, "user:erin@example.com", nil, "erin@example.com", false},
		{fr, "group:devs@example.com", nil, "groupe devs@example.com", false},
		{en, "group:devs@example.com", nil, "group devs@example.com", false},
		{fr, "domain:example.com", nil, "domaine example.com", false},
		{fr, "serviceAccount:ci@demo-prod.iam.gserviceaccount.com", nil, "ci@demo-prod", true},
		{fr, "ci@PROJECT_ID.iam.gserviceaccount.com", nil, "ci@PROJECT_ID", true},
		{fr, "123-compute@developer.gserviceaccount.com", nil, "Compute Engine par défaut", true},
		{en, "123-compute@developer.gserviceaccount.com", nil, "Compute Engine default", true},
		{fr, "PROJECT_NUMBER@cloudbuild.gserviceaccount.com", []string{"a", "b"}, "Cloud Build hérité", true},
		{fr, "demo-prod@appspot.gserviceaccount.com", nil, "App Engine par défaut", true},
		{fr, "123-compute@developer.gserviceaccount.com", []string{"demo-dev"},
			"123-compute@developer.gserviceaccount.com", false},
		{fr, "999@cloudbuild.gserviceaccount.com", []string{"demo-dev"}, "999@cloudbuild.gserviceaccount.com", false},
		{fr, "123-compute@developer.gserviceaccount.com", []string{"demo-prod", "demo-dev"},
			"123-compute@developer.gserviceaccount.com", false},
		{fr, "principalSet:" + pool + "*", nil, "toutes les identités du pool gh", true},
		{fr, "principalSet:" + pool + "attribute.repository/acme/app", nil,
			"identités du pool gh dont repository = acme/app", true},
		{fr, "principalSet:" + pool + "group/ops", nil, "identités du pool gh du groupe ops", true},
		{fr, "principal:" + pool + "subject/repo:acme/app:ref:main", nil, "identité repo:acme/app:ref:main du pool gh",
			true},
		{fr, "allUsers", nil, "allUsers", false},
		{fr, "deleted:serviceAccount:x@p.iam.gserviceaccount.com?uid=1", nil,
			"deleted:serviceAccount:x@p.iam.gserviceaccount.com?uid=1", false},
		{fr, "détenteur de la clé", nil, "détenteur de la clé", false},
		{fr, "principalSet://iam.googleapis.com/projects/555/locations/global/workloadIdentityPools/", nil,
			"principalSet://iam.googleapis.com/projects/555/locations/global/workloadIdentityPools/", false},
	} {
		ps := c.projects
		if ps == nil {
			ps = []string{"demo-prod"}
		}
		if out, short := shortName(c.tr, c.in, ps, names); out != c.out || short != c.short {
			t.Errorf("%s : %q %v, attendu %q %v", c.in, out, short, c.out, c.short)
		}
	}
	for in, want := range map[string]bool{"serviceAccount:x@p.iam.gserviceaccount.com": true,
		"x@p.iam.gserviceaccount.com": true, "projet : roles/editor": false} {
		if isAccount(in) != want {
			t.Error(in)
		}
	}
}
