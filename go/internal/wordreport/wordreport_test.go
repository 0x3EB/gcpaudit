package wordreport

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gcpaudit/internal/demo"
	"gcpaudit/internal/docx"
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
	Base   string `json:"base"`
	Rename string `json:"rename"`
	Deny   bool   `json:"deny"`
}

type wcase struct {
	Name     string          `json:"name"`
	Raws     []rawSpec       `json:"raws"`
	Post     string          `json:"post"`
	Mission  json.RawMessage `json:"mission"`
	Options  map[string]any
	Template bool `json:"template"`
	Expected struct {
		Order     []string          `json:"order"`
		Parts     map[string]string `json:"parts"`
		Level     string            `json:"level"`
		VLNs      []string          `json:"vlns"`
		Warnings  []string          `json:"warnings"`
		Explain   []string          `json:"explain"`
		Strengths []string          `json:"strengths"`
		Missing   []string          `json:"untranslated"`
	} `json:"expected"`
}

type fixture struct {
	Template struct {
		Order []string          `json:"order"`
		Parts map[string]string `json:"parts"`
	} `json:"template"`
	Image string            `json:"image"`
	Cases []wcase           `json:"cases"`
	Init  map[string]string `json:"init"`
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
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	for _, n := range f.Template.Order {
		data, _ := base64.StdEncoding.DecodeString(f.Template.Parts[n])
		w, err := z.CreateHeader(&zip.FileHeader{Name: n, Method: zip.Deflate})
		if err != nil {
			t.Fatal(err)
		}
		w.Write(data)
	}
	z.Close()
	p := filepath.Join(dir, "t.docx")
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

// makeRaw : mêmes transformations que gen_wordreport.py (renommage du projet, droits refusés).
func makeRaw(t *testing.T, s rawSpec) j.V {
	t.Helper()
	raws := demo.Raws()
	raw := raws[0]
	if s.Base == "dev" {
		raw = raws[1]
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
			path := ""
			if c.Template {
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
			if d := os.Getenv("WORDREPORT_DUMP"); d != "" {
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
		if _, err := InitMission(out, path); err != nil {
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
