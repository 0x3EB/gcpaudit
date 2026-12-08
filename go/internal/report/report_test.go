package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"gcpaudit/internal/j"
	"gcpaudit/internal/model"
	"gcpaudit/internal/version"
)

// Références produites par testdata/gen_ref.py (gcpaudit Python) ; « @VERSION@ » remplace la version.

func here() string {
	_, f, _, _ := runtime.Caller(0)
	return filepath.Dir(f)
}

func td(p ...string) string { return filepath.Join(append([]string{here(), "testdata"}, p...)...) }

func readJSON(t *testing.T, path string) j.V {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	v, err := j.DecodeBytes(b)
	if err != nil {
		t.Fatalf("%s : %v", path, err)
	}
	return j.Of(v)
}

func maps(v j.V) []*j.OMap {
	out := []*j.OMap{}
	for _, x := range v.L() {
		out = append(out, x.Map())
	}
	return out
}

type tcase struct {
	ctx               *model.Ctx
	results, coverage []*j.OMap
	extra             *j.OMap
}

func loadCase(t *testing.T, name string) tcase {
	t.Helper()
	in := readJSON(t, td("cases", name, "input.json"))
	raw := in.G("raw")
	if b := in.G("base").Str(); b != "" {
		raw = readJSON(t, filepath.Join(here(), "..", "..", "testdata", "raw_"+b+".json"))
	}
	return tcase{model.NewCtx(raw, in.G("show_secrets").IsTrue(), in.G("domains").Strs()),
		maps(in.G("results")), maps(in.G("coverage")), in.G("extra_meta").Map()}
}

func caseNames(t *testing.T, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(td(dir))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		if e.IsDir() {
			out = append(out, e.Name())
		}
	}
	if len(out) == 0 {
		t.Fatalf("aucun cas dans %s", td(dir))
	}
	return out
}

var tokenMarker = regexp.MustCompile(`@TOKEN:(.)@`)

func expected(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	b = bytes.ReplaceAll(b, []byte("@VERSION@"), []byte(version.Version))
	b = tokenMarker.ReplaceAll(b, []byte("$1")) // faux jetons neutralisés (tools/neutralize_tokens.py)
	if runtime.GOOS == "windows" {
		b = bytes.ReplaceAll(b, []byte("\n"), []byte("\r\n"))
	}
	return b
}

// same : égalité octet pour octet, avec contexte au premier écart.
func same(t *testing.T, label string, want, got []byte) {
	t.Helper()
	if bytes.Equal(want, got) {
		return
	}
	i := 0
	for i < len(want) && i < len(got) && want[i] == got[i] {
		i++
	}
	ctx := func(b []byte) string {
		a, z := max(0, i-120), min(len(b), i+120)
		return string(b[a:z])
	}
	line := bytes.Count(want[:i], []byte("\n")) + 1
	t.Errorf("%s : écart à l'octet %d (ligne %d), attendu %d octets, obtenu %d\n--- attendu ---\n%s\n--- obtenu ---\n%s",
		label, i, line, len(want), len(got), ctx(want), ctx(got))
}

func TestWriteJSON(t *testing.T) {
	for _, name := range caseNames(t, "cases") {
		t.Run(name, func(t *testing.T) {
			c := loadCase(t, name)
			out := filepath.Join(t.TempDir(), "findings.json")
			if err := WriteJSON(out, c.ctx, c.results, c.coverage, c.extra); err != nil {
				t.Fatal(err)
			}
			got, _ := os.ReadFile(out)
			same(t, name+"/findings.json", expected(t, td("cases", name, "findings.json")), got)
		})
	}
}

func TestWriteHTML(t *testing.T) {
	for _, name := range caseNames(t, "cases") {
		t.Run(name, func(t *testing.T) {
			c := loadCase(t, name)
			out := filepath.Join(t.TempDir(), "report.html")
			if err := WriteHTML(out, c.ctx, c.results, c.coverage, c.extra); err != nil {
				t.Fatal(err)
			}
			got, _ := os.ReadFile(out)
			same(t, name+"/report.html", expected(t, td("cases", name, "report.html")), got)
		})
	}
}

// goShape : résultats sous la forme produite par model.Run (refs/notes []string, evidence []any de *j.OMap
// dont les listes de chaînes sont des []string).
func goShape(rs []*j.OMap) []*j.OMap {
	out := make([]*j.OMap, len(rs))
	for i, r := range rs {
		n := r.Copy()
		rv := j.Of(r)
		if rv.Has("refs") {
			n.Set("refs", append([]string{}, rv.G("refs").Strs()...))
		}
		if rv.Has("notes") {
			n.Set("notes", append([]string{}, rv.G("notes").Strs()...))
		}
		if rv.Has("evidence") {
			ev := []any{}
			for _, row := range rv.G("evidence").L() {
				nr := j.NewMap()
				for _, kv := range row.Items() {
					var val any = kv.V
					if l, ok := kv.V.X.([]any); ok {
						allStr := true
						for _, x := range l {
							if _, ok := x.(string); !ok {
								allStr = false
							}
						}
						if allStr {
							val = kv.V.Strs()
							if val.([]string) == nil {
								val = []string{}
							}
						}
					}
					nr.Set(kv.K, val)
				}
				ev = append(ev, nr)
			}
			n.Set("evidence", ev)
		}
		out[i] = n
	}
	return out
}

func TestGoShapedResults(t *testing.T) {
	for _, name := range []string{"prod", "dev", "synth"} {
		t.Run(name, func(t *testing.T) {
			c := loadCase(t, name)
			res := goShape(c.results)
			dir := t.TempDir()
			if err := WriteJSON(filepath.Join(dir, "f.json"), c.ctx, res, c.coverage, c.extra); err != nil {
				t.Fatal(err)
			}
			if err := WriteHTML(filepath.Join(dir, "r.html"), c.ctx, res, c.coverage, c.extra); err != nil {
				t.Fatal(err)
			}
			gj, _ := os.ReadFile(filepath.Join(dir, "f.json"))
			gh, _ := os.ReadFile(filepath.Join(dir, "r.html"))
			same(t, name+"/findings.json (forme Go)", expected(t, td("cases", name, "findings.json")), gj)
			same(t, name+"/report.html (forme Go)", expected(t, td("cases", name, "report.html")), gh)
		})
	}
}

func TestWriteIndex(t *testing.T) {
	for _, name := range caseNames(t, "index") {
		t.Run(name, func(t *testing.T) {
			in := readJSON(t, td("index", name, "input.json"))
			var entries []Entry
			for _, x := range in.G("entries").L() {
				c := loadCase(t, x.G("case").Str())
				entries = append(entries, Entry{Project: c.ctx.P, Ctx: c.ctx, Results: c.results, Coverage: c.coverage,
					Dir: "d", HTML: "h", Report: x.G("report").Str()})
			}
			out := filepath.Join(t.TempDir(), "sous", "dossier")
			path, edges, err := WriteIndex(out, entries)
			if err != nil {
				t.Fatal(err)
			}
			if want := out + string(os.PathSeparator) + "index.html"; path != want {
				t.Errorf("chemin %q, attendu %q", path, want)
			}
			for _, f := range []string{"index.html", "consolidated.json"} {
				got, err := os.ReadFile(filepath.Join(out, f))
				if err != nil {
					t.Fatal(err)
				}
				same(t, name+"/"+f, expected(t, td("index", name, f)), got)
			}
			cons := readJSON(t, td("index", name, "consolidated.json"))
			if g, w := len(edges), cons.G("lateral_movement").Len(); g != w {
				t.Errorf("%d arête(s) renvoyée(s), attendu %d", g, w)
			}
		})
	}
}

func TestWriteIndexEmpty(t *testing.T) {
	if _, _, err := WriteIndex(t.TempDir(), nil); err == nil {
		t.Error("WriteIndex sans entrée : erreur attendue (IndexError Python)")
	}
}

func TestRound(t *testing.T) {
	want := readJSON(t, td("round.json")).Strs()
	var got []string
	for n := 1; n <= 150; n++ {
		for p := 0; p <= n; p++ {
			got = append(got, pyRound1(float64(100*p)/float64(n)))
		}
	}
	for p := 0; p <= 400; p++ {
		got = append(got, pyRound1(float64(100*p)/400))
	}
	if len(got) != len(want) {
		t.Fatalf("%d valeurs, attendu %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("valeur %d : %s, attendu %s", i, got[i], want[i])
		}
	}
}

func TestSummary(t *testing.T) {
	c := loadCase(t, "prod")
	s := j.Of(Summary(c.results, c.coverage))
	if s.G("compliance_rate").Py() != "14.0" || s.P("fail_by_severity", "critical").Int() != 0 ||
		s.P("fail_by_severity", "high").Int() != 28 || s.P("fail_by_severity", "medium").Int() != 41 {
		t.Errorf("synthèse inattendue : %s", j.Repr(s.X))
	}
	if !j.Of(Summary(nil, nil)).G("compliance_rate").Nil() {
		t.Error("compliance_rate attendu None sans contrôle évalué")
	}
}

// Valeurs attendues relevées avec Python 3 (json.dumps(..., ensure_ascii=False, indent=2), str(), html.escape).
func TestPyFormats(t *testing.T) {
	m := j.M("nan", math.NaN(), "inf", math.Inf(1), "minf", math.Inf(-1), "f", 1e16, "g", 0.1,
		"n", json.Number("1E400"), "n2", json.Number("-0"), "n3", json.Number("1.50"), "s", []string{"a", "é "},
		"i", []int{1, 2}, "e", []any{}, "o", j.NewMap(), "nil", nil, "ptr", (*j.OMap)(nil), "b", false,
		"ctl", "\x00\x1f\b\f\x7f", "map", map[string]any{"b": 1, "a": []string{}})
	want := `{
  "nan": NaN,
  "inf": Infinity,
  "minf": -Infinity,
  "f": 1e+16,
  "g": 0.1,
  "n": Infinity,
  "n2": 0,
  "n3": 1.5,
  "s": [
    "a",
    "é` + " " + `"
  ],
  "i": [
    1,
    2
  ],
  "e": [],
  "o": {},
  "nil": null,
  "ptr": null,
  "b": false,
  "ctl": "\u0000\u001f\b\f` + "\x7f" + `",
  "map": {
    "a": [],
    "b": 1
  }
}`
	if got := string(pyJSON(m, 2)); got != want {
		t.Errorf("pyJSON :\n%s\nattendu :\n%s", got, want)
	}
	strs := []struct {
		x    any
		want string
	}{
		{nil, "None"},
		{"a'b", "a'b"},
		{[]string{"a'b", `a"b`, "a'\"b"}, `["a'b", 'a"b', 'a\'"b']`},
		{[]any{nil, true, json.Number("2.0"), 1.5, j.M("k", []int{}), int64(3)}, "[None, True, 2.0, 1.5, {'k': []}, 3]"},
		{j.V{X: json.Number("1e-05")}, "1e-05"},
		{map[string]int{"b": 2, "a": 1}, "{'a': 1, 'b': 2}"},
		{(*j.OMap)(nil), "None"},
		{float32(0.5), "0.5"},
		{uint8(7), "7"},
	}
	for _, s := range strs {
		if got := pyStr(s.x); got != s.want {
			t.Errorf("pyStr(%#v) = %q, attendu %q", s.x, got, s.want)
		}
	}
	if got := e(`<a href="x">l'&</a>`); got != "&lt;a href=&quot;x&quot;&gt;l&#x27;&amp;&lt;/a&gt;" {
		t.Errorf("e() = %q", got)
	}
	if e(nil) != "" || e(j.V{}) != "" || e(false) != "False" || e(0) != "0" {
		t.Error("e() : None -> \"\", False -> \"False\", 0 -> \"0\"")
	}
}

func TestFindingBlockOpen(t *testing.T) {
	r := j.M("id", "X-1", "status", "PASS", "severity", "low", "title", "t", "observed", "")
	if !strings.Contains(findingBlock(r, true), `id="X-1" open>`) {
		t.Error("open_=True : attribut open attendu")
	}
}

func TestPathJoin(t *testing.T) {
	sep := string(os.PathSeparator)
	for _, c := range [][3]string{{"", "a", "a"}, {"out", "a", "out" + sep + "a"}, {"out/", "a", "out/a"}, {"./o", "a", "./o" + sep + "a"}} {
		if got := pathJoin(c[0], c[1]); got != c[2] {
			t.Errorf("pathJoin(%q, %q) = %q, attendu %q", c[0], c[1], got, c[2])
		}
	}
}

func Example_pyRound1() {
	fmt.Println(pyRound1(100.0*49/400), pyRound1(100.0*1/3), pyRound1(100))
	// Output: 12.2 33.3 100.0
}
