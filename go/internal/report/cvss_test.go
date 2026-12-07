package report

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gcpaudit/internal/cvss"
	"gcpaudit/internal/j"
	"gcpaudit/internal/model"
)

// Aides CVSS (cvss_score_txt, cvss_badge, cvss_block, cvss_pair, cvss_annex) et avertissements d'en-tête
// (collecte interrompue, jeton indisponible, données tronquées) : branches que les cas de gen_ref.py
// n'exercent pas. Références : testdata/cvss_ref.json, produit par testdata/gen_cvss_ref.py (Python).
func TestCVSSRef(t *testing.T) {
	ref := readJSON(t, td("cvss_ref.json"))
	check := func(kind string, i int, in any, got string, want j.V) {
		t.Helper()
		if got != want.Str() {
			t.Errorf("%s[%d] %s :\n obtenu  %q\n attendu %q", kind, i, j.Repr(in), got, want.Str())
		}
	}
	n := 0
	for i, c := range ref.G("score_txt").L() {
		check("score_txt", i, c.G("in").X, cvssScoreTxt(c.G("in")), c.G("out"))
		n++
	}
	for i, c := range ref.G("badge").L() {
		check("badge", i, c.G("in").X, cvssBadge(c.G("in")), c.G("out"))
		n++
	}
	for i, c := range ref.G("block").L() {
		check("block", i, c.G("in").X, cvssBlock(c.G("in")), c.G("out"))
		n++
	}
	for i, c := range ref.G("pair").L() {
		check("pair", i, c.G("in").X, cvssPair(c.G("in")), c.G("out"))
		n++
	}
	for i, c := range ref.G("annex").L() {
		check("annex", i, c.G("results").X, cvssAnnex(maps(c.G("results"))), c.G("out"))
		n++
	}
	const start, end = "voir l'annexe « Couverture ».</p>", "<h3>Par domaine</h3>"
	for i, c := range ref.G("warn").L() {
		html := renderHTML(model.NewCtx(c.G("raw"), false, nil), nil, nil, c.G("extra_meta").Map())
		a, b := strings.Index(html, start), strings.Index(html, end)
		if a < 0 || b < a {
			t.Fatalf("warn[%d] : repères introuvables", i)
		}
		check("warn", i, c.G("raw").X, html[a+len(start):b], c.G("out"))
		n++
	}
	if n < 50 {
		t.Errorf("%d cas seulement dans cvss_ref.json", n)
	}
}

// TestGoShapedCVSS : bloc « cvss » sous la forme produite par model.Run (cvss.Assess : scores float64,
// ajustements []any) au lieu du JSON relu : rapports identiques.
func TestGoShapedCVSS(t *testing.T) {
	for _, name := range []string{"prod", "dev", "alpha", "beta"} {
		t.Run(name, func(t *testing.T) {
			c := loadCase(t, name)
			res := goShape(c.results)
			fails := 0
			for _, r := range res {
				rv := j.Of(r)
				if rv.G("status").Str() != "FAIL" {
					continue
				}
				fails++
				r.Delete("cvss")
				if cv := cvss.Assess(rv.G("id").Str(), r, model.ProjectRequirements(c.ctx), nil); cv != nil {
					r.Set("cvss", cv)
				}
			}
			if fails == 0 {
				t.Fatal("aucune non-conformité dans le cas")
			}
			dir := t.TempDir()
			if err := WriteHTML(filepath.Join(dir, "r.html"), c.ctx, res, c.coverage, c.extra); err != nil {
				t.Fatal(err)
			}
			got := readFile(t, filepath.Join(dir, "r.html"))
			same(t, name+"/report.html (cvss Go)", expected(t, td("cases", name, "report.html")), got)
		})
	}
}

func TestCVSSIndexGoShaped(t *testing.T) {
	c := loadCase(t, "prod")
	res := goShape(c.results)
	for _, r := range res {
		if rv := j.Of(r); rv.G("status").Str() == "FAIL" {
			r.Delete("cvss")
			if cv := cvss.Assess(rv.G("id").Str(), r, model.ProjectRequirements(c.ctx), nil); cv != nil {
				r.Set("cvss", cv)
			}
		}
	}
	_, _, top := renderIndex([]Entry{{Project: c.ctx.P, Ctx: c.ctx, Results: res, Coverage: c.coverage}}, nil)
	_, _, want := renderIndex([]Entry{{Project: c.ctx.P, Ctx: c.ctx, Results: c.results, Coverage: c.coverage}}, nil)
	if len(top) == 0 || string(pyJSON(top, 2)) != string(pyJSON(want, 2)) {
		t.Errorf("constats critiques/élevés : colonnes CVSS différentes selon la forme des résultats")
	}
	if !strings.Contains(string(pyJSON(top, 2)), `"CVSS 3.1": "`) {
		t.Error("colonne « CVSS 3.1 » absente des constats critiques/élevés")
	}
}

func TestCVSSKeyErrors(t *testing.T) {
	for name, f := range map[string]func(){
		"rating inconnu": func() { cvssScoreTxt(j.Of(j.M("score", 1.0, "rating", "x"))) },
		"score absent":   func() { cvssBadge(j.Of(j.M("rating", "low"))) },
		"métrique absente": func() {
			cvssBlock(j.Of(j.M("applicable", true, "v3.1", j.M("vector", "AV:N"), "v4.0", j.M("vector", ""))))
		},
		"v4.0 absent":   func() { cvssBlock(j.Of(j.M("applicable", true, "v3.1", j.M("vector", "")))) },
		"statut absent": func() { cvssAnnex([]*j.OMap{j.M("id", "X")}) },
		"sévérité inconnue": func() {
			cvssAnnex([]*j.OMap{j.M("id", "X", "status", "FAIL", "title", "t", "severity", "?", "cvss", j.M("applicable", false))})
		},
	} {
		func() {
			defer func() {
				if r := recover(); r == nil || !strings.HasPrefix(j.Py(r), "KeyError") {
					t.Errorf("%s : KeyError attendue, obtenu %v", name, r)
				}
			}()
			f()
		}()
	}
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
