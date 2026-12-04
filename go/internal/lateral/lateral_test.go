package lateral

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"gcpaudit/internal/j"
	"gcpaudit/internal/model"
)

// Scénarios et arêtes attendues produits par internal/report/testdata/gen_ref.py (lateral.py Python).

func here() string {
	_, f, _, _ := runtime.Caller(0)
	return filepath.Dir(f)
}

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

func TestLateral(t *testing.T) {
	scen := readJSON(t, filepath.Join(here(), "testdata", "lateral.json")).G("scenarios").L()
	if len(scen) == 0 {
		t.Fatal("aucun scénario")
	}
	for _, s := range scen {
		t.Run(s.G("name").Str(), func(t *testing.T) {
			var ctxs []*model.Ctx
			for _, r := range s.G("raws").L() {
				raw := r
				if r.IsStr() {
					raw = readJSON(t, filepath.Join(here(), "..", "..", "testdata", "raw_"+r.Str()+".json"))
				}
				ctxs = append(ctxs, model.NewCtx(raw, false, []string{"example.com"}))
			}
			got := Lateral(ctxs)
			want := s.G("edges").L()
			if len(got) != len(want) {
				t.Errorf("%d arête(s), attendu %d", len(got), len(want))
			}
			for i := 0; i < len(got) && i < len(want); i++ {
				g, _ := j.Marshal(got[i], 2)
				w, _ := j.Marshal(want[i].X, 2)
				if string(g) != string(w) {
					t.Errorf("arête %d :\n%s\nattendu :\n%s", i, g, w)
				}
			}
		})
	}
}

func TestSAExposureEmpty(t *testing.T) {
	c := model.NewCtx(j.Of(j.M("meta", j.M("project", "p"))), false, nil)
	if got := SAExposure(c, "x@p.iam.gserviceaccount.com"); len(got) != 0 {
		t.Errorf("aucune exposition attendue : %v", got)
	}
	if got := Lateral([]*model.Ctx{c}); len(got) != 0 {
		t.Errorf("politique IAM absente : aucune arête attendue (%v)", got)
	}
}
