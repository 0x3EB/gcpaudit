package model

import (
	"os"
	"path/filepath"
	"testing"

	"gcpaudit/internal/j"
)

// readJSON : fichier JSON de testdata (ou d'un autre dossier de test) décodé.
func readJSON(t *testing.T, path string) j.V {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (lancer go/internal/model/testdata/gen_profiles.py)", err)
	}
	v, err := j.DecodeBytes(b)
	if err != nil {
		t.Fatal(err)
	}
	return j.Of(v)
}

// jsonOf : JSON compact d'une valeur ; une liste vide vaut [] (et non null), comme en Python.
func jsonOf(t *testing.T, x any) string {
	t.Helper()
	if l, ok := x.([]string); ok {
		out := []any{}
		for _, s := range l {
			out = append(out, s)
		}
		x = out
	}
	b, err := j.Marshal(x, 0)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestProfilesMission : clé identity_profiles de la fiche de mission (erreurs de check_profiles, déclarations
// retenues par valid_profiles ou en attente de justification) et propositions de report --init-mission (proposals),
// identiques au Python (testdata/gen_profiles.py).
func TestProfilesMission(t *testing.T) {
	ref := readJSON(t, filepath.Join("testdata", "profiles_cases.json"))
	for i, c := range ref.G("mission").L() {
		items := c.G("items")
		for _, x := range []struct {
			name      string
			got, want any
		}{
			{"check_profiles", CheckProfiles(items), c.G("errors").X},
			{"valid_profiles", ValidProfiles(items), c.G("valid").X},
			{"pending_profiles", PendingProfiles(items), c.G("pending").X},
		} {
			if g, w := jsonOf(t, x.got), jsonOf(t, x.want); g != w {
				t.Errorf("fiche n°%d %s : %s\n  Go     %s\n  Python %s", i, x.name, jsonOf(t, items.X), g, w)
			}
		}
	}
	n := 0
	for _, c := range ref.G("proposals").L() {
		var ctxs []*Ctx
		for _, b := range c.G("bases").Strs() {
			raw := readJSON(t, filepath.Join("..", "..", "testdata", "raw_"+b+".json"))
			ctxs = append(ctxs, NewCtx(raw, false, []string{"example.com"}, c.G("profiles")))
		}
		if g, w := jsonOf(t, Proposals(ctxs)), jsonOf(t, c.G("proposals").X); g != w {
			t.Errorf("propositions %v :\n  Go     %s\n  Python %s", c.G("bases").Strs(), g, w)
		}
		n += c.G("proposals").Len()
	}
	if n == 0 {
		t.Error("aucune proposition dans les cas de référence")
	}
}
