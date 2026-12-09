package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gcpaudit/internal/j"
)

// TestMissionProfiles : fonction des comptes de service déclarée dans la fiche de mission (identity_profiles) :
// propositions de report --init-mission, analyze -m (propositions sans « why » ignorées, déclaration prise en
// compte), fiche invalide refusée avant toute analyse, déclaration sans compte signalée par report (test
// test_mission_round_trip Python, tests/test_profiles.py ; collecte : tests/cases_profiles.py).
func TestMissionProfiles(t *testing.T) {
	src, err := filepath.Abs(filepath.Join("..", "..", "testdata", "raw_profiles.json"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	d := t.TempDir()
	chdir(t, d)
	if err := os.WriteFile("raw.json", b, 0o644); err != nil {
		t.Fatal(err)
	}
	const med, low = "x-42@app-prod.iam.gserviceaccount.com", "legacy-admin@app-prod.iam.gserviceaccount.com"
	var rc int
	stdout, stderr := captured(t, func() {
		rc = Main([]string{"--no-color", "report", "raw.json", "--init-mission", "m.json", "-o", "r.docx"})
	})
	if rc != 0 || !strings.Contains(stdout, "« identity_profiles » : 2 compte(s) de service dont la fonction déduite "+
		"est à confirmer") {
		t.Fatal(rc, stdout, stderr)
	}
	read := func(p string) j.V {
		t.Helper()
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		v, err := j.DecodeBytes(b)
		if err != nil {
			t.Fatal(err)
		}
		return j.Of(v)
	}
	mission := read("m.json")
	if got := strings.Join(mission.G("identity_profiles").Keys(), ","); got != low+","+med && got != med+","+low {
		t.Fatalf("propositions : %s", got)
	}
	// propositions sans justification : ignorées, la fiche reste utilisable
	_, stderr = captured(t, func() { rc = Main([]string{"--no-color", "analyze", "raw.json", "-m", "m.json", "--out", "a"}) })
	if rc != 0 || !strings.Contains(stderr, "[!] identity_profiles : "+low+" sans justification (« why ») : "+
		"déclaration ignorée") {
		t.Fatal(rc, stderr)
	}
	decl := mission.G("identity_profiles").G(low).Map()
	decl.Set("why", "compte d'administration historique, à supprimer")
	decl.Set("profile", "break-glass")
	mission.G("identity_profiles").Map().Set("serviceAccount:absent@ailleurs.iam.gserviceaccount.com",
		j.M("profile", "iac-projet", "why", "déclaration sans compte"))
	write := func(v any) {
		t.Helper()
		out, err := j.Marshal(v, 1)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile("m.json", out, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(mission.X)
	if rc = Main([]string{"--no-color", "analyze", "raw.json", "-m", "m.json", "--out", "b"}); rc != 0 {
		t.Fatal(rc)
	}
	var row j.V
	for _, r := range read(filepath.Join("b", "findings.json")).G("results").L() {
		if r.G("id").Str() != "IAM-020" {
			continue
		}
		for _, e := range r.G("evidence").L() {
			if e.G("compte").Str() == low {
				row = e
			}
		}
	}
	if row.G("fonction du compte").Str() != "compte d'urgence" || row.G("confiance").Str() != "déclarée (fiche de mission)" {
		t.Fatalf("IAM-020 : %s", j.Repr(row.X))
	}
	// déclaration valide sans compte correspondant : signalée par report
	_, stderr = captured(t, func() { rc = Main([]string{"--no-color", "report", "raw.json", "-m", "m.json", "-o", "r2.docx"}) })
	if rc != 0 || !strings.Contains(stderr, "identity_profiles : serviceAccount:absent@ailleurs.iam.gserviceaccount.com "+
		"ne correspond à aucun compte de service des collectes ; déclaration sans effet") {
		t.Fatal(rc, stderr)
	}
	// fiche invalide : refusée avant toute analyse
	write(j.M("identity_profiles", j.M("a@b", j.M("profile", "terraform", "why", "x"))))
	for _, args := range [][]string{{"analyze", "raw.json", "--out", "c"}, {"consolidate", "raw.json", "--out", "c"}} {
		_, stderr = captured(t, func() { rc = Main(append([]string{"--no-color"}, append(args, "-m", "m.json")...)) })
		if rc != 2 || !strings.Contains(stderr, "« identity_profiles » / a@b / profile : ") {
			t.Fatal(args[0], rc, stderr)
		}
		if _, err := os.Stat("c"); err == nil {
			t.Fatal(args[0], ": dossier de sortie créé malgré une fiche invalide")
		}
	}
}
