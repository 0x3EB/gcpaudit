package cli

import (
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"unicode/utf16"

	"gcpaudit/internal/j"
	"gcpaudit/internal/model"
)

// utf16Bytes : s.encode("utf-16") Python (BOM, petit-boutiste) ; be : grand-boutiste avec BOM.
func utf16Bytes(s string, be bool) []byte {
	out := []byte{0xff, 0xfe}
	if be {
		out = []byte{0xfe, 0xff}
	}
	for _, u := range utf16.Encode([]rune(s)) {
		if be {
			out = append(out, byte(u>>8), byte(u))
		} else {
			out = append(out, byte(u), byte(u>>8))
		}
	}
	return out
}

// TestLoadMission : fiche de mission (load_mission Python) : UTF-8 avec BOM, UTF-16, cp1252 refusé, valeurs
// invalides refusées avec un message clair, image de page de garde relative à la fiche ; messages identiques au
// Python (relevés avec gcpaudit/report_word.py).
func TestLoadMission(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "m.json")
	write := func(b []byte) {
		t.Helper()
		if err := os.WriteFile(p, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	base := `{"client": "Société Générale", "report_date": "2026-12-10"}`
	for _, data := range [][]byte{append([]byte{0xef, 0xbb, 0xbf}, base...), utf16Bytes(base, false)} {
		write(data)
		if m, err := loadMission(p); err != nil || m.G("client").Str() != "Société Générale" {
			t.Fatal(m, err)
		}
	}
	write([]byte("{\"client\": \"Soci\xe9t\xe9 G\xe9n\xe9rale\"}")) // cp1252
	if _, err := loadMission(p); err == nil || err.Error() != p+" : encodage non UTF-8 (enregistrer le fichier en UTF-8)" {
		t.Fatal(err)
	}
	for bad, msg := range map[string]string{
		`{"report_date": "10/12/2026"}`:               `« report_date » : date attendue au format AAAA-MM-JJ (valeur : "10/12/2026")`,
		`{"themes": {"IAM": {"effort": [1, "x"]}}}`:   "« themes » / IAM / effort : trois entiers de 1 à 3 attendus (complexité, charge, coût)",
		`{"themes": {"IAM": {"priority": "haute"}}}`:  "« themes » / IAM / priority : +, ++ ou +++ attendu",
		`{"versions": ["v1"]}`:                        "« versions » : liste d'objets attendue",
		`{"themes": {"IAM": {"decision": "retenu"}}}`: "« themes » / IAM / decision : vln, info ou exclude attendu",
	} {
		write([]byte(bad))
		if _, err := loadMission(p); err == nil || err.Error() != p+" : "+msg {
			t.Errorf("%s : %v", bad, err)
		}
	}
	// image de page de garde relative à la fiche de mission (et non au répertoire courant)
	if err := os.MkdirAll(filepath.Join(d, "img"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d, "img", "logo.png"), []byte("png"), 0o644); err != nil {
		t.Fatal(err)
	}
	write([]byte(`{"cover_images": {"word/media/image9.png": "img/logo.png"}}`))
	if m, err := loadMission(p); err != nil || m.G("cover_images").G("word/media/image9.png").Str() != pyJoin(d, "img/logo.png") {
		t.Fatal(m, err)
	}
	if m, err := loadMission(""); err != nil || !m.IsMap() || m.Len() != 0 {
		t.Fatal(m, err)
	}
	if _, err := loadMission(filepath.Join(d, "absent.json")); err == nil ||
		err.Error() != "[Errno 2] No such file or directory: "+j.Repr(filepath.Join(d, "absent.json")) {
		t.Fatal(err)
	}
	// cas limites : résultat de load_mission Python (« OK » + json.dumps de la fiche, ou « ERR » + message) ; @M@ :
	// chemin de la fiche, @D@ : son dossier. Le détail d'une erreur JSON (texte du décodeur) diffère entre éditions.
	for _, c := range [][3]string{
		{"num_date", "{\"report_date\": 20261210}", "ERR @M@ : « report_date » : date attendue au format AAAA-MM-JJ (valeur : 20261210)"},
		{"feb30", "{\"report_date\": \"2026-02-30\"}", "ERR @M@ : « report_date » : date attendue au format AAAA-MM-JJ (valeur : \"2026-02-30\")"},
		{"time_ok", "{\"report_date\": \"2026-12-10T08:00\", \"start\": \"2026-12-01 09:00\", \"end\": \"\"}", "OK {\"report_date\": \"2026-12-10T08:00\", \"start\": \"2026-12-01 09:00\", \"end\": \"\"}"},
		{"suffix", "{\"start\": \"2026-12-10x\"}", "ERR @M@ : « start » : date attendue au format AAAA-MM-JJ (valeur : \"2026-12-10x\")"},
		{"list_date", "{\"end\": [\"a\", {\"b\": 1, \"c\": [true, null, 1.5]}]}", "ERR @M@ : « end » : date attendue au format AAAA-MM-JJ (valeur : [\"a\", {\"b\": 1, \"c\": [true, null, 1.5]}])"},
		{"bool_date", "{\"report_date\": true}", "ERR @M@ : « report_date » : date attendue au format AAAA-MM-JJ (valeur : true)"},
		{"float_date", "{\"report_date\": 1.0}", "ERR @M@ : « report_date » : date attendue au format AAAA-MM-JJ (valeur : 1.0)"},
		{"exp_date", "{\"report_date\": 1e5}", "ERR @M@ : « report_date » : date attendue au format AAAA-MM-JJ (valeur : 100000.0)"},
		{"year0", "{\"report_date\": \"0000-01-01\"}", "ERR @M@ : « report_date » : date attendue au format AAAA-MM-JJ (valeur : \"0000-01-01\")"},
		{"unicode_date", "{\"report_date\": \"\xef\xbc\x92\xef\xbc\x90\xef\xbc\x92\xef\xbc\x96-12-10 \xc2\xab\xc3\xa9\xc2\xbb\\t\xe2\x80\xa8\"}", "ERR @M@ : « report_date » : date attendue au format AAAA-MM-JJ (valeur : \"２０２６-12-10 «é»\\t\u2028\")"},
		{"leap", "{\"report_date\": \"2024-02-29\", \"start\": \"1900-02-29\"}", "ERR @M@ : « start » : date attendue au format AAAA-MM-JJ (valeur : \"1900-02-29\")"},
		{"authors_dict", "{\"authors\": {}}", "ERR @M@ : « authors » : liste d'objets attendue"},
		{"authors_mixed", "{\"authors\": [{}, 1]}", "ERR @M@ : « authors » : liste d'objets attendue"},
		{"authors_empty", "{\"authors\": [], \"versions\": null}", "OK {\"authors\": [], \"versions\": null}"},
		{"env_list", "{\"environments\": []}", "ERR @M@ : « environments » : objet attendu"},
		{"cover_str", "{\"cover\": \"x\"}", "ERR @M@ : « cover » : objet attendu"},
		{"theme_int", "{\"themes\": {\"X\": 1}}", "ERR @M@ : « themes » / X : objet attendu"},
		{"decision_upper", "{\"themes\": {\"X\": {\"decision\": \"VLN\"}}}", "ERR @M@ : « themes » / X / decision : vln, info ou exclude attendu"},
		{"decision_ok", "{\"themes\": {\"X\": {\"decision\": null, \"priority\": \"\", \"effort\": [1, 2, 3]}}}", "OK {\"themes\": {\"X\": {\"decision\": null, \"priority\": \"\", \"effort\": [1, 2, 3]}}}"},
		{"effort_bool", "{\"themes\": {\"X\": {\"effort\": [1, 2, true]}}}", "ERR @M@ : « themes » / X / effort : trois entiers de 1 à 3 attendus (complexité, charge, coût)"},
		{"effort_float", "{\"themes\": {\"X\": {\"effort\": [1, 2, 3.0]}}}", "ERR @M@ : « themes » / X / effort : trois entiers de 1 à 3 attendus (complexité, charge, coût)"},
		{"effort_4", "{\"themes\": {\"X\": {\"effort\": [1, 2, 3, 1]}}}", "ERR @M@ : « themes » / X / effort : trois entiers de 1 à 3 attendus (complexité, charge, coût)"},
		{"effort_0", "{\"themes\": {\"X\": {\"effort\": [0, 2, 3]}}}", "ERR @M@ : « themes » / X / effort : trois entiers de 1 à 3 attendus (complexité, charge, coût)"},
		{"effort_big", "{\"themes\": {\"X\": {\"effort\": [1, 2, 123456789012345678901234567890]}}}", "ERR @M@ : « themes » / X / effort : trois entiers de 1 à 3 attendus (complexité, charge, coût)"},
		{"prio_num", "{\"themes\": {\"X\": {\"priority\": 3}}}", "ERR @M@ : « themes » / X / priority : +, ++ ou +++ attendu"},
		{"order", "{\"themes\": {\"X\": {\"priority\": \"x\", \"decision\": \"y\"}}, \"report_date\": \"bad\", \"authors\": 3}", "ERR @M@ : « report_date » : date attendue au format AAAA-MM-JJ (valeur : \"bad\")"},
		{"utf16be", "\xfe\xff\x00{\x00\"\x00c\x00l\x00i\x00e\x00n\x00t\x00\"\x00:\x00 \x00\"\x00S\x00o\x00c\x00i\x00\xe9\x00t\x00\xe9\x00 \xd8=\xde\x00\x00\"\x00}", "OK {\"client\": \"Société 😀\"}"},
		{"utf16_odd", "\xff\xfe{\x00\"\x00c\x00l\x00i\x00e\x00n\x00t\x00\"\x00:\x00 \x00\"\x00x\x00\"\x00}\x00\x00", "ERR @M@ : UTF-16 invalide (enregistrer le fichier en UTF-8)"},
		{"utf16_lone_low", "\xff\xfe{\x00\"\x00a\x00\"\x00:\x00\"\x00\x00\xdc\"\x00}\x00", "ERR @M@ : UTF-16 invalide (enregistrer le fichier en UTF-8)"},
		{"utf16_lone_high_end", "\xff\xfe{\x00\x00\xd8", "ERR @M@ : UTF-16 invalide (enregistrer le fichier en UTF-8)"},
		{"utf16_high_then_char", "\xff\xfe{\x00\"\x00a\x00\"\x00:\x00\"\x00\x00\xd8a\x00\"\x00}\x00", "ERR @M@ : UTF-16 invalide (enregistrer le fichier en UTF-8)"},
		{"utf16_bom_only", "\xff\xfe", "ERR @M@ : JSON illisible ("},
		{"bom_invalid", "\xef\xbb\xbf{\"client\": \"\xe9\"}", "ERR @M@ : encodage non UTF-8 (enregistrer le fichier en UTF-8)"},
		// score environnemental : exigences de sécurité et surcharges (sorties de load_mission Python)
		{"sr_list", "{\"security_requirements\": []}", "ERR @M@ : « security_requirements » : objet attendu"},
		{"sr_bad_value", "{\"security_requirements\": {\"p\": \"CR:Q\"}}", "ERR @M@ : « security_requirements » / p : valeur inconnue : CR:Q"},
		{"sr_modified", "{\"security_requirements\": {\"p\": \"MAV:A\"}}", "ERR @M@ : « security_requirements » / p : seules CR, IR et AR sont admises (MAV:A)"},
		{"sr_empty", "{\"security_requirements\": {\"p\": \"\"}}", "ERR @M@ : « security_requirements » / p : exigences attendues (ex. CR:H/IR:M/AR:L)"},
		{"sr_dict", "{\"security_requirements\": {\"p\": {\"CR\": \"H\"}}}", "ERR @M@ : « security_requirements » / p : métrique ou valeur inconnue : {'CR':'H'}"},
		{"sr_ok", "{\"security_requirements\": {\"*\": \"cr:h/IR:m\", \"p\": \"AR:L\"}}", "OK {\"security_requirements\": {\"*\": \"cr:h/IR:m\", \"p\": \"AR:L\"}}"},
		{"ov_dict", "{\"cvss_overrides\": {}}", "ERR @M@ : cvss_overrides : liste attendue"},
		{"ov_errors", "{\"cvss_overrides\": [1, {\"check\": \"LOG-001\", \"metrics\": \"CR:L\"}, {\"check\": [\"x\"], \"metrics\": \"\", \"why\": \" \", \"resources\": \"b\"}]}", "ERR @M@ : cvss_overrides n°1 : objet attendu ; cvss_overrides n°2 : contrôle scoré attendu dans « check » ('LOG-001') ; cvss_overrides n°2 : justification obligatoire (« why ») ; cvss_overrides n°3 : contrôle scoré attendu dans « check » (['x']) ; cvss_overrides n°3 : justification obligatoire (« why ») ; cvss_overrides n°3 : « metrics » aucune métrique ; cvss_overrides n°3 : « resources » doit être une liste"},
		{"ov_ok", "{\"cvss_overrides\": [{\"check\": \"GCS-001\", \"metrics\": \"MAV:A/CR:L\", \"why\": \"ok\", \"resources\": [\"b\"]}], \"security_requirements\": null}", "OK {\"cvss_overrides\": [{\"check\": \"GCS-001\", \"metrics\": \"MAV:A/CR:L\", \"why\": \"ok\", \"resources\": [\"b\"]}], \"security_requirements\": null}"},
		{"ti_list", "{\"trusted_identities\": [\"partner.fr\"]}", "ERR @M@ : « trusted_identities » : objet attendu"},
		{"ti_empty_why", "{\"trusted_identities\": {\"partner.fr\": \" \"}}", "ERR @M@ : « trusted_identities » / partner.fr : justification obligatoire"},
		{"ti_num_why", "{\"trusted_identities\": {\"partner.fr\": 3, \"ok.fr\": \"contrat\"}}", "ERR @M@ : « trusted_identities » / partner.fr : justification obligatoire"},
		{"ti_ok", "{\"trusted_identities\": {\"partner.fr\": \"infogérant sous contrat\"}}", "OK {\"trusted_identities\": {\"partner.fr\": \"infogérant sous contrat\"}}"},
		{"array", "[1, 2]", "ERR @M@ : objet JSON attendu"},
		{"double_bom", "\xef\xbb\xbf\xef\xbb\xbf{}", "ERR @M@ : JSON illisible ("},
		{"surrogate_utf8", "{\"client\": \"\xed\xa0\x80\"}", "ERR @M@ : encodage non UTF-8 (enregistrer le fichier en UTF-8)"},
		{"img_keep", "{\"cover_images\": {\"a.png\": \"garder\", \"b.png\": \"\", \"c.png\": \"c.png\", \"d.png\": 3, \"e.png\": \"absent.png\", \"f.png\": \"img/logo.png\"}}", "OK {\"cover_images\": {\"a.png\": \"garder\", \"b.png\": \"\", \"c.png\": \"c.png\", \"d.png\": 3, \"e.png\": \"absent.png\", \"f.png\": \"@D@/img/logo.png\"}}"},
	} {
		write([]byte(c[1]))
		want := strings.ReplaceAll(c[2], "@M@", p)
		want = strings.ReplaceAll(want, `"@D@/img/logo.png"`, pyDumps(pyJoin(d, "img/logo.png")))
		m, err := loadMission(p)
		got := "OK " + pyDumps(m.X)
		if err != nil {
			got = "ERR " + err.Error()
		}
		if got != want && !(strings.HasSuffix(want, "JSON illisible (") && strings.HasPrefix(got, want)) {
			t.Errorf("%s :\n%s\nattendu :\n%s", c[0], got, want)
		}
	}
}

// TestExpandInputsReport : dossier d'un audit multi-projets (sans raw.json) remplacé par ses sous-dossiers qui en
// contiennent un ; joker out/* : dossiers et raw*.json seulement ; résultats de expand_inputs Python sur le même
// arbre.
func TestExpandInputsReport(t *testing.T) {
	d := t.TempDir()
	chdir(t, d)
	for _, f := range []string{"out/gcpaudit-b/raw.json", "out/gcpaudit-a/raw.json", "out/.cache/raw.json", "out/vide/x.json",
		"out/index.html", "out/consolidated.json", "out/raw_later.json", "out/raw.json.bak", "out/gcpaudit.log",
		"out/rawdir.json/raw.json", "out/sub/deep/raw.json", "out/lien-cible/raw.json", "solo/raw.json", "rien/x.txt",
		"fichier.json"} {
		touch(t, f)
	}
	for _, dir := range []string{"out/gcpaudit-c", "vide2"} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	links := runtime.GOOS != "windows" // liens symboliques : droits particuliers sous Windows
	if links {
		if os.Symlink("lien-cible", filepath.Join("out", "lien")) != nil || os.Symlink("absent", filepath.Join("out", "casse")) != nil {
			t.Fatal("liens symboliques")
		}
	}
	out := func(names ...string) []string {
		var r []string
		for _, n := range names {
			if n == "lien" && !links {
				continue
			}
			r = append(r, pyJoin("out", n))
		}
		return r
	}
	parent := out(".cache", "gcpaudit-a", "gcpaudit-b", "lien", "lien-cible", "rawdir.json")
	for _, c := range []struct {
		in   []string
		want []string
	}{
		{[]string{"out", "solo", "rien", "vide2", "fichier.json"}, append(append([]string{}, parent...), "solo", "rien", "vide2", "fichier.json")},
		{[]string{"out/*"}, append(out("gcpaudit-a", "gcpaudit-b", "gcpaudit-c", "lien", "lien-cible", "raw_later.json",
			"rawdir.json"), pyJoin(pyJoin("out", "sub"), "deep"), pyJoin("out", "vide"))},
		{[]string{"out/raw*"}, out("raw_later.json", "rawdir.json")},
		{[]string{"out" + string(os.PathSeparator)}, parent},
		{[]string{"ou[t]"}, parent},
		{[]string{"*/raw.json"}, []string{pyJoin("solo", "raw.json")}},
		{[]string{"out/gcpaudit-*", "out"}, append(out("gcpaudit-a", "gcpaudit-b", "gcpaudit-c"), parent...)},
	} {
		got, err := expandInputs(c.in)
		if err != nil || !reflect.DeepEqual(got, c.want) {
			t.Errorf("%q : %q %v, attendu %q", c.in, got, err, c.want)
		}
	}
}

// TestReportCollections : sous-commande report sur le dossier d'un audit multi-projets et sur out/* ; une collecte
// interrompue (même plus récente) ne remplace pas une collecte complète, qui remplace au contraire une interrompue.
func TestReportCollections(t *testing.T) {
	d := t.TempDir()
	chdir(t, d)
	if rc := Main([]string{"--no-color", "demo", "--out", "demo"}); rc != 0 {
		t.Fatal(rc)
	}
	var rc int
	for _, in := range []string{"demo", filepath.Join("demo", "*")} {
		stdout, stderr := captured(t, func() { rc = Main([]string{"--no-color", "report", in, "-o", "r.docx"}) })
		if rc != 0 || !strings.Contains(stdout, "=== Rapport Word : 2 projet(s)") {
			t.Fatal(in, rc, stdout, stderr)
		}
	}
	src := filepath.Join("demo", "gcpaudit-demo-shop-prod", "raw.json")
	raw := readRaw(t, src)
	raw.G("meta").Map().Set("collected_at", "2099-01-01T00:00:00Z")
	raw.G("meta").Map().Set("interrupted", true)
	b, _ := j.Marshal(raw.X, 0)
	if err := os.WriteFile("raw_later.json", b, 0o644); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		in   []string
		warn string
	}{
		{[]string{src, "raw_later.json"}, "[!] demo-shop-prod : collecte raw_later.json ignorée (une collecte complète est fournie)"},
		{[]string{"raw_later.json", src}, "[!] demo-shop-prod : collecte raw_later.json remplacée par la collecte complète (" + src + ")"},
		{[]string{src, src}, "[!] demo-shop-prod : collecte " + src + " ignorée (une collecte plus récente est fournie)"},
	} {
		stdout, stderr := captured(t, func() {
			rc = Main(append(append([]string{"--no-color", "report"}, c.in...), "-o", "r.docx"))
		})
		if rc != 0 || !strings.Contains(stderr, c.warn) || strings.Contains(stderr, "collecte interrompue") {
			t.Errorf("%q : %d\n%s\n%s", c.in, rc, stdout, stderr)
		}
	}
	// deux collectes interrompues : la plus récente, signalée dans les avertissements
	raw.G("meta").Map().Set("collected_at", "2099-01-02T00:00:00Z")
	b, _ = j.Marshal(raw.X, 0)
	if err := os.WriteFile("raw_last.json", b, 0o644); err != nil {
		t.Fatal(err)
	}
	_, stderr := captured(t, func() { rc = Main([]string{"--no-color", "report", "raw_later.json", "raw_last.json", "-o", "r.docx"}) })
	if rc != 0 || !strings.Contains(stderr, "[!] demo-shop-prod : collecte raw_later.json remplacée par la plus récente (raw_last.json)") ||
		!strings.Contains(stderr, "[!] demo-shop-prod : collecte interrompue (Ctrl+C ou session expirée)") {
		t.Errorf("%d\n%s", rc, stderr)
	}
}

// TestSafeLateral : une donnée malformée qui fait échouer le calcul des mouvements latéraux donne un rapport sans
// liens inter-projets et un avertissement (« Type: détail » comme Python), pas un arrêt.
func TestSafeLateral(t *testing.T) {
	if edges, msg := safeLateral([]*model.Ctx{nil}); edges != nil || msg == "" {
		t.Errorf("%v %q", edges, msg)
	}
	for r, want := range map[any]string{"KeyError: 'bindings'": "KeyError: 'bindings'",
		model.Missing{Key: "crm.project", Status: "denied"}: "Missing: crm.project"} {
		if got := excText(r); got != want {
			t.Errorf("%v : %q", r, got)
		}
	}
}
