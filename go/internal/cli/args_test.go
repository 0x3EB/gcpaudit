package cli

import (
	"errors"
	"math"
	"reflect"
	"strings"
	"testing"
)

func TestArgparseForms(t *testing.T) {
	type want struct {
		vals map[string]string // dest -> valeur attendue
		pos  []string
		err  string // sous-chaîne de l'erreur d'usage ; "help" = aide demandée
	}
	cases := []struct {
		argv []string
		w    want
	}{
		{[]string{"audit", "-pmon-proj"}, want{vals: map[string]string{"project": "mon-proj"}}},
		{[]string{"audit", "-p=mon-proj"}, want{vals: map[string]string{"project": "mon-proj"}}},
		{[]string{"audit", "-p="}, want{vals: map[string]string{"project": ""}}},
		{[]string{"audit", "-yp", "mon-proj"}, want{vals: map[string]string{"project": "mon-proj", "yes": "1"}}},
		{[]string{"audit", "-ypmon-proj"}, want{vals: map[string]string{"project": "mon-proj", "yes": "1"}}},
		{[]string{"audit", "-yy"}, want{vals: map[string]string{"yes": "1"}}},
		{[]string{"audit", "--dom", "corp.com", "--show", "--proj", "p1", "--imp", "sa@x"},
			want{vals: map[string]string{"domain": "corp.com", "show_secrets": "1", "project": "p1", "impersonate": "sa@x"}}},
		{[]string{"audit", "--dom=corp.com", "--threads=8", "--auth", "browser"},
			want{vals: map[string]string{"domain": "corp.com", "threads": "8", "auth": "browser", "timeout": "60"}}},
		{[]string{"audit", "--user", "UA/1"}, want{vals: map[string]string{"user_agent": "UA/1"}}},
		{[]string{"audit", "--threads", " 4 "}, want{vals: map[string]string{"threads": "4"}}},
		{[]string{"audit", "--threads", "4_0"}, want{vals: map[string]string{"threads": "40"}}},
		{[]string{"audit", "--threads", "４"}, want{vals: map[string]string{"threads": "4"}}},
		{[]string{"audit", "--threads", "+007"}, want{vals: map[string]string{"threads": "7"}}},
		{[]string{"audit", "--threads", "99999999999999999999"}, want{vals: map[string]string{"threads": "9223372036854775807"}}},
		{[]string{"audit", "--delay", " 0.5"}, want{vals: map[string]string{"delay": "0.5"}}},
		{[]string{"audit", "--delay", "1_0.2_5"}, want{vals: map[string]string{"delay": "10.25"}}},
		{[]string{"audit", "--delay", "-1"}, want{vals: map[string]string{"delay": "-1"}}},
		{[]string{"audit", "--delay", "nan"}, want{vals: map[string]string{"delay": "NaN"}}},
		{[]string{"audit", "--delay", "Infinity"}, want{vals: map[string]string{"delay": "+Inf"}}},
		{[]string{"audit", "--delay=-inf"}, want{vals: map[string]string{"delay": "-Inf"}}},
		{[]string{"audit", "--delay", "1e400"}, want{vals: map[string]string{"delay": "+Inf"}}},
		{[]string{"audit", "--domain", "a", "--domain", "b"}, want{vals: map[string]string{"domain": "a,b"}}},
		{[]string{"consolidate", "a", "b", "--domain", "c"}, want{pos: []string{"a", "b"}}},
		{[]string{"consolidate", "--domain", "c", "a", "b"}, want{pos: []string{"a", "b"}}},
		{[]string{"consolidate", "--", "-x", "y"}, want{pos: []string{"-x", "y"}}},
		{[]string{"analyze", "r.json", "--out", "o"}, want{pos: []string{"r.json"}, vals: map[string]string{"out": "o"}}},
		{[]string{"list-checks", "--pro"}, want{vals: map[string]string{"prowler": "1"}}},
		{[]string{"demo"}, want{vals: map[string]string{"out": "gcpaudit-demo"}}},
		// aide à toute position (sauf erreur rencontrée avant)
		{[]string{"audit", "-p", "x", "-h"}, want{err: "help"}},
		{[]string{"audit", "--auth", "browser", "--help"}, want{err: "help"}},
		{[]string{"audit", "--bogus", "-h"}, want{err: "help"}},
		{[]string{"audit", "-h", "--threads", "x"}, want{err: "help"}},
		{[]string{"audit", "--he"}, want{err: "help"}},
		{[]string{"audit", "-hx"}, want{err: "help"}},
		{[]string{"analyze", "-h"}, want{err: "help"}},
		// erreurs d'usage (code 2)
		{[]string{"audit", "--threads", "x", "-h"}, want{err: "entier invalide : 'x'"}},
		{[]string{"audit", "--pro", "x"}, want{err: "option ambiguë : --pro (--project, --proxy)"}},
		{[]string{"audit", "--s", "x"}, want{err: "option ambiguë : --s (--skip, --show-secrets)"}},
		{[]string{"audit", "--delay", "-inf"}, want{err: "argument --delay : une valeur est attendue"}},
		{[]string{"audit", "--delay", "0x10"}, want{err: "nombre invalide : '0x10'"}},
		{[]string{"audit", "--threads", "1.5"}, want{err: "entier invalide"}},
		{[]string{"audit", "--threads", "4__0"}, want{err: "entier invalide"}},
		{[]string{"audit", "--out", "-x"}, want{err: "argument --out : une valeur est attendue"}},
		{[]string{"audit", "--token", "-abc"}, want{err: "argument --token : une valeur est attendue"}},
		{[]string{"audit", "-p"}, want{err: "argument --project/-p : une valeur est attendue"}},
		{[]string{"audit", "-y=x"}, want{err: "valeur inattendue 'x'"}},
		{[]string{"audit", "--yes=x"}, want{err: "valeur inattendue 'x'"}},
		{[]string{"audit", "-yx"}, want{err: "non reconnu(s) : -x"}},
		{[]string{"audit", "--auth", "foo"}, want{err: "choix invalide : 'foo'"}},
		{[]string{"audit", "--version"}, want{err: "non reconnu(s) : --version"}},
		{[]string{"audit", "extra"}, want{err: "non reconnu(s) : extra"}},
		{[]string{"consolidate", "a", "--domain", "x", "b"}, want{err: "non reconnu(s) : b"}},
		{[]string{"analyze", "a", "b"}, want{err: "non reconnu(s) : b"}},
		{[]string{"analyze"}, want{err: "argument requis : raw"}},
		{[]string{"consolidate", "--domain", "x"}, want{err: "argument requis : inputs"}},
		{[]string{"demo", "extra"}, want{err: "non reconnu(s) : extra"}},
	}
	for _, c := range cases {
		a, err := parse(c.argv)
		switch {
		case c.w.err == "help":
			if !errors.Is(err, errHelp) {
				t.Errorf("%q : aide attendue, %v", c.argv, err)
			}
			continue
		case c.w.err != "":
			if err == nil || errors.Is(err, errHelp) || !strings.Contains(err.Error(), c.w.err) {
				t.Errorf("%q : erreur « %s » attendue, %v", c.argv, c.w.err, err)
			}
			continue
		case err != nil:
			t.Errorf("%q : %v", c.argv, err)
			continue
		}
		for k, v := range c.w.vals {
			got := strings.Join(a.List(k), ",")
			if got != v {
				t.Errorf("%q : %s = %q, attendu %q", c.argv, k, got, v)
			}
		}
		if c.w.pos != nil && !reflect.DeepEqual(a.Pos, c.w.pos) {
			t.Errorf("%q : positionnels %q, attendu %q", c.argv, a.Pos, c.w.pos)
		}
	}
}

func TestValidateArgs(t *testing.T) {
	cases := map[string]string{
		"":                               "",
		"--delay 3600":                   "",
		"--delay 0":                      "",
		"--delay -1":                     "--delay : valeur attendue entre 0 et 3600 secondes",
		"--delay -0.5":                   "--delay : valeur attendue entre 0 et 3600 secondes",
		"--delay 3600.0001":              "--delay : valeur attendue entre 0 et 3600 secondes",
		"--delay nan":                    "--delay : valeur attendue entre 0 et 3600 secondes",
		"--delay inf":                    "--delay : valeur attendue entre 0 et 3600 secondes",
		"--jitter -nan":                  "",
		"--jitter=-nan":                  "--jitter : valeur attendue entre 0 et 3600 secondes",
		"--jitter 1e400":                 "--jitter : valeur attendue entre 0 et 3600 secondes",
		"--timeout 0":                    "--timeout : valeur attendue entre 1 et 3600 secondes",
		"--timeout 1":                    "",
		"--timeout 3600":                 "",
		"--timeout 3601":                 "--timeout : valeur attendue entre 1 et 3600 secondes",
		"--timeout -5":                   "--timeout : valeur attendue entre 1 et 3600 secondes",
		"--threads 0":                    "--threads : valeur attendue entre 1 et 64",
		"--threads 64":                   "",
		"--threads 65":                   "--threads : valeur attendue entre 1 et 64",
		"--threads 99999999999999999999": "--threads : valeur attendue entre 1 et 64",
		"--max-effective-fw 0":           "",
		"--max-effective-fw -1":          "--max-effective-fw : valeur positive attendue",
		"--max-effective-fw 99999999999999999999":  "",
		"--max-effective-fw -99999999999999999999": "--max-effective-fw : valeur positive attendue",
	}
	for in, want := range cases {
		a, err := parse(append([]string{"audit"}, strings.Fields(in)...))
		if err != nil {
			if in == "--jitter -nan" { // « -nan » ressemble à une option : erreur d'usage d'argparse
				continue
			}
			t.Fatalf("%q : %v", in, err)
		}
		if got := validateArgs(a); got != want {
			t.Errorf("%q : %q, attendu %q", in, got, want)
		}
	}
	// sous-commandes sans ces options : rien à vérifier
	for _, c := range [][]string{{"demo"}, {"analyze", "x"}, {"list-checks"}} {
		a, _ := parse(c)
		if got := validateArgs(a); got != "" {
			t.Errorf("%v : %q", c, got)
		}
	}
}

func TestPyNumbers(t *testing.T) {
	ints := map[string]int64{"4": 4, " 4\t": 4, " 4　": 4, "-12": -12, "+0": 0, "-0": 0, "1_000": 1000, "٣": 3, "１２": 12}
	for s, v := range ints {
		if got, ok := pyInt(s); !ok || got != v {
			t.Errorf("int(%q) = %d %v", s, got, ok)
		}
	}
	for _, s := range []string{"", " ", "4.0", "_4", "4_", "4__0", "0x10", "1e3", "- 4", "４.", "²"} {
		if _, ok := pyInt(s); ok {
			t.Errorf("int(%q) accepté", s)
		}
	}
	floats := map[string]float64{"0.5": 0.5, " .5 ": 0.5, "5.": 5, "1e3": 1000, "1.e3": 1000, "1_0.2_5": 10.25, "-0": 0,
		"１.５": 1.5, "1E-1": 0.1, "+3": 3}
	for s, v := range floats {
		if got, ok := pyFloat(s); !ok || got != v {
			t.Errorf("float(%q) = %v %v", s, got, ok)
		}
	}
	for _, s := range []string{"nan", "NaN", "-nan", "+NAN"} {
		if got, ok := pyFloat(s); !ok || !math.IsNaN(got) {
			t.Errorf("float(%q) = %v %v", s, got, ok)
		}
	}
	for _, s := range []string{"inf", "-Infinity", "+iNf", "1e999"} {
		if got, ok := pyFloat(s); !ok || !math.IsInf(got, 0) {
			t.Errorf("float(%q) = %v %v", s, got, ok)
		}
	}
	for _, s := range []string{"", ".", "e3", "1_e3", "1e_3", "_1", "1_", "0x10", "1.5.5", "infinit", "nana", "1 0"} {
		if _, ok := pyFloat(s); ok {
			t.Errorf("float(%q) accepté", s)
		}
	}
}

func TestParseSelection(t *testing.T) {
	cases := map[string][]int{
		"1,3-4": {1, 3, 4}, " 2 5 ": {2, 5}, "4-2": {2, 3, 4}, "0": nil, "6": nil, "x": nil, "": nil, ",": nil,
		"1 3":                       {1, 3}, // espace insécable (\s Unicode)
		"1 3":                       {1, 3}, // cadratin
		"１,２":                       {1, 2}, // chiffres pleine largeur
		"0-2":                       nil,
		"2-9":                       nil,
		"1-2-3":                     nil,
		"-3":                        nil,
		"²":                         nil,
		"5,99999999999999999999999": nil,
	}
	for in, want := range cases {
		if got := ParseSelection(in, 5); !reflect.DeepEqual(got, want) {
			t.Errorf("%q -> %v, attendu %v", in, got, want)
		}
	}
	// plage géante : refusée sans la construire (bornes vérifiées d'abord)
	for _, in := range []string{"1-99999999999999999999", "1-50000000", "99999999999999999999-1"} {
		if got := ParseSelection(in, 5); got != nil {
			t.Errorf("%q -> %v", in, got)
		}
	}
	if got := ParseSelection("1-3", 3); !reflect.DeepEqual(got, []int{1, 2, 3}) {
		t.Errorf("1-3 -> %v", got)
	}
}

func TestRedactURL(t *testing.T) {
	cases := map[string]string{
		"":                                "",
		"http://proxy:8080":               "http://proxy:8080",
		"http://alice:S3cr3t@proxy:8080":  "http://***@proxy:8080",
		"https://a:b@c@proxy.corp:3128":   "https://***@proxy.corp:3128",
		"alice:pw@proxy:8080":             "***@proxy:8080",
		"http://***@proxy:8080 (--proxy)": "http://***@proxy:8080 (--proxy)",
		"http://u:p@h:1 (variables d'environnement)": "http://***@h:1 (variables d'environnement)",
		"connexion directe (paramètres Windows)":     "connexion directe (paramètres Windows)",
	}
	for in, want := range cases {
		if got := redactURL(in); got != want {
			t.Errorf("%q -> %q, attendu %q", in, got, want)
		}
	}
}

func TestNetWarn(t *testing.T) {
	o := &Out{s: &sink{}}
	_, stderr := captured(t, func() {
		w := netWarn(o)
		w("REQUESTS_CA_BUNDLE=x.pem : fichier illisible, variable ignorée")
		w("[!] SSL_CERT_FILE=y.pem : aucun certificat lisible, variable ignorée")
	})
	want := "[!] REQUESTS_CA_BUNDLE=x.pem : fichier illisible, variable ignorée\n" +
		"[!] SSL_CERT_FILE=y.pem : aucun certificat lisible, variable ignorée\n"
	if stderr != want {
		t.Fatalf("%q", stderr)
	}
}
