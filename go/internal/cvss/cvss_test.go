package cvss

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"testing"

	"gcpaudit/internal/j"
)

// Empreinte SHA-256 des scores de TOUS les vecteurs de base 3.1 (2 592) et 4.0 (104 976) calculés par
// gcpaudit/cvss.py : ligne « vecteur=repr(score) », dans l'ordre itertools.product des valeurs. Recalcul :
// voir go/PORTING.md (section CVSS).
const pythonDigest = "9516859a705848f02f74f03cb70b6b179ee69300acd835cca78077d49085691b"

func product(order []string, vals map[string]string, fn func(map[string]string)) {
	var rec func(i int, m map[string]string)
	rec = func(i int, m map[string]string) {
		if i == len(order) {
			c := map[string]string{}
			for k, v := range m {
				c[k] = v
			}
			fn(c)
			return
		}
		for _, v := range vals[order[i]] {
			m[order[i]] = string(v)
			rec(i+1, m)
		}
	}
	rec(0, map[string]string{})
}

func TestAllVectorsMatchPython(t *testing.T) {
	h := sha256.New()
	product(Order31, values31, func(m map[string]string) {
		fmt.Fprintf(h, "%s=%s\n", Fmt(m, "3.1"), j.PyFloat(Score31(m)))
	})
	product(Order40, values40, func(m map[string]string) {
		fmt.Fprintf(h, "%s=%s\n", Fmt(m, "4.0"), j.PyFloat(Score40(m)))
	})
	if got := hex.EncodeToString(h.Sum(nil)); got != pythonDigest {
		t.Fatalf("scores CVSS différents du Python : empreinte %s, attendu %s", got, pythonDigest)
	}
}

// Empreinte SHA-256 des scores environnementaux calculés par gcpaudit/cvss.py : chaque vecteur de base 3.1 avec
// chacune des métriques environnementales de env31Sample (score 3.1 puis 3.0), et un vecteur de base 4.0 sur cinq
// (ordre itertools.product) avec chacune de env40Sample. Recalcul : voir go/PORTING.md (section CVSS).
const pythonEnvDigest = "3b55a9995f9aa992defdf2f43a2d1985802e08723fa5226b7d8b7eefae5d9a90"

var env31Sample = []string{"CR:X", "CR:L/IR:L/AR:L", "CR:M/IR:M/AR:M", "CR:H/IR:H/AR:H", "CR:H/IR:L", "MAV:A", "MAV:L",
	"MPR:H", "MPR:N", "MAC:H", "MS:C", "MS:U", "MC:L/MI:N", "MA:H/CR:L"}
var env40Sample = []string{"", "CR:L/IR:L/AR:L", "CR:M/IR:H/AR:L", "MAV:A", "MPR:H/CR:L", "MVC:L/MSI:S/E:P",
	"MAT:N/MSA:S/E:U", "MSC:H/MVI:N/AR:M"}

func TestEnvironmentalMatchesPython(t *testing.T) {
	h := sha256.New()
	product(Order31, values31, func(m map[string]string) {
		base := Fmt(m, "3.1")
		for _, e := range env31Sample {
			em := Parse(base + "/" + e)
			fmt.Fprintf(h, "%s/%s=%s/%s\n", base, e, j.PyFloat(Score31Env(em, false)), j.PyFloat(Score30Env(em)))
		}
	})
	i := 0
	product(Order40, values40, func(m map[string]string) {
		defer func() { i++ }()
		if i%5 != 0 {
			return
		}
		base := Fmt(m, "4.0")
		for _, e := range env40Sample {
			v := base
			if e != "" {
				v += "/" + e
			}
			fmt.Fprintf(h, "%s=%s\n", v, j.PyFloat(Score40(Parse(v))))
		}
	})
	if got := hex.EncodeToString(h.Sum(nil)); got != pythonEnvDigest {
		t.Fatalf("scores environnementaux différents du Python : empreinte %s, attendu %s", got, pythonEnvDigest)
	}
}

func TestReference(t *testing.T) {
	for v, want := range map[string]float64{
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H":                                   9.8,
		"CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H":                                   9.9,
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N":                9.3,
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:H/VI:L/VA:N/SC:H/SI:H/SA:H":                8.5,
		"CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H/CR:L/IR:L/AR:L":                    6.9,
		"CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:L/A:N/CR:H":                              10.0,
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/CR:L/IR:L/AR:L": 7.3,
		"CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/MAV:A":          7.7,
	} {
		if _, s, _ := Score(v); s != want {
			t.Errorf("%s : %v, attendu %v", v, s, want)
		}
	}
}

func TestSpecsValid(t *testing.T) {
	for id, sp := range Specs {
		if sp.NA != "" {
			continue
		}
		m31 := Parse(sp.V31)
		if !Valid(m31, "3.1") {
			t.Errorf("%s : vecteur 3.1 invalide", id)
		}
		m40 := To40(m31)
		apply(m40, sp.V40)
		if !Valid(m40, "4.0") {
			t.Errorf("%s : vecteur 4.0 invalide", id)
		}
		for _, rl := range sp.Adj {
			for _, p := range []string{rl.Re, rl.Obs, rl.WhereRe} {
				if p != "" {
					rx(p)
				}
			}
		}
	}
}
