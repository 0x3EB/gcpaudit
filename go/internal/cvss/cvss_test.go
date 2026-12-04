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

func TestReference(t *testing.T) {
	for v, want := range map[string]float64{
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H":                    9.8,
		"CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H":                    9.9,
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N": 9.3,
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:H/VI:L/VA:N/SC:H/SI:H/SA:H": 8.5,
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
