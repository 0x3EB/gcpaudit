package secrets

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
	"unicode"
)

// diffFile : mêmes détections (ScanText, ScanKV) que gcpaudit/secrets.py sur les cas d'un fichier de référence.
func diffFile(t *testing.T, path string) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Name, Value string
		Text, KV    [][2]string
	}
	if err := json.Unmarshal(b, &cases); err != nil {
		t.Fatal(err)
	}
	conv := func(h []Hit) string {
		out := make([][2]string, len(h))
		for i, x := range h {
			out[i] = [2]string{x.Kind, x.Value}
		}
		return fmt.Sprintf("%q", out)
	}
	bad := 0
	for _, c := range cases {
		gt, gk := conv(ScanText(c.Value)), conv(ScanKV(c.Name, c.Value))
		wt, wk := fmt.Sprintf("%q", c.Text), fmt.Sprintf("%q", c.KV)
		if gt != wt || gk != wk {
			bad++
			if bad <= 8 {
				t.Errorf("%q / %q\n  python : %s | %s\n  go     : %s | %s", c.Name, c.Value, wt, wk, gt, gk)
			}
		}
	}
	if bad > 0 {
		t.Errorf("%d/%d cas divergents", bad, len(cases))
	}
}

// TestDifferentialCmd : motif « Mot de passe en ligne de commande » et repli de casse (testdata/gen_cases_cmd.py).
func TestDifferentialCmd(t *testing.T) { diffFile(t, "testdata/cases_cmd.json") }

// TestLinearNoBoundary : entrée de 256 Kio sans frontière de mot (caractères de mot uniquement, précédés de « é »
// qui n'est pas dans les classes des motifs) : chaque correspondance candidate est rejetée faute de \b en tête ;
// le balayage doit sauter le segment au lieu de repartir au caractère suivant (coût quadratique : plusieurs
// minutes avant le correctif).
func TestLinearNoBoundary(t *testing.T) {
	const size = 256 << 10
	for name, text := range map[string]string{
		"github": "é" + strings.Repeat("ghp_", size/4),
		"stripe": "é" + strings.Repeat("sk_live_", size/8),
		"assign": "é" + strings.Repeat("token", size/5) + "=abcdefgh",
		"aws":    "é" + strings.Repeat("AKIA", size/4),
	} {
		t0 := time.Now()
		hits := ScanText(text)
		if d := time.Since(t0); d > time.Second {
			t.Errorf("%s : %v pour %d octets (attendu < 1 s)", name, d, len(text))
		}
		if len(hits) != 0 {
			t.Errorf("%s : %v (aucune détection attendue : pas de frontière de mot)", name, hits)
		}
	}
}

// TestPyFold : portées (?i) / (?-i) / (?i:...), classes niées et plages, motifs sensibles à la casse inchangés ;
// panique sur les constructions non prises en charge.
func TestPyFold(t *testing.T) {
	for in, want := range map[string]string{
		`a(?i)bi(c)i(?-i)i[a-k](?i:[^\-h-j]|[\]-j])I`: `a(?i)b[iIİı](c)[iIİı](?-i)i[a-k](?i:[^\-h-jİı]|[\]-jİı])I`,
		`(?i)[A-Z0-9_.\-]*API\s[\p{L}x]`:              `(?i)[A-Z0-9_.\-İı]*AP[iIİı]\s[\p{L}x]`,
		`(?i)(?-i:-pi)[]i](?s:i)`:                     `(?i)(?-i:-pi)[]iİı](?s:[iIİı])`,
		`PRIVATE[a-z]`:                                `PRIVATE[a-z]`,
	} {
		if got := pyFold(in); got != want {
			t.Errorf("pyFold(%q) = %q, attendu %q", in, got, want)
		}
	}
	for _, in := range []string{`(?P<n>x)`, `(?i)\x41`, `(?i)[[:alpha:]]`, `(?i)[a`, `(?i)[a-\d]`, `(?i)\Qi\E`, `\`} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("pyFold(%q) : panique attendue", in)
				}
			}()
			pyFold(in)
		}()
	}
}

// TestLinearCrafted : entrées forgées de 256 Kio où chaque candidat, précédé d'un caractère de mot (ASCII ou non),
// s'étend sur les suivants (motifs lb : plusieurs minutes avec un \b vérifié après coup), suites de caractères de
// nom coupées de « - » (ASSIGN_RE Python quadratique) et affectations nombreuses : coût linéaire attendu.
func TestLinearCrafted(t *testing.T) {
	const size = 256 << 10
	for name, c := range map[string][3]string{
		"gitlab":            {"x", "xglpat-", ""},
		"slack":             {"x", "axoxb-", ""},
		"connexion":         {"x", "xhttp://u:", "abc@"},
		"jwt":               {"x", "aaaaaaaaaa-xeyJ", ".eyJaaaaaaaaaaa.aaaaaaaaaaa"},
		"connexion é":       {"", "éhttp://u:", "abc@"},
		"affectation é":     {"", "étoken=", "abcdefgh"},
		"base64url":         {"", "x-", ""},
		"affectations (OK)": {"", "TOKEN=abcdefgh ", ""},
	} {
		text := c[0] + strings.Repeat(c[1], size/len(c[1])) + c[2]
		t0 := time.Now()
		hits := ScanText(text)
		if d := time.Since(t0); d > time.Second {
			t.Errorf("%s : %v pour %d octets (attendu < 1 s)", name, d, len(text))
		}
		if want := map[bool]int{true: 1, false: 0}[name == "affectations (OK)"]; len(hits) != want {
			t.Errorf("%s : %d détection(s), attendu %d", name, len(hits), want)
		}
	}
}

// TestIsWordTables : isWord (\b vérifié à la main : fin de motif, affectations) et la classe de contexte
// [^\p{L}\p{N}_] des motifs lb désignent les mêmes caractères de mot, pour toutes les runes.
func TestIsWordTables(t *testing.T) {
	ctx := regexp.MustCompile(`^[^\p{L}\p{N}_]$`)
	bad := 0
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if r >= 0xD800 && r <= 0xDFFF {
			continue // demi-codets : absents d'une chaîne UTF-8 valide
		}
		if isWord(r) == ctx.MatchString(string(r)) {
			if bad++; bad <= 5 {
				t.Errorf("%U : isWord=%v, classe de contexte (non-mot)=%v", r, isWord(r), ctx.MatchString(string(r)))
			}
		}
	}
}
