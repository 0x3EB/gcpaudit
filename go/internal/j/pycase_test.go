package j

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

// Empreinte de str.lower() / str.upper() de CPython sur tous les points de code (hors surrogates), seuls et dans
// les contextes du sigma final (même calcul que gen_pycase dans tools/gen_from_python.py).
func TestPyCaseDigest(t *testing.T) {
	h := sha256.New()
	for c := rune(0); c < 0x110000; c++ {
		if c >= 0xD800 && c <= 0xDFFF {
			continue
		}
		ch := string(c)
		for _, x := range []string{PyLower(ch), PyUpper(ch), PyLower("A" + ch + "Σ"), PyLower(ch + "Σ"),
			PyLower("AΣ" + ch), PyLower("AΣ" + ch + "A")} {
			h.Write([]byte(x))
			h.Write([]byte{0})
		}
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != pyCaseDigest {
		t.Fatalf("empreinte %s, CPython (%s) : %s", got, pyCaseSource, pyCaseDigest)
	}
}

func TestPyCaseExamples(t *testing.T) {
	for in, want := range map[string]string{"İSTANBUL": "i̇stanbul", "ΟΔΟΣ": "οδος", "ΟΔΟΣ.": "οδος.", "Σ": "σ",
		"ΑΣ'Α": "ασ'α", "example.comİ": "example.comi̇", "ABC": "abc"} {
		if got := PyLower(in); got != want {
			t.Errorf("PyLower(%q) = %q ; Python : %q", in, got, want)
		}
	}
	if got := PyLower("ΟΔΟΣ"); got != "οδος" {
		t.Errorf("sigma final : %q", got)
	}
	for in, want := range map[string]string{"straße": "STRASSE", "ﬃ": "FFI", "abc": "ABC"} {
		if got := PyUpper(in); got != want {
			t.Errorf("PyUpper(%q) = %q ; Python : %q", in, got, want)
		}
	}
}
