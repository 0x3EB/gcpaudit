package j

import (
	"encoding/json"
	"fmt"
	"os"
	"testing"
)

// Références : int(s) de Python (testdata/gen_pyint.py).
func TestPyIntAgainstPython(t *testing.T) {
	b, err := os.ReadFile("testdata/pyint.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		S, V, Err string
		OK        bool
	}
	if err := json.Unmarshal(b, &cases); err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		got, msg := func() (v string, msg string) {
			defer func() {
				if r := recover(); r != nil {
					msg = fmt.Sprint(r)
				}
			}()
			return PyInt(c.S).String(), ""
		}()
		if c.OK && (msg != "" || got != c.V) {
			t.Errorf("PyInt(%q) = %q (%s) ; Python : %s", c.S, got, msg, c.V)
		}
		if !c.OK && msg != c.Err {
			t.Errorf("PyInt(%q) : erreur %q ; Python : %q", c.S, msg, c.Err)
		}
	}
	if AtoiStrict(" ٢٢ ") != 22 {
		t.Error("AtoiStrict")
	}
}
