package httpc

import (
	"testing"

	"gcpaudit/internal/j"
)

// Paramètres d'URL encodés comme requests : booléen = str(True) / str(False) de Python.
func TestEncodeParamsBool(t *testing.T) {
	got := encodeParams(j.M("a", true, "b", false, "c", "x y"))
	if want := "a=True&b=False&c=x+y"; got != want {
		t.Errorf("encodeParams = %q ; requests : %q", got, want)
	}
}
