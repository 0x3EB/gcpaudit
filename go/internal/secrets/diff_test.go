package secrets

import (
	"encoding/json"
	"fmt"
	"os"
	"testing"
)

// TestDifferential : mêmes détections que gcpaudit/secrets.py (testdata/gen_cases.py).
func TestDifferential(t *testing.T) {
	b, err := os.ReadFile("testdata/cases.json")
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
