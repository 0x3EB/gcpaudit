package lifecycle

import (
	"encoding/json"
	"os"
	"reflect"
	"testing"
	"time"
)

// Valeurs attendues produites par gcpaudit/lifecycle.py (voir PORTING.md).
type ref struct {
	OS []struct {
		Name, Label, Date string
		OK                bool
	} `json:"os"`
	SQL []struct {
		V, Date string
		OK      bool
	} `json:"sql"`
	Days []struct {
		D string
		N int
	} `json:"days"`
	Items [][2]string `json:"items"`
	Note  []string    `json:"note"`
}

func TestAgainstPython(t *testing.T) {
	b, err := os.ReadFile("testdata/ref.json")
	if err != nil {
		t.Fatal(err)
	}
	var r ref
	if err := json.Unmarshal(b, &r); err != nil {
		t.Fatal(err)
	}
	for _, c := range r.OS {
		l, d, ok := OSImageFor(c.Name)
		if ok != c.OK || l != c.Label || d != c.Date {
			t.Errorf("OSImageFor(%q) = %q %q %v ; Python : %q %q %v", c.Name, l, d, ok, c.Label, c.Date, c.OK)
		}
	}
	for _, c := range r.SQL {
		d, ok := CloudSQLDate(c.V)
		if ok != c.OK || d != c.Date {
			t.Errorf("CloudSQLDate(%q) = %q %v ; Python : %q %v", c.V, d, ok, c.Date, c.OK)
		}
	}
	now := time.Date(2026, 12, 4, 23, 59, 30, 0, time.UTC)
	for _, c := range r.Days {
		if n := DaysUntil(now, c.D); n != c.N {
			t.Errorf("DaysUntil(%s) = %d ; Python : %d", c.D, n, c.N)
		}
	}
	got := SoonNote(now, r.Items)
	if len(got) == 0 && len(r.Note) == 0 {
		return
	}
	if !reflect.DeepEqual(got, r.Note) {
		t.Errorf("SoonNote :\n Go     %q\n Python %q", got, r.Note)
	}
}
