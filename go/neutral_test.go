package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Faux jetons au format des fournisseurs (même liste que tools/neutralize_tokens.py) : ils ne doivent pas figurer en
// clair dans les données de test du dépôt public (GitHub push protection). Après une régénération :
// python3 go/tools/neutralize_tokens.py
var providerToken = regexp.MustCompile(`AIza[0-9A-Za-z_\-]{35}|(?:sk|rk)_live_|glpat-|xox[abposr]-|` +
	`gh[pousr]_[A-Za-z0-9]{20}|github_pat_|ya29\.[0-9A-Za-z_\-]{20}|(?:AKIA|ASIA)[0-9A-Z]{16}`)

func TestNoRawProviderTokens(t *testing.T) {
	err := filepath.WalkDir(".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !(strings.HasSuffix(p, ".json") || strings.HasSuffix(p, ".html")) {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if m := providerToken.Find(b); m != nil {
			t.Errorf("%s : jeton en clair %q (lancer python3 go/tools/neutralize_tokens.py)", p, m)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
