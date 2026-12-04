package secrets

import "testing"

func TestBackrefEmulation(t *testing.T) {
	cases := []struct {
		in   string
		want []Hit
	}{
		{`mysql -u root -p'S3cr3tPass'`, []Hit{{"Mot de passe en ligne de commande", "S3cr3tPass"}}},
		{`mysql -u root -p'S3cr3tPass`, nil},
		{`DB_PASSWORD="hunter2xyz" ./run`, []Hit{{"Affectation DB_PASSWORD", "hunter2xyz"}}},
		{`DB_PASSWORD="hunter2xyz ./run`, nil},
		{`export API_KEY=abcdef123456`, []Hit{{"Affectation API_KEY", "abcdef123456"}}},
		{`postgres://app:Sup3rS3cret@db:5432/x`, []Hit{{"Chaîne de connexion avec mot de passe", "Sup3rS3cret"}}},
		{`PASSWORD=true`, nil},
	}
	for _, c := range cases {
		got := ScanText(c.in)
		if len(got) != len(c.want) {
			t.Errorf("%q: %v, want %v", c.in, got, c.want)
			continue
		}
		for i := range got {
			if got[i] != c.want[i] {
				t.Errorf("%q: %v, want %v", c.in, got, c.want)
			}
		}
	}
	if h := ScanKV("DB_PASS", "abcdefgh1"); len(h) != 1 || h[0].Kind != "Variable au nom sensible « DB_PASS »" {
		t.Errorf("ScanKV: %v", h)
	}
}
