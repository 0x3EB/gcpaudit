package i18n

import "testing"

// TestAgree : marques de pluriel des constats accordées sur le nombre qui les précède dans le fragment (mêmes cas que
// tests/test_report.py, Content.test_agree).
func TestAgree(t *testing.T) {
	for _, c := range []struct {
		s    string
		fr   bool
		want string
	}{
		{"13 accès non prévu(s) à 6 compte(s)", true, "13 accès non prévus à 6 comptes"},
		{"1 principal(aux) peuvent obtenir 1 compte(s) de service privilégié(s)", true,
			"1 principal peut obtenir 1 compte de service privilégié"},
		{"4 principal(aux) peuvent obtenir 2 compte(s)", true, "4 principaux peuvent obtenir 2 comptes"},
		{"0 clé(s)", true, "0 clé"},
		{"0 key(s)", false, "0 keys"},
		{"2/5 déclencheur(s) ; réseau(x)", true, "2/5 déclencheurs ; réseau(x)"},
		{"1/3 VM(s) sans OS Login", true, "1/3 VM sans OS Login"},
		{"europe-west1 instance(s)", true, "europe-west1 instance(s)"},
		{"v1.2 version(s), 2/x règle(s)", true, "v1.2 version(s), 2/x règle(s)"},
		{"3 sous-réseau(x)", true, "3 sous-réseaux"},
		{"3 external identity(ies), 1 public repository(ies)", false, "3 external identities, 1 public repository"},
		{"13 unexpected access(es)", false, "13 unexpected accesses"},
		{"Clé(s) : aucune", true, "Clé(s) : aucune"},
	} {
		if got := Agree(c.s, c.fr); got != c.want {
			t.Errorf("Agree(%q) = %q, attendu %q", c.s, got, c.want)
		}
	}
}
