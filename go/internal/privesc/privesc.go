// Package privesc : permissions IAM permettant une élévation de privilèges (portage de gcpaudit/privesc.py).
package privesc

import (
	"regexp"
	"sort"
	"strings"

	"gcpaudit/internal/j"
)

type KV struct{ K, V string }

var (
	// Dangerous : permission -> technique.
	Dangerous = toMap(dangerousList)
	// ActasCombos : permission de création combinée à iam.serviceAccounts.actAs -> technique (ordre conservé).
	ActasCombos = actasList
	// ImpersonationRoles : rôle sur un SA -> effet (ordre conservé dans ImpersonationList).
	ImpersonationRoles = toMap(impersonationList)
	ImpersonationList  = impersonationList
)

func toMap(l []KV) map[string]string {
	m := make(map[string]string, len(l))
	for _, x := range l {
		m[x.K] = x.V
	}
	return m
}

func IsDangerous(p string) bool { _, ok := Dangerous[p]; return ok }

// PT : (permission(s), technique).
type PT struct{ Perm, Technique string }

// Techniques : techniques d'élévation à partir d'un ensemble de permissions effectives.
func Techniques(perms j.Set) []PT {
	var ps []string
	for p := range perms {
		if IsDangerous(p) {
			ps = append(ps, p)
		}
	}
	sort.Strings(ps)
	out := make([]PT, 0, len(ps))
	for _, p := range ps {
		out = append(out, PT{p, Dangerous[p]})
	}
	if perms[Actas] {
		for _, c := range ActasCombos {
			if perms[c.K] {
				out = append(out, PT{Actas + " + " + c.K, c.V})
			}
		}
	}
	return out
}

// Cap : capacité d'élévation en clair (colonnes « constat » et « attendu pour sa fonction » de PE-001) : clé,
// permissions, phrase, libellé court.
type Cap struct {
	Key   string
	Perms []string
	Text  string
	Short string
}

var (
	// CapOrder : capacités de la plus grave à la moins grave.
	CapOrder = func() []string {
		out := make([]string, len(Capabilities))
		for i, c := range Capabilities {
			out[i] = c.Key
		}
		return out
	}()
	// CapText, CapShort : phrase et libellé court d'une capacité.
	CapText  = capField(func(c Cap) string { return c.Text })
	CapShort = capField(func(c Cap) string { return c.Short })
	reachOf  = toMap(reachList)
)

func capField(f func(Cap) string) map[string]string {
	out := make(map[string]string, len(Capabilities))
	for _, c := range Capabilities {
		out[c.Key] = f(c)
	}
	return out
}

// Capability : capacité d'une technique (permission, ou « iam.serviceAccounts.actAs + création ») ; panique (KeyError
// Python) pour une permission inconnue.
func Capability(t string) string {
	if strings.HasPrefix(t, Actas+" + ") {
		return "code"
	}
	for _, c := range Capabilities {
		if j.Contains(c.Perms, t) {
			return c.Key
		}
	}
	panic("KeyError: " + j.Repr(t))
}

// Products : produits par lesquels des techniques « code » exécutent du code (ordre de PRODUCTS, puis services
// inconnus).
func Products(techs []string) []string {
	svc := j.Set{}
	for _, t := range techs {
		parts := strings.Split(t, " + ")
		svc.Add(strings.SplitN(parts[len(parts)-1], ".", 2)[0])
	}
	var out []string
	known := j.Set{}
	for _, p := range productsList {
		known.Add(p.K)
		if svc[p.K] {
			out = append(out, p.V)
		}
	}
	return append(out, svc.Minus(known).Sorted()...)
}

// CapabilityText : phrase d'une capacité pour des techniques, suivie d'une mention (Confirm, Conditional) : « Peut …
// (à confirmer) » ; « code » : produits après la mention, « Peut exécuter … (à confirmer) : Cloud Build, Cloud Run ».
func CapabilityText(key string, techs []string, mention string) string {
	if key == "code" {
		return CapText[key] + mention + " : " + strings.Join(Products(techs), ", ")
	}
	return CapText[key] + mention
}

// limitRx : condition IAM qui limite les rôles qu'un principal peut accorder (documentation Google « Set limits on
// granting roles ») : api.getAttribute('iam.googleapis.com/modifiedGrantsByRole', []).hasOnly([rôles]), seule clause
// de l'expression (correspondance complète, comme re.fullmatch).
var limitRx = regexp.MustCompile("^(?:" + LimitPattern + ")$")

// GrantLimit : rôles qu'une condition IAM permet d'accorder (limitRx), triés ; ok=false pour toute autre condition.
// Une requête qui ne modifie pas de politique IAM passe la condition : les autres permissions du rôle sont accordées
// sans condition ; une modification de politique n'accorde que les rôles listés.
func GrantLimit(expr string) ([]string, bool) {
	sub := limitRx.FindStringSubmatch(expr)
	if sub == nil {
		return nil, false
	}
	inner := strings.Trim(sub[1], LimitSpace)
	if inner == "" {
		return []string{}, true
	}
	items := strings.Split(inner, ",")
	if len(items) > 1 && strings.Trim(items[len(items)-1], LimitSpace) == "" {
		items = items[:len(items)-1] // virgule finale
	}
	out := j.Set{}
	for _, it := range items {
		s := strings.Trim(it, LimitSpace)
		if len(s) < 2 || (s[0] != '\'' && s[0] != '"') || s[len(s)-1] != s[0] || strings.ContainsAny(s[1:len(s)-1], "'\"") {
			return nil, false
		}
		out.Add(s[1 : len(s)-1])
	}
	return out.Sorted(), true
}

// LimitedText : phrase de la capacité « politique » d'un droit limité par une condition IAM : rôles d'élévation
// permis (esc), sinon rôles permis dont la définition n'est pas lue ; mention, puis rôles.
func LimitedText(esc bool, roles []string, mention string) string {
	t := LimitedUnknown
	if esc {
		t = LimitedEsc
	}
	return t + mention + " : " + strings.Join(roles, ", ")
}

// Reach : pire cas de PE-001 : ce que permettent d'atteindre des techniques, la capacité la plus grave (contrôle
// complet, compte de service privilégié ou aux privilèges non lus, puis clusters GKE, secrets, données Cloud Storage,
// clés d'API, comptes de service sans rôle élevé, services appelés par jeton OIDC ; garde-fous seulement seuls) ;
// comptes de service selon privileged (comptes de service privilégiés que les techniques atteignent ; known=false :
// inconnu).
func Reach(techs []string, privileged []string, known bool) string {
	keys := j.Set{}
	for _, t := range techs {
		keys.Add(Capability(t))
	}
	for _, k := range FullReach {
		if keys[k] {
			return reachOf[k]
		}
	}
	sa := ReachSALow
	if !known {
		sa = ReachSAUnknown
	} else if len(privileged) > 0 {
		sa = ReachSAPriv
	}
	saKeys := false
	for _, k := range SaReach {
		saKeys = saKeys || keys[k]
	}
	if saKeys && sa != ReachSALow {
		return sa
	}
	for _, k := range LimitedReach {
		if keys[k] {
			return reachOf[k]
		}
	}
	if keys["oidc"] && !saKeys {
		return ReachOidc
	}
	if len(keys) == 1 && keys[GuardCap] {
		return ReachGuard
	}
	return sa
}
