// Package privesc : permissions IAM permettant une élévation de privilèges (portage de gcpaudit/privesc.py).
package privesc

import (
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

// Reach : pire cas de PE-001 : ce que permettent d'atteindre des techniques, la capacité la plus grave ; comptes de
// service selon privileged (comptes de service privilégiés du projet ; known=false : liste illisible).
func Reach(techs []string, privileged []string, known bool) string {
	keys := j.Set{}
	for _, t := range techs {
		keys.Add(Capability(t))
	}
	for _, k := range CapOrder {
		if r, ok := reachOf[k]; ok && keys[k] {
			return r
		}
	}
	if !known {
		return ReachSAUnknown
	}
	if len(privileged) > 0 {
		return ReachSAPriv
	}
	return ReachSALow
}
