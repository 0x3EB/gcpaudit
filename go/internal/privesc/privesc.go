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
	if perms["iam.serviceAccounts.actAs"] {
		for _, c := range ActasCombos {
			if perms[c.K] {
				out = append(out, PT{"iam.serviceAccounts.actAs + " + c.K, c.V})
			}
		}
	}
	return out
}

// Reach : ce que permettent d'atteindre des techniques : la portée la plus large (colonne « atteint » de PE-001).
// privileged : comptes de service privilégiés du projet ; known=false si la liste des comptes de service est
// illisible.
func Reach(techs []PT, privileged []string, known bool) string {
	has := func(l []string) bool {
		for _, t := range techs {
			if j.Contains(l, t.Perm) {
				return true
			}
		}
		return false
	}
	if has(PolicyPerms) {
		return ReachPolicy
	}
	if has(VmPerms) {
		return ReachVm
	}
	for _, t := range techs {
		if !j.Contains(SaPerms, t.Perm) && !j.Contains(SecretPerms, t.Perm) &&
			!strings.HasPrefix(t.Perm, "iam.serviceAccounts.actAs + ") {
			return ReachOther
		}
	}
	if has(SecretPerms) {
		return ReachSecrets
	}
	if !known {
		return ReachSAUnknown
	}
	if len(privileged) > 0 {
		return ReachSAPriv
	}
	return ReachSALow
}
