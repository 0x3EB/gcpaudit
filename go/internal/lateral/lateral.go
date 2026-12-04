// Package lateral : mouvements latéraux entre projets audités dans une même session (portage de
// gcpaudit/lateral.py).
//
// Arête = un compte de service du projet SOURCE détient des droits dans le projet CIBLE (politique IAM du
// projet ou d'un SA de la cible). L'« exposition » du SA dans son projet d'origine (VM à IP publique,
// fonction / service public, clés, déclencheurs de build, droits d'impersonation) indique la facilité à le
// compromettre.
package lateral

import (
	"fmt"
	"sort"
	"strings"

	"gcpaudit/internal/j"
	"gcpaudit/internal/model"
	"gcpaudit/internal/privesc"
)

// resolve : « n°<numéro> » -> identifiant du projet audité portant ce numéro (sinon inchangé).
func resolve(byNum map[string]string, h string) string {
	if strings.HasPrefix(h, "n°") {
		if p, ok := byNum[strings.TrimPrefix(h, "n°")]; ok {
			return p
		}
	}
	return h
}

// rsplitLast : s.rsplit("/", 1)[-1].
func rsplitLast(s string) string { return s[strings.LastIndex(s, "/")+1:] }

// eqStr : x == s (x valeur JSON quelconque).
func eqStr(x j.V, s string) bool {
	v, ok := x.X.(string)
	return ok && v == s
}

var impRoles = []string{"roles/iam.serviceAccountTokenCreator", "roles/iam.serviceAccountUser",
	"roles/iam.serviceAccountKeyAdmin"}

// SAExposure : exposition d'un compte de service dans son projet d'origine.
func SAExposure(c *model.Ctx, email string) []string {
	out := []string{}
	for _, i := range c.Opt("compute.instances").L() {
		hit := false
		for _, s := range i.G("serviceAccounts").L() {
			if eqStr(s.G("email"), email) {
				hit = true
				break
			}
		}
		if hit {
			pub := false
			for _, n := range i.G("networkInterfaces").L() {
				for _, ac := range n.G("accessConfigs").L() {
					if ac.G("natIP").Truthy() {
						pub = true
					}
				}
			}
			out = append(out, "VM "+i.Req("name").Py()+iif(pub, " (IP publique)", ""))
		}
	}
	for _, f := range c.Opt("functions.list").L() {
		sc := f.G("serviceConfig")
		if eqStr(sc.G("serviceAccountEmail"), email) {
			name := f.Req("name")
			pub := len(model.PublicBindings(c.Opt("functions.iam:"+name.Py()))) > 0 ||
				len(model.PublicBindings(c.Opt("run.iam:"+sc.GD("service", "").Py()))) > 0
			out = append(out, "fonction "+rsplitLast(name.Str())+iif(pub, " (publique)", ""))
		}
	}
	for _, s := range c.Opt("run.services").L() {
		if eqStr(s.G("template").G("serviceAccount"), email) {
			name := s.Req("name")
			pub := len(model.PublicBindings(c.Opt("run.iam:"+name.Py()))) > 0
			out = append(out, "Cloud Run "+rsplitLast(name.Str())+iif(pub, " (public)", ""))
		}
	}
	for _, cl := range c.Opt("gke.clusters").L() {
		for _, p := range cl.G("nodePools").L() {
			if eqStr(p.G("config").G("serviceAccount"), email) {
				out = append(out, "nœuds GKE "+cl.Req("name").Py()+"/"+p.Req("name").Py())
			}
		}
	}
	for _, t := range c.Opt("cloudbuild.triggers").L() {
		if strings.HasSuffix(t.G("serviceAccount").Or("").Str(), email) {
			out = append(out, "déclencheur Cloud Build "+t.G("name").Py())
		}
	}
	if keys := c.Opt("iam.sa_keys:" + email); keys.Truthy() && keys.G("keys").Truthy() {
		out = append(out, fmt.Sprintf("%d clé(s) JSON", keys.Req("keys").Len()))
	}
	pol := c.Opt("iam.sa_iam:" + email)
	var imp []string
	for _, b := range pol.G("bindings").L() {
		if r, ok := b.G("role").X.(string); ok && j.Contains(impRoles, r) {
			for _, m := range b.G("members").L() {
				imp = append(imp, m.Str())
			}
		}
	}
	if len(imp) > 0 {
		n := len(imp)
		if n > 5 {
			n = 5
		}
		out = append(out, "impersonable par "+strings.Join(imp[:n], ", ")+iif(len(imp) > 5, "…", ""))
	}
	return out
}

func iif(c bool, a, b string) string {
	if c {
		return a
	}
	return b
}

// projectBindings : tgt.bindings(inherited=False) ; ok=false sur Missing (politique du projet illisible).
func projectBindings(c *model.Ctx) (bs []model.Binding, ok bool) {
	defer func() {
		if r := recover(); r != nil {
			if _, isMissing := r.(model.Missing); !isMissing {
				panic(r)
			}
			bs, ok = nil, false
		}
	}()
	return c.Bindings(false), true
}

var riskOrder = map[string]int{"élevé": 0, "moyen": 1, "faible": 2}

// Lateral : arêtes {risque, projet source, compte de service, projet cible, droits dans la cible, niveau,
// exposition du SA dans la source}, triées par risque, projet cible, compte de service.
func Lateral(ctxs []*model.Ctx) []*j.OMap {
	byID := map[string]*model.Ctx{}
	byNum := map[string]string{}
	for _, c := range ctxs {
		byID[c.P] = c
	}
	for _, c := range ctxs {
		if n := c.Number(); n != "" {
			byNum[n] = c.P
		}
	}
	edges := []*j.OMap{}
	for _, tgt := range ctxs {
		binds, ok := projectBindings(tgt)
		if !ok {
			continue
		}
		var saOrder []string
		foreign := map[string]j.Set{}
		add := func(sa, role string) {
			if _, ok := foreign[sa]; !ok {
				saOrder = append(saOrder, sa)
				foreign[sa] = j.Set{}
			}
			foreign[sa].Add(role)
		}
		for _, b := range binds {
			if tgt.IsForeignSA(b.Member) {
				_, sa, _ := strings.Cut(b.Member, ":")
				add(sa, b.Role)
			}
		}
		for _, kv := range tgt.Sub("iam.sa_iam") {
			saT, r := kv.K, kv.V
			if !eqStr(r.G("status"), "ok") {
				continue
			}
			for _, b := range r.G("data").G("bindings").L() {
				for _, mv := range b.G("members").L() {
					m := mv.Str()
					if tgt.IsForeignSA(m) {
						priv, isPriv := tgt.SAPrivilege(saT)
						role := b.Req("role").Py() + " sur " + saT
						if isPriv && priv != "" {
							role += " [" + priv + "]"
						}
						_, sa, _ := strings.Cut(m, ":")
						add(sa, role)
					}
				}
			}
		}
		for _, sa := range saOrder {
			roles := foreign[sa]
			h, hok := tgt.HomeProject(sa)
			src := h
			if hok {
				src = resolve(byNum, h)
			}
			perms := j.Set{}
			admin := false
			for r := range roles {
				rp, _ := tgt.RolePerms(strings.SplitN(r, " sur ", 2)[0])
				perms = perms.Union(rp)
				if model.IsPrimitive(r) || model.IsAdminRole(r) || strings.Contains(r, " [") {
					admin = true
				}
			}
			tech := privesc.Techniques(perms)
			level := "limité"
			if admin {
				level = "administration"
			} else if len(tech) > 0 {
				level = "élévation possible"
			}
			var expo []string
			var expoTxt string
			if srcCtx, ok := byID[src]; hok && ok {
				expo = SAExposure(srcCtx, sa)
				expoTxt = strings.Join(expo, "; ")
				if expoTxt == "" {
					expoTxt = "aucune ressource ni clé connue"
				}
			} else {
				expoTxt = "projet source non audité"
			}
			risk := "faible"
			if level != "limité" && len(expo) > 0 {
				risk = "élevé"
			} else if level != "limité" {
				risk = "moyen"
			}
			srcTxt := src
			if !hok || src == "" {
				srcTxt = "?"
			}
			edges = append(edges, j.M("risque", risk, "projet source", srcTxt, "compte de service", sa,
				"projet cible", tgt.P, "droits dans la cible", j.Head(strings.Join(roles.Sorted(), ", "), 300),
				"niveau", level, "exposition du SA dans la source", expoTxt))
		}
	}
	str := func(m *j.OMap, k string) string { v, _ := m.Get(k); return v.(string) }
	sort.SliceStable(edges, func(a, b int) bool {
		x, y := edges[a], edges[b]
		if ox, oy := riskOrder[str(x, "risque")], riskOrder[str(y, "risque")]; ox != oy {
			return ox < oy
		}
		if px, py := str(x, "projet cible"), str(y, "projet cible"); px != py {
			return px < py
		}
		return str(x, "compte de service") < str(y, "compte de service")
	})
	return edges
}
