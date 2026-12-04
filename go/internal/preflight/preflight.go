// Package preflight : vérification préalable (portage de gcpaudit/preflight.py) : une requête légère par
// capacité, pour savoir avant l'audit quels droits ou quelles API manquent (et donc quels contrôles
// resteront « non évalués »). Les sondes (Probes), libellés (Label) et conseils (Hint) sont générés.
package preflight

import (
	"strings"

	"gcpaudit/internal/collect"
	"gcpaudit/internal/httpc"
	"gcpaudit/internal/j"
)

// Result : (capacité, statut, erreur tronquée à 110 caractères, rôle suggéré, contrôles concernés).
// Statut : ok, denied, disabled, notfound, error, ou skip (sonde sans objet).
type Result struct{ Cap, Status, Err, Role, Checks string }

func eqs(v j.V, s string) bool { x, ok := v.X.(string); return ok && x == s }

func rlast(s string) string {
	if i := strings.LastIndex(s, "/"); i >= 0 {
		return s[i+1:]
	}
	return s
}

// Run : exécute les sondes sur le projet (run_preflight Python).
func Run(api httpc.API, project string) []Result {
	anc := api.Post(collect.CRM1+"/projects/"+project+":getAncestry", j.NewMap(), nil)
	var folder, org j.V
	if eqs(j.Of(anc).G("status"), "ok") {
		ancs := j.Of(anc).Req("data").GD("ancestor", []any{}).L()
		for _, a := range ancs[min(1, len(ancs)):] {
			rid := a.GD("resourceId", j.NewMap())
			if eqs(rid.G("type"), "folder") && folder.Nil() {
				folder = rid.G("id")
			}
			if eqs(rid.G("type"), "organization") {
				org = rid.G("id")
			}
		}
	}
	inst := api.Aggregated(collect.CE+"/projects/"+project+"/aggregated/instances", "instances", 1)
	var first j.V
	if eqs(j.Of(inst).Req("status"), "ok") {
		first = j.Of(inst).G("data").Or([]any{nil}).I(0)
	}

	var out []Result
	for _, pr := range Probes {
		params := j.NewMap()
		if pr.Params != nil {
			params = pr.Params.Copy()
		}
		var body any = j.NewMap()
		if b, ok := params.Get("_body"); ok {
			body = b
			params.Delete("_body")
		}
		for _, kv := range params.Items() {
			if s, ok := kv.V.X.(string); ok {
				params.Set(kv.K, strings.ReplaceAll(s, "{p}", project))
			}
		}
		url := pr.URL
		switch url {
		case "FOLDER_IAM":
			if !folder.Truthy() {
				out = append(out, Result{pr.Cap, "skip", "pas de dossier parent", pr.Role, pr.Checks})
				continue
			}
			url = collect.CRM3 + "/folders/" + folder.Py() + ":getIamPolicy"
		case "ORG_IAM":
			if !org.Truthy() {
				out = append(out, Result{pr.Cap, "skip", "pas d'organisation", pr.Role, pr.Checks})
				continue
			}
			url = collect.CRM3 + "/organizations/" + org.Py() + ":getIamPolicy"
		case "ACM":
			if !org.Truthy() {
				out = append(out, Result{pr.Cap, "skip", "pas d'organisation", pr.Role, pr.Checks})
				continue
			}
			url, params = collect.ACM+"/accessPolicies", j.M("parent", "organizations/"+org.Py(), "pageSize", 1)
		case "EFF_FW":
			if !first.Truthy() {
				out = append(out, Result{pr.Cap, "skip", "aucune VM à tester", pr.Role, pr.Checks})
				continue
			}
			zone := rlast(first.Req("zone").Str())
			url = collect.CE + "/projects/" + project + "/zones/" + zone + "/instances/" + first.Req("name").Py() +
				"/getEffectiveFirewalls"
			nic := first.G("networkInterfaces").Or([]any{j.NewMap()}).I(0).GD("name", "nic0")
			params = j.M("networkInterface", nic.X)
		}
		url = strings.ReplaceAll(url, "{p}", project)
		var r *j.OMap
		if pr.Method == "POST" {
			r = api.Post(url, body, params)
		} else {
			r = api.Get(url, params)
		}
		out = append(out, Result{pr.Cap, j.Of(r).Req("status").Str(), j.Head(j.Of(r).G("error").Or("").Str(), 110),
			pr.Role, pr.Checks})
	}
	return out
}
