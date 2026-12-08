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
// Statut : ok, denied, disabled, notfound, error, skip (sonde sans objet), ou une précision de la cause (State) :
// quota, qdisabled, qdenied, unsupported.
type Result struct{ Cap, Status, Err, Role, Checks string }

func eqs(v j.V, s string) bool { x, ok := v.X.(string); return ok && x == s }

// State : statut affiché : celui de l'appel, précisé quand la cause est le projet de quota (absent, API non
// activée ou droit manquant dans ce projet) ou un jeton que l'API refuse (401 alors que d'autres appels
// aboutissent) (state Python).
func State(r *j.OMap, tokenOK bool) string {
	v := j.Of(r)
	st := v.Req("status").Str()
	if v.G("quota_project").Truthy() {
		if st == "disabled" {
			return "qdisabled"
		}
		if st == "denied" && (eqs(v.G("reason"), "USER_PROJECT_DENIED") ||
			strings.Contains(v.G("error").Or("").Py(), "serviceusage.services.use")) {
			return "qdenied"
		}
	} else if httpc.NeedsQuota(r) {
		return "quota"
	}
	if h := v.G("http"); st == "denied" && h.IsNum() && h.Float() == 401 && tokenOK {
		return "unsupported"
	}
	return st
}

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

	type row struct {
		cap, why, role, checks string
		r                      *j.OMap // nil : sonde sans objet (motif why)
	}
	var rows []row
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
				rows = append(rows, row{pr.Cap, "pas de dossier parent", pr.Role, pr.Checks, nil})
				continue
			}
			url = collect.CRM3 + "/folders/" + folder.Py() + ":getIamPolicy"
		case "ORG_IAM":
			if !org.Truthy() {
				rows = append(rows, row{pr.Cap, "pas d'organisation", pr.Role, pr.Checks, nil})
				continue
			}
			url = collect.CRM3 + "/organizations/" + org.Py() + ":getIamPolicy"
		case "ORG_ASSET":
			if !org.Truthy() {
				rows = append(rows, row{pr.Cap, "pas d'organisation", pr.Role, pr.Checks, nil})
				continue
			}
			url = collect.CA + "/organizations/" + org.Py() + ":searchAllIamPolicies"
		case "ACM":
			if !org.Truthy() {
				rows = append(rows, row{pr.Cap, "pas d'organisation", pr.Role, pr.Checks, nil})
				continue
			}
			url, params = collect.ACM+"/accessPolicies", j.M("parent", "organizations/"+org.Py(), "pageSize", 1)
		case "EFF_FW":
			if !first.Truthy() {
				rows = append(rows, row{pr.Cap, "aucune VM à tester", pr.Role, pr.Checks, nil})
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
		rows = append(rows, row{pr.Cap, "", pr.Role, pr.Checks, r})
	}
	// jeton valable dès qu'un appel aboutit : un 401 isolé est alors un refus de ce type de jeton par l'API
	tokenOK := eqs(j.Of(anc).G("status"), "ok")
	for _, w := range rows {
		if w.r != nil {
			if st := j.Of(w.r).Req("status"); eqs(st, "ok") || eqs(st, "notfound") {
				tokenOK = true
			}
		}
	}
	out := make([]Result, 0, len(rows))
	for _, w := range rows {
		if w.r == nil {
			out = append(out, Result{w.cap, "skip", w.why, w.role, w.checks})
			continue
		}
		out = append(out, Result{w.cap, State(w.r, tokenOK), j.Head(j.Of(w.r).G("error").Or("").Str(), 110),
			w.role, w.checks})
	}
	return out
}
