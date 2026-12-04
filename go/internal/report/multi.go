package report

import (
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"

	"gcpaudit/internal/j"
	"gcpaudit/internal/lateral"
	"gcpaudit/internal/model"
	"gcpaudit/internal/version"
)

// CellCSS : styles des cellules de la matrice contrôles × projets.
const CellCSS = `
td.c{text-align:center;font-weight:700;white-space:nowrap}td.c.critical{background:#7a0019;color:#fff}
td.c.high{background:#c2410c;color:#fff}td.c.medium{background:#f59e0b}td.c.low{background:#bfdbfe}
td.c.PASS{background:#dcfce7;color:#15803d}td.c.NA{color:#94a3b8}td.c.INFO{color:#475569}td.c.NE{background:#f1f5f9;color:#64748b}
`

// Entry : un projet analysé (Report : chemin relatif du rapport détaillé, depuis outdir, séparateur « / »).
type Entry struct {
	Project  string
	Ctx      *model.Ctx
	Results  []*j.OMap
	Coverage []*j.OMap
	Dir      string
	HTML     string
	Report   string
}

// WriteIndex : synthèse multi-projets outdir/index.html + outdir/consolidated.json ; renvoie le chemin de
// index.html (os.path.join) et les arêtes de mouvement latéral.
func WriteIndex(outdir string, entries []Entry) (string, []*j.OMap, error) {
	if err := os.MkdirAll(outdir, 0o777); err != nil {
		return "", nil, err
	}
	ctxs := make([]*model.Ctx, len(entries))
	for i, x := range entries {
		ctxs[i] = x.Ctx
	}
	edges := lateral.Lateral(ctxs)
	if len(entries) == 0 {
		return "", edges, errors.New("WriteIndex : aucune entrée (IndexError: list index out of range)")
	}
	html, rows, top := renderIndex(entries, edges)
	path := pathJoin(outdir, "index.html")
	if err := writeText(path, []byte(html)); err != nil {
		return "", edges, err
	}
	cons := j.M("projects", rows, "lateral_movement", edges, "top_findings", top)
	if err := writeText(pathJoin(outdir, "consolidated.json"), pyJSON(cons, 2)); err != nil {
		return "", edges, err
	}
	return path, edges, nil
}

type cell struct{ st, sv string }

func renderIndex(entries []Entry, edges []*j.OMap) (string, []*j.OMap, []*j.OMap) {
	projects := make([]string, len(entries))
	for i, x := range entries {
		projects[i] = x.Project
	}
	str := func(r *j.OMap, k string) string { return j.Of(r).Req(k).Str() }

	rows := []*j.OMap{}
	var links strings.Builder
	for _, x := range entries {
		s := summarize(x.Results, x.Coverage)
		conf := "—"
		if s.rate != "" {
			conf = s.rate + " %"
		}
		rows = append(rows, j.M("projet", x.Project, "critiques", s.fbs["critical"], "élevées", s.fbs["high"],
			"moyennes", s.fbs["medium"], "faibles", s.fbs["low"], "conformes", s.pass, "non évalués", s.notEvaluated,
			"conformité", conf))
	}
	for _, x := range entries {
		links.WriteString("<li><a href='" + e(x.Report) + "'>" + e(x.Project) + "</a></li>")
	}

	type tk struct {
		so      int
		id, prj string
		row     *j.OMap
	}
	var tops []tk
	for _, x := range entries {
		for _, r := range x.Results {
			rv := j.Of(r)
			if sv := str(r, "severity"); str(r, "status") == "FAIL" && (sv == "critical" || sv == "high") {
				tops = append(tops, tk{sevOrder(sv), str(r, "id"), x.Project, j.M("sévérité", sevLabel(sv),
					"projet", x.Project, "id", rv.Req("id"), "contrôle", rv.Req("title"), "constat", rv.Req("observed"),
					"CVSS 3.1", cvssScoreTxt(cvssOf(rv, "v3.1")), "CVSS 4.0", cvssScoreTxt(cvssOf(rv, "v4.0")))})
			}
		}
	}
	sort.SliceStable(tops, func(a, b int) bool {
		x, y := tops[a], tops[b]
		if x.so != y.so {
			return x.so < y.so
		}
		if x.id != y.id {
			return x.id < y.id
		}
		return x.prj < y.prj
	})
	top := []*j.OMap{}
	for _, t := range tops {
		top = append(top, t.row)
	}

	// matrice contrôles x projets
	status := map[string]map[string]cell{}
	type title struct{ section, title j.V }
	titles := map[string]title{}
	var order []string
	setTitle := func(id string, t title) {
		if _, ok := titles[id]; !ok {
			order = append(order, id)
			status[id] = map[string]cell{}
		}
		titles[id] = t
	}
	for _, x := range entries {
		for _, r := range x.Results {
			rv := j.Of(r)
			id := str(r, "id")
			setTitle(id, title{rv.Req("section"), rv.Req("title")})
			status[id][x.Project] = cell{str(r, "status"), str(r, "severity")}
		}
		for _, cv := range x.Coverage {
			xv := j.Of(cv)
			id := str(cv, "id")
			setTitle(id, title{xv.Req("section"), xv.Req("title")})
			status[id][x.Project] = cell{"NE", str(cv, "severity")}
		}
	}
	type wk struct{ worst, si int }
	worst := map[string]wk{}
	for _, cid := range order {
		w := 9
		for _, c := range status[cid] {
			if c.st == "FAIL" {
				if so := sevOrder(c.sv); so < w {
					w = so
				}
			}
		}
		worst[cid] = wk{w, sectionIndex(titles[cid].section.Str())}
	}
	cids := append([]string(nil), order...)
	sort.SliceStable(cids, func(a, b int) bool {
		x, y := worst[cids[a]], worst[cids[b]]
		if x.worst != y.worst {
			return x.worst < y.worst
		}
		if x.si != y.si {
			return x.si < y.si
		}
		return cids[a] < cids[b]
	})
	var head strings.Builder
	for _, p := range projects {
		head.WriteString("<th>" + e(p) + "</th>")
	}
	var body strings.Builder
	for _, cid := range cids {
		var cells strings.Builder
		for _, p := range projects {
			c := status[cid][p]
			switch {
			case c.st == "FAIL":
				cells.WriteString("<td class='c " + c.sv + "'>" + e(sevLabel(c.sv)) + "</td>")
			case c.st == "PASS":
				cells.WriteString("<td class='c PASS'>✓</td>")
			case c.st == "NE":
				cells.WriteString("<td class='c NE' title='non évalué'>?</td>")
			case c.st != "":
				cells.WriteString("<td class='c " + c.st + "'>" + iif(c.st == "NA", "N/A", "obs.") + "</td>")
			default:
				cells.WriteString("<td></td>")
			}
		}
		body.WriteString("<tr><td class='id'>" + e(cid) + "</td><td>" + e(titles[cid].title) + "</td>" + cells.String() + "</tr>")
	}
	matrix := "<div class='tw' style='max-height:900px'><table><thead><tr><th>id</th><th>contrôle</th>" + head.String() +
		"</tr></thead><tbody>" + body.String() + "</tbody></table></div>"

	orgs := j.Set{}
	for _, x := range entries {
		o := x.Ctx.OrgDomain()
		if o == "" {
			o = x.Ctx.SafeOrgID()
		}
		orgs.Add(o)
	}
	delete(orgs, "")
	org := strings.Join(orgs.Sorted(), ", ")
	if org == "" {
		org = "—"
	}
	edgesHTML := "<p>Aucun compte de service d'un projet audité n'a de droits dans un autre projet audité.</p>"
	if len(edges) > 0 {
		edgesHTML = table(edges, MaxRows)
	}
	topHTML := "<p>Aucun.</p>"
	if len(top) > 0 {
		topHTML = table(top, 2000)
	}
	html := fmt.Sprintf(`<!DOCTYPE html><html lang="fr"><head><meta charset="utf-8"><title>Audit GCP — synthèse multi-projets</title>
<style>%s%s</style></head><body>
<header><h1>Audit de configuration Google Cloud — synthèse de %d projet(s)</h1>
<div class="m">Organisation : %s · identité %s ·
gcpaudit %s</div></header><main>
<h2>Synthèse par projet</h2>%s<p>Rapports détaillés :</p><ul>%s</ul>
<h2>Mouvements latéraux entre projets</h2>
<p class="syn">Comptes de service d'un projet disposant de droits dans un autre projet audité. Risque élevé : droits
d'administration ou d'élévation dans la cible ET SA exposé dans son projet d'origine (VM publique, service public,
clé JSON, déclencheur de build, impersonation). Les liaisons héritées de l'organisation/dossiers ne sont pas comptées ici.</p>
%s
<h2>Constats critiques et élevés, tous projets</h2>%s
<h2>Matrice contrôles × projets</h2>
<p class="muted">✓ conforme · N/A non applicable · obs. observation · ? non évalué (donnée non collectée). Tri : pire
sévérité constatée.</p>%s
</main></body></html>`, CSS, CellCSS, len(entries), e(org), e(entries[0].Ctx.MetaV.GD("identity", "?")),
		e(version.Version), table(rows, MaxRows), links.String(), edgesHTML, topHTML, matrix)
	return html, rows, top
}
