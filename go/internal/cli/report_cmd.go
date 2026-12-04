package cli

import (
	"errors"
	"fmt"
	"os"

	"gcpaudit/internal/j"
	"gcpaudit/internal/lateral"
	"gcpaudit/internal/model"
	"gcpaudit/internal/vln"
	"gcpaudit/internal/wordreport"
)

// loadMission : fiche de mission JSON (objet) ; vide sans chemin.
func loadMission(path string) (j.V, error) {
	if path == "" {
		return j.Of(j.NewMap()), nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return j.V{}, errors.New(pyOSError(err))
	}
	v, err := j.DecodeBytes(b)
	if err != nil {
		return j.V{}, fmt.Errorf("%s : JSON illisible (%v)", path, err)
	}
	m := j.Of(v)
	if !m.IsMap() {
		return j.V{}, fmt.Errorf("%s : objet JSON attendu", path)
	}
	return m, nil
}

func errText(err error) string { return pyOSError(err) }

// cmdReport : rapport Word prérempli à partir de collectes existantes (gcpaudit report).
func cmdReport(a *Args, out *Out) int {
	tpl := a.Str("template")
	if im := a.Str("init_mission"); im != "" {
		if exists(im) {
			out.Err("[!] " + im + " existe déjà (jamais écrasé)")
			return 2
		}
		m, err := wordreport.InitMission(im, tpl)
		if err != nil {
			out.Err("[!] " + errText(err))
			return 2
		}
		out.Ok("[+] Fiche de mission : " + abs(im))
		out.Info("    À compléter : client, scope (nom du périmètre), auditor_company, authors, distribution, dates...")
		if c := j.Of(m).G("cover"); c.Truthy() {
			out.Info(fmt.Sprintf("    « cover » : %d texte(s) de la page de garde et des pieds de page du modèle ; "+
				"remplacer chaque valeur par le texte voulu.", c.Len()))
		}
		if j.Of(m).G("cover_images").Truthy() {
			out.Info(`    « cover_images » : chemin d'une nouvelle image (logo client), ou "" pour retirer l'image.`)
		}
		if len(a.Pos) == 0 {
			return 0
		}
	}
	mission, err := loadMission(a.Str("mission"))
	if err != nil {
		out.Err("[!] " + err.Error())
		return 2
	}
	inputs, err := expandInputs(a.Pos)
	if err != nil {
		out.Err("[!] " + err.Error())
		return 2
	}
	type loaded struct {
		raw  j.V
		path string
	}
	var order []string
	latest := map[string]loaded{}
	for _, in := range inputs {
		raw, path, err := loadRaw(in)
		if err != nil {
			out.Err("[!] " + err.Error())
			return 2
		}
		p := path
		if x := raw.G("meta").G("project"); x.Truthy() {
			p = x.Py()
		}
		prev, ok := latest[p]
		col := func(r j.V) string {
			if x := r.G("meta").G("collected_at"); x.Truthy() {
				return x.Py()
			}
			return ""
		}
		if ok && col(prev.raw) >= col(raw) {
			out.Warn(fmt.Sprintf("[!] %s : collecte %s ignorée (une collecte plus récente est fournie)", p, path))
			continue
		}
		if ok {
			out.Warn(fmt.Sprintf("[!] %s : collecte %s remplacée par la plus récente (%s)", p, prev.path, path))
		} else {
			order = append(order, p)
		}
		latest[p] = loaded{raw, path}
	}
	domains := append(append([]string{}, a.List("domain")...), mission.G("domains").Strs()...)
	var entries []vln.Entry
	var ctxs []*model.Ctx
	for _, p := range order {
		c, res, cov := model.Run(latest[p].raw, false, domains, nil)
		entries = append(entries, vln.Entry{Ctx: c, Results: res, Coverage: cov})
		ctxs = append(ctxs, c)
	}
	edges := lateral.Lateral(ctxs)
	rep, err := wordreport.New(entries, edges, mission, tpl, wordreport.Options{Threshold: a.Float("threshold"),
		MaxVLN: a.Int("max_vln"), MaxRows: a.Int("max_rows"), Lang: a.Str("lang")})
	path := a.Str("out")
	if err == nil {
		if path == "" {
			path = "rapport-audit-gcp.docx"
			base := path[:len(path)-5]
			for i := 2; exists(path); i++ {
				path = fmt.Sprintf("%s-%d.docx", base, i)
			}
		}
		err = rep.Write(path)
	}
	if err != nil {
		out.Err("[!] " + errText(err))
		return 2
	}
	kept := rep.Retained()
	out.Info("")
	out.Info(out.C("1", fmt.Sprintf("=== Rapport Word : %d projet(s), %d vulnérabilité(s) retenue(s), %d informative(s) ; "+
		"niveau global : %s", len(entries), kept, len(rep.VLNs)-kept, rep.Level)))
	if a.Bool("explain") {
		for _, line := range rep.Explain() {
			out.Info("    " + line)
		}
	} else {
		for _, v := range rep.VLNs {
			tag := "info"
			if v.Decision == "vln" || v.Capped {
				tag = rep.Tag(v)
			}
			out.Info(fmt.Sprintf("    %s [%s] %s (score %.1f)", v.Ref, tag, v.Title, v.Score))
		}
	}
	for _, w := range rep.Warnings() {
		out.Warn("[!] " + w)
	}
	out.Info("    Sommaire et numéros de page : mis à jour par Word à l'ouverture (accepter la mise à jour des champs).")
	out.Ok("[+] Rapport Word : " + abs(path))
	return 0
}
