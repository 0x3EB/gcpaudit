package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"gcpaudit/internal/cvss"
	"gcpaudit/internal/j"
	"gcpaudit/internal/lateral"
	"gcpaudit/internal/model"
	"gcpaudit/internal/report"
	"gcpaudit/internal/vln"
	"gcpaudit/internal/wordreport"
)

// decodeText : texte d'une fiche de mission : UTF-8 (avec ou sans BOM, comme l'enregistre le Bloc-notes) ou UTF-16
// avec BOM (redirection « > » et Out-File de PowerShell 5.1) ; tout autre encodage est refusé avec un message clair.
func decodeText(data []byte, path string) (string, error) {
	switch {
	case bytes.HasPrefix(data, []byte{0xef, 0xbb, 0xbf}):
		data = data[3:]
	case bytes.HasPrefix(data, []byte{0xff, 0xfe}), bytes.HasPrefix(data, []byte{0xfe, 0xff}):
		s, ok := decodeUTF16(data)
		if !ok {
			return "", fmt.Errorf("%s : UTF-16 invalide (enregistrer le fichier en UTF-8)", path)
		}
		return s, nil
	}
	if !utf8.Valid(data) {
		return "", fmt.Errorf("%s : encodage non UTF-8 (enregistrer le fichier en UTF-8)", path)
	}
	return string(data), nil
}

// decodeUTF16 : bytes.decode("utf-16") Python : BOM (ordre des octets) retiré ; longueur impaire ou substitut
// isolé : erreur.
func decodeUTF16(data []byte) (string, bool) {
	be := data[0] == 0xfe
	data = data[2:]
	if len(data)%2 != 0 {
		return "", false
	}
	u := make([]uint16, len(data)/2)
	for i := range u {
		if be {
			u[i] = uint16(data[2*i])<<8 | uint16(data[2*i+1])
		} else {
			u[i] = uint16(data[2*i+1])<<8 | uint16(data[2*i])
		}
	}
	var b strings.Builder
	for i := 0; i < len(u); i++ {
		c := rune(u[i])
		switch {
		case c >= 0xdc00 && c <= 0xdfff:
			return "", false
		case c >= 0xd800 && c <= 0xdbff:
			if i+1 >= len(u) || u[i+1] < 0xdc00 || u[i+1] > 0xdfff {
				return "", false
			}
			c = utf16.DecodeRune(c, rune(u[i+1]))
			i++
		}
		b.WriteRune(c)
	}
	return b.String(), true
}

var isoDateRe = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}$`)

// isoDate : AAAA-MM-JJ, éventuellement suivi d'une heure (« T » ou espace).
func isoDate(v j.V) bool {
	s, ok := v.X.(string)
	if !ok || !isoDateRe.MatchString(j.Head(s, 10)) {
		return false
	}
	if len(s) > 10 && s[10] != 'T' && s[10] != ' ' { // 10 premiers caractères ASCII : octet 10 = 11e caractère
		return false
	}
	y, _ := strconv.Atoi(s[0:4])
	m, _ := strconv.Atoi(s[5:7])
	d, _ := strconv.Atoi(s[8:10])
	if y < 1 || m < 1 || m > 12 || d < 1 {
		return false
	}
	return d <= [...]int{31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31}[m-1] ||
		(m == 2 && d == 29 && y%4 == 0 && (y%100 != 0 || y%400 == 0))
}

// pyDumps : json.dumps(v, ensure_ascii=False) Python (séparateurs « , » et « : », sur une ligne).
func pyDumps(x any) string {
	v := j.Of(x)
	switch {
	case v.IsList():
		var parts []string
		for _, e := range v.L() {
			parts = append(parts, pyDumps(e.X))
		}
		return "[" + strings.Join(parts, ", ") + "]"
	case v.IsMap():
		var parts []string
		for _, kv := range v.Items() {
			parts = append(parts, pyDumps(kv.K)+": "+pyDumps(kv.V.X))
		}
		return "{" + strings.Join(parts, ", ") + "}"
	}
	return string(report.PyJSON(v.X, 0))
}

// jsonInt : entier JSON au sens de Python (int, pas float ni bool) et sa valeur (ok=false hors des entiers machine).
func jsonInt(v j.V) (int, bool) {
	n, ok := v.X.(json.Number)
	if !ok || strings.ContainsAny(string(n), ".eE") {
		return 0, false
	}
	i, err := strconv.Atoi(string(n))
	return i, err == nil
}

// checkMission : valeurs de la fiche de mission qui produiraient un document invalide ou une erreur au milieu du
// rapport.
func checkMission(m j.V, path string) error {
	bad := func(msg string) error { return fmt.Errorf("%s : %s", path, msg) }
	for _, k := range []string{"report_date", "start", "end"} {
		v := m.G(k)
		if !v.Nil() && !(v.IsStr() && v.Str() == "") && !isoDate(v) {
			return bad(fmt.Sprintf("« %s » : date attendue au format AAAA-MM-JJ (valeur : %s)", k, pyDumps(v.X)))
		}
	}
	for _, k := range []string{"authors", "versions", "distribution"} {
		v := m.G(k)
		if v.Nil() {
			continue
		}
		ok := v.IsList()
		for _, x := range v.L() {
			ok = ok && x.IsMap()
		}
		if !ok {
			return bad(fmt.Sprintf("« %s » : liste d'objets attendue", k))
		}
	}
	for _, k := range []string{"environments", "security_requirements", "trusted_identities", "identity_profiles",
		"themes", "cover", "cover_images"} {
		if v := m.G(k); !v.Nil() && !v.IsMap() {
			return bad(fmt.Sprintf("« %s » : objet attendu", k))
		}
	}
	for _, kv := range m.G("security_requirements").Items() {
		if _, err := cvss.MissionRequirements(j.Of(j.M("security_requirements", j.M(kv.K, kv.V))), kv.K); err != nil {
			return bad(fmt.Sprintf("« security_requirements » / %s : %s", kv.K, err))
		}
		if !j.Truthy(kv.V) {
			return bad(fmt.Sprintf("« security_requirements » / %s : exigences attendues (ex. CR:H/IR:M/AR:L)", kv.K))
		}
	}
	if ti := m.G("trusted_identities"); !ti.Nil() {
		if errs := cvss.CheckTrusted(ti); len(errs) > 0 {
			return bad(strings.Join(errs, " ; "))
		}
	}
	if ip := m.G("identity_profiles"); !ip.Nil() {
		if errs := model.CheckProfiles(ip); len(errs) > 0 {
			return bad(strings.Join(errs, " ; "))
		}
	}
	if ov := m.G("cvss_overrides"); !ov.Nil() {
		if errs := cvss.CheckOverrides(ov); len(errs) > 0 {
			return bad(strings.Join(errs, " ; "))
		}
	}
	if lay := m.G("deck_layouts"); !lay.Nil() {
		if !lay.IsMap() {
			return bad("« deck_layouts » : objet attendu")
		}
		for _, kv := range lay.Items() {
			if !j.Contains(wordreport.DeckRoles, kv.K) {
				return bad(fmt.Sprintf("« deck_layouts » / %s : rôle attendu parmi %s", kv.K, strings.Join(wordreport.DeckRoles, ", ")))
			}
			if _, ok := kv.V.X.(string); !ok {
				return bad(fmt.Sprintf("« deck_layouts » / %s : nom de disposition attendu", kv.K))
			}
		}
	}
	oneOf := func(v j.V, vals ...string) bool {
		s, ok := v.X.(string)
		return v.Nil() || (ok && j.Contains(vals, s))
	}
	for _, kv := range m.G("themes").Items() {
		tid, o := kv.K, kv.V
		if !o.IsMap() {
			return bad(fmt.Sprintf("« themes » / %s : objet attendu", tid))
		}
		if !oneOf(o.G("decision"), "", "vln", "info", "exclude") {
			return bad(fmt.Sprintf("« themes » / %s / decision : vln, info ou exclude attendu", tid))
		}
		if eff := o.G("effort"); !eff.Nil() {
			ok := eff.IsList() && eff.Len() == 3
			for _, x := range eff.L() {
				n, isInt := jsonInt(x)
				ok = ok && isInt && n >= 1 && n <= 3
			}
			if !ok {
				return bad(fmt.Sprintf("« themes » / %s / effort : trois entiers de 1 à 3 attendus (complexité, charge, coût)", tid))
			}
		}
		if !oneOf(o.G("priority"), "", "+", "++", "+++") {
			return bad(fmt.Sprintf("« themes » / %s / priority : +, ++ ou +++ attendu", tid))
		}
	}
	return nil
}

// joinRel : os.path.join(base, p) pour un chemin p non absolu (os.path.isabs faux). Sous Windows (ntpath.join) :
// un chemin enraciné sans lecteur (\dossier\logo.png) part de la racine du lecteur de base, un chemin relatif à un
// autre lecteur (D:logo.png) est conservé tel quel.
func joinRel(base, p string) string {
	if !windows {
		return pyJoin(base, p)
	}
	vb, vp := filepath.VolumeName(base), filepath.VolumeName(p)
	rest := p[len(vp):]
	switch {
	case vp != "" && !strings.EqualFold(vp, vb):
		return p
	case vp == "" && rest != "" && os.IsPathSeparator(rest[0]):
		return vb + rest
	case vp != "":
		bp := base[len(vb):]
		if bp != "" && !os.IsPathSeparator(bp[len(bp)-1]) {
			bp += `\`
		}
		return vp + bp + rest
	}
	return pyJoin(base, p)
}

// loadMission : fiche de mission JSON (objet) ; vide sans chemin. Encodage et valeurs vérifiés ; images de la page
// de garde : chemin relatif à la fiche de mission (sinon au répertoire courant).
func loadMission(path string) (j.V, error) {
	if path == "" {
		return j.Of(j.NewMap()), nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return j.V{}, errors.New(pyOSError(err))
	}
	text, err := decodeText(b, path)
	if err != nil {
		return j.V{}, err
	}
	v, err := j.DecodeBytes([]byte(text))
	if err != nil {
		return j.V{}, fmt.Errorf("%s : JSON illisible (%v)", path, err)
	}
	m := j.Of(v)
	if !m.IsMap() {
		return j.V{}, fmt.Errorf("%s : objet JSON attendu", path)
	}
	if err := checkMission(m, path); err != nil {
		return j.V{}, err
	}
	base := filepath.Dir(abs(path))
	if imgs := m.G("cover_images").Map(); imgs != nil {
		for _, kv := range imgs.Items() {
			nw, ok := kv.V.X.(string)
			if !ok || nw == "" || nw == kv.K || nw == "garder" || nw == "keep" || filepath.IsAbs(nw) {
				continue
			}
			if cand := joinRel(base, nw); exists(cand) {
				imgs.Set(kv.K, cand)
			}
		}
	}
	return m, nil
}

func errText(err error) string { return pyOSError(err) }

// complete : collecte menée à son terme (ni interrompue, ni à session expirée).
func complete(raw j.V) bool {
	m := raw.G("meta")
	return !(m.G("interrupted").Truthy() || m.G("auth_failed").Truthy())
}

func collectedAt(raw j.V) string {
	if x := raw.G("meta").G("collected_at"); x.Truthy() {
		return x.Py()
	}
	return ""
}

// rankGE : _rank(a) >= _rank(b) Python : (collecte complète, date de collecte).
func rankGE(a, b j.V) bool {
	if ca, cb := complete(a), complete(b); ca != cb {
		return ca
	}
	return collectedAt(a) >= collectedAt(b)
}

// safeLateral : mouvements latéraux ; sur une donnée malformée (exception Python), aucune arête et le message
// « Type: détail ».
func safeLateral(ctxs []*model.Ctx) (edges []*j.OMap, msg string) {
	defer func() {
		if r := recover(); r != nil {
			edges, msg = nil, excText(r)
		}
	}()
	return lateral.Lateral(ctxs), ""
}

// excText : f"{type(e).__name__}: {e}" d'une panique (les paniques « à la Python » portent déjà le type).
func excText(r any) string {
	switch x := r.(type) {
	case model.Missing:
		return "Missing: " + x.Key
	case error:
		return x.Error()
	}
	return fmt.Sprint(r)
}

// writeInitMission : report --init-mission : fiche de mission à compléter ; avec des collectes, fonctions des
// comptes de service à confirmer (identity_profiles).
func writeInitMission(a *Args, out *Out, props *j.OMap) bool {
	im := a.Str("init_mission")
	m, err := wordreport.InitMission(im, a.Str("template"), props)
	if err != nil {
		out.Err("[!] " + errText(err))
		return false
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
	if ip := j.Of(m).G("identity_profiles"); ip.Truthy() {
		out.Info(fmt.Sprintf("    « identity_profiles » : %d compte(s) de service dont la fonction déduite est à "+
			"confirmer : compléter « why » (et corriger « profile » si besoin), supprimer les autres ; une "+
			"déclaration sans « why » est ignorée.", ip.Len()))
	}
	return true
}

// cmdReport : rapport Word prérempli à partir de collectes existantes (gcpaudit report).
func cmdReport(a *Args, out *Out) int {
	tpl := a.Str("template")
	im := a.Str("init_mission")
	if im != "" {
		if exists(im) {
			out.Err("[!] " + im + " existe déjà (jamais écrasé)")
			return 2
		}
		if len(a.Pos) == 0 {
			if writeInitMission(a, out, nil) {
				return 0
			}
			return 2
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
		// collecte complète d'abord (une collecte interrompue ou à session expirée ne remplace pas une complète),
		// puis la plus récente
		prev, ok := latest[p]
		if ok && rankGE(prev.raw, raw) {
			why := "une collecte plus récente est fournie)"
			if complete(prev.raw) && !complete(raw) {
				why = "une collecte complète est fournie)"
			}
			out.Warn(fmt.Sprintf("[!] %s : collecte %s ignorée (%s", p, path, why))
			continue
		}
		if ok {
			by := "la plus récente"
			if complete(raw) && !complete(prev.raw) {
				by = "la collecte complète"
			}
			out.Warn(fmt.Sprintf("[!] %s : collecte %s remplacée par %s (%s)", p, prev.path, by, path))
		} else {
			order = append(order, p)
		}
		latest[p] = loaded{raw, path}
	}
	domains := append(append([]string{}, a.List("domain")...), mission.G("domains").Strs()...)
	var entries []vln.Entry
	var ctxs []*model.Ctx
	for _, p := range order {
		c, res, cov := model.RunWith(latest[p].raw, false, domains, mission.G("identity_profiles"),
			mission.G("environments"), nil)
		entries = append(entries, vln.Entry{Ctx: c, Results: res, Coverage: cov})
		ctxs = append(ctxs, c)
	}
	if im != "" && !writeInitMission(a, out, model.Proposals(ctxs)) {
		return 2
	}
	edges, lerr := safeLateral(ctxs)
	if lerr != "" { // donnée malformée : rapport sans les liens inter-projets plutôt qu'un arrêt
		out.Warn("[!] mouvements latéraux non calculés : " + lerr)
	}
	path := a.Str("out")
	if path == "" {
		path = "rapport-audit-gcp.docx"
		base := path[:len(path)-5]
		for i := 2; exists(path); i++ {
			path = fmt.Sprintf("%s-%d.docx", base, i)
		}
	}
	rep, err := wordreport.New(entries, edges, mission, tpl, wordreport.Options{Threshold: a.Float("threshold"),
		MaxVLN: a.Int("max_vln"), MaxRows: a.Int("max_rows"), Lang: a.Str("lang"), CVSS: a.Str("cvss"),
		Annex: wordreport.AnnexPrefixOf(path)})
	if err == nil {
		err = rep.Write(path)
	}
	if err == nil && a.Str("csv") != "" {
		err = rep.WriteCSV(a.Str("csv"))
	}
	if err == nil && a.Str("xlsx") != "" {
		err = rep.WriteXLSX(a.Str("xlsx"))
	}
	if err == nil && a.Str("pptx") != "" {
		var deck *wordreport.Deck
		if deck, err = wordreport.NewDeck(rep, a.Str("pptx_template")); err == nil {
			err = deck.Write(a.Str("pptx"))
		}
	}
	// liste complète des tableaux de preuves tronqués : un classeur par vulnérabilité, à côté du rapport
	var annexes []wordreport.Annex
	if err == nil {
		annexes, err = rep.WriteAnnexes(filepath.Dir(path))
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
	if p := a.Str("csv"); p != "" {
		out.Ok("[+] Export CSV (" + vln.CVSSLabel(a.Str("cvss")) + ") : " + abs(p))
	}
	if p := a.Str("xlsx"); p != "" {
		out.Ok("[+] Export Excel (" + vln.CVSSLabel(a.Str("cvss")) + ") : " + abs(p))
	}
	if p := a.Str("pptx"); p != "" {
		out.Ok("[+] Support de restitution intermédiaire (PowerPoint) : " + abs(p))
	}
	for _, x := range annexes {
		out.Ok("[+] Classeur annexe " + x.VLN.Ref + " (preuve complète) : " + abs(x.Path))
	}
	if stale := rep.StaleAnnexes(filepath.Dir(path), annexes); len(stale) > 0 {
		out.Warn("[!] classeur(s) annexe(s) d'un rapport précédent du même nom, non cité(s) par ce rapport : " +
			strings.Join(stale, ", ") + " (à ne pas remettre avec le rapport)")
	}
	return 0
}
