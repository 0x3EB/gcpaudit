// Package cli : interface en ligne de commande et mode guidé (portage de gcpaudit/cli.py).
package cli

import (
	"errors"
	"fmt"
	"math"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"gcpaudit/internal/auth"
	"gcpaudit/internal/collect"
	"gcpaudit/internal/console"
	"gcpaudit/internal/demo"
	"gcpaudit/internal/httpc"
	"gcpaudit/internal/j"
	"gcpaudit/internal/model"
	"gcpaudit/internal/netx"
	"gcpaudit/internal/preflight"
	"gcpaudit/internal/prowler"
	"gcpaudit/internal/report"
	"gcpaudit/internal/version"

	_ "gcpaudit/internal/checks/compute"
	_ "gcpaudit/internal/checks/data"
	_ "gcpaudit/internal/checks/extra"
	_ "gcpaudit/internal/checks/iam"
	_ "gcpaudit/internal/checks/morea"
	_ "gcpaudit/internal/checks/moreb"
	_ "gcpaudit/internal/checks/platform"
)

var subcommands = []string{"audit", "projects", "preflight", "analyze", "consolidate", "report", "list-checks", "demo"}

var sevColor = map[string]string{"critical": "41;97;1", "high": "31;1", "medium": "33;1", "low": "34;1", "info": "37"}

// ask : _ask du mode guidé : EOF ou Ctrl+C -> interruption (KeyboardInterrupt).
func ask(prompt, def string) string {
	v, err := console.Input(prompt)
	if err != nil {
		panic(errInterrupted)
	}
	if v = pyStrip(v); v == "" {
		return def
	}
	return v
}

// yes : _yes : réponse autre que n / non / no ; EOF ou Ctrl+C -> non.
func yes(prompt string) bool {
	v, err := console.Input(prompt)
	if err != nil {
		return false
	}
	switch strings.ToLower(pyStrip(v)) {
	case "n", "non", "no":
		return false
	}
	return true
}

// stdinTTY : sys.stdin.isatty() (remplaçable dans les tests).
var stdinTTY = func() bool { return console.IsTerminal(os.Stdin) }

// redactURL : URL de proxy sans identifiants (http://***@hôte:port).
func redactURL(u string) string {
	if !strings.Contains(u, "@") {
		return u
	}
	scheme, rest, ok := strings.Cut(u, "://")
	if !ok {
		scheme, rest = "", u
	}
	host := rest[strings.LastIndex(rest, "@")+1:]
	if scheme != "" {
		return scheme + "://***@" + host
	}
	return "***@" + host
}

// ------------------------------------------------------------------ connexion

type conn struct {
	api   *httpc.Client
	hc    *http.Client
	ident string
	desc  string
}

func connect(a *Args, out *Out) (*conn, error) {
	if a.conn != nil {
		return a.conn, nil
	}
	return dial(a, out, nil)
}

// dial : connexion (connect Python) ; prev != nil : reconnexion (nouvelle authentification, même client HTTP,
// source de jetons remplacée par httpc.ResetAuth).
func dial(a *Args, out *Out, prev *conn) (*conn, error) {
	ua := a.Str("user_agent")
	if ua == "" {
		ua = "gcpaudit/" + version.Version
	}
	auth.UserAgent = ua
	no := netx.Options{Proxy: a.Str("proxy"), Insecure: a.Bool("insecure"), CAFile: a.Str("ca_file"),
		Timeout: time.Duration(a.Int("timeout")) * time.Second, UserAgent: ua, Warn: netWarn(out)}
	psrc := redactURL(netx.Describe(no))
	var hc *http.Client
	if prev != nil {
		hc = prev.hc
	} else {
		var err error
		if hc, err = netx.New(no); err != nil {
			return nil, &auth.Error{Msg: err.Error()}
		}
	}
	mode := a.Str("auth")
	if mode == "" && a.Str("workforce") != "" {
		mode = "workforce"
	}
	if mode == "" {
		mode = defaultAuth()
	}
	res, err := auth.Build(auth.Options{Mode: mode, KeyFile: a.Str("key_file"), Impersonate: a.Str("impersonate"),
		Token: a.Str("token"), QuotaProject: a.Str("quota_project"), OAuthClient: a.Str("oauth_client"),
		Workforce: a.Str("workforce"), ReadonlyScope: a.Bool("readonly_scope"), HTTP: hc, Log: out.Info,
		OpenBrowser: console.Open})
	if err != nil {
		return nil, err
	}
	var api *httpc.Client
	if prev != nil {
		api = prev.api
		api.ResetAuth(res.Tokens)
	} else {
		api = httpc.New(hc, res.Tokens)
		api.UserAgent = ua
		api.Delay = time.Duration(a.Float("delay") * float64(time.Second))
		api.Jitter = time.Duration(a.Float("jitter") * float64(time.Second))
	}
	api.QuotaProject = res.QuotaProject
	ident := auth.Whoami(hc, res)
	out.Info("[*] Authentification : " + res.Desc)
	if mode == "workforce" && a.Str("quota_project") == "" {
		out.Warn("[!] Identité fédérée sans --quota-project : certaines API (Recommender, Security Command Center...) " +
			"exigent un projet de quota où tu as serviceusage.services.use ; le préflight les signalera.")
	}
	out.Info("[*] Identité         : " + out.C("1", ident))
	if psrc != "" {
		out.Info("[*] Proxy            : " + psrc)
	}
	if mode == "workforce" {
		exp := ""
		if e, ok := any(res.Tokens).(interface{ Expiry() time.Time }); ok {
			if t := e.Expiry(); !t.IsZero() {
				// creds.expiry Python : expiration du jeton moins 60 s, en UTC
				exp = "jeton valable jusqu'à " + t.Add(-60*time.Second).UTC().Format("15:04") + " UTC ; "
			}
		}
		out.Info("[*] Session fédérée  : " + exp + "la durée de session du pool (1 h par défaut) borne l'audit : " +
			"au-delà, la collecte s'arrête proprement et indique les projets à relancer.")
	}
	c := &conn{api: api, hc: hc, ident: ident, desc: res.Desc}
	a.conn = c
	return c, nil
}

// netWarn : avertissements non bloquants de netx (variable d'AC inutilisable...), affichés « [!] message » ;
// netx les fournit sans préfixe (un préfixe déjà présent n'est pas doublé).
func netWarn(out *Out) func(string) {
	return func(m string) {
		if !strings.HasPrefix(m, "[!]") {
			m = "[!] " + m
		}
		out.Warn(m)
	}
}

func defaultAuth() string {
	gce := false
	if b, err := os.ReadFile("/sys/class/dmi/id/product_name"); err == nil {
		gce = strings.Contains(string(b), "Google")
	}
	if auth.ADCFile() != "" || gce || os.Getenv("CLOUD_SHELL") != "" || !stdinTTY() {
		return "adc"
	}
	return "browser"
}

// ------------------------------------------------------------------ choix des projets

// selSplit : re.split(r"[,\s]+", s) (\s Unicode).
func selSplit(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || isPySpace(r) })
}

// ParseSelection : numéros, plages (1-3) et listes (1,4) parmi n ; nil si invalide. Les bornes d'une plage sont
// vérifiées avant de la construire (pas de plage géante).
func ParseSelection(s string, n int) []int {
	sel := map[int64]bool{}
	for _, part := range selSplit(pyStrip(s)) {
		if x, y, ok := strings.Cut(part, "-"); ok {
			a, okA := pyDecimal(x)
			b, okB := pyDecimal(y)
			if !okA || !okB {
				return nil
			}
			if a > b {
				a, b = b, a
			}
			if a < 1 || b > int64(n) {
				return nil
			}
			for i := a; i <= b; i++ {
				sel[i] = true
			}
		} else if v, ok := pyDecimal(part); ok {
			sel[v] = true
		} else {
			return nil
		}
	}
	if len(sel) == 0 {
		return nil
	}
	out := make([]int, 0, len(sel))
	for i := range sel {
		if i < 1 || i > int64(n) {
			return nil
		}
		out = append(out, int(i))
	}
	sort.Ints(out)
	return out
}

type project struct{ ID, Name, Number, Parent string }

func visibleProjects(api httpc.API) (string, string, []project) {
	r := j.Of(collect.ListProjects(api))
	if r.G("status").Str() != "ok" {
		return r.G("status").Str(), r.G("error").Str(), nil
	}
	var out []project
	for _, p := range r.G("data").L() {
		out = append(out, project{p.G("id").Str(), p.G("name").Str(), p.G("number").Str(), p.G("parent").Str()})
	}
	return "ok", "", out
}

func chooseProjects(api httpc.API, out *Out) []string {
	st, e, projs := visibleProjects(api)
	if st != "ok" {
		out.Err(fmt.Sprintf("[!] Impossible de lister les projets (%s : %s)", st, e))
		return askProjectIDs(out)
	}
	sort.SliceStable(projs, func(a, b int) bool { return projs[a].ID < projs[b].ID })
	if len(projs) == 0 {
		out.Err("[!] Aucun projet visible pour cette identité (accès limité au projet ?).")
		return askProjectIDs(out)
	}
	shown := projs
	for {
		out.Info("")
		w := 0
		for _, p := range shown {
			if n := j.RuneLen(p.ID); n > w {
				w = n
			}
		}
		for i, p := range shown {
			out.Info(fmt.Sprintf("  %3d  %-*s  %-40s  %s", i+1, w, p.ID, j.Head(p.Name, 40), p.Parent))
		}
		out.Info("")
		s, err := console.Input("Projet(s) — n°, plage (1-3), liste (1,4), « tout » = projets affichés, texte = filtrer, " +
			"vide = réafficher, q = quitter : ")
		if err != nil {
			return nil
		}
		s = pyStrip(s)
		low := strings.ToLower(s)
		switch {
		case low == "q" || low == "quit" || low == "exit":
			return nil
		case s == "":
			shown = projs
			continue
		case low == "tout" || low == "tous" || low == "all" || low == "a" || low == "*":
			var ids []string
			for _, p := range shown {
				ids = append(ids, p.ID)
			}
			return ids
		}
		if sel := ParseSelection(s, len(shown)); sel != nil {
			var ids []string
			for _, i := range sel {
				ids = append(ids, shown[i-1].ID)
			}
			return ids
		}
		var f []project
		for _, p := range projs {
			if strings.Contains(strings.ToLower(p.ID+" "+p.Name), low) {
				f = append(f, p)
			}
		}
		if len(f) == 0 {
			out.Warn(fmt.Sprintf("  aucun projet ne correspond à « %s »", s))
		} else {
			shown = f
		}
	}
}

// askProjectIDs : saisie directe d'ID (ou de numéros) de projet (liste refusée ou vide), utile en mode guidé.
func askProjectIDs(out *Out) []string {
	if !stdinTTY() {
		out.Info("    Indiquer directement le projet avec --project <ID>.")
		return nil
	}
	for {
		s, err := console.Input("ID du ou des projets (virgules ; Entrée = abandon) : ")
		if err != nil {
			return nil
		}
		if s = pyStrip(s); s == "" {
			return nil
		}
		ids := collect.SplitProjects(s)
		var bad []string
		for _, x := range ids {
			if !collect.ProjectRefOK(x) {
				bad = append(bad, x)
			}
		}
		if len(bad) == 0 {
			return ids
		}
		out.Warn("  ID invalide : " + strings.Join(bad, ", "))
	}
}

func badProjects(out *Out, bad []string) {
	out.Err("[!] ID de projet invalide : " + strings.Join(bad, ", "))
	out.Err("    Attendu : ID (ex. mon-projet-123) ou numéro de projet, séparés par des virgules ; " +
		"projets visibles : gcpaudit projects")
}

// resolveProjects : numéros de projet remplacés par l'ID (Resource Manager v3 accepte projects/<numéro>),
// doublons retirés. false si un numéro n'est pas résolu (projet inexistant ou non visible) : rien n'est collecté.
func resolveProjects(api httpc.API, refs []string, out *Out) ([]string, bool) {
	ids, ok := []string{}, true
	for _, x := range refs {
		pid := x
		if collect.ProjectNumber.MatchString(x) {
			r := j.Of(api.Get(collect.CRM3+"/projects/"+x, nil))
			st := r.G("status").Str()
			pid = ""
			if v := r.G("data").G("projectId"); st == "ok" && v.IsStr() {
				pid = v.Str()
			}
			if !collect.SafeID.MatchString(pid) {
				why := "réponse sans projectId"
				if st != "ok" {
					why = st + " : " + r.G("error").Str()
				}
				out.Err(fmt.Sprintf("[!] Projet n° %s introuvable ou non visible (%s)", x, why))
				ok = false
				continue
			}
			out.Info(fmt.Sprintf("[*] Projet n° %s : %s", x, pid))
		}
		if !j.Contains(ids, pid) {
			ids = append(ids, pid)
		}
	}
	return ids, ok
}

// ------------------------------------------------------------------ analyse et rapports

// loadAnalysisMission : fiche de mission des commandes d'analyse (audit, analyze, consolidate) : fonction déclarée
// des comptes de service (identity_profiles) et domaines (domains) ; ok=false si elle est illisible ou invalide.
func loadAnalysisMission(a *Args, out *Out) (j.V, bool) {
	if a.Str("mission") == "" {
		return j.Of(j.NewMap()), true
	}
	m, err := loadMission(a.Str("mission"))
	if err != nil {
		out.Err("[!] " + err.Error())
		return j.V{}, false
	}
	for _, k := range model.PendingProfiles(m.G("identity_profiles")) {
		out.Warn("[!] identity_profiles : " + k + " sans justification (« why ») : déclaration ignorée")
	}
	return m, true
}

// analyzeAndReport : analyse d'une collecte (mission : domaines et fonctions déclarées des comptes de service) et
// rapports HTML / JSON.
func analyzeAndReport(raw j.V, outdir string, show bool, domains []string, mission j.V, out *Out,
	extra *j.OMap) (report.Entry, error) {
	domains = append(append([]string{}, domains...), mission.G("domains").Strs()...)
	c, results, coverage := model.RunWith(raw, show, domains, mission.G("identity_profiles"),
		mission.G("environments"), nil)
	if err := os.MkdirAll(outdir, 0o777); err != nil {
		return report.Entry{}, err
	}
	extra = extra.Copy()
	extra.Set("show_secrets", show)
	jpath := pyJoin(outdir, "findings.json")
	hpath := pyJoin(outdir, "report.html")
	if err := report.WriteJSON(jpath, c, results, coverage, extra); err != nil {
		return report.Entry{}, err
	}
	if err := report.WriteHTML(hpath, c, results, coverage, extra); err != nil {
		return report.Entry{}, err
	}
	s := j.Of(report.Summary(results, coverage))
	fs := s.G("fail_by_severity")
	out.Info("")
	out.Info(out.C("1", fmt.Sprintf("=== %s : %s non-conformité(s), %s conforme(s), %s observation(s), %s N/A, %s non évalué(s)",
		raw.G("meta").G("project").Py(), s.G("fail").Py(), s.G("pass").Py(), s.G("info").Py(), s.G("na").Py(), s.G("not_evaluated").Py())))
	var badges []string
	for _, k := range []string{"critical", "high", "medium", "low"} {
		badges = append(badges, out.C(sevColor[k], fmt.Sprintf(" %s %s ", model.SevLabel[k], fs.G(k).Py())))
	}
	out.Info("    " + strings.Join(badges, "  "))
	var fails []j.V
	for _, r := range results {
		if v := j.Of(r); v.G("status").Str() == "FAIL" {
			fails = append(fails, v)
		}
	}
	sort.SliceStable(fails, func(a, b int) bool {
		sa, sb := model.SevOrder[fails[a].G("severity").Str()], model.SevOrder[fails[b].G("severity").Str()]
		if sa != sb {
			return sa < sb
		}
		return fails[a].G("id").Str() < fails[b].G("id").Str()
	})
	for i, r := range fails {
		if i == 25 {
			break
		}
		sev := r.G("severity").Str()
		lab := fmt.Sprintf("%-8s", model.SevLabel[sev])
		out.Info(fmt.Sprintf("    %s %-8s %s — %s", out.C(sevColor[sev], lab), r.G("id").Str(),
			j.Head(r.G("title").Str(), 70), j.Head(r.G("observed").Str(), 60)))
	}
	if len(fails) > 25 {
		out.Info(fmt.Sprintf("    … %d autre(s) dans le rapport", len(fails)-25))
	}
	if len(coverage) > 0 {
		out.Warn(fmt.Sprintf("    %d contrôle(s) non évalué(s) faute de données (droits / API) : voir annexe A du rapport", len(coverage)))
	}
	out.Ok("[+] Rapport  : " + abs(hpath))
	out.Ok("[+] Findings : " + abs(jpath))
	return report.Entry{Project: raw.G("meta").G("project").Str(), Ctx: c, Results: results, Coverage: coverage,
		Dir: outdir, HTML: hpath}, nil
}

func writeConsolidated(entries []report.Entry, base string, out *Out) (string, error) {
	for i := range entries {
		entries[i].Report = relLink(entries[i].HTML, base)
	}
	path, edges, err := report.WriteIndex(base, entries)
	if err != nil {
		return "", err
	}
	high := 0
	for _, e := range edges {
		if j.Of(e).G("risque").Str() == "élevé" {
			high++
		}
	}
	out.Info("")
	out.Info(out.C("1", fmt.Sprintf("=== Synthèse %d projet(s) : %d lien(s) inter-projets, dont %d à risque élevé", len(entries), len(edges), high)))
	for i, e := range edges {
		if i == 10 {
			break
		}
		v := j.Of(e)
		out.Info(fmt.Sprintf("    [%s] %s → %s : %s (%s)", v.G("risque").Str(), v.G("projet source").Str(),
			v.G("projet cible").Str(), v.G("compte de service").Str(), v.G("niveau").Str()))
	}
	out.Ok("[+] Synthèse : " + abs(path))
	return path, nil
}

// splitSet : set(s.split(",")) si s, sinon None.
func splitSet(s string) j.Set {
	if s == "" {
		return nil
	}
	return j.SetOf(strings.Split(s, ",")...)
}

// ------------------------------------------------------------------ commandes

func cmdAudit(a *Args, out *Out) int {
	// options vérifiées avant toute connexion (sinon une connexion dans le navigateur pour rien)
	projects := collect.SplitProjects(a.Str("project"))
	var bad []string
	for _, p := range projects {
		if p != "all" && !collect.ProjectRefOK(p) {
			bad = append(bad, p)
		}
	}
	if len(bad) > 0 {
		badProjects(out, bad)
		return 2
	}
	only, skip := splitSet(a.Str("only")), splitSet(a.Str("skip"))
	if skip == nil {
		skip = j.Set{}
	}
	if unknown := only.Union(skip).Minus(j.SetOf(collect.Services...)); len(unknown) > 0 {
		out.Err("[!] Service(s) inconnu(s) : " + strings.Join(unknown.Sorted(), ", "))
		return 2
	}
	mission, ok := loadAnalysisMission(a, out)
	if !ok {
		return 2
	}
	if len(projects) == 0 && !stdinTTY() {
		out.Err("[!] --project requis en mode non interactif")
		return 2
	}
	cn, err := connect(a, out)
	if err != nil {
		out.Err("[!] " + err.Error())
		return 2
	}
	if len(projects) == 1 && projects[0] == "all" {
		st, e, ps := visibleProjects(cn.api)
		if st != "ok" || len(ps) == 0 {
			out.Err(fmt.Sprintf("[!] Impossible de lister les projets (%s : %s)", st, e))
			return 1
		}
		projects = nil
		for _, p := range ps {
			projects = append(projects, p.ID)
		}
		sort.Strings(projects)
	}
	if len(projects) == 0 {
		if projects = chooseProjects(cn.api, out); len(projects) == 0 {
			return 1
		}
	}
	projects, resolved := resolveProjects(cn.api, projects, out)
	if !resolved {
		return 1
	}
	bad = nil
	for _, p := range projects {
		if !collect.SafeID.MatchString(p) {
			bad = append(bad, p)
		}
	}
	if len(bad) > 0 {
		out.Err("[!] ID de projet invalide : " + strings.Join(bad, ", "))
		return 2
	}
	out.Info("[*] Projet(s)        : " + strings.Join(projects, ", "))
	if !a.Bool("yes") && !a.preconfirmed && stdinTTY() && !yes("Lancer l'audit (lecture seule) ? [O/n] ") {
		return 1
	}
	rc := 0
	shared := collect.NewShared()
	var entries []report.Entry
	stamp := time.Now().Format("20060102-1504")
	multi := len(projects) > 1
	base := a.Str("out")
	if base == "" {
		base = "."
		if multi {
			base = freeDir("gcpaudit-" + stamp)
		}
	}
	if multi {
		if err := os.MkdirAll(base, 0o777); err != nil {
			out.Err("[!] " + err.Error())
			return 1
		}
		out.LogTo(pyJoin(base, "gcpaudit.log"))
	}
	var onlyV any
	if only != nil {
		onlyV = only.Sorted()
	}
	restore := console.QuickEditOff()
	pop := onInterrupt(func(*Out) { restore() })
	dirs := map[string]string{} // dossier de sortie par projet : une reprise après reconnexion réécrit le même dossier
	err = func() error {
		defer func() { pop(); restore() }()
		for i := 0; i < len(projects); {
			p := projects[i]
			out.Info("")
			out.Info(out.C("1", "[*] Collecte "+p))
			outdir, seen := dirs[p]
			if !seen {
				outdir = a.Str("out")
				if multi {
					outdir = pyJoin(base, "gcpaudit-"+p)
				} else if outdir == "" {
					outdir = freeDir("gcpaudit-" + p + "-" + stamp)
				}
				dirs[p] = outdir
			}
			if !multi {
				if err := os.MkdirAll(outdir, 0o777); err != nil {
					return err
				}
				out.LogTo(pyJoin(outdir, "gcpaudit.log"))
			}
			g := newGuard(cn.api)
			col := collect.New(g, p, collect.Options{Threads: a.Int("threads"), Only: only, Skip: skip, Shared: shared,
				MaxEffectiveFW: a.Int("max_effective_fw"), Log: out.Info})
			pr := j.Of(cn.api.Get(collect.CRM1+"/projects/"+p, nil))
			if pr.G("status").Str() != "ok" && cn.api.AuthFailed() == "" {
				out.Err(fmt.Sprintf("[!] Projet %s inaccessible (%s : %s)", p, pr.G("status").Str(), pr.G("error").Str()))
				rc = 1
				i++
				continue
			}
			if cn.api.AuthFailed() == "" {
				t0 := time.Now()
				meta := j.M("identity", cn.ident, "auth", cn.desc, "project_name", pr.G("data").Or(j.NewMap()).GD("name", "").X,
					"options", j.M("only", onlyV, "skip", skip.Sorted(), "readonly_scope", a.Bool("readonly_scope")))
				popCol := onInterrupt(func(o *Out) { // Ctrl+C pendant la collecte : raw.json partiel
					g.halt()
					raw := col.Result(true)
					j.Of(raw).G("meta").Map().Update(meta)
					rpath, protected, err := writeRaw(raw, outdir)
					if err != nil {
						o.Err("[!] " + err.Error())
						return
					}
					if !protected {
						o.Warn(rawUnprotected(rpath))
					}
					o.Err(fmt.Sprintf("\n[!] interrompu : collecte partielle de %s enregistrée dans %s", p, abs(rpath)))
				})
				rawM := col.Run()
				m := j.Of(rawM).G("meta").Map()
				m.Update(meta)
				m.Set("duration_s", math.Round(time.Since(t0).Seconds()*10)/10)
				if af := cn.api.AuthFailed(); af != "" {
					m.Set("auth_failed", af)
				}
				// le hook de Ctrl+C reste actif jusqu'à l'écriture : une interruption juste après la collecte enregistre
				// quand même raw.json (fichiers temporaires distincts, renommage atomique)
				rpath, protected, err := writeRaw(rawM, outdir)
				popCol()
				if err != nil {
					return err
				}
				if !protected {
					out.Warn(rawUnprotected(rpath))
				}
				raw := j.Of(rawM)
				hs := raw.G("meta").G("http_stats")
				keys := hs.Keys()
				sort.Strings(keys)
				var parts []string
				for _, k := range keys {
					parts = append(parts, k+"="+hs.G(k).Py())
				}
				out.Info(fmt.Sprintf("[*] %d jeux de données collectés en %s s (HTTP : %s)", raw.G("calls").Len(),
					raw.G("meta").G("duration_s").Py(), strings.Join(parts, ", ")))
				out.Warn(fmt.Sprintf("[!] %s contient la configuration brute (métadonnées, variables d'environnement non masquées) : à protéger.", abs(rpath)))
				kept := entries[:0]
				for _, e := range entries {
					if e.Project != p {
						kept = append(kept, e)
					}
				}
				entries = kept
				e, err := analyzeAndReport(raw, outdir, a.Bool("show_secrets"), a.List("domain"), mission, out,
					j.M("identity", cn.ident, "auth", cn.desc))
				if err != nil {
					return err
				}
				entries = append(entries, e)
			}
			if af := cn.api.AuthFailed(); af != "" {
				rest := projects[i:]
				out.Err(fmt.Sprintf("[!] Jeton indisponible pendant l'audit de %s : %s", p, j.Head(af, 200)))
				out.Err("    Collecte interrompue (session fédérée expirée ? durée de session du pool).")
				if stdinTTY() && !a.Bool("yes") && yes(fmt.Sprintf("Se reconnecter et reprendre %s ? [O/n] ", strings.Join(rest, ", "))) {
					restore() // sélection à la souris rétablie pendant la reconnexion (lien de connexion à copier)
					c2, err := dial(a, out, cn)
					restore = console.QuickEditOff()
					if err != nil {
						out.Err("[!] " + err.Error())
						rc = 1
						break
					}
					cn = c2
					continue // même projet, collecte complète avec le nouveau jeton
				}
				out.Err(fmt.Sprintf("    Projets à relancer : %s  (gcpaudit audit -p %s ...)", strings.Join(rest, ", "), strings.Join(rest, ",")))
				rc = 1
				break
			}
			i++
		}
		return nil
	}()
	if err != nil {
		out.Err("[!] " + err.Error())
		return 1
	}
	if len(entries) > 1 {
		p, err := writeConsolidated(entries, base, out)
		if err != nil {
			out.Err("[!] " + err.Error())
			return 1
		}
		a.reportPath = p
	} else if len(entries) == 1 {
		a.reportPath = entries[0].HTML
	}
	return rc
}

func cmdProjects(a *Args, out *Out) int {
	cn, err := connect(a, out)
	if err != nil {
		out.Err("[!] " + err.Error())
		return 2
	}
	st, e, ps := visibleProjects(cn.api)
	if st != "ok" {
		out.Err(fmt.Sprintf("[!] %s : %s", st, e))
		return 1
	}
	sort.SliceStable(ps, func(x, y int) bool { return ps[x].ID < ps[y].ID })
	for _, p := range ps {
		out.Info(p.ID + "\t" + p.Number + "\t" + p.Name + "\t" + p.Parent)
	}
	return 0
}

func cmdPreflight(a *Args, out *Out) int {
	var bad []string
	for _, p := range collect.SplitProjects(a.Str("project")) {
		if !collect.ProjectRefOK(p) {
			bad = append(bad, p)
		}
	}
	if len(bad) > 0 {
		badProjects(out, bad)
		return 2
	}
	cn, err := connect(a, out)
	if err != nil {
		out.Err("[!] " + err.Error())
		return 2
	}
	var projects []string
	if a.Str("project") != "" {
		projects = collect.SplitProjects(a.Str("project"))
	} else {
		projects = chooseProjects(cn.api, out)
	}
	projects, resolved := resolveProjects(cn.api, projects, out)
	if !resolved {
		return 1
	}
	a.chosen = projects
	color := map[string]string{"ok": "32", "notfound": "32", "denied": "31;1", "disabled": "33;1", "error": "31", "skip": "37",
		"quota": "33;1", "qdisabled": "33;1", "qdenied": "31;1", "unsupported": "35"}
	for _, p := range projects {
		out.Info("")
		out.Info(out.C("1", "[*] Préflight "+p))
		res := preflight.Run(cn.api, p)
		bad, off := 0, 0
		for _, r := range res {
			lab := preflight.Label[r.Status]
			if lab == "" {
				lab = r.Status
			}
			code := color[r.Status]
			if code == "" {
				code = "0"
			}
			line := fmt.Sprintf("  %s %-34s %s", out.C(code, fmt.Sprintf("%-16s", lab)), r.Cap, r.Checks)
			if r.Status != "ok" && r.Status != "notfound" && r.Status != "skip" {
				// conseil à la place du rôle quand la cause n'est pas un rôle manquant
				todo := r.Role
				if h, ok := preflight.Hint[r.Status]; ok {
					todo = h
					if r.Status == "quota" {
						todo = h + " ; ensuite : " + r.Role
					}
				}
				line += fmt.Sprintf("\n  %-16s -> %s", "", todo)
				if r.Err != "" {
					line += fmt.Sprintf("\n  %-16s    %s", "", r.Err)
				}
				bad++
				if r.Status == "disabled" {
					off++
				}
			}
			out.Info(line)
		}
		msg := fmt.Sprintf("  %d capacité(s) indisponible(s) sur %d", bad, len(res))
		if off > 0 {
			msg += fmt.Sprintf(", dont %d API désactivée(s) dans le projet audité (rien à demander)", off)
		}
		if bad > 0 {
			out.Warn(msg)
		} else {
			out.Ok(msg)
		}
	}
	return 0
}

func loadRaw(path string) (j.V, string, error) {
	if st, err := os.Stat(path); err == nil && st.IsDir() {
		path = pyJoin(path, "raw.json")
	}
	f, err := os.Open(path)
	if err != nil {
		return j.V{}, path, errors.New(pyOSError(err))
	}
	defer f.Close()
	v, err := j.Decode(f)
	if err != nil {
		return j.V{}, path, fmt.Errorf("%s : JSON illisible (%v)", path, err)
	}
	raw := j.Of(v)
	if !raw.Has("calls") || !raw.Has("meta") {
		return j.V{}, path, fmt.Errorf("%s : fichier raw.json invalide", path)
	}
	return raw, path, nil
}

func metaExtra(raw j.V) *j.OMap {
	return j.M("identity", raw.G("meta").G("identity").X, "auth", raw.G("meta").G("auth").X)
}

func cmdConsolidate(a *Args, out *Out) int {
	mission, ok := loadAnalysisMission(a, out)
	if !ok {
		return 2
	}
	inputs, err := expandInputs(a.Pos)
	if err != nil {
		out.Err("[!] " + err.Error())
		return 2
	}
	var entries []report.Entry
	used := map[string]bool{}
	for _, in := range inputs {
		raw, path, err := loadRaw(in)
		if err != nil {
			out.Err("[!] " + err.Error())
			return 2
		}
		src := filepath.Dir(abs(path))
		d := src
		if o := a.Str("out"); o != "" { // rapports réanalysés dans --out : les rapports d'origine ne sont pas modifiés
			name := raw.G("meta").G("project")
			id := name.Py()
			if !name.Truthy() {
				id = filepath.Base(src)
			}
			d0 := pyJoin(o, "gcpaudit-"+id)
			d = d0
			for n := 2; used[d]; n++ {
				d = fmt.Sprintf("%s-%d", d0, n)
			}
		}
		used[d] = true
		e, err := analyzeAndReport(raw, d, a.Bool("show_secrets"), a.List("domain"), mission, out, metaExtra(raw))
		if err != nil {
			out.Err("[!] " + err.Error())
			return 1
		}
		entries = append(entries, e)
	}
	if a.Str("out") == "" {
		out.Info("[i] Rapports régénérés à côté de chaque raw.json (--out <dossier> pour ne pas les modifier).")
	}
	base := a.Str("out")
	if base == "" {
		var dirs []string
		for _, e := range entries {
			dirs = append(dirs, filepath.Dir(e.Dir))
		}
		if base, err = commonPath(dirs); err != nil { // lecteurs différents
			base = "."
		} else if base == "" {
			base = "."
		}
	}
	if _, err := writeConsolidated(entries, base, out); err != nil {
		out.Err("[!] " + err.Error())
		return 1
	}
	return 0
}

func cmdAnalyze(a *Args, out *Out) int {
	mission, ok := loadAnalysisMission(a, out)
	if !ok {
		return 2
	}
	found, err := expandInputs([]string{a.Pos[0]})
	if err == nil && len(found) != 1 {
		err = fmt.Errorf("%s : %d correspondances (consolidate pour plusieurs collectes)", a.Pos[0], len(found))
	}
	var raw j.V
	var path string
	if err == nil {
		raw, path, err = loadRaw(found[0])
	}
	if err != nil {
		out.Err("[!] " + err.Error())
		return 2
	}
	outdir := a.Str("out")
	if outdir == "" {
		outdir = filepath.Dir(abs(path))
	}
	if _, err := analyzeAndReport(raw, outdir, a.Bool("show_secrets"), a.List("domain"), mission, out,
		metaExtra(raw)); err != nil {
		out.Err("[!] " + err.Error())
		return 1
	}
	return 0
}

func cmdList(a *Args, out *Out) int {
	if a.Bool("prowler") {
		for _, e := range prowler.Map {
			v := e.ID
			if v == "" {
				v = "— " + j.Head(prowler.NotCovered[e.Name], 60)
			}
			out.Info(fmt.Sprintf("  %-85s %s", e.Name, v))
		}
		out.Info(fmt.Sprintf("\n%d/%d contrôles Prowler couverts", prowler.Covered(), len(prowler.Map)))
		return 0
	}
	cur := ""
	n := 0
	reg := j.SetOf(model.Registered()...)
	for _, c := range model.Meta {
		if !reg[c.ID] {
			continue
		}
		n++
		if c.Section != cur {
			cur = c.Section
			out.Info("")
			out.Info(out.C("1", model.SectionName(cur)))
		}
		out.Info(fmt.Sprintf("  %-8s %-9s %s  [%s]", c.ID, model.SevLabel[c.Severity], c.Title, strings.Join(c.Refs, ", ")))
	}
	out.Info(fmt.Sprintf("\n%d contrôles", n))
	return 0
}

func cmdDemo(a *Args, out *Out) int {
	base := a.Str("out")
	var entries []report.Entry
	for _, raw := range demo.Raws() {
		d := pyJoin(base, "gcpaudit-"+raw.G("meta").G("project").Str())
		if err := os.MkdirAll(d, 0o777); err != nil {
			out.Err("[!] " + err.Error())
			return 1
		}
		if err := report.WriteText(pyJoin(d, "raw.json"), report.PyJSON(raw.X, 1)); err != nil {
			out.Err("[!] " + err.Error())
			return 1
		}
		e, err := analyzeAndReport(raw, d, false, []string{"example.com"}, j.V{}, out, metaExtra(raw))
		if err != nil {
			out.Err("[!] " + err.Error())
			return 1
		}
		entries = append(entries, e)
	}
	p, err := writeConsolidated(entries, base, out)
	if err != nil {
		out.Err("[!] " + err.Error())
		return 1
	}
	a.reportPath = p
	return 0
}

func dispatch(a *Args, out *Out) int {
	switch a.Cmd {
	case "audit":
		return cmdAudit(a, out)
	case "projects":
		return cmdProjects(a, out)
	case "preflight":
		return cmdPreflight(a, out)
	case "analyze":
		return cmdAnalyze(a, out)
	case "consolidate":
		return cmdConsolidate(a, out)
	case "report":
		return cmdReport(a, out)
	case "list-checks":
		return cmdList(a, out)
	case "demo":
		return cmdDemo(a, out)
	}
	return 2
}

// ------------------------------------------------------------------ point d'entrée

func isCommand(s string) bool { return j.Contains(subcommands, s) }

// Main : gcpaudit [sous-commande] [options] ; sans argument (terminal) : mode guidé.
func Main(argv []string) int {
	if len(argv) == 0 && stdinTTY() {
		out := NewOut(true)
		defer out.close()
		rc := run(out, func() int { return Wizard(out) })
		_, _ = console.Input("\nAppuie sur Entrée pour fermer… ")
		return rc
	}
	argv = append([]string(nil), argv...)
	if len(argv) == 0 || (!isCommand(argv[0]) && !j.Contains([]string{"-h", "--help", "--version", "--no-color"}, argv[0])) {
		argv = append([]string{"audit"}, argv...)
	} else if argv[0] == "--no-color" && (len(argv) == 1 || !isCommand(argv[1])) {
		argv = append([]string{"--no-color", "audit"}, argv[1:]...)
	}
	color := true
	switch argv[0] {
	case "-h", "--help":
		fmt.Print(mainHelp())
		return 0
	case "--version":
		fmt.Println("gcpaudit " + version.Version)
		return 0
	case "--no-color":
		color = false
		argv = argv[1:]
	}
	a, err := parse(argv)
	if errors.Is(err, errHelp) {
		c, _ := findCmd(argv[0])
		fmt.Print(cmdHelp(c))
		return 0
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "gcpaudit %s : %s\n", argv[0], err.Error())
		fmt.Fprintf(os.Stderr, "gcpaudit %s --help : aide\n", argv[0])
		return 2
	}
	out := NewOut(color)
	defer out.close()
	if e := validateArgs(a); e != "" {
		out.Err("gcpaudit : " + e)
		return 2
	}
	return run(out, func() int { return dispatch(a, out) })
}

// ------------------------------------------------------------------ mode guidé

func choice(out *Out, title string, options [][2]string, def int) string {
	out.Info("")
	out.Info(out.C("1", title))
	for i, o := range options {
		out.Info(fmt.Sprintf("  %d. %s", i+1, o[1]))
	}
	for {
		v := ask(fmt.Sprintf("Choix [%d] : ", def), fmt.Sprint(def))
		if n, ok := pyDecimal(v); ok && n >= 1 && n <= int64(len(options)) {
			return options[n-1][0]
		}
		out.Warn("  choix invalide")
	}
}

// writableBase : dossier des rapports : dossier courant (celui de l'exécutable en double-clic), sinon Documents\gcpaudit.
func writableBase() string {
	cwd, _ := os.Getwd()
	home, _ := os.UserHomeDir()
	for _, d := range []string{cwd, filepath.Join(home, "Documents", "gcpaudit")} {
		if d == "" {
			continue
		}
		if err := os.MkdirAll(d, 0o777); err != nil {
			continue
		}
		f, err := os.CreateTemp(d, ".gcpaudit-*")
		if err != nil {
			continue
		}
		f.Close()
		os.Remove(f.Name())
		return d
	}
	return cwd
}

// openReport : ouvre un rapport dans le navigateur par défaut (remplaçable dans les tests).
var openReport = func(path string) { _ = console.Open(abs(path)) }

// unquote : .strip().strip('"').strip("'") (chemin glissé-déposé).
func unquote(s string) string { return strings.Trim(strings.Trim(pyStrip(s), `"`), `'`) }

// proxyHint : proxy proposé par défaut au mode guidé (variables d'environnement, sinon proxy système Windows),
// sans identifiants.
func proxyHint() string {
	if d := redactURL(netx.Describe(netx.Options{})); d != "" && !strings.HasPrefix(d, "connexion directe") {
		return "Entrée = " + d
	}
	return "Entrée = connexion directe"
}

func Wizard(out *Out) int {
	out.Info(out.C("1", fmt.Sprintf("gcpaudit %s — audit de configuration Google Cloud (lecture seule)", version.Version)))
	out.Info("Rien n'est modifié dans GCP. Ctrl+C pour quitter à tout moment.")
	base := writableBase()
	_ = os.Chdir(base)
	out.Info("Rapports enregistrés dans : " + base)

	action := choice(out, "Que veux-tu faire ?", [][2]string{
		{"audit", "Auditer un ou plusieurs projets"},
		{"preflight", "Vérifier seulement mes droits et les API (préflight, aucun fichier écrit)"},
		{"demo", "Rapport de démonstration (données fictives, sans connexion)"}}, 1)
	if action == "demo" {
		a, err := parse([]string{"demo", "--out", "gcpaudit-demo-" + time.Now().Format("20060102-1504")})
		if err != nil {
			out.Err("[!] " + err.Error())
			return 2
		}
		rc := cmdDemo(a, out)
		if a.reportPath != "" {
			openReport(a.reportPath)
		}
		return rc
	}
	auths := [][2]string{
		{"browser", "Connexion Google dans le navigateur (compte Google / Workspace)"},
		{"workforce", "Identité fédérée dans le navigateur (lien de connexion https://auth.cloud.google/signin/...)"},
		{"key", "Clé JSON de compte de service"},
		{"token", "Jeton d'accès collé (Cloud Shell : gcloud auth print-access-token, valable ~1 h)"}}
	if _, err := lookGcloud(); err == nil {
		auths = append(auths, [2]string{"gcloud", "gcloud installé sur ce poste (compte actif)"})
	}
	if auth.ADCFile() != "" {
		auths = append(auths, [2]string{"adc", "Application Default Credentials présentes sur ce poste"})
	}
	mode := choice(out, "Authentification", auths, 1)
	argv := []string{action, "--auth", mode}
	if mode == "workforce" {
		for {
			u := unquote(ask("Colle le lien de connexion du client (https://auth.cloud.google/signin/...) : ", ""))
			if _, err := auth.ParseWorkforce(u); err == nil {
				argv = append(argv, "--workforce", u)
				break
			} else {
				out.Warn("  " + err.Error())
			}
		}
		if qp := ask("Projet de quota (recommandé avec une identité fédérée ; Entrée = aucun) : ", ""); qp != "" {
			argv = append(argv, "--quota-project", qp)
		}
	}
	switch mode {
	case "key":
		for {
			k := unquote(ask("Chemin de la clé JSON (tu peux glisser-déposer le fichier ici) : ", ""))
			if st, err := os.Stat(k); err == nil && st.Mode().IsRegular() {
				argv = append(argv, "--key-file", k)
				break
			}
			out.Warn("  fichier introuvable")
		}
	case "token":
		tok, err := console.Password("Colle le jeton (rien ne s'affiche), puis Entrée : ")
		if err != nil {
			panic(errInterrupted)
		}
		if tok = pyStrip(tok); tok == "" {
			return 1
		}
		argv = append(argv, "--token", tok) // arguments internes : ni environnement hérité par le navigateur, ni ligne de commande
	}
	if imp := ask("\nCompte de service à impersonner (Entrée = aucun) : ", ""); imp != "" {
		argv = append(argv, "--impersonate", imp)
	}
	if px := ask(fmt.Sprintf("Proxy HTTP, ex. http://proxy:8080 (%s) : ", proxyHint()), ""); px != "" {
		argv = append(argv, "--proxy", px)
	}
	a, err := parse(argv)
	if err != nil {
		out.Err("[!] " + err.Error())
		return 2
	}
	if action == "preflight" {
		rc := cmdPreflight(a, out)
		if rc != 0 || len(a.chosen) == 0 {
			return rc
		}
		switch strings.ToLower(ask("\nLancer maintenant l'audit de ce(s) projet(s) avec la même connexion ? [O/n] ", "o")) {
		case "n", "non", "no":
			return 0
		}
		a2, err := parse(append(append([]string{"audit"}, argv[1:]...), "-p", strings.Join(a.chosen, ",")))
		if err != nil {
			out.Err("[!] " + err.Error())
			return 2
		}
		a2.conn = a.conn
		a2.preconfirmed = true // confirmation déjà donnée ; la reconnexion reste proposée (pas de -y)
		a = a2
	}
	rc := cmdAudit(a, out)
	if a.reportPath != "" {
		openReport(a.reportPath)
	}
	return rc
}

func lookGcloud() (string, error) {
	for _, n := range []string{"gcloud", "gcloud.cmd"} {
		if p, err := exec.LookPath(n); err == nil {
			return p, nil
		}
	}
	return "", errors.New("gcloud introuvable")
}
