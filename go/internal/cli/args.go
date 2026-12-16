package cli

import (
	"errors"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"gcpaudit/internal/collect"
	"gcpaudit/internal/j"
	"gcpaudit/internal/model"
)

// Analyseur d'arguments : reproduit argparse (Python 3.13) pour les options de gcpaudit :
//   - abréviations non ambiguës des options longues (--dom, --show...), --opt=valeur ;
//   - options courtes : -pVAL, -p=VAL, groupées (-yp VAL, -ypVAL) ;
//   - -h / --help à toute position : l'aide s'affiche dès qu'elle est lue (une erreur rencontrée avant l'emporte) ;
//   - une valeur qui ressemble à une option (« -x ») est refusée, sauf un nombre négatif ;
//   - positionnels groupés comme argparse (« consolidate a --domain x b » : b non reconnu) ;
//   - valeurs numériques lues comme int() / float() Python (espaces autour, chiffres Unicode, « 4_0 », nan, inf :
//     les bornes sont vérifiées ensuite par validateArgs).

type kind int

const (
	flagK kind = iota
	valueK
	appendK
	helpK
)

type opt struct {
	names   []string
	dest    string
	k       kind
	def     string
	typ     string // "int", "float" ou "" (chaîne)
	help    string
	choices []string
	metavar string
	group   string
}

type command struct {
	name, help string
	opts       []opt
	pos        string // positionnel : "raw" (un), "inputs+" (un ou plusieurs), "inputs*" (zéro ou plus), "" (aucun)
}

type Args struct {
	Cmd  string
	vals map[string][]string
	Pos  []string
	defs map[string]bool // options de la sous-commande (getattr(args, k, None) Python)

	reportPath   string   // rapport principal produit (pour l'ouvrir en mode guidé)
	chosen       []string // projets choisis au préflight
	conn         *conn    // connexion établie (args._conn Python)
	preconfirmed bool     // audit déjà confirmé (mode guidé, après le préflight) : la reconnexion reste proposée
}

func (a *Args) Str(d string) string {
	if v := a.vals[d]; len(v) > 0 {
		return v[len(v)-1]
	}
	return ""
}
func (a *Args) Bool(d string) bool     { return a.Str(d) == "1" }
func (a *Args) List(d string) []string { return a.vals[d] }
func (a *Args) Int(d string) int       { n, _ := strconv.Atoi(a.Str(d)); return n }
func (a *Args) Float(d string) float64 { f, _ := strconv.ParseFloat(a.Str(d), 64); return f }
func (a *Args) Set(d, v string)        { a.vals[d] = []string{v} }

// Has : l'option existe pour la sous-commande.
func (a *Args) Has(d string) bool { return a.defs[d] }

func services() []string {
	var out []string
	for _, s := range collect.Services {
		if s != "project" {
			out = append(out, s)
		}
	}
	return out
}

func authOpts() []opt {
	return []opt{
		{names: []string{"--auth"}, dest: "auth", k: valueK, group: "authentification",
			choices: []string{"adc", "browser", "workforce", "gcloud", "key", "impersonate", "token"},
			help: "adc | browser (compte Google, dans le navigateur) | workforce (identité fédérée : Entra ID, Okta... " +
				"via --workforce) | gcloud | key | impersonate (= adc + --impersonate) | token. Défaut : workforce si " +
				"--workforce est donné, adc si des ADC existent sur le poste (ou sur GCE / Cloud Shell), sinon browser"},
		{names: []string{"--workforce"}, dest: "workforce", k: valueK, metavar: "URL|FOURNISSEUR|FICHIER", group: "authentification",
			help: "identité fédérée (Workforce Identity Federation) : l'URL de connexion console " +
				"https://auth.cloud.google/signin/locations/global/workforcePools/<pool>/providers/<fournisseur>..., " +
				"ou locations/global/workforcePools/<pool>/providers/<fournisseur>, ou le login-config JSON de gcloud"},
		{names: []string{"--oauth-client"}, dest: "oauth_client", k: valueK, metavar: "gcloud|FICHIER", group: "authentification",
			help: "--auth browser : client OAuth (défaut : client public de gcloud) ou client_secret.json d'un client « Application de bureau »"},
		{names: []string{"--key-file"}, dest: "key_file", k: valueK, group: "authentification", help: "clé JSON de compte de service (--auth key)"},
		{names: []string{"--impersonate"}, dest: "impersonate", k: valueK, metavar: "SA_EMAIL", group: "authentification",
			help: "compte de service à impersonner (avec adc, browser, workforce, gcloud ou key)"},
		{names: []string{"--token"}, dest: "token", k: valueK, group: "authentification",
			help: "jeton d'accès OAuth (--auth token ; préférer la variable GCPAUDIT_TOKEN)"},
		{names: []string{"--quota-project"}, dest: "quota_project", k: valueK, group: "authentification",
			help: "projet de quota (en-tête x-goog-user-project, envoyé aux seules API qui l'exigent)"},
		{names: []string{"--readonly-scope"}, dest: "readonly_scope", k: flagK, group: "authentification",
			help: "demander le scope cloud-platform.read-only (key / browser / impersonate) : garantie technique de lecture seule"},
		{names: []string{"--proxy"}, dest: "proxy", k: valueK, group: "réseau / OPSEC",
			help: "proxy HTTP(S), ex. http://127.0.0.1:8080 (défaut : variables d'environnement HTTPS_PROXY..., sinon proxy système Windows)"},
		{names: []string{"--insecure"}, dest: "insecure", k: flagK, group: "réseau / OPSEC", help: "ne pas vérifier le certificat TLS (proxy d'interception)"},
		{names: []string{"--ca-file"}, dest: "ca_file", k: valueK, group: "réseau / OPSEC",
			help: "AC supplémentaire (PEM ou DER) ; défaut : REQUESTS_CA_BUNDLE / CURL_CA_BUNDLE / SSL_CERT_FILE. Le magasin du système est toujours utilisé"},
		{names: []string{"--no-system-ca"}, dest: "no_system_ca", k: flagK, group: "réseau / OPSEC",
			help: "sans effet (compatibilité avec la version Python) : le magasin du système est toujours utilisé"},
		{names: []string{"--user-agent"}, dest: "user_agent", k: valueK, group: "réseau / OPSEC",
			help: "User-Agent HTTP (défaut gcpaudit/<version>, visible dans les journaux d'audit du client : à garder identifiable pour un audit déclaré)"},
		{names: []string{"--delay"}, dest: "delay", k: valueK, typ: "float", def: "0", group: "réseau / OPSEC", help: "délai minimal entre requêtes (s)"},
		{names: []string{"--jitter"}, dest: "jitter", k: valueK, typ: "float", def: "0", group: "réseau / OPSEC", help: "aléa ajouté au délai (s)"},
		{names: []string{"--threads"}, dest: "threads", k: valueK, typ: "int", def: "4", group: "réseau / OPSEC", help: "requêtes parallèles pour les sous-ressources (défaut 4)"},
		{names: []string{"--timeout"}, dest: "timeout", k: valueK, typ: "int", def: "60", group: "réseau / OPSEC", help: "délai d'attente d'une lecture réseau (s, défaut 60)"},
		{names: []string{"--max-effective-fw"}, dest: "max_effective_fw", k: valueK, typ: "int", def: "300", group: "réseau / OPSEC",
			help: "nombre max d'interfaces à IP publique dont le pare-feu effectif est lu (défaut 300)"},
	}
}

func analysisOpts() []opt {
	return []opt{
		{names: []string{"--domain"}, dest: "domain", k: appendK, group: "analyse",
			help: "domaine(s) d'identité de l'entreprise en plus de celui de l'organisation (répétable : domaines secondaires, filiales)"},
		{names: []string{"--show-secrets"}, dest: "show_secrets", k: flagK, group: "analyse", help: "afficher les secrets détectés en clair dans le rapport"},
		{names: []string{"--mission", "-m"}, dest: "mission", k: valueK, group: "analyse",
			help: "fiche de mission JSON : fonction déclarée des comptes de service (identity_profiles), " +
				"environnement des projets (environments), domaines (domains) ; voir gcpaudit report " +
				"--init-mission"},
		{names: []string{"--out"}, dest: "out", k: valueK, group: "analyse", help: "dossier de sortie"},
	}
}

func commands() []command {
	audit := append([]opt{
		{names: []string{"--project", "-p"}, dest: "project", k: valueK,
			help: "ID ou numéro de projet, liste séparée par des virgules, ou « all » ; sinon choix interactif"},
		{names: []string{"--only"}, dest: "only", k: valueK, help: "ne collecter que ces services (virgules) parmi : " + strings.Join(services(), ", ")},
		{names: []string{"--skip"}, dest: "skip", k: valueK, help: "services à ne pas collecter (virgules)"},
		{names: []string{"--yes", "-y"}, dest: "yes", k: flagK, help: "pas de confirmation interactive"},
	}, append(authOpts(), analysisOpts()...)...)
	return []command{
		{name: "audit", help: "collecter puis analyser un ou plusieurs projets", opts: audit},
		{name: "projects", help: "lister les projets visibles par l'identité", opts: authOpts()},
		{name: "preflight", help: "tester les droits / API disponibles avant l'audit (1 requête par capacité)",
			opts: append([]opt{{names: []string{"--project", "-p"}, dest: "project", k: valueK, help: "ID ou numéro de projet, liste séparée par des virgules (sinon choix interactif)"}}, authOpts()...)},
		{name: "consolidate", help: "synthèse multi-projets à partir de collectes existantes", opts: analysisOpts(), pos: "inputs+"},
		{name: "analyze", help: "réanalyser hors ligne un raw.json", opts: analysisOpts(), pos: "raw"},
		{name: "report", help: "rapport Word (.docx) prérempli à partir de collectes existantes", pos: "inputs*",
			opts: []opt{
				{names: []string{"--template", "-t"}, dest: "template", k: valueK,
					help: "modèle .docx (styles, page de garde, pieds de page) ; défaut : modèle neutre"},
				{names: []string{"--mission", "-m"}, dest: "mission", k: valueK,
					help: "fiche de mission JSON (client, périmètre, auteurs, page de garde...)"},
				{names: []string{"--init-mission"}, dest: "init_mission", k: valueK, metavar: "FICHIER",
					help: "écrire une fiche de mission à compléter (avec --template : textes et images de sa page de garde)"},
				{names: []string{"--out", "-o"}, dest: "out", k: valueK,
					help: "fichier .docx produit (défaut : rapport-audit-gcp.docx, jamais écrasé)"},
				{names: []string{"--lang"}, dest: "lang", k: valueK, def: "fr", choices: []string{"fr", "en"},
					help: "langue du rapport (défaut : fr)"},
				{names: []string{"--max-vln"}, dest: "max_vln", k: valueK, typ: "int", def: "0",
					help: "nombre maximal de vulnérabilités retenues ; les suivantes passent en informatif avec " +
						"leur risque (défaut 0 : aucune limite)"},
				{names: []string{"--threshold"}, dest: "threshold", k: valueK, typ: "float", def: "5.0",
					help: "score de classement minimal d'une vulnérabilité retenue (défaut 5.0)"},
				{names: []string{"--max-rows"}, dest: "max_rows", k: valueK, typ: "int", def: "10",
					help: "écarts avérés montrés par point de contrôle, les plus graves d'abord (défaut 10 ; 0 : tous) ; " +
						"au-delà, et pour les lignes à vérifier ou de contexte, liste complète dans le classeur annexe " +
						"de la vulnérabilité (<rapport>-VLN03.xlsx, à côté du rapport)"},
				{names: []string{"--explain"}, dest: "explain", k: flagK,
					help: "afficher le calcul du classement de chaque thème"},
				{names: []string{"--cvss"}, dest: "cvss", k: valueK, def: "3.1", choices: []string{"3.0", "3.1", "4.0"},
					help: "version CVSS du risque affiché et du classement (défaut : 3.1) ; 3.0 : mêmes métriques et " +
						"équations de base que 3.1, vecteur CVSS:3.0"},
				{names: []string{"--csv"}, dest: "csv", k: valueK, metavar: "FICHIER",
					help: "exporter aussi les vulnérabilités en CSV : risque, score, vecteur et une colonne par métrique " +
						"CVSS de la version --cvss (séparateur « ; » en français, « , » en anglais)"},
				{names: []string{"--xlsx"}, dest: "xlsx", k: valueK, metavar: "FICHIER",
					help: "exporter aussi les vulnérabilités dans un classeur Excel (mêmes colonnes que --csv)"},
				{names: []string{"--pptx"}, dest: "pptx", k: valueK, metavar: "FICHIER",
					help: "produire aussi un support PowerPoint de restitution intermédiaire (contexte et avancement, " +
						"premiers constats, plan d'action, prochaines étapes ; preuves en annexe)"},
				{names: []string{"--pptx-template"}, dest: "pptx_template", k: valueK, metavar: "MODELE",
					help: "modèle PowerPoint du support (.pptx, .potx ou .potm : masque, dispositions, thème) ; " +
						"défaut : modèle neutre"},
				{names: []string{"--domain"}, dest: "domain", k: appendK,
					help: "domaine(s) d'identité de l'entreprise en plus de celui de l'organisation (répétable : domaines secondaires, filiales)"},
			}},
		{name: "list-checks", help: "lister les contrôles", opts: []opt{{names: []string{"--prowler"}, dest: "prowler", k: flagK,
			help: "afficher la correspondance avec les contrôles GCP de Prowler"}}},
		{name: "demo", help: "générer un rapport de démonstration (données fictives)",
			opts: []opt{{names: []string{"--out"}, dest: "out", k: valueK, def: "gcpaudit-demo", help: "dossier de sortie"}}},
	}
}

func findCmd(name string) (command, bool) {
	for _, c := range commands() {
		if c.name == name {
			return c, true
		}
	}
	return command{}, false
}

// errHelp : -h / --help lu : afficher l'aide de la sous-commande (code 0).
var errHelp = errors.New("aide")

type usageError struct{ msg string }

func (e *usageError) Error() string { return e.msg }

func usagef(f string, a ...any) error { return &usageError{fmt.Sprintf(f, a...)} }

// match : une interprétation d'un argument comme option (_parse_optional / _get_option_tuples d'argparse).
type match struct {
	o      *opt   // nil : option inconnue
	name   string // chaîne d'option reconnue
	eq     bool   // valeur explicite introduite par « = »
	arg    string // valeur explicite
	hasArg bool
}

type parser struct {
	cmd   command
	table map[string]*opt
	order []string // chaînes d'options dans l'ordre de déclaration (-h, --help d'abord, comme argparse)
}

var helpOpt = opt{names: []string{"-h", "--help"}, dest: "help", k: helpK, help: "afficher cette aide"}

func newParser(c command) *parser {
	p := &parser{cmd: c, table: map[string]*opt{}}
	all := append([]opt{helpOpt}, c.opts...)
	for i := range all {
		o := &all[i]
		for _, n := range o.names {
			p.table[n] = o
			p.order = append(p.order, n)
		}
	}
	return p
}

// negNum : nombre négatif (argparse _negative_number_matcher, \d Unicode, $ qui accepte un « \n » final).
var negNum = regexp.MustCompile(`^-[` + model.PyDigit + `]+\n?$|^-[` + model.PyDigit + `]*\.[` + model.PyDigit + `]+\n?$`)

func (p *parser) optional(s string) []match {
	if s == "" || s[0] != '-' {
		return nil
	}
	if o := p.table[s]; o != nil {
		return []match{{o: o, name: s}}
	}
	if len(s) == 1 {
		return nil
	}
	if name, val, ok := strings.Cut(s, "="); ok {
		if o := p.table[name]; o != nil {
			return []match{{o: o, name: name, eq: true, arg: val, hasArg: true}}
		}
	}
	if ms := p.tuples(s); len(ms) > 0 {
		return ms
	}
	if negNum.MatchString(s) {
		return nil
	}
	if strings.Contains(s, " ") {
		return nil
	}
	return []match{{name: s}}
}

func (p *parser) tuples(s string) []match {
	var out []match
	prefix, val, eq := strings.Cut(s, "=")
	if s[1] == '-' {
		for _, n := range p.order {
			if strings.HasPrefix(n, prefix) {
				out = append(out, match{o: p.table[n], name: n, eq: eq, arg: val, hasArg: eq})
			}
		}
		return out
	}
	_, size := utf8.DecodeRuneInString(s[1:])
	short, shortArg := s[:1+size], s[1+size:]
	for _, n := range p.order {
		if n == short {
			out = append(out, match{o: p.table[n], name: n, arg: shortArg, hasArg: true})
		} else if strings.HasPrefix(n, prefix) {
			out = append(out, match{o: p.table[n], name: n, eq: eq, arg: val, hasArg: eq})
		}
	}
	return out
}

func nargs(o *opt) int {
	if o.k == flagK || o.k == helpK {
		return 0
	}
	return 1
}

func optLabel(o *opt) string { return strings.Join(o.names, "/") }

// parse : argv commence par le nom de la sous-commande. errHelp si -h / --help a été lu.
func parse(argv []string) (*Args, error) {
	cmd, ok := findCmd(argv[0])
	if !ok {
		return nil, usagef("sous-commande inconnue : %s", argv[0])
	}
	p := newParser(cmd)
	a := &Args{Cmd: cmd.name, vals: map[string][]string{}, defs: map[string]bool{}}
	for _, o := range cmd.opts {
		a.defs[o.dest] = true
		if o.def != "" {
			a.vals[o.dest] = []string{o.def}
		}
	}
	args := argv[1:]

	// classement des arguments : 'O' option, 'A' valeur ou positionnel, '-' pour « -- »
	pat := make([]byte, len(args))
	opts := map[int][]match{}
	maxOpt := -1
	for i := 0; i < len(args); i++ {
		if args[i] == "--" {
			pat[i] = '-'
			for k := i + 1; k < len(args); k++ {
				pat[k] = 'A'
			}
			break
		}
		if ms := p.optional(args[i]); ms != nil {
			opts[i], pat[i], maxOpt = ms, 'O', i
		} else {
			pat[i] = 'A'
		}
	}

	var extras []string
	appended := map[string]bool{}
	take := func(o *opt, vals []string) error {
		switch o.k {
		case helpK:
			return errHelp
		case flagK:
			a.vals[o.dest] = []string{"1"}
			return nil
		}
		v := vals[0]
		switch o.typ {
		case "int":
			n, ok := pyInt(v)
			if !ok {
				return usagef("argument %s : entier invalide : %s", optLabel(o), j.Repr(v))
			}
			v = strconv.FormatInt(n, 10)
		case "float":
			f, ok := pyFloat(v)
			if !ok {
				return usagef("argument %s : nombre invalide : %s", optLabel(o), j.Repr(v))
			}
			v = strconv.FormatFloat(f, 'g', -1, 64)
		}
		if len(o.choices) > 0 && !j.Contains(o.choices, v) {
			return usagef("argument %s : choix invalide : %s (parmi %s)", optLabel(o), j.Repr(v), strings.Join(o.choices, ", "))
		}
		if o.k == appendK {
			if !appended[o.dest] {
				a.vals[o.dest] = nil
				appended[o.dest] = true
			}
			a.vals[o.dest] = append(a.vals[o.dest], v)
		} else {
			a.vals[o.dest] = []string{v}
		}
		return nil
	}

	posDone := cmd.pos == ""
	consumePos := func(start int) int {
		if posDone {
			return start
		}
		rest := pat[start:]
		k := 0
		for k < len(rest) && rest[k] == '-' {
			k++
		}
		if k >= len(rest) || rest[k] != 'A' {
			return start
		}
		k++
		many := strings.HasSuffix(cmd.pos, "+") || strings.HasSuffix(cmd.pos, "*")
		for k < len(rest) && (rest[k] == '-' || (many && rest[k] == 'A')) {
			k++
		}
		vals := append([]string(nil), args[start:start+k]...)
		if strings.IndexByte(string(rest[:k]), '-') >= 0 {
			for i, v := range vals {
				if v == "--" {
					vals = append(vals[:i], vals[i+1:]...)
					break
				}
			}
		}
		a.Pos = append(a.Pos, vals...)
		posDone = true
		return start + k
	}

	consumeOpt := func(start int) (int, error) {
		ms := opts[start]
		if len(ms) > 1 {
			var names []string
			for _, m := range ms {
				names = append(names, m.name)
			}
			return 0, usagef("option ambiguë : %s (%s)", args[start], strings.Join(names, ", "))
		}
		m := ms[0]
		type act struct {
			o    *opt
			vals []string
		}
		var acts []act
		stop := start + 1
		for {
			if m.o == nil {
				extras = append(extras, args[start])
				return start + 1, nil
			}
			if m.hasArg {
				n := nargs(m.o)
				if n == 0 && m.name[1] != '-' && m.arg != "" {
					if m.eq || m.arg[0] == '-' {
						return 0, usagef("argument %s : valeur inattendue %s", optLabel(m.o), j.Repr(m.arg))
					}
					acts = append(acts, act{m.o, nil})
					r, size := utf8.DecodeRuneInString(m.arg)
					name := "-" + string(r)
					o2 := p.table[name]
					if o2 == nil {
						extras = append(extras, "-"+m.arg)
						break
					}
					rest := m.arg[size:]
					m = match{o: o2, name: name}
					switch {
					case rest == "":
					case rest[0] == '=':
						m.eq, m.arg, m.hasArg = true, rest[1:], true
					default:
						m.arg, m.hasArg = rest, true
					}
					continue
				}
				if n == 1 {
					acts = append(acts, act{m.o, []string{m.arg}})
					break
				}
				return 0, usagef("argument %s : valeur inattendue %s", optLabel(m.o), j.Repr(m.arg))
			}
			n := nargs(m.o)
			if n == 1 && (start+1 >= len(pat) || pat[start+1] != 'A') {
				return 0, usagef("argument %s : une valeur est attendue", optLabel(m.o))
			}
			stop = start + 1 + n
			acts = append(acts, act{m.o, args[start+1 : stop]})
			break
		}
		for _, x := range acts {
			if err := take(x.o, x.vals); err != nil {
				return 0, err
			}
		}
		return stop, nil
	}

	start := 0
	for start <= maxOpt {
		next := start
		for next <= maxOpt {
			if _, ok := opts[next]; ok {
				break
			}
			next++
		}
		if start != next {
			end := consumePos(start)
			if end > start {
				start = end
				continue
			}
		}
		if _, ok := opts[start]; !ok {
			extras = append(extras, args[start:next]...)
			start = next
		}
		end, err := consumeOpt(start)
		if err != nil {
			return nil, err
		}
		start = end
	}
	end := consumePos(start)
	extras = append(extras, args[end:]...)
	if !posDone && !strings.HasSuffix(cmd.pos, "*") {
		return nil, usagef("argument requis : %s", strings.TrimSuffix(cmd.pos, "+"))
	}
	if len(extras) > 0 {
		return nil, usagef("argument(s) non reconnu(s) : %s", strings.Join(extras, " "))
	}
	return a, nil
}

// ------------------------------------------------------------------ int() / float() Python

// pyDigitRanges : séries de chiffres décimaux Unicode (catégorie Nd, dix points de code consécutifs à partir de 0).
var pyDigitRanges = func() [][2]rune {
	var out [][2]rune
	re := regexp.MustCompile(`\\x\{([0-9a-f]+)\}-\\x\{([0-9a-f]+)\}`)
	for _, m := range re.FindAllStringSubmatch(model.PyDigit, -1) {
		lo, _ := strconv.ParseInt(m[1], 16, 32)
		hi, _ := strconv.ParseInt(m[2], 16, 32)
		out = append(out, [2]rune{rune(lo), rune(hi)})
	}
	return out
}()

// digitValue : valeur d'un chiffre décimal Unicode (\d Python), -1 sinon.
func digitValue(r rune) int {
	if r >= '0' && r <= '9' {
		return int(r - '0')
	}
	for _, g := range pyDigitRanges {
		if r >= g[0] && r <= g[1] {
			return int(r-g[0]) % 10
		}
	}
	return -1
}

// isPySpace : str.isspace() Python.
func isPySpace(r rune) bool { return unicode.IsSpace(r) || (r >= 0x1c && r <= 0x1f) }

// pyStrip : str.strip() Python.
func pyStrip(s string) string { return strings.TrimFunc(s, isPySpace) }

// pyDecimal : s non vide et composé de chiffres décimaux (\d+ Python) ; valeur (saturée à MaxInt64).
func pyDecimal(s string) (int64, bool) {
	if s == "" {
		return 0, false
	}
	var v int64
	for _, r := range s {
		d := digitValue(r)
		if d < 0 {
			return 0, false
		}
		if v > (math.MaxInt64-int64(d))/10 {
			v = math.MaxInt64
		} else if v != math.MaxInt64 {
			v = v*10 + int64(d)
		}
	}
	return v, true
}

// asciiNum : chiffres Unicode -> ASCII et espaces Unicode -> « » (comme int() / float() Python), puis strip().
func asciiNum(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch d := digitValue(r); {
		case d >= 0:
			b.WriteByte(byte('0' + d))
		case isPySpace(r):
			b.WriteByte(' ')
		default:
			b.WriteRune(r)
		}
	}
	return strings.Trim(b.String(), " ")
}

var (
	pyIntRe   = regexp.MustCompile(`^[+-]?[0-9](_?[0-9])*$`)
	pyFloatRe = regexp.MustCompile(`^[+-]?(([0-9](_?[0-9])*)?\.[0-9](_?[0-9])*|[0-9](_?[0-9])*\.?)([eE][+-]?[0-9](_?[0-9])*)?$`)
	pySpecRe  = regexp.MustCompile(`(?i)^[+-]?(inf|infinity|nan)$`)
)

// pyInt : int(s) Python (base 10) ; valeur saturée à ±MaxInt64 (les bornes sont vérifiées par validateArgs).
func pyInt(s string) (int64, bool) {
	t := asciiNum(s)
	if !pyIntRe.MatchString(t) {
		return 0, false
	}
	neg := t[0] == '-'
	t = strings.TrimLeft(t, "+-")
	v, _ := pyDecimal(strings.ReplaceAll(t, "_", ""))
	if neg {
		return -v, true
	}
	return v, true
}

// pyFloat : float(s) Python (nan et inf acceptés : refusés ensuite par validateArgs).
func pyFloat(s string) (float64, bool) {
	t := asciiNum(s)
	if pySpecRe.MatchString(t) {
		neg := t[0] == '-'
		if strings.HasSuffix(strings.ToLower(t), "nan") {
			return math.NaN(), true
		}
		if neg {
			return math.Inf(-1), true
		}
		return math.Inf(1), true
	}
	if !pyFloatRe.MatchString(t) {
		return 0, false
	}
	f, err := strconv.ParseFloat(strings.ReplaceAll(t, "_", ""), 64)
	if err != nil && !errors.Is(err, strconv.ErrRange) {
		return 0, false
	}
	return f, true
}

// validateArgs : valeurs numériques hors bornes (négatives, nan, inf...) : erreur d'usage plutôt qu'un blocage.
func validateArgs(a *Args) string {
	for _, k := range []string{"delay", "jitter"} {
		if a.Has(k) {
			if v := a.Float(k); math.IsNaN(v) || math.IsInf(v, 0) || v < 0 || v > 3600 {
				return "--" + k + " : valeur attendue entre 0 et 3600 secondes"
			}
		}
	}
	if a.Has("timeout") {
		if t := a.Int("timeout"); t < 1 || t > 3600 {
			return "--timeout : valeur attendue entre 1 et 3600 secondes"
		}
	}
	if a.Has("threads") {
		if th := a.Int("threads"); th < 1 || th > 64 {
			return "--threads : valeur attendue entre 1 et 64"
		}
	}
	if a.Has("max_effective_fw") && a.Int("max_effective_fw") < 0 {
		return "--max-effective-fw : valeur positive attendue"
	}
	if a.Cmd == "report" {
		if v := a.Int("max_vln"); v < 0 || v > 99 {
			return "--max-vln : valeur attendue entre 0 et 99"
		}
		if v := a.Float("threshold"); math.IsNaN(v) || math.IsInf(v, 0) || v < 0 || v > 20 {
			return "--threshold : valeur attendue entre 0 et 20"
		}
		if v := a.Int("max_rows"); v < 0 || v > 500 {
			return "--max-rows : valeur attendue entre 0 et 500 (0 : tous)"
		}
		if len(a.Pos) == 0 && a.Str("init_mission") == "" {
			return "report : indiquer des collectes (raw.json ou dossiers) ou --init-mission"
		}
	}
	return ""
}

// ------------------------------------------------------------------ aide

func mainHelp() string {
	var b strings.Builder
	b.WriteString("usage : gcpaudit [-h] [--version] [--no-color] [sous-commande] [options]\n\n")
	b.WriteString("Audit de configuration de sécurité d'un projet Google Cloud (lecture seule).\n\nSous-commandes :\n")
	for _, c := range commands() {
		fmt.Fprintf(&b, "  %-12s %s\n", c.name, c.help)
	}
	b.WriteString("\nSans argument : mode guidé. Avec des options mais sans sous-commande : « audit ». Exemples :\n" +
		"  gcpaudit                                  # mode guidé (menus), comme un double-clic\n" +
		"  gcpaudit --auth browser                   # connexion Google dans le navigateur\n" +
		"  gcpaudit --auth gcloud --project my-proj\n" +
		"  gcpaudit --auth key --key-file audit-sa.json --readonly-scope\n" +
		"  gcpaudit --impersonate auditor@my-proj.iam.gserviceaccount.com\n" +
		"  gcpaudit -p all                           # tous les projets visibles + synthèse index.html\n" +
		"  gcpaudit preflight -p my-proj             # droits / API manquants\n" +
		"  gcpaudit analyze gcpaudit-my-proj-*/raw.json --domain corp.com\n" +
		"  gcpaudit consolidate out/gcpaudit-*        # synthèse multi-projets\n" +
		"  gcpaudit report out/gcpaudit-* --template modele.docx --mission mission.json  # rapport Word\n" +
		"\ngcpaudit <sous-commande> --help : options détaillées.\n")
	return b.String()
}

func cmdHelp(c command) string {
	var b strings.Builder
	fmt.Fprintf(&b, "usage : gcpaudit %s [options]", c.name)
	switch {
	case strings.HasSuffix(c.pos, "*"):
		fmt.Fprintf(&b, " [%s ...]", strings.ToUpper(strings.TrimSuffix(c.pos, "*")))
	case c.pos != "":
		fmt.Fprintf(&b, " %s", strings.ToUpper(strings.TrimSuffix(c.pos, "+")))
		if strings.HasSuffix(c.pos, "+") {
			b.WriteString(" [...]")
		}
	}
	fmt.Fprintf(&b, "\n\n%s\n", c.help)
	groups := map[string][]opt{}
	var order []string
	for _, o := range append([]opt{helpOpt}, c.opts...) {
		g := o.group
		if g == "" {
			g = "options"
		}
		if _, ok := groups[g]; !ok {
			order = append(order, g)
		}
		groups[g] = append(groups[g], o)
	}
	sort.SliceStable(order, func(i, k int) bool { return order[i] == "options" && order[k] != "options" })
	for _, g := range order {
		fmt.Fprintf(&b, "\n%s :\n", g)
		for _, o := range groups[g] {
			n := strings.Join(o.names, ", ")
			if o.k == valueK || o.k == appendK {
				mv := o.metavar
				if mv == "" {
					mv = strings.ToUpper(o.dest)
				}
				if len(o.choices) > 0 {
					mv = "{" + strings.Join(o.choices, ",") + "}"
				}
				n += " " + mv
			}
			fmt.Fprintf(&b, "  %s\n      %s\n", n, o.help)
		}
	}
	return b.String()
}
