// Package i18n : langue du rapport Word (--lang), portage de gcpaudit/i18n.py.
//
// Le français est la langue de référence : les textes sont écrits en français dans le code, et le catalogue anglais
// (en_gen.go, généré depuis gcpaudit/i18n_en.py) est indexé par le texte français (modèle str.format : paramètres
// nommés pour le rapport, positionnels pour les constats). Sans traduction, le texte français est conservé et noté
// dans Missing.
package i18n

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"gcpaudit/internal/j"
	"gcpaudit/internal/plain"
	"gcpaudit/internal/themes"
)

var Langs = []string{"fr", "en"}

var months = map[string][]string{
	"fr": {"janvier", "février", "mars", "avril", "mai", "juin", "juillet", "août", "septembre", "octobre", "novembre", "décembre"},
	"en": {"January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"},
}

// ThemeText : textes d'un thème dans une langue.
type ThemeText struct {
	Title        string
	StrongTitles []string
	Where        string
	Risk         string
	Rec          string
	RecText      string
	Gaps         map[string]string
}

// NormalText : fonctionnement attendu d'un thème dans une langue : texte de base, phrases ajoutées dans l'ordre du
// thème (themes.Normal).
type NormalText struct {
	Base string
	By   []string
}

type Tr struct {
	Lang    string
	en      bool
	Missing map[string]bool
}

// New : traducteur ; erreur pour une langue non prise en charge.
func New(lang string) (*Tr, error) {
	if !j.Contains(Langs, lang) {
		return nil, fmt.Errorf("langue non prise en charge : %s (parmi %s)", lang, strings.Join(Langs, ", "))
	}
	return &Tr{Lang: lang, en: lang == "en", Missing: map[string]bool{}}, nil
}

// FR : traducteur français (référence).
func FR() *Tr { t, _ := New("fr"); return t }

func (t *Tr) IsFR() bool { return !t.en }

// formatNamed : str.format(**kw) Python (paramètres {nom}, accolades doublées).
func formatNamed(s string, kv []any) string {
	m := map[string]string{}
	for i := 0; i+1 < len(kv); i += 2 {
		m[kv[i].(string)] = j.Py(kv[i+1])
	}
	return format(s, func(name string) string { return m[name] })
}

func format(s string, get func(string) string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '{' && i+1 < len(s) && s[i+1] == '{':
			b.WriteByte('{')
			i++
		case c == '}' && i+1 < len(s) && s[i+1] == '}':
			b.WriteByte('}')
			i++
		case c == '{':
			k := strings.IndexByte(s[i:], '}')
			if k < 0 {
				b.WriteString(s[i:])
				return b.String()
			}
			b.WriteString(get(s[i+1 : i+k]))
			i += k
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// T : texte du rapport (modèle français), paramètres nommés : T("… {n} …", "n", 3).
func (t *Tr) T(s string, kv ...any) string {
	if t.en {
		if x, ok := enReport[s]; ok {
			s = x
		} else {
			t.Missing[s] = true
		}
	}
	if len(kv) == 0 {
		return s
	}
	return formatNamed(s, kv)
}

// MissingSorted : textes laissés en français.
func (t *Tr) MissingSorted() []string {
	var out []string
	for k := range t.Missing {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Plural : « 1 projet » / « 2 projets » (français : n ≤ 1 au singulier ; anglais : n == 1).
func (t *Tr) Plural(n int, one, many string) string {
	if !t.en {
		if n <= 1 {
			return fmt.Sprintf("%d %s", n, one)
		}
		return fmt.Sprintf("%d %s", n, many)
	}
	if n == 1 {
		return fmt.Sprintf("%d %s", n, t.T(one))
	}
	return fmt.Sprintf("%d %s", n, t.T(many))
}

// Join : « a, b et c » / « a, b and c ».
func (t *Tr) Join(items []string) string {
	switch len(items) {
	case 0:
		return ""
	case 1:
		return items[0]
	}
	return strings.Join(items[:len(items)-1], ", ") + t.T(" et ") + items[len(items)-1]
}

// Date : « 10 décembre 2026 », « 1er décembre 2026 » / « 10 December 2026 » ; texte inchangé s'il ne commence pas
// par une date ISO (date.fromisoformat Python).
func (t *Tr) Date(s string) string {
	d, ok := FromISOFormat(j.Head(s, 10))
	if !ok {
		return s
	}
	if !t.en && d.Day() == 1 {
		return fmt.Sprintf("1er %s %d", months[t.Lang][d.Month()-1], d.Year())
	}
	return fmt.Sprintf("%d %s %d", d.Day(), months[t.Lang][d.Month()-1], d.Year())
}

// FromISOFormat : date.fromisoformat de CPython (≥ 3.11) : AAAA-MM-JJ, AAAAMMJJ, semaine ISO AAAA-Www[-J] ou
// AAAAWww[J] ; longueur de 7, 8 ou 10 octets (UTF-8) ; ce qui suit une date complète est ignoré, comme en C
// (« 2026120100 ») ; année de 1 à 9999.
func FromISOFormat(s string) (time.Time, bool) {
	n := len(s)
	if n != 7 && n != 8 && n != 10 {
		return time.Time{}, false
	}
	at := func(i int) byte { // fin de chaîne : octet nul, comme le tampon C
		if i < n {
			return s[i]
		}
		return 0
	}
	digits := func(p, k int) (int, bool) {
		v := 0
		for i := p; i < p+k; i++ {
			c := at(i)
			if c < '0' || c > '9' {
				return 0, false
			}
			v = v*10 + int(c-'0')
		}
		return v, true
	}
	year, ok := digits(0, 4)
	if !ok {
		return time.Time{}, false
	}
	p := 4
	sep := at(p) == '-'
	if sep {
		p++
	}
	if at(p) == 'W' {
		week, ok := digits(p+1, 2)
		if !ok {
			return time.Time{}, false
		}
		p += 3
		day := 1
		if p < n {
			if sep {
				if at(p) != '-' {
					return time.Time{}, false
				}
				p++
			}
			if day, ok = digits(p, 1); !ok {
				return time.Time{}, false
			}
		}
		return isoWeekDate(year, week, day)
	}
	month, ok := digits(p, 2)
	if !ok {
		return time.Time{}, false
	}
	p += 2
	if sep {
		if at(p) != '-' {
			return time.Time{}, false
		}
		p++
	}
	day, ok := digits(p, 2)
	if !ok {
		return time.Time{}, false
	}
	return civilDate(year, month, day)
}

// civilDate : datetime.date(year, month, day) (ValueError -> false).
func civilDate(y, m, d int) (time.Time, bool) {
	if y < 1 || y > 9999 || m < 1 || m > 12 || d < 1 {
		return time.Time{}, false
	}
	t := time.Date(y, time.Month(m), d, 0, 0, 0, 0, time.UTC)
	if t.Day() != d {
		return time.Time{}, false
	}
	return t, true
}

// isoWeekDate : iso_to_ymd de CPython (année ISO, semaine 1 à 52, ou 53 si l'année en compte 53, jour 1 à 7).
func isoWeekDate(y, w, d int) (time.Time, bool) {
	if y < 1 || y > 9999 {
		return time.Time{}, false
	}
	jan1 := time.Date(y, 1, 1, 0, 0, 0, 0, time.UTC)
	first := (int(jan1.Weekday()) + 6) % 7 // 0 : lundi
	if w <= 0 || w >= 53 {
		leap := y%4 == 0 && (y%100 != 0 || y%400 == 0)
		if w != 53 || !(first == 3 || (first == 2 && leap)) {
			return time.Time{}, false
		}
	}
	if d <= 0 || d >= 8 {
		return time.Time{}, false
	}
	monday := jan1.AddDate(0, 0, -first)
	if first > 3 {
		monday = monday.AddDate(0, 0, 7)
	}
	t := monday.AddDate(0, 0, (w-1)*7+d-1)
	if t.Year() < 1 || t.Year() > 9999 {
		return time.Time{}, false
	}
	return t, true
}

// Theme : textes d'un thème dans la langue du rapport.
func (t *Tr) Theme(th *themes.Theme) ThemeText {
	if t.en {
		return enThemes[th.ID]
	}
	x := ThemeText{Title: th.Title, Where: th.Where, Risk: th.Risk, Rec: th.Rec, RecText: th.RecText,
		Gaps: map[string]string{}}
	for _, s := range th.Strong {
		x.StrongTitles = append(x.StrongTitles, s.Title)
	}
	for _, g := range th.Gaps {
		x.Gaps[g.ID] = g.Label
	}
	return x
}

// ThemeTitle : titre adapté aux contrôles en écart.
func (t *Tr) ThemeTitle(th *themes.Theme, failed []string) string {
	x := t.Theme(th)
	f := j.SetOf(failed...)
	for i, s := range th.Strong {
		for _, id := range s.IDs {
			if f.Has(id) {
				return x.StrongTitles[i]
			}
		}
	}
	return x.Title
}

// GapLabels : libellés des écarts relevés, dans l'ordre du thème.
func (t *Tr) GapLabels(th *themes.Theme, failed []string) []string {
	x := t.Theme(th)
	f := j.SetOf(failed...)
	var out []string
	for _, g := range th.Gaps {
		if f.Has(g.ID) {
			out = append(out, x.Gaps[g.ID])
		}
	}
	return out
}

// Level : niveau de sécurité global (« Faible » : Weak, alors que le risque « Faible » est Low).
func (t *Tr) Level(level string) string {
	if t.en {
		if x, ok := enLevels[level]; ok {
			return x
		}
	}
	return level
}

func (t *Tr) Strength(phrase string) string { return lookup(t.en, enStrengths, phrase) }

func (t *Tr) Section(sid, name string) string {
	if t.en {
		if x, ok := enSections[sid]; ok {
			return x
		}
	}
	return name
}

func lookup(en bool, m map[string]string, s string) string {
	if en {
		if x, ok := m[s]; ok {
			return x
		}
	}
	return s
}

// Message : message d'un thème (themes.Messages) : première phrase de sa vulnérabilité, en gras.
func (t *Tr) Message(th *themes.Theme) string {
	if t.en {
		return enMessages[th.ID]
	}
	return themes.Messages[th.ID]
}

// Normal : fonctionnement normal d'un thème (themes.Normals) : texte de base, puis la phrase de chaque groupe de
// contrôles dont l'un est en écart (un paragraphe chacun).
func (t *Tr) Normal(th *themes.Theme, failed []string) []string {
	n := themes.Normals[th.ID]
	texts := []string{n.Base}
	for _, b := range n.By {
		texts = append(texts, b.Title)
	}
	if t.en {
		texts = append([]string{enNormals[th.ID].Base}, enNormals[th.ID].By...)
	}
	f := j.SetOf(failed...)
	out := []string{texts[0]}
	for i, b := range n.By {
		for _, id := range b.IDs {
			if f.Has(id) {
				out = append(out, texts[i+1])
				break
			}
		}
	}
	return out
}

// Prose : (écart, situation attendue, mesure) d'un point de contrôle rédigés en phrases (themes.Prose) ; false pour un
// contrôle hors thème.
func (t *Tr) Prose(id string) (themes.ProseText, bool) {
	if t.en {
		x, ok := enProse[id]
		return x, ok
	}
	x, ok := themes.Prose[id]
	return x, ok
}

var numberWords = [2][]string{{"deux", "trois", "quatre", "cinq", "six", "sept", "huit", "neuf"},
	{"two", "three", "four", "five", "six", "seven", "eight", "nine"}}

// Number : nombre de deux à neuf en lettres (« trois autres écarts »), sinon en chiffres.
func (t *Tr) Number(n int) string {
	if n < 2 || n > 9 {
		return strconv.Itoa(n)
	}
	if t.en {
		return numberWords[1][n-2]
	}
	return numberWords[0][n-2]
}

// elide : premières lettres devant lesquelles « de » s'élide.
const elide = "aàâeéèêëiîïoôuùûyh"

// De : « … de » suivi d'une proposition infinitive : élidé en « d' » devant une voyelle ou un h (français).
func (t *Tr) De(lead, x string) string {
	first := strings.TrimLeft(x, "*")
	if !t.en && strings.HasSuffix(lead, " de ") && first != "" {
		c, _ := utf8.DecodeRuneInString(first)
		if strings.ContainsRune(elide, unicode.ToLower(c)) {
			return lead[:len(lead)-3] + "d'" + x
		}
	}
	return lead + x
}

// Infinitives : propositions infinitives coordonnées, la préposition (« de », « à ») répétée devant chacune sauf la
// première en français : « supprimer a, de réduire b et d'appliquer c » ; en anglais, sans préposition.
func (t *Tr) Infinitives(xs []string, prep string) string {
	if t.en || len(xs) < 2 {
		return t.Join(xs)
	}
	out := []string{xs[0]}
	for _, x := range xs[1:] {
		if prep == "de" {
			out = append(out, t.De(" de ", x)[1:])
		} else {
			out = append(out, prep+" "+x)
		}
	}
	return t.Join(out)
}

// PassTitle : titre d'un contrôle conforme formulé positivement (themes.PassTitles).
func (t *Tr) PassTitle(id, frText string) string {
	if !t.en {
		return frText
	}
	if x, ok := enPassTitles[id]; ok {
		return x
	}
	return frText
}

// Check : titre, justification ou remédiation d'un contrôle.
func (t *Tr) Check(id, field, frText string) string {
	if !t.en {
		return frText
	}
	x, ok := enChecks[id]
	if !ok {
		return frText
	}
	switch field {
	case "title":
		return x[0]
	case "rationale":
		return x[1]
	}
	return x[2]
}

type obsTpl struct {
	re   *regexp.Regexp
	en   string
	semi bool
}

var (
	obsOnce sync.Once
	obsList []obsTpl
	phRe    = regexp.MustCompile(`(\{\d+\})`)
)

// templateRe : modèle de constat (« {0}/{1} cluster(s) sans CMEK ») -> expression régulière (groupes paresseux).
func templateRe(t string) *regexp.Regexp {
	s := strings.ReplaceAll(strings.ReplaceAll(t, "{{", "\x00"), "}}", "\x01")
	var b strings.Builder
	last := 0
	lit := func(x string) {
		b.WriteString(regexp.QuoteMeta(strings.ReplaceAll(strings.ReplaceAll(x, "\x00", "{"), "\x01", "}")))
	}
	for _, m := range phRe.FindAllStringIndex(s, -1) {
		lit(s[last:m[0]])
		b.WriteString("(.*?)")
		last = m[1]
	}
	lit(s[last:])
	return regexp.MustCompile(`(?s)^` + b.String() + `$`)
}

// formatPos : str.format(*groupes) Python.
func formatPos(s string, args []string) string {
	return format(s, func(name string) string {
		i, err := strconv.Atoi(name)
		if err != nil || i >= len(args) {
			return ""
		}
		return args[i]
	})
}

// verbsFR : verbe accordé avec le nom marqué qui le précède immédiatement (français) : pluriel -> singulier.
var verbsFR = [][2]string{{" peuvent ", " peut "}, {" sont ", " est "}, {" ont ", " a "}}

// pluralMark : marque de pluriel d'un constat produit par un contrôle (« 3 clé(s) active(s) », « 4 principal(aux) »).
var pluralMark = regexp.MustCompile(`[\p{L}\p{N}_]\((s|es|x|aux|ies)\)`)

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// wordish : caractère qui colle un nombre à un identifiant (« europe-west1 », « v1.2 », « a/3 »).
func wordish(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsNumber(r) || strings.ContainsRune("_./-", r)
}

// lastCount : dernier nombre isolé de s[start:end] (entier, ou fraction « 2/5 » dont compte le numérateur), -1 sans
// nombre : ni précédé ni suivi d'une lettre, d'un chiffre, de « _ », « . », « / » ou « - ».
func lastCount(s string, start, end int) int {
	n, i := -1, start
	for i < end {
		if !isDigit(s[i]) {
			i++
			continue
		}
		if i > 0 {
			if prev, _ := utf8.DecodeLastRuneInString(s[:i]); wordish(prev) {
				i++
				continue
			}
		}
		k := i
		for k < end && isDigit(s[k]) {
			k++
		}
		jEnd := k
		if k+1 < end && s[k] == '/' && isDigit(s[k+1]) {
			k++
			for k < end && isDigit(s[k]) {
				k++
			}
		}
		if next, _ := utf8.DecodeRuneInString(s[k:end]); k == end || !wordish(next) {
			n, _ = strconv.Atoi(s[i:jEnd])
		}
		if k > i {
			i = k
		} else {
			i++
		}
	}
	return n
}

// Agree : accorde les marques de pluriel d'un constat sur le nombre qui les précède dans le même fragment (« ; ») :
// « 1 clé(s) active(s) » -> « 1 clé active », « 4 principal(aux) » -> « 4 principaux », « 3 identity(ies) » ->
// « 3 identities », « 1 principal(aux) peuvent » -> « 1 principal peut » (verbsFR) ; singulier pour 0 et 1 en français, pour 1 en anglais. Une marque sans nombre
// devant elle est gardée.
func Agree(s string, fr bool) string {
	var b strings.Builder
	last := 0
	for _, m := range pluralMark.FindAllStringSubmatchIndex(s, -1) {
		n := lastCount(s, strings.LastIndex(s[:m[0]], ";")+1, m[0])
		if n < 0 {
			continue
		}
		one := n == 1
		if fr {
			one = n <= 1
		}
		mark := s[m[2]:m[3]]
		head := s[last : m[2]-1] // jusqu'au caractère qui précède « ( », compris
		switch mark {
		case "aux":
			if !one {
				head = strings.TrimSuffix(head, "al") + "aux"
			}
			b.WriteString(head)
		case "ies":
			if !one {
				head = strings.TrimSuffix(head, "y") + "ies"
			}
			b.WriteString(head)
		default:
			b.WriteString(head)
			if !one {
				b.WriteString(mark)
			}
		}
		last = m[1]
		if one && fr {
			for _, v := range verbsFR {
				if strings.HasPrefix(s[last:], v[0]) {
					b.WriteString(v[1])
					last += len(v[0])
					break
				}
			}
		}
	}
	b.WriteString(s[last:])
	return b.String()
}

// Observed : constat d'un contrôle (texte produit par le moteur) : modèle entier, sinon fragments « ; » ; marques de
// pluriel accordées (Agree).
func (t *Tr) Observed(s string) string {
	if !t.en || s == "" {
		if s == "" {
			return s
		}
		return Agree(s, true)
	}
	obsOnce.Do(func() {
		for _, x := range enObserved {
			obsList = append(obsList, obsTpl{templateRe(x[0]), x[1], strings.Contains(x[0], " ; ")})
		}
	})
	// constat composé (« a ; b ») : un modèle qui commence par {0} ne doit pas absorber les autres fragments
	whole, ok := t.observed1(s, strings.Contains(s, " ; "))
	if !ok {
		parts := strings.Split(s, " ; ")
		for i, p := range parts {
			if x, ok := t.observed1(p, false); ok && x != "" {
				parts[i] = x
			}
		}
		whole = strings.Join(parts, "; ")
	}
	return t.Typo(Agree(whole, false))
}

func (t *Tr) observed1(s string, composite bool) (string, bool) {
	for _, o := range obsList {
		if composite && !o.semi {
			continue
		}
		if m := o.re.FindStringSubmatch(s); m != nil {
			args := make([]string, len(m)-1)
			for i, g := range m[1:] {
				if x, ok := enValues[g]; ok {
					g = x
				}
				args[i] = g
			}
			return formatPos(o.en, args), true
		}
	}
	return "", false
}

// CvssFactor : facteur du score CVSS environnemental (« métriques : raison ») mis en forme pour le rapport :
// « raison (métriques) ». La raison est traduite si elle vient de l'outil (règle de contexte, projet hors
// production) ; une justification de l'auditeur est gardée telle quelle.
func (t *Tr) CvssFactor(s string) string {
	metrics, why, ok := strings.Cut(s, " : ")
	if !ok {
		return t.Typo(s)
	}
	if t.en {
		en, found := enCvssFactors[why]
		if !found {
			for _, x := range enCvssFactorTemplates {
				if m := templateRe(x[0]).FindStringSubmatch(why); m != nil {
					args := make([]string, len(m)-1)
					for i, g := range m[1:] {
						if v, ok := enValues[g]; ok {
							g = v
						}
						args[i] = g
					}
					en, found = formatPos(x[1], args), true
					break
				}
			}
		}
		if found {
			why = en
		}
	}
	return t.Typo(why + " (" + metrics + ")")
}

// Typo : typographie anglaise des valeurs restées en français (remplacements successifs, comme Python).
func (t *Tr) Typo(s string) string {
	if !t.en {
		return s
	}
	for _, r := range [][2]string{{" : ", ": "}, {" ; ", "; "}, {"« ", "“"}, {" »", "”"}} {
		s = strings.ReplaceAll(s, r[0], r[1])
	}
	return s
}

// Column : en-tête d'une colonne : en clair pour une colonne au nom technique (plain ; anglais : catalogue).
func (t *Tr) Column(k string) string {
	if !t.en {
		return plain.Header(k)
	}
	return lookup(true, enColumns, k)
}

var seps = [][2]string{{" | ", " | "}, {" ; ", "; "}, {", ", ", "}, {" → ", " → "}}

// Value : valeur de cellule : correspondance exacte, sinon fragment par fragment (« | », « ; », « , », « → »).
func (t *Tr) Value(v string) string {
	if !t.en {
		return v
	}
	return t.Typo(value(v, 0))
}

// SplitOutside : fragments de v séparés par sep, hors parenthèses : « a (b, c), d » -> [« a (b, c) », « d »].
func SplitOutside(v, sep string) []string { return plain.SplitOutside(v, sep) }

// value : une ligne à la fois (liste d'éléments un par ligne) ; séparateurs hors parenthèses d'abord (« x →
// libellé (a, b) » garde le libellé entier, traduit tel quel), sinon, à défaut, n'importe où (« CVE-1 (9.8,
// réseau) »).
func value(v string, level int) string {
	if x, ok := enValues[v]; ok {
		return x
	}
	if strings.Contains(v, "\n") {
		lines := strings.Split(v, "\n")
		for k, x := range lines {
			lines[k] = value(x, level)
		}
		return strings.Join(lines, "\n")
	}
	for i := level; i < len(seps); i++ {
		if parts := SplitOutside(v, seps[i][0]); len(parts) > 1 {
			for k, p := range parts {
				parts[k] = value(p, i+1)
			}
			return strings.Join(parts, seps[i][1])
		}
	}
	for i := level; i < len(seps); i++ {
		if strings.Contains(v, seps[i][0]) {
			parts := strings.Split(v, seps[i][0])
			for k, p := range parts {
				parts[k] = value(p, i+1)
			}
			return strings.Join(parts, seps[i][1])
		}
	}
	return affix(v)
}

var (
	affixOnce          sync.Once
	prefixes, suffixes []string
)

// affix : préfixe (« état … », clé finissant par une espace) ou suffixe (« … (groupe) », clé commençant par une
// espace) connu, le plus long d'abord.
func affix(v string) string {
	affixOnce.Do(func() {
		keys := make([]string, 0, len(enValues))
		for k := range enValues {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(a, b int) bool {
			la, lb := j.RuneLen(keys[a]), j.RuneLen(keys[b])
			if la != lb {
				return la > lb
			}
			return keys[a] < keys[b]
		})
		for _, k := range keys {
			if strings.TrimSpace(k) == "" {
				continue
			}
			if strings.HasSuffix(k, " ") {
				prefixes = append(prefixes, k)
			}
			if strings.HasPrefix(k, " ") {
				suffixes = append(suffixes, k)
			}
		}
	})
	for _, k := range prefixes {
		if strings.HasPrefix(v, k) && len(v) > len(k) {
			return enValues[k] + v[len(k):]
		}
	}
	for _, k := range suffixes {
		if strings.HasSuffix(v, k) && len(v) > len(k) {
			return v[:len(v)-len(k)] + enValues[k]
		}
	}
	return v
}
