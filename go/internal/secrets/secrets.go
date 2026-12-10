// Package secrets : détection hors ligne de secrets en clair (portage de gcpaudit/secrets.py).
// Les motifs Python à référence arrière « (['"]?)V\1 » (absente de RE2) sont réécrits en alternation exacte
// « '(V)'|"(V)"|(V) » : même correspondance, même ordre de préférence ; la valeur est le premier groupe ayant
// participé. \b Python (Unicode) de tête : exprimé dans la regex par un caractère de contexte (voir pattern) ;
// \b de fin : vérifié à la main. Affectations : parcours linéaire (assignments). Coût linéaire en tout cas.
package secrets

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Classes Python (module re, motifs str : Unicode) absentes de RE2 qui est ASCII pour \s, \d, \w, \b.
// ws = caractères pour lesquels str.isspace() est vrai (Python 3.13).
const ws = `\t\n\x0b\x0c\r\x1c-\x1f \x{85}\x{a0}\x{1680}\x{2000}-\x{200a}\x{2028}\x{2029}\x{202f}\x{205f}\x{3000}`

// expand : \s -> [ws], \S -> [^ws], \d -> \p{Nd} ; [^\s...] -> [^ws...].
func expand(p string) string {
	p = strings.ReplaceAll(p, `[^\s`, `[^`+ws)
	p = strings.ReplaceAll(p, `\s`, `[`+ws+`]`)
	p = strings.ReplaceAll(p, `\S`, `[^`+ws+`]`)
	p = strings.ReplaceAll(p, `\d`, `\p{Nd}`)
	return p
}

func rx(p string) *regexp.Regexp { return regexp.MustCompile(expand(pyFold(p))) }

// pyFold : (?i) de re Python (motifs str) : « i » et « I » y équivalent aussi à « İ » (U+0130) et « ı »
// (U+0131), que le (?i) de RE2 ne replie pas (« ſ » et « K » sont repliés par les deux). Dans les portées
// insensibles à la casse, chaque lettre i/I hors classe devient [iIİı] et « İı » est ajouté aux classes
// qui contiennent i ou I (lettre ou plage, ex. A-Z). Constructions non prises en charge (groupes nommés,
// \Q, classes POSIX) : panique à l'initialisation.
func pyFold(p string) string {
	rs := []rune(p)
	var b strings.Builder
	stack := []bool{false} // insensibilité à la casse du groupe courant
	for k := 0; k < len(rs); k++ {
		ci := stack[len(stack)-1]
		switch r := rs[k]; r {
		case '\\':
			e := escapeEnd(rs, k)
			b.WriteString(string(rs[k : e+1]))
			k = e
		case '[':
			k = foldClass(&b, rs, k, ci)
		case '(':
			b.WriteRune(r)
			if k+1 < len(rs) && rs[k+1] == '?' {
				e := k + 2
				for e < len(rs) && strings.ContainsRune("imsU-", rs[e]) {
					e++
				}
				if e >= len(rs) || (rs[e] != ':' && rs[e] != ')') {
					panic("pyFold : construction non prise en charge : " + p)
				}
				neg := false
				for _, f := range rs[k+2 : e] {
					switch f {
					case '-':
						neg = true
					case 'i':
						ci = !neg
					}
				}
				b.WriteString(string(rs[k+1 : e+1]))
				if rs[e] == ')' { // (?flags) : jusqu'à la fin du groupe courant
					stack[len(stack)-1] = ci
					k = e
					continue
				}
				k = e
			}
			stack = append(stack, ci)
		case ')':
			b.WriteRune(r)
			if len(stack) > 1 {
				stack = stack[:len(stack)-1]
			}
		case 'i', 'I':
			if ci {
				b.WriteString("[iIİı]")
			} else {
				b.WriteRune(r)
			}
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// escapeEnd : dernier indice de l'échappement qui commence en rs[k] (\c ou \p{..}) ; panique sur les formes
// non prises en charge (\x, \Q, références numériques).
func escapeEnd(rs []rune, k int) int {
	if k+1 >= len(rs) || strings.ContainsRune("xQ0123456789", rs[k+1]) {
		panic("pyFold : échappement non pris en charge : " + string(rs))
	}
	e := k + 1
	if (rs[e] == 'p' || rs[e] == 'P') && e+1 < len(rs) && rs[e+1] == '{' {
		for e < len(rs) && rs[e] != '}' {
			e++
		}
	}
	return e
}

// foldClass : recopie la classe qui commence en rs[k] ; ajoute « İı » si elle contient i ou I et que la
// portée est insensible à la casse ; renvoie l'indice du « ] » fermant.
func foldClass(b *strings.Builder, rs []rune, k int, ci bool) int {
	e := k + 1
	if e < len(rs) && rs[e] == '^' {
		e++
	}
	if e < len(rs) && rs[e] == ']' { // « ] » en tête : littéral
		e++
	}
	hasI := false
	var prev rune = -1 // dernier caractère simple (début de plage possible)
	for ; e < len(rs) && rs[e] != ']'; e++ {
		switch c := rs[e]; {
		case c == '[' && e+1 < len(rs) && rs[e+1] == ':':
			panic("pyFold : classe POSIX non prise en charge : " + string(rs))
		case c == '\\':
			n := escapeEnd(rs, e)
			prev = -1
			if n == e+1 && !unicode.IsLetter(rs[n]) {
				prev = rs[n] // caractère échappé (\-, \., \]...)
			}
			e = n
		case c == '-' && prev >= 0 && e+1 < len(rs) && rs[e+1] != ']':
			n := e + 1
			if rs[n] == '\\' {
				if n = escapeEnd(rs, n); n != e+2 || unicode.IsLetter(rs[n]) {
					panic("pyFold : plage non prise en charge : " + string(rs))
				}
			}
			if lo, hi := prev, rs[n]; (lo <= 'i' && 'i' <= hi) || (lo <= 'I' && 'I' <= hi) {
				hasI = true
			}
			prev = -1
			e = n
		default:
			if c == 'i' || c == 'I' {
				hasI = true
			}
			prev = c
		}
	}
	if e >= len(rs) {
		panic("pyFold : classe non fermée : " + string(rs))
	}
	b.WriteString(string(rs[k:e]))
	if ci && hasI {
		b.WriteString("İı")
	}
	b.WriteRune(']')
	return e
}

type pattern struct {
	kind     string
	motif    string // expression Python réécrite pour RE2, sans le \b de tête
	lb, tb   bool   // \b Python (Unicode) en tête / en fin de motif
	valueG   int    // groupe renvoyé (équivalent de m.lastindex) ; 0 = correspondance entière
	valueAny bool   // valeur = premier groupe ayant participé (alternation '…' | "…" | nu)
	benignK  bool

	rx     *regexp.Regexp // motifs sans lb : le motif seul
	r0, rc *regexp.Regexp // motifs lb : \A(?:motif) et [^\p{L}\p{N}_](?:motif) (voir findAll)
}

// \b de tête (lb) : chaque motif lb commence par une lettre ASCII, donc \b Unicode en p <=> p = 0 ou rune
// précédente non-mot ; la frontière est exprimée dans la regex (findAll) : aucun candidat rejeté, coût linéaire.
//
// mysql\b[^\n]*\s(?-i:-p)  ==  mysql(?:[^\w\n][^\n]*)?\s(?-i:-p)  (\b après « mysql » : caractère suivant
// non mot, ou directement l'espace de \s qui n'est pas un caractère de mot).
var valuePatterns = compile([]pattern{
	{kind: "Clé privée PEM", motif: `-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----`},
	{kind: "Clé JSON de compte de service GCP", motif: `"type"\s*:\s*"service_account"`},
	{kind: "Clé d'API Google", lb: true, tb: true, motif: `AIza[0-9A-Za-z_\-]{35}`},
	{kind: "Jeton OAuth Google (ya29)", lb: true, motif: `ya29\.[0-9A-Za-z_\-]{20,}`},
	{kind: "Clé d'accès AWS", lb: true, tb: true, motif: `(?:AKIA|ASIA)[0-9A-Z]{16}`},
	{kind: "Jeton GitHub", lb: true, motif: `(?:ghp|gho|ghs|ghu|github_pat)_[0-9A-Za-z_]{30,}`},
	{kind: "Jeton GitLab", lb: true, motif: `glpat-[0-9A-Za-z_\-]{20,}`},
	{kind: "Jeton Slack", lb: true, motif: `xox[abposr]-[0-9A-Za-z\-]{10,}`},
	{kind: "Clé Stripe", lb: true, motif: `(?:sk|rk)_live_[0-9A-Za-z]{20,}`},
	{kind: "Clé SendGrid", lb: true, tb: true, motif: `SG\.[0-9A-Za-z_\-]{22}\.[0-9A-Za-z_\-]{43}`},
	{kind: "JWT", lb: true, motif: `eyJ[0-9A-Za-z_\-]{10,}\.eyJ[0-9A-Za-z_\-]{10,}\.[0-9A-Za-z_\-]{10,}`},
	{kind: "Chaîne de connexion avec mot de passe", valueG: 1, lb: true,
		motif: `(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqps?|mssql|sqlserver|ftp|https?)://` +
			`[^\s:/@'"]+:([^\s@'"$]{3,})@`},
	{kind: "Mot de passe en ligne de commande", valueAny: true, benignK: true,
		motif: `(?i)(?:sshpass\s+(?-i:-p)\s*|mysql(?:[^\p{L}\p{N}_\n][^\n]*)?\s(?-i:-p)|--password[= ]|PGPASSWORD=|` +
			`ConvertTo-SecureString\s+(?:-String\s+)?|-AsPlainText\s+-Force\s+-String\s+|` +
			`net\s+user\s+\S+\s+)(?:'(` + cmdValue + `)'|"(` + cmdValue + `)"|(` + cmdValue + `))`},
})

// cmdValue : valeur d'un mot de passe en ligne de commande (pas de tiret initial : option suivante).
const cmdValue = `[^\s'"$\-][^\s'"$]{3,}`

// compile : expressions de chaque motif.
func compile(ps []pattern) []pattern {
	for i := range ps {
		p := &ps[i]
		if p.lb {
			p.r0, p.rc = rx(`\A(?:`+p.motif+`)`), rx(`[^\p{L}\p{N}_](?:`+p.motif+`)`)
		} else {
			p.rx = rx(p.motif)
		}
	}
	return ps
}

// Affectations : portage de assignments() Python, équivalent linéaire de ASSIGN_RE.finditer. Dans une suite maximale
// [a, b) de caractères de nom, le nom capturé finit en b, « un mot-clé figure dans [p, b) » ne peut que cesser d'être
// vrai quand p avance et la queue « := valeur » ne dépend que de b : seule la première frontière de mot de la suite
// (à partir de la position courante) peut commencer une correspondance.
var (
	nameRun   = rx(`(?i)[A-Z0-9_.\-]+`)
	keywordRe = rx(`(?i)PASS(?:WORD|WD)?|PWD|SECRET|TOKEN|API[_\-]?KEY|ACCESS[_\-]?KEY|PRIVATE[_\-]?KEY|` +
		`CLIENT[_\-]?SECRET|CREDENTIALS?|AUTH`)
	// \s*[:=]\s*(['"]?)([^\s'"]{6,})\1 ancrée, \1 réécrite en alternation (valeur : groupes 1 à 3)
	assignTail = rx(`(?i)\A\s*[:=]\s*(?:'([^\s'"]{6,})'|"([^\s'"]{6,})"|([^\s'"]{6,}))`)
)

// assignments : (nom, valeur) de chaque affectation, dans l'ordre et avec les mêmes bornes que ASSIGN_RE.finditer.
func assignments(text string) [][2]string {
	var out [][2]string
	pos := 0
	for _, run := range nameRun.FindAllStringIndex(text, -1) {
		a, b := run[0], run[1]
		if b <= pos {
			continue
		}
		p := max(a, pos) // première frontière de mot de la suite à partir de max(a, pos), avant b
		for p < b && !boundary(text, p) {
			p = nextRune(text, p)
		}
		if p >= b || !keywordRe.MatchString(text[p:b]) {
			continue
		}
		t := assignTail.FindStringSubmatchIndex(text[b:])
		if t == nil {
			continue
		}
		out = append(out, [2]string{text[p:b], firstGroup(text[b:], t, 1)})
		pos = b + t[1]
	}
	return out
}

var nameRe = rx(`(?i)(pass(word|wd)?|pwd|secret|token|api[_\-]?key|apikey|private[_\-]?key|credential|` +
	`access[_\-]?key|client[_\-]?secret|conn(ection)?[_\-]?str|dsn|auth)`)

// nameKeyword, nameQualifier : NAME_KEYWORD, NAME_QUALIFIER (\Z Python : \z).
var (
	nameKeyword = rx(`(?i)(?:pass(?:word|wd|phrase)?|pwd|secret|token|api[_\-]?key|apikey|private[_\-]?key|` +
		`credentials?|access[_\-]?key|client[_\-]?secret|conn(?:ection)?[_\-]?str(?:ing)?|dsn|auth)` +
		`s?(?:[^a-z]|\z)`)
	nameQualifier = rx(`(?i)(?:^|[_.\-])(?:domain|ids?|algo(?:rithm)?|provider|issuer|url|uri|endpoint|` +
		`host|name|user(?:name)?|version|type|mode|method|scheme|scopes?|audience|path|file|dir|` +
		`region|project|enabled|disabled|ttl|timeout|expiry|length)\z`)
)

// designatesSecret : designates_secret : le nom désigne le secret lui-même, pas un attribut du secret ni autre chose.
func designatesSecret(name string) bool {
	return nameKeyword.MatchString(name) && !nameQualifier.MatchString(name)
}

// \w Python (Unicode) : lettres, chiffres, soulignés ; \d : chiffres décimaux Unicode.
var benignRe = rx(`(?i)^(true|false|yes|no|none|null|changeme|\*+|x+|<.*>|\$\{?.*|\$\(.*|%.*%|projects/.+/secrets/.+|` +
	`sm://.*|secret(s)?manager.*|https?://[^@]*|/[\p{L}\p{N}_/.\-]+|\d{1,6}|[\p{L}\p{N}_.\-]+\.(txt|json|pem|key))$`)

// isWord : caractère de mot au sens de re Python (str.isalnum() ou « _ »).
func isWord(r rune) bool { return r == '_' || unicode.IsLetter(r) || unicode.IsNumber(r) }

// boundary : \b Python à la position i (octets) de text.
func boundary(text string, i int) bool {
	before, after := false, false
	if i > 0 {
		r, _ := utf8.DecodeLastRuneInString(text[:i])
		before = isWord(r)
	}
	if i < len(text) {
		r, _ := utf8.DecodeRuneInString(text[i:])
		after = isWord(r)
	}
	return before != after
}

func benign(v string) bool {
	if benignRe.MatchString(pyStrip(v)) {
		return true
	}
	seen := map[rune]bool{}
	for _, r := range v {
		seen[r] = true
	}
	return len(seen) < 4
}

// domainRe, secretRefRe, headerName (fullmatch Python : ancrées), secretRefWord, endsSecret, endsHeader : DOMAIN,
// SECRET_REF, HEADER_NAME, SECRET_REF_WORD, ENDS_SECRET, ENDS_HEADER.
var (
	domainRe = rx(`^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+(?:` +
		`com|net|org|io|app|dev|cloud|google|internal|local|fr|eu|de|be|ch|lu|uk|nl|es|it|co|ai|me|info|biz)$`)
	secretRefRe = rx(`^[a-z][a-z0-9]*(?:[_-][a-z][a-z0-9]*)+$`)
	// SECRET_REF_WORD (\Z Python : $ sans drapeau m)
	secretRefWord = rx(`(?:^|[_-])(?:password|passwd|pwd|pass|token|key|secret|credential|cred|apikey)s?(?:[_-]|$)`)
	endsSecret    = rx(`(?i)secrets?\z`)
	endsHeader    = rx(`(?i)(?:^|[_.\-])headers?\z`)
	headerName    = rx(`(?i)^[a-z]+(?:-[a-z]+)*$`)
)

// namedBenign : _named_benign : valeur qui ne peut pas être le secret que le nom désigne.
func namedBenign(name, v string) bool {
	if benign(v) {
		return true
	}
	s := strings.TrimRight(pyStrip(v), ");,")
	return domainRe.MatchString(s) ||
		(endsSecret.MatchString(name) && secretRefRe.MatchString(s) && secretRefWord.MatchString(s)) ||
		(endsHeader.MatchString(name) && headerName.MatchString(s))
}

// pyStrip : str.strip() Python (mêmes caractères que str.isspace()).
func pyStrip(s string) string { return strings.TrimFunc(s, isPySpace) }

func isPySpace(r rune) bool {
	switch {
	case r >= '\t' && r <= '\r', r >= 0x1c && r <= 0x20, r == 0x85, r == 0xa0, r == 0x1680,
		r >= 0x2000 && r <= 0x200a, r == 0x2028, r == 0x2029, r == 0x202f, r == 0x205f, r == 0x3000:
		return true
	}
	return false
}

// Hit : (type, valeur).
type Hit struct{ Kind, Value string }

// findAll : équivalent de re.finditer (positions en octets ; loc[0] : début de la correspondance Python).
// Motifs lb : à partir de pos > 0, rc = [^\p{L}\p{N}_](?:motif) est cherchée dans text[pos-w:] (w : largeur de la
// rune qui précède pos) et la correspondance commence après ce caractère de contexte ; en début de texte, r0 =
// \A(?:motif) est tentée une fois avant rc. tb (\b de fin, motifs de longueur fixe) : vérifié à la main ; en cas de
// rejet, le balayage reprend au caractère suivant le début, comme re.finditer (coût borné par la longueur du motif).
func findAll(p *pattern, text string) [][]int {
	var out [][]int
	pos := 0
	for pos <= len(text) {
		var loc []int
		switch {
		case !p.lb:
			loc = shift(p.rx.FindStringSubmatchIndex(text[pos:]), pos)
		case pos == 0:
			if loc = p.r0.FindStringSubmatchIndex(text); loc == nil {
				loc = afterContext(p.rc, text, 0)
			}
		default:
			_, w := utf8.DecodeLastRuneInString(text[:pos])
			loc = afterContext(p.rc, text, pos-w)
		}
		if loc == nil {
			break
		}
		if p.tb && !boundary(text, loc[1]) {
			pos = nextRune(text, loc[0])
			continue
		}
		out = append(out, loc)
		if loc[1] > loc[0] {
			pos = loc[1]
		} else {
			pos = nextRune(text, loc[1])
		}
	}
	return out
}

// afterContext : correspondance de rc dans text[base:], début ramené après le caractère de contexte.
func afterContext(rc *regexp.Regexp, text string, base int) []int {
	loc := shift(rc.FindStringSubmatchIndex(text[base:]), base)
	if loc != nil {
		loc[0] = nextRune(text, loc[0])
	}
	return loc
}

// shift : indices d'une correspondance dans text[base:] ramenés à text.
func shift(loc []int, base int) []int {
	for i := range loc {
		if loc[i] >= 0 {
			loc[i] += base
		}
	}
	return loc
}

// nextRune : position de la rune suivante (i + 1 en fin de texte).
func nextRune(text string, i int) int {
	_, n := utf8.DecodeRuneInString(text[min(i, len(text)):])
	return i + max(n, 1)
}

func group(text string, loc []int, g int) string {
	if loc[2*g] < 0 {
		return ""
	}
	return text[loc[2*g]:loc[2*g+1]]
}

// firstGroup : premier groupe (à partir de from) ayant participé à la correspondance.
func firstGroup(text string, loc []int, from int) string {
	for g := from; 2*g+1 < len(loc); g++ {
		if loc[2*g] >= 0 {
			return text[loc[2*g]:loc[2*g+1]]
		}
	}
	return ""
}

// ScanText : secrets trouvés dans un texte libre (script, valeur de métadonnée).
func ScanText(text string) []Hit {
	if text == "" {
		return nil
	}
	var out []Hit
	seen := map[Hit]bool{}
	for _, p := range valuePatterns {
		for _, loc := range findAll(&p, text) {
			val := group(text, loc, p.valueG)
			if p.valueAny {
				val = firstGroup(text, loc, 1)
			}
			if p.benignK && benign(val) {
				continue
			}
			h := Hit{p.kind, val}
			if !seen[h] {
				seen[h] = true
				out = append(out, h)
			}
		}
	}
	for _, nv := range assignments(text) {
		name, val := nv[0], nv[1]
		if !designatesSecret(name) || namedBenign(name, val) {
			continue
		}
		dup := false
		for _, h := range out {
			if strings.Contains(h.Value, val) {
				dup = true
				break
			}
		}
		if dup {
			continue
		}
		h := Hit{"Affectation " + name, val}
		if !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	return out
}

// ScanKV : variable d'environnement / métadonnée nom=valeur (value déjà convertie par str(), "" si None).
func ScanKV(name, value string) []Hit {
	hits := ScanText(value)
	if len(hits) == 0 && nameRe.MatchString(name) && designatesSecret(name) && utf8.RuneCountInString(value) >= 6 &&
		!namedBenign(name, value) {
		hits = append(hits, Hit{"Variable au nom sensible « " + name + " »", value})
	}
	return hits
}
