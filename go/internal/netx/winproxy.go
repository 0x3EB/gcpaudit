package netx

// Fonctions portables du proxy système Windows (portage de gcpaudit/winproxy.py : first_proxy, bypassed),
// testées sur toutes les plates-formes ; l'appel à WinHTTP est dans proxy_windows.go.

import (
	"net/url"
	"strings"
	"unicode"
)

// pyStrip : str.strip() Python (espaces Unicode, plus les séparateurs \x1c à \x1f).
func pyStrip(s string) string {
	return strings.TrimFunc(s, func(r rune) bool { return unicode.IsSpace(r) || r >= 0x1c && r <= 0x1f })
}

// firstProxy : liste WinHTTP / registre (« h:p », « h1:p;h2:p », « http=h:p;https=h:p », « PROXY h:p; DIRECT »)
// -> URL http:// du premier proxy pour le schéma, "" si DIRECT ou vide (first_proxy Python).
func firstProxy(spec, scheme string) string {
	spec = pyStrip(spec)
	if spec == "" {
		return ""
	}
	var parts []string
	for _, p := range strings.Split(strings.ReplaceAll(spec, " ", ";"), ";") {
		if p = pyStrip(p); p != "" {
			parts = append(parts, p)
		}
	}
	byScheme := false
	for _, p := range parts {
		if strings.Contains(p, "=") {
			byScheme = true
			break
		}
	}
	if byScheme {
		by := map[string]string{}
		for _, p := range parts {
			if k, v, ok := strings.Cut(p, "="); ok {
				k = strings.ToLower(pyStrip(k))
				if _, dup := by[k]; !dup {
					by[k] = pyStrip(v)
				}
			}
		}
		pick := by[scheme]
		if pick == "" {
			pick = by["http"]
		}
		parts = nil
		if pick != "" {
			parts = []string{pick}
		}
	}
	for _, p := range parts {
		switch strings.ToUpper(p) {
		case "PROXY", "DIRECT", "HTTPS":
			continue
		}
		if !strings.Contains(p, "://") {
			p = "http://" + p
		}
		return p
	}
	return ""
}

// bypassed : liste d'exclusion (« <local>;*.corp.com ») : motifs à jokers sur le nom d'hôte (bypassed Python).
func bypassed(host, bypass string) bool {
	h := strings.ToLower(host)
	for _, p := range strings.Split(strings.ReplaceAll(bypass, " ", ";"), ";") {
		p = strings.ToLower(pyStrip(p))
		if p == "" {
			continue
		}
		if p == "<local>" {
			if !strings.Contains(h, ".") {
				return true
			}
			continue
		}
		if fnmatchcase(h, p) {
			return true
		}
	}
	return false
}

// hostname : urlsplit(u).hostname or "".
func hostname(u string) string {
	p, err := url.Parse(u)
	if err != nil {
		return ""
	}
	return strings.ToLower(p.Hostname())
}

// ------------------------------------------------------------------ fnmatch.fnmatchcase

// globTok : élément de motif (fnmatch.translate) : littéral, « ? », « * » ou classe « [...] ».
type globTok struct {
	kind   byte // 'l' littéral, '?' un caractère, '*' suite quelconque, '[' classe
	r      rune
	neg    bool // classe « [!...] »
	any    bool // classe réduite à « ! » : n'importe quel caractère
	lits   []rune
	ranges [][2]rune
}

func (t *globTok) match(c rune) bool {
	switch t.kind {
	case 'l':
		return c == t.r
	case '?':
		return true
	}
	if t.any {
		return true
	}
	in := false
	for _, l := range t.lits {
		if c == l {
			in = true
			break
		}
	}
	for _, rg := range t.ranges {
		if !in && rg[0] <= c && c <= rg[1] {
			in = true
		}
	}
	return in != t.neg
}

// globCompile : fnmatch.translate (Python 3.12+) : « * » (suites compressées), « ? », classes avec
// négation « ! », « ] » en tête littéral, « [ » non fermé littéral, plages « a-c » (plages vides supprimées,
// « - » en tête ou en fin littéral, pas de nouvelle plage commençant sur la borne d'une plage).
func globCompile(pat []rune) []globTok {
	var toks []globTok
	n := len(pat)
	for i := 0; i < n; {
		c := pat[i]
		i++
		switch c {
		case '*':
			if len(toks) == 0 || toks[len(toks)-1].kind != '*' {
				toks = append(toks, globTok{kind: '*'})
			}
		case '?':
			toks = append(toks, globTok{kind: '?'})
		case '[':
			j := i
			if j < n && pat[j] == '!' {
				j++
			}
			if j < n && pat[j] == ']' {
				j++
			}
			for j < n && pat[j] != ']' {
				j++
			}
			if j >= n {
				toks = append(toks, globTok{kind: 'l', r: '['})
				continue
			}
			toks = append(toks, globClass(pat, i, j))
			i = j + 1
		default:
			toks = append(toks, globTok{kind: 'l', r: c})
		}
	}
	return toks
}

// globClass : classe pat[i:j] (entre « [ » et « ] »), découpée comme fnmatch._translate.
func globClass(pat []rune, i, j int) globTok {
	var chunks [][]rune
	hyphen := false
	for _, r := range pat[i:j] {
		hyphen = hyphen || r == '-'
	}
	if !hyphen {
		chunks = [][]rune{append([]rune(nil), pat[i:j]...)}
	} else {
		k := i + 1
		if pat[i] == '!' {
			k = i + 2
		}
		for {
			k = runeIndex(pat, '-', k, j)
			if k < 0 {
				break
			}
			chunks = append(chunks, append([]rune(nil), pat[i:k]...))
			i = k + 1
			k += 3
		}
		if chunk := pat[i:j]; len(chunk) > 0 {
			chunks = append(chunks, append([]rune(nil), chunk...))
		} else {
			chunks[len(chunks)-1] = append(chunks[len(chunks)-1], '-')
		}
		for k := len(chunks) - 1; k > 0; k-- { // plages vides (borne inférieure > supérieure) supprimées
			a, b := chunks[k-1], chunks[k]
			if a[len(a)-1] > b[0] {
				chunks[k-1] = append(append([]rune(nil), a[:len(a)-1]...), b[1:]...)
				chunks = append(chunks[:k], chunks[k+1:]...)
			}
		}
	}
	var stuff []rune
	for k, ch := range chunks {
		if k > 0 {
			stuff = append(stuff, '-')
		}
		stuff = append(stuff, ch...)
	}
	t := globTok{kind: '['}
	switch {
	case len(stuff) == 0: // classe vide : ne correspond à rien
		return t
	case string(stuff) == "!":
		t.any = true
		return t
	}
	t.neg = stuff[0] == '!'
	for k, ch := range chunks {
		lits := ch
		if k == 0 && t.neg {
			lits = ch[1:]
		}
		t.lits = append(t.lits, lits...)
		if k > 0 {
			prev := chunks[k-1]
			t.ranges = append(t.ranges, [2]rune{prev[len(prev)-1], ch[0]})
		}
	}
	return t
}

func runeIndex(s []rune, r rune, from, to int) int {
	for k := max(from, 0); k < to && k < len(s); k++ {
		if s[k] == r {
			return k
		}
	}
	return -1
}

// fnmatchcase : fnmatch.fnmatchcase Python (sensible à la casse ; « * » et « ? » acceptent tout caractère,
// « / » et retours à la ligne compris).
func fnmatchcase(name, pat string) bool {
	toks := globCompile([]rune(pat))
	s := []rune(name)
	ti, si, star, mark := 0, 0, -1, 0
	for si < len(s) {
		switch {
		case ti < len(toks) && toks[ti].kind == '*':
			star, mark = ti, si
			ti++
		case ti < len(toks) && toks[ti].match(s[si]):
			ti++
			si++
		case star >= 0:
			mark++
			si, ti = mark, star+1
		default:
			return false
		}
	}
	for ti < len(toks) && toks[ti].kind == '*' {
		ti++
	}
	return ti == len(toks)
}
