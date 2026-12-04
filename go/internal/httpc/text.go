package httpc

// Décodage du corps des réponses, comme Client._body_text Python : charset annoncé par Content-Type (« charset= » :
// r.text de requests), sinon UTF-8, avec errors="replace". Le JSON (réponse 2xx comme corps d'erreur) est lu depuis
// ce texte (json.loads(_body_text(r)) Python) : un texte commençant par U+FEFF (BOM) n'est pas du JSON, des deux
// côtés ; les octets invalides déjà remplacés par U+FFFD donnent les mêmes chaînes.
//
// Décodeurs portés à l'identique : utf-8 (un U+FFFD par sous-partie maximale mal formée), latin-1, ascii et cp1252,
// avec les alias Python de ces quatre codecs. Écarts assumés : un autre codec connu de Python (shift_jis,
// iso-8859-15, utf-16, utf-8-sig...) est décodé ici en UTF-8 ; si « charset= » figure dans Content-Type sans
// paramètre charset exploitable, requests peut deviner l'encodage (chardet) là où ce paquet suppose UTF-8 ;
// json.loads accepte NaN / Infinity, pas le décodeur Go (« réponse non JSON » ; jamais produit par les API
// Google). Un charset inconnu de Python (LookupError) donne UTF-8 des deux côtés.

import (
	"encoding/json"
	"strconv"
	"strings"
	"unicode/utf8"

	"gcpaudit/internal/j"
)

// bodyText : Client._body_text : r.text si Content-Type contient « charset= », sinon UTF-8 (errors="replace").
func bodyText(ctype string, b []byte) string {
	if strings.Contains(strings.ToLower(ctype), "charset=") {
		return responseText(ctype, b)
	}
	return decodeUTF8(b)
}

// responseText : r.text de requests : "" pour un corps vide ; encodage des en-têtes, sinon deviné par requests
// (ici : UTF-8) ; codec inconnu : UTF-8.
func responseText(ctype string, b []byte) string {
	if len(b) == 0 {
		return ""
	}
	enc, _ := headerEncoding(ctype)
	return decode(enc, b)
}

// headerEncoding : get_encoding_from_headers de requests : paramètre charset (clé insensible à la casse, valeur
// sans guillemets ni apostrophes), sinon ISO-8859-1 si le type contient « text » (casse respectée), UTF-8 s'il
// contient « application/json » ; ok=false : pas d'encodage déductible.
func headerEncoding(ctype string) (string, bool) {
	if ctype == "" {
		return "", false
	}
	tokens := strings.Split(ctype, ";")
	ct := strings.TrimSpace(tokens[0])
	charset, found := "", false
	for _, p := range tokens[1:] {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		key, val := p, ""
		if i := strings.Index(p, "="); i >= 0 {
			key, val = strings.Trim(p[:i], `"' `), strings.Trim(p[i+1:], `"' `)
		}
		if strings.ToLower(key) == "charset" { // la dernière occurrence l'emporte (dict Python)
			charset, found = val, true
		}
	}
	switch {
	case found:
		return strings.Trim(charset, `'"`), true
	case strings.Contains(ct, "text"):
		return "ISO-8859-1", true
	case strings.Contains(ct, "application/json"):
		return "utf-8", true
	}
	return "", false
}

// codecAliases : alias Python (encodings.aliases, noms normalisés) des codecs portés.
var codecAliases = map[string]string{
	"latin_1": "latin_1", "8859": "latin_1", "cp819": "latin_1", "csisolatin1": "latin_1", "ibm819": "latin_1",
	"iso8859": "latin_1", "iso8859_1": "latin_1", "iso_8859_1": "latin_1", "iso_8859_1_1987": "latin_1",
	"iso_ir_100": "latin_1", "l1": "latin_1", "latin": "latin_1", "latin1": "latin_1",
	"ascii": "ascii", "646": "ascii", "ansi_x3.4_1968": "ascii", "ansi_x3.4_1986": "ascii", "ansi_x3_4_1968": "ascii",
	"cp367": "ascii", "csascii": "ascii", "ibm367": "ascii", "iso646_us": "ascii", "iso_646.irv_1991": "ascii",
	"iso_ir_6": "ascii", "us": "ascii", "us_ascii": "ascii",
	"cp1252": "cp1252", "1252": "cp1252", "windows_1252": "cp1252",
	"utf_8": "utf_8", "cp65001": "utf_8", "u8": "utf_8", "utf": "utf_8", "utf8": "utf_8", "utf8_ucs2": "utf_8",
	"utf8_ucs4": "utf_8",
}

// codecName : codec Python d'un nom d'encodage, normalisé comme _Py_normalize_encoding (CPython, octet par octet) :
// lettres ASCII en minuscules, suites d'autres octets que [a-z0-9.] (non ASCII compris) réduites à « _ »,
// extrémités retirées ; puis alias (aussi avec « . » -> « _ »). "" pour un codec non porté ou inconnu.
func codecName(enc string) string {
	b := make([]byte, 0, len(enc))
	punct := false
	for i := 0; i < len(enc); i++ {
		c := enc[i]
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		if 'a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '.' {
			if punct && len(b) > 0 {
				b = append(b, '_')
			}
			b = append(b, c)
			punct = false
		} else {
			punct = true
		}
	}
	n := string(b)
	if c, ok := codecAliases[n]; ok {
		return c
	}
	return codecAliases[strings.ReplaceAll(n, ".", "_")]
}

// cp1252High : octets 0x80 à 0x9F de cp1252 (Python) ; les 5 octets non définis (0x81, 0x8D, 0x8F, 0x90, 0x9D)
// donnent U+FFFD ; le reste de la table est celle de latin-1.
const cp1252High = "\u20AC\uFFFD\u201A\u0192\u201E\u2026\u2020\u2021\u02C6\u2030\u0160\u2039\u0152\uFFFD\u017D\uFFFD" +
	"\uFFFD\u2018\u2019\u201C\u201D\u2022\u2013\u2014\u02DC\u2122\u0161\u203A\u0153\uFFFD\u017E\u0178"

// decode : str(b, enc, errors="replace") Python pour les codecs portés ; UTF-8 sinon.
func decode(enc string, b []byte) string {
	var table []rune
	switch codecName(enc) {
	case "latin_1":
	case "ascii":
	case "cp1252":
		table = []rune(cp1252High)
	default:
		return decodeUTF8(b)
	}
	ascii := codecName(enc) == "ascii"
	out := make([]rune, len(b))
	for i, c := range b {
		switch {
		case c < 0x80:
			out[i] = rune(c)
		case ascii:
			out[i] = utf8.RuneError
		case table != nil && c < 0xA0:
			out[i] = table[c-0x80]
		default:
			out[i] = rune(c)
		}
	}
	return string(out)
}

// decodeUTF8 : b.decode("utf-8", errors="replace") Python : un U+FFFD par sous-partie maximale d'une séquence mal
// formée (Unicode, tableau 3-7 : E0 suivi de A0..BF, ED de 80..9F, F0 de 90..BF, F4 de 80..8F), pas un par octet
// comme les conversions de Go : b"\xe2\x82A" -> "\ufffdA", b"\xff\xfe" -> deux U+FFFD.
func decodeUTF8(b []byte) string {
	if utf8.Valid(b) {
		return string(b)
	}
	var sb strings.Builder
	sb.Grow(len(b) + 16)
	for i := 0; i < len(b); {
		c := b[i]
		if c < 0x80 {
			sb.WriteByte(c)
			i++
			continue
		}
		need, lo, hi := 0, byte(0x80), byte(0xBF)
		switch {
		case c >= 0xC2 && c <= 0xDF:
			need = 1
		case c >= 0xE0 && c <= 0xEF:
			need = 2
			if c == 0xE0 {
				lo = 0xA0
			} else if c == 0xED {
				hi = 0x9F
			}
		case c >= 0xF0 && c <= 0xF4:
			need = 3
			if c == 0xF0 {
				lo = 0x90
			} else if c == 0xF4 {
				hi = 0x8F
			}
		default: // 80..C1, F5..FF : jamais en tête d'une séquence
			sb.WriteRune(utf8.RuneError)
			i++
			continue
		}
		j := i + 1
		for k := 0; k < need && j < len(b) && b[j] >= lo && b[j] <= hi; k++ {
			j++
			lo, hi = 0x80, 0xBF
		}
		if j-i == need+1 {
			sb.Write(b[i:j])
		} else {
			sb.WriteRune(utf8.RuneError)
		}
		i = j
	}
	return sb.String()
}

// decodeJSON : json.loads Python d'un texte, nombres tels que Python les réécrit (json.dump de raw.json) : un
// nombre décimal ou à exposant devient un float (repr : « 2.50 » -> « 2.5 », « 1E5 » -> « 100000.0 »,
// « 1e-400 » -> « 0.0 ») ; un entier reste exact (« -0 » -> « 0 »). Écart : un float qui dépasse (Python : inf,
// écrit « Infinity ») est gardé tel quel.
func decodeJSON(text string) (any, error) {
	v, err := j.DecodeBytes([]byte(text))
	if err != nil {
		return nil, err
	}
	return pyNumbers(v), nil
}

func pyNumbers(v any) any {
	switch x := v.(type) {
	case json.Number:
		return pyNumber(x)
	case *j.OMap:
		for _, kv := range x.Items() {
			if n, ok := kv.V.X.(json.Number); ok {
				x.Set(kv.K, pyNumber(n))
			} else {
				pyNumbers(kv.V.X)
			}
		}
	case []any:
		for i := range x {
			x[i] = pyNumbers(x[i])
		}
	}
	return v
}

func pyNumber(n json.Number) json.Number {
	s := string(n)
	if !strings.ContainsAny(s, ".eE") {
		if s == "-0" {
			return "0"
		}
		return n
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return n
	}
	return json.Number(j.PyFloat(f))
}
