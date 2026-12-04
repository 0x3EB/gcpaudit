package httpc

import (
	"encoding/json"
	"testing"

	"gcpaudit/internal/j"
)

// Valeurs de référence Python (bytes.decode(..., errors="replace"), codecs.lookup) ; le jeu de parité
// (testdata/gen_http_parity.py) couvre les mêmes règles à travers de vraies réponses requests.
func TestDecodeLikePython(t *testing.T) {
	for in, want := range map[string]string{
		"\xe2\x82A":        "\uFFFDA", // sous-partie maximale : un seul U+FFFD pour E2 82
		"\xff\xfe":         "\uFFFD\uFFFD",
		"\xe0\x9f\x80":     "\uFFFD\uFFFD\uFFFD", // E0 : 2e octet A0..BF
		"\xe0\xa0\x80":     "\u0800",
		"\xed\x9f\xbf":     "\uD7FF",
		"\xed\xa0\x80":     "\uFFFD\uFFFD\uFFFD",       // ED : 2e octet 80..9F (pas de demi-codet)
		"\xf0\x8f\xbf\xbf": "\uFFFD\uFFFD\uFFFD\uFFFD", // F0 : 2e octet 90..BF
		"\xf0\x90\x80\x80": "\U00010000",
		"\xf4\x8f\xbf\xbf": "\U0010ffff",
		"\xf4\x90\x80\x80": "\uFFFD\uFFFD\uFFFD\uFFFD", // F4 : 2e octet 80..8F
		"\xf0\x9f\x98":     "\uFFFD",                   // séquence tronquée en fin de corps
		"a\xc0\xafb":       "a\uFFFD\uFFFDb",
		"\xc3":             "\uFFFD",
		"\xef\xbf\xbe":     "\uFFFE",
		"":                 "",
	} {
		if got := decodeUTF8([]byte(in)); got != want {
			t.Errorf("utf-8 %q -> %+q, Python %+q", in, got, want)
		}
	}
	for _, c := range []struct{ enc, in, want string }{
		{"latin1", "caf\xe9 \x80", "café \u0080"},
		{"US-ASCII", "caf\xc3\xa9", "caf\uFFFD\uFFFD"},
		{"Windows-1252", "\x80\x81\x8d\x8f\x90\x9d\x9f \xe9", "€\uFFFD\uFFFD\uFFFD\uFFFD\uFFFDŸ é"},
		{"iso.8859.1", "\xe9", "é"},
		{"lç1", "\xe9", "\uFFFD"},       // inconnu de Python (LookupError) : UTF-8
		{"x-inconnu", "\xe9", "\uFFFD"}, // idem
		{"", "\xe9", "\uFFFD"},
		{"shift_jis", "\x82\xa0", "\uFFFD\uFFFD"}, // écart assumé : connu de Python (« あ »), UTF-8 ici
	} {
		if got := decode(c.enc, []byte(c.in)); got != c.want {
			t.Errorf("%s %q -> %q, attendu %q", c.enc, c.in, got, c.want)
		}
	}
	for ctype, want := range map[string]string{
		"text/html":                        "ISO-8859-1",
		"TEXT/HTML":                        "", // « text » cherché avec la casse (requests)
		"application/json":                 "utf-8",
		"text/plain; charset=\"UTF-8\"":    "UTF-8",
		"text/plain; Charset='l1'; x=1":    "l1",
		"text/plain; charset=a; charset=b": "b",
		"application/xml":                  "",
		"":                                 "",
	} {
		if got, _ := headerEncoding(ctype); got != want {
			t.Errorf("headerEncoding(%q) = %q, requests %q", ctype, got, want)
		}
	}
	// _body_text : sans « charset= », UTF-8 même pour text/* (requests décoderait en ISO-8859-1)
	if got := bodyText("text/html", []byte("accès")); got != "accès" {
		t.Errorf("bodyText text/html : %q", got)
	}
	if got := bodyText("text/html; charset=iso-8859-1", []byte("acc\xe8s")); got != "accès" {
		t.Errorf("bodyText latin-1 : %q", got)
	}
	// json.loads(_body_text(r)) : BOM refusé comme par Python (« Unexpected UTF-8 BOM »), octets invalides déjà
	// remplacés (un U+FFFD par sous-partie maximale), JSON en text/* sans charset lu en UTF-8
	for ctype, body := range map[string]string{"application/json; charset=UTF-8": "\xef\xbb\xbf{}", "": "\xef\xbb\xbf{}",
		"text/plain": " \xef\xbb\xbf{}"} {
		if v, err := j.DecodeBytes([]byte(bodyText(ctype, []byte(body)))); err == nil {
			t.Errorf("BOM accepté (%q) : %v", ctype, v)
		}
	}
	v, err := j.DecodeBytes([]byte(bodyText("text/plain", []byte("{\"m\": \"acc\xc3\xa8s \xe2\x82 \xff\"}"))))
	if err != nil || j.Of(v).G("m").Str() != "accès \uFFFD \uFFFD" {
		t.Errorf("JSON décodé : %v %v", v, err)
	}
}

// Nombres réécrits comme json.dumps(json.loads(x)) Python (valeurs Python).
func TestPyNumbers(t *testing.T) {
	for in, want := range map[string]string{"2.50": "2.5", "1E5": "100000.0", "1e16": "1e+16", "1e-5": "1e-05",
		"-0": "0", "-0.0": "-0.0", "0": "0", "1e-400": "0.0", "12345.678e3": "12345678.0",
		"123456789012345678901234567890": "123456789012345678901234567890", "1e400": "1e400"} {
		if got := string(pyNumber(json.Number(in))); got != want {
			t.Errorf("%s -> %s, Python %s", in, got, want)
		}
	}
	v, err := decodeJSON(`{"a": [1.50, {"b": 2E2}], "c": -0}`)
	if b, _ := j.Marshal(v, 0); err != nil || string(b) != `{"a":[1.5,{"b":200.0}],"c":0}` {
		t.Errorf("decodeJSON : %s %v", b, err)
	}
}
