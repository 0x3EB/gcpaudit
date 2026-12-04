package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"reflect"
	"runtime"
	"sort"
	"strconv"
	"strings"

	"gcpaudit/internal/j"
)

// ------------------------------------------------------------------ str() / repr() Python

// pyStr : str(x) Python (conteneurs : repr).
func pyStr(x any) string {
	switch t := x.(type) {
	case nil:
		return "None"
	case j.V:
		return pyStr(t.X)
	case string:
		return t
	}
	return pyRepr(x)
}

// pyRepr : repr(x) Python, pour toute valeur produite par le moteur (JSON décodé ou valeurs Go).
func pyRepr(x any) string {
	switch t := x.(type) {
	case nil:
		return "None"
	case j.V:
		return pyRepr(t.X)
	case string, bool, json.Number, int, int64, float64:
		return j.Repr(t)
	case *j.OMap:
		if t == nil {
			return "None"
		}
		parts := make([]string, 0, t.Len())
		for _, kv := range t.Items() {
			parts = append(parts, j.Repr(kv.K)+": "+pyRepr(kv.V.X))
		}
		return "{" + strings.Join(parts, ", ") + "}"
	}
	rv := reflect.ValueOf(x)
	switch rv.Kind() {
	case reflect.Slice, reflect.Array:
		parts := make([]string, rv.Len())
		for i := range parts {
			parts[i] = pyRepr(rv.Index(i).Interface())
		}
		return "[" + strings.Join(parts, ", ") + "]"
	case reflect.Map:
		keys := rv.MapKeys()
		sort.Slice(keys, func(a, b int) bool { return fmt.Sprint(keys[a]) < fmt.Sprint(keys[b]) })
		parts := make([]string, len(keys))
		for i, k := range keys {
			parts[i] = pyRepr(k.Interface()) + ": " + pyRepr(rv.MapIndex(k).Interface())
		}
		return "{" + strings.Join(parts, ", ") + "}"
	case reflect.Pointer, reflect.Interface:
		if rv.IsNil() {
			return "None"
		}
		return pyRepr(rv.Elem().Interface())
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return strconv.FormatInt(rv.Int(), 10)
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return strconv.FormatUint(rv.Uint(), 10)
	case reflect.Float32, reflect.Float64:
		return j.PyFloat(rv.Float())
	case reflect.Bool:
		return j.Repr(rv.Bool())
	case reflect.String:
		return j.Repr(rv.String())
	}
	return fmt.Sprint(x)
}

// ------------------------------------------------------------------ html.escape

var htmlRepl = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#x27;")

// e : html.escape("" if x is None else str(x)) (quote=True : & < > " ').
func e(x any) string {
	if j.Of(x).Nil() {
		return ""
	}
	return htmlRepl.Replace(pyStr(x))
}

// ------------------------------------------------------------------ json.dump(ensure_ascii=False, indent=2)

// PyJSON : json.dump(obj, f, ensure_ascii=False, indent=indent) de Python (raw.json, findings.json...) ; écrit
// directement dans un seul tampon (pas de recompactage imbriqué).
func PyJSON(x any, indent int) []byte { return pyJSON(x, indent) }

// WriteText : open(path, "w", encoding="utf-8").write(s) (CRLF sous Windows).
func WriteText(path string, s []byte) error { return writeText(path, s) }

// pyJSON : sérialisation identique à json.dump(obj, f, ensure_ascii=False, indent=indent) de Python.
func pyJSON(x any, indent int) []byte {
	var b bytes.Buffer
	encode(&b, x, strings.Repeat(" ", indent), 0)
	return b.Bytes()
}

func newline(b *bytes.Buffer, ind string, level int) {
	b.WriteByte('\n')
	for i := 0; i < level; i++ {
		b.WriteString(ind)
	}
}

func encode(b *bytes.Buffer, x any, ind string, level int) {
	switch t := x.(type) {
	case nil:
		b.WriteString("null")
		return
	case j.V:
		encode(b, t.X, ind, level)
		return
	case string:
		encodeStr(b, t)
		return
	case bool:
		if t {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
		return
	case json.Number:
		b.WriteString(jsonNumber(t))
		return
	case float64:
		b.WriteString(jsonFloat(t))
		return
	case *j.OMap:
		if t == nil {
			b.WriteString("null")
			return
		}
		if t.Len() == 0 {
			b.WriteString("{}")
			return
		}
		b.WriteByte('{')
		for i, kv := range t.Items() {
			if i > 0 {
				b.WriteByte(',')
			}
			newline(b, ind, level+1)
			encodeStr(b, kv.K)
			b.WriteString(": ")
			encode(b, kv.V.X, ind, level+1)
		}
		newline(b, ind, level)
		b.WriteByte('}')
		return
	}
	rv := reflect.ValueOf(x)
	switch rv.Kind() {
	case reflect.Slice, reflect.Array:
		if rv.Len() == 0 {
			b.WriteString("[]")
			return
		}
		b.WriteByte('[')
		for i := 0; i < rv.Len(); i++ {
			if i > 0 {
				b.WriteByte(',')
			}
			newline(b, ind, level+1)
			encode(b, rv.Index(i).Interface(), ind, level+1)
		}
		newline(b, ind, level)
		b.WriteByte(']')
		return
	case reflect.Map:
		keys := rv.MapKeys()
		sort.Slice(keys, func(a, c int) bool { return fmt.Sprint(keys[a]) < fmt.Sprint(keys[c]) })
		m := j.NewMap()
		for _, k := range keys {
			m.Set(fmt.Sprint(k.Interface()), rv.MapIndex(k).Interface())
		}
		encode(b, m, ind, level)
		return
	case reflect.Pointer, reflect.Interface:
		if rv.IsNil() {
			b.WriteString("null")
			return
		}
		encode(b, rv.Elem().Interface(), ind, level)
		return
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		b.WriteString(strconv.FormatInt(rv.Int(), 10))
		return
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		b.WriteString(strconv.FormatUint(rv.Uint(), 10))
		return
	case reflect.Float32:
		b.WriteString(jsonFloat(rv.Float()))
		return
	case reflect.Bool:
		encode(b, rv.Bool(), ind, level)
		return
	case reflect.String:
		encodeStr(b, rv.String())
		return
	}
	raw, err := j.Marshal(x, 0)
	if err != nil {
		encodeStr(b, fmt.Sprint(x))
		return
	}
	b.Write(raw)
}

// jsonNumber : nombre JSON tel que Python le réécrit (int -> str(int), float -> repr(float)).
func jsonNumber(n json.Number) string {
	s := string(n)
	if strings.ContainsAny(s, ".eE") {
		f, err := strconv.ParseFloat(s, 64)
		if err == nil || math.IsInf(f, 0) {
			return jsonFloat(f)
		}
		return s
	}
	return j.Py(n)
}

// jsonFloat : float.__repr__ ; NaN / Infinity comme le module json.
func jsonFloat(f float64) string {
	switch {
	case math.IsNaN(f):
		return "NaN"
	case math.IsInf(f, 1):
		return "Infinity"
	case math.IsInf(f, -1):
		return "-Infinity"
	}
	return j.PyFloat(f)
}

// encodeStr : chaîne JSON avec les échappements de Python (ensure_ascii=False).
func encodeStr(b *bytes.Buffer, s string) {
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		default:
			if r < 0x20 {
				fmt.Fprintf(b, `\u%04x`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
}

// ------------------------------------------------------------------ fichiers

// writeText : open(path, "w", encoding="utf-8").write(s) : en mode texte, Python traduit « \n » en
// os.linesep (CRLF sous Windows).
func writeText(path string, s []byte) error {
	if runtime.GOOS == "windows" {
		s = bytes.ReplaceAll(s, []byte("\n"), []byte("\r\n"))
	}
	return os.WriteFile(path, s, 0o666)
}

// pathJoin : os.path.join(dir, name) (pas de nettoyage du chemin, contrairement à filepath.Join).
func pathJoin(dir, name string) string {
	if dir == "" {
		return name
	}
	sep := string(os.PathSeparator)
	if strings.HasSuffix(dir, "/") || strings.HasSuffix(dir, sep) ||
		(runtime.GOOS == "windows" && len(dir) == 2 && dir[1] == ':') {
		return dir + name
	}
	return dir + sep + name
}
