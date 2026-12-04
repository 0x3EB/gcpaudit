// Package j : JSON à ordre de clés conservé (comme les dict Python) et accès « à la Python »
// (dict.get, vérité, str(), repr()) pour porter fidèlement le moteur d'analyse.
package j

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// ------------------------------------------------------------------ OMap

// OMap : objet JSON à ordre d'insertion conservé.
type OMap struct {
	keys []string
	m    map[string]any
}

func NewMap() *OMap { return &OMap{m: map[string]any{}} }

// M construit un OMap à partir de paires : M("a", 1, "b", "x").
func M(kv ...any) *OMap {
	o := NewMap()
	for i := 0; i+1 < len(kv); i += 2 {
		o.Set(kv[i].(string), kv[i+1])
	}
	return o
}

func (o *OMap) Set(k string, v any) {
	if _, ok := o.m[k]; !ok {
		o.keys = append(o.keys, k)
	}
	o.m[k] = v
}

func (o *OMap) Get(k string) (any, bool) {
	if o == nil {
		return nil, false
	}
	v, ok := o.m[k]
	return v, ok
}

func (o *OMap) Has(k string) bool { _, ok := o.Get(k); return ok }

func (o *OMap) Keys() []string {
	if o == nil {
		return nil
	}
	return append([]string(nil), o.keys...)
}

func (o *OMap) Len() int {
	if o == nil {
		return 0
	}
	return len(o.keys)
}

func (o *OMap) Delete(k string) {
	if o == nil {
		return
	}
	if _, ok := o.m[k]; !ok {
		return
	}
	delete(o.m, k)
	for i, x := range o.keys {
		if x == k {
			o.keys = append(o.keys[:i:i], o.keys[i+1:]...)
			break
		}
	}
}

// Copy : copie superficielle (dict(x)).
func (o *OMap) Copy() *OMap {
	n := NewMap()
	for _, k := range o.Keys() {
		n.Set(k, o.m[k])
	}
	return n
}

// Update : dict.update.
func (o *OMap) Update(p *OMap) *OMap {
	for _, k := range p.Keys() {
		v, _ := p.Get(k)
		o.Set(k, v)
	}
	return o
}

// Items : paires dans l'ordre.
func (o *OMap) Items() []KV {
	out := make([]KV, 0, o.Len())
	for _, k := range o.Keys() {
		out = append(out, KV{k, V{o.m[k]}})
	}
	return out
}

type KV struct {
	K string
	V V
}

func (o *OMap) MarshalJSON() ([]byte, error) {
	if o == nil {
		return []byte("null"), nil
	}
	var b bytes.Buffer
	b.WriteByte('{')
	for i, k := range o.keys {
		if i > 0 {
			b.WriteByte(',')
		}
		kb, _ := marshalNoEscape(k)
		b.Write(kb)
		b.WriteByte(':')
		vb, err := marshalNoEscape(o.m[k])
		if err != nil {
			return nil, err
		}
		b.Write(vb)
	}
	b.WriteByte('}')
	return b.Bytes(), nil
}

func marshalNoEscape(v any) ([]byte, error) {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	if err := e.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(b.Bytes(), "\n"), nil
}

// Marshal : JSON sans échappement HTML (comme json.dumps(ensure_ascii=False)), indenté si indent > 0.
func Marshal(v any, indent int) ([]byte, error) {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	if indent > 0 {
		e.SetIndent("", strings.Repeat(" ", indent))
	}
	if err := e.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(b.Bytes(), "\n"), nil
}

// ------------------------------------------------------------------ décodage

// Decode : JSON -> *OMap / []any / string / json.Number / bool / nil (ordre des clés conservé).
func Decode(r io.Reader) (any, error) {
	d := json.NewDecoder(r)
	d.UseNumber()
	v, err := parse(d)
	if err != nil {
		return nil, err
	}
	if _, err := d.Token(); err != io.EOF {
		if err == nil {
			return nil, fmt.Errorf("données après la fin du JSON")
		}
		return nil, err
	}
	return v, nil
}

func DecodeBytes(b []byte) (any, error) { return Decode(bytes.NewReader(b)) }

func parse(d *json.Decoder) (any, error) {
	t, err := d.Token()
	if err != nil {
		return nil, err
	}
	switch x := t.(type) {
	case json.Delim:
		switch x {
		case '{':
			o := NewMap()
			for d.More() {
				kt, err := d.Token()
				if err != nil {
					return nil, err
				}
				k, _ := kt.(string)
				v, err := parse(d)
				if err != nil {
					return nil, err
				}
				o.Set(k, v)
			}
			if _, err := d.Token(); err != nil {
				return nil, err
			}
			return o, nil
		case '[':
			arr := []any{}
			for d.More() {
				v, err := parse(d)
				if err != nil {
					return nil, err
				}
				arr = append(arr, v)
			}
			if _, err := d.Token(); err != nil {
				return nil, err
			}
			return arr, nil
		}
		return nil, fmt.Errorf("délimiteur inattendu %v", x)
	default:
		return x, nil
	}
}

// ------------------------------------------------------------------ V : accès « à la Python »

// V enveloppe une valeur JSON décodée (ou construite) ; tous les accès sont tolérants (nil si absent).
type V struct{ X any }

func Of(x any) V {
	if v, ok := x.(V); ok {
		return v
	}
	return V{x}
}

func (v V) MarshalJSON() ([]byte, error) { return marshalNoEscape(v.X) }

// Nil : None Python (absent ou null).
func (v V) Nil() bool {
	if v.X == nil {
		return true
	}
	if o, ok := v.X.(*OMap); ok && o == nil {
		return true
	}
	return false
}

func (v V) Map() *OMap {
	if o, ok := v.X.(*OMap); ok {
		return o
	}
	return nil
}

func (v V) IsMap() bool  { return v.Map() != nil }
func (v V) IsList() bool { _, ok := v.X.([]any); return ok }
func (v V) IsStr() bool  { _, ok := v.X.(string); return ok }
func (v V) IsBool() bool { _, ok := v.X.(bool); return ok }
func (v V) IsNum() bool {
	switch v.X.(type) {
	case json.Number, int, int64, float64, int32, uint, uint64:
		return true
	}
	return false
}

// G : d.get(k) (None si absent ou si v n'est pas un objet).
func (v V) G(k string) V {
	if o := v.Map(); o != nil {
		x, _ := o.Get(k)
		return V{x}
	}
	return V{}
}

// GD : d.get(k, défaut) : défaut seulement si la clé est absente (une valeur null est renvoyée telle quelle).
func (v V) GD(k string, def any) V {
	if o := v.Map(); o != nil {
		if x, ok := o.Get(k); ok {
			return V{x}
		}
	}
	return Of(def)
}

// P : chemin d'accès tolérant : v.P("a", "b") == ((v.get("a") or {}).get("b")).
func (v V) P(keys ...string) V {
	cur := v
	for _, k := range keys {
		cur = cur.G(k)
	}
	return cur
}

// Has : k in d.
func (v V) Has(k string) bool {
	if o := v.Map(); o != nil {
		return o.Has(k)
	}
	return false
}

// Req : d[k] (panique KeyError si absent, comme Python).
func (v V) Req(k string) V {
	if o := v.Map(); o != nil {
		if x, ok := o.Get(k); ok {
			return V{x}
		}
	}
	panic(fmt.Sprintf("KeyError: '%s'", k))
}

// I : l[i] tolérant (indices négatifs acceptés).
func (v V) I(i int) V {
	l, ok := v.X.([]any)
	if !ok {
		return V{}
	}
	if i < 0 {
		i += len(l)
	}
	if i < 0 || i >= len(l) {
		return V{}
	}
	return V{l[i]}
}

// L : éléments d'une liste (vide si absent / pas une liste) — équivaut à « x or [] ».
func (v V) L() []V {
	l, ok := v.X.([]any)
	if !ok {
		if vs, ok := v.X.([]V); ok {
			return vs
		}
		if ss, ok := v.X.([]string); ok {
			out := make([]V, len(ss))
			for i, s := range ss {
				out[i] = V{s}
			}
			return out
		}
		return nil
	}
	out := make([]V, len(l))
	for i, x := range l {
		out[i] = V{x}
	}
	return out
}

// Strs : liste de chaînes (str() de chaque élément ; vide si pas une liste).
func (v V) Strs() []string {
	var out []string
	for _, x := range v.L() {
		out = append(out, x.Str())
	}
	return out
}

// Keys : clés d'un objet dans l'ordre.
func (v V) Keys() []string {
	if o := v.Map(); o != nil {
		return o.Keys()
	}
	return nil
}

func (v V) Items() []KV {
	if o := v.Map(); o != nil {
		return o.Items()
	}
	return nil
}

// Len : len() Python (liste, objet, chaîne en caractères).
func (v V) Len() int {
	switch x := v.X.(type) {
	case []any:
		return len(x)
	case *OMap:
		return x.Len()
	case string:
		return utf8.RuneCountInString(x)
	case []V:
		return len(x)
	case []string:
		return len(x)
	}
	return 0
}

// Str : la chaîne si c'est une chaîne ; "" si None ; sinon str() Python.
func (v V) Str() string {
	switch x := v.X.(type) {
	case nil:
		return ""
	case string:
		return x
	}
	if v.Nil() {
		return ""
	}
	return Py(v.X)
}

// Py : str() Python (None -> "None").
func (v V) Py() string { return Py(v.X) }

// Int : int() tolérant (nombre, chaîne numérique, booléen) ; 0 sinon.
func (v V) Int() int {
	switch x := v.X.(type) {
	case json.Number:
		if i, err := x.Int64(); err == nil {
			return int(i)
		}
		f, _ := x.Float64()
		return int(f)
	case int:
		return x
	case int64:
		return int(x)
	case int32:
		return int(x)
	case float64:
		return int(x)
	case bool:
		if x {
			return 1
		}
		return 0
	case string:
		s := strings.TrimSpace(x)
		if i, err := strconv.Atoi(s); err == nil {
			return i
		}
		if f, err := strconv.ParseFloat(s, 64); err == nil {
			return int(f)
		}
	}
	return 0
}

// IntOr : entier si v est un nombre (ou chaîne numérique), défaut sinon.
func (v V) IntOr(def int) int {
	if v.IsNum() {
		return v.Int()
	}
	if s, ok := v.X.(string); ok {
		if _, err := strconv.Atoi(strings.TrimSpace(s)); err == nil {
			return v.Int()
		}
	}
	return def
}

func (v V) Float() float64 {
	switch x := v.X.(type) {
	case json.Number:
		f, _ := x.Float64()
		return f
	case int:
		return float64(x)
	case int64:
		return float64(x)
	case float64:
		return x
	case string:
		f, _ := strconv.ParseFloat(strings.TrimSpace(x), 64)
		return f
	case bool:
		if x {
			return 1
		}
	}
	return 0
}

// IsTrue : x is True.
func (v V) IsTrue() bool { b, ok := v.X.(bool); return ok && b }

// IsFalse : x is False.
func (v V) IsFalse() bool { b, ok := v.X.(bool); return ok && !b }

// Truthy : bool(x) Python.
func (v V) Truthy() bool { return Truthy(v.X) }

// Or : « x or défaut ».
func (v V) Or(def any) V {
	if v.Truthy() {
		return v
	}
	return Of(def)
}

// In : x in v (liste : élément égal ; objet : clé ; chaîne : sous-chaîne).
func (v V) In(x any) bool {
	switch c := v.X.(type) {
	case []any:
		for _, e := range c {
			if Eq(e, x) {
				return true
			}
		}
	case *OMap:
		if s, ok := x.(string); ok {
			return c.Has(s)
		}
	case string:
		if s, ok := x.(string); ok {
			return strings.Contains(c, s)
		}
	}
	return false
}

// Eq : égalité de valeurs JSON (nombres comparés numériquement).
func Eq(a, b any) bool {
	va, vb := Of(a), Of(b)
	if va.IsNum() && vb.IsNum() {
		return va.Float() == vb.Float()
	}
	if va.Nil() || vb.Nil() {
		return va.Nil() && vb.Nil()
	}
	sa, oka := va.X.(string)
	sb, okb := vb.X.(string)
	if oka || okb {
		return oka && okb && sa == sb
	}
	ba, oka := va.X.(bool)
	bb, okb := vb.X.(bool)
	if oka || okb {
		return oka && okb && ba == bb
	}
	x, _ := Marshal(va.X, 0)
	y, _ := Marshal(vb.X, 0)
	return bytes.Equal(x, y)
}

// Truthy : bool() Python d'une valeur Go / JSON.
func Truthy(x any) bool {
	switch t := x.(type) {
	case nil:
		return false
	case V:
		return Truthy(t.X)
	case bool:
		return t
	case string:
		return t != ""
	case json.Number:
		f, err := t.Float64()
		return err != nil || f != 0
	case int:
		return t != 0
	case int64:
		return t != 0
	case float64:
		return t != 0
	case []any:
		return len(t) > 0
	case []string:
		return len(t) > 0
	case []V:
		return len(t) > 0
	case *OMap:
		return t != nil && t.Len() > 0
	case map[string]bool:
		return len(t) > 0
	}
	return true
}

// ------------------------------------------------------------------ str() / repr() Python

// Py : str(x) Python.
func Py(x any) string {
	switch t := x.(type) {
	case nil:
		return "None"
	case V:
		return Py(t.X)
	case string:
		return t
	case bool:
		if t {
			return "True"
		}
		return "False"
	case json.Number:
		return pyNumber(string(t))
	case int:
		return strconv.Itoa(t)
	case int64:
		return strconv.FormatInt(t, 10)
	case float64:
		return PyFloat(t)
	case *OMap:
		if t == nil {
			return "None"
		}
	}
	return Repr(x)
}

// Repr : repr(x) Python.
func Repr(x any) string {
	switch t := x.(type) {
	case nil:
		return "None"
	case V:
		return Repr(t.X)
	case string:
		return reprStr(t)
	case bool, json.Number, int, int64, float64:
		return Py(t)
	case []any:
		parts := make([]string, len(t))
		for i, e := range t {
			parts[i] = Repr(e)
		}
		return "[" + strings.Join(parts, ", ") + "]"
	case []string:
		parts := make([]string, len(t))
		for i, e := range t {
			parts[i] = reprStr(e)
		}
		return "[" + strings.Join(parts, ", ") + "]"
	case []V:
		parts := make([]string, len(t))
		for i, e := range t {
			parts[i] = Repr(e.X)
		}
		return "[" + strings.Join(parts, ", ") + "]"
	case *OMap:
		if t == nil {
			return "None"
		}
		parts := []string{}
		for _, k := range t.keys {
			parts = append(parts, reprStr(k)+": "+Repr(t.m[k]))
		}
		return "{" + strings.Join(parts, ", ") + "}"
	}
	return fmt.Sprint(x)
}

func pyNumber(s string) string {
	if !strings.ContainsAny(s, ".eE") {
		// entier : normaliser (ex. "-0" -> "0")
		if i, err := strconv.ParseInt(s, 10, 64); err == nil {
			return strconv.FormatInt(i, 10)
		}
		return s
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return s
	}
	return PyFloat(f)
}

// PyFloat : repr(float) Python (forme la plus courte, « .0 » pour les entiers, exposant hors [1e-4, 1e16[).
func PyFloat(f float64) string {
	switch {
	case math.IsInf(f, 1):
		return "inf"
	case math.IsInf(f, -1):
		return "-inf"
	case math.IsNaN(f):
		return "nan"
	case f == 0:
		if math.Signbit(f) {
			return "-0.0"
		}
		return "0.0"
	}
	e := strconv.FormatFloat(f, 'e', -1, 64) // ex. -1.2345e+06
	mant, expS, _ := strings.Cut(e, "e")
	exp, _ := strconv.Atoi(expS)
	neg := strings.HasPrefix(mant, "-")
	mant = strings.TrimPrefix(mant, "-")
	digits := strings.Replace(mant, ".", "", 1)
	sign := ""
	if neg {
		sign = "-"
	}
	if exp >= -4 && exp < 16 {
		if exp >= 0 {
			if len(digits) <= exp+1 {
				return sign + digits + strings.Repeat("0", exp+1-len(digits)) + ".0"
			}
			return sign + digits[:exp+1] + "." + digits[exp+1:]
		}
		return sign + "0." + strings.Repeat("0", -exp-1) + digits
	}
	m := digits[:1]
	if len(digits) > 1 {
		m += "." + digits[1:]
	}
	es := fmt.Sprintf("%+03d", exp)
	return sign + m + "e" + es
}

func reprStr(s string) string {
	q := byte('\'')
	if strings.Contains(s, "'") && !strings.Contains(s, "\"") {
		q = '"'
	}
	var b strings.Builder
	b.WriteByte(q)
	for _, r := range s {
		switch {
		case r == '\\':
			b.WriteString(`\\`)
		case r == rune(q):
			b.WriteByte('\\')
			b.WriteRune(r)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(&b, `\x%02x`, r)
		case !unicode.IsPrint(r) && r > 0x7f:
			if r <= 0xff {
				fmt.Fprintf(&b, `\x%02x`, r)
			} else if r <= 0xffff {
				fmt.Fprintf(&b, `\u%04x`, r)
			} else {
				fmt.Fprintf(&b, `\U%08x`, r)
			}
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte(q)
	return b.String()
}

// ------------------------------------------------------------------ aides chaînes / ensembles

// RuneLen : len(s) Python.
func RuneLen(s string) int { return utf8.RuneCountInString(s) }

// Cut : s[a:b] Python en caractères (b < 0 : depuis la fin ; b == Max : jusqu'au bout).
func Cut(s string, a, b int) string {
	r := []rune(s)
	n := len(r)
	norm := func(i int) int {
		if i < 0 {
			i += n
		}
		if i < 0 {
			return 0
		}
		if i > n {
			return n
		}
		return i
	}
	a, b = norm(a), norm(b)
	if a >= b {
		return ""
	}
	return string(r[a:b])
}

// Head : s[:n] Python.
func Head(s string, n int) string { return Cut(s, 0, n) }

// Max : borne « jusqu'au bout » pour Cut.
const Max = math.MaxInt32

// Last : url.rstrip("/").rsplit("/", 1)[-1].
func Last(url string) string {
	u := strings.TrimRight(url, "/")
	if i := strings.LastIndex(u, "/"); i >= 0 {
		return u[i+1:]
	}
	return u
}

// Set : ensemble de chaînes.
type Set map[string]bool

func SetOf(xs ...string) Set {
	s := Set{}
	for _, x := range xs {
		s[x] = true
	}
	return s
}

func (s Set) Add(xs ...string) Set {
	for _, x := range xs {
		s[x] = true
	}
	return s
}

func (s Set) Has(x string) bool { return s[x] }

// Sorted : sorted(set).
func (s Set) Sorted() []string {
	out := make([]string, 0, len(s))
	for k := range s {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func (s Set) Inter(o Set) Set {
	r := Set{}
	for k := range s {
		if o[k] {
			r[k] = true
		}
	}
	return r
}

func (s Set) Minus(o Set) Set {
	r := Set{}
	for k := range s {
		if !o[k] {
			r[k] = true
		}
	}
	return r
}

func (s Set) Union(o Set) Set {
	r := Set{}
	for k := range s {
		r[k] = true
	}
	for k := range o {
		r[k] = true
	}
	return r
}

// Sorted : sorted(liste de chaînes) (copie).
func Sorted(xs []string) []string {
	out := append([]string(nil), xs...)
	sort.Strings(out)
	return out
}

// Contains : x in liste.
func Contains(xs []string, x string) bool {
	for _, e := range xs {
		if e == x {
			return true
		}
	}
	return false
}

// Join : ", ".join(...) sur des chaînes.
func Join(xs []string, sep string) string { return strings.Join(xs, sep) }

// Truthy pour des paramètres de texte : str(v).strip().lower() in ("true", "1", "yes", "on").
func TruthyText(v any) bool {
	switch PyLower(strings.TrimSpace(Py(v))) {
	case "true", "1", "yes", "on":
		return true
	}
	return false
}

// Any : liste Go -> []any (pour les preuves).
func Any[T any](xs []T) []any {
	out := make([]any, len(xs))
	for i, x := range xs {
		out[i] = x
	}
	return out
}
