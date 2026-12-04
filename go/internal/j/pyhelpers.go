package j

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"unicode"
)

// PyType : type(x).__name__ de la valeur que json.loads aurait produite.
func PyType(v V) string {
	switch x := v.X.(type) {
	case nil:
		return "NoneType"
	case bool:
		return "bool"
	case string:
		return "str"
	case []any:
		return "list"
	case json.Number:
		if strings.ContainsAny(string(x), ".eE") {
			return "float"
		}
		return "int"
	case float64, float32:
		return "float"
	case int, int64, int32, uint, uint64:
		return "int"
	}
	if v.IsMap() {
		return "dict"
	}
	return fmt.Sprintf("%T", v.X)
}

// PyJoin : sep.join(xs) de Python : TypeError si un élément n'est pas une chaîne.
func PyJoin(sep string, xs []V) string {
	parts := make([]string, len(xs))
	for i, x := range xs {
		s, ok := x.X.(string)
		if !ok {
			panic(fmt.Sprintf("TypeError: sequence item %d: expected str instance, %s found", i, PyType(x)))
		}
		parts[i] = s
	}
	return strings.Join(parts, sep)
}

// IsPySpace : str.isspace() Python pour un caractère.
func IsPySpace(r rune) bool { return unicode.IsSpace(r) || (r >= 0x1c && r <= 0x1f) }

// PyStrip : str.strip() Python.
func PyStrip(s string) string { return strings.TrimFunc(s, IsPySpace) }

// PyRound : round(x, nd) Python sur un flottant (arrondi correct de la valeur binaire exacte, demi au pair).
func PyRound(x float64, nd int) float64 {
	f, _ := strconv.ParseFloat(strconv.FormatFloat(x, 'f', nd, 64), 64)
	return f
}
