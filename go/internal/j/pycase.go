package j

import (
	"sort"
	"strings"
)

// PyLower : str.lower() de CPython (tables générées : pycase_gen.go), y compris « İ » -> « i̇ » et le sigma final
// contextuel (Σ -> ς en fin de mot), que strings.ToLower ne reproduit pas.
func PyLower(s string) string {
	if isASCII(s) {
		return strings.ToLower(s)
	}
	rs := []rune(s)
	var b strings.Builder
	b.Grow(len(s))
	for i, r := range rs {
		if r == 'Σ' {
			if finalSigma(rs, i) {
				b.WriteRune('ς')
			} else {
				b.WriteRune('σ')
			}
			continue
		}
		if m, ok := pyLowerMap[r]; ok {
			b.WriteString(m)
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// PyUpper : str.upper() de CPython (« ß » -> « SS », ligatures, etc.).
func PyUpper(s string) string {
	if isASCII(s) {
		return strings.ToUpper(s)
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if m, ok := pyUpperMap[r]; ok {
			b.WriteString(m)
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// finalSigma : contexte Final_Sigma de CPython (handle_capital_sigma) : un caractère à casse avant (en sautant les
// ignorables), et aucun après (en sautant les ignorables).
func finalSigma(rs []rune, i int) bool {
	j := i - 1
	for j >= 0 && inRanges(rs[j], pyCaseIgnorable) {
		j--
	}
	if j < 0 || !inRanges(rs[j], pyCased) {
		return false
	}
	k := i + 1
	for k < len(rs) && inRanges(rs[k], pyCaseIgnorable) {
		k++
	}
	return k == len(rs) || !inRanges(rs[k], pyCased)
}

func inRanges(r rune, t [][2]rune) bool {
	i := sort.Search(len(t), func(i int) bool { return t[i][1] >= r })
	return i < len(t) && t[i][0] <= r
}
