package j

import (
	"fmt"
	"math/big"
	"strings"
	"unicode"
)

// DigitVal : valeur d'un chiffre décimal Unicode (catégorie Nd, attribuée par blocs contigus de 10).
func DigitVal(r rune) (int64, bool) {
	if r >= '0' && r <= '9' {
		return int64(r - '0'), true
	}
	if !unicode.IsDigit(r) {
		return 0, false
	}
	start := r
	for unicode.IsDigit(start - 1) {
		start--
	}
	return int64(r-start) % 10, true
}

// PyInt : int(s) de Python en base 10 sur une chaîne : espaces autour, signe, « _ » entre deux chiffres, chiffres
// décimaux Unicode, au plus 4300 chiffres ; panique ValueError (message Python : repr de la chaîne) sinon. Espaces
// retirés par int() : ASCII \t \n \v \f \r et espace, plus les espaces Unicode non ASCII, soit exactement
// unicode.IsSpace (U+001C à U+001F, espaces pour str.isspace(), ne le sont pas pour int()).
func PyInt(s string) *big.Int {
	bad := func() { panic(fmt.Sprintf("ValueError: invalid literal for int() with base 10: %s", Repr(s))) }
	r := []rune(strings.TrimFunc(s, unicode.IsSpace))
	i, neg := 0, false
	if len(r) > 0 && (r[0] == '+' || r[0] == '-') {
		neg, i = r[0] == '-', 1
	}
	n, ten := new(big.Int), big.NewInt(10)
	nd, under := 0, false
	for ; i < len(r); i++ {
		if r[i] == '_' {
			if nd == 0 || under {
				bad()
			}
			under = true
			continue
		}
		d, ok := DigitVal(r[i])
		if !ok {
			bad()
		}
		n.Mul(n, ten).Add(n, big.NewInt(d))
		nd, under = nd+1, false
	}
	if nd == 0 || under {
		bad()
	}
	if nd > 4300 {
		panic("ValueError: Exceeds the limit (4300 digits) for integer string conversion")
	}
	if neg {
		n.Neg(n)
	}
	return n
}

// AtoiStrict : int(s) de Python (PyInt) ramené à un int ; une valeur hors de l'intervalle int64 (que Python
// accepterait) panique.
func AtoiStrict(s string) int {
	n := PyInt(s)
	if !n.IsInt64() {
		panic(fmt.Sprintf("OverflowError: entier hors de l'intervalle int64 : %s", Repr(s)))
	}
	return int(n.Int64())
}
