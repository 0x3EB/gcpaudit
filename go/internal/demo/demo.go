// Package demo : collectes fictives de démonstration (identiques à gcpaudit/demo.py, générées par
// tools/gen_from_python.py) embarquées dans l'exécutable.
package demo

import (
	_ "embed"

	"gcpaudit/internal/j"
)

//go:embed raw_prod.json
var rawProd []byte

//go:embed raw_dev.json
var rawDev []byte

// Raws : projet de production puis projet de développement (mouvement latéral dev -> prod).
func Raws() []j.V {
	var out []j.V
	for _, b := range [][]byte{rawProd, rawDev} {
		v, err := j.DecodeBytes(b)
		if err != nil {
			panic(err)
		}
		out = append(out, j.Of(v))
	}
	return out
}
