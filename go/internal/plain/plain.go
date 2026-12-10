// Package plain : lecture client des tableaux de constats (rapport Word et classeur annexe), portage de
// gcpaudit/plain.py. Une colonne de liste est écrite un élément par ligne ; une valeur codée de Google Cloud en clair
// (la valeur exacte entre parenthèses pour une configuration) ; une colonne au nom technique est titrée en clair ; les
// colonnes techniques (preuve exacte destinée à l'auditeur) et secondaires, comme les attributs des comptes, sont dans
// le classeur annexe seulement. Les données
// (findings.json, règles CVSS, regroupement des constats) gardent les valeurs exactes : seul l'affichage change.
package plain

import "strings"

// Text : valeur d'une cellule écrite en clair (valeur codée connue), sinon telle quelle.
func Text(col, v string) string {
	if x, ok := values[col][v]; ok {
		return x
	}
	return v
}

// Separator : séparateur des éléments d'une colonne de liste ("" sinon).
func Separator(cid, col string) string {
	if s, ok := checkLists[[2]string{cid, col}]; ok && s != "" {
		return s
	}
	return lists[col]
}

// Lines : lignes d'une cellule : chaque ligne de la valeur, chaque élément d'une colonne de liste sur sa propre
// ligne (séparateur hors parenthèses), valeurs codées en clair.
func Lines(cid, col, v string) []string {
	sep := Separator(cid, col)
	var out []string
	for _, line := range strings.Split(v, "\n") {
		parts := []string{line}
		if sep != "" {
			parts = SplitOutside(line, sep)
		}
		for _, p := range parts {
			out = append(out, Text(col, p))
		}
	}
	return out
}

// Header : en-tête en clair d'une colonne au nom technique, sinon le nom de la colonne.
func Header(col string) string {
	if h, ok := headers[col]; ok {
		return h
	}
	return col
}

// Technical : colonne du classeur annexe seulement : preuve technique ou colonne secondaire d'un point de contrôle ;
// le tableau du rapport Word garde les colonnes essentielles.
func Technical(cid, col string) bool { return technical[[2]string{cid, col}] }

// WordAttr : attribut d'un élément écrit à côté de lui dans le rapport Word : un attribut d'un compte (fonction,
// privilège, rôles élevés, projet d'origine) n'y figure que s'il fait l'objet du point de contrôle.
func WordAttr(cid, k string) bool { return !accountAttrs[k] || keptAttrs[[2]string{cid, k}] }

// AccountAttr : attribut d'un compte (fonction, privilège, rôles élevés, projet d'origine) : une colonne à lui dans le
// classeur annexe.
func AccountAttr(k string) bool { return accountAttrs[k] }

// AccountAttrs : attributs d'un compte, dans l'ordre de plain.ACCOUNT_ATTRS.
func AccountAttrs() []string { return append([]string{}, accountAttrOrder...) }

// AnnexCol : colonne ou attribut écrit dans le classeur annexe : tous, sauf la fonction d'un compte hors keptAttrs.
func AnnexCol(cid, k string) bool { return !functionAttrs[k] || keptAttrs[[2]string{cid, k}] }

// SplitOutside : fragments de v séparés par sep, hors parenthèses : « a (b, c), d » -> [« a (b, c) », « d »].
func SplitOutside(v, sep string) []string {
	var out []string
	depth, start := 0, 0
	for i := 0; i < len(v); {
		switch {
		case v[i] == '(':
			depth++
		case v[i] == ')':
			if depth > 0 {
				depth--
			}
		case depth == 0 && strings.HasPrefix(v[i:], sep):
			out = append(out, v[start:i])
			i += len(sep)
			start = i
			continue
		}
		i++
	}
	return append(out, v[start:])
}
