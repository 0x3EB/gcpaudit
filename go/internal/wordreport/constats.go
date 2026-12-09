package wordreport

// Constats d'une vulnérabilité : portage de gcpaudit/constats.py. Les lignes de preuve d'un point de contrôle qui ne
// diffèrent que par l'élément (principal, instance, bucket...) forment un constat : sa cause (les autres colonnes) et
// la liste des éléments concernés, leurs attributs propres (zone, IP publique...) notés à côté d'eux. Un même constat
// relevé dans plusieurs projets avec les mêmes éléments n'est écrit qu'une fois, avec la liste des projets ;
// l'identifiant et le numéro du projet de la ligne y sont remplacés par PROJECT_ID et PROJECT_NUMBER (notation de la
// documentation Google), un constat d'un seul projet gardant ses valeurs exactes. Feuille « Constats » du classeur
// annexe : constats de points de contrôle différents réunis quand ils portent sur les mêmes éléments, dans les mêmes
// projets et au même endroit.

import (
	"sort"
	"strconv"
	"strings"

	"gcpaudit/internal/i18n"
	"gcpaudit/internal/j"
	"gcpaudit/internal/vln"
)

// colonnes qui désignent l'élément d'une ligne de preuve : la première de la ligne qui en fait partie, sauf exception
var itemKeys = j.SetOf("principal", "membre", "utilisateur", "groupe", "compte", "compte de service", "instance",
	"bucket", "dataset", "table", "cluster", "dépôt", "image", "clé", "déclencheur", "règle", "sous-réseau", "réseau",
	"disque", "instantané", "MIG", "backend", "abonnement", "topic", "secret", "contact", "adresse", "fournisseur",
	"pool", "sink", "exclusion", "access id", "NAT", "proxy", "politique", "service", "fonction")

// PE-007 : une ligne par compte de déploiement et par principal ; la cause est l'accès au compte, l'élément le principal
var itemOf = map[string]string{"PE-007": "principal"}

// attributs propres à un élément : localisation et état (valeur seule), autres (« colonne : valeur ») ; PE-002 :
// l'exploitation d'un droit d'usurpation dépend des droits de déploiement de chaque principal
var (
	placeKeys = []string{"zone", "région", "emplacement", "état"}
	attrBase  = []string{"IP publique", "nœud GKE", "rôles élevés", "autres rôles élevés", "actAs"}
	attrOf    = map[string][]string{"PE-002": {"exploitation"}}
	blankVals = j.SetOf("", "—", "-", "non", "None")
	// valeurs omises de la description d'une cause (feuille « Constats ») : « non » y reste significatif
	emptyVals = j.SetOf("", "—", "-")
	// endroit où porte un constat (réunion de constats de points de contrôle différents)
	anchorKeys    = []string{"portée", "SA cible"}
	anchorProject = j.SetOf("IAM-008", "KMS-003")
)

const (
	projectID     = "PROJECT_ID"
	projectNumber = "PROJECT_NUMBER"
	idChars       = "abcdefghijklmnopqrstuvwxyz0123456789-"
	digitChars    = "0123456789"
)

// pair : (colonne, valeur).
type pair struct{ k, v string }

// constatItem : élément d'un constat et ses attributs.
type constatItem struct {
	name   string
	extras []pair
}

// Constat : constats.of_check : point de contrôle, projets, colonne de l'élément ("" : aucune, la ligne entière est la
// cause), colonnes (élément compris, attributs exclus), éléments, cause, lignes de preuve, ressource exposée ou liée
// à un chemin de privilèges, notation PROJECT_ID / PROJECT_NUMBER dans les valeurs. Valeurs non traduites.
type Constat struct {
	ID       string
	Projects []string
	Item     string
	Cols     []string
	Items    []constatItem
	Values   []string
	Cause    []pair
	Rows     int
	Hot      bool
	Tokens   bool
}

// constatLine : ligne de la feuille « Constats » : un ou plusieurs constats, de points de contrôle différents.
type constatLine struct{ cs []*Constat }

// pyText : constats.text : valeur d'une ligne de preuve en texte (None : vide).
func pyText(x any) string {
	if v := j.Of(x); !v.Nil() {
		return v.Py()
	}
	return ""
}

// swap : occurrences entières de word (sans caractère de chars accolé) remplacées par token.
func swap(s, word, token, chars string) string {
	if word == "" {
		return s
	}
	var b strings.Builder
	i, k := 0, strings.Index(s, word)
	for k >= 0 {
		end := k + len(word)
		if (k == 0 || strings.IndexByte(chars, s[k-1]) < 0) && (end == len(s) || strings.IndexByte(chars, s[end]) < 0) {
			b.WriteString(s[i:k])
			b.WriteString(token)
			i = end
			k = indexFrom(s, word, end)
		} else {
			k = indexFrom(s, word, k+1)
		}
	}
	b.WriteString(s[i:])
	return b.String()
}

func indexFrom(s, word string, from int) int {
	if from > len(s) {
		return -1
	}
	if n := strings.Index(s[from:], word); n >= 0 {
		return from + n
	}
	return -1
}

// relative : identifiant et numéro du projet de la ligne remplacés par PROJECT_ID et PROJECT_NUMBER.
func relative(s, p, n string) string {
	return swap(swap(s, p, projectID, idChars), n, projectNumber, digitChars)
}

// absolute : inverse de relative pour un projet.
func absolute(s, p, n string) string {
	if p != "" {
		s = strings.ReplaceAll(s, projectID, p)
	}
	if n != "" {
		s = strings.ReplaceAll(s, projectNumber, n)
	}
	return s
}

// itemKeyOf : colonne qui désigne l'élément d'une ligne ("" : aucune).
func itemKeyOf(cid string, row *j.OMap) string {
	if k, ok := itemOf[cid]; ok && row.Has(k) {
		return k
	}
	for _, kv := range row.Items() {
		if itemKeys.Has(kv.K) {
			return kv.K
		}
	}
	return ""
}

func attrKeys(cid string) []string {
	out := append(append(append([]string{}, placeKeys...), attrBase...), attrOf[cid]...)
	return out
}

func isPlace(k string) bool {
	for _, x := range placeKeys {
		if x == k {
			return true
		}
	}
	return false
}

// label : élément avec ses attributs, dans la langue du rapport : « web-1 (europe-west1-b ; IP publique : …) ».
func label(tr *i18n.Tr, it constatItem) string {
	var parts []string
	for _, e := range it.extras {
		if isPlace(e.k) {
			parts = append(parts, tr.Value(e.v))
		} else {
			parts = append(parts, tr.Column(e.k)+tr.T(" : ")+tr.Value(e.v))
		}
	}
	if len(parts) > 0 {
		return tr.Value(it.name) + " (" + strings.Join(parts, tr.T(" ; ")) + ")"
	}
	return tr.Value(it.name)
}

// itemSig : constats.item_sig (tri des éléments d'un constat).
func itemSig(it constatItem) string {
	parts := []string{it.name}
	for _, e := range it.extras {
		parts = append(parts, e.k+"\x1f"+e.v)
	}
	return strings.Join(parts, "\x1e")
}

// enc : clé sans collision d'une suite de textes (tuple Python).
func enc(xs ...string) string {
	var b strings.Builder
	for _, x := range xs {
		b.WriteString(strconv.Itoa(len(x)))
		b.WriteByte(':')
		b.WriteString(x)
	}
	return b.String()
}

func encPairs(ps []pair) string {
	xs := make([]string, 0, 2*len(ps))
	for _, p := range ps {
		xs = append(xs, p.k, p.v)
	}
	return enc(xs...)
}

func samePairs(a, b []pair) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func hasPair(ps []pair, p pair) bool {
	for _, x := range ps {
		if x == p {
			return true
		}
	}
	return false
}

// ofCheck : constats.of_check : constats d'un point de contrôle, dans l'ordre d'apparition (projets du groupe, lignes
// des ressources exposées ou liées à un chemin de privilèges en tête) ; numbers : {projet: numéro}.
func ofCheck(group []vln.Item, hot j.Set, numbers map[string]string) []*Constat {
	cid := vln.Str(group[0].R, "id")
	type acc struct {
		p, n, item string
		cols       []string
		cause      []pair
		items      []constatItem
		rows       int
		hot        bool
	}
	first := map[string]*acc{}
	var order []string
	for _, pr := range Ranked(group, hot) {
		p, n := pr.p, numbers[pr.p]
		for _, row := range pr.rows {
			item := itemKeyOf(cid, row)
			var skip []string
			if item != "" {
				skip = attrKeys(cid)
			}
			skipped := j.SetOf(skip...)
			rel := map[string]string{}
			var keys []string
			for _, kv := range row.Items() {
				keys = append(keys, kv.K)
				rel[kv.K] = relative(pyText(kv.V.X), p, n)
			}
			var cause []pair
			for _, k := range keys {
				if k != item && !skipped.Has(k) {
					cause = append(cause, pair{k, rel[k]})
				}
			}
			key := enc(p, item, encPairs(cause))
			c := first[key]
			if c == nil {
				var cols []string
				for _, k := range keys {
					if !skipped.Has(k) {
						cols = append(cols, k)
					}
				}
				c = &acc{p: p, n: n, item: item, cols: cols, cause: cause}
				first[key] = c
				order = append(order, key)
			}
			if item != "" {
				it := constatItem{name: rel[item]}
				for _, k := range skip {
					if v, ok := rel[k]; ok && !blankVals.Has(j.PyStrip(v)) {
						it.extras = append(it.extras, pair{k, v})
					}
				}
				dup := false
				for _, x := range c.items {
					if x.name == it.name && samePairs(x.extras, it.extras) {
						dup = true
						break
					}
				}
				if !dup {
					c.items = append(c.items, it)
				}
			}
			c.rows++
			if !c.hot {
				for _, nm := range vln.ResNames(row) {
					if hot.Has(nm) {
						c.hot = true
						break
					}
				}
			}
		}
	}
	var out []*Constat
	by := map[string]*Constat{}
	nums := map[*Constat][]string{}
	for _, key := range order {
		c := first[key]
		sigs := make([]string, len(c.items))
		for i, it := range c.items {
			sigs[i] = itemSig(it)
		}
		sort.Strings(sigs)
		k2 := enc(c.item, encPairs(c.cause), enc(sigs...))
		x := by[k2]
		if x == nil {
			x = &Constat{ID: cid, Item: c.item, Cols: c.cols, Items: c.items, Cause: c.cause}
			by[k2] = x
			out = append(out, x)
		}
		x.Projects = append(x.Projects, c.p)
		nums[x] = append(nums[x], c.n)
		x.Rows += c.rows
		x.Hot = x.Hot || c.hot
	}
	for _, x := range out {
		if len(x.Projects) == 1 {
			p, n := x.Projects[0], nums[x][0]
			items := make([]constatItem, len(x.Items))
			for i, it := range x.Items {
				ni := constatItem{name: absolute(it.name, p, n)}
				for _, e := range it.extras {
					ni.extras = append(ni.extras, pair{e.k, absolute(e.v, p, n)})
				}
				items[i] = ni
			}
			x.Items = items
			cause := make([]pair, len(x.Cause))
			for i, e := range x.Cause {
				cause[i] = pair{e.k, absolute(e.v, p, n)}
			}
			x.Cause = cause
		}
		var strs []string
		for _, it := range x.Items {
			x.Values = append(x.Values, it.name)
			strs = append(strs, it.name)
		}
		for _, it := range x.Items {
			for _, e := range it.extras {
				strs = append(strs, e.v)
			}
		}
		for _, e := range x.Cause {
			strs = append(strs, e.v)
		}
		if len(x.Projects) > 1 {
			for _, s := range strs {
				if strings.Contains(s, projectID) || strings.Contains(s, projectNumber) {
					x.Tokens = true
					break
				}
			}
		}
	}
	return out
}

// anchor : endroit où porte un constat (portée des droits, compte de service visé) ; faux : jamais réuni.
func anchor(c *Constat) (string, bool) {
	cause := map[string]string{}
	for _, e := range c.Cause {
		cause[e.k] = e.v
	}
	for _, k := range anchorKeys {
		if v, ok := cause[k]; ok {
			return vln.Norm(v), true
		}
	}
	if c.ID == "PE-007" {
		if strings.HasPrefix(cause["voie d'accès"], "politique du compte") {
			return vln.Norm(cause["compte"]), true
		}
		return "", false
	}
	if anchorProject.Has(c.ID) {
		return "projet", true
	}
	return "", false
}

// mergedConstats : constats.merged : lignes de la feuille « Constats ».
func mergedConstats(perCheck [][]*Constat) []*constatLine {
	var out []*constatLine
	by := map[string]*constatLine{}
	for _, cs := range perCheck {
		for _, c := range cs {
			a, ok := anchor(c)
			key, keyed := "", false
			if ok && len(c.Values) > 0 {
				seen := j.Set{}
				var vals []string
				for _, v := range c.Values {
					if nv := vln.Norm(v); !seen.Has(nv) {
						seen.Add(nv)
						vals = append(vals, nv)
					}
				}
				sort.Strings(vals)
				ps := append([]string{}, c.Projects...)
				sort.Strings(ps)
				key, keyed = enc(a, enc(vals...), enc(ps...)), true
			}
			if keyed {
				if line := by[key]; line != nil {
					dup := false
					for _, x := range line.cs {
						if x.ID == c.ID {
							dup = true
							break
						}
					}
					if !dup {
						line.cs = append(line.cs, c)
						continue
					}
				}
			}
			line := &constatLine{cs: []*Constat{c}}
			out = append(out, line)
			if keyed {
				if _, exists := by[key]; !exists {
					by[key] = line
				}
			}
		}
	}
	return out
}

// lineItems : constats.line_items : éléments d'une ligne de la feuille « Constats », avec les attributs relevés par
// chacun de ses constats.
func lineItems(line *constatLine) []constatItem {
	var out []constatItem
	for _, it := range line.cs[0].Items {
		ex := append([]pair{}, it.extras...)
		for _, c := range line.cs[1:] {
			for _, it2 := range c.Items {
				if vln.Norm(it2.name) == vln.Norm(it.name) {
					var add []pair
					for _, e := range it2.extras {
						if !hasPair(ex, e) {
							add = append(add, e)
						}
					}
					ex = append(ex, add...)
				}
			}
		}
		out = append(out, constatItem{it.name, ex})
	}
	return out
}
