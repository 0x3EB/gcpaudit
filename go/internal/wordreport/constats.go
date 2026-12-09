package wordreport

// Constats d'un point de contrôle : portage de gcpaudit/constats.py. Une ligne de preuve relie, dans un projet, au plus
// deux éléments : qui (principal, membre, utilisateur, groupe) et quoi (compte de service visé, compte de déploiement,
// instance, bucket, règle...) ; ses autres colonnes forment la cause. Les lignes de même cause sont réunies en blocs
// exacts « qui × quoi × où » : une ligne liste les éléments qui, les éléments quoi et les projets, et chaque combinaison
// listée est vérifiée dans chaque projet de la ligne ; sinon la ligne se coupe en blocs complets, le découpage qui en
// donne le moins. Les attributs propres à un élément (zone, état, IP publique, rôles élevés, privilège d'un compte de
// service, profil...) sont notés à côté de lui ; une valeur qui diffère d'un projet à l'autre est précédée de ses
// projets. Classeur annexe : une longue liste écrite de façon compacte, colonne « aussi dans » (autres points de contrôle
// de la vulnérabilité qui relèvent un même fait).

import (
	"strconv"
	"strings"
	"unicode/utf8"

	"gcpaudit/internal/i18n"
	"gcpaudit/internal/j"
	"gcpaudit/internal/plain"
	"gcpaudit/internal/vln"
)

// colonnes qui désignent l'élément qui et l'élément quoi d'une ligne : la première de la ligne qui en fait partie, de
// valeur non vide
var (
	whoKeys  = j.SetOf("principal", "membre", "utilisateur", "groupe")
	whatKeys = j.SetOf("SA cible", "compte", "compte de service", "instance", "bucket", "bucket sans règle",
		"bucket sans CMEK", "dataset", "dataset sans CMEK", "table", "cluster", "dépôt", "image", "clé", "déclencheur",
		"règle", "sous-réseau", "réseau", "disque", "instantané", "MIG", "backend", "abonnement", "topic", "secret",
		"secret sans rotation", "contact", "adresse", "fournisseur", "pool", "sink", "exclusion", "access id", "NAT",
		"proxy", "politique", "service", "fonction", "fonction gen1", "ressource")
)

// attributs propres à un élément : localisation et état (valeur seule), autres (« colonne : valeur ») ; privilège d'un
// compte de service écrit une fois par endroit ; valeurs omises
var (
	placeKeys = j.SetOf("zone", "région", "emplacement", "état")
	whoAttrs  = j.SetOf("rôles élevés", "autres rôles élevés", "fonction du compte")
	whatAttrs = j.SetOf("zone", "région", "emplacement", "état", "IP publique", "nœud GKE", "privilège du SA",
		"fonction du compte cible", "projet d'origine", "version", "déploiement")
	// attribut noté à côté de l'élément quoi bien que la ligne ait un élément qui (fonction du compte de déploiement
	// de PE-007, que les principaux de la ligne peuvent obtenir)
	whatSide = map[[2]string]bool{{"PE-007", "fonction du compte"}: true}
	// attribut d'un compte : noté à côté de l'élément seulement s'il désigne ce compte (sinon, déclencheur de CB-002
	// ou instance de PE-003, il reste dans la cause) ; nom écrit à côté de l'élément
	accountKeys = j.SetOf("principal", "membre", "compte", "compte de service", "SA cible")
	ownKeys     = map[string]j.Set{"fonction du compte": accountKeys, "fonction du compte cible": accountKeys}
	attrName    = map[string]string{"fonction du compte cible": "fonction du compte"}
	privKeys    = j.SetOf("privilège du SA")
	scopeWords  = j.SetOf("projet", "dossier", "organisation")
	blankVals   = j.SetOf("", "—", "-", "non", "None")
	emptyVals   = j.SetOf("", "—", "-")
)

// écriture compacte d'une liste du classeur annexe au-delà de listMax éléments
const (
	listMax    = 20
	minCommon  = 6
	sepChars   = "-_.:/@ "
	wordChars  = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-"
	digitChars = "0123456789"
)

// pair : (colonne, valeur).
type pair struct{ k, v string }

// constatItem : élément d'un bloc et ses attributs.
type constatItem struct {
	name   string
	extras []pair
}

// Constat : bloc de constats.of_check : point de contrôle, projets, colonnes des éléments qui et quoi ("" : aucun),
// colonnes affichées (attributs exclus), cause, éléments, lignes de preuve, ressource exposée ou liée à un chemin de
// privilèges. Valeurs non traduites.
type Constat struct {
	ID       string
	Projects []string
	Who      string
	What     string
	Cols     []string
	Cause    []pair
	Whos     []constatItem
	Whats    []constatItem
	Rows     int
	Hot      bool
}

// pyText : constats.text : valeur d'une ligne de preuve en texte (None : vide).
func pyText(x any) string {
	if v := j.Of(x); !v.Nil() {
		return v.Py()
	}
	return ""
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

// named : constats.named : « projet 123456789012 » -> « projet demo-shop-prod » pour un projet audité (names :
// {numéro: identifiant}).
func named(s string, names map[string]string) string {
	const w = "projet "
	if len(names) == 0 || !strings.Contains(s, w) {
		return s
	}
	var b strings.Builder
	i, at := 0, strings.Index(s, w)
	for at >= 0 {
		k := at + len(w)
		e := k
		for e < len(s) && strings.IndexByte(digitChars, s[e]) >= 0 {
			e++
		}
		if id, ok := names[s[k:e]]; ok && e > k && (at == 0 || strings.IndexByte(wordChars, s[at-1]) < 0) &&
			(e == len(s) || strings.IndexByte(wordChars, s[e]) < 0) {
			b.WriteString(s[i:k])
			b.WriteString(id)
			i = e
		}
		at = indexFrom(s, w, k)
	}
	b.WriteString(s[i:])
	return b.String()
}

// get : valeur d'une colonne d'une ligne.
func get(row []pair, k string) string {
	for _, kv := range row {
		if kv.k == k {
			return kv.v
		}
	}
	return ""
}

// firstKey : constats.first_key : première colonne de la ligne parmi keys, de valeur non vide ("" : aucune).
func firstKey(row []pair, keys j.Set) string {
	for _, kv := range row {
		if keys.Has(kv.k) && !emptyVals.Has(j.PyStrip(kv.v)) {
			return kv.k
		}
	}
	return ""
}

// rolesOf : constats.roles_of : colonnes qui et quoi d'une ligne ("" : aucune) et côté de chaque attribut (« who » ou
// « what »), dans l'ordre de la ligne (cid : point de contrôle).
func rolesOf(row []pair, cid string) (string, string, []pair) {
	who, what := firstKey(row, whoKeys), firstKey(row, whatKeys)
	var attrs []pair
	for _, kv := range row {
		side := ""
		switch {
		case whatSide[[2]string{cid, kv.k}]:
			if what != "" {
				side = "what"
			} else if who != "" {
				side = "who"
			}
		case whoAttrs.Has(kv.k):
			if who != "" {
				side = "who"
			} else if what != "" {
				side = "what"
			}
		case whatAttrs.Has(kv.k):
			if what != "" {
				side = "what"
			} else if who != "" {
				side = "who"
			}
		default:
			continue
		}
		if side == "" {
			continue
		}
		if own, ok := ownKeys[kv.k]; ok {
			el := who
			if side == "what" {
				el = what
			}
			if !own.Has(el) {
				continue
			}
		}
		attrs = append(attrs, pair{kv.k, side})
	}
	return who, what, attrs
}

// attrValue : constats.attr_value : valeur d'un attribut à partir de ses valeurs par projet : la valeur seule si elle
// est la même dans tous les projets, sinon chaque valeur précédée de ses projets ; faux : aucune valeur.
func attrValue(vals map[string]string, projects []string) (string, bool) {
	var ps []string
	for _, p := range projects {
		if _, ok := vals[p]; ok {
			ps = append(ps, p)
		}
	}
	var nb []pair
	uniq := j.Set{}
	for _, p := range ps {
		if v := vals[p]; !blankVals.Has(j.PyStrip(v)) {
			nb = append(nb, pair{p, v})
			uniq.Add(v)
		}
	}
	if len(nb) == 0 {
		return "", false
	}
	if len(uniq) == 1 && len(nb) == len(ps) {
		return nb[0].v, true
	}
	var order []string
	by := map[string][]string{}
	for _, x := range nb {
		if _, ok := by[x.v]; !ok {
			order = append(order, x.v)
		}
		by[x.v] = append(by[x.v], x.k)
	}
	parts := make([]string, len(order))
	for i, v := range order {
		parts[i] = strings.Join(by[v], ", ") + " : " + v
	}
	return strings.Join(parts, " ; "), true
}

// privPlaces : constats.priv_places : privilège d'un compte de service vu du projet p (« rôle | dossier 22 : rôle »)
// -> [(endroit, rôle)] ; faux : autre forme (chaîne d'accès « via ... »).
func privPlaces(v, p string, projects []string) ([]pair, bool) {
	if blankVals.Has(j.PyStrip(v)) {
		return nil, true
	}
	parts := strings.Split(v, " | ")
	if len(parts) > 2 || strings.HasPrefix(v, "via ") || strings.Contains(v, " → ") {
		return nil, false
	}
	out := []pair{{p, parts[0]}}
	if len(parts) == 2 {
		where, role, sep := strings.Cut(parts[1], " : ")
		kind, name, _ := strings.Cut(where, " ")
		if !sep || !scopeWords.Has(kind) || name == "" {
			return nil, false
		}
		if kind == "projet" && containsStr(projects, name) {
			out = append(out, pair{name, role})
		} else {
			out = append(out, pair{where, role})
		}
	}
	return out, true
}

// privValue : constats.priv_value : privilège d'un compte de service relevé dans plusieurs projets, une fois par
// endroit (projets audités puis autres endroits, ceux de même rôle réunis) ; faux : une valeur d'une autre forme.
func privValue(vals map[string]string, projects []string) (string, bool) {
	var order []string
	places := map[string][]string{}
	for _, p := range projects {
		v, in := vals[p]
		if !in {
			continue
		}
		pl, ok := privPlaces(v, p, projects)
		if !ok {
			return "", false
		}
		for _, x := range pl {
			rs, seen := places[x.k]
			if !seen {
				order = append(order, x.k)
				places[x.k] = nil
			}
			if !containsStr(rs, x.v) {
				places[x.k] = append(rs, x.v)
			}
		}
	}
	var wheres []string
	for _, x := range projects {
		if _, ok := places[x]; ok {
			wheres = append(wheres, x)
		}
	}
	for _, x := range order {
		if !containsStr(projects, x) {
			wheres = append(wheres, x)
		}
	}
	var rorder []string
	by := map[string][]string{}
	for _, w := range wheres {
		r := strings.Join(places[w], ", ")
		if _, ok := by[r]; !ok {
			rorder = append(rorder, r)
		}
		by[r] = append(by[r], w)
	}
	parts := make([]string, len(rorder))
	for i, r := range rorder {
		parts[i] = strings.Join(by[r], ", ") + " : " + r
	}
	return strings.Join(parts, " ; "), true
}

// biclique : bloc complet : chaque qui relié à chaque quoi ("" : élément absent).
type biclique struct{ ws, ts []string }

// bicliques : constats.bicliques : blocs complets couvrant les couples (qui, quoi) : un seul côté, un bloc ; deux
// côtés, les quoi réunis par ensemble de qui identique ou les qui par ensemble de quoi identique, le découpage qui
// donne le moins de blocs (égalité : le premier).
func bicliques(pairs [][2]string) []biclique {
	var whos, whats []string
	sw, st := j.Set{}, j.Set{}
	for _, pr := range pairs {
		if !sw.Has(pr[0]) {
			sw.Add(pr[0])
			whos = append(whos, pr[0])
		}
		if !st.Has(pr[1]) {
			st.Add(pr[1])
			whats = append(whats, pr[1])
		}
	}
	if (len(whos) == 1 && whos[0] == "") || (len(whats) == 1 && whats[0] == "") {
		return []biclique{{whos, whats}}
	}
	rel := map[[2]string]bool{}
	for _, pr := range pairs {
		rel[pr] = true
	}
	var whatOrder, whoOrder []string
	byWhat, byWho := map[string]*biclique{}, map[string]*biclique{}
	for _, t := range whats {
		var ws []string
		for _, w := range whos {
			if rel[[2]string{w, t}] {
				ws = append(ws, w)
			}
		}
		k := enc(ws...)
		b := byWhat[k]
		if b == nil {
			b = &biclique{ws: ws}
			byWhat[k] = b
			whatOrder = append(whatOrder, k)
		}
		b.ts = append(b.ts, t)
	}
	for _, w := range whos {
		var ts []string
		for _, t := range whats {
			if rel[[2]string{w, t}] {
				ts = append(ts, t)
			}
		}
		k := enc(ts...)
		b := byWho[k]
		if b == nil {
			b = &biclique{ts: ts}
			byWho[k] = b
			whoOrder = append(whoOrder, k)
		}
		b.ws = append(b.ws, w)
	}
	order, by := whatOrder, byWhat
	if len(whoOrder) < len(whatOrder) {
		order, by = whoOrder, byWho
	}
	out := make([]biclique, len(order))
	for i, k := range order {
		out[i] = *by[k]
	}
	return out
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

// ofCheck : constats.of_check : blocs d'un point de contrôle dans l'ordre d'apparition (projets du groupe, lignes des
// ressources exposées ou liées à un chemin de privilèges en tête) ; key : « evidence » ou « details » ; « projet
// <numéro> » d'un projet audité écrit avec son identifiant (names : {numéro: identifiant}).
func ofCheck(group []vln.Item, hot j.Set, key string, names map[string]string) []*Constat {
	cid := vln.Str(group[0].R, "id")
	type rowOf struct {
		p   string
		row []pair
		hot bool
	}
	var rows []rowOf
	for _, pr := range RankedKey(group, hot, key) {
		for _, r := range pr.rows {
			row := make([]pair, 0, len(r.Items()))
			for _, kv := range r.Items() {
				row = append(row, pair{kv.K, named(pyText(kv.V.X), names)})
			}
			h := false
			for _, nm := range vln.ResNames(r) {
				if hot.Has(nm) {
					h = true
					break
				}
			}
			rows = append(rows, rowOf{pr.p, row, h})
		}
	}
	// attribut propre à un élément : même valeur sur toutes les lignes de l'élément dans un projet
	seen, mixed := map[string]string{}, j.Set{}
	for _, x := range rows {
		who, what, attrs := rolesOf(x.row, cid)
		for _, a := range attrs {
			el := who
			if a.v == "what" {
				el = what
			}
			ek, v := enc(a.k, a.v, get(x.row, el), x.p), get(x.row, a.k)
			if prev, ok := seen[ek]; !ok {
				seen[ek] = v
			} else if prev != v {
				mixed.Add(a.k)
			}
		}
	}
	type fact struct {
		cols []string
		rows int
		hot  bool
	}
	type elemAttrs struct {
		keys []string
		vals map[string]map[string]string
	}
	type causeOf struct {
		who, what string
		cause     []pair
	}
	type factKey struct{ ck, w, t, p string }
	facts := map[factKey]*fact{}
	var order []factKey
	elems := map[string]*elemAttrs{}
	causes := map[string]causeOf{}
	for _, x := range rows {
		who, what, all := rolesOf(x.row, cid)
		var attrs []pair
		isAttr := j.Set{}
		for _, a := range all {
			if !mixed.Has(a.k) {
				attrs = append(attrs, a)
				isAttr.Add(a.k)
			}
		}
		w, t := "", ""
		if who != "" {
			w = get(x.row, who)
		}
		if what != "" {
			t = get(x.row, what)
		}
		for _, sn := range [2][2]string{{"who", w}, {"what", t}} {
			if sn[1] != "" && elems[enc(sn[0], sn[1])] == nil {
				elems[enc(sn[0], sn[1])] = &elemAttrs{vals: map[string]map[string]string{}}
			}
		}
		for _, a := range attrs {
			name := w
			if a.v == "what" {
				name = t
			}
			e := elems[enc(a.v, name)]
			m, ok := e.vals[a.k]
			if !ok {
				m = map[string]string{}
				e.vals[a.k] = m
				e.keys = append(e.keys, a.k)
			}
			if _, ok := m[x.p]; !ok {
				m[x.p] = get(x.row, a.k)
			}
		}
		var cause []pair
		var cols []string
		for _, kv := range x.row {
			if isAttr.Has(kv.k) {
				continue
			}
			cols = append(cols, kv.k)
			if kv.k != who && kv.k != what {
				cause = append(cause, kv)
			}
		}
		ck := enc(who, what, encPairs(cause))
		if _, ok := causes[ck]; !ok {
			causes[ck] = causeOf{who, what, cause}
		}
		fk := factKey{ck, w, t, x.p}
		f := facts[fk]
		if f == nil {
			f = &fact{cols: cols}
			facts[fk] = f
			order = append(order, fk)
		}
		f.rows++
		f.hot = f.hot || x.hot
	}
	value := func(k string, all map[string]string, ps []string) (string, bool) {
		vals := map[string]string{}
		for _, p := range ps {
			if v, ok := all[p]; ok {
				vals[p] = v
			}
		}
		if privKeys.Has(k) && len(vals) > 1 {
			if v, ok := privValue(vals, ps); ok {
				return v, v != ""
			}
		}
		return attrValue(vals, ps)
	}
	item := func(side, name string, ps []string) constatItem {
		it := constatItem{name: name}
		e := elems[enc(side, name)]
		for _, k := range e.keys {
			if v, ok := value(k, e.vals[k], ps); ok {
				it.extras = append(it.extras, pair{k, v})
			}
		}
		return it
	}
	type pairsOf struct {
		order [][2]string
		ps    map[[2]string][]string
	}
	var ckOrder []string
	byCause := map[string]*pairsOf{}
	for _, fk := range order {
		pc := byCause[fk.ck]
		if pc == nil {
			pc = &pairsOf{ps: map[[2]string][]string{}}
			byCause[fk.ck] = pc
			ckOrder = append(ckOrder, fk.ck)
		}
		pr := [2]string{fk.w, fk.t}
		if _, ok := pc.ps[pr]; !ok {
			pc.order = append(pc.order, pr)
		}
		pc.ps[pr] = append(pc.ps[pr], fk.p)
	}
	var out []*Constat
	for _, ck := range ckOrder {
		c, pc := causes[ck], byCause[ck]
		var psOrder []string
		byPs, psOf := map[string][][2]string{}, map[string][]string{}
		for _, pr := range pc.order {
			ps := pc.ps[pr]
			k := enc(ps...)
			if _, ok := byPs[k]; !ok {
				psOrder = append(psOrder, k)
				psOf[k] = ps
			}
			byPs[k] = append(byPs[k], pr)
		}
		for _, k := range psOrder {
			ps := psOf[k]
			for _, b := range bicliques(byPs[k]) {
				blk := &Constat{ID: cid, Projects: append([]string{}, ps...), Who: c.who, What: c.what, Cause: c.cause}
				first := true
				for _, w := range b.ws {
					for _, t := range b.ts {
						for _, p := range ps {
							f := facts[factKey{ck, w, t, p}]
							if first {
								blk.Cols, first = f.cols, false
							}
							blk.Rows += f.rows
							blk.Hot = blk.Hot || f.hot
						}
					}
				}
				for _, w := range b.ws {
					if w != "" {
						blk.Whos = append(blk.Whos, item("who", w, ps))
					}
				}
				for _, t := range b.ts {
					if t != "" {
						blk.Whats = append(blk.Whats, item("what", t, ps))
					}
				}
				out = append(out, blk)
			}
		}
	}
	return out
}

// label : constats.label : élément avec ses attributs, dans la langue du rapport : « web-1 (europe-west1-b ; IP
// publique : 34.77.10.11) ».
func label(tr *i18n.Tr, it constatItem) string {
	var parts []string
	for _, e := range it.extras {
		if placeKeys.Has(e.k) {
			parts = append(parts, tr.Value(plain.Text(e.k, e.v)))
		} else {
			name := e.k
			if n, ok := attrName[e.k]; ok {
				name = n
			}
			parts = append(parts, tr.Column(name)+tr.T(" : ")+tr.Value(plain.Text(e.k, e.v)))
		}
	}
	if len(parts) > 0 {
		return tr.Value(it.name) + " (" + strings.Join(parts, tr.T(" ; ")) + ")"
	}
	return tr.Value(it.name)
}

// cell : constats.cell : lignes d'une cellule d'un bloc, traduites : éléments (un par ligne, avec leurs attributs) ou
// valeur (une ligne par élément d'une liste, valeurs codées en clair : plain.Lines).
func cell(tr *i18n.Tr, c *Constat, col string) []string {
	var items []constatItem
	switch col {
	case c.Who:
		items = c.Whos
	case c.What:
		items = c.Whats
	default:
		v := ""
		for _, e := range c.Cause {
			if e.k == col {
				v = e.v
				break
			}
		}
		var out []string
		for _, x := range plain.Lines(c.ID, col, v) {
			out = append(out, tr.Value(x))
		}
		return out
	}
	out := make([]string, len(items))
	for i, it := range items {
		out[i] = label(tr, it)
	}
	return out
}

// commonPrefix : début commun, octet par octet (séparateurs ASCII : même coupe qu'en Python).
func commonPrefix(xs []string) string {
	p := xs[0]
	for _, x := range xs[1:] {
		n := 0
		for n < len(p) && n < len(x) && p[n] == x[n] {
			n++
		}
		p = p[:n]
	}
	return p
}

// commonSuffix : fin commune, octet par octet.
func commonSuffix(xs []string) string {
	s := xs[0]
	for _, x := range xs[1:] {
		n := 0
		for n < len(s) && n < len(x) && s[len(s)-1-n] == x[len(x)-1-n] {
			n++
		}
		s = s[len(s)-n:]
	}
	return s
}

// shape : constats._shape : famille d'un élément pour l'écriture compacte : type (« user: »), premier mot, domaine.
func shape(s string) (string, string, string) {
	head, body := "", s
	if i := strings.IndexByte(s, ':'); i > 0 && !strings.Contains(s[:i], " ") {
		head, body = s[:i+1], s[i+1:]
	}
	word := body
	for n := 0; n < len(body); n++ {
		if strings.IndexByte(sepChars, body[n]) >= 0 {
			word = body[:n]
			break
		}
	}
	dom := ""
	if k := strings.IndexByte(s, '@'); k >= 0 {
		dom = s[k+1:]
	}
	return head, word, dom
}

// compact : constats.compact : liste du classeur annexe telle quelle jusqu'à listMax éléments ; au-delà, les éléments
// d'une même famille qui partagent un début et une fin coupés à un séparateur (minCommon caractères au moins) écrits
// une fois : « serviceAccount:sa-prod-{alpha, beta}-terraform@seed.iam.gserviceaccount.com ».
func compact(lines []string) []string {
	if len(lines) <= listMax {
		return append([]string{}, lines...)
	}
	type fam struct {
		head string
		xs   []string
	}
	var order []string
	fams := map[string]*fam{}
	for _, s := range lines {
		h, w, d := shape(s)
		k := enc(h, w, d)
		f := fams[k]
		if f == nil {
			f = &fam{head: h}
			fams[k] = f
			order = append(order, k)
		}
		f.xs = append(f.xs, s)
	}
	var out []string
	for _, k := range order {
		f := fams[k]
		if len(f.xs) < 2 {
			out = append(out, f.xs...)
			continue
		}
		bodies := make([]string, len(f.xs))
		for i, x := range f.xs {
			bodies[i] = x[len(f.head):]
		}
		pre := commonPrefix(bodies)
		n := 0
		for i := 0; i < len(pre); i++ {
			if strings.IndexByte(sepChars, pre[i]) >= 0 {
				n = i + 1
			}
		}
		pre = pre[:n]
		rests := make([]string, len(bodies))
		for i, b := range bodies {
			rests[i] = b[n:]
		}
		suf := commonSuffix(rests)
		m := len(suf)
		for i := 0; i < len(suf); i++ {
			if strings.IndexByte(sepChars, suf[i]) >= 0 {
				m = i
				break
			}
		}
		suf = suf[m:]
		if utf8.RuneCountInString(pre)+utf8.RuneCountInString(suf) < minCommon {
			out = append(out, f.xs...)
			continue
		}
		mids := make([]string, len(rests))
		for i, r := range rests {
			mids[i] = r[:len(r)-len(suf)]
		}
		out = append(out, f.head+pre+"{"+strings.Join(mids, ", ")+"}"+suf)
	}
	return out
}

// anchors : constats.anchors : endroits d'un bloc pour « aussi dans » : éléments quoi, sinon portées des droits
// (colonne « portée » ; colonne « accordé par » de PE-001 : endroit de chaque droit, « dossier 22 : roles/x →
// attendu »), sinon le projet (élément qui seul).
func anchors(c *Constat) []string {
	if len(c.Whats) > 0 {
		out := make([]string, len(c.Whats))
		for i, it := range c.Whats {
			out[i] = vln.Norm(it.name)
		}
		return out
	}
	for _, e := range c.Cause {
		if e.k != "portée" {
			continue
		}
		var out []string
		for _, part := range strings.Split(e.v, " ; ") {
			before, _, _ := strings.Cut(part, " : ")
			for _, x := range strings.Split(before, ", ") {
				if x = j.PyStrip(x); x != "" {
					out = append(out, vln.Norm(x))
				}
			}
		}
		return out
	}
	for _, e := range c.Cause {
		if e.k != "accordé par" {
			continue
		}
		var out []string
		seen := j.Set{}
		for _, line := range strings.Split(e.v, "\n") {
			before, _, _ := strings.Cut(line, " : ")
			x := j.PyStrip(before)
			if seen.Has(x) {
				continue
			}
			seen.Add(x)
			if x != "" {
				out = append(out, vln.Norm(x))
			}
		}
		return out
	}
	if len(c.Whos) > 0 {
		return []string{"projet"}
	}
	return nil
}

// factsOf : constats.facts_of : faits d'un bloc : (projet, élément qui, endroit) ; la portée « projet <p> » du projet p
// est « projet ».
func factsOf(c *Constat) []string {
	ws := []string{""}
	if len(c.Whos) > 0 {
		ws = make([]string, len(c.Whos))
		for i, it := range c.Whos {
			ws[i] = vln.Norm(it.name)
		}
	}
	as := anchors(c)
	var out []string
	for _, p := range c.Projects {
		own := vln.Norm("projet " + p)
		for _, w := range ws {
			for _, a := range as {
				if a == own {
					a = "projet"
				}
				out = append(out, enc(p, w, a))
			}
		}
	}
	return out
}

// alsoIn : constats.also_in : autres points de contrôle de la vulnérabilité (ids, dans l'ordre) qui relèvent un même
// fait que chaque bloc -> [[[identifiants] par bloc] par point de contrôle].
func alsoIn(ids []string, per [][]*Constat) [][][]string {
	index := map[string]j.Set{}
	for i, cs := range per {
		for _, c := range cs {
			for _, f := range factsOf(c) {
				if index[f] == nil {
					index[f] = j.Set{}
				}
				index[f].Add(ids[i])
			}
		}
	}
	out := make([][][]string, len(per))
	for i, cs := range per {
		rows := make([][]string, len(cs))
		for n, c := range cs {
			others := j.Set{}
			for _, f := range factsOf(c) {
				for x := range index[f] {
					others.Add(x)
				}
			}
			var r []string
			for _, x := range ids {
				if others.Has(x) && x != ids[i] {
					r = append(r, x)
				}
			}
			rows[n] = r
		}
		out[i] = rows
	}
	return out
}
