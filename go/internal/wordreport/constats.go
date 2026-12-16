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
	"sort"
	"strconv"
	"strings"

	"gcpaudit/internal/docx"
	"gcpaudit/internal/i18n"
	"gcpaudit/internal/j"
	"gcpaudit/internal/model"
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

// repères des identifiants propres au projet d'une ligne (notation de la documentation Google Cloud) : la même cause
// relevée dans plusieurs projets n'est écrite qu'une fois (« projects/PROJECT_ID/roles/x », « sa@PROJECT_ID.iam... »)
const (
	ProjectID     = "PROJECT_ID"
	ProjectNumber = "PROJECT_NUMBER"
	saDomain      = ".iam.gserviceaccount.com"
	// projets d'un élément d'une ligne qui réunit des éléments relevés dans des projets différents
	itemProjects = "projets"
)

var (
	idBefore  = []string{"projects/", "projet "}
	idAfter   = []string{"@appspot.gserviceaccount.com", ".svc.id.goog"}
	numAfter  = []string{"-compute@developer.gserviceaccount.com", "@cloudbuild.gserviceaccount.com"}
	rightKeys = []string{"rôle", "rôles", "droit"}
	// jugement du droit au regard de la fonction du compte (verdict d'un contrôle, écart de PE-006)
	judgeKeys = []string{"verdict", "écart"}
)

const (
	wordChars  = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-"
	digitChars = "0123456789"
)

// unjustified : jugement d'une ligne comptée qui n'en a pas, dans un point de contrôle qui juge ses lignes (judged) :
// ni le compte ni sa cible n'ont de fonction à privilèges légitimes (ou le compte est une personne), aucune fonction
// ne justifie le droit
const unjustified = "non justifié"

// ton d'un jugement (cellule colorée du rapport Word et du classeur annexe) : droit en trop, injustifié ou garde-fou
// absent (risque), à vérifier, attendu ; couleurs (fond, texte) de chacun et texte d'une ligne de contexte (non comptée)
var tones = func() map[string]string {
	out := map[string]string{}
	for _, v := range []string{model.GapProfile, model.GapScope, model.GapPerimeter, model.GapTarget, model.AccGuard,
		model.AccUnexpected, unjustified} {
		out[v] = "risk"
	}
	for _, v := range []string{model.GapDomain, model.GapCond, model.GapUnknown, model.AccCheck} {
		out[v] = "check"
	}
	for _, v := range []string{model.Expected, model.ProbablyExpected, model.NeutralVerdict, model.AccExpected} {
		out[v] = "ok"
	}
	return out
}()

var toneColors = map[string][2]string{"risk": {"FFCDD2", "B71C1C"}, "check": {"FFE0B2", "8A4B00"},
	"ok": {"EEEEEE", "424242"}}

const contextColor = "808080"

// tone : constats.tone : ton du jugement d'un bloc dans une colonne, "" hors jugement ou valeur sans ton.
func tone(c *Constat, col string) string {
	if !containsStr(judgeKeys, col) {
		return ""
	}
	return tones[causeValue(c, col)]
}

// isContext : constats.is_context : ligne de contexte, listée sans être comptée.
func isContext(c *Constat) bool { return causeValue(c, vln.CritCol) == vln.NotCounted }

// judged : constats.judged : blocs d'un point de contrôle dont une ligne porte un jugement (première colonne de
// judgeKeys présente) : chaque ligne comptée sans jugement reçoit unjustified dans cette colonne, en dernier ; lignes
// de contexte et points de contrôle sans jugement inchangés.
func judged(cs []*Constat) []*Constat {
	key := ""
	for _, k := range judgeKeys {
		for _, c := range cs {
			for _, p := range c.Cause {
				if p.k == k {
					key = k
				}
			}
		}
		if key != "" {
			break
		}
	}
	if key == "" {
		return cs
	}
	for _, c := range cs {
		if isContext(c) {
			continue
		}
		judgedRow := false
		for _, k := range judgeKeys {
			judgedRow = judgedRow || causeValue(c, k) != ""
		}
		if judgedRow {
			continue
		}
		cause := make([]pair, 0, len(c.Cause)+1)
		for _, p := range c.Cause {
			if p.k != key {
				cause = append(cause, p)
			}
		}
		c.Cause = append(cause, pair{key, unjustified})
		if !containsStr(c.Cols, key) {
			c.Cols = append(append([]string{}, c.Cols...), key)
		}
	}
	return cs
}

// wordKind : constats.word_kind : nature d'une ligne pour le rapport Word : « risk » (écart avéré : jugement rouge, ou
// ligne comptée sans jugement), seule montrée dans ses tableaux ; « check » (jugement à vérifier) ou « context »
// (attendu, non sensible, ou ligne non comptée), classeur annexe seulement.
func wordKind(c *Constat) string {
	judge := ""
	for _, k := range judgeKeys {
		found := false
		for _, p := range c.Cause {
			if p.k == k {
				judge, found = p.v, true
			}
		}
		if found {
			break
		}
	}
	t := tones[judge]
	if t == "check" {
		return "check"
	}
	if t == "ok" || isContext(c) {
		return "context"
	}
	return "risk"
}

// bulleted : constats.bulleted : lignes d'une cellule du classeur annexe : une liste (deux lignes ou plus) a une puce
// par élément.
func bulleted(lines []string) []string {
	if len(lines) < 2 {
		return append([]string{}, lines...)
	}
	out := make([]string, len(lines))
	for i, x := range lines {
		out[i] = docx.Bullet + " " + x
	}
	return out
}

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
	// ligne du rapport Word (forWord) : blocs réunis
	Members []*Constat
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

func hasSuffixAny(s string, xs []string) bool {
	for _, x := range xs {
		if strings.HasSuffix(s, x) {
			return true
		}
	}
	return false
}

func hasPrefixAny(s string, xs []string) bool {
	for _, x := range xs {
		if strings.HasPrefix(s, x) {
			return true
		}
	}
	return false
}

// swap : constats._swap : s où chaque occurrence de tok, bornée (octets voisins hors de bound) et dans un contexte
// accepté par ok(avant, après), est remplacée par repl.
func swap(s, tok, repl, bound string, ok func(b, a string) bool) string {
	var out strings.Builder
	i, at := 0, strings.Index(s, tok)
	for at >= 0 {
		e := at + len(tok)
		if (at == 0 || strings.IndexByte(bound, s[at-1]) < 0) && (e == len(s) || strings.IndexByte(bound, s[e]) < 0) &&
			ok(s[:at], s[e:]) {
			out.WriteString(s[i:at])
			out.WriteString(repl)
			i = e
		}
		at = indexFrom(s, tok, e)
	}
	out.WriteString(s[i:])
	return out.String()
}

// Local : constats.local : valeur d'une ligne du projet p (numéro n) dont les identifiants propres au projet sont
// remplacés par leur repère : valeur égale à p, « projects/p/… », « projet p », « compte@p.iam.gserviceaccount.com »,
// « p@appspot.gserviceaccount.com », « p.svc.id.goog » -> PROJECT_ID ; « projects/n », « n-compute@developer… »,
// « n@cloudbuild… », « service-n@… » -> PROJECT_NUMBER.
func Local(s, p, n string) string {
	if p == "" {
		return s
	}
	if s == p {
		return ProjectID
	}
	if strings.Contains(s, p) {
		s = swap(s, p, ProjectID, wordChars, func(b, a string) bool {
			return hasSuffixAny(b, idBefore) || hasPrefixAny(a, idAfter) ||
				(strings.HasSuffix(b, "@") && strings.HasPrefix(a, saDomain))
		})
	}
	if n != "" && strings.Contains(s, n) {
		s = swap(s, n, ProjectNumber, digitChars, func(b, a string) bool {
			return strings.HasSuffix(b, "projects/") || (strings.HasSuffix(b, "service-") && strings.HasPrefix(a, "@")) ||
				(hasPrefixAny(a, numAfter) && (b == "" || strings.IndexByte(wordChars, b[len(b)-1]) < 0))
		})
	}
	return s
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
	// repères des identifiants propres au projet (constats.with_placeholders) : retenus quand la ligne ainsi écrite,
	// hors attributs des éléments, se retrouve dans plusieurs projets
	numbers := map[string]string{}
	for n, id := range names {
		numbers[id] = n
	}
	tpls := make([][]pair, len(rows))
	spread := map[string]j.Set{}
	for i, x := range rows {
		t := make([]pair, len(x.row))
		changed := false
		for n, kv := range x.row {
			t[n] = pair{kv.k, Local(kv.v, x.p, numbers[x.p])}
			changed = changed || t[n].v != kv.v
		}
		if changed {
			tpls[i] = t
			k := causeKey(t, cid)
			if spread[k] == nil {
				spread[k] = j.Set{}
			}
			spread[k].Add(x.p)
		}
	}
	for i := range rows {
		if t := tpls[i]; t != nil && len(spread[causeKey(t, cid)]) > 1 {
			rows[i].row = t
		}
	}
	orderOf := map[string]int{}
	for i, it := range group {
		if _, ok := orderOf[it.P]; !ok {
			orderOf[it.P] = i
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
	// élément et ses attributs dans ses projets (ps) ; ses projets à côté de lui s'ils ne sont pas tous ceux de la
	// ligne (all)
	item := func(side, name string, ps, all []string) constatItem {
		it := constatItem{name: name}
		e := elems[enc(side, name)]
		for _, k := range e.keys {
			if v, ok := value(k, e.vals[k], ps); ok {
				it.extras = append(it.extras, pair{k, v})
			}
		}
		if enc(ps...) != enc(all...) {
			it.extras = append(it.extras, pair{itemProjects, strings.Join(ps, ", ")})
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
		var subs []sub
		for _, k := range psOrder {
			for _, b := range bicliques(byPs[k]) {
				subs = append(subs, sub{psOf[k], b.ws, b.ts})
			}
		}
		for _, m := range merged(subs) {
			blk := &Constat{ID: cid, Who: c.who, What: c.what, Cause: c.cause}
			first := true
			inAll := j.Set{}
			for _, pt := range m.parts {
				for _, w := range pt.ws {
					for _, t := range pt.ts {
						for _, p := range pt.ps {
							f := facts[factKey{ck, w, t, p}]
							if first {
								blk.Cols, first = f.cols, false
							}
							blk.Rows += f.rows
							blk.Hot = blk.Hot || f.hot
						}
					}
				}
				for _, p := range pt.ps {
					if !inAll.Has(p) {
						inAll.Add(p)
						blk.Projects = append(blk.Projects, p)
					}
				}
			}
			sort.SliceStable(blk.Projects, func(a, b int) bool { return orderOf[blk.Projects[a]] < orderOf[blk.Projects[b]] })
			all := blk.Projects
			has := func(items []constatItem, n string) bool {
				for _, it := range items {
					if it.name == n {
						return true
					}
				}
				return false
			}
			for _, pt := range m.parts {
				for _, w := range pt.ws {
					if w != "" && !has(blk.Whos, w) {
						ps := all
						if m.side == "who" {
							ps = pt.ps
						}
						blk.Whos = append(blk.Whos, item("who", w, ps, all))
					}
				}
				for _, t := range pt.ts {
					if t != "" && !has(blk.Whats, t) {
						ps := all
						if m.side == "what" {
							ps = pt.ps
						}
						blk.Whats = append(blk.Whats, item("what", t, ps, all))
					}
				}
			}
			out = append(out, blk)
		}
	}
	return out
}

// sub : bloc complet d'une cause (projets, qui, quoi).
type sub struct{ ps, ws, ts []string }

// merge : blocs complets d'une même cause réunis en une ligne ; side : côté annoté (« what », « who », "" : aucun).
type merge struct {
	side  string
	parts []sub
}

// merged : constats.merged : blocs complets d'une même cause réunis en une ligne quand ils partagent leurs éléments
// qui (les éléments quoi suivis de leurs projets) ou leurs éléments quoi (les éléments qui suivis des leurs), le
// regroupement qui donne le moins de lignes (égalité : par éléments qui), dans l'ordre d'apparition.
func merged(subs []sub) []merge {
	var whoOrder, whatOrder []string
	byWho, byWhat := map[string][]sub{}, map[string][]sub{}
	for _, s := range subs {
		kw, kt := enc(s.ws...), enc(s.ts...)
		if _, ok := byWho[kw]; !ok {
			whoOrder = append(whoOrder, kw)
		}
		byWho[kw] = append(byWho[kw], s)
		if _, ok := byWhat[kt]; !ok {
			whatOrder = append(whatOrder, kt)
		}
		byWhat[kt] = append(byWhat[kt], s)
	}
	var out []merge
	switch {
	case len(whoOrder) == len(subs) && len(whatOrder) == len(subs):
		for _, s := range subs {
			out = append(out, merge{"", []sub{s}})
		}
	case len(whatOrder) < len(whoOrder):
		for _, k := range whatOrder {
			out = append(out, merge{"who", byWhat[k]})
		}
	default:
		for _, k := range whoOrder {
			out = append(out, merge{"what", byWho[k]})
		}
	}
	return out
}

// causeKey : constats._cause_key : ligne hors attributs des éléments (éléments et cause).
func causeKey(row []pair, cid string) string {
	_, _, attrs := rolesOf(row, cid)
	isAttr := j.Set{}
	for _, a := range attrs {
		isAttr.Add(a.k)
	}
	var keep []pair
	for _, kv := range row {
		if !isAttr.Has(kv.k) {
			keep = append(keep, kv)
		}
	}
	return encPairs(keep)
}

// itemProjectsOf : constats.item_projects : projets d'un élément d'un bloc : ceux notés à côté de lui, sinon ceux de la
// ligne.
func itemProjectsOf(it constatItem, c *Constat) []string {
	for _, e := range it.extras {
		if e.k == itemProjects {
			return strings.Split(e.v, ", ")
		}
	}
	return c.Projects
}

// usesPlaceholder : constats.uses_placeholder : bloc écrit avec un repère PROJECT_ID ou PROJECT_NUMBER.
func usesPlaceholder(c *Constat) bool {
	mark := func(x string) bool { return strings.Contains(x, ProjectID) || strings.Contains(x, ProjectNumber) }
	for _, it := range append(append([]constatItem{}, c.Whos...), c.Whats...) {
		if mark(it.name) {
			return true
		}
		for _, e := range it.extras {
			if mark(e.v) {
				return true
			}
		}
	}
	for _, e := range c.Cause {
		if mark(e.v) {
			return true
		}
	}
	return false
}

// hasItemProjects : un élément du bloc est suivi de ses projets.
func hasItemProjects(c *Constat) bool {
	for _, it := range append(append([]constatItem{}, c.Whos...), c.Whats...) {
		for _, e := range it.extras {
			if e.k == itemProjects {
				return true
			}
		}
	}
	return false
}

// label : constats.label : élément avec ses attributs, dans la langue du rapport : « web-1 (europe-west1-b ; IP
// publique : 34.77.10.11) » ; les attributs d'un compte ont leur colonne (attrCell).
func label(tr *i18n.Tr, it constatItem) string {
	var parts []string
	for _, e := range it.extras {
		if plain.AccountAttr(e.k) {
			continue
		}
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

// rapport Word : comptes écrits court (shortName)
var (
	typeHeads      = j.SetOf("user", "serviceAccount")
	namedHeads     = map[string]string{"group": "groupe {name}", "domain": "domaine {name}"}
	federatedHeads = j.SetOf("principal", "principalSet")
	poolKinds      = []string{"/workloadIdentityPools/", "/workforcePools/"}
	// comptes par défaut de Google, nommés quand ils sont ceux du projet de l'élément : fin de l'adresse, début de
	// l'adresse (numéro ou identifiant du projet), nom
	defaultAccounts = []struct{ end, kind, name string }{
		{"-compute@developer.gserviceaccount.com", "number", "Compute Engine par défaut"},
		{"@cloudbuild.gserviceaccount.com", "number", "Cloud Build hérité"},
		{"@appspot.gserviceaccount.com", "id", "App Engine par défaut"},
	}
)

// shortName : constats.short_name : compte écrit court dans le rapport Word, dans la langue du rapport : sans préfixe
// de type ; groupe ou domaine nommé comme tel ; identité fédérée en clair ; compte de service sans son domaine ; compte
// par défaut de Google nommé quand il est celui du projet de l'élément (projects). Autre valeur : telle quelle. ->
// (texte, adresse raccourcie)
func shortName(tr *i18n.Tr, s string, projects []string, names map[string]string) (string, bool) {
	head, body, sep := strings.Cut(s, ":")
	if f, ok := namedHeads[head]; sep && ok && body != "" {
		return tr.T(f, "name", body), false
	}
	if sep && federatedHeads.Has(head) {
		if fed, ok := federated(tr, s); ok {
			return fed, true
		}
	}
	if sep && typeHeads.Has(head) && body != "" {
		s = body
	}
	for _, d := range defaultAccounts {
		if !strings.HasSuffix(s, d.end) || len(s) == len(d.end) {
			continue
		}
		start := s[:len(s)-len(d.end)]
		own := start == ProjectID
		if d.kind == "number" {
			own = start == ProjectNumber
			if n, ok := names[start]; ok {
				start = n
			}
		}
		if own || (len(projects) == 1 && projects[0] == start) {
			return tr.T(d.name), true
		}
		return tr.Value(s), false
	}
	if strings.HasSuffix(s, saDomain) && strings.Contains(s[:len(s)-len(saDomain)], "@") {
		return s[:len(s)-len(saDomain)], true
	}
	return tr.Value(s), false
}

// federated : constats.federated : identité fédérée en clair (« toutes les identités du pool gh ») ; faux pour une
// autre forme.
func federated(tr *i18n.Tr, s string) (string, bool) {
	for _, kind := range poolKinds {
		i := strings.Index(s, kind)
		if i < 0 || !(strings.HasPrefix(s, "principal://iam.googleapis.com/") ||
			strings.HasPrefix(s, "principalSet://iam.googleapis.com/")) {
			continue
		}
		pool, rest, _ := strings.Cut(s[i+len(kind):], "/")
		if pool == "" {
			return "", false
		}
		if strings.HasPrefix(s, "principalSet:") {
			if rest == "*" {
				return tr.T("toutes les identités du pool {pool}", "pool", pool), true
			}
			what, value, _ := strings.Cut(rest, "/")
			if strings.HasPrefix(what, "attribute.") && value != "" {
				return tr.T("identités du pool {pool} dont {attr} = {value}", "pool", pool, "attr",
					what[len("attribute."):], "value", value), true
			}
			if what == "group" && value != "" {
				return tr.T("identités du pool {pool} du groupe {group}", "pool", pool, "group", value), true
			}
		} else if strings.HasPrefix(rest, "subject/") && len(rest) > len("subject/") {
			return tr.T("identité {subject} du pool {pool}", "subject", rest[len("subject/"):], "pool", pool), true
		}
		return "", false
	}
	return "", false
}

// isAccount : constats.is_account : ligne d'une cellule qui n'est qu'un compte : écrite court dans le rapport Word.
func isAccount(s string) bool {
	head, body, sep := strings.Cut(s, ":")
	if sep && (typeHeads.Has(head) || namedHeads[head] != "" || federatedHeads.Has(head)) {
		return body != "" && !strings.Contains(body, " ")
	}
	return !strings.Contains(s, " ") && strings.Contains(s, "@") && strings.HasSuffix(s, "gserviceaccount.com")
}

// wordLabel : constats.word_label : élément d'un bloc dans le rapport Word : nom court, attributs d'un compte omis.
// -> (texte, adresse raccourcie, attributs omis écrits dans le classeur annexe)
func wordLabel(tr *i18n.Tr, it constatItem, c *Constat, names map[string]string) (string, bool, []string) {
	base, short := shortName(tr, it.name, itemProjectsOf(it, c), names)
	var parts, dropped []string
	for _, e := range it.extras {
		if !plain.WordAttr(c.ID, e.k) {
			if plain.AnnexCol(c.ID, e.k) {
				dropped = append(dropped, e.k)
			}
			continue
		}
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
		base += " (" + strings.Join(parts, tr.T(" ; ")) + ")"
	}
	return base, short, dropped
}

// wordCell : constats.word_cell : lignes d'une cellule d'un bloc dans le rapport Word : éléments écrits court ; compte
// en tête d'une ligne d'une valeur, seul ou suivi d'une parenthèse, écrit court. -> (lignes, adresse raccourcie,
// attributs omis écrits dans le classeur annexe)
func wordCell(tr *i18n.Tr, c *Constat, col string, names map[string]string) ([]string, bool, []string) {
	if col == c.Who || col == c.What {
		items := c.Whos
		if col != c.Who {
			items = c.Whats
		}
		out := make([]string, len(items))
		short := false
		var dropped []string
		for i, it := range items {
			var sh bool
			var dr []string
			out[i], sh, dr = wordLabel(tr, it, c, names)
			short = short || sh
			dropped = append(dropped, dr...)
		}
		return out, short, dropped
	}
	var out []string
	short := false
	for _, x := range plain.Lines(c.ID, col, causeValue(c, col)) {
		head, tail, _ := strings.Cut(x, " ")
		if isAccount(head) && (tail == "" || strings.HasPrefix(tail, "(")) {
			h, sh := shortName(tr, head, c.Projects, names)
			x = h
			if tail != "" {
				x += " " + tr.Value(tail)
			}
			short = short || sh
		} else {
			x = tr.Value(x)
		}
		out = append(out, x)
	}
	return out, short, nil
}

// wordKey : constats.word_key : ligne d'un bloc telle que le rapport Word la montre (hors criticité, colonne de tri) :
// colonnes du rapport, projets, éléments et leurs attributs écrits, ligne de contexte ou non.
func wordKey(c *Constat) string {
	var cause []pair
	for _, e := range c.Cause {
		if e.k != vln.CritCol && !plain.Technical(c.ID, e.k) {
			cause = append(cause, e)
		}
	}
	parts := []string{c.Who, c.What, encPairs(cause), enc(c.Projects...)}
	for _, items := range [][]constatItem{c.Whos, c.Whats} {
		side := make([]string, len(items))
		for i, it := range items {
			side[i] = itemKey(c.ID, it)
		}
		parts = append(parts, enc(side...))
	}
	ctx := "0"
	if isContext(c) {
		ctx = "1"
	}
	return enc(append(parts, ctx)...)
}

// itemKey : élément et ses attributs écrits dans le rapport Word.
func itemKey(cid string, it constatItem) string {
	var ex []pair
	for _, e := range it.extras {
		if plain.WordAttr(cid, e.k) {
			ex = append(ex, e)
		}
	}
	return enc(it.name, encPairs(ex))
}

// forWord : constats.for_word : lignes du rapport Word, une par bloc (de la plus grave à la moins grave) ; des blocs
// que le rapport écrirait à l'identique (ils ne diffèrent que par des colonnes ou des attributs du classeur annexe
// seulement) n'en font qu'une, à la place du premier, qui garde ses blocs (Members).
func forWord(cs []*Constat) []*Constat {
	var out []*Constat
	at := map[string]*Constat{}
	for _, c := range cs {
		key := wordKey(c)
		g, ok := at[key]
		if !ok {
			cp := *c
			cp.Members = []*Constat{c}
			at[key] = &cp
			out = append(out, &cp)
			continue
		}
		g.Members = append(g.Members, c)
		g.Rows += c.Rows
		g.Hot = g.Hot || c.Hot
	}
	return out
}

// cell : constats.cell : lignes d'une cellule d'un bloc, traduites : éléments (un par ligne, avec leurs attributs hors
// ceux d'un compte), attribut d'un compte (attrCell) ou valeur (une ligne par élément d'une liste, valeurs codées en
// clair : plain.Lines).
func cell(tr *i18n.Tr, c *Constat, col string) []string {
	var items []constatItem
	switch col {
	case c.Who:
		items = c.Whos
	case c.What:
		items = c.Whats
	default:
		v, inCause := "", false
		for _, e := range c.Cause {
			if e.k == col {
				v, inCause = e.v, true
				break
			}
		}
		if !inCause && itemsWith(c, col) != nil {
			return attrCell(tr, c, col)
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

// itemsWith : éléments du côté (qui, sinon quoi) dont un élément a l'attribut k ; nil sinon.
func itemsWith(c *Constat, k string) []constatItem {
	for _, items := range [][]constatItem{c.Whos, c.Whats} {
		for _, it := range items {
			for _, e := range it.extras {
				if e.k == k {
					return items
				}
			}
		}
	}
	return nil
}

// extraOf : valeur de l'attribut k d'un élément.
func extraOf(it constatItem, k string) (string, bool) {
	for _, e := range it.extras {
		if e.k == k {
			return e.v, true
		}
	}
	return "", false
}

// annexCols : constats.annex_cols : colonnes d'un bloc dans le classeur annexe : celles de la preuve (sans la fonction
// d'un compte hors keptAttrs), chaque attribut d'un compte juste après la colonne de ce compte.
func annexCols(c *Constat) []string {
	var out []string
	for _, k := range c.Cols {
		if !plain.AnnexCol(c.ID, k) {
			continue
		}
		out = append(out, k)
		var items []constatItem
		switch k {
		case c.Who:
			items = c.Whos
		case c.What:
			items = c.Whats
		default:
			continue
		}
		for _, it := range items {
			for _, e := range it.extras {
				if plain.AccountAttr(e.k) && plain.AnnexCol(c.ID, e.k) && !containsStr(out, e.k) {
					out = append(out, e.k)
				}
			}
		}
	}
	return out
}

// attrCell : constats.attr_cell : lignes de la colonne d'un attribut d'un compte : sa valeur, une seule fois si chaque
// compte de la cellule a la même ; sinon une ligne par compte qui l'a, « compte : valeur ».
func attrCell(tr *i18n.Tr, c *Constat, k string) []string {
	items := itemsWith(c, k)
	type nv struct{ n, v string }
	var vals []nv
	same := true
	for _, it := range items {
		if v, ok := extraOf(it, k); ok {
			x := nv{it.name, tr.Value(plain.Text(k, v))}
			same = same && (len(vals) == 0 || vals[0].v == x.v)
			vals = append(vals, x)
		}
	}
	if len(vals) == len(items) && same {
		return []string{vals[0].v}
	}
	out := make([]string, len(vals))
	for i, x := range vals {
		out[i] = tr.Value(x.n) + tr.T(" : ") + x.v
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

// factsOf : constats.facts_of : faits d'un bloc : (projet, élément qui, endroit), chaque élément dans ses projets ; la
// portée « projet <p> » du projet p est « projet » ; repères PROJECT_ID remplacés par le projet.
func factsOf(c *Constat) []string {
	type el struct {
		n  string
		ps []string
	}
	ws := []el{{"", c.Projects}}
	if len(c.Whos) > 0 {
		ws = nil
		for _, it := range c.Whos {
			ws = append(ws, el{vln.Norm(it.name), itemProjectsOf(it, c)})
		}
	}
	var ts []el
	if len(c.Whats) > 0 {
		for _, it := range c.Whats {
			ts = append(ts, el{vln.Norm(it.name), itemProjectsOf(it, c)})
		}
	} else {
		for _, a := range anchors(c) {
			ts = append(ts, el{a, c.Projects})
		}
	}
	low := j.PyLower(ProjectID)
	var out []string
	for _, p := range c.Projects {
		own := vln.Norm("projet " + p)
		for _, w := range ws {
			for _, a := range ts {
				if containsStr(w.ps, p) && containsStr(a.ps, p) {
					x := strings.ReplaceAll(a.n, low, p)
					if x == own {
						x = "projet"
					}
					out = append(out, enc(p, strings.ReplaceAll(w.n, low, p), x))
				}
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

// grantsOf : constats.grants_of : droits précis d'un bloc (projet, titulaire, endroit, rôle, jugement), chaque élément
// dans ses projets ; nil si le bloc n'a pas de droit, d'endroit ou de titulaire.
func grantsOf(c *Constat) []string {
	cause := map[string]string{}
	for _, e := range c.Cause {
		cause[e.k] = e.v
	}
	right := ""
	for _, k := range rightKeys {
		if _, ok := cause[k]; ok {
			right = k
			break
		}
	}
	scope := cause["portée"]
	items := c.Whos
	if len(items) == 0 {
		items = c.Whats
	}
	if right == "" || scope == "" || len(items) == 0 || j.PyStrip(cause[right]) == "" {
		return nil
	}
	judge := ""
	for _, k := range judgeKeys {
		if v, ok := cause[k]; ok {
			judge = v
			break
		}
	}
	var out []string
	for _, it := range items {
		for _, p := range itemProjectsOf(it, c) {
			who := vln.Norm(strings.ReplaceAll(it.name, ProjectID, p))
			where := strings.ReplaceAll(scope, ProjectID, p)
			if where == "projet "+p {
				where = "projet"
			}
			for _, r := range strings.Split(cause[right], ", ") {
				out = append(out, enc(p, who, where, strings.ReplaceAll(r, ProjectID, p), judge))
			}
		}
	}
	return out
}

// granted : droits montrés : droit précis -> [(point de contrôle, criticité)].
type granted map[string][]shownBy

type shownBy struct {
	id   string
	crit float64
}

// repeatOf : constats.repeat_of : point de contrôle précédent de la vulnérabilité qui montre déjà chaque droit précis
// du bloc (même compte, même droit au même endroit, même jugement), avec une criticité au moins égale : le premier
// dans l'ordre du rapport ; "" sinon.
func repeatOf(c *Constat, seen granted, order []string) string {
	g := grantsOf(c)
	if len(g) == 0 {
		return ""
	}
	crit := critValue(c)
	var ids j.Set
	for _, f := range g {
		ok := j.Set{}
		for _, x := range seen[f] {
			if x.crit >= crit && x.id != c.ID {
				ok.Add(x.id)
			}
		}
		if ids == nil {
			ids = ok
		} else {
			for x := range ids {
				if !ok.Has(x) {
					delete(ids, x)
				}
			}
		}
		if len(ids) == 0 {
			return ""
		}
	}
	for _, x := range order {
		if ids.Has(x) {
			return x
		}
	}
	return ""
}

// remember : constats.remember : droits précis des blocs montrés.
func remember(cs []*Constat, seen granted) {
	for _, c := range cs {
		for _, f := range grantsOf(c) {
			seen[f] = append(seen[f], shownBy{c.ID, critValue(c)})
		}
	}
}

// critValue : constats.crit_value : criticité d'un bloc (vln.CritOf) : -1 pour une ligne non comptée ou un contrôle
// noté globalement.
func critValue(c *Constat) float64 {
	for _, e := range c.Cause {
		if e.k == vln.CritCol {
			return vln.CritOf(e.v)
		}
	}
	return vln.CritOf("")
}
