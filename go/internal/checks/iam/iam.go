// Package iam : gouvernance, IAM, chemins d'élévation de privilèges (portage de gcpaudit/checks/iam.py).
package iam

import (
	"fmt"
	"sort"
	"strings"

	"gcpaudit/internal/checks/common"
	"gcpaudit/internal/j"
	m "gcpaudit/internal/model"
	"gcpaudit/internal/privesc"
)

func init() {
	m.Register("GOV-001", govContacts)
	m.Register("GOV-002", govOrgpol)
	m.Register("GOV-003", govAsset)
	m.Register("GOV-004", govAccessApproval)
	m.Register("GOV-005", govParent)
	m.Register("GOV-006", govSCC)
	m.Register("GOV-007", govPublicAssets)
	m.Register("GOV-008", govInventory)
	m.Register("IAM-001", iamPublic)
	m.Register("IAM-002", iamExternal)
	m.Register("IAM-003", iamPrimitive)
	m.Register("IAM-004", iamUserKeys)
	m.Register("IAM-005", iamKeyAge)
	m.Register("IAM-006", iamSAAdmin)
	m.Register("IAM-007", iamProjectSAUser)
	m.Register("IAM-008", iamSodSA)
	m.Register("IAM-009", iamDefaultSAEditor)
	m.Register("IAM-010", iamDeleted)
	m.Register("IAM-011", iamWIF)
	m.Register("IAM-012", iamRecommender)
	m.Register("IAM-013", iamHMAC)
	m.Register("PE-001", peProject)
	m.Register("PE-002", peSAIAM)
	m.Register("PE-003", peVMSA)
	m.Register("PE-004", peCloudbuild)
	m.Register("PE-005", peSAReach)
	m.Register("PE-006", peFunctionExcess)
	m.Register("PE-007", peFunctionAccess)
	m.Register("IAM-020", iamSAFunction)
}

// ------------------------------------------------------------------ aides locales

// inheritedNote : inherited_note(c).
func inheritedNote(c *m.Ctx) []string {
	miss := c.UnreadScopes()
	if len(miss) > 0 {
		return []string{fmt.Sprintf("Politiques IAM héritées non lisibles (%s) : seul le niveau lu est évalué.", strings.Join(miss, ", "))}
	}
	return nil
}

// cell : valeur texte d'une colonne d'une ligne de preuve.
func cell(r *j.OMap, k string) string { return j.Of(r).G(k).Str() }

// cells : valeurs d'une colonne (après le premier « : » si after) des lignes de preuve.
func cells(rows []any, k string, after bool) []string {
	out := make([]string, 0, len(rows))
	for _, r := range rows {
		v := cell(r.(*j.OMap), k)
		if _, rest, ok := strings.Cut(v, ":"); after && ok {
			v = rest
		}
		out = append(out, v)
	}
	return out
}

// head10 : (x or "")[:10].
func head10(v j.V) string { return j.Head(v.Or("").Str(), 10) }

// lastSplit : s.split(sep)[-1].
func lastSplit(s, sep string) string { return s[strings.LastIndex(s, sep)+len(sep):] }

// afterColon : member.split(":", 1)[1] (IndexError comme Python s'il n'y a pas de « : »).
func afterColon(member string) string {
	_, rest, ok := strings.Cut(member, ":")
	if !ok {
		panic("IndexError: list index out of range")
	}
	return rest
}

// afterColonOrAll : member.split(":", 1)[-1].
func afterColonOrAll(member string) string {
	if _, rest, ok := strings.Cut(member, ":"); ok {
		return rest
	}
	return member
}

func isPrimitiveOrAdmin(role string) bool { return m.IsPrimitive(role) || m.IsAdminRole(role) }

func headStrs(xs []string, n int) []string {
	if len(xs) > n {
		return xs[:n]
	}
	return xs
}

// hashEq : clé d'égalité Python d'une valeur hachable (None, booléen, nombre, chaîne : 1 == 1.0 == True) ;
// TypeError (non hachable) pour une liste ou un dict.
func hashEq(v j.V) string {
	switch x := v.X.(type) {
	case string:
		return "s" + x
	case bool:
		if x {
			return "n" + j.PyFloat(1)
		}
		return "n" + j.PyFloat(0)
	}
	if v.Nil() {
		return "N"
	}
	if v.IsNum() {
		return "n" + j.PyFloat(v.Float())
	}
	panic(fmt.Sprintf("TypeError: unhashable type: %s", j.Repr(v.X)))
}

// rolePermsOf : c.role_perms(role) pour une valeur de rôle quelconque (b.get("role", "") d'une politique de
// SA). Une chaîne passe par c.RolePerms ; une autre valeur hachable (None, nombre, booléen) ne correspond
// qu'à un rôle personnalisé de nom égal au sens Python (le dernier, comme le dict Python), sinon à la clé
// iam.role:<str(role)>. ok=false si la définition n'a pas été lue.
func rolePermsOf(c *m.Ctx, role j.V) (j.Set, bool) {
	if s, ok := role.X.(string); ok {
		return c.RolePerms(s)
	}
	// custom_roles() : {r["name"]: r for r in (opt("iam.custom_roles") or [])} ; un dict ou une chaîne non
	// vides donnent des clés / caractères (r["name"] : TypeError), un nom non hachable lève TypeError.
	crs := c.Opt("iam.custom_roles")
	if crs.Truthy() && !crs.IsList() {
		panic("TypeError: string indices must be integers")
	}
	var cr j.V
	found := false
	for _, r := range crs.L() {
		if hashEq(r.Req("name")) == hashEq(role) {
			cr, found = r, true
		}
	}
	if found {
		return j.SetOf(cr.G("includedPermissions").Strs()...), true
	}
	d, ok := c.OptOK("iam.role:" + role.Py())
	if !ok || d.Nil() {
		return nil, false
	}
	return j.SetOf(d.G("includedPermissions").Strs()...), true
}

// counter : collections.Counter à ordre d'insertion conservé (clé = repr de la valeur, affichage = str).
type counter struct {
	order []string
	disp  map[string]any
	n     map[string]int
}

func newCounter() *counter { return &counter{disp: map[string]any{}, n: map[string]int{}} }

func (c *counter) add(x any) {
	k := j.Repr(x)
	if _, ok := c.n[k]; !ok {
		c.order = append(c.order, k)
		c.disp[k] = x
	}
	c.n[k]++
}

type kc struct {
	K any
	N int
}

func (c *counter) items() []kc {
	out := make([]kc, len(c.order))
	for i, k := range c.order {
		out[i] = kc{c.disp[k], c.n[k]}
	}
	return out
}

// mostCommon : Counter.most_common() (tri stable par compte décroissant).
func (c *counter) mostCommon() []kc {
	out := c.items()
	sort.SliceStable(out, func(a, b int) bool { return out[a].N > out[b].N })
	return out
}

// ===================================================================== GOUVERNANCE

// GOV-001
func govContacts(c *m.Ctx) *m.Verdict {
	data, ok := c.OptOK("contacts.computed")
	origin := "calculé (projet + hérités)"
	if !ok || data.Nil() {
		anc, aok := c.Ancestors()
		if !aok || len(anc) > 0 { // des contacts hérités peuvent exister : pas de conclusion sur le seul projet
			if proj := c.Opt("contacts.project"); !proj.Truthy() {
				c.Get("contacts.computed")
			}
		}
		data = c.Get("contacts.project")
		origin = "projet uniquement"
	}
	need := j.SetOf("SECURITY", "TECHNICAL", "LEGAL", "SUSPENSION")
	cats := j.Set{}
	var ev []any
	for _, x := range data.L() {
		cs := x.G("notificationCategorySubscriptions").Strs()
		cats.Add(cs...)
		name := x.GD("name", "").Str()
		if i := strings.Index(name, "/contacts"); i >= 0 {
			name = name[:i]
		}
		ev = append(ev, m.R("contact", x.GD("email", "").X, "catégories", strings.Join(cs, ", "), "défini sur", name))
	}
	if !data.Truthy() {
		return m.Fail(fmt.Sprintf("Aucun contact essentiel (%s)", origin), nil, nil)
	}
	missing := need.Minus(cats)
	if cats["ALL"] {
		missing = j.Set{}
	}
	if len(missing) > 0 {
		return m.Fail("Catégories non couvertes : "+strings.Join(missing.Sorted(), ", "), ev, nil)
	}
	return m.Pass(fmt.Sprintf("%d contact(s), catégories %s (%s)", data.Len(), strings.Join(cats.Sorted(), ", "), origin), ev, nil)
}

// Baseline : BASELINE (contrainte, objectif), dans l'ordre Python.
var Baseline = [][2]string{
	{"iam.disableServiceAccountKeyCreation", "Création de clés de compte de service bloquée"},
	{"iam.disableServiceAccountKeyUpload", "Import de clés de compte de service bloqué"},
	{"iam.allowedPolicyMemberDomains", "Partage IAM restreint aux domaines de l'organisation (DRS)"},
	{"iam.automaticIamGrantsForDefaultServiceAccounts", "Pas de rôle Editor automatique pour les SA par défaut"},
	{"compute.requireOsLogin", "OS Login imposé sur les VM"},
	{"compute.disableSerialPortAccess", "Accès au port série désactivé"},
	{"compute.vmExternalIpAccess", "IP publiques de VM restreintes"},
	{"compute.skipDefaultNetworkCreation", "Pas de réseau « default » à la création de projet"},
	{"compute.requireShieldedVm", "Shielded VM imposées"},
	{"storage.uniformBucketLevelAccess", "Accès uniforme imposé sur les buckets"},
	{"storage.publicAccessPrevention", "Prévention de l'accès public imposée sur les buckets"},
	{"sql.restrictPublicIp", "IP publique Cloud SQL interdite"},
	{"sql.restrictAuthorizedNetworks", "Réseaux autorisés Cloud SQL interdits"},
	{"iam.serviceAccountKeyExpiryHours", "Expiration imposée des clés de compte de service"},
	{"iam.disableCrossProjectServiceAccountUsage", "Usage inter-projets des comptes de service bloqué"},
	{"compute.disableGuestAttributesAccess", "Accès aux guest attributes désactivé"},
	{"compute.disableNestedVirtualization", "Virtualisation imbriquée désactivée"},
	{"compute.trustedImageProjects", "Images limitées à des projets de confiance"},
	{"compute.restrictProtocolForwardingCreationForTypes", "Protocol forwarding externe restreint"},
	{"compute.disableVpcExternalIpv6", "IPv6 externe désactivé"},
	{"compute.requireOsConfig", "Agent VM Manager (OS Config) imposé"},
	{"storage.secureHttpTransport", "HTTPS imposé pour Cloud Storage"},
	{"essentialcontacts.allowedContactDomains", "Contacts essentiels restreints aux domaines de l'organisation"},
	{"gcp.resourceLocations", "Localisation des ressources restreinte"},
	{"run.allowedIngress", "Ingress Cloud Run restreint"},
	{"cloudfunctions.allowedIngressSettings", "Ingress Cloud Functions restreint"},
	{"appengine.disableCodeDownload", "Téléchargement du code App Engine désactivé"},
}

// Contexte : CONTEXT : les 11 contraintes de Baseline hors du socle de la fondation de référence (selon le contexte) :
// présentées, elles ne font pas échouer GOV-002.
var Contexte = map[string]bool{
	"compute.requireShieldedVm":                  true,
	"iam.serviceAccountKeyExpiryHours":           true,
	"iam.disableCrossProjectServiceAccountUsage": true,
	"compute.disableGuestAttributesAccess":       true,
	"compute.trustedImageProjects":               true,
	"compute.requireOsConfig":                    true,
	"storage.secureHttpTransport":                true,
	"gcp.resourceLocations":                      true,
	"run.allowedIngress":                         true,
	"cloudfunctions.allowedIngressSettings":      true,
	"appengine.disableCodeDownload":              true,
}

// GOV-002
func govOrgpol(c *m.Ctx) *m.Verdict {
	var ev []any
	var off, unread []string
	socle := 0
	// le socle d'abord, puis les contraintes selon le contexte (ordre de Baseline dans chaque groupe)
	for _, ctx := range []bool{false, true} {
		for _, bl := range Baseline {
			cons, label := bl[0], bl[1]
			if Contexte[cons] != ctx {
				continue
			}
			v, ok := c.Orgpol(cons)
			if !ok {
				unread = append(unread, cons)
				continue
			}
			vals, _ := c.OrgpolValues(cons)
			state := "NON appliquée"
			if v {
				state = "appliquée"
				if len(vals) > 0 {
					state += fmt.Sprintf(" (%s)", strings.Join(headStrs(vals, 5), ", "))
				}
			}
			niveau := "socle"
			if ctx {
				niveau = "selon contexte"
			} else {
				socle++
			}
			ev = append(ev, m.R("contrainte", cons, "objectif", label, "niveau", niveau, "état effectif", state))
			if !v {
				off = append(off, cons)
			}
		}
	}
	if len(ev) == 0 {
		k := "orgpolicy:" + Baseline[0][0]
		m.Raise("orgpolicy:*", c.St(k), c.Res(k).GD("error", "").Str())
	}
	var notes []string
	if len(unread) > 0 {
		notes = []string{"État illisible : " + strings.Join(unread, ", ")}
	}
	var offCtx, offSocle, unreadSocle []string
	for _, k := range off {
		if Contexte[k] {
			offCtx = append(offCtx, k)
		} else {
			offSocle = append(offSocle, k)
		}
	}
	for _, k := range unread {
		if !Contexte[k] {
			unreadSocle = append(unreadSocle, k)
		}
	}
	if len(offCtx) > 0 {
		notes = append(notes, fmt.Sprintf("%d contrainte(s) selon le contexte non appliquée(s) (%s) : sans effet sur le verdict, à décider selon l'usage du projet.", len(offCtx),
			strings.Join(offCtx, ", ")))
	}
	if len(offSocle) > 0 {
		return m.Fail(fmt.Sprintf("%d/%d contrainte(s) du socle non appliquée(s)", len(offSocle), socle), ev, notes)
	}
	if len(unreadSocle) > 0 { // socle illisible : pas de verdict favorable
		k := "orgpolicy:" + unreadSocle[0]
		m.Raise(k, c.St(k), c.Res(k).GD("error", "").Str())
	}
	return m.Pass(fmt.Sprintf("%d contrainte(s) du socle appliquée(s)", socle), ev, notes)
}

// GOV-003
func govAsset(c *m.Ctx) *m.Verdict {
	en, ok := c.EnabledServices()
	if !ok {
		c.Get("serviceusage.enabled")
	}
	if en["cloudasset.googleapis.com"] {
		return m.Pass("cloudasset.googleapis.com activée", nil, nil)
	}
	return m.Fail("cloudasset.googleapis.com non activée", nil, nil)
}

// GOV-004
func govAccessApproval(c *m.Ctx) *m.Verdict {
	if c.St("accessapproval.settings") == "notfound" {
		return m.Fail("Aucun paramétrage Access Approval", nil, nil)
	}
	d := c.Get("accessapproval.settings").Or(j.NewMap())
	var svcs []j.V
	for _, e := range d.G("enrolledServices").L() {
		svcs = append(svcs, e.G("cloudProduct"))
	}
	if len(svcs) == 0 {
		return m.Fail("Access Approval non activé (aucun service enrôlé)", nil, nil)
	}
	origin := "projet"
	if d.G("enrolledAncestor").Truthy() {
		origin = "héritée"
	}
	return m.Pass("Services enrôlés : "+j.PyJoin(", ", svcs), nil, []string{"origine : " + origin}) // TypeError comme Python
}

// GOV-005
func govParent(c *m.Ctx) *m.Verdict {
	pr := c.Get("crm.project").Or(j.NewMap())
	par := pr.G("parent").Or(j.NewMap())
	if !par.Truthy() {
		return m.Fail("Projet sans parent (hors organisation)", nil, nil)
	}
	chain, _ := c.Ancestors()
	parts := make([]string, 0, len(chain))
	for _, a := range chain {
		parts = append(parts, a.Type+" "+a.ID)
	}
	path := strings.Join(parts, " > ")
	if path == "" {
		path = par.G("type").Py() + " " + par.G("id").Py()
	}
	dom := ""
	if od := c.OrgDomain(); od != "" {
		dom = " — organisation « " + od + " »"
	}
	return m.Pass("Hiérarchie : "+path+dom, nil, nil)
}

var sccOrder = map[string]int{"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}

// sccRank : order.get(x, 9).
func sccRank(x any) int {
	if s, ok := x.(string); ok {
		if r, ok := sccOrder[s]; ok {
			return r
		}
	}
	return 9
}

// GOV-006
func govSCC(c *m.Ctx) *m.Verdict {
	d := c.Get("scc.findings")
	if !d.Truthy() {
		return m.Info("Aucun finding actif (ou SCC non activé pour ce projet)", nil, nil)
	}
	sev := newCounter()
	type row struct {
		sev any
		r   *j.OMap
	}
	var rows []row
	for _, x := range d.L() {
		f := x.GD("finding", j.NewMap())
		sev.add(f.GD("severity", "?").X)
		rn := f.GD("resourceName", "").Str()
		res := lastSplit(rn, "/")
		if res == "" {
			res = rn
		}
		s := f.GD("severity", "").X
		rows = append(rows, row{s, m.R("sévérité", s, "catégorie", f.GD("category", "").X, "ressource", res,
			"classe", f.GD("findingClass", "").X, "depuis", head10(f.G("eventTime")))})
	}
	sort.SliceStable(rows, func(a, b int) bool { return sccRank(rows[a].sev) < sccRank(rows[b].sev) })
	items := sev.items()
	sort.SliceStable(items, func(a, b int) bool { return sccRank(items[a].K) < sccRank(items[b].K) })
	parts := make([]string, len(items))
	for i, it := range items {
		parts[i] = fmt.Sprintf("%s: %d", j.Py(it.K), it.N)
	}
	ev := make([]any, 0, len(rows))
	for i, r := range rows {
		if i >= 300 {
			break
		}
		ev = append(ev, r.r)
	}
	var notes []string
	if len(rows) > 300 {
		notes = []string{fmt.Sprintf("%d finding(s), 300 premiers affichés", len(rows))}
	}
	return m.Info(strings.Join(parts, ", "), ev, notes)
}

// CoveredTypes : COVERED_TYPES (types traités par un contrôle dédié).
var CoveredTypes = []string{"storage.googleapis.com/Bucket", "bigquery.googleapis.com/Dataset",
	"cloudkms.googleapis.com/CryptoKey", "cloudkms.googleapis.com/KeyRing",
	"secretmanager.googleapis.com/Secret", "cloudfunctions.googleapis.com/",
	"run.googleapis.com/Service", "cloudresourcemanager.googleapis.com/Project",
	"pubsub.googleapis.com/Topic", "pubsub.googleapis.com/Subscription",
	"artifactregistry.googleapis.com/Repository", "compute.googleapis.com/Image"}

// GOV-007
func govPublicAssets(c *m.Ctx) *m.Verdict {
	d := c.Get("asset.public_iam")
	var ev []any
	res := j.Set{}
	for _, r := range d.L() {
		at := r.GD("assetType", "").Str()
		covered := false
		for _, t := range CoveredTypes {
			if strings.HasPrefix(at, t) {
				covered = true
				break
			}
		}
		if covered {
			continue
		}
		for _, b := range m.PublicBindings(r.G("policy")) {
			rs := strings.ReplaceAll(r.GD("resource", "").Str(), "//", "")
			res.Add(rs)
			ev = append(ev, m.R("type", at, "ressource", rs, "rôle", b.Role, "membre", b.Member))
		}
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d liaison(s) publique(s) sur %d ressource(s)", len(ev), len(res)), ev, nil)
	}
	return m.Pass("Aucune autre ressource publique", nil, nil)
}

// GOV-008
func govInventory(c *m.Ctx) *m.Verdict {
	d := c.Get("asset.resources")
	cnt := newCounter()
	for _, r := range d.L() {
		cnt.add(r.GD("assetType", "?").X)
	}
	var ev []any
	for _, it := range cnt.mostCommon() {
		ev = append(ev, m.R("type", j.Of(it.K), "nombre", it.N))
	}
	var notes []string
	if d.Len() >= 20000 {
		notes = []string{"Inventaire tronqué à 20 000 ressources"}
	}
	return m.Info(fmt.Sprintf("%d ressource(s), %d type(s)", d.Len(), len(cnt.order)), ev, notes)
}

// ===================================================================== IAM

// IAM-001
func iamPublic(c *m.Ctx) *m.Verdict {
	var ev []any
	for _, b := range c.Bindings(true) {
		if m.IsPublic(b.Member) {
			ev = append(ev, m.R("portée", b.Scope, "rôle", b.Role, "membre", b.Member))
		}
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d liaison(s) publique(s)", len(ev)), ev, nil)
	}
	return m.Pass("Aucun membre public dans la politique IAM", nil, inheritedNote(c))
}

func isPersonal(dom string) bool { return dom == "gmail.com" || dom == "googlemail.com" }

// isExternal : personal or (allowed and dom not in allowed and not any(dom.endswith("." + a) for a in allowed)).
func isExternal(dom string, allowed j.Set) bool {
	if isPersonal(dom) {
		return true
	}
	if len(allowed) == 0 || allowed[dom] {
		return false
	}
	for a := range allowed {
		if strings.HasSuffix(dom, "."+a) {
			return false
		}
	}
	return true
}

func motif(dom string) string {
	if isPersonal(dom) {
		return "compte personnel"
	}
	return "domaine externe"
}

// extDomain : (membre.split(":", 1)[-1].split("@")[-1]).lower() (domaine affiché dans la note « Domaines jugés
// externes »).
func extDomain(member string) string { return j.PyLower(lastSplit(afterColonOrAll(member), "@")) }

// IAM-002
func iamExternal(c *m.Ctx) *m.Verdict {
	allowed := c.AllowedDomains()
	var ev []any
	membres := j.Set{}
	otherDomains := j.Set{}
	ext := j.Set{} // domaines des lignes de motif « domaine externe »
	for _, b := range c.Bindings(true) {
		typ, ident, _ := strings.Cut(b.Member, ":")
		if typ != "user" && typ != "group" && typ != "domain" {
			continue
		}
		dom := j.PyLower(lastSplit(ident, "@"))
		if isExternal(dom, allowed) {
			membres.Add(b.Member)
			ev = append(ev, m.R("membre", b.Member, "rôle", b.Role, "portée", b.Scope, "motif", motif(dom),
				"type de rôle", c.RoleKinds([]string{b.Role})))
			if !isPersonal(dom) {
				ext.Add(extDomain(b.Member))
			}
		} else if len(allowed) == 0 {
			otherDomains.Add(dom)
		}
	}
	// membres des groupes liés (Cloud Identity)
	var unread []string
	nested := 0
	groups := j.Set{}
	for _, b := range c.Bindings(true) {
		if strings.HasPrefix(b.Member, "group:") {
			groups.Add(afterColon(b.Member))
		}
	}
	for _, g := range groups.Sorted() {
		mem, ok := c.GroupMembers(g)
		if !ok {
			unread = append(unread, g)
			continue
		}
		rs := j.Set{}
		for _, b := range c.Bindings(true) {
			if b.Member == "group:"+g {
				rs.Add(b.Role)
			}
		}
		roles := strings.Join(rs.Sorted(), ", ")
		for _, gm := range mem {
			if !strings.Contains(gm.Key, "@") {
				continue // membre sans adresse (drive partagé, navigateur géré...) : pas une identité de domaine
			}
			dom := j.PyLower(lastSplit(gm.Key, "@"))
			if gm.Type == "SERVICE_ACCOUNT" || strings.HasSuffix(dom, "gserviceaccount.com") {
				continue // comptes de service : origine évaluée par IAM-014 (SA d'autres projets)
			}
			if gm.Type == "GROUP" {
				nested++
			}
			if isExternal(dom, allowed) {
				membres.Add(gm.Key)
				ev = append(ev, m.R("membre", gm.Key, "rôle", roles, "portée", "via groupe "+g, "motif", motif(dom),
					"type de rôle", c.RoleKinds(rs.Sorted())))
				if !isPersonal(dom) {
					ext.Add(extDomain(gm.Key))
				}
			}
		}
	}
	notes := inheritedNote(c)
	if nested > 0 {
		notes = append(notes, fmt.Sprintf("%d groupe(s) imbriqué(s) : leurs membres ne sont pas développés (premier "+
			"niveau seulement).", nested))
	}
	if len(unread) > 0 && c.St("cloudidentity.scope") == "ok" {
		notes = append(notes, fmt.Sprintf("Membres non lisibles pour %d groupe(s) (Cloud Identity) : identités externes "+
			"éventuelles via groupes non évaluées.", len(unread)))
	}
	if len(allowed) == 0 {
		if len(otherDomains) > 0 {
			notes = append(notes, "Domaine de référence inconnu (organisation illisible, pas de --domain) : seuls les comptes "+
				"personnels sont signalés. Domaines vus : "+strings.Join(otherDomains.Sorted(), ", "))
		} else {
			notes = append(notes, "Domaine de référence inconnu : seuls les comptes personnels sont signalés.")
		}
	}
	if len(ext) > 0 {
		es := ext.Sorted()
		more := ""
		if len(es) > 10 {
			more = " …"
		}
		notes = append(notes, fmt.Sprintf("Domaines jugés externes : %s%s (référence : %s). S'il s'agit de domaines "+
			"de l'entreprise (domaines secondaires, filiales), relancer l'analyse avec --domain <domaine> pour chacun.",
			strings.Join(headStrs(es, 10), ", "), more, strings.Join(allowed.Sorted(), ", ")))
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d identité(s) externe(s)", len(membres)), ev, notes)
	}
	dl := "(non déterminé)"
	if len(allowed) > 0 {
		dl = strings.Join(allowed.Sorted(), ", ")
	}
	return m.Pass("Uniquement des identités du domaine "+dl, nil, notes)
}

// IAM-003
func iamPrimitive(c *m.Ctx) *m.Verdict {
	var ev []any
	owners, editors := j.Set{}, j.Set{}
	for _, b := range c.Bindings(true) {
		// deleted:* : principal supprimé, sans titulaire (IAM-010) ; ni utilisateur ni groupe actif
		if !m.IsPrimitive(b.Role) || strings.HasPrefix(b.Member, "serviceAccount:") || strings.HasPrefix(b.Member, "deleted:") ||
			m.IsServiceAgent(b.Member) {
			continue
		}
		ev = append(ev, m.R("membre", b.Member, "rôle", b.Role, "portée", b.Scope, "condition", b.Condition))
		if b.Role == "roles/owner" {
			owners.Add(b.Member)
		}
		if b.Role == "roles/editor" {
			editors.Add(b.Member)
		}
	}
	if len(editors) > 0 || len(owners) > 3 {
		return m.Fail(fmt.Sprintf("%d Owner, %d Editor (utilisateurs/groupes)", len(owners), len(editors)), ev, inheritedNote(c))
	}
	return m.Pass(fmt.Sprintf("%d Owner, aucun Editor humain", len(owners)), ev, inheritedNote(c))
}

// keyLastAuth : _key_last_auth(c) : identifiant de clé -> date de dernière authentification.
func keyLastAuth(c *m.Ctx) map[string]string {
	out := map[string]string{}
	for _, a := range c.Opt("policyanalyzer.serviceAccountKeyLastAuthentication").L() {
		act := a.GD("activity", j.NewMap())
		fr := act.G("serviceAccountKey").Or(j.NewMap()).GD("fullResourceName", "").Str()
		out[j.Last(fr)] = head10(act.G("lastAuthenticatedTime"))
	}
	return out
}

type saKey struct{ SA, K j.V }

// userKeys : _user_keys(c) : (SA, clés, notes) ; panique Missing si aucune liste de clés n'est lisible.
func userKeys(c *m.Ctx) (j.V, []saKey, []string) {
	sas := c.Get("iam.service_accounts")
	var keys []saKey
	var unread []string
	for _, sa := range sas.L() {
		email := sa.Req("email").Str()
		r := c.Res("iam.sa_keys:" + email)
		if r.G("status").Str() != "ok" {
			unread = append(unread, email)
			continue
		}
		for _, k := range r.G("data").Or(j.NewMap()).G("keys").L() {
			keys = append(keys, saKey{sa, k})
		}
	}
	if sas.Truthy() && len(unread) == sas.Len() {
		k := "iam.sa_keys:" + unread[0]
		m.Raise(k, c.St(k), c.Res(k).GD("error", "").Str())
	}
	var notes []string
	if len(unread) > 0 {
		notes = []string{fmt.Sprintf("Clés illisibles pour %d SA : %s", len(unread), strings.Join(headStrs(unread, 10), ", "))}
	}
	return sas, keys, notes
}

// IAM-004
func iamUserKeys(c *m.Ctx) *m.Verdict {
	sas, keys, notes := userKeys(c)
	if !sas.Truthy() {
		return m.NA("Aucun compte de service", nil)
	}
	la := keyLastAuth(c)
	if c.St("policyanalyzer.serviceAccountKeyLastAuthentication") != "ok" {
		notes = append(notes, "Dernière authentification des clés non disponible (Policy Analyzer)")
	}
	var ev []any
	sasSeen := j.Set{}
	for _, sk := range keys {
		sa, k := sk.SA, sk.K
		kid := j.Last(k.G("name").Str())
		auth, ok := la[kid]
		if !ok {
			auth = "?"
			if len(la) > 0 {
				auth = "—"
			}
		}
		dis := "non"
		if k.G("disabled").Truthy() {
			dis = "oui"
		} else if common.KeyExpired(c, k) {
			dis = "expirée"
		}
		email := sa.Req("email")
		priv, _ := c.SAPrivilege(email.Str())
		sasSeen.Add(j.Repr(email.X))
		ev = append(ev, c.WithFunction(m.R("compte de service", email, "clé", j.Head(kid, 12),
			"créée", head10(k.G("validAfterTime")), "expire", head10(k.G("validBeforeTime")),
			"désactivée", dis, "origine", k.GD("keyOrigin", ""), "dernière auth.", auth, "SA privilégié", priv),
			"compte de service", j.Py(email.X), ""))
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d clé(s) utilisateur sur %d SA", len(ev), len(sasSeen)), ev, notes)
	}
	return m.Pass(fmt.Sprintf("Aucune clé utilisateur sur %d SA", sas.Len()), nil, notes)
}

// IAM-005
func iamKeyAge(c *m.Ctx) *m.Verdict {
	_, keys, notes := userKeys(c)
	var active []saKey
	for _, sk := range keys {
		if !sk.K.G("disabled").Truthy() && !common.KeyExpired(c, sk.K) {
			active = append(active, sk)
		}
	}
	if len(active) == 0 {
		return m.NA("Aucune clé utilisateur active", nil)
	}
	type row struct {
		age int
		r   *j.OMap
	}
	var rows []row
	for _, sk := range active {
		sa, k := sk.SA, sk.K
		age, ok := c.AgeDays(k.G("validAfterTime").X)
		if ok && age > 90 {
			email := sa.Req("email")
			rows = append(rows, row{age, c.WithFunction(m.R("compte de service", email,
				"clé", j.Head(j.Last(k.G("name").Str()), 12), "créée", head10(k.G("validAfterTime")), "âge (j)", age),
				"compte de service", j.Py(email.X), "")})
		}
	}
	if len(rows) > 0 {
		sort.SliceStable(rows, func(a, b int) bool { return rows[a].age > rows[b].age })
		ev := make([]any, len(rows))
		for i, r := range rows {
			ev[i] = r.r
		}
		return m.Fail(fmt.Sprintf("%d/%d clé(s) active(s) de plus de 90 jours (max %d j)", len(rows), len(active), rows[0].age), ev, notes)
	}
	return m.Pass(fmt.Sprintf("%d clé(s) active(s), toutes de moins de 90 jours", len(active)), nil, notes)
}

// IAM-006
func iamSAAdmin(c *m.Ctx) *m.Verdict {
	var ev []any
	for _, b := range c.Bindings(true) {
		if !strings.HasPrefix(b.Member, "serviceAccount:") || m.IsServiceAgent(b.Member) || !isPrimitiveOrAdmin(b.Role) {
			continue
		}
		ev = append(ev, m.R("compte de service", afterColon(b.Member), "rôle", b.Role, "portée", b.Scope,
			"condition", b.Condition, "type de rôle", m.RoleTier(b.Role)))
	}
	ev, counted, med, n := m.Sift(ev, func(r *j.OMap) string {
		return c.Expectation("serviceAccount:"+cell(r, "compte de service"), cell(r, "rôle"), cell(r, "portée"), "")
	})
	cnt := m.CountedOf(ev, med, func(r *j.OMap) bool { return cell(r, "condition") == "" })
	for i, r := range ev {
		e := r.(*j.OMap)
		_, v := c.Verdict("serviceAccount:"+cell(e, "compte de service"), cell(e, "rôle"), cell(e, "portée"), "")
		ev[i] = c.WithFunction(e, "compte de service", cell(e, "compte de service"), v)
	}
	notes := append(inheritedNote(c), m.ReliefNotes(n, cells(med, "compte de service", false))...)
	hard := j.Set{} // SA dont au moins une liaison comptée est sans condition IAM
	for _, r := range counted {
		if cell(r.(*j.OMap), "condition") == "" {
			hard.Add(cell(r.(*j.OMap), "compte de service"))
		}
	}
	if len(hard) > 0 {
		return m.Fail(fmt.Sprintf("%d SA avec rôle d'administration", len(hard)), ev, notes).WithCounted(m.Pick(ev, cnt))
	}
	if len(counted) > 0 {
		return m.Info(fmt.Sprintf("%d SA avec rôle d'administration uniquement sous condition IAM (à vérifier)",
			len(j.SetOf(cells(counted, "compte de service", false)...))), ev, notes)
	}
	if len(med) > 0 {
		return m.Info(fmt.Sprintf("%d SA avec rôle d'administration probablement attendu pour leur fonction (à confirmer)",
			len(j.SetOf(cells(med, "compte de service", false)...))), ev, notes)
	}
	return m.Pass("Aucun SA (hors agents Google) avec rôle Owner/Editor/*Admin", nil, notes)
}

// reachablePrivileged : comptes de service du projet dotés d'un rôle élevé : noms (trois au plus), « aucun » ou
// « inconnu ».
func reachablePrivileged(c *m.Ctx) string {
	sas, ok := c.PrivilegedProjectSAs()
	if !ok {
		return "inconnu"
	}
	if len(sas) == 0 {
		return "aucun"
	}
	return strings.Join(sas, ", ")
}

// IAM-007
func iamProjectSAUser(c *m.Ctx) *m.Verdict {
	var ev []any
	for _, b := range c.Bindings(true) {
		if (b.Role == "roles/iam.serviceAccountUser" || b.Role == "roles/iam.serviceAccountTokenCreator") && !m.IsServiceAgent(b.Member) {
			reach := "hors projet (non évalué)"
			if b.Scope == "projet" {
				reach = reachablePrivileged(c)
			}
			ev = append(ev, m.R("membre", b.Member, "rôle", b.Role, "portée", b.Scope, "condition", b.Condition,
				"rôles élevés", c.HighRolesOf(b.Member), "SA privilégiés atteignables", reach))
		}
	}
	ev, counted, med, n := m.Sift(ev, func(r *j.OMap) string {
		return c.Expectation(cell(r, "membre"), cell(r, "rôle"), cell(r, "portée"), "")
	})
	cnt := m.CountedOf(ev, med, func(r *j.OMap) bool { return cell(r, "condition") == "" })
	for i, r := range ev {
		e := r.(*j.OMap)
		_, v := c.Verdict(cell(e, "membre"), cell(e, "rôle"), cell(e, "portée"), "")
		ev[i] = c.WithFunction(e, "membre", cell(e, "membre"), v)
	}
	notes := append(inheritedNote(c), m.ReliefNotes(n, cells(med, "membre", true))...)
	hard := 0 // liaisons comptées sans condition IAM
	for _, r := range counted {
		if cell(r.(*j.OMap), "condition") == "" {
			hard++
		}
	}
	if hard > 0 {
		return m.Fail(fmt.Sprintf("%d liaison(s) au niveau projet/hérité", hard), ev, notes).WithCounted(m.Pick(ev, cnt))
	}
	if len(counted) > 0 {
		return m.Info(fmt.Sprintf("%d liaison(s) au niveau projet/hérité, toutes sous condition IAM (à vérifier)",
			len(counted)), ev, notes)
	}
	if len(med) > 0 {
		return m.Info(fmt.Sprintf("%d liaison(s) au niveau projet/hérité probablement attendue(s) pour la fonction du "+
			"compte (à confirmer)", len(med)), ev, notes)
	}
	return m.Pass("Aucune liaison ServiceAccountUser/TokenCreator au niveau projet", nil, notes)
}

// IAM-008
func iamSodSA(c *m.Ctx) *m.Verdict {
	var order []string
	by := map[string]j.Set{}
	where := map[string]map[[2]string]bool{} // (rôle, portée)
	for _, b := range c.Bindings(true) {
		if _, ok := by[b.Member]; !ok {
			order = append(order, b.Member)
			by[b.Member] = j.Set{}
			where[b.Member] = map[[2]string]bool{}
		}
		by[b.Member].Add(b.Role)
		where[b.Member][[2]string{b.Role, b.Scope}] = true
	}
	var ev []any
	for _, mb := range order {
		r := by[mb]
		if r["roles/iam.serviceAccountAdmin"] && r["roles/iam.serviceAccountUser"] && !m.IsServiceAgent(mb) {
			var other []string
			for _, x := range strings.Split(c.HighRolesOf(mb), ", ") {
				if x != "roles/iam.serviceAccountAdmin" && x != "roles/iam.serviceAccountUser" {
					other = append(other, x)
				}
			}
			o := strings.Join(other, ", ")
			if o == "" {
				o = "—"
			}
			ev = append(ev, m.R("membre", mb, "rôles", "serviceAccountAdmin + serviceAccountUser", "autres rôles élevés", o))
		}
	}
	ev, counted, med, n := m.Sift(ev, func(r *j.OMap) string {
		mb := cell(r, "membre")
		var lv []string
		for _, rs := range sortedPairs(where[mb]) {
			if rs[0] == "roles/iam.serviceAccountAdmin" || rs[0] == "roles/iam.serviceAccountUser" {
				lv = append(lv, c.Expectation(mb, rs[0], rs[1], ""))
			}
		}
		return m.Combine(lv)
	})
	cnt := m.CountedOf(ev, med, nil)
	for i, r := range ev {
		e := r.(*j.OMap)
		mb := cell(e, "membre")
		var vs []string
		for _, rs := range sortedPairs(where[mb]) {
			if rs[0] == "roles/iam.serviceAccountAdmin" || rs[0] == "roles/iam.serviceAccountUser" {
				_, v := c.Verdict(mb, rs[0], rs[1], "")
				vs = append(vs, v)
			}
		}
		ev[i] = c.WithFunction(e, "membre", mb, m.WorstVerdict(vs))
	}
	notes := append(inheritedNote(c), m.ReliefNotes(n, cells(med, "membre", true))...)
	if len(counted) > 0 {
		return m.Fail(fmt.Sprintf("%d principal(aux) cumulant les deux rôles", len(counted)), ev,
			notes).WithCounted(m.Pick(ev, cnt))
	}
	if len(med) > 0 {
		return m.Info(fmt.Sprintf("%d principal(aux) cumulant les deux rôles, probablement attendu pour leur fonction (à "+
			"confirmer)", len(med)), ev, notes)
	}
	return m.Pass("Aucun cumul serviceAccountAdmin / serviceAccountUser", nil, notes)
}

// sortedPairs : sorted(set de (rôle, portée)).
func sortedPairs(s map[[2]string]bool) [][2]string {
	out := make([][2]string, 0, len(s))
	for k := range s {
		out = append(out, k)
	}
	sort.Slice(out, func(a, b int) bool {
		if out[a][0] != out[b][0] {
			return out[a][0] < out[b][0]
		}
		return out[a][1] < out[b][1]
	})
	return out
}

// IAM-009
func iamDefaultSAEditor(c *m.Ctx) *m.Verdict {
	if c.Number() == "" {
		c.Get("crm.project")
	}
	defaults := map[string]string{c.DefaultCESA(): "Compute Engine", c.DefaultAESA(): "App Engine"}
	var ev []any
	labels, hard := j.Set{}, j.Set{} // hard : libellés des liaisons sans condition IAM
	for _, b := range c.Bindings(true) {
		if _, ok := defaults[afterColonOrAll(b.Member)]; !ok || !isPrimitiveOrAdmin(b.Role) {
			continue
		}
		sa := afterColon(b.Member)
		typ := defaults[sa]
		labels.Add(typ + " : " + b.Role)
		if b.Condition == "" {
			hard.Add(typ + " : " + b.Role)
		}
		ev = append(ev, m.R("compte de service", sa, "type", typ, "rôle", b.Role, "portée", b.Scope, "condition", b.Condition))
	}
	if len(hard) > 0 {
		return m.Fail(strings.Join(hard.Sorted(), ", "), ev, nil)
	}
	if len(ev) > 0 {
		return m.Info("Sous condition IAM (à vérifier) : "+strings.Join(labels.Sorted(), ", "), ev, inheritedNote(c))
	}
	return m.Pass("Aucun rôle Editor/Owner/*Admin sur les SA par défaut", nil, inheritedNote(c))
}

// IAM-010
func iamDeleted(c *m.Ctx) *m.Verdict {
	var ev []any
	for _, b := range c.Bindings(true) {
		if strings.HasPrefix(b.Member, "deleted:") {
			ev = append(ev, m.R("membre", b.Member, "rôle", b.Role, "portée", b.Scope))
		}
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d liaison(s) vers des principaux supprimés", len(ev)), ev, nil)
	}
	return m.Pass("Aucun principal supprimé", nil, nil)
}

// MultiTenantIDP : MULTI_TENANT_IDP, émetteurs OIDC partagés entre clients : sans condition d'attribut, n'importe
// quel dépôt / organisation / compte du fournisseur obtient un jeton (Entra ID : points d'accès communs seulement,
// un locataire précis est propre au client, voir AzureIDP).
var MultiTenantIDP = []string{"token.actions.githubusercontent.com", "gitlab.com", "app.terraform.io", "accounts.google.com"}

// AzureIDP : AZURE_IDP (Entra ID).
var AzureIDP = []string{"sts.windows.net", "login.microsoftonline.com"}

// multiTenantIssuer : multi_tenant_issuer(iss) ; (iss or "").strip() : AttributeError si iss est une valeur vraie
// qui n'est pas une chaîne.
func multiTenantIssuer(iss j.V) bool {
	s, ok := iss.Or("").X.(string)
	if !ok {
		panic(fmt.Sprintf("AttributeError: '%s' object has no attribute 'strip'", j.PyType(iss)))
	}
	u := j.PyLower(j.PyStrip(s))
	if _, rest, found := strings.Cut(u, "://"); found { // .split("://", 1)[-1]
		u = rest
	}
	u = strings.TrimRight(u, "/")        // .rstrip("/")
	host, path, _ := strings.Cut(u, "/") // .partition("/")
	if j.Contains(AzureIDP, host) {
		first, _, _ := strings.Cut(path, "/") // path.split("/", 1)[0]
		return j.Contains([]string{"", "common", "organizations", "consumers"}, first)
	}
	return j.Contains(MultiTenantIDP, host) && path == "" // GitHub Enterprise : émetteur propre (…/<entreprise>)
}

// tenantClaims : revendications OIDC propres au locataire du fournisseur (TENANT_CLAIMS).
var tenantClaims = []string{"sub", "repository", "repository_id", "repository_owner", "repository_owner_id",
	"job_workflow_ref", "workflow_ref", "project_path", "project_id", "namespace_path", "namespace_id",
	"ci_config_ref_uri", "terraform_organization_id", "terraform_organization_name"}

// tenantAttr : l'attribut (google.subject, attribute.x) est la copie directe d'une revendication propre au locataire.
func tenantAttr(mapping j.V, key string) bool {
	expr := ""
	if mapping.IsMap() {
		if v := mapping.G(key); v.Truthy() {
			expr = j.Py(v.X)
		}
	}
	expr = strings.ReplaceAll(expr, " ", "")
	return strings.HasPrefix(expr, "assertion.") && j.Contains(tenantClaims, expr[len("assertion."):])
}

// wifAccess : wif_access(c, pool_name, mapping) : accès accordés aux identités d'un pool dans les politiques lues.
func wifAccess(c *m.Ctx, poolName string, mapping j.V) string {
	var members []string
	for _, b := range c.Bindings(true) {
		members = append(members, b.Member)
	}
	unread := c.St("iam.service_accounts") != "ok"
	for _, kv := range c.Sub("iam.sa_iam") {
		if kv.V.G("status").Str() != "ok" {
			unread = true
			continue
		}
		for _, b := range kv.V.G("data").G("bindings").L() {
			for _, x := range b.G("members").L() {
				members = append(members, j.Py(x.X))
			}
		}
	}
	tag := "/" + poolName + "/"
	kinds := j.Set{}
	for _, ms := range members {
		if !(strings.HasPrefix(ms, "principal://") || strings.HasPrefix(ms, "principalSet://")) || !strings.Contains(ms, tag) {
			continue
		}
		rest := strings.SplitN(ms, tag, 2)[1]
		switch {
		case rest == "*":
			kinds.Add("pool entier")
		case strings.HasPrefix(rest, "subject/"):
			if tenantAttr(mapping, "google.subject") {
				kinds.Add("ok")
			} else {
				kinds.Add("attribut non spécifique au locataire")
			}
		case strings.HasPrefix(rest, "attribute."):
			name := strings.SplitN(rest[len("attribute."):], "/", 2)[0]
			if tenantAttr(mapping, "attribute."+name) {
				kinds.Add("ok")
			} else {
				kinds.Add("attribut non spécifique au locataire")
			}
		default: // groupes (google.groups) : origine non vérifiable
			kinds.Add("attribut non spécifique au locataire")
		}
	}
	for _, bad := range []string{"pool entier", "attribut non spécifique au locataire"} {
		if kinds.Has(bad) {
			return bad
		}
	}
	if unread {
		return "inconnu"
	}
	if len(kinds) > 0 {
		return "restreint au locataire"
	}
	return "aucun accès"
}

// IAM-011
func iamWIF(c *m.Ctx) *m.Verdict {
	pools := c.Get("iam.wif_pools")
	if !pools.Truthy() {
		return m.NA("Aucun pool Workload Identity", nil)
	}
	var ev []any
	total, off, multi := 0, 0, 0
	var unread []string
	for _, pl := range pools.L() {
		plName := pl.Req("name")
		k := "iam.wif_providers:" + plName.Py()
		if c.St(k) != "ok" {
			unread = append(unread, k)
			continue
		}
		for _, pv := range c.Opt(k).Or([]any{}).L() {
			if j.Eq(pv.G("state").X, "DELETED") {
				continue
			}
			if pv.G("disabled").Truthy() || pl.G("disabled").Truthy() || j.Eq(pl.G("state").X, "DELETED") {
				off++ // fournisseur ou pool désactivé : aucun échange de jeton possible
				continue
			}
			total++
			iss := pv.G("oidc").Or(j.NewMap()).GD("issuerUri", "")
			if !iss.Truthy() {
				switch {
				case pv.G("aws").Truthy():
					iss = j.Of("AWS " + pv.G("aws").Or(j.NewMap()).GD("accountId", "").Str())
				case pv.G("saml").Truthy():
					iss = j.Of("SAML")
				default:
					iss = j.Of("")
				}
			}
			if pv.GD("attributeCondition", "").Truthy() {
				continue
			}
			// bool(oidc.issuerUri) and multi_tenant_issuer(iss) : iss est alors l'issuerUri lui-même
			risk := "émetteur propre au client : toutes ses identités acceptées"
			if pv.G("oidc").Or(j.NewMap()).G("issuerUri").Truthy() && multiTenantIssuer(iss) {
				risk = "émetteur multi-tenant : tout locataire accepté"
				multi++
			}
			var mp []string
			for _, kv := range pv.G("attributeMapping").Or(j.NewMap()).Items() {
				mp = append(mp, kv.K+"="+kv.V.Py())
			}
			ev = append(ev, m.R("pool", j.Last(plName.Str()), "fournisseur", j.Last(pv.Req("name").Str()), "émetteur", iss,
				"risque", risk, "mapping", strings.Join(mp, ", "),
				"accès accordés au pool", wifAccess(c, plName.Py(), pv.G("attributeMapping"))))
		}
	}
	if len(unread) > 0 && len(unread) == pools.Len() {
		m.Raise(unread[0], c.St(unread[0]), c.Res(unread[0]).GD("error", "").Str())
	}
	var notes []string
	if off > 0 {
		notes = append(notes, fmt.Sprintf("%d fournisseur(s) désactivé(s) (fournisseur ou pool) : aucun jeton ne peut "+
			"être obtenu, non retenu(s)", off))
	}
	if len(unread) > 0 {
		notes = append(notes, fmt.Sprintf("Fournisseurs illisibles pour %d pool(s) sur %d : verdict partiel", len(unread),
			pools.Len()))
	}
	if multi > 0 {
		return m.Fail(fmt.Sprintf("%d/%d fournisseur(s) multi-tenant sans condition d'attribut", multi, total), ev, notes)
	}
	if len(ev) > 0 {
		return m.Info(fmt.Sprintf("%d/%d fournisseur(s) sans condition d'attribut, émetteur propre au client "+
			"(à restreindre aux identités attendues)", len(ev), total), ev, notes)
	}
	if total > 0 {
		return m.Pass(fmt.Sprintf("%d fournisseur(s), tous restreints par une condition", total), nil, notes)
	}
	if off > 0 {
		return m.NA("Aucun fournisseur actif", notes)
	}
	return m.NA("Aucun fournisseur", notes)
}

// IAM-012
func iamRecommender(c *m.Ctx) *m.Verdict {
	if c.St("recommender.iam") == "api_off" { // API non activée dans le projet : recommandations non lues
		m.Raise("recommender.iam", "noapi", "Recommender non activé : recommandations IAM indisponibles")
	}
	d := c.Get("recommender.iam")
	var act []j.V
	for _, r := range d.L() {
		if j.Eq(r.G("stateInfo").Or(j.NewMap()).GD("state", "ACTIVE").X, "ACTIVE") {
			act = append(act, r)
		}
	}
	if len(act) == 0 {
		return m.Info("Aucune recommandation active", nil, nil)
	}
	ev := make([]any, len(act))
	for i, r := range act {
		ev[i] = m.R("priorité", r.GD("priority", ""), "sous-type", r.GD("recommenderSubtype", ""),
			"description", r.GD("description", ""))
	}
	return m.Info(fmt.Sprintf("%d recommandation(s) active(s)", len(act)), ev, nil)
}

// IAM-013
func iamHMAC(c *m.Ctx) *m.Verdict {
	d := c.Get("storage.hmac_keys")
	act := 0
	var ev []any
	for _, k := range d.L() {
		if j.Eq(k.G("state").X, "ACTIVE") {
			act++
		}
		ev = append(ev, m.R("access id", k.GD("accessId", ""), "compte de service", k.GD("serviceAccountEmail", ""),
			"créée", head10(k.G("timeCreated")), "état", k.GD("state", "")))
	}
	if act > 0 {
		return m.Fail(fmt.Sprintf("%d clé(s) HMAC active(s)", act), ev, nil)
	}
	return m.Pass("Aucune clé HMAC active", ev, nil)
}

// ===================================================================== PRIVESC

// PE-001 : classe d'un droit pour une technique, au regard de la fonction du principal (VerdictPerms sur les seules
// permissions de la technique qu'il donne) : attendu, probablement attendu (fonction déduite avec une confiance
// moyenne), à vérifier (hors domaine, définition non lue), écart ; état d'une capacité relevée (colonne « constat ») :
// écart, à confirmer, sous condition IAM seulement.
const (
	peOK       = "ok"
	peLikely   = "likely"
	peProbable = "probable"
	peGap      = "gap"
	peCond     = "cond"
)

var peClsRank = map[string]int{peGap: 0, peProbable: 1, peLikely: 2, peOK: 3}
var peStateMention = map[string]string{peGap: "", peProbable: privesc.Confirm, peCond: privesc.Conditional}
var peStateOrder = []string{peGap, peProbable, peCond}

// Condition d'un droit qui limite les rôles qu'il permet d'accorder (privesc.GrantLimit) : un rôle permis donne tout
// droit (rôle de base ou d'administration de l'IAM, modification de politique IAM), un rôle permis donne une
// permission d'élévation, la définition d'un rôle permis n'est pas lue, aucun rôle permis ne donne d'élévation.
const (
	limitHigh    = "high"
	limitEsc     = "esc"
	limitUnknown = "unknown"
	limitSafe    = "safe"
)

// peTechPerms : permissions des techniques d'élévation (seules, combinées à actAs, actAs).
var peTechPerms = func() j.Set {
	s := j.SetOf(privesc.Actas)
	for p := range privesc.Dangerous {
		s.Add(p)
	}
	for _, kv := range privesc.ActasCombos {
		s.Add(kv.K)
	}
	return s
}()

// grantText : droit d'un principal : « dossier 22 : roles/x », « projet : roles/y (condition « titre ») ».
func grantText(scope, role, cond string) string {
	out := scope + " : " + role
	if cond != "" {
		out += " (condition « " + cond + " »)"
	}
	return out
}

// limitRoles : (type, rôles en cause) des rôles qu'une condition permet d'accorder : limitHigh, limitEsc,
// limitUnknown (définitions des rôles connues : lues, sinon rôles prédéfinis courants), limitSafe.
func limitRoles(c *m.Ctx, roles []string) *peLimit {
	var high, esc, unknown []string
	for _, r := range roles {
		if j.Contains(m.HighRoles, r) || m.AdminRole(r) {
			high = append(high, r)
			continue
		}
		perms, read := c.RolePerms(r)
		if !read {
			perms = m.KnownRolePerms(r)
		}
		switch {
		case !read && len(perms) == 0:
			unknown = append(unknown, r)
		case len(perms.Inter(j.SetOf(privesc.PolicyPerms...))) > 0:
			high = append(high, r)
		case len(perms.Inter(peTechPerms)) > 0:
			esc = append(esc, r)
		}
	}
	switch {
	case len(high) > 0:
		return &peLimit{limitHigh, high}
	case len(esc) > 0:
		return &peLimit{limitEsc, esc}
	case len(unknown) > 0:
		return &peLimit{limitUnknown, unknown}
	}
	return &peLimit{limitSafe, []string{}}
}

// peLimit : condition d'un droit qui limite les rôles accordables : type, rôles en cause.
type peLimit struct {
	kind  string
	roles []string
}

// peVerdict : classe et verdict d'un droit pour une technique.
type peVerdict struct{ cls, label string }

// peGrant : droit d'un principal (rôle, portée, condition) ; k : étendue (0 projet, puis dossiers, organisation) ;
// limit : condition qui limite les rôles accordables (nil sinon) ; v : verdicts par technique (clé : permissions
// jugées).
type peGrant struct {
	role, scope, cond string
	perms             j.Set
	k                 int
	limit             *peLimit
	v                 map[string]peVerdict
}

// peGrants : droits d'un principal (rôle, portée, condition, expression).
func peGrants(c *m.Ctx, gs [][4]string, breadth map[string]int) []*peGrant {
	out := make([]*peGrant, 0, len(gs))
	for _, g := range gs {
		perms, _ := c.RolePerms(g[0])
		if perms == nil {
			perms = j.Set{}
		}
		var lim *peLimit
		if roles, ok := privesc.GrantLimit(g[3]); ok {
			lim = limitRoles(c, roles)
		}
		out = append(out, &peGrant{g[0], g[1], g[2], perms, breadth[g[1]], lim, map[string]peVerdict{}})
	}
	return out
}

// policy : modification d'une politique IAM par un droit dont la condition limite les rôles accordables.
func (g *peGrant) policy(p string) bool {
	return g.limit != nil && strings.HasSuffix(p, ".setIamPolicy")
}

// carries : le droit donne-t-il cette permission ? Une modification de politique limitée à des rôles sans élévation
// n'en est pas une.
func (g *peGrant) carries(p string) bool {
	return g.perms[p] && !(g.policy(p) && g.limit.kind == limitSafe)
}

// condFor : permission donnée sous une condition IAM non évaluée : toute condition, sauf une condition qui limite les
// rôles accordables (les autres permissions passent la condition ; une modification de politique n'accorde que les
// rôles permis : non évaluée quand leurs définitions ne sont pas lues).
func (g *peGrant) condFor(p string) bool {
	if g.limit == nil {
		return g.cond != ""
	}
	return g.policy(p) && g.limit.kind == limitUnknown
}

// limited : modification de politique limitée à certains rôles (élévation, ou définition non lue) : jamais un contrôle
// complet de la politique.
func (g *peGrant) limited(p string) bool {
	return g.policy(p) && (g.limit.kind == limitEsc || g.limit.kind == limitUnknown)
}

// peClass : classe et verdict d'un droit pour une technique (ses permissions need) : jugé sur les seules permissions
// de la technique qu'il donne.
func peClass(c *m.Ctx, mb string, g *peGrant, need []string) peVerdict {
	key := j.Set{}
	for _, p := range need {
		if g.carries(p) {
			key.Add(p)
		}
	}
	ks := strings.Join(key.Sorted(), " ")
	if v, ok := g.v[ks]; ok {
		return v
	}
	lvl, label := c.VerdictPerms(mb, g.role, g.scope, "", key)
	cls := peGap
	switch lvl {
	case m.ReliefHigh:
		cls = peOK
	case m.ReliefMedium:
		cls = peProbable
		if label == m.ProbablyExpected || label == m.NeutralVerdict {
			cls = peLikely
		}
	}
	v := peVerdict{cls, label}
	g.v[ks] = v
	return v
}

// peCap : capacité d'élévation d'un principal : état (peGap, peProbable, peCond ; "" : non relevée), techniques
// relevées, attendues si la fonction déduite est confirmée, attendues ; limits : {type: rôles} des droits en cause
// limités par leur condition ; full : un droit en cause modifie une politique sans limite.
type peCap struct {
	key, state        string
	found, likely, ok []string
	limits            map[string]j.Set
	full              bool
}

// peGP : permission d'une technique donnée par un droit.
type peGP struct {
	g *peGrant
	p string
}

// peCapabilities : capacités d'élévation d'un principal, de la plus grave à la moins grave. Chaque droit est jugé sur
// les seules permissions de la technique qu'il donne. Une technique est relevée quand un droit qui lui donne une de
// ses permissions n'est pas attendu pour la fonction du principal et qu'aucun droit attendu sans condition ne donne
// cette permission au même endroit ou plus haut ; elle est probablement attendue quand ces droits le sont (fonction
// déduite avec une confiance moyenne). Une technique dont un prérequis manque (pePrereq : actAs, API) n'est pas
// retenue ; son motif est ajouté à skipped. ownBuild : le principal est le compte par défaut des builds (un build lancé
// sans compte choisi ne lui donne rien de plus).
func peCapabilities(c *m.Ctx, mb string, gl []*peGrant, ownBuild bool, skipped j.Set) []*peCap {
	perms := j.Set{}
	for _, g := range gl {
		for p := range g.perms {
			if g.carries(p) {
				perms.Add(p)
			}
		}
	}
	caps := map[string]*peCap{}
	for _, pt := range privesc.Techniques(perms) {
		t := pt.Perm
		if ownBuild && t == privesc.BuildPerm {
			continue
		}
		pre, why := pePrereq(c, mb, t)
		if pre == "no" {
			if skipped != nil {
				skipped.Add(why)
			}
			continue
		}
		need := strings.Split(t, " + ")
		carriers := map[string][]*peGrant{}
		for _, p := range need {
			for _, g := range gl {
				if g.carries(p) {
					carriers[p] = append(carriers[p], g)
				}
			}
		}
		cls := func(g *peGrant) string { return peClass(c, mb, g, need).cls }
		above := func(g *peGrant, p string, classes ...string) bool {
			for _, h := range carriers[p] {
				if j.Contains(classes, cls(h)) && !h.condFor(p) && !h.limited(p) && h.k >= g.k {
					return true
				}
			}
			return false
		}
		var exc, likely []peGP
		for _, p := range need {
			for _, g := range carriers[p] {
				k := cls(g)
				if k == peOK || above(g, p, peOK) {
					continue
				}
				if k == peLikely || above(g, p, peOK, peLikely) {
					likely = append(likely, peGP{g, p})
				} else {
					exc = append(exc, peGP{g, p})
				}
			}
		}
		key := privesc.Capability(t)
		cp := caps[key]
		if cp == nil {
			cp = &peCap{key: key, limits: map[string]j.Set{}}
			caps[key] = cp
		}
		if len(exc) == 0 {
			if len(likely) > 0 {
				cp.likely = append(cp.likely, t)
			} else {
				cp.ok = append(cp.ok, t)
			}
			continue
		}
		cp.found = append(cp.found, t)
		var uncond []*peGrant
		for _, x := range exc {
			if !x.g.condFor(x.p) {
				uncond = append(uncond, x.g)
			}
		}
		everyUncond := true // chaque permission de la technique a un droit sans condition
		for _, p := range need {
			has := false
			for _, g := range carriers[p] {
				if !g.condFor(p) {
					has = true
					break
				}
			}
			if !has {
				everyUncond = false
				break
			}
		}
		state := peCond
		if len(uncond) > 0 && everyUncond && pre != "cond" {
			state = peProbable
			for _, g := range uncond {
				if cls(g) == peGap {
					state = peGap
					break
				}
			}
		}
		if cp.state == "" || indexOf(peStateOrder, state) < indexOf(peStateOrder, cp.state) {
			cp.state = state
		}
		for _, x := range exc {
			if x.g.limited(x.p) {
				if cp.limits[x.g.limit.kind] == nil {
					cp.limits[x.g.limit.kind] = j.Set{}
				}
				cp.limits[x.g.limit.kind].Add(x.g.limit.roles...)
			} else if strings.HasSuffix(x.p, ".setIamPolicy") {
				cp.full = true
			}
		}
	}
	var out []*peCap
	for _, k := range privesc.CapOrder {
		if cp := caps[k]; cp != nil {
			out = append(out, cp)
		}
	}
	return out
}

// limitedPolicy : capacité « politique » donnée par les seuls droits limités par leur condition (rôles accordables).
func (x *peCap) limitedPolicy() bool { return x.key == "politique" && len(x.limits) > 0 && !x.full }

// all : techniques relevées, attendues si la fonction déduite est confirmée, attendues.
func (x *peCap) all() []string {
	return append(append(append([]string{}, x.found...), x.likely...), x.ok...)
}

// peCapText : phrase d'une capacité (colonne « constat », colonne « capacité » du détail) ; capacité « politique » des
// seuls droits limités par leur condition (limits : {type: rôles}) : rôles d'élévation permis, sinon rôles permis dont
// la définition n'est pas lue (la phrase dit déjà la condition : sans mention « sous condition IAM »).
func peCapText(key string, techs []string, mention string, limits map[string]j.Set) string {
	if key == "politique" && len(limits) > 0 {
		_, esc := limits[limitEsc]
		kind := limitUnknown
		if esc {
			kind = limitEsc
		}
		if mention == privesc.Conditional {
			mention = ""
		}
		return privesc.LimitedText(esc, limits[kind].Sorted(), mention)
	}
	return privesc.CapabilityText(key, techs, mention)
}

// peReach : pire cas d'un principal (colonne « pire cas ») : la plus grave des capacités relevées ; rôles permis par
// une condition quand seule la capacité « politique » de droits limités est relevée. Comptes de service atteints :
// comptes du projet (jeton, clé, rattachement à une ressource ; hors comptes détenus par Google, qui ne s'usurpent
// pas), compte par défaut des builds pour un build lancé sans compte choisi (own ; inconnu : comptes du projet et
// compte Cloud Build hérité), agent des API Google pour Deployment Manager.
func peReach(c *m.Ctx, foundCaps []*peCap, own string) string {
	var techs []string
	for _, x := range foundCaps {
		if !x.limitedPolicy() {
			techs = append(techs, x.found...)
		}
	}
	if len(techs) == 0 {
		return privesc.ReachLimited
	}
	saTechs := j.Set{}
	for _, t := range techs {
		if j.Contains(privesc.SaReach, privesc.Capability(t)) {
			saTechs.Add(t)
		}
	}
	priv, known := j.Set{}, true
	add := func(sas []string, ok bool) {
		if !ok {
			known = false
		} else {
			priv.Add(sas...)
		}
	}
	privileged := func(email string) []string {
		if t, ok := c.SAPrivilege(email); ok && t != "" {
			return []string{email}
		}
		return []string{}
	}
	google := func(email string) ([]string, bool) {
		if c.Number() == "" {
			return nil, false
		}
		return privileged(email), true
	}
	generic := false
	for t := range saTechs {
		generic = generic || (t != privesc.BuildPerm && t != privesc.DmPerm)
	}
	if generic || (saTechs[privesc.BuildPerm] && own == "") {
		add(c.PrivilegedProjectSAs())
	}
	if saTechs[privesc.BuildPerm] {
		if own != "" {
			add(privileged(own), true)
		} else {
			add(google(c.Number() + "@cloudbuild.gserviceaccount.com"))
		}
	}
	if saTechs[privesc.DmPerm] {
		add(google(c.Number() + "@cloudservices.gserviceaccount.com"))
	}
	if !known {
		return privesc.Reach(techs, nil, false)
	}
	return privesc.Reach(techs, priv.Sorted(), true)
}

// Prérequis des techniques au-delà des permissions du principal (documentation Google : Compute Engine, OS Login,
// Cloud Build, Deployment Manager) ; technique sans effet : motif de la note de PE-001.
var vmSAPerms = []string{"compute.instances.setMetadata", "compute.instances.osAdminLogin"}

const (
	projectMeta = "compute.projects.setCommonInstanceMetadata"
	skipVM      = "vm"
	skipBuild   = "build"
	skipDM      = "dm"
)

type vmSAs struct {
	sas   []string
	known bool
}

// vmServiceAccounts : comptes de service des VM du projet (triés) ; known=false si les VM ne sont pas lues.
func vmServiceAccounts(c *m.Ctx) ([]string, bool) {
	v := c.Cached("pe.vm_sas", func() any {
		if st := c.St("compute.instances"); st != "ok" && st != "api_off" && st != "notfound" {
			return vmSAs{nil, false}
		}
		out := j.Set{}
		for _, i := range c.Opt("compute.instances").L() {
			sas := i.G("serviceAccounts").L()
			sa := ""
			if len(sas) > 0 {
				sa = sas[0].Or(j.NewMap()).G("email").Or("").Py()
			}
			if sa != "" {
				out.Add(sa)
			}
		}
		return vmSAs{out.Sorted(), true}
	}).(vmSAs)
	return v.sas, v.known
}

// pePrereq : (état, motif) des prérequis d'une technique au-delà des permissions du principal : état "no" (technique
// sans effet, motif skipVM, skipBuild ou skipDM), "cond" (actAs détenu seulement sous condition IAM) ou "" (remplis, ou
// non vérifiables : VM, compte par défaut des builds, politique IAM d'un compte de service ou services activés non
// lus ; la technique est alors retenue). Métadonnées d'une VM, connexion OS Login administrateur : actAs sur le compte
// de service d'une VM du projet ; métadonnées du projet : actAs au niveau du projet, et une VM qui s'exécute avec un
// compte de service ; build lancé sans compte choisi : actAs sur le compte par défaut des builds, sauf compte Cloud
// Build hérité ; Deployment Manager : API activée dans le projet.
func pePrereq(c *m.Ctx, mb, t string) (string, string) {
	if j.Contains(vmSAPerms, t) || t == projectMeta {
		sas, known := vmServiceAccounts(c)
		if !known {
			return "", ""
		}
		if len(sas) == 0 {
			return "no", skipVM
		}
		held, uncond, unread := false, false, false
		hit := func(cond, ok bool) {
			if ok {
				held = true
				uncond = uncond || !cond
			}
		}
		if t == projectMeta {
			hit(c.ActasProject(mb))
		} else {
			for _, sa := range sas {
				hit(c.ActasOn(mb, sa))
				unread = unread || !c.SAPolicyRead(sa)
			}
		}
		if unread || uncond {
			return "", ""
		}
		if held {
			return "cond", ""
		}
		return "no", skipVM
	}
	if t == privesc.BuildPerm {
		own := c.BuildDefaultSA()
		if own == "" || own == c.Number()+"@cloudbuild.gserviceaccount.com" {
			return "", ""
		}
		cond, ok := c.ActasOn(mb, own)
		if !ok {
			if c.SAPolicyRead(own) {
				return "no", skipBuild
			}
			return "", ""
		}
		if cond {
			return "cond", ""
		}
		return "", ""
	}
	if t == privesc.DmPerm {
		if en, ok := c.EnabledServices(); ok && !en["deploymentmanager.googleapis.com"] {
			return "no", skipDM
		}
	}
	return "", ""
}

// few : premiers noms d'une liste, suivis du nombre des autres : « a, b (+3) ».
func few(names []string, k int) string {
	if len(names) <= k {
		return strings.Join(names, ", ")
	}
	return strings.Join(names[:k], ", ") + fmt.Sprintf(" (+%d)", len(names)-k)
}

// peSkipNotes : notes de PE-001 sur les techniques non retenues faute de prérequis (pePrereq) : {motif: principaux}.
func peSkipNotes(c *m.Ctx, skipped map[string][]string) []string {
	var out []string
	if l := skipped[skipVM]; len(l) > 0 {
		why := "Google exige actAs sur le compte de service d'une VM pour modifier ses métadonnées ou s'y connecter en " +
			"administrateur, et ils ne le détiennent sur aucun compte de service des VM du projet"
		if sas, known := vmServiceAccounts(c); known && len(sas) == 0 {
			why = "aucune VM du projet ne s'exécute avec un compte de service"
		}
		out = append(out, fmt.Sprintf("Prise en main des VM non retenue pour %d principal(aux) (%s) : %s.", len(l),
			few(l, 6), why))
	}
	if l := skipped[skipBuild]; len(l) > 0 {
		out = append(out, fmt.Sprintf("Builds Cloud Build non retenus pour %d principal(aux) (%s) : le compte par défaut "+
			"des builds (%s) n'est pas le compte Cloud Build hérité, et Google exige alors actAs sur ce compte pour "+
			"lancer un build.", len(l), few(l, 6), c.BuildDefaultSA()))
	}
	if l := skipped[skipDM]; len(l) > 0 {
		out = append(out, fmt.Sprintf("Deployment Manager non retenu pour %d principal(aux) (%s) : l'API est désactivée "+
			"dans le projet.", len(l), few(l, 6)))
	}
	return out
}

// indexOf : l.index(x) (-1 si absent).
func indexOf(l []string, x string) int {
	for i, y := range l {
		if y == x {
			return i
		}
	}
	return -1
}

// permsText : permissions de techniques : seules, puis combinées à iam.serviceAccounts.actAs
// (« iam.serviceAccounts.actAs + run.services.create, run.jobs.create »).
func permsText(techs []string) string {
	var alone, combo []string
	for _, t := range techs {
		if _, c, ok := strings.Cut(t, " + "); ok {
			combo = append(combo, c)
		} else {
			alone = append(alone, t)
		}
	}
	sort.Strings(alone)
	sort.Strings(combo)
	if len(combo) > 0 {
		alone = append(alone, privesc.Actas+" + "+strings.Join(combo, ", "))
	}
	return strings.Join(alone, ", ")
}

// orDash : texte, ou « — » s'il est vide.
func orDash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}

func peProject(c *m.Ctx) *m.Verdict {
	grants := map[string]map[[4]string]bool{} // principal -> {(rôle, portée, condition, expression)}
	for _, b := range c.Bindings(true) {
		if !m.IsServiceAgent(b.Member) && !m.IsPublic(b.Member) {
			if grants[b.Member] == nil {
				grants[b.Member] = map[[4]string]bool{}
			}
			grants[b.Member][[4]string{b.Role, b.Scope, b.Condition, b.Expr}] = true
		}
	}
	unknown, resolved := j.Set{}, 0
	all := j.Set{}
	for _, gs := range grants {
		for g := range gs {
			all.Add(g[0])
		}
	}
	for _, r := range all.Sorted() {
		if _, ok := c.RolePerms(r); !ok {
			unknown.Add(r)
		} else {
			resolved++
		}
	}
	breadth := map[string]int{}
	for i, p := range c.Policies() {
		breadth[p.Scope] = i
	}
	own := j.PyLower(c.BuildDefaultSA())
	members := make([]string, 0, len(grants))
	for mb := range grants {
		members = append(members, mb)
	}
	sort.Strings(members)
	var evFail, evInfo, details []any
	var med, condOnly []string
	nHigh := 0
	skipped := map[string][]string{}
	var guardOnly []string
	for _, mb := range members {
		owner := false
		gs := make([][4]string, 0, len(grants[mb]))
		for g := range grants[mb] {
			gs = append(gs, g)
			if g[0] == "roles/owner" && g[2] == "" {
				owner = true
			}
		}
		if owner {
			continue
		}
		sort.Slice(gs, func(a, b int) bool {
			x, y := gs[a], gs[b]
			if breadth[x[1]] != breadth[y[1]] {
				return breadth[x[1]] > breadth[y[1]]
			}
			for _, i := range []int{0, 2, 1, 3} {
				if x[i] != y[i] {
					return x[i] < y[i]
				}
			}
			return false
		})
		gl := peGrants(c, gs, breadth)
		sk := j.Set{}
		caps := peCapabilities(c, mb, gl, own != "" && j.PyLower(mb) == "serviceaccount:"+own, sk)
		vm := false // VM : seuls comptent les principaux qui ne gardent aucune technique sur les VM
		for _, x := range caps {
			vm = vm || x.key == "vm"
		}
		for _, k := range sk.Sorted() {
			if k != skipVM || !vm {
				skipped[k] = append(skipped[k], afterColonOrAll(mb))
			}
		}
		// garde-fous seuls : pas une élévation (aucun rôle, aucune identité, aucune donnée) ; restent les capacités
		// attendues pour la fonction
		nFound, onlyGuard := 0, true
		for _, x := range caps {
			if len(x.found) > 0 {
				nFound++
				onlyGuard = onlyGuard && x.key == privesc.GuardCap
			}
		}
		if nFound > 0 && onlyGuard {
			guardOnly = append(guardOnly, afterColonOrAll(mb))
			var rest []*peCap
			for _, x := range caps {
				if len(x.found) == 0 {
					rest = append(rest, x)
				}
			}
			caps = rest
		}
		if len(caps) == 0 {
			continue
		}
		var rowTechs []string
		for _, x := range caps {
			rowTechs = append(rowTechs, x.all()...)
		}
		used := j.Set{}
		for _, t := range rowTechs {
			used.Add(strings.Split(t, " + ")...)
		}
		var carry []*peGrant
		for _, g := range gl {
			for _, p := range used.Sorted() {
				if g.carries(p) {
					carry = append(carry, g)
					break
				}
			}
		}
		fn := c.HasFunction(mb)
		fnText := c.FunctionText(mb)
		who := func() *j.OMap {
			o := m.R("principal", mb)
			if fnText != "" {
				o.Set(m.FunctionCol, fnText)
			}
			return o
		}
		techsOf := func(g *peGrant, ts []string) []string {
			var out []string
			for _, t := range ts {
				for _, p := range strings.Split(t, " + ") {
					if g.carries(p) {
						out = append(out, t)
						break
					}
				}
			}
			return out
		}
		labelOf := func(g *peGrant, ts []string) string {
			var labels []string
			for _, t := range techsOf(g, ts) {
				labels = append(labels, peClass(c, mb, g, strings.Split(t, " + ")).label)
			}
			return m.WorstVerdict(labels)
		}
		for _, x := range caps {
			for _, g := range carry {
				ts := techsOf(g, x.all())
				if len(ts) == 0 {
					continue
				}
				var lim map[string]j.Set
				if x.key == "politique" && g.limit != nil && (g.limit.kind == limitEsc || g.limit.kind == limitUnknown) {
					lim = map[string]j.Set{g.limit.kind: j.SetOf(g.limit.roles...)}
				}
				ps := j.Set{}
				for _, t := range ts {
					for _, p := range strings.Split(t, " + ") {
						if g.carries(p) {
							ps.Add(p)
						}
					}
				}
				verdict := "—"
				if fn {
					verdict = labelOf(g, ts)
				}
				row := who()
				row.Set("accordé par", grantText(g.scope, g.role, g.cond))
				row.Set("verdict", verdict)
				row.Set("capacité", peCapText(x.key, ts, "", lim))
				row.Set("permissions", strings.Join(ps.Sorted(), ", "))
				details = append(details, row)
			}
		}
		var foundCaps, expected []*peCap
		likely := false
		for _, x := range caps {
			if len(x.found) > 0 {
				foundCaps = append(foundCaps, x)
			} else {
				expected = append(expected, x)
				likely = likely || len(x.likely) > 0
			}
		}
		if len(foundCaps) == 0 && !likely {
			nHigh++
			continue
		}
		rank := map[*peGrant]int{}
		for _, g := range carry {
			r := -1
			for _, t := range techsOf(g, rowTechs) {
				if v := peClsRank[peClass(c, mb, g, strings.Split(t, " + ")).cls]; r < 0 || v < r {
					r = v
				}
			}
			rank[g] = r
		}
		sort.SliceStable(carry, func(a, b int) bool {
			x, y := carry[a], carry[b]
			if rank[x] != rank[y] {
				return rank[x] < rank[y]
			}
			if x.k != y.k {
				return x.k > y.k
			}
			if x.role != y.role {
				return x.role < y.role
			}
			if x.cond != y.cond {
				return x.cond < y.cond
			}
			return x.scope < y.scope
		})
		var constat, exp, granted, perms []string
		for _, x := range foundCaps {
			var lim map[string]j.Set
			if x.limitedPolicy() {
				lim = x.limits
			}
			constat = append(constat, peCapText(x.key, x.found, peStateMention[x.state], lim))
		}
		for _, x := range expected {
			s := privesc.CapShort[x.key]
			if len(x.likely) > 0 {
				s += privesc.Likely
			}
			exp = append(exp, s)
		}
		roles := j.Set{}
		for _, g := range carry {
			t := grantText(g.scope, g.role, g.cond)
			if fn {
				t += " → " + labelOf(g, rowTechs)
			}
			granted = append(granted, t)
			roles.Add(g.role)
		}
		for _, x := range append(append([]*peCap{}, foundCaps...), expected...) {
			ts := x.found
			if len(ts) == 0 {
				ts = append(append([]string{}, x.likely...), x.ok...)
			}
			perms = append(perms, privesc.CapShort[x.key]+" : "+permsText(ts))
		}
		reach := "—"
		if len(foundCaps) > 0 {
			reach = peReach(c, foundCaps, own)
		}
		row := who()
		row.Set("pire cas", reach)
		row.Set("constat", orDash(strings.Join(constat, "\n")))
		row.Set("attendu pour sa fonction", orDash(strings.Join(exp, "\n")))
		row.Set("accordé par", strings.Join(granted, "\n"))
		row.Set("rôles", strings.Join(roles.Sorted(), ", "))
		row.Set("permissions", strings.Join(perms, "\n"))
		states := j.Set{}
		for _, x := range foundCaps {
			states.Add(x.state)
		}
		if states[peGap] {
			evFail = append(evFail, row)
		} else {
			evInfo = append(evInfo, row)
			if len(states) == 1 && states[peCond] {
				condOnly = append(condOnly, mb)
			} else {
				med = append(med, mb)
			}
		}
	}
	if resolved == 0 && len(unknown) > 0 {
		k := "iam.role:" + unknown.Sorted()[0]
		m.Raise(k, c.St(k), "définitions de rôles non lisibles")
	}
	var notes []string
	if len(unknown) > 0 {
		notes = append(notes, fmt.Sprintf("Définition non lisible pour %d rôle(s) : %s", len(unknown),
			strings.Join(headStrs(unknown.Sorted(), 8), ", ")))
	}
	notes = append(notes, inheritedNote(c)...)
	medNames := make([]string, len(med))
	for i, x := range med {
		medNames[i] = afterColonOrAll(x)
	}
	notes = append(notes, m.ReliefNotes(nHigh, medNames)...)
	notes = append(notes, peSkipNotes(c, skipped)...)
	if len(guardOnly) > 0 {
		notes = append(notes, fmt.Sprintf("Modification des garde-fous de l'organisation non retenue comme élévation "+
			"pour %d principal(aux) (%s) : elle lève une protection sans donner de rôle, d'identité ni de donnée ; "+
			"détenue par un compte de service, elle est jugée par PE-006 (droits au-delà de sa fonction) et IAM-006 "+
			"(privilèges d'administration).", len(guardOnly), few(guardOnly, 6)))
	}
	if len(evFail) > 0 {
		if len(condOnly) > 0 {
			notes = append(notes, fmt.Sprintf("%d autre(s) principal(aux) avec élévation possible uniquement sous "+
				"condition IAM (mention « sous condition IAM » de la colonne « constat »).", len(condOnly)))
		}
		return m.Fail(fmt.Sprintf("%d principal(aux) avec au moins une technique d'élévation", len(evFail)),
			append(append([]any{}, evFail...), evInfo...), notes).WithDetails(details).WithCounted(evFail)
	}
	if len(condOnly) > 0 {
		return m.Info(fmt.Sprintf("%d principal(aux) avec élévation possible uniquement sous condition IAM (à vérifier)",
			len(condOnly)), evInfo, notes).WithDetails(details)
	}
	if len(med) > 0 {
		return m.Info(fmt.Sprintf("%d principal(aux) avec élévation possible probablement attendue pour leur fonction (à "+
			"confirmer)", len(med)), evInfo, notes).WithDetails(details)
	}
	return m.Pass("Aucun principal non-Owner avec permission d'élévation connue", nil, notes)
}

// PE-002
type saTarget struct {
	ev    j.V // adresse telle que lue (sa["email"]) pour la ligne
	e     string
	pol   j.V
	local bool
}

func peSAIAM(c *m.Ctx) *m.Verdict {
	// comptes du projet, puis comptes d'autres projets dotés de droits ici (Terraform, CI/CD d'un projet d'amorçage...)
	sas := c.Get("iam.service_accounts")
	var targets []saTarget
	var unread, extUnread []string
	for _, sa := range sas.L() {
		emailV := sa.Req("email")
		e := emailV.Py()
		r := c.Res("iam.sa_iam:" + e)
		if r.G("status").Str() != "ok" {
			unread = append(unread, e)
			continue
		}
		targets = append(targets, saTarget{emailV, e, r.G("data").Or(j.NewMap()), true})
	}
	ext := c.Sub("iam.ext_sa_iam")
	sort.SliceStable(ext, func(a, b int) bool { return ext[a].K < ext[b].K })
	for _, kv := range ext {
		if kv.V.G("status").Str() != "ok" {
			extUnread = append(extUnread, kv.K)
			continue
		}
		targets = append(targets, saTarget{j.Of(kv.K), kv.K, kv.V.G("data").Or(j.NewMap()), false})
	}
	var evPriv, evOther, med []any
	var medSA []string
	nHigh := 0
	for _, t := range targets {
		if t.pol.Truthy() && !t.pol.IsMap() {
			panic(fmt.Sprintf("AttributeError: '%s' object has no attribute 'get'", j.PyType(t.pol)))
		}
		priv, privSet := "", false
		for _, b := range t.pol.GD("bindings", []any{}).Or([]any{}).L() {
			if !b.IsMap() {
				panic(fmt.Sprintf("AttributeError: %s n'a pas d'attribut 'get'", j.Repr(b.X)))
			}
			role := b.GD("role", "")
			var caps j.Set
			if s, isStr := role.X.(string); isStr {
				caps, _ = c.SARoleCaps(s)
			} else if role.IsList() || role.IsMap() { // role in ROLE_CAPS
				panic("TypeError: unhashable type")
			} else if perms, ok := rolePermsOf(c, role); ok {
				caps = m.SAFilterCaps(perms)
			}
			if len(caps) == 0 {
				continue
			}
			capa := ""
			if s, isStr := role.X.(string); isStr {
				capa = privesc.ImpersonationRoles[s]
			}
			if capa == "" {
				var hit []string
				for _, p := range caps.Sorted() {
					if j.Contains(privesc.ImpersonationPerms, p) {
						hit = append(hit, p)
					}
				}
				capa = "rôle comprenant " + strings.Join(hit, ", ")
			}
			cond := b.G("condition").Or(j.NewMap())
			if cond.Truthy() {
				if !cond.IsMap() {
					panic(fmt.Sprintf("AttributeError: '%s' object has no attribute 'get'", j.PyType(cond)))
				}
				if m.ConditionExpired(cond.G("expression"), c.Now) {
					continue // liaison expirée : plus aucun droit
				}
			}
			for _, mv := range b.GD("members", []any{}).Or([]any{}).L() {
				mb := mv.Str()
				if m.IsServiceAgent(mb) || mb == "serviceAccount:"+t.e {
					continue
				}
				if !privSet {
					priv, _ = c.SAPrivilege(t.e)
					privSet = true
				}
				x, _ := c.SAExploit(mb, caps, t.local)
				label, eff := x.Label, x.Eff == 1
				ptext := priv
				if x.Kind == "délégation" { // droits des comptes dont le compte cible obtient un jeton, pas les siens
					dp, ok := c.SADelegPrivilege(t.e)
					ptext, eff = dp.Text, ok
				}
				if cond.Truthy() {
					label, eff = m.ExplCond, false
				}
				shown := ptext
				if shown == "" {
					shown = "—"
				}
				// accès attendu pour la fonction d'un compte (pipeline qui utilise le compte d'exécution d'un service
				// qu'il déploie...) : retiré, que le compte cible soit privilégié ou non
				lvl, why := c.AccessVerdict(mb, t.e, role.Str())
				row := c.WithTargetFunction(c.WithFunction(m.R("principal", mv, "rôle", role, "capacité", capa,
					"exploitation", label, "SA cible", t.ev, "privilège du SA", shown, "rôles élevés", c.HighRolesOf(mb)),
					"principal", j.Py(mv.X), why), "SA cible", t.e)
				if lvl == m.ReliefHigh {
					nHigh++
					continue
				}
				if lvl == m.ReliefMedium && ptext != "" && eff {
					med = append(med, row)
					medSA = append(medSA, t.e)
				}
				if ptext != "" && eff && lvl == "" {
					evPriv = append(evPriv, row)
				} else {
					evOther = append(evOther, row)
				}
			}
		}
	}
	if sas.Truthy() && len(unread) == sas.Len() {
		k := "iam.sa_iam:" + unread[0]
		m.Raise(k, c.St(k), c.Res(k).GD("error", "").Str())
	}
	var notes []string
	if len(unread) > 0 {
		notes = []string{fmt.Sprintf("Politique IAM illisible pour %d SA", len(unread))}
	}
	if len(extUnread) > 0 {
		s := fmt.Sprintf("Politique IAM illisible pour %d compte(s) de service d'autres projets dotés de droits ici : %s",
			len(extUnread), strings.Join(headStrs(extUnread, 5), ", "))
		if len(extUnread) > 5 {
			s += fmt.Sprintf(" (+%d)", len(extUnread)-5)
		}
		notes = append(notes, s)
	}
	if c.St("crm.iam") == "ok" {
		absent := j.Set{}
		for _, b := range c.Bindings(true) {
			if c.IsForeignSA(b.Member) {
				if e := afterColon(b.Member); c.St("iam.ext_sa_iam:"+e) == "absent" {
					absent.Add(e)
				}
			}
		}
		if len(absent) > 0 {
			as := absent.Sorted()
			s := fmt.Sprintf("Politique IAM non collectée pour %d compte(s) de service d'autres projets dotés de droits "+
				"ici (collecte antérieure à gcpaudit 2.6 ou au-delà de la limite de collecte) : %s", len(as),
				strings.Join(headStrs(as, 5), ", "))
			if len(as) > 5 {
				s += fmt.Sprintf(" (+%d)", len(as)-5)
			}
			notes = append(notes, s)
		}
	}
	emails := make([]string, 0, len(targets))
	for _, t := range targets {
		emails = append(emails, t.e)
	}
	notes = append(notes, c.SAOutsideNotes(emails)...)
	notes = append(notes, m.ReliefNotes(nHigh, medSA)...)
	if len(targets) == 0 && !sas.Truthy() {
		return m.NA("Aucun compte de service", nil)
	}
	if len(evPriv) > 0 {
		return m.Fail(fmt.Sprintf("%d accès d'impersonation vers des SA privilégiés", len(evPriv)),
			append(append([]any{}, evPriv...), evOther...), notes).WithCounted(evPriv)
	}
	if other := len(evOther) - len(med); other > 0 {
		return m.Info(fmt.Sprintf("%d accès d'impersonation sans accès effectif à un SA privilégié", other), evOther, notes)
	}
	if len(med) > 0 {
		return m.Info(fmt.Sprintf("%d accès d'impersonation vers des SA privilégiés probablement attendu(s) pour la "+
			"fonction des comptes (à confirmer)", len(med)), evOther, notes)
	}
	return m.Pass("Aucun droit d'impersonation au niveau des SA", nil, notes)
}

// PE-003
func peVMSA(c *m.Ctx) *m.Verdict {
	var ev []any
	for _, i := range c.Instances(true) {
		for _, sa := range i.G("serviceAccounts").L() {
			full := false
			for _, s := range sa.G("scopes").L() {
				if strings.HasSuffix(s.Str(), "/cloud-platform") {
					full = true
					break
				}
			}
			if !full {
				continue
			}
			priv, ok := c.SAPrivilege(sa.GD("email", "").Str())
			if !ok || priv == "" {
				continue
			}
			var ips []string
			for _, n := range i.G("networkInterfaces").L() {
				for _, ac := range n.G("accessConfigs").L() {
					if ac.G("natIP").Truthy() {
						ips = append(ips, ac.GD("natIP", "").Str())
					}
				}
			}
			ip := strings.Join(ips, ", ")
			if ip == "" {
				ip = "—"
			}
			gke := "non"
			if m.IsGKENode(i) {
				gke = "oui"
			}
			ev = append(ev, c.WithFunction(m.R("instance", i.Req("name"), "zone", j.Last(i.G("zone").Str()),
				"compte de service", sa.G("email"), "privilège", priv, "IP publique", ip, "nœud GKE", gke),
				"compte de service", j.Py(sa.G("email").X), ""))
		}
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d VM avec SA privilégié + cloud-platform", len(ev)), ev, nil)
	}
	return m.Pass("Aucune VM avec SA privilégié et scope complet", nil, nil)
}

// PE-004
func peCloudbuild(c *m.Ctx) *m.Verdict {
	sa := c.Number() + "@cloudbuild.gserviceaccount.com"
	var ev []any
	bad := j.Set{}
	for _, b := range c.Bindings(true) {
		if b.Member != "serviceAccount:"+sa {
			continue
		}
		if isPrimitiveOrAdmin(b.Role) {
			bad.Add(b.Role)
		}
		ev = append(ev, m.R("rôle", b.Role, "portée", b.Scope))
	}
	if len(ev) == 0 {
		return m.NA("SA Cloud Build hérité absent de la politique IAM", nil)
	}
	dflt := c.BuildDefaultSA()
	var notes []string
	if c.St("cloudbuild.default_sa") == "ok" {
		if dflt == sa {
			notes = append(notes, "Compte par défaut des builds : quiconque détient cloudbuild.builds.create l'utilise "+
				"sans actAs (voir PE-005).")
		} else {
			notes = append(notes, fmt.Sprintf("Le compte hérité n'est pas le compte par défaut des builds (%s) : son "+
				"usage exige actAs.", dflt))
		}
	}
	if len(bad) > 0 {
		return m.Fail("SA Cloud Build avec "+strings.Join(bad.Sorted(), ", "), ev, notes)
	}
	if priv, ok := c.SAPrivilege(sa); ok && priv != "" {
		return m.Fail("SA Cloud Build privilégié : "+priv, ev, notes)
	}
	return m.Pass("SA Cloud Build sans rôle d'administration", ev, notes)
}

// PE-005
func peSAReach(c *m.Ctx) *m.Verdict {
	c.Get("crm.iam")
	ws, unread, wnotes := c.SAWorkloads()
	if len(ws) == 0 {
		if len(unread) > 0 {
			panic(c.MissingFrom(unread))
		}
		return m.NA("Aucune ressource exécutée avec un compte de service", nil)
	}
	fail, info, other := c.SAServiceRows()
	fail, counted, med, nHigh := m.Sift(fail, func(r *j.OMap) string {
		return c.AccessExpectation(cell(r, "principal"), cell(r, "compte de service"), "")
	})
	var kept []any
	for _, r := range info {
		if c.AccessExpectation(cell(r.(*j.OMap), "principal"), cell(r.(*j.OMap), "compte de service"), "") == "" {
			kept = append(kept, r)
		}
	}
	info = kept
	// fonction du principal et du compte visé, verdict de l'accès
	enrich := func(rows []any) []any {
		out := make([]any, len(rows))
		for i, r := range rows {
			e := r.(*j.OMap)
			_, why := c.AccessVerdict(cell(e, "principal"), cell(e, "compte de service"), "")
			out[i] = c.WithTargetFunction(c.WithFunction(e, "principal", cell(e, "principal"), why),
				"compte de service", cell(e, "compte de service"))
		}
		return out
	}
	counted, med, info = enrich(counted), enrich(med), enrich(info)
	fail = append(append([]any{}, counted...), med...) // chemins probablement attendus : après les chemins comptés
	var notes []string
	if len(unread) > 0 {
		notes = append(notes, fmt.Sprintf("Ressources non lues : %s (chemins correspondants non évalués).",
			strings.Join(unread, ", ")))
	}
	notes = append(notes, wnotes...)
	gke := false
	sas := j.Set{}
	for _, w := range ws {
		sas.Add(w.SA)
		for _, t := range w.Techs {
			if t == "gke-pods" || t == "gke-hostnet" {
				gke = true
			}
		}
	}
	if gke {
		notes = append(notes, "Droits Kubernetes (RBAC) non évalués : seuls les droits IAM sur les clusters GKE sont "+
			"pris en compte.")
	}
	if other > 0 {
		notes = append(notes, fmt.Sprintf("%d autre(s) chemin(s) vers des comptes de service non privilégiés, ou dont "+
			"le principal détient déjà les rôles (non détaillés).", other))
	}
	notes = append(notes, c.SAOutsideNotes(sas.Sorted())...)
	notes = append(notes, inheritedNote(c)...)
	notes = append(notes, m.ReliefNotes(nHigh, cells(med, "compte de service", false))...)
	if len(counted) > 0 {
		if len(info) > 0 {
			notes = append(notes, fmt.Sprintf("%d autre(s) chemin(s) sous condition (condition IAM, scopes limités ou "+
				"pods hostNetwork) : à vérifier.", len(info)))
		}
		principals, accounts := j.Set{}, j.Set{}
		for _, r := range counted {
			row := j.Of(r)
			principals.Add(row.G("principal").Str())
			accounts.Add(row.G("compte de service").Str())
		}
		return m.Fail(fmt.Sprintf("%d principal(aux) peuvent obtenir %d compte(s) de service privilégié(s) en "+
			"contrôlant les ressources qui les exécutent", len(principals), len(accounts)),
			append(append([]any{}, fail...), info...), notes).WithCounted(counted)
	}
	if len(med) > 0 {
		return m.Info(fmt.Sprintf("%d chemin(s) vers des comptes de service privilégiés probablement attendu(s) pour la "+
			"fonction des comptes (à confirmer)", len(med)), append(append([]any{}, med...), info...), notes)
	}
	if len(info) > 0 {
		return m.Info(fmt.Sprintf("%d chemin(s) vers des comptes de service privilégiés, uniquement sous condition (à "+
			"vérifier)", len(info)), info, notes)
	}
	return m.Pass(fmt.Sprintf("Aucun chemin indirect vers un compte de service privilégié (%d ressource(s) exécutée(s) "+
		"avec un compte de service)", len(ws)), nil, notes)
}

// PE-006
func peFunctionExcess(c *m.Ctx) *m.Verdict {
	c.Get("crm.iam")
	xs := c.Evaluated(false)
	if len(xs) == 0 {
		return m.NA("Aucun compte de service dont la fonction est identifiée (Terraform, CI/CD, exécution, outil)",
			append(c.CandidateNotes(), c.UnmatchedNotes()...))
	}
	var rows []m.ExcessRow
	nOK := 0
	emails := make([]string, 0, len(xs))
	for _, x := range xs {
		r, n := c.Excess(x)
		rows = append(rows, r...)
		nOK += n
		emails = append(emails, x.Email)
	}
	notes := m.EvaluatedNotes(xs)
	if nOK > 0 {
		notes = append(notes, fmt.Sprintf("%d droit(s) attendu(s) pour la fonction des comptes, non détaillés (voir "+
			"IAM-020).", nOK))
	}
	if hd := c.HomeData(xs); len(hd) > 0 {
		notes = append(notes, fmt.Sprintf("Lecture des objets Cloud Storage de leur propre projet par %d compte(s) de "+
			"pipeline, attendue au niveau du projet (sources des builds, journaux, artefacts, état Terraform : "+
			"fondation de référence de Google) ; à restreindre aux buckets du pipeline si ce projet contient aussi "+
			"des données métier : %s.", len(hd), limitedList(hd, 6)))
	}
	if ef := c.EntityFolders(xs); len(ef) > 0 {
		notes = append(notes, fmt.Sprintf("Droits sur un dossier de %d compte(s) Terraform d'entité, présumés porter "+
			"sur le dossier de leur entité : un droit sur le dossier d'une autre entité n'est pas jugé, à vérifier : "+
			"%s.", len(ef), limitedList(ef, 6)))
	}
	if out := c.Outside(xs); len(out) > 0 {
		n, names := 0, make([]string, 0, len(out))
		for _, o := range out {
			n += o.N
			names = append(names, o.Email)
		}
		notes = append(notes, fmt.Sprintf("%d droit(s) de %d compte(s) d'autres projets, accordés hors de ce projet "+
			"et de ses ancêtres, non évalués ici (ils relèvent de l'audit de leur projet) : %s.", n, len(out),
			limitedList(names, 6)))
	}
	notes = append(notes, c.CandidateNotes()...)
	notes = append(notes, c.UnmatchedNotes()...)
	notes = append(notes, c.SAOutsideNotes(emails)...)
	notes = append(notes, inheritedNote(c)...)
	var ev, fail []any
	nFail, accts := 0, j.Set{}
	for _, r := range rows {
		ev = append(ev, r.Row())
		if m.FailGaps.Has(r.Gap) {
			nFail++
			accts.Add(r.Compte)
			fail = append(fail, ev[len(ev)-1])
		}
	}
	if nFail > 0 {
		return m.Fail(fmt.Sprintf("%d droit(s) au-delà de la fonction de %d compte(s) de service", nFail, len(accts)),
			ev, notes).WithCounted(fail)
	}
	if len(rows) > 0 {
		return m.Info(fmt.Sprintf("%d droit(s) à vérifier (condition IAM, domaine, définition de rôle non lue)",
			len(rows)), ev, notes)
	}
	return m.Pass(fmt.Sprintf("%d compte(s) de service dont la fonction est identifiée, sans droit au-delà de leur "+
		"fonction", len(xs)), nil, notes)
}

// limitedList : ", ".join(l[:n]) + " (+k)" au-delà de n.
func limitedList(l []string, n int) string {
	s := strings.Join(headStrs(l, n), ", ")
	if len(l) > n {
		s += fmt.Sprintf(" (+%d)", len(l)-n)
	}
	return s
}

// PE-007
func peFunctionAccess(c *m.Ctx) *m.Verdict {
	c.Get("crm.iam")
	xs := c.Evaluated(true)
	if len(xs) == 0 {
		return m.NA("Aucun compte à privilèges légitimes identifié (Terraform, CI/CD, outil, compte d'urgence)",
			append(c.CandidateNotes(), c.UnmatchedNotes()...))
	}
	var rows []any
	nOK, admins := 0, 0
	var upol, ukeys []string
	for _, x := range xs {
		a := c.AccessPaths(x)
		rows = append(rows, a.Rows...)
		nOK += a.Expected
		admins += a.Admins
		if a.UnreadPolicy {
			upol = append(upol, x.Email)
		}
		if a.UnreadKeys {
			ukeys = append(ukeys, x.Email)
		}
	}
	notes := m.EvaluatedNotes(xs)
	if nOK > 0 {
		notes = append(notes, fmt.Sprintf("%d accès prévu(s) (déclencheurs sur branche désignée, identités fédérées, "+
			"comptes de pipeline, accès déclarés) : protection des branches et revue de code dans le dépôt non "+
			"visibles, à vérifier.", nOK))
	}
	if admins > 0 {
		notes = append(notes, fmt.Sprintf("%d accès d'administrateurs (Owner, administrateurs de l'IAM), qui peuvent "+
			"déjà s'accorder ces droits, non listés.", admins))
	}
	if len(upol) > 0 {
		notes = append(notes, fmt.Sprintf("Politique IAM non lue pour %d compte(s) : %s.", len(upol),
			limitedList(upol, 5)))
	}
	if len(ukeys) > 0 {
		notes = append(notes, fmt.Sprintf("Clés non lues pour %d compte(s) (comptes d'autres projets ou clés "+
			"illisibles) : %s.", len(ukeys), limitedList(ukeys, 5)))
	}
	notes = append(notes, inheritedNote(c)...)
	nFail, accts := 0, j.Set{}
	var fail []any
	for _, r := range rows {
		if m.AccFail.Has(cell(r.(*j.OMap), "écart")) {
			nFail++
			accts.Add(cell(r.(*j.OMap), "compte"))
			fail = append(fail, r)
		}
	}
	if nFail > 0 {
		return m.Fail(fmt.Sprintf("%d accès non prévu(s) à %d compte(s) à privilèges légitimes, hors de leur pipeline",
			nFail, len(accts)), rows, notes).WithCounted(fail)
	}
	if len(rows) > 0 {
		return m.Info(fmt.Sprintf("%d accès à vérifier (condition IAM, déclencheur Pub/Sub ou webhook)", len(rows)),
			rows, notes)
	}
	return m.Pass(fmt.Sprintf("%d compte(s) à privilèges légitimes obtenus uniquement par les accès prévus", len(xs)),
		nil, notes)
}

// IAM-020
func iamSAFunction(c *m.Ctx) *m.Verdict {
	c.Get("crm.iam")
	var priv, low []*m.Account
	run := 0
	for _, x := range c.ProfAccounts() {
		switch {
		case x.Conf == m.ConfLow:
			low = append(low, x)
		case m.Profiles[x.Profile].Privileged:
			priv = append(priv, x)
		case x.Profile == "runtime":
			run++
		}
	}
	var notes []string
	if run > 0 {
		notes = append(notes, fmt.Sprintf("%d compte(s) d'exécution (charges de travail) : droits évalués par PE-006, "+
			"sans retrait dans les autres contrôles.", run))
	}
	notes = append(notes, c.UnmatchedNotes()...)
	if len(priv) == 0 && len(low) == 0 {
		return m.NA("Aucun compte à privilèges légitimes identifié (Terraform, CI/CD, outil, compte d'urgence)", notes)
	}
	var rows []any
	for i, x := range append(append([]*m.Account{}, priv...), low...) {
		exp := "—"
		if i < len(priv) {
			if er := c.ExpectedRights(x); len(er) > 0 {
				exp = strings.Join(er, ", ")
			}
		}
		rows = append(rows, m.R("compte", x.Email, m.FunctionCol, m.FunctionLabel(x, false), "confiance", m.ConfText(x),
			"indices", strings.Join(x.Reasons, " ; "), "droits attendus", exp))
	}
	return m.Info(fmt.Sprintf("%d compte(s) à privilèges légitimes identifié(s), %d à qualifier", len(priv), len(low)),
		rows, notes)
}
