// Package data : Cloud Storage, Cloud SQL, BigQuery, KMS, Secret Manager (portage de gcpaudit/checks/data.py).
//
// per_resource est porté dans le socle (common.PerResource). Les accès aux données suivent la sémantique
// Python au plus près, erreurs comprises : là où Python lèverait AttributeError / TypeError / ValueError
// (valeur null ou de type inattendu), le portage panique aussi, et le moteur produit le même « bug » de
// couverture (voir les aides en fin de fichier).
package data

import (
	"fmt"
	"math/big"
	"strings"

	"gcpaudit/internal/checks/common"
	"gcpaudit/internal/j"
	"gcpaudit/internal/lifecycle"
	m "gcpaudit/internal/model"
)

func init() {
	m.Register("GCS-001", gcsPublic)
	m.Register("GCS-002", gcsUBLA)
	m.Register("GCS-003", gcsPAP)
	m.Register("GCS-004", gcsProtect)
	m.Register("SQL-001", sqlPublicIP)
	m.Register("SQL-002", sqlAny)
	m.Register("SQL-003", sqlSSL)
	m.Register("SQL-004", sqlBackup)
	m.Register("SQL-005", sqlMySQL)
	m.Register("SQL-006", sqlPG)
	m.Register("SQL-007", sqlMSSQL)
	m.Register("SQL-008", sqlEOL)
	m.Register("BQ-001", bqPublic)
	m.Register("BQ-002", bqCMEK)
	m.Register("KMS-001", kmsPublic)
	m.Register("KMS-002", kmsRotation)
	m.Register("KMS-003", kmsSoD)
	m.Register("SM-001", smPublic)
	m.Register("SM-002", smProjectAccess)
	m.Register("SM-003", smRotation)
}

// ===================================================================== CLOUD STORAGE

func bucketIAMKey(b j.V) string { return "storage.iam:" + b.Req("name").Py() }

// siteReadRoles : SITE_READ_ROLES : un site web statique n'attend qu'une lecture par allUsers (procédure Google
// « Host a static website »).
var siteReadRoles = []string{"roles/storage.objectViewer", "roles/storage.legacyObjectReader",
	"roles/storage.legacyBucketReader", "defaultObjectAcl READER"}

// siteNote : SITE_NOTE.
const siteNote = "Site web statique (procédure Google « Host a static website ») : la lecture publique est voulue. CIS 5.1 proscrit tout accès public, y compris celui-ci. Le rôle Storage Object Viewer permet aussi de lister tous les objets : vérifier que le bucket ne contient que des fichiers destinés à être publiés."

// siteExc : SITE_EXC (GCS-003).
const siteExc = "site web statique (exception attendue)"

// isSiteRole : e["rôle"] in SITE_READ_ROLES (égalité de chaînes, comme l'opérateur in sur un tuple Python ; None et
// les autres types ne correspondent jamais).
func isSiteRole(role j.V) bool {
	s, ok := role.X.(string)
	if !ok {
		return false
	}
	for _, r := range siteReadRoles {
		if s == r {
			return true
		}
	}
	return false
}

// GCS-001
func gcsPublic(c *m.Ctx) *m.Verdict {
	bk := c.Get("storage.buckets")
	if !bk.Truthy() {
		return m.NA("Aucun bucket", nil)
	}
	items := iter(bk)
	ok, notes := common.PerResource(c, items, bucketIAMKey, "Politique IAM")
	// PAP effectif : « enforced » sur le bucket, ou « inherited » sous la contrainte d'organisation appliquée
	orgPap, orgRead := c.Orgpol("storage.publicAccessPrevention")
	orgOn := orgRead && orgPap // org_pap is True
	var ev []any
	var real []j.V // e["bucket"] des lignes dont l'effectif n'est pas « bloqué par PAP »
	// pub : buckets dont une ligne réelle sort du cadre « site web lu par allUsers » ; site : les autres (_site_read)
	pub, site := j.Set{}, j.Set{}
	for _, p := range ok {
		b, pol := p.Item, p.Data
		pap := ogetd(get(b, "iamConfiguration"), "publicAccessPrevention", "inherited")
		blocked := isStr(pap, "enforced") || ((isStr(pap, "inherited") || isStr(pap, "unspecified")) && orgOn)
		for _, pb := range publicBindings(pol) {
			name := b.Req("name")
			suffix := ""
			if !isStr(pap, "enforced") && orgOn {
				suffix = " (contrainte d'organisation appliquée)"
			}
			eff := "PUBLIC"
			if blocked {
				eff = "bloqué par PAP"
			}
			ev = append(ev, m.R("bucket", name, "rôle", pb.role, "membre", pb.member,
				"public access prevention", strPlus(pap, suffix), "effectif", eff, "site web", website(b)))
			if !blocked {
				real = append(real, name)
				if website(b) == "oui" && pb.member == "allUsers" && isSiteRole(pb.role) {
					site.Add(hkey(name))
				} else {
					pub.Add(hkey(name))
				}
			}
		}
	}
	aclUnread := 0
	for _, b := range items {
		k := "storage.default_acl:" + b.Req("name").Py()
		if st := c.St(k); st != "ok" && st != "absent" {
			aclUnread++
		}
		for _, a := range iter(ogetd(c.Opt(k), "items", []any{}).Or([]any{})) {
			if e := get(a, "entity"); isStr(e, "allUsers") || isStr(e, "allAuthenticatedUsers") {
				pap := ogetd(get(b, "iamConfiguration"), "publicAccessPrevention", "")
				blocked := isStr(pap, "enforced") ||
					((isStr(pap, "inherited") || isStr(pap, "unspecified") || isStr(pap, "")) && orgOn)
				eff := "nouveaux objets publics"
				if blocked {
					eff = "bloqué par PAP"
				}
				role := "defaultObjectAcl " + get(a, "role").Py()
				ev = append(ev, m.R("bucket", b.Req("name"), "rôle", role,
					"membre", a.Req("entity"), "public access prevention", pap, "effectif", eff, "site web", website(b)))
				if !blocked {
					real = append(real, b.Req("name"))
					if website(b) == "oui" && isStr(e, "allUsers") && isSiteRole(j.Of(role)) {
						site.Add(hkey(b.Req("name")))
					} else {
						pub.Add(hkey(b.Req("name")))
					}
				}
			}
		}
	}
	if aclUnread > 0 {
		notes = append(notes, fmt.Sprintf("ACL par défaut des objets illisibles pour %d bucket(s).", aclUnread))
	}
	if !orgRead && len(real) > 0 { // org_pap is None and any(effectif != "bloqué par PAP")
		notes = append(notes, "Contrainte storage.publicAccessPrevention illisible : un PAP imposé par l'organisation "+
			"neutraliserait ces liaisons (à vérifier).")
	}
	notes = append(notes, "ACL individuelles d'objets non évaluées (buckets en accès fin) : voir GCS-002.")
	// site web statique lu par allUsers sans écriture : publication voulue, à confirmer (modèle KMS-001)
	sites := len(site.Minus(pub))
	siteObs := fmt.Sprintf("%d bucket(s) de site web statique lisible(s) publiquement : publication à confirmer", sites)
	if len(pub) > 0 {
		obs := fmt.Sprintf("%d bucket(s) public(s)", len(pub))
		if sites > 0 {
			obs += " ; " + siteObs
			notes = append(notes, siteNote)
		}
		return m.Fail(obs, ev, notes)
	}
	if sites > 0 {
		return m.Info(siteObs, ev, append(notes, siteNote))
	}
	return m.Pass(fmt.Sprintf("Aucun bucket public sur %d", bk.Len()), ev, notes)
}

// GCS-002
func gcsUBLA(c *m.Ctx) *m.Verdict {
	bk := c.Get("storage.buckets")
	if !bk.Truthy() {
		return m.NA("Aucun bucket", nil)
	}
	var ev []any
	for _, b := range iter(bk) {
		ubla := getd(get(b, "iamConfiguration").Or(j.NewMap()), "uniformBucketLevelAccess", j.NewMap())
		if !get(ubla, "enabled").Truthy() {
			ev = append(ev, m.R("bucket", b.Req("name"), "emplacement", get(b, "location")))
		}
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d/%d bucket(s) en ACL fines", len(ev), bk.Len()), ev, nil)
	}
	return m.Pass(fmt.Sprintf("Accès uniforme sur les %d bucket(s)", bk.Len()), nil, nil)
}

// GCS-003
func gcsPAP(c *m.Ctx) *m.Verdict {
	bk := c.Get("storage.buckets")
	if !bk.Truthy() {
		return m.NA("Aucun bucket", nil)
	}
	op, opOK := c.Orgpol("storage.publicAccessPrevention")
	var ev []any
	unprot, sites := 0, 0
	for _, b := range iter(bk) {
		name := b.Req("name")
		pap := ogetd(get(b, "iamConfiguration"), "publicAccessPrevention", "inherited")
		eff := "NON protégé"
		switch {
		case opOK && op:
			eff = "imposé (contrainte)"
		case isStr(oget(get(b, "iamConfiguration"), "publicAccessPrevention"), "enforced"):
			eff = "protégé (bucket)"
		case website(b) == "oui": // un site web statique ne peut pas avoir de PAP : exception attendue
			eff = siteExc
		}
		ev = append(ev, m.R("bucket", name, "publicAccessPrevention (bucket)", pap, "effectif", eff))
		switch eff {
		case "NON protégé":
			unprot++
		case siteExc:
			sites++
		}
	}
	n := bk.Len()
	if opOK && op {
		return m.Pass("Contrainte storage.publicAccessPrevention appliquée : PAP effectif sur tous les buckets", ev, nil)
	}
	if opOK {
		if unprot > 0 {
			return m.Fail(fmt.Sprintf("Contrainte d'organisation non appliquée ; %d/%d bucket(s) sans PAP", unprot, n), ev, nil)
		}
		if sites > 0 {
			return m.Info(fmt.Sprintf("Contrainte d'organisation non appliquée dans un projet qui héberge %d site(s) web "+
				"statique(s) : exception attendue (la prévention de l'accès public rendrait le site inaccessible)", sites),
				ev, nil)
		}
		return m.Fail(fmt.Sprintf("PAP configuré uniquement au niveau des %d bucket(s) (contrainte d'organisation non "+
			"appliquée) : les nouveaux buckets ne sont pas protégés", n), ev, nil)
	}
	notes := []string{"Contrainte d'organisation illisible : évaluation sur la seule configuration des buckets."}
	if unprot > 0 {
		return m.Fail(fmt.Sprintf("%d/%d bucket(s) sans PAP", unprot, n), ev, notes)
	}
	if sites > 0 {
		obs := fmt.Sprintf("%d site(s) web statique(s) sans PAP (exception attendue)", sites)
		if n > sites {
			obs += fmt.Sprintf(", PAP sur les %d autre(s) bucket(s)", n-sites)
		}
		return m.Info(obs, ev, notes)
	}
	return m.Pass(fmt.Sprintf("PAP au niveau des %d bucket(s)", n), ev, notes)
}

// GCS-004
func gcsProtect(c *m.Ctx) *m.Verdict {
	bk := c.Get("storage.buckets")
	if !bk.Truthy() {
		return m.NA("Aucun bucket", nil)
	}
	var ev []any
	for _, b := range iter(bk) {
		if oget(get(b, "versioning"), "enabled").Truthy() {
			continue
		}
		ret := "non"
		if oget(get(b, "retentionPolicy"), "retentionPeriod").Truthy() {
			ret = "oui"
		}
		ev = append(ev, m.R("bucket", b.Req("name"), "rétention", ret))
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d/%d bucket(s) sans versioning", len(ev), bk.Len()), ev, nil)
	}
	return m.Pass(fmt.Sprintf("Versioning actif sur les %d bucket(s)", bk.Len()), nil, nil)
}

// ===================================================================== CLOUD SQL

// sqlInstances : c.get("sql.instances") or [].
func sqlInstances(c *m.Ctx) []j.V { return iter(c.Get("sql.instances").Or([]any{})) }

// sqlRow : sql_row(i, **kw) (kw : paires clé, valeur dans l'ordre).
func sqlRow(i j.V, kw ...any) *j.OMap {
	r := m.R("instance", i.Req("name"), "moteur", getd(i, "databaseVersion", ""), "région", getd(i, "region", ""))
	for k := 0; k+1 < len(kw); k += 2 {
		r.Set(kw[k].(string), kw[k+1])
	}
	return r
}

// ipConf : i.get("settings", {}).get("ipConfiguration") or {}.
func ipConf(i j.V) j.V { return get(getd(i, "settings", j.NewMap()), "ipConfiguration").Or(j.NewMap()) }

// SQL-001
func sqlPublicIP(c *m.Ctx) *m.Verdict {
	ins := sqlInstances(c)
	if len(ins) == 0 {
		return m.NA("Aucune instance Cloud SQL", nil)
	}
	var ev []any
	for _, i := range ins {
		if !get(ipConf(i), "ipv4Enabled").Truthy() {
			continue
		}
		var ips []string
		for _, a := range iter(getd(i, "ipAddresses", []any{}).Or([]any{})) {
			if isStr(get(a, "type"), "PRIMARY") {
				ips = append(ips, joinItem(get(a, "ipAddress")))
			}
		}
		ev = append(ev, sqlRow(i, "IP publique", strings.Join(ips, ", ")))
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d/%d instance(s) avec IP publique", len(ev), len(ins)), ev, nil)
	}
	return m.Pass(fmt.Sprintf("Aucune IP publique sur les %d instance(s)", len(ins)), nil, nil)
}

// SQL-002
func sqlAny(c *m.Ctx) *m.Verdict {
	ins := sqlInstances(c)
	if len(ins) == 0 {
		return m.NA("Aucune instance Cloud SQL", nil)
	}
	var ev []any
	var hit, idle []j.V
	for _, i := range ins {
		ipc := ipConf(i)
		var wide []j.V
		for _, n := range iter(getd(ipc, "authorizedNetworks", []any{}).Or([]any{})) {
			v := getd(n, "value", "")
			pref := big.NewInt(32)
			if pyContains(v, "/") { // "/" in v
				pref = pyInt(strings.Split(pstr(v), "/")[1])
			}
			if isStr(v, "0.0.0.0/0") || isStr(v, "::/0") || pref.Cmp(big.NewInt(8)) < 0 {
				wide = append(wide, n)
			}
		}
		if len(wide) == 0 {
			continue
		}
		// réseaux autorisés sans effet : connecteurs Cloud SQL imposés (ils désactivent les réseaux autorisés) ou
		// pas d'IP publique (ils ne valent alors que pour l'IP privée, depuis des adresses non RFC 1918 du VPC)
		if connectorsOnly(i) || !get(ipc, "ipv4Enabled").Truthy() {
			idle = append(idle, i.Req("name"))
			continue
		}
		cert := "non"
		if isStr(sslModeOf(ipc), "TRUSTED_CLIENT_CERTIFICATE_REQUIRED") {
			cert = "exigé"
		}
		for _, n := range wide {
			ev = append(ev, sqlRow(i, "réseau", getd(n, "value", ""), "nom", getd(n, "name", ""), "IP publique", "oui",
				"certificat client", cert))
			hit = append(hit, i.Req("name"))
		}
	}
	var notes []string
	if len(idle) > 0 {
		notes = []string{fmt.Sprintf("%d instance(s) avec un réseau autorisé trop large mais sans effet (IP publique "+
			"désactivée ou connecteurs Cloud SQL imposés), à nettoyer : %s", len(idle), j.PyJoin(", ", idle))}
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d instance(s) ouverte(s) à Internet", distinct(hit)), ev, notes)
	}
	return m.Pass("Aucun réseau autorisé trop large", nil, notes)
}

// website : « oui » si le bucket est configuré en site web statique (page d'accueil ou page d'erreur), « non » sinon.
func website(b j.V) string {
	w := b.G("website")
	if w.IsMap() && (w.G("mainPageSuffix").Truthy() || w.G("notFoundPage").Truthy()) {
		return "oui"
	}
	return "non"
}

// sslModeOf : ssl_mode(ipc) : sslMode effectif : la valeur explicite, sinon requireSsl (hérité) qui impose aussi un
// certificat client.
func sslModeOf(ipc j.V) j.V {
	mode := get(ipc, "sslMode")
	if !mode.Truthy() {
		if get(ipc, "requireSsl").Truthy() {
			return j.Of("TRUSTED_CLIENT_CERTIFICATE_REQUIRED")
		}
		return j.Of("ALLOW_UNENCRYPTED_AND_ENCRYPTED")
	}
	return mode
}

// connectorsOnly : _connectors_only(i) : connectorEnforcement=REQUIRED, seuls les connecteurs Cloud SQL (Auth
// Proxy, connecteurs de langage, chiffrés en TLS et autorisés par IAM) sont acceptés ; les réseaux autorisés sont
// désactivés. (i.get("settings") or {}).get(...) : AttributeError si settings est une valeur vraie non dict.
func connectorsOnly(i j.V) bool {
	return isStr(oget(get(i, "settings"), "connectorEnforcement"), "REQUIRED")
}

// SQL-003
func sqlSSL(c *m.Ctx) *m.Verdict {
	ins := sqlInstances(c)
	if len(ins) == 0 {
		return m.NA("Aucune instance Cloud SQL", nil)
	}
	var ev []any
	var conn []j.V
	for _, i := range ins {
		ipc := ipConf(i)
		mode := sslModeOf(ipc)
		if isStr(mode, "ALLOW_UNENCRYPTED_AND_ENCRYPTED") && !get(ipc, "requireSsl").Truthy() {
			if connectorsOnly(i) { // connecteurs imposés : connexions chiffrées (TLS) quel que soit sslMode
				conn = append(conn, i.Req("name"))
				continue
			}
			ev = append(ev, sqlRow(i, "sslMode", mode))
		}
	}
	var notes []string
	if len(conn) > 0 {
		notes = []string{fmt.Sprintf("%d instance(s) en sslMode ALLOW_UNENCRYPTED_AND_ENCRYPTED mais avec connecteurs "+
			"Cloud SQL imposés (connexions chiffrées) : %s", len(conn), j.PyJoin(", ", conn))}
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d/%d instance(s) acceptant des connexions non chiffrées", len(ev), len(ins)), ev, notes)
	}
	return m.Pass(fmt.Sprintf("TLS imposé sur les %d instance(s)", len(ins)), nil, notes)
}

// SQL-004
func sqlBackup(c *m.Ctx) *m.Verdict {
	var ins []j.V
	for _, i := range sqlInstances(c) {
		// instanceType not in ("READ_REPLICA_INSTANCE", "ON_PREMISES_INSTANCE")
		if t := get(i, "instanceType"); !isStr(t, "READ_REPLICA_INSTANCE") && !isStr(t, "ON_PREMISES_INSTANCE") {
			ins = append(ins, i)
		}
	}
	if len(ins) == 0 {
		return m.NA("Aucune instance primaire Cloud SQL", nil)
	}
	var ev []any
	for _, i := range ins {
		bc := get(getd(i, "settings", j.NewMap()), "backupConfiguration").Or(j.NewMap())
		if !get(bc, "enabled").Truthy() {
			ev = append(ev, sqlRow(i, "sauvegarde", "désactivée"))
		}
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d/%d instance(s) sans sauvegarde automatique", len(ev), len(ins)), ev, nil)
	}
	return m.Pass(fmt.Sprintf("Sauvegardes automatiques actives sur les %d instance(s)", len(ins)), nil, nil)
}

// sqlFlag : (flag, valeur attendue (fonction), défaut Cloud SQL (nil = None), réf CIS, libellé attendu).
type sqlFlag struct {
	name     string
	ok       func(v j.V) bool
	def      any
	ref, exp string
}

// lowerIn : str(v).lower() in vals.
func lowerIn(v j.V, vals ...string) bool { return j.Contains(vals, j.PyLower(v.Py())) }

func on(v j.V) bool  { return lowerIn(v, "on", "true", "1") }
func off(v j.V) bool { return lowerIn(v, "off", "false", "0") }

// strIs : str(v) == s.
func strIs(s string) func(v j.V) bool { return func(v j.V) bool { return v.Py() == s } }

var flags = map[string][]sqlFlag{
	"MYSQL": {
		{"skip_show_database", on, "off", "CIS 6.1.2", "on"},
		{"local_infile", off, nil, "CIS 6.1.3", "off"},
	},
	"POSTGRES": {
		{"log_error_verbosity", func(v j.V) bool { return lowerIn(v, "default", "verbose") }, "default", "CIS 6.2.1", "default|verbose"},
		{"log_connections", on, "off", "CIS 6.2.2", "on"},
		{"log_disconnections", on, "off", "CIS 6.2.3", "on"},
		{"log_statement", func(v j.V) bool { return lowerIn(v, "ddl", "mod", "all") }, "none", "CIS 6.2.4", "ddl"},
		{"log_min_messages", func(v j.V) bool { return lowerIn(v, "warning", "error", "log", "fatal", "panic") }, "warning", "CIS 6.2.5", "≥ warning"},
		{"log_min_error_statement", func(v j.V) bool { return lowerIn(v, "error", "log", "fatal", "panic") }, "error", "CIS 6.2.6", "≥ error"},
		{"log_min_duration_statement", strIs("-1"), "-1", "CIS 6.2.7", "-1"},
		{"cloudsql.enable_pgaudit", on, "off", "CIS 6.2.8", "on"},
	},
	"SQLSERVER": {
		{"external scripts enabled", off, "off", "CIS 6.3.1", "off"},
		{"cross db ownership chaining", off, "off", "CIS 6.3.2", "off"},
		{"user connections", strIs("0"), "0", "CIS 6.3.3", "0"},
		{"user options", func(v j.V) bool { return v.Nil() || isStr(v, "") }, nil, "CIS 6.3.4", "non défini"},
		{"remote access", off, "on", "CIS 6.3.5", "off"},
		{"3625", on, "off", "CIS 6.3.6", "on"},
		{"contained database authentication", off, "off", "CIS 6.3.7", "off"},
	},
}

// flagCheck : _flag_check(c, engine).
func flagCheck(c *m.Ctx, engine string) *m.Verdict {
	var ins []j.V
	for _, i := range sqlInstances(c) {
		if strings.HasPrefix(pstr(getd(i, "databaseVersion", "")), engine) {
			ins = append(ins, i)
		}
	}
	if len(ins) == 0 {
		return m.NA("Aucune instance "+engine, nil)
	}
	var ev []any
	var hit []j.V
	for _, i := range ins {
		// {f.get("name"): f.get("value") for f in ...} : seules les clés chaînes peuvent égaler un nom de flag.
		set := map[string]j.V{}
		for _, f := range iter(getd(getd(i, "settings", j.NewMap()), "databaseFlags", []any{}).Or([]any{})) {
			k, v := get(f, "name"), get(f, "value")
			hkey(k) // TypeError si la clé n'est pas hachable
			if s, ok := k.X.(string); ok {
				set[s] = v
			}
		}
		ver := pstr(getd(i, "databaseVersion", ""))
		for _, fl := range flags[engine] {
			val, defined := set[fl.name]
			src := "défini"
			if !defined {
				def := j.Of(fl.def)
				if fl.name == "local_infile" { // défaut MySQL : ON en 5.x, OFF en 8.x
					def = j.Of("off")
					if strings.HasPrefix(ver, "MYSQL_5") { // re.match(r"MYSQL_5", ver)
						def = j.Of("on")
					}
				}
				val, src = def, "défaut"
			}
			if fl.name == "user options" && !defined {
				continue
			}
			if !fl.ok(val) {
				ev = append(ev, sqlRow(i, "paramètre", fl.name, "valeur", fmt.Sprintf("%s (%s)", val.Py(), src),
					"attendu", fl.exp, "réf", fl.ref))
				hit = append(hit, i.Req("name"))
			}
		}
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d paramètre(s) non conforme(s) sur %d/%d instance(s)", len(ev), distinct(hit), len(ins)), ev,
			[]string{"Les valeurs absentes sont évaluées sur la valeur par défaut Cloud SQL."})
	}
	return m.Pass(fmt.Sprintf("Paramètres conformes sur les %d instance(s) %s", len(ins), engine), nil, nil)
}

// SQL-005
func sqlMySQL(c *m.Ctx) *m.Verdict { return flagCheck(c, "MYSQL") }

// SQL-006
func sqlPG(c *m.Ctx) *m.Verdict { return flagCheck(c, "POSTGRES") }

// SQL-007
func sqlMSSQL(c *m.Ctx) *m.Verdict { return flagCheck(c, "SQLSERVER") }

// SQL-008
func sqlEOL(c *m.Ctx) *m.Verdict {
	ins := sqlInstances(c)
	if len(ins) == 0 {
		return m.NA("Aucune instance Cloud SQL", nil)
	}
	now := lifecycle.Today(c.Now)
	var ev []any
	var known [][2]string
	for _, i := range ins {
		// lifecycle.cloudsql_date(v) : v.startswith(...) (préfixes SQLSERVER_…_) lève AttributeError si v
		// n'est pas une chaîne, avant toute correspondance possible.
		v := pstr(getd(i, "databaseVersion", ""))
		d, ok := lifecycle.CloudSQLDate(v)
		if !ok {
			continue
		}
		known = append(known, [2]string{v, d})
		if d <= now {
			ev = append(ev, sqlRow(i, "support standard jusqu'au", d))
		}
	}
	notes := append([]string{"Fin du support standard Cloud SQL = début du support étendu payant (calendrier Cloud SQL " +
		"relevé le 2026-12-04)."}, lifecycle.SoonNote(c.Now, known)...)
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d/%d instance(s) sur une version hors support", len(ev), len(ins)), ev, notes)
	}
	vers := j.Set{}
	for _, i := range ins {
		vers.Add(pstr(getd(i, "databaseVersion", "")))
	}
	return m.Pass("Versions supportées : "+strings.Join(vers.Sorted(), ", "), nil, notes)
}

// ===================================================================== BIGQUERY

// dsID : d["datasetReference"]["datasetId"].
func dsID(d j.V) j.V { return d.Req("datasetReference").Req("datasetId") }

func datasetKey(d j.V) string { return "bigquery.dataset:" + dsID(d).Py() }

// BQ-001
func bqPublic(c *m.Ctx) *m.Verdict {
	ds := c.Get("bigquery.datasets")
	if !ds.Truthy() {
		return m.NA("Aucun dataset", nil)
	}
	ok, notes := common.PerResource(c, iter(ds), datasetKey, "Dataset")
	var ev []any
	var hit []j.V
	for _, p := range ok {
		for _, a := range iter(getd(p.Data, "access", []any{}).Or([]any{})) {
			who := get(a, "specialGroup")
			if !who.Truthy() {
				who = get(a, "iamMember").Or("")
			}
			if isStr(who, "allAuthenticatedUsers") || isStr(who, "allUsers") {
				ev = append(ev, m.R("dataset", dsID(p.Item), "rôle", getd(a, "role", ""), "membre", who))
				hit = append(hit, dsID(p.Item))
			}
		}
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d dataset(s) public(s)", distinct(hit)), ev, notes)
	}
	return m.Pass(fmt.Sprintf("Aucun dataset public sur %d", ds.Len()), nil, notes)
}

// BQ-002
func bqCMEK(c *m.Ctx) *m.Verdict {
	ds := c.Get("bigquery.datasets")
	if !ds.Truthy() {
		return m.NA("Aucun dataset", nil)
	}
	ok, notes := common.PerResource(c, iter(ds), datasetKey, "Dataset")
	var without []any
	for _, p := range ok {
		if !oget(get(p.Data, "defaultEncryptionConfiguration"), "kmsKeyName").Truthy() {
			without = append(without, m.R("dataset sans CMEK", dsID(p.Item)))
		}
	}
	return m.Info(fmt.Sprintf("%d/%d dataset(s) avec CMEK par défaut", len(ok)-len(without), len(ok)), without,
		append(notes, "Chiffrement table par table non évalué."))
}

// ===================================================================== KMS

// kmsKeys : kms_keys(c) -> (trousseaux, clés, notes).
func kmsKeys(c *m.Ctx) ([]j.V, []j.V, []string) {
	rings := iter(c.Get("kms.keyrings"))
	var keys []j.V
	var bad []string
	for _, kr := range rings {
		r := c.Res("kms.keys:" + kr.Req("name").Py())
		if isStr(r.G("status"), "ok") {
			keys = append(keys, iter(r.G("data").Or([]any{}))...)
		} else {
			bad = append(bad, kr.Req("name").Py())
		}
	}
	if len(rings) > 0 && len(bad) == len(rings) {
		k := "kms.keys:" + bad[0]
		m.Raise(k, c.St(k), "")
	}
	var notes []string
	if len(bad) > 0 {
		notes = append(notes, fmt.Sprintf("Clés illisibles pour %d trousseau(x)", len(bad)))
	}
	if fl := c.Res("kms.keyrings").G("failed_locations"); fl.Truthy() {
		notes = append(notes, fmt.Sprintf("%d région(s) KMS non lues", pyLen(fl)))
	}
	return rings, keys, notes
}

// KMS-001
func kmsPublic(c *m.Ctx) *m.Verdict {
	rings, keys, notes := kmsKeys(c)
	if len(rings) == 0 {
		return m.NA("Aucun trousseau KMS", nil)
	}
	type namedPol struct {
		name j.V
		key  string
	}
	var pols []namedPol
	for _, kr := range rings {
		pols = append(pols, namedPol{kr.Req("name"), "kms.ring_iam:" + kr.Req("name").Py()})
	}
	for _, k := range keys {
		pols = append(pols, namedPol{k.Req("name"), "kms.key_iam:" + k.Req("name").Py()})
	}
	var ev []any
	var unread []string
	viewerOnly := true // all(e["rôle"] == "roles/cloudkms.publicKeyViewer" for e in ev)
	for _, p := range pols {
		if c.St(p.key) != "ok" {
			unread = append(unread, p.key)
			continue
		}
		for _, pb := range publicBindings(c.Opt(p.key)) {
			ev = append(ev, m.R("ressource", p.name, "rôle", pb.role, "membre", pb.member))
			if !isStr(pb.role, "roles/cloudkms.publicKeyViewer") {
				viewerOnly = false
			}
		}
	}
	if len(unread) > 0 {
		notes = append(notes[:len(notes):len(notes)],
			fmt.Sprintf("Politique IAM illisible pour %d/%d trousseau(x) ou clé(s).", len(unread), len(pols)))
	}
	if len(ev) > 0 && viewerOnly {
		// lecture de la seule clé publique d'une clé asymétrique (vérification de signature) : publication
		// souvent voulue, sans accès aux opérations de chiffrement ni de signature
		return m.Info(fmt.Sprintf("%d liaison(s) publique(s) limitée(s) à la lecture de clés publiques "+
			"(publicKeyViewer) : publication à confirmer", len(ev)), ev,
			append(notes[:len(notes):len(notes)], "CIS 1.9 proscrit toute liaison publique, y compris celle-ci."))
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d liaison(s) publique(s)", len(ev)), ev, notes)
	}
	if len(pols) > 0 && len(unread) == len(pols) {
		panic(c.MissingFrom(unread))
	}
	return m.Pass(fmt.Sprintf("Aucun accès public (%d trousseau(x), %d clé(s))", len(rings), len(keys)), nil, notes)
}

// keyShort : "/".join(name.split("/")[-3::2]).
func keyShort(name string) string {
	p := strings.Split(name, "/")
	var out []string
	for i := max(len(p)-3, 0); i < len(p); i += 2 {
		out = append(out, p[i])
	}
	return strings.Join(out, "/")
}

// KMS-002
func kmsRotation(c *m.Ctx) *m.Verdict {
	_, keys, notes := kmsKeys(c)
	var sym []j.V
	for _, k := range keys {
		if isStr(get(k, "purpose"), "ENCRYPT_DECRYPT") && isStr(oget(get(k, "primary"), "state"), "ENABLED") {
			sym = append(sym, k)
		}
	}
	if len(sym) == 0 {
		return m.NA("Aucune clé symétrique active", nil)
	}
	limit := big.NewInt(90 * 86400)
	var ev []any
	for _, k := range sym {
		rp := get(k, "rotationPeriod")
		var secs *big.Int // None
		if rp.Truthy() {
			s, _, _ := strings.Cut(strings.TrimRight(pstr(rp), "s"), ".")
			secs = pyInt(s)
		}
		if secs == nil || secs.Cmp(limit) > 0 {
			rot := "aucune"
			if secs != nil && secs.Sign() != 0 { // secs > 90 j ici : division entière = //
				rot = new(big.Int).Div(secs, big.NewInt(86400)).String() + " j"
			}
			ev = append(ev, m.R("clé", keyShort(pstr(k.Req("name"))), "rotation", rot,
				"protection", ogetd(get(k, "versionTemplate"), "protectionLevel", "")))
		}
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d/%d clé(s) sans rotation ≤ 90 j", len(ev), len(sym)), ev, notes)
	}
	return m.Pass(fmt.Sprintf("Rotation ≤ 90 j sur les %d clé(s) symétrique(s)", len(sym)), nil, notes)
}

// KMS-003
func kmsSoD(c *m.Ctx) *m.Verdict {
	by := map[string]j.Set{}
	var order []string // ordre d'insertion du defaultdict
	for _, b := range c.Bindings(true) {
		if _, ok := by[b.Member]; !ok {
			by[b.Member] = j.Set{}
			order = append(order, b.Member)
		}
		by[b.Member].Add(b.Role)
	}
	use := j.SetOf("roles/cloudkms.cryptoKeyEncrypterDecrypter", "roles/cloudkms.cryptoKeyEncrypter",
		"roles/cloudkms.cryptoKeyDecrypter")
	shown := use.Union(j.SetOf("roles/cloudkms.admin"))
	var ev []any
	for _, mem := range order {
		r := by[mem]
		if r["roles/cloudkms.admin"] && len(r.Inter(use)) > 0 && !m.IsServiceAgent(mem) {
			ev = append(ev, m.R("membre", mem, "rôles", strings.Join(r.Inter(shown).Sorted(), ", ")))
		}
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d principal(aux) cumulant administration et usage", len(ev)), ev, nil)
	}
	return m.Pass("Aucun cumul cloudkms.admin / cryptoKey* au niveau projet", nil, nil)
}

// ===================================================================== SECRET MANAGER

// SM-001
func smPublic(c *m.Ctx) *m.Verdict {
	s := c.Get("secretmanager.secrets")
	if !s.Truthy() {
		return m.NA("Aucun secret", nil)
	}
	ok, notes := common.PerResource(c, iter(s), func(x j.V) string { return "secretmanager.iam:" + x.Req("name").Py() },
		"Politique IAM")
	var ev []any
	for _, p := range ok {
		for _, pb := range publicBindings(p.Data) {
			ev = append(ev, m.R("secret", pyLast(p.Item.Req("name")), "rôle", pb.role, "membre", pb.member))
		}
	}
	if len(ev) > 0 {
		return m.Fail(fmt.Sprintf("%d liaison(s) publique(s)", len(ev)), ev, notes)
	}
	return m.Pass(fmt.Sprintf("Aucun accès public sur %d secret(s)", s.Len()), nil, notes)
}

// SM-002
func smProjectAccess(c *m.Ctx) *m.Verdict {
	roles := j.SetOf("roles/secretmanager.secretAccessor", "roles/secretmanager.admin")
	var ev []any
	hard := 0 // liaisons sans condition IAM
	for _, b := range c.Bindings(true) {
		if roles[b.Role] && !m.IsServiceAgent(b.Member) {
			ev = append(ev, m.R("membre", b.Member, "rôle", b.Role, "portée", b.Scope, "condition", b.Condition))
			if b.Condition == "" {
				hard++
			}
		}
	}
	if hard > 0 {
		return m.Fail(fmt.Sprintf("%d principal(aux) lisant tous les secrets", hard), ev, nil)
	}
	if len(ev) > 0 {
		return m.Info(fmt.Sprintf("%d accès aux secrets au niveau projet, tous sous condition IAM (à vérifier : la "+
			"condition peut restreindre les secrets lisibles)", len(ev)), ev, nil)
	}
	return m.Pass("Aucun accès global aux secrets au niveau projet", nil, nil)
}

// SM-003
func smRotation(c *m.Ctx) *m.Verdict {
	s := c.Get("secretmanager.secrets")
	if !s.Truthy() {
		return m.NA("Aucun secret", nil)
	}
	items := iter(s)
	var without []string
	for _, x := range items {
		if !oget(get(x, "rotation"), "rotationPeriod").Truthy() {
			without = append(without, pyLast(x.Req("name")))
		}
	}
	var ev []any
	for _, n := range without {
		var created any = "" // next((x.get('createTime', '')[:10] for x in s if last(x['name']) == n), "")
		for _, x := range items {
			if pyLast(x.Req("name")) == n {
				created = head10(getd(x, "createTime", ""))
				break
			}
		}
		ev = append(ev, m.R("secret sans rotation", n, "créé", created))
	}
	return m.Info(fmt.Sprintf("%d/%d secret(s) avec rotation planifiée", s.Len()-len(without), s.Len()), ev, nil)
}

// ===================================================================== aides (sémantique Python)

type pubBinding struct {
	role   j.V // b.get("role", "") tel quel (None conservé)
	member string
}

// publicBindings : public_bindings(policy) du modèle Python. Version locale de m.PublicBindings, qui
// conserve le rôle tel quel (null -> None, pas "") et lève les mêmes erreurs sur un objet mal formé.
func publicBindings(policy j.V) []pubBinding {
	var out []pubBinding
	for _, b := range iter(ogetd(policy, "bindings", []any{}).Or([]any{})) {
		for _, mem := range iter(getd(b, "members", []any{}).Or([]any{})) {
			if s, ok := mem.X.(string); ok && m.IsPublic(s) {
				out = append(out, pubBinding{getd(b, "role", ""), s})
			}
		}
	}
	return out
}

func pyType(v j.V) string {
	switch x := v.X.(type) {
	case nil:
		return "NoneType"
	case string:
		return "str"
	case bool:
		return "bool"
	case []any:
		return "list"
	case *j.OMap:
		if x == nil {
			return "NoneType"
		}
		return "dict"
	}
	if v.IsNum() {
		if strings.ContainsAny(v.Py(), ".en") {
			return "float"
		}
		return "int"
	}
	return fmt.Sprintf("%T", v.X)
}

// needDict : AttributeError si x n'est pas un dict (None compris), comme x.get(...) en Python.
func needDict(x j.V) {
	if !x.IsMap() {
		panic(fmt.Sprintf("AttributeError: '%s' object has no attribute 'get'", pyType(x)))
	}
}

// get : x.get(k).
func get(x j.V, k string) j.V {
	needDict(x)
	return x.G(k)
}

// getd : x.get(k, défaut).
func getd(x j.V, k string, def any) j.V {
	needDict(x)
	return x.GD(k, def)
}

// oget : (x or {}).get(k).
func oget(x j.V, k string) j.V { return get(x.Or(j.NewMap()), k) }

// ogetd : (x or {}).get(k, défaut).
func ogetd(x j.V, k string, def any) j.V { return getd(x.Or(j.NewMap()), k, def) }

// isStr : x == s (une valeur non chaîne n'est jamais égale à une chaîne).
func isStr(x j.V, s string) bool {
	v, ok := x.X.(string)
	return ok && v == s
}

// pstr : la chaîne, pour un appel de méthode de str (startswith, split, rstrip…) ; AttributeError sinon.
func pstr(x j.V) string {
	s, ok := x.X.(string)
	if !ok {
		panic(fmt.Sprintf("AttributeError: '%s' object is not a str", pyType(x)))
	}
	return s
}

// strPlus : x + s (concaténation de chaînes) : TypeError si x n'est pas une chaîne.
func strPlus(x j.V, s string) string {
	v, ok := x.X.(string)
	if !ok {
		panic(fmt.Sprintf("TypeError: unsupported operand type(s) for +: '%s' and 'str'", pyType(x)))
	}
	return v + s
}

// joinItem : élément de ", ".join(...) : TypeError s'il n'est pas une chaîne.
func joinItem(x j.V) string {
	s, ok := x.X.(string)
	if !ok {
		panic(fmt.Sprintf("TypeError: sequence item: expected str instance, %s found", pyType(x)))
	}
	return s
}

// pyContains : sub in x (chaîne : sous-chaîne ; liste : élément ; dict : clé) ; TypeError sinon.
func pyContains(x j.V, sub string) bool {
	if !x.IsStr() && !x.IsList() && !x.IsMap() {
		panic(fmt.Sprintf("TypeError: argument of type '%s' is not iterable", pyType(x)))
	}
	return x.In(sub)
}

// iter : « for e in x » : liste -> éléments, dict -> clés, chaîne -> caractères ; TypeError sinon.
func iter(x j.V) []j.V {
	switch v := x.X.(type) {
	case string:
		var out []j.V
		for _, r := range v {
			out = append(out, j.Of(string(r)))
		}
		return out
	case *j.OMap:
		if v != nil {
			var out []j.V
			for _, k := range v.Keys() {
				out = append(out, j.Of(k))
			}
			return out
		}
	}
	if x.IsList() {
		return x.L()
	}
	panic(fmt.Sprintf("TypeError: '%s' object is not iterable", pyType(x)))
}

// pyLen : len(x) ; TypeError si x n'a pas de longueur.
func pyLen(x j.V) int {
	if !x.IsStr() && !x.IsList() && !x.IsMap() {
		panic(fmt.Sprintf("TypeError: object of type '%s' has no len()", pyType(x)))
	}
	return x.Len()
}

// hkey : clé d'ensemble à l'égalité Python (1 == 1.0 == True) ; TypeError si la valeur n'est pas hachable.
func hkey(x j.V) string {
	switch v := x.X.(type) {
	case string:
		return "s" + v
	case bool:
		if v {
			return "n" + j.PyFloat(1)
		}
		return "n" + j.PyFloat(0)
	}
	switch {
	case x.Nil():
		return "N"
	case x.IsNum():
		return "n" + j.PyFloat(x.Float())
	case x.IsList() || x.IsMap():
		panic(fmt.Sprintf("TypeError: unhashable type: '%s'", pyType(x)))
	}
	return "?" + j.Repr(x.X)
}

// distinct : len({...}) sur des valeurs JSON.
func distinct(xs []j.V) int {
	s := j.Set{}
	for _, x := range xs {
		s.Add(hkey(x))
	}
	return len(s)
}

// pyLast : last(url) du modèle Python : (url or "").rstrip("/").rsplit("/", 1)[-1].
func pyLast(x j.V) string {
	if !x.Truthy() {
		return ""
	}
	return j.Last(pstr(x))
}

// head10 : x[:10] (chaîne : 10 caractères ; liste : 10 éléments) ; TypeError sinon.
func head10(x j.V) any {
	switch v := x.X.(type) {
	case string:
		return j.Head(v, 10)
	case []any:
		return v[:min(len(v), 10)]
	}
	panic(fmt.Sprintf("TypeError: '%s' object is not subscriptable", pyType(x)))
}

// pyInt : int(s) de Python en base 10 (j.PyInt).
func pyInt(s string) *big.Int { return j.PyInt(s) }
