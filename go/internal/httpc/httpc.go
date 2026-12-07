// Package httpc : client REST lecture seule avec relances, pagination et classement des erreurs
// (portage de gcpaudit/http.py). Chaque appel renvoie un résultat ordonné identique au Python :
// {"status": "ok", "data": ...} ou {"status": <denied|disabled|notfound|error>, "http", "error", "reason"}
// (+ "quota_project" si la réponse en erreur a été obtenue avec le projet de quota).
package httpc

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"gcpaudit/internal/j"
)

var retryCodes = map[int]bool{429: true, 500: true, 502: true, 503: true, 504: true}

// randFloat : aléa des attentes entre relances (remplacé dans les tests).
var randFloat = rand.Float64

// MaxRetryAfter : un Retry-After plus long n'est pas honoré tel quel (MAX_RETRY_AFTER Python).
const MaxRetryAfter = 60 * time.Second

// maxRefresh : rafraîchissements du jeton après un 401 au sein d'un même essai (AuthorizedSession de
// google-auth : DEFAULT_MAX_REFRESH_ATTEMPTS = 2).
const maxRefresh = 2

// Indications des erreurs réseau définitives (FATAL_NET Python, même texte).
const (
	HintProxyAuth = "le proxy exige une authentification (NTLM / Kerberos non pris en charge) : passer par un proxy " +
		"sans authentification ou --proxy http://utilisateur:motdepasse@hôte:port"
	HintProxyAuthBasic = "le proxy exige une authentification : --proxy http://utilisateur:motdepasse@hôte:port"
	HintTLS            = "certificat TLS non reconnu (proxy d'inspection ?) : AC de l'entreprise via REQUESTS_CA_BUNDLE, " +
		"ou --insecure en dernier recours"
	HintDNS = "nom DNS non résolu : proxy obligatoire ? (--proxy hôte:port)"
)

// fatalNet : équivalents Go des motifs FATAL_NET (messages de requests/urllib3), dans l'ordre. Chaque motif
// contient une espace : il ne peut pas venir de l'URL citée dans le message (le motif Python « 407 » seul
// prendrait pour un refus du proxy toute erreur sur une URL contenant « 407 »).
var fatalNet = []struct{ pat, hint string }{
	{"407 Proxy Authentication Required", HintProxyAuth},  // CONNECT refusé, décrit par netx (code conservé)
	{"Proxy Authentication Required", HintProxyAuthBasic}, // CONNECT refusé, message brut de net/http
	{"x509: ", HintTLS},                            // vérification du certificat (crypto/x509)
	{"tls: failed to verify certificate", HintTLS}, // idem, enveloppe crypto/tls
	{"no such host", HintDNS},                      // *net.DNSError IsNotFound
	{"getaddrinfow: ", HintDNS},                    // résolveur Windows, erreur citée en texte (jeton)
}

// AuthPermanent : échec définitif d'obtention du jeton (AUTH_PERMANENT Python : session fédérée expirée,
// refresh token révoqué...) : on arrête d'appeler.
var AuthPermanent = []string{"invalid_grant", "invalid_rapt", "reauth", "Reauthentication", "expired", "revoked",
	"unauthorized_client", "invalid_client"}

// QuotaHeader : en-tête du projet de quota (QUOTA_HEADER Python).
const QuotaHeader = "x-goog-user-project"

// SharedConsumers : numéros des projets des clients OAuth de Google (gcloud, ADC) : consommateur imposé par une
// API « client » (Recommender, Security Command Center...) appelée avec des identifiants utilisateur ou fédérés sans
// projet de quota. Leur quota est partagé par tous les utilisateurs de gcloud : un 429 qui les nomme est levé par le
// projet de quota (SHARED_CONSUMERS Python).
var SharedConsumers = []string{"32555940559", "764086051850"}

// RateReasons : motifs d'un 403 de limite de débit (Compute, BigQuery : format d'erreur historique), relancé comme
// un 429 (RATE_REASONS Python).
var RateReasons = []string{"rateLimitExceeded", "userRateLimitExceeded", "RATE_LIMIT_EXCEEDED"}

// tokenExpired : jeton refusé comme expiré (401 ACCESS_TOKEN_EXPIRED) que rien n'a pu rafraîchir.
const tokenExpired = "jeton expiré (ACCESS_TOKEN_EXPIRED)"

func eqs(v j.V, s string) bool { x, ok := v.X.(string); return ok && x == s }

// httpIs : r.get("http") == code (nombre JSON ou entier Go ; ni chaîne ni booléen, comme en Python).
func httpIs(v j.V, code float64) bool { h := v.G("http"); return h.IsNum() && h.Float() == code }

// sharedConsumer : le message (en minuscules) nomme le projet d'un client OAuth de Google (_shared_consumer
// Python).
func sharedConsumer(low string) bool {
	for _, c := range SharedConsumers {
		if strings.Contains(low, "projects/"+c) || strings.Contains(low, "project "+c) ||
			strings.Contains(low, "project_number:"+c) {
			return true
		}
	}
	return false
}

// NeedsQuota : refus dû à l'absence de projet de quota (« requires a quota project », « billing/quota_project »,
// consommateur = client OAuth de Google, quota épuisé de ce client) : l'API veut l'en-tête x-goog-user-project
// (needs_quota Python).
func NeedsQuota(r *j.OMap) bool {
	v := j.Of(r)
	if !httpIs(v, 403) && !httpIs(v, 429) {
		return false
	}
	low := j.PyLower(v.G("error").Or("").Py())
	if httpIs(v, 403) && (strings.Contains(low, "quota project") || strings.Contains(low, "quota_project")) {
		return true
	}
	return sharedConsumer(low)
}

// QuotaRefused : refus côté projet de quota : API non activée dans ce projet, ou serviceusage.services.use
// manquant (quota_refused Python).
func QuotaRefused(r *j.OMap) bool {
	v := j.Of(r)
	return httpIs(v, 403) && (eqs(v.G("status"), "disabled") || eqs(v.G("reason"), "USER_PROJECT_DENIED") ||
		strings.Contains(v.G("error").Or("").Py(), "serviceusage.services.use"))
}

// API : ce dont la collecte a besoin (permet un faux client dans les tests).
type API interface {
	Get(url string, params *j.OMap) *j.OMap
	Post(url string, body any, params *j.OMap) *j.OMap
	Paged(url, field string, params *j.OMap, maxPages int, tokenParam, tokenField string) *j.OMap
	Aggregated(url, kind string, maxPages int) *j.OMap
	Stats() map[string]int
}

// TokenSource : jeton d'accès courant ; Invalidate force un rafraîchissement (après un 401).
type TokenSource interface {
	Token() (string, error)
	Invalidate() bool // false si le jeton ne peut pas être rafraîchi
}

type Client struct {
	HTTP         *http.Client
	Tokens       TokenSource
	UserAgent    string
	QuotaProject string
	Delay        time.Duration
	Jitter       time.Duration
	Retries      int
	Log          func(string)

	mu         sync.Mutex
	stats      map[string]int
	sleep      func(time.Duration)
	authFailed string          // échec définitif d'obtention du jeton : plus aucun appel réseau
	quotaAPIs  map[string]bool // hôtes des API qui exigent le projet de quota (appris sur leur refus)

	tmu  sync.Mutex // espacement des requêtes (sommeil sous ce verrou : statistiques toujours lisibles)
	last time.Time
}

// AuthFailed : message si l'obtention du jeton a échoué de façon définitive (session expirée...), "" sinon.
func (c *Client) AuthFailed() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.authFailed
}

// ResetAuth : nouvelle source de jetons après reconnexion.
func (c *Client) ResetAuth(ts TokenSource) {
	c.mu.Lock()
	c.authFailed = ""
	c.Tokens = ts
	c.mu.Unlock()
}

func New(hc *http.Client, ts TokenSource) *Client {
	return &Client{HTTP: hc, Tokens: ts, Retries: 4, UserAgent: "gcpaudit", stats: map[string]int{}, sleep: time.Sleep}
}

func (c *Client) Stats() map[string]int {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make(map[string]int, len(c.stats))
	for k, v := range c.stats {
		out[k] = v
	}
	return out
}

func (c *Client) count(k string) {
	c.mu.Lock()
	if c.stats == nil {
		c.stats = map[string]int{}
	}
	c.stats[k]++
	c.mu.Unlock()
}

func (c *Client) tokens() TokenSource {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.Tokens
}

func (c *Client) pause(d time.Duration) {
	if c.sleep != nil {
		c.sleep(d)
	} else {
		time.Sleep(d)
	}
}

// throttle : délai (+ aléa) entre deux requêtes, toutes goroutines confondues ; aucune attente avant la
// première (Python : _last = 0, horloge monotone).
func (c *Client) throttle() {
	if c.Delay <= 0 && c.Jitter <= 0 {
		return
	}
	c.tmu.Lock()
	defer c.tmu.Unlock()
	if !c.last.IsZero() {
		wait := max(c.Delay, 0)
		if c.Jitter > 0 {
			wait += time.Duration(rand.Int63n(int64(c.Jitter)))
		}
		if wait -= time.Since(c.last); wait > 0 {
			c.pause(wait)
		}
	}
	c.last = time.Now()
}

// Classify : statut d'une réponse en erreur (_classify Python).
func Classify(code int, msg, reason string) string {
	low := strings.ToLower(msg)
	if code == 403 && (reason == "SERVICE_DISABLED" || reason == "accessNotConfigured" ||
		strings.Contains(low, "has not been used in project") || strings.Contains(low, "it is disabled") ||
		strings.Contains(low, "api has not been used")) {
		return "disabled"
	}
	switch code {
	case 401, 403:
		return "denied"
	case 404:
		return "notfound"
	}
	return "error"
}

func encodeParams(p *j.OMap) string {
	if p.Len() == 0 {
		return ""
	}
	q := url.Values{}
	for _, kv := range p.Items() {
		if kv.V.Nil() {
			continue // requests (Python) omet les paramètres de valeur None
		}
		switch x := kv.V.X.(type) {
		case []string:
			for _, s := range x {
				q.Add(kv.K, s)
			}
		case []any:
			for _, s := range x {
				q.Add(kv.K, j.Py(s))
			}
		case bool: // requests : str(True) == "True"
			q.Add(kv.K, kv.V.Py())
		default:
			q.Add(kv.K, kv.V.Py())
		}
	}
	return q.Encode()
}

func errRes(msg string) *j.OMap {
	return j.M("status", "error", "error", j.Head(msg, 400))
}

func authRes(msg string) *j.OMap {
	return errRes("jeton indisponible (session expirée ?) : " + msg)
}

// fatalHint : indication pour une erreur réseau définitive, relancer ne servant à rien ; "" si l'erreur peut
// être transitoire. Types d'erreur d'abord, puis motifs du message (les erreurs de jeton arrivent en texte).
func fatalHint(err error, msg string) string {
	// toute erreur de résolution, comme NameResolutionError côté Python : hôte inconnu, mais aussi serveur DNS
	// sans réponse (Windows 11002 WSATRY_AGAIN, EAI_AGAIN), fréquent sur un poste qui doit passer par un proxy
	var dns *net.DNSError
	if errors.As(err, &dns) {
		return HintDNS
	}
	var (
		verr *tls.CertificateVerificationError
		uerr x509.UnknownAuthorityError
		cerr x509.CertificateInvalidError
		herr x509.HostnameError
		serr x509.SystemRootsError
	)
	if errors.As(err, &verr) || errors.As(err, &uerr) || errors.As(err, &cerr) || errors.As(err, &herr) ||
		errors.As(err, &serr) {
		return HintTLS
	}
	for _, f := range fatalNet {
		if strings.Contains(msg, f.pat) {
			return f.hint
		}
	}
	return ""
}

// authPermanent : refus définitif d'obtention du jeton : motif AUTH_PERMANENT (Python), ou erreur qui se déclare
// définitive (interface Permanent() du paquet auth : droits d'impersonation manquants, jeton brut expiré...).
func authPermanent(err error, msg string) bool {
	var p interface{ Permanent() bool }
	if errors.As(err, &p) && p.Permanent() {
		return true
	}
	for _, p := range AuthPermanent {
		if strings.Contains(msg, p) {
			return true
		}
	}
	return false
}

// tokenError : échec d'obtention du jeton d'accès (TokenSource.Token).
type tokenError struct{ err error }

func (e *tokenError) Error() string { return e.err.Error() }
func (e *tokenError) Unwrap() error { return e.err }

// badRequest : requête impossible à construire (URL invalide) : déterministe, pas de relance.
type badRequest struct{ err error }

func (e *badRequest) Error() string { return e.err.Error() }
func (e *badRequest) Unwrap() error { return e.err }

// Request : appel avec relances (429/5xx, 403 de limite de débit, erreurs réseau et de jeton transitoires) ; jeton
// rafraîchi sur 401. Erreurs définitives sans relance : réseau (proxy 407, certificat, DNS : message explicite) et
// jeton (session expirée, refresh token révoqué, 401 ACCESS_TOKEN_EXPIRED après rafraîchissement impossible : plus
// aucun appel ensuite, jusqu'à ResetAuth).
//
// Le projet de quota n'est envoyé qu'aux API qui l'exigent. Envoyé partout, il devient le consommateur de chaque
// appel : toute API non activée dans ce projet y est refusée, et le refus passe pour une API désactivée dans le
// projet audité. Une API refusée faute de projet de quota est rappelée avec l'en-tête, puis le reçoit d'emblée
// jusqu'à la fin de la session ; un appel que le projet de quota refuse alors (API non activée dans ce projet, droit
// serviceusage.services.use manquant) est rejoué sans l'en-tête (request Python).
func (c *Client) Request(method, u string, params *j.OMap, body any) *j.OMap {
	host := hostOf(u)
	learned := c.QuotaProject != "" && c.quotaAPI(host)
	quota := learned
	r := c.request(method, u, params, body, quota)
	if c.QuotaProject != "" && !quota && NeedsQuota(r) {
		c.mu.Lock()
		if c.quotaAPIs == nil {
			c.quotaAPIs = map[string]bool{}
		}
		c.quotaAPIs[host] = true
		c.mu.Unlock()
		quota = true
		r = c.request(method, u, params, body, quota)
	} else if learned && QuotaRefused(r) {
		// en-tête appris sur un autre appel de cet hôte, refusé par le projet de quota : cet appel-ci (rattaché à une
		// ressource) passe peut-être sans lui, son projet étant alors le consommateur
		if r2 := c.request(method, u, params, body, false); !NeedsQuota(r2) {
			return r2
		}
	}
	if quota && r.Has("http") { // réponse en erreur du serveur, obtenue avec le projet de quota
		r.Set("quota_project", c.QuotaProject)
	}
	return r
}

// QuotaAPIs : hôtes des API qui exigent le projet de quota, appris depuis le début de la session (triés).
func (c *Client) QuotaAPIs() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]string, 0, len(c.quotaAPIs))
	for h := range c.quotaAPIs {
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

func (c *Client) quotaAPI(host string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.quotaAPIs[host]
}

// hostOf : urlsplit(url).netloc.lower() Python (hôte et port).
func hostOf(u string) string {
	p, err := url.Parse(u)
	if err != nil {
		return ""
	}
	return j.PyLower(p.Host)
}

func (c *Client) request(method, u string, params *j.OMap, body any, quota bool) *j.OMap {
	if af := c.AuthFailed(); af != "" {
		return authRes(af)
	}
	if qs := encodeParams(params); qs != "" {
		if strings.Contains(u, "?") {
			u += "&" + qs
		} else {
			u += "?" + qs
		}
	}
	var payload []byte
	if body != nil {
		b, err := j.Marshal(body, 0)
		if err != nil {
			return errRes(err.Error())
		}
		payload = b
	}
	errMsg := ""
	for attempt := 0; attempt <= c.Retries; attempt++ {
		if af := c.AuthFailed(); af != "" { // constaté par un appel concurrent pendant les relances
			return authRes(af)
		}
		c.throttle()
		resp, data, err := c.send(method, u, payload, quota)
		if err != nil {
			c.count("exception")
			var te *tokenError
			var br *badRequest
			if errors.As(err, &br) {
				return errRes(fmt.Sprintf("%T: %v", br.err, br.err))
			}
			if errors.As(err, &te) {
				errMsg = "RefreshError: " + te.err.Error()
				// point d'accès de jetons injoignable (TransportError google-auth) : erreur réseau, pas de session
				if hint := fatalHint(te.err, errMsg); hint != "" {
					return errRes(hint + " — " + errMsg)
				}
				if authPermanent(te.err, errMsg) {
					c.mu.Lock()
					c.authFailed = j.Head(errMsg, 300)
					c.mu.Unlock()
					return authRes(errMsg)
				}
			} else {
				errMsg = fmt.Sprintf("%T: %v", err, err)
				if hint := fatalHint(err, errMsg); hint != "" {
					return errRes(hint + " — " + errMsg)
				}
			}
			if attempt < c.Retries {
				c.pause(time.Duration(math.Min(math.Pow(2, float64(attempt)), 20) * float64(time.Second)))
				continue
			}
			return errRes(errMsg)
		}
		code := resp.StatusCode
		c.count(strconv.Itoa(code))
		if retryCodes[code] && attempt < c.Retries {
			c.pause(retryWait(resp.Header.Get("Retry-After"), attempt))
			continue
		}
		if code < 300 {
			if len(data) == 0 {
				return j.M("status", "ok", "data", j.NewMap())
			}
			v, err := decodeJSON(bodyText(resp.Header.Get("Content-Type"), data)) // json.loads(_body_text(r))
			if err != nil {
				return j.M("status", "error", "http", code, "error", "réponse non JSON")
			}
			return j.M("status", "ok", "data", v)
		}
		res := errorResult(code, resp.Header.Get("Content-Type"), data)
		reason := j.Of(res).G("reason")
		if code == http.StatusUnauthorized && eqs(reason, "ACCESS_TOKEN_EXPIRED") {
			// jeton expiré que rien n'a pu rafraîchir (jeton brut) : plus aucun appel, comme une session expirée
			c.mu.Lock()
			c.authFailed = tokenExpired
			c.mu.Unlock()
			return authRes(tokenExpired)
		}
		if code == http.StatusForbidden && j.Contains(RateReasons, reason.Str()) && attempt < c.Retries {
			c.pause(retryWait("", attempt)) // limite de débit : même attente qu'un 429 sans Retry-After
			continue
		}
		return res
	}
	if errMsg == "" {
		errMsg = "retries épuisés"
	}
	return errRes(errMsg)
}

// send : un essai, comme AuthorizedSession.request (google-auth) : jeton, requête, lecture complète du corps.
// Sur 401, jeton rafraîchi et requête rejouée (maxRefresh fois au plus) : seul le statut final est compté.
func (c *Client) send(method, u string, payload []byte, quota bool) (*http.Response, []byte, error) {
	ts := c.tokens()
	for refresh := 0; ; refresh++ {
		var rd io.Reader = http.NoBody
		if payload != nil {
			rd = bytes.NewReader(payload)
		}
		req, err := http.NewRequest(method, u, rd)
		if err != nil {
			return nil, nil, &badRequest{err}
		}
		if payload != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		req.Header.Set("User-Agent", c.UserAgent)
		if quota {
			req.Header.Set(QuotaHeader, c.QuotaProject)
		}
		var tok string
		if ts != nil {
			if tok, err = ts.Token(); err != nil {
				return nil, nil, &tokenError{err}
			}
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		resp, err := c.HTTP.Do(req)
		if err != nil {
			return nil, nil, err
		}
		data, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil { // corps tronqué, délai d'inactivité... : erreur réseau (requests lit le corps dans l'appel)
			op := method[:1] + strings.ToLower(method[1:])
			return nil, nil, &url.Error{Op: op, URL: u,
				Err: fmt.Errorf("lecture de la réponse (HTTP %d) interrompue : %w", resp.StatusCode, err)}
		}
		if resp.StatusCode == http.StatusUnauthorized && refresh < maxRefresh && ts != nil && invalidate(ts, tok) {
			continue
		}
		return resp, data, nil
	}
}

// invalidate : jeton refusé (401). InvalidateToken(jeton envoyé) si la source le propose (paquet auth : n'efface
// que si ce jeton est encore le jeton courant, donc pas de rafraîchissements en série quand des requêtes
// concurrentes reçoivent un 401 pour le même jeton), sinon Invalidate. false : jeton non rafraîchissable.
func invalidate(ts TokenSource, sent string) bool {
	if it, ok := ts.(interface{ InvalidateToken(old string) bool }); ok {
		return it.InvalidateToken(sent)
	}
	return ts.Invalidate()
}

// retryWait : attente avant de relancer un 429/5xx : Retry-After en secondes entières, sinon 2^essai + aléa
// (30 s au plus) ; plafonnée à MaxRetryAfter.
func retryWait(ra string, attempt int) time.Duration {
	var wait float64
	if isDigits(ra) {
		wait, _ = strconv.ParseFloat(ra, 64)
	} else {
		wait = math.Min(math.Pow(2, float64(attempt))+randFloat(), 30)
	}
	return time.Duration(math.Min(wait, MaxRetryAfter.Seconds()) * float64(time.Second))
}

func isDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s != ""
}

// errorResult : résultat d'une réponse en erreur (_error Python).
func errorResult(code int, ctype string, data []byte) *j.OMap {
	text := bodyText(ctype, data)
	msg := j.Head(text, 600)
	reason, consumer := "", ""
	if v, err := decodeJSON(text); err == nil { // json.loads(text) Python
		jv := j.Of(v)
		e := jv.GD("error", j.NewMap())
		if e.IsMap() {
			if m := e.GD("message", msg); m.Truthy() {
				msg = m.Py()
			}
			for _, d := range e.G("details").L() {
				if d.IsMap() && d.G("reason").Truthy() {
					reason = d.G("reason").Str()
					if md := d.G("metadata"); md.IsMap() && md.G("consumer").Truthy() {
						consumer = md.G("consumer").Py()
					}
					break
				}
			}
			if reason == "" {
				for _, x := range e.G("errors").L() {
					if x.IsMap() && x.G("reason").Truthy() {
						reason = x.G("reason").Str()
						break
					}
				}
			}
		} else if e.IsStr() {
			msg = jv.GD("error_description", e.X).Py()
		}
	} else if (code == 401 || code == 403 || code == 404) && strings.Contains(strings.ToLower(ctype), "html") {
		// page HTML d'un proxy (blocage, authentification) : ce n'est pas un refus de l'API Google
		return j.M("status", "error", "http", code, "error", "réponse HTML (page d'un proxy ?) : "+j.Head(msg, 300),
			"reason", "")
	}
	if consumer != "" { // projet dont le quota est consommé (projet de quota si --quota-project) : à afficher
		msg = j.Head(msg, 330) + " [projet consommateur : " + consumer + "]"
	}
	return j.M("status", Classify(code, msg, reason), "http", code, "error", j.Head(msg, 400), "reason", reason)
}

func (c *Client) Get(u string, params *j.OMap) *j.OMap { return c.Request("GET", u, params, nil) }

func (c *Client) Post(u string, body any, params *j.OMap) *j.OMap {
	if body == nil {
		body = j.NewMap()
	}
	return c.Request("POST", u, params, body)
}

// Paged : liste paginée ; data = concaténation de `field`. « unreachable » : emplacements injoignables signalés par
// l'API (données partielles) ; « truncated » : jeton de page répété ou plafond de pages atteint (données partielles).
func (c *Client) Paged(u, field string, params *j.OMap, maxPages int, tokenParam, tokenField string) *j.OMap {
	if maxPages <= 0 {
		maxPages = 100
	}
	if tokenParam == "" {
		tokenParam = "pageToken"
	}
	if tokenField == "" {
		tokenField = "nextPageToken"
	}
	items := []any{}
	var unreachable []any
	p := j.NewMap()
	if params != nil {
		p = params.Copy()
	}
	seen, truncated := map[string]bool{}, false
	for page := 0; page < maxPages; page++ {
		r := c.Get(u, p)
		if j.Of(r).G("status").Str() != "ok" {
			if len(items) > 0 {
				r.Set("partial_count", len(items))
			}
			return r
		}
		d := j.Of(r).G("data").Or(j.NewMap())
		if v := d.G(field); v.IsList() {
			items = append(items, v.X.([]any)...)
		}
		// emplacements injoignables (« unreachable » des listes multi-régions, « missingZones » de GKE)
		miss := d.G("unreachable")
		if miss.Nil() {
			miss = d.G("missingZones")
		}
		if miss.IsList() {
			for _, x := range miss.L() {
				unreachable = append(unreachable, x.Py()) // str(x)
			}
		}
		tok := d.G(tokenField)
		if !tok.Truthy() {
			break
		}
		if seen[tok.Py()] || page == maxPages-1 {
			truncated = true
			break
		}
		seen[tok.Py()] = true
		p.Set(tokenParam, tok.X)
	}
	res := j.M("status", "ok", "data", items)
	if len(unreachable) > 0 {
		res.Set("unreachable", unreachable)
	}
	if truncated {
		res.Set("truncated", true)
	}
	return res
}

// Aggregated : compute aggregatedList, aplatit items[scope][kind] (champ « _scope » ajouté).
func (c *Client) Aggregated(u, kind string, maxPages int) *j.OMap {
	if maxPages <= 0 {
		maxPages = 100
	}
	items := []any{}
	var unreachable []any
	p := j.M("returnPartialSuccess", "true", "maxResults", 500)
	seen, truncated := map[string]bool{}, false
	for page := 0; page < maxPages; page++ {
		r := c.Get(u, p)
		if j.Of(r).G("status").Str() != "ok" {
			return r
		}
		d := j.Of(r).G("data").Or(j.NewMap())
		for _, kv := range d.G("items").Items() {
			for _, it := range kv.V.G(kind).L() {
				if o := it.Map(); o != nil {
					if !o.Has("_scope") {
						o.Set("_scope", kv.K)
					}
				}
				items = append(items, it.X)
			}
		}
		if u := d.G("unreachables"); u.IsList() {
			unreachable = append(unreachable, u.X.([]any)...)
		}
		tok := d.G("nextPageToken")
		if !tok.Truthy() {
			break
		}
		if seen[tok.Py()] || page == maxPages-1 {
			truncated = true
			break
		}
		seen[tok.Py()] = true
		p.Set("pageToken", tok.X)
	}
	res := j.M("status", "ok", "data", items)
	if len(unreachable) > 0 {
		res.Set("unreachable", unreachable)
	}
	if truncated {
		res.Set("truncated", true)
	}
	return res
}

// JSONBody : utilitaire pour les tests / faux serveurs.
func JSONBody(v any) io.Reader {
	b, _ := json.Marshal(v)
	return bytes.NewReader(b)
}
