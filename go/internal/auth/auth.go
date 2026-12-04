// Package auth : modes d'authentification (portage de gcpaudit/auth.py, bibliothèque standard uniquement).
//
//	browser  connexion Google dans le navigateur (OAuth « application installée », retour sur localhost, PKCE)
//	workforce identité fédérée (Workforce Identity Federation) dans le navigateur, comme gcloud --login-config
//	adc      Application Default Credentials (fichier gcloud / GOOGLE_APPLICATION_CREDENTIALS, ou métadonnées GCE)
//	gcloud   jeton de `gcloud auth print-access-token` (rafraîchi)
//	key      clé JSON de compte de service (JWT RS256)
//	token    jeton d'accès brut (--token ou GCPAUDIT_TOKEN), non rafraîchi
//	--impersonate SA : par-dessus adc / browser / gcloud / key (iamcredentials generateAccessToken)
//
// Les jetons restent en mémoire : rien n'est écrit sur disque.
package auth

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"
	"unicode"

	"gcpaudit/internal/j"
)

const (
	ScopeFull = "https://www.googleapis.com/auth/cloud-platform"
	ScopeRO   = "https://www.googleapis.com/auth/cloud-platform.read-only"
	// ScopeIAM : portée du jeton source d'une impersonation quand la source est un compte de service
	// (google-auth, impersonated_credentials : source.with_scopes(iam._IAM_SCOPE)).
	ScopeIAM     = "https://www.googleapis.com/auth/iam"
	TokenURI     = "https://oauth2.googleapis.com/token"
	AuthURI      = "https://accounts.google.com/o/oauth2/auth"
	TokenInfoURI = "https://oauth2.googleapis.com/tokeninfo"
	iamCreds     = "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/"
	metadataIP   = "169.254.169.254"
)

// GcloudClient : client OAuth « application installée » public de Google Cloud SDK (celui de
// `gcloud auth login`, publié dans le code source de gcloud). Remplaçable par --oauth-client.
var GcloudClient = OAuthClient{"32555940559.apps.googleusercontent.com", "ZmssLNjJy2998hD4CTg2ejr2"}

var ScopeID = []string{"openid", "https://www.googleapis.com/auth/userinfo.email"}

type OAuthClient struct{ ID, Secret string }

// Error : échec d'authentification.
type Error struct {
	Msg       string
	permanent bool
}

func (e *Error) Error() string { return e.Msg }

// Permanent : refus définitif (invalid_grant, session fédérée expirée, droits manquants, jeton expiré non
// rafraîchissable...) : une nouvelle tentative ne changera rien. Interrogeable sans importer ce paquet :
// errors.As(err, &x) avec x de type interface{ Permanent() bool }.
func (e *Error) Permanent() bool { return e.permanent }

func errf(f string, a ...any) error { return &Error{Msg: fmt.Sprintf(f, a...)} }

// IsPermanent : err est un refus définitif d'obtention de jeton.
func IsPermanent(err error) bool {
	var e *Error
	return errors.As(err, &e) && e.permanent
}

type Options struct {
	Mode          string // adc | browser | gcloud | key | token | impersonate
	KeyFile       string
	Impersonate   string
	Token         string
	QuotaProject  string
	OAuthClient   string // "", "gcloud" ou fichier client_secret*.json
	Workforce     string // identité fédérée : URL de connexion, fournisseur, audience ou login-config gcloud
	ReadonlyScope bool
	HTTP          *http.Client // client sortant (proxy/TLS) pour les points d'accès de jetons
	Log           func(string)
	OpenBrowser   func(string) error
	Timeout       time.Duration // attente du navigateur (défaut 300 s)
}

type Result struct {
	Tokens       *Source
	Desc         string
	Email        string // identité connue sans appel réseau ("" sinon)
	QuotaProject string
}

// UserAgent : User-Agent des échanges de jetons (remplacé par la CLI : gcpaudit/<version> ou --user-agent).
var UserAgent = "gcpaudit"

// ------------------------------------------------------------------ source de jetons

const (
	refreshMargin   = 60 * time.Second // rafraîchissement anticipé
	invalidateGrace = 10 * time.Second // Invalidate n'efface pas un jeton obtenu depuis moins longtemps
)

// Source : jeton courant, rafraîchi avant expiration (marge 60 s) ou après un 401. Un refus définitif du
// point d'accès de jetons est mémorisé : plus aucune requête de jeton ensuite (session fédérée expirée :
// une seule requête STS, pas une par appel d'API).
type Source struct {
	mu     sync.Mutex
	tok    string
	exp    time.Time // zéro : expiration inconnue (jeton brut)
	got    time.Time // obtention du jeton courant par fetch (zéro : jeton initial)
	fetch  func() (string, time.Time, error)
	failed error
}

func (s *Source) Token() (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tok != "" && (s.exp.IsZero() || time.Until(s.exp) > refreshMargin) {
		return s.tok, nil
	}
	if s.fetch == nil {
		if s.tok == "" {
			return "", errf("aucun jeton disponible")
		}
		// jeton expiré et rien pour le rafraîchir : erreur explicite plutôt qu'un 401 présenté comme un refus
		// (« token expired » : reconnu comme définitif par le client HTTP, qui arrête alors la collecte)
		return "", &Error{Msg: "jeton expiré (non rafraîchissable) : relancer gcpaudit pour se reconnecter (token expired)", permanent: true}
	}
	if s.failed != nil {
		return "", s.failed
	}
	t, e, err := s.fetch()
	if err != nil {
		if IsPermanent(err) {
			s.failed = err
		}
		return "", err
	}
	s.tok, s.exp, s.got = t, e, time.Now()
	return t, nil
}

// Invalidate : force le rafraîchissement après un 401 ; false si le jeton ne peut pas être rafraîchi (jeton
// brut, refus définitif). Un jeton obtenu depuis moins de invalidateGrace n'est pas effacé : le 401 vient
// alors d'une requête partie avec le jeton précédent (N réponses 401 simultanées : un seul rafraîchissement,
// pas N en série sous le verrou).
func (s *Source) Invalidate() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fetch == nil || s.failed != nil {
		return false
	}
	if s.got.IsZero() || time.Since(s.got) >= invalidateGrace {
		s.tok = ""
	}
	return true
}

// Expiry : expiration du jeton courant (instant d'obtention + expires_in) ; zéro si inconnue (jeton brut) ou
// sans jeton courant (pas encore obtenu, invalidé).
func (s *Source) Expiry() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tok == "" {
		return time.Time{}
	}
	return s.exp
}

// InvalidateToken : variante exacte d'Invalidate pour un client qui connaît le jeton refusé : n'efface le
// jeton que s'il est encore old.
func (s *Source) InvalidateToken(old string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fetch == nil || s.failed != nil {
		return false
	}
	if s.tok == old {
		s.tok = ""
	}
	return true
}

// ------------------------------------------------------------------ appels de jetons

type tokenResp struct {
	AccessToken  string `json:"access_token"`
	ExpiresIn    int    `json:"expires_in"`
	RefreshToken string `json:"refresh_token"`
	IDToken      string `json:"id_token"`
	Scope        string `json:"scope"`
	Error        string `json:"error"`
	ErrorDesc    string `json:"error_description"`
	ErrorSubtype string `json:"error_subtype"`
}

// errText : texte d'erreur du serveur (« error: error_description », comme google-auth), sinon début du corps.
func (t *tokenResp) errText(body []byte) string {
	msg := t.Error
	if t.ErrorDesc != "" {
		if msg != "" {
			msg += ": "
		}
		msg += t.ErrorDesc
	}
	if t.ErrorSubtype != "" && !strings.Contains(msg, t.ErrorSubtype) {
		msg += " (" + t.ErrorSubtype + ")"
	}
	if msg == "" {
		msg = j.Head(strings.TrimSpace(string(body)), 300)
	}
	return msg
}

// Relances des requêtes de jeton, comme google-auth (oauth2/_client.py) : 3 tentatives, attente 1 s puis
// 2 s, sur erreur réseau et HTTP 408/429/500/502/503/504.
var (
	tokenAttempts = 3
	retryDelay    = func(n int) time.Duration { return time.Duration(1<<n) * time.Second }
	retryStatus   = map[int]bool{408: true, 429: true, 500: true, 502: true, 503: true, 504: true}
)

// definitive : réponse d'erreur qu'une nouvelle tentative ne changera pas (4xx hors 408/429).
func definitive(code int) bool { return code >= 400 && code < 500 && !retryStatus[code] }

// newRequest : requête d'échange de jeton, avec le User-Agent de gcpaudit.
func newRequest(method, uri string, body []byte, ctype string) (*http.Request, error) {
	req, err := http.NewRequest(method, uri, bytes.NewReader(body))
	if err != nil {
		return nil, errf("requête invalide vers %s : %v", hostOf(uri), err)
	}
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	req.Header.Set("User-Agent", UserAgent)
	return req, nil
}

type reply struct {
	code   int
	header http.Header
	body   []byte
}

// send : requête de jeton, reconstruite par build à chaque tentative, relancée sur erreur réseau et
// 408/429/5xx ; renvoie la dernière réponse (erreurs HTTP comprises).
func send(hc *http.Client, build func() (*http.Request, error)) (*reply, error) {
	var last error
	host := ""
	for n := 0; n < tokenAttempts; n++ {
		if n > 0 {
			time.Sleep(retryDelay(n - 1))
		}
		req, err := build()
		if err != nil {
			return nil, err
		}
		host = req.URL.Host
		resp, err := hc.Do(req)
		if err == nil {
			var b []byte
			b, err = io.ReadAll(io.LimitReader(resp.Body, 1<<20))
			resp.Body.Close()
			if err == nil {
				if retryStatus[resp.StatusCode] && n < tokenAttempts-1 {
					continue
				}
				return &reply{resp.StatusCode, resp.Header, b}, nil
			}
		}
		last = err
		var cv *tls.CertificateVerificationError
		if errors.As(err, &cv) { // certificat refusé : inutile de recommencer
			break
		}
	}
	return nil, errf("impossible de joindre %s (%v) : vérifier le proxy (--proxy) ou l'inspection TLS", host, last)
}

func postForm(hc *http.Client, uri string, v url.Values) (*tokenResp, error) {
	return postFormAuth(hc, uri, v, nil)
}

// postFormAuth : POST de formulaire vers un point d'accès de jetons ; basic != nil : authentification du
// client par HTTP Basic (identités fédérées, STS) au lieu de client_id / client_secret dans le corps.
func postFormAuth(hc *http.Client, uri string, v url.Values, basic *OAuthClient) (*tokenResp, error) {
	body := []byte(v.Encode())
	r, err := send(hc, func() (*http.Request, error) {
		req, err := newRequest("POST", uri, body, "application/x-www-form-urlencoded")
		if err == nil && basic != nil {
			req.SetBasicAuth(basic.ID, basic.Secret)
		}
		return req, err
	})
	if err != nil {
		return nil, err
	}
	var t tokenResp
	_ = json.Unmarshal(r.body, &t)
	if r.code != 200 || t.AccessToken == "" {
		// texte du serveur conservé (invalid_grant, invalid_rapt...) : le client HTTP y reconnaît la fin de session
		return nil, &Error{Msg: fmt.Sprintf("obtention du jeton refusée (HTTP %d) : %s", r.code, t.errText(r.body)),
			permanent: definitive(r.code)}
	}
	return &t, nil
}

func hostOf(u string) string {
	p, err := url.Parse(u)
	if err != nil {
		return u
	}
	return p.Host
}

func expiry(sec int) time.Time {
	if sec <= 0 {
		sec = 3600
	}
	return time.Now().Add(time.Duration(sec) * time.Second)
}

func refreshTokenSource(hc *http.Client, c OAuthClient, refresh, tokenURI string) func() (string, time.Time, error) {
	if tokenURI == "" {
		tokenURI = TokenURI
	}
	return func() (string, time.Time, error) {
		t, err := postForm(hc, tokenURI, url.Values{"client_id": {c.ID}, "client_secret": {c.Secret},
			"refresh_token": {refresh}, "grant_type": {"refresh_token"}})
		if err != nil {
			return "", time.Time{}, err
		}
		return t.AccessToken, expiry(t.ExpiresIn), nil
	}
}

// ------------------------------------------------------------------ clé de compte de service

type saKey struct {
	Type         string `json:"type"`
	ClientEmail  string `json:"client_email"`
	PrivateKey   string `json:"private_key"`
	PrivateKeyID string `json:"private_key_id"`
	TokenURI     string `json:"token_uri"`
}

func parseRSA(p string) (*rsa.PrivateKey, error) {
	blk, _ := pem.Decode([]byte(p))
	if blk == nil {
		return nil, errors.New("clé privée PEM illisible")
	}
	if k, err := x509.ParsePKCS8PrivateKey(blk.Bytes); err == nil {
		if rk, ok := k.(*rsa.PrivateKey); ok {
			return rk, nil
		}
		return nil, errors.New("clé privée non RSA")
	}
	return x509.ParsePKCS1PrivateKey(blk.Bytes)
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func serviceAccountSource(hc *http.Client, k saKey, scope string) (func() (string, time.Time, error), error) {
	key, err := parseRSA(k.PrivateKey)
	if err != nil {
		return nil, errf("clé de compte de service : %v", err)
	}
	uri := k.TokenURI
	if uri == "" {
		uri = TokenURI
	}
	return func() (string, time.Time, error) {
		now := time.Now().Unix()
		hdr, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": k.PrivateKeyID})
		cl, _ := json.Marshal(map[string]any{"iss": k.ClientEmail, "scope": scope, "aud": uri, "iat": now, "exp": now + 3600})
		unsigned := b64(hdr) + "." + b64(cl)
		sum := sha256.Sum256([]byte(unsigned))
		sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
		if err != nil {
			return "", time.Time{}, err
		}
		t, err := postForm(hc, uri, url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"},
			"assertion": {unsigned + "." + b64(sig)}})
		if err != nil {
			return "", time.Time{}, err
		}
		return t.AccessToken, expiry(t.ExpiresIn), nil
	}, nil
}

// ------------------------------------------------------------------ impersonation

// saIDRe : adresse ou identifiant numérique de compte de service (rien qui puisse altérer l'URL
// iamcredentials ou la ligne de commande de gcloud.cmd).
var saIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9@._-]*$`)

// impersonate : jeton du compte de service cible (iamcredentials generateAccessToken) obtenu avec le jeton
// source. srcQuota : quota project des identifiants source, envoyé sur cette seule requête comme le fait
// google-auth (source_credentials.apply) ; il ne suit pas le jeton obtenu.
func impersonate(hc *http.Client, src *Source, srcQuota, target, scope, urlOverride string, delegates []string) func() (string, time.Time, error) {
	u := urlOverride
	if u == "" {
		u = iamCreds + url.PathEscape(target) + ":generateAccessToken"
	}
	req := map[string]any{"scope": []string{scope}, "lifetime": "3600s"}
	if len(delegates) > 0 {
		req["delegates"] = delegates
	}
	body, _ := json.Marshal(req)
	return func() (string, time.Time, error) {
		st, err := src.Token()
		if err != nil {
			return "", time.Time{}, err
		}
		r, err := send(hc, func() (*http.Request, error) {
			rq, err := newRequest("POST", u, body, "application/json")
			if err == nil {
				rq.Header.Set("Authorization", "Bearer "+st)
				if srcQuota != "" {
					rq.Header.Set("x-goog-user-project", srcQuota)
				}
			}
			return rq, err
		})
		if err != nil {
			return "", time.Time{}, errf("impersonation de %s impossible : %v", target, err)
		}
		var t struct {
			AccessToken string `json:"accessToken"`
			ExpireTime  string `json:"expireTime"`
		}
		_ = json.Unmarshal(r.body, &t)
		if r.code != 200 || t.AccessToken == "" {
			return "", time.Time{}, &Error{Msg: fmt.Sprintf("impersonation de %s refusée (HTTP %d) : %s", target, r.code,
				j.Head(strings.TrimSpace(string(r.body)), 300)), permanent: definitive(r.code)}
		}
		exp, err := time.Parse(time.RFC3339Nano, t.ExpireTime)
		if err != nil {
			exp = time.Now().Add(55 * time.Minute)
		}
		return t.AccessToken, exp, nil
	}
}

// parseImpersonationURL : cible d'une URL service_account_impersonation_url, validée comme google-auth
// (_parse_impersonation_url : https, sans identifiants, chemin en ...:generateAccessToken).
func parseImpersonationURL(u string) (string, error) {
	bad := errf("URL d'impersonation invalide dans les ADC : %q", u)
	if strings.ContainsAny(u, "#\\") || strings.IndexFunc(u, func(r rune) bool { return r < 0x20 || r == 0x7f || unicode.IsSpace(r) }) >= 0 {
		return "", bad
	}
	p, err := url.Parse(u)
	if err != nil || p.Scheme != "https" || p.Hostname() == "" || p.User != nil ||
		!strings.HasSuffix(p.Path, ":generateAccessToken") {
		return "", bad
	}
	path := strings.TrimSuffix(p.Path, ":generateAccessToken")
	target := path[strings.LastIndex(path, "/")+1:]
	if target == "" {
		return "", bad
	}
	return target, nil
}

// ------------------------------------------------------------------ gcloud

func gcloudBin() (string, error) {
	for _, n := range []string{"gcloud", "gcloud.cmd"} {
		if p, err := exec.LookPath(n); err == nil {
			return p, nil
		}
	}
	return "", errf("gcloud introuvable dans le PATH (installer Google Cloud SDK, ou --auth browser / key)")
}

// Délai d'un appel à gcloud (comme Python : 120 s) : gcloud bloqué n'immobilise pas la collecte sous le
// verrou de la source. gcloudWaitDelay : gcloud.cmd lance python, qui peut garder les tubes ouverts.
var (
	gcloudTimeout   = 120 * time.Second
	gcloudWaitDelay = 5 * time.Second
)

func gcloudSource(imp string) func() (string, time.Time, error) {
	return func() (string, time.Time, error) {
		bin, err := gcloudBin()
		if err != nil {
			return "", time.Time{}, err
		}
		args := []string{"auth", "print-access-token"}
		if imp != "" {
			args = append(args, "--impersonate-service-account="+imp)
		}
		ctx, cancel := context.WithTimeout(context.Background(), gcloudTimeout)
		defer cancel()
		cmd := exec.CommandContext(ctx, bin, args...)
		cmd.WaitDelay = gcloudWaitDelay
		var out, se bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &se
		if err := cmd.Run(); err != nil {
			if ctx.Err() != nil {
				return "", time.Time{}, errf("gcloud auth print-access-token : pas de réponse en %d s (gcloud bloqué ? le lancer à la main)",
					int(gcloudTimeout.Seconds()))
			}
			msg := lastChars(strings.TrimSpace(se.String()), 800)
			if msg == "" {
				msg = err.Error()
			}
			return "", time.Time{}, errf("gcloud auth print-access-token a échoué :\n%s", msg)
		}
		lines := strings.Split(strings.TrimSpace(out.String()), "\n")
		tok := strings.TrimSpace(lines[len(lines)-1])
		if tok == "" {
			return "", time.Time{}, errf("gcloud n'a renvoyé aucun jeton (lancer `gcloud auth login`)")
		}
		return tok, time.Now().Add(50 * time.Minute), nil
	}
}

func lastChars(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[len(r)-n:])
	}
	return s
}

// ------------------------------------------------------------------ ADC

func isFile(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}

// gcloudConfigDir : dossier de configuration de gcloud, comme google-auth (_cloud_sdk.get_config_path).
func gcloudConfigDir() string { return configDir(runtime.GOOS, os.Getenv, os.UserHomeDir) }

// configDir : CLOUDSDK_CONFIG, sinon %APPDATA%\gcloud sous Windows (%SystemDrive%\gcloud si APPDATA est
// vide), sinon ~/.config/gcloud ; "" si introuvable.
func configDir(goos string, getenv func(string) string, home func() (string, error)) string {
	if d := getenv("CLOUDSDK_CONFIG"); d != "" {
		return d
	}
	if goos == "windows" {
		if a := strings.TrimRight(getenv("APPDATA"), `\/`); a != "" {
			return a + `\gcloud`
		}
		drive := getenv("SystemDrive")
		if drive == "" {
			drive = "C:"
		}
		return strings.TrimRight(drive, `\/`) + `\gcloud`
	}
	h, err := home()
	if err != nil || h == "" {
		return ""
	}
	return filepath.Join(h, ".config", "gcloud")
}

// gcloudADC : ADC de `gcloud auth application-default login`, "" si absentes.
func gcloudADC() string {
	d := gcloudConfigDir()
	if d == "" {
		return ""
	}
	if p := filepath.Join(d, "application_default_credentials.json"); isFile(p) {
		return p
	}
	return ""
}

// ADCFile : fichier ADC présent (GOOGLE_APPLICATION_CREDENTIALS s'il existe, sinon celui de gcloud), ""
// sinon. Sert au choix du mode par défaut (comme _adc_file de la CLI Python) ; le chargement (adcSource)
// suit google-auth.
func ADCFile() string {
	if p := os.Getenv("GOOGLE_APPLICATION_CREDENTIALS"); p != "" && isFile(p) {
		return p
	}
	return gcloudADC()
}

// metadataHost : GCE_METADATA_HOST, sinon l'adresse IP du serveur de métadonnées, jamais le nom
// metadata.google.internal (sa résolution passerait par le DNS de l'entreprise sur un poste hors GCP).
func metadataHost() string {
	if h := strings.TrimSpace(os.Getenv("GCE_METADATA_HOST")); h != "" {
		return h
	}
	return metadataIP
}

// Serveur de métadonnées : connexion directe (sans proxy), délai court (google-auth : 3 s).
var metadataClient = &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{Proxy: nil}}

func metadataRequest(path string) (*http.Request, error) {
	req, err := http.NewRequest("GET", "http://"+metadataHost()+path, nil)
	if err != nil {
		return nil, errf("serveur de métadonnées : %v", err)
	}
	req.Header.Set("Metadata-Flavor", "Google")
	return req, nil
}

// isMetadata : réponse d'un vrai serveur de métadonnées Google (en-tête « Metadata-Flavor: Google »).
func isMetadata(h http.Header) bool { return h.Get("Metadata-Flavor") == "Google" }

// metadataSource : sonde du serveur de métadonnées comme google-auth (GET / sur l'adresse IP, réponse 200
// avec Metadata-Flavor: Google), puis jeton du compte de service de la VM (scopes transmis comme
// google-auth ; ignoré par GCE, appliqué par Cloud Run).
func metadataSource(scope string) (func() (string, time.Time, error), bool) {
	req, err := metadataRequest("/")
	if err != nil {
		return nil, false
	}
	resp, err := metadataClient.Do(req)
	if err != nil {
		return nil, false
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	resp.Body.Close()
	if resp.StatusCode != 200 || !isMetadata(resp.Header) {
		return nil, false
	}
	path := "/computeMetadata/v1/instance/service-accounts/default/token?scopes=" + url.QueryEscape(scope)
	return func() (string, time.Time, error) {
		r, err := send(metadataClient, func() (*http.Request, error) { return metadataRequest(path) })
		if err != nil {
			return "", time.Time{}, err
		}
		var t tokenResp
		if !isMetadata(r.header) || json.Unmarshal(r.body, &t) != nil || r.code != 200 || t.AccessToken == "" {
			return "", time.Time{}, errf("serveur de métadonnées : HTTP %d %s", r.code, j.Head(strings.TrimSpace(string(r.body)), 200))
		}
		return t.AccessToken, expiry(t.ExpiresIn), nil
	}, true
}

func adcSource(hc *http.Client, scope string) (*Source, string, string, string, error) {
	p := os.Getenv("GOOGLE_APPLICATION_CREDENTIALS")
	if p != "" {
		if !isFile(p) { // comme google-auth : erreur, pas de repli silencieux sur une autre identité
			return nil, "", "", "", errf("GOOGLE_APPLICATION_CREDENTIALS désigne un fichier introuvable : %s", p)
		}
	} else {
		p = gcloudADC()
	}
	if p == "" {
		if f, ok := metadataSource(scope); ok {
			return &Source{fetch: f}, "Application Default Credentials", "", "", nil
		}
		return nil, "", "", "", errf("Aucune ADC trouvée. Lancer `gcloud auth application-default login`, ou --auth browser / gcloud / key")
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, "", "", "", errf("ADC illisibles (%s) : %v", p, err)
	}
	return credsFromJSON(hc, b, scope, "Application Default Credentials")
}

// credsFromJSON : authorized_user, service_account, external_account_authorized_user ou
// impersonated_service_account ; renvoie source, description, identité, quota project.
func credsFromJSON(hc *http.Client, b []byte, scope, desc string) (*Source, string, string, string, error) {
	var f struct {
		Type         string          `json:"type"`
		ClientID     string          `json:"client_id"`
		ClientSecret string          `json:"client_secret"`
		RefreshToken string          `json:"refresh_token"`
		TokenURI     string          `json:"token_uri"`
		QuotaProject string          `json:"quota_project_id"`
		ImpURL       string          `json:"service_account_impersonation_url"`
		Delegates    []string        `json:"delegates"`
		SourceCreds  json.RawMessage `json:"source_credentials"`
		ClientEmail  string          `json:"client_email"`
		PrivateKey   string          `json:"private_key"`
		PrivateKeyID string          `json:"private_key_id"`
	}
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, "", "", "", errf("fichier d'identifiants illisible : %v", err)
	}
	switch f.Type {
	case "authorized_user":
		return &Source{fetch: refreshTokenSource(hc, OAuthClient{f.ClientID, f.ClientSecret}, f.RefreshToken, f.TokenURI)},
			desc, "", f.QuotaProject, nil
	case "service_account":
		fn, err := serviceAccountSource(hc, saKey{f.Type, f.ClientEmail, f.PrivateKey, f.PrivateKeyID, f.TokenURI}, scope)
		if err != nil {
			return nil, "", "", "", err
		}
		return &Source{fetch: fn}, desc, f.ClientEmail, f.QuotaProject, nil
	case "external_account_authorized_user": // gcloud auth application-default login --login-config=...
		var e struct {
			Audience     string `json:"audience"`
			TokenURL     string `json:"token_url"`
			ClientID     string `json:"client_id"`
			ClientSecret string `json:"client_secret"`
			RefreshToken string `json:"refresh_token"`
			QuotaProject string `json:"quota_project_id"`
		}
		_ = json.Unmarshal(b, &e)
		if e.TokenURL == "" {
			e.TokenURL = WFTokenURL
		}
		if !trustedEndpoint(e.TokenURL) {
			return nil, "", "", "", errf("point d'accès refusé dans les ADC : %s", e.TokenURL)
		}
		client := OAuthClient{e.ClientID, e.ClientSecret}
		refresh := e.RefreshToken
		fetch := func() (string, time.Time, error) {
			r, err := postFormAuth(hc, e.TokenURL, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}}, &client)
			if err != nil {
				return "", time.Time{}, err
			}
			if r.RefreshToken != "" {
				refresh = r.RefreshToken
			}
			return r.AccessToken, expiry(r.ExpiresIn), nil
		}
		return &Source{fetch: fetch}, desc + " (identité fédérée)", "", e.QuotaProject, nil
	case "impersonated_service_account":
		target, err := parseImpersonationURL(f.ImpURL)
		if err != nil {
			return nil, "", "", "", err
		}
		// source compte de service : portée iam, comme google-auth
		src, _, _, srcQuota, err := credsFromJSON(hc, f.SourceCreds, ScopeIAM, desc)
		if err != nil {
			return nil, "", "", "", err
		}
		return &Source{fetch: impersonate(hc, src, srcQuota, target, scope, f.ImpURL, f.Delegates)}, desc, target, f.QuotaProject, nil
	}
	return nil, "", "", "", errf("type d'identifiants « %s » non pris en charge (utiliser --auth gcloud ou browser)", f.Type)
}

// ------------------------------------------------------------------ Build

// Build : construit la source de jetons du mode demandé.
func Build(o Options) (*Result, error) {
	hc := o.HTTP
	if hc == nil {
		hc = http.DefaultClient
	}
	if o.Log == nil {
		o.Log = func(string) {}
	}
	scope := ScopeFull
	if o.ReadonlyScope {
		scope = ScopeRO
	}
	imp := strings.TrimSpace(o.Impersonate)
	if imp != "" && !saIDRe.MatchString(imp) {
		return nil, errf("--impersonate : compte de service invalide « %s » (attendu : nom@projet.iam.gserviceaccount.com)", imp)
	}
	mode := o.Mode
	if mode == "impersonate" {
		if imp == "" {
			return nil, errf("--auth impersonate nécessite --impersonate <SA_EMAIL>")
		}
		mode = "adc"
	}
	if o.ReadonlyScope && (mode == "workforce" || mode == "gcloud" || mode == "token") {
		o.Log("[!] --readonly-scope sans effet en mode " + mode + " : la portée est fixée par le jeton obtenu " +
			"(lecture seule garantie seulement par les rôles accordés).")
	}
	// jeton source d'une impersonation : portée iam pour un compte de service (clé, ADC service_account,
	// VM), comme google-auth ; les identifiants utilisateur gardent leur portée
	srcScope := scope
	if imp != "" {
		srcScope = ScopeIAM
	}
	res := &Result{}
	switch mode {
	case "gcloud":
		if imp != "" {
			res.Tokens = &Source{fetch: gcloudSource(imp)}
			res.Desc = fmt.Sprintf("gcloud (impersonation %s)", imp)
			res.Email = imp
			imp = "" // gcloud gère lui-même l'impersonation
		} else {
			res.Tokens = &Source{fetch: gcloudSource("")}
			res.Desc = "gcloud (compte actif)"
		}
		if _, err := res.Tokens.Token(); err != nil {
			return nil, err
		}
	case "key":
		if o.KeyFile == "" {
			return nil, errf("--key-file manquant ou introuvable")
		}
		b, err := os.ReadFile(o.KeyFile)
		if err != nil {
			return nil, errf("--key-file manquant ou introuvable")
		}
		var k saKey
		if err := json.Unmarshal(b, &k); err != nil || k.Type != "service_account" {
			return nil, errf("%s n'est pas une clé JSON de compte de service", o.KeyFile)
		}
		fn, err := serviceAccountSource(hc, k, srcScope)
		if err != nil {
			return nil, err
		}
		res.Tokens = &Source{fetch: fn}
		res.Desc = fmt.Sprintf("clé de compte de service (%s)", k.ClientEmail)
		res.Email = k.ClientEmail
	case "token":
		t := strings.TrimSpace(o.Token)
		if t == "" {
			t = strings.TrimSpace(os.Getenv("GCPAUDIT_TOKEN"))
		}
		if t == "" {
			return nil, errf("--token ou variable GCPAUDIT_TOKEN requis")
		}
		res.Tokens = &Source{tok: t}
		res.Desc = "jeton d'accès fourni (non rafraîchi, durée de vie ~1 h)"
	case "adc":
		src, desc, email, qp, err := adcSource(hc, srcScope)
		if err != nil {
			return nil, err
		}
		res.Tokens, res.Desc, res.Email, res.QuotaProject = src, desc, email, qp
	case "workforce":
		if o.Workforce == "" {
			return nil, errf("--auth workforce nécessite --workforce <URL de connexion auth.cloud.google/signin/... ou locations/global/workforcePools/<pool>/providers/<fournisseur>>")
		}
		w, err := ParseWorkforce(o.Workforce)
		if err != nil {
			return nil, err
		}
		src, who, refreshable, err := WorkforceLogin(hc, w, o)
		if err != nil {
			return nil, err
		}
		res.Tokens = src
		if who == "" {
			who = w.Provider
		}
		res.Desc = "identité fédérée (" + who + ")"
		if !refreshable {
			res.Desc += " [sans jeton de rafraîchissement : ~1 h]"
		}
		res.Email = who
	case "browser":
		client, err := LoadOAuthClient(o.OAuthClient)
		if err != nil {
			return nil, err
		}
		src, email, refreshable, err := BrowserLogin(hc, client, append([]string{scope}, ScopeID...), o)
		if err != nil {
			return nil, err
		}
		res.Tokens = src
		who := email
		if who == "" {
			who = "compte Google"
		}
		res.Desc = "navigateur (" + who
		if o.OAuthClient == "" || o.OAuthClient == "gcloud" {
			res.Desc += ", client OAuth gcloud)"
		} else {
			res.Desc += ")"
		}
		if !refreshable {
			res.Desc += " [sans jeton de rafraîchissement : ~1 h]"
		}
		res.Email = email
	default:
		return nil, errf("mode d'authentification inconnu : %s", o.Mode)
	}
	if imp != "" {
		// le quota project des identifiants source ne sert qu'à generateAccessToken (google-auth) : les appels
		// d'API avec le jeton du compte de service n'en héritent pas (comme Python), seul --quota-project s'applique
		res.Tokens = &Source{fetch: impersonate(hc, res.Tokens, res.QuotaProject, imp, scope, "", nil)}
		res.Desc += " -> impersonation " + imp
		res.Email = imp
		res.QuotaProject = ""
	}
	if o.QuotaProject != "" {
		res.QuotaProject = o.QuotaProject
	}
	if res.QuotaProject != "" {
		res.Desc += fmt.Sprintf(" [quota project %s]", res.QuotaProject)
	}
	return res, nil
}

// LoadOAuthClient : client gcloud par défaut, ou fichier client_secret*.json téléchargé de la console
// (« installed » ou « web », redirect_uris en tableau), ou objet plat {client_id, client_secret}.
func LoadOAuthClient(spec string) (OAuthClient, error) {
	if spec == "" || spec == "gcloud" {
		return GcloudClient, nil
	}
	b, err := os.ReadFile(spec)
	if err != nil {
		return OAuthClient{}, errf("--oauth-client : fichier client OAuth illisible (%v)", err)
	}
	type client struct {
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
	}
	var f struct {
		Installed *client `json:"installed"`
		Web       *client `json:"web"`
		client
	}
	if err := json.Unmarshal(b, &f); err != nil {
		return OAuthClient{}, errf("--oauth-client : fichier client OAuth illisible (%v)", err)
	}
	c := f.client
	if f.Installed != nil && f.Installed.ClientID != "" {
		c = *f.Installed
	} else if f.Web != nil && f.Web.ClientID != "" {
		c = *f.Web
	}
	if c.ClientID == "" {
		return OAuthClient{}, errf("--oauth-client : fichier client OAuth illisible (client_id absent)")
	}
	return OAuthClient{c.ClientID, c.ClientSecret}, nil
}

// Whoami : identité effective ; sinon tokeninfo sur oauth2.googleapis.com, en POST avec le jeton dans
// l'en-tête Authorization, jamais dans l'URL (les proxys d'inspection TLS journalisent les URL).
func Whoami(hc *http.Client, r *Result) string {
	if r.Email != "" {
		return r.Email
	}
	if hc == nil {
		hc = http.DefaultClient
	}
	tok, err := r.Tokens.Token()
	if err != nil {
		return "inconnu"
	}
	req, err := newRequest("POST", TokenInfoURI, nil, "")
	if err != nil {
		return "inconnu"
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := hc.Do(req)
	if err != nil {
		return "inconnu"
	}
	defer resp.Body.Close()
	var t struct{ Email, Azp string }
	if resp.StatusCode != 200 || json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&t) != nil {
		return "inconnu"
	}
	if t.Email != "" {
		return t.Email
	}
	if t.Azp != "" {
		return t.Azp
	}
	return "inconnu"
}
