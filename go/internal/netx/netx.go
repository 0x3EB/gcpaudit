// Package netx : client HTTP sortant (proxy, TLS, délais) sans dépendance externe.
//
// Proxy (comme la CLI Python) : --proxy > variables d'environnement (https_proxy puis all_proxy, NO_PROXY par
// hôte, comme requests) > proxy système (Windows : script PAC, détection automatique WPAD ou paramètres
// statiques, résolus par WinHTTP pour les API Google, une fois, et appliqués à tous les hôtes) > direct.
// TLS : magasin de certificats du système (Windows : vérification native, AC d'entreprise comprises), plus
// l'AC de --ca-file, ou à défaut de REQUESTS_CA_BUNDLE / CURL_CA_BUNDLE / SSL_CERT_FILE (PEM ou DER) ; un
// fichier inutilisable est signalé et ignoré, jamais bloquant.
// Délais (sémantique de requests) : connexion, poignée de main TLS, en-têtes de réponse et chaque lecture
// (inactivité) bornés par Timeout ; aucune durée totale imposée à une réponse qui progresse.
package netx

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
	"unicode/utf16"
)

type Options struct {
	Proxy     string // URL explicite ("" = automatique)
	Insecure  bool
	CAFile    string
	Timeout   time.Duration
	UserAgent string       // User-Agent du CONNECT vers le proxy (ProxyConnectHeader)
	Warn      func(string) // avertissements non bloquants, sans préfixe (la CLI ajoute le sien)
}

// RefURL : URL de référence de la résolution du proxy système (celle du Python).
const RefURL = "https://cloudresourcemanager.googleapis.com/"

// Sources du proxy (textes de la CLI Python).
const (
	SrcFlag = "--proxy"
	SrcEnv  = "variables d'environnement"
)

// RedactURL : URL de proxy sans identifiants (http://***@hôte:port), comme redact_url Python.
func RedactURL(u string) string {
	if !strings.Contains(u, "@") {
		return u
	}
	scheme, rest, ok := strings.Cut(u, "://")
	if !ok {
		scheme, rest = "", u
	}
	host := rest[strings.LastIndex(rest, "@")+1:]
	if scheme != "" {
		return scheme + "://***@" + host
	}
	return "***@" + host
}

// Resolve : proxy effectif des API Google (valeur brute, identifiants compris ; "" = connexion directe) et sa
// source : « --proxy », « variables d'environnement », « script PAC », « détection automatique (WPAD) »,
// « paramètres Windows » ("" si aucune configuration de proxy).
func Resolve(o Options) (proxy, source string) {
	if o.Proxy != "" {
		return o.Proxy, SrcFlag
	}
	if p, _ := envProxy("https"); p != "" {
		return p, SrcEnv
	}
	return system()
}

// Describe : texte affiché par la CLI (_resolve_proxy Python) : « <proxy sans identifiants> (<source>) »,
// « connexion directe (<source>) » si le proxy système répond DIRECT (script PAC...), "" sinon.
func Describe(o Options) string {
	p, src := Resolve(o)
	switch {
	case p != "":
		return RedactURL(p) + " (" + src + ")"
	case src != "":
		return "connexion directe (" + src + ")"
	}
	return ""
}

// ProxyDesc : proxy effectif sans identifiants ("" = connexion directe), sans sa source (voir Describe).
func ProxyDesc(o Options) string {
	p, _ := Resolve(o)
	return RedactURL(p)
}

// ------------------------------------------------------------------ proxy système (résolu une fois)

var (
	sysMu   sync.Mutex
	sysDone bool
	sysURL  string
	sysSrc  string
	// sysResolver : proxy système pour une URL (Windows : WinHTTP ; ailleurs : aucun) ; remplacé dans les tests.
	sysResolver = systemProxyFor
)

func system() (string, string) {
	sysMu.Lock()
	defer sysMu.Unlock()
	if !sysDone {
		sysURL, sysSrc = sysResolver(RefURL)
		sysDone = true
	}
	return sysURL, sysSrc
}

// ------------------------------------------------------------------ variables d'environnement

// envVar : variable de proxy comme urllib.request.getproxies_environment : minuscules prioritaires, une
// variable en minuscules vide désactive (Windows : noms insensibles à la casse).
func envVar(lower string) (string, string) {
	if v, ok := os.LookupEnv(lower); ok {
		return v, lower
	}
	up := strings.ToUpper(lower)
	return os.Getenv(up), up
}

// envProxy : proxy d'environnement d'un schéma, comme requests : <schéma>_proxy, puis all_proxy.
func envProxy(scheme string) (value, name string) {
	for _, k := range []string{scheme + "_proxy", "all_proxy"} {
		if v, n := envVar(k); v != "" {
			return v, n
		}
	}
	return "", ""
}

func noProxyEnv() string {
	if v := os.Getenv("no_proxy"); v != "" {
		return v
	}
	return os.Getenv("NO_PROXY")
}

// noProxy : hôte exclu par NO_PROXY (requests should_bypass_proxies + urllib proxy_bypass_environment) :
// « * », suffixe du nom (« googleapis.com », « .corp »), adresse ou réseau IPv4 (CIDR).
func noProxy(u *url.URL, list string) bool {
	if strings.TrimSpace(list) == "*" {
		return true
	}
	host := strings.ToLower(u.Hostname())
	hostPort := host
	if p := u.Port(); p != "" {
		hostPort += ":" + p
	}
	ip := net.ParseIP(host)
	for _, e := range strings.Split(strings.ReplaceAll(list, " ", ""), ",") {
		e = strings.ToLower(e)
		if e == "" {
			continue
		}
		if ip != nil && ip.To4() != nil {
			if _, n, err := net.ParseCIDR(e); err == nil && n.Contains(ip) || host == e {
				return true
			}
			continue
		}
		if bare := strings.TrimLeft(e, "."); host == bare || hostPort == bare ||
			strings.HasSuffix(host, e) || strings.HasSuffix(hostPort, e) || strings.HasSuffix(host, "."+bare) {
			return true
		}
	}
	return false
}

// ------------------------------------------------------------------ sélection du proxy

// parseProxy : URL de proxy (schéma http:// par défaut, comme requests) ; http, https, socks5, socks5h.
func parseProxy(raw string) (*url.URL, error) {
	p := strings.TrimSpace(raw)
	if !strings.Contains(p, "://") {
		p = "http://" + p
	}
	u, err := url.Parse(p)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // le message de url.Parse cite l'URL, identifiants compris
		}
		return nil, err
	}
	switch u.Scheme {
	case "http", "https", "socks5", "socks5h":
	default:
		return nil, fmt.Errorf("schéma %q non pris en charge (http, https, socks5)", u.Scheme)
	}
	if u.Hostname() == "" {
		return nil, errors.New("hôte absent")
	}
	return u, nil
}

// proxyFunc : fonction Proxy du transport, selon l'ordre --proxy > environnement > système > direct.
func proxyFunc(o Options, warn func(string)) (func(*http.Request) (*url.URL, error), error) {
	if o.Proxy != "" {
		u, err := parseProxy(o.Proxy)
		if err != nil {
			return nil, fmt.Errorf("--proxy %s invalide : %v", RedactURL(o.Proxy), err)
		}
		return http.ProxyURL(u), nil
	}
	if raw, name := envProxy("https"); raw != "" {
		hs, err := parseProxy(raw)
		if err != nil {
			return nil, fmt.Errorf("%s=%s invalide : %v", name, RedactURL(raw), err)
		}
		var hp *url.URL // URL http:// (rare : métadonnées GCE) : http_proxy puis all_proxy
		if raw, _ := envProxy("http"); raw != "" {
			hp, _ = parseProxy(raw)
		}
		list := noProxyEnv()
		return func(r *http.Request) (*url.URL, error) {
			if noProxy(r.URL, list) {
				return nil, nil
			}
			if r.URL.Scheme == "http" {
				return hp, nil
			}
			return hs, nil
		}, nil
	}
	p, src := system()
	if p == "" {
		return func(*http.Request) (*url.URL, error) { return nil, nil }, nil
	}
	u, err := parseProxy(p)
	if err != nil {
		warn(fmt.Sprintf("proxy système %s (%s) inutilisable (%v) : connexion directe", RedactURL(p), src, err))
		return func(*http.Request) (*url.URL, error) { return nil, nil }, nil
	}
	return http.ProxyURL(u), nil
}

// ProxyError : réponse non 200 du proxy au CONNECT (tunnel refusé) ; le statut est normalisé (« 407 Proxy
// Authentication Required ») et les méthodes d'authentification demandées sont citées.
type ProxyError struct {
	Proxy  string // hôte:port du proxy
	Code   int
	Status string
	Auth   []string // Proxy-Authenticate : Negotiate, NTLM, Basic...
}

func (e *ProxyError) Error() string {
	s := "le proxy " + e.Proxy + " refuse le tunnel : " + e.Status
	if len(e.Auth) > 0 {
		s += " (Proxy-Authenticate : " + strings.Join(e.Auth, ", ") + ")"
	}
	return s
}

func onProxyConnect(_ context.Context, proxy *url.URL, _ *http.Request, resp *http.Response) error {
	if resp.StatusCode == http.StatusOK {
		return nil
	}
	e := &ProxyError{Proxy: proxy.Host, Code: resp.StatusCode, Status: resp.Status}
	if t := http.StatusText(resp.StatusCode); t != "" {
		e.Status = fmt.Sprintf("%d %s", resp.StatusCode, t)
	}
	for _, v := range resp.Header.Values("Proxy-Authenticate") {
		s, _, _ := strings.Cut(strings.TrimSpace(v), " ")
		dup := s == ""
		for _, a := range e.Auth {
			dup = dup || strings.EqualFold(a, s)
		}
		if !dup {
			e.Auth = append(e.Auth, s)
		}
	}
	return e
}

// ------------------------------------------------------------------ délais

// idleConn : délai d'inactivité par lecture (timeout de requests) : chaque Read doit recevoir des données
// dans le délai. Écrire (envoyer une requête) repousse aussi l'échéance de la lecture en attente : la boucle
// de lecture de net/http attend déjà sur une connexion inactive du pool, la réponse doit avoir tout le délai.
type idleConn struct {
	net.Conn
	timeout time.Duration
}

func (c *idleConn) Read(b []byte) (int, error) {
	_ = c.Conn.SetReadDeadline(time.Now().Add(c.timeout))
	return c.Conn.Read(b)
}

func (c *idleConn) Write(b []byte) (int, error) {
	_ = c.Conn.SetReadDeadline(time.Now().Add(c.timeout))
	return c.Conn.Write(b)
}

// ------------------------------------------------------------------ AC d'entreprise

var caEnv = []string{"REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "SSL_CERT_FILE"}

var (
	errUnreadable = errors.New("fichier illisible")
	errNoCert     = errors.New("aucun certificat lisible")
)

// readCerts : certificats d'un fichier PEM (UTF-8, avec ou sans BOM, ou UTF-16 d'un « Out-File » PowerShell) ou
// DER (.cer binaire, éventuellement plusieurs à la suite).
func readCerts(path string) ([]*x509.Certificate, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, errUnreadable
	}
	text := b
	if len(b) >= 2 && (b[0] == 0xFF && b[1] == 0xFE || b[0] == 0xFE && b[1] == 0xFF) {
		u := make([]uint16, (len(b)-2)/2)
		for i := range u {
			lo, hi := b[2+2*i], b[3+2*i]
			if b[0] == 0xFE {
				lo, hi = hi, lo
			}
			u[i] = uint16(lo) | uint16(hi)<<8
		}
		text = []byte(string(utf16.Decode(u)))
	}
	if len(text) >= 3 && text[0] == 0xEF && text[1] == 0xBB && text[2] == 0xBF {
		text = text[3:]
	}
	var certs []*x509.Certificate
	for rest := text; ; {
		var blk *pem.Block
		if blk, rest = pem.Decode(rest); blk == nil {
			break
		}
		if blk.Type == "CERTIFICATE" {
			if c, err := x509.ParseCertificate(blk.Bytes); err == nil {
				certs = append(certs, c)
			}
		}
	}
	if len(certs) == 0 {
		if cs, err := x509.ParseCertificates(b); err == nil {
			certs = cs
		}
	}
	if len(certs) == 0 {
		return nil, errNoCert
	}
	return certs, nil
}

// caPool : magasin du système + AC de --ca-file, sinon de la première variable d'AC utilisable. Un fichier
// inutilisable est signalé (Warn : « <VAR>=<valeur> : fichier illisible, variable ignorée » ou « ... : aucun
// certificat lisible, variable ignorée », comme check_ca_env Python) et ignoré ; une variable inutilisable est
// retirée de l'environnement (sous Unix, SSL_CERT_FILE remplace sinon le magasin du système de Go).
func caPool(o Options, warn func(string)) *x509.CertPool {
	var certs []*x509.Certificate
	if o.CAFile != "" {
		cs, err := readCerts(o.CAFile)
		if err != nil {
			warn(fmt.Sprintf("--ca-file=%s : %v, variable ignorée", o.CAFile, err))
		}
		certs = cs
	}
	for _, k := range caEnv {
		v := os.Getenv(k)
		if v == "" {
			continue
		}
		cs, err := readCerts(v)
		if err != nil {
			warn(fmt.Sprintf("%s=%s : %v, variable ignorée", k, v, err))
			os.Unsetenv(k)
			continue
		}
		if certs == nil {
			certs = cs
		}
	}
	if certs == nil {
		return nil
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	for _, c := range certs {
		pool.AddCert(c)
	}
	return pool
}

// ------------------------------------------------------------------ client

// New : client HTTP configuré. Erreur seulement pour un proxy explicite ou d'environnement invalide.
func New(o Options) (*http.Client, error) {
	warn := o.Warn
	if warn == nil {
		warn = func(string) {}
	}
	proxy, err := proxyFunc(o, warn)
	if err != nil {
		return nil, err
	}
	t := o.Timeout
	if t <= 0 {
		t = 60 * time.Second
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = proxy
	d := &net.Dialer{Timeout: t, KeepAlive: 30 * time.Second}
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := d.DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		return &idleConn{Conn: c, timeout: t}, nil
	}
	tr.TLSHandshakeTimeout = t
	tr.ResponseHeaderTimeout = t
	// connexions inactives fermées par le pool avant l'échéance de lecture de idleConn
	tr.IdleConnTimeout = min(90*time.Second, t/2)
	tr.MaxIdleConnsPerHost = 16
	tr.OnProxyConnectResponse = onProxyConnect
	if o.UserAgent != "" {
		tr.ProxyConnectHeader = http.Header{"User-Agent": {o.UserAgent}}
	}
	tc := &tls.Config{MinVersion: tls.VersionTLS12}
	if o.Insecure {
		tc.InsecureSkipVerify = true
	} else {
		tc.RootCAs = caPool(o, warn)
	}
	tr.TLSClientConfig = tc
	return &http.Client{Transport: tr}, nil
}
