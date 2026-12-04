package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// PortStart / PortEnd : plage de ports de retour utilisée par gcloud.
const (
	PortStart = 8085
	PortEnd   = 8184
)

func randURL(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func jwtEmail(idToken string) string {
	parts := strings.Split(idToken, ".")
	if len(parts) < 2 {
		return ""
	}
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return ""
	}
	var c struct{ Email string }
	_ = json.Unmarshal(b, &c)
	return c.Email
}

// flow : paramètres d'un flux OAuth « application installée » (compte Google ou identité fédérée).
type flow struct {
	authURI, tokenURI string
	client            OAuthClient
	scopes            []string
	extra             url.Values // paramètres ajoutés à l'URL d'autorisation (provider_name...)
	basic             bool       // authentification du client par HTTP Basic à l'échange du code (STS)
	optional          []string   // portées dont l'absence n'est pas bloquante
}

// BrowserLogin : connexion d'un compte Google dans le navigateur (accounts.google.com).
func BrowserLogin(hc *http.Client, client OAuthClient, scopes []string, o Options) (*Source, string, bool, error) {
	return browserLogin(hc, client, scopes, o, AuthURI, TokenURI)
}

func browserLogin(hc *http.Client, client OAuthClient, scopes []string, o Options, authURI, tokenURI string) (*Source, string, bool, error) {
	t, err := runFlow(hc, flow{authURI: authURI, tokenURI: tokenURI, client: client, scopes: scopes,
		extra: url.Values{"prompt": {"select_account consent"}}, optional: ScopeID}, o)
	if err != nil {
		return nil, "", false, err
	}
	src := &Source{tok: t.AccessToken, exp: expiry(t.ExpiresIn)}
	if t.RefreshToken != "" {
		src.fetch = refreshTokenSource(hc, client, t.RefreshToken, tokenURI)
	}
	return src, jwtEmail(t.IDToken), t.RefreshToken != "", nil
}

// runFlow : ouvre le navigateur, reçoit le code sur http://localhost:<port>/ (ports 8085-8184 comme gcloud),
// l'échange (PKCE) contre les jetons et vérifie que les portées obligatoires ont été accordées.
func runFlow(hc *http.Client, f flow, o Options) (*tokenResp, error) {
	if o.Log == nil {
		o.Log = func(string) {}
	}
	verifier := randURL(48)
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	state := randURL(24)

	var ln net.Listener
	port := 0
	for p := PortStart; p <= PortEnd; p++ {
		l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p))
		if err == nil {
			ln, port = l, p
			break
		}
	}
	if ln == nil {
		return nil, errf("aucun port local libre entre %d et %d pour recevoir la réponse", PortStart, PortEnd)
	}
	type answer struct {
		code, err string
		failed    bool // paramètre error présent : refus, même accompagné d'un code (comme Python et gcloud)
	}
	got := make(chan answer, 1)
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if !q.Has("code") && !q.Has("error") {
			w.WriteHeader(404) // favicon, etc.
			return
		}
		if q.Get("state") != state { // réponse qui ne vient pas de notre demande : ignorée
			w.WriteHeader(400)
			return
		}
		a := answer{q.Get("code"), q.Get("error"), q.Has("error") || q.Get("code") == ""}
		msg := "Authentification terminée. Tu peux fermer cet onglet et revenir à la console gcpaudit."
		if a.failed {
			msg = fmt.Sprintf("Authentification refusée (%s). Reviens à la console gcpaudit.", html.EscapeString(a.err))
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, "<!DOCTYPE html><meta charset='utf-8'><title>gcpaudit</title><p style='font:16px sans-serif;margin:3em'>%s</p>", msg)
		select {
		case got <- a:
		default:
		}
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()

	redirect := fmt.Sprintf("http://localhost:%d/", port)
	q := url.Values{"client_id": {f.client.ID}, "redirect_uri": {redirect}, "response_type": {"code"},
		"scope": {strings.Join(f.scopes, " ")}, "state": {state}, "code_challenge": {challenge},
		"code_challenge_method": {"S256"}, "access_type": {"offline"}}
	for k, v := range f.extra {
		q[k] = v
	}
	link := f.authURI + "?" + q.Encode()
	o.Log("[*] Connexion : le navigateur va s'ouvrir. S'il ne s'ouvre pas, copie ce lien dans un navigateur de CE poste :")
	o.Log("    " + link)
	if o.OpenBrowser != nil {
		_ = o.OpenBrowser(link)
	}
	timeout := o.Timeout
	if timeout == 0 {
		timeout = 300 * time.Second
	}
	var a answer
	select {
	case a = <-got:
	case <-time.After(timeout):
		return nil, errf("pas de réponse du navigateur en %d s", int(timeout.Seconds()))
	}
	if a.failed {
		return nil, errf("connexion refusée ou annulée : %s", a.err)
	}
	form := url.Values{"code": {a.code}, "redirect_uri": {redirect}, "grant_type": {"authorization_code"},
		"code_verifier": {verifier}}
	var basic *OAuthClient
	if f.basic {
		basic = &f.client
	} else {
		form.Set("client_id", f.client.ID)
		form.Set("client_secret", f.client.Secret)
	}
	t, err := postFormAuth(hc, f.tokenURI, form, basic)
	if err != nil {
		return nil, err
	}
	granted := map[string]bool{}
	gs := t.Scope
	if gs == "" {
		gs = strings.Join(f.scopes, " ")
	}
	for _, s := range strings.Fields(gs) {
		granted[s] = true
	}
	var missing []string
	for _, s := range f.scopes {
		opt := false
		for _, x := range f.optional {
			if s == x {
				opt = true
			}
		}
		if !opt && !granted[s] {
			missing = append(missing, s)
		}
	}
	if len(missing) > 0 {
		return nil, errf("accès non accordé : %s (relancer et cocher l'accès Google Cloud)", strings.Join(missing, ", "))
	}
	return t, nil
}
