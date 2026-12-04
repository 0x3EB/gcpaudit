package auth

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// ------------------------------------------------------------------ outils de test

// call : requête reçue par le faux Google (URL d'origine, avant routage vers 127.0.0.1).
type call struct {
	method, url string
	hdr         http.Header
	body        []byte
}

// fakeGoogle : serveur local qui reçoit toutes les requêtes d'un client routé (rien ne part vers Google).
type fakeGoogle struct {
	*httptest.Server
	mu    sync.Mutex
	calls []call
}

func newGoogle(t *testing.T, h func(c call) (int, string)) *fakeGoogle {
	g := &fakeGoogle{}
	g.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		u := r.Header.Get("X-Orig-URL")
		if u == "" {
			u = r.URL.String()
		}
		c := call{r.Method, u, r.Header.Clone(), b}
		g.mu.Lock()
		g.calls = append(g.calls, c)
		g.mu.Unlock()
		code, resp := h(c)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		io.WriteString(w, resp)
	}))
	t.Cleanup(g.Close)
	return g
}

func (g *fakeGoogle) all() []call {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]call(nil), g.calls...)
}

type routeAll struct {
	target *url.URL
	tr     http.RoundTripper
}

func (r routeAll) RoundTrip(req *http.Request) (*http.Response, error) {
	r2 := req.Clone(req.Context())
	r2.Header.Set("X-Orig-URL", req.URL.String())
	r2.URL.Scheme, r2.URL.Host, r2.Host = r.target.Scheme, r.target.Host, ""
	return r.tr.RoundTrip(r2)
}

// client : client HTTP dont toutes les requêtes (oauth2, iamcredentials, tokeninfo...) arrivent au faux Google.
func (g *fakeGoogle) client() *http.Client {
	u, _ := url.Parse(g.URL)
	return &http.Client{Transport: routeAll{u, &http.Transport{DisableKeepAlives: true}}}
}

// isolate : aucun identifiant réel (HOME, APPDATA, CLOUDSDK_CONFIG temporaires), aucun accès au vrai serveur
// de métadonnées (GCE_METADATA_HOST vers un port fermé). Renvoie le dossier de configuration gcloud.
func isolate(t *testing.T) string {
	d := t.TempDir()
	cfg := filepath.Join(d, "gcloud")
	if err := os.MkdirAll(cfg, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", d)
	t.Setenv("APPDATA", d)
	t.Setenv("CLOUDSDK_CONFIG", cfg)
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", "")
	t.Setenv("GCE_METADATA_HOST", "127.0.0.1:1")
	return cfg
}

func fastRetries(t *testing.T) {
	d := retryDelay
	retryDelay = func(int) time.Duration { return 0 }
	t.Cleanup(func() { retryDelay = d })
}

func writeFile(t *testing.T, p, s string) string {
	if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func jwtClaims(t *testing.T, assertion string) map[string]any {
	parts := strings.Split(assertion, ".")
	if len(parts) != 3 {
		t.Fatalf("assertion JWT illisible : %q", assertion)
	}
	b, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var cl map[string]any
	_ = json.Unmarshal(b, &cl)
	return cl
}

// ------------------------------------------------------------------ --oauth-client

func TestLoadOAuthClientConsoleFiles(t *testing.T) {
	d := t.TempDir()
	// fichiers tels que téléchargés de la console (redirect_uris / javascript_origins en tableaux)
	installed := writeFile(t, filepath.Join(d, "client_secret_123.apps.googleusercontent.com.json"),
		`{"installed":{"client_id":"123-abc.apps.googleusercontent.com","project_id":"mon-projet",`+
			`"auth_uri":"https://accounts.google.com/o/oauth2/auth","token_uri":"https://oauth2.googleapis.com/token",`+
			`"auth_provider_x509_cert_url":"https://www.googleapis.com/oauth2/v1/certs","client_secret":"GOCSPX-abc",`+
			`"redirect_uris":["http://localhost"]}}`)
	web := writeFile(t, filepath.Join(d, "web.json"),
		`{"web":{"client_id":"456-web.apps.googleusercontent.com","project_id":"p","auth_uri":"https://accounts.google.com/o/oauth2/auth",`+
			`"token_uri":"https://oauth2.googleapis.com/token","client_secret":"GOCSPX-web",`+
			`"redirect_uris":["http://localhost:8085/"],"javascript_origins":["http://localhost:8085"]}}`)
	flat := writeFile(t, filepath.Join(d, "flat.json"), `{"client_id":"789-flat","client_secret":"s"}`)
	for spec, want := range map[string]OAuthClient{
		installed: {"123-abc.apps.googleusercontent.com", "GOCSPX-abc"},
		web:       {"456-web.apps.googleusercontent.com", "GOCSPX-web"},
		flat:      {"789-flat", "s"},
		"":        GcloudClient,
		"gcloud":  GcloudClient,
	} {
		if c, err := LoadOAuthClient(spec); err != nil || c != want {
			t.Errorf("%s -> %+v, %v", spec, c, err)
		}
	}
	for _, spec := range []string{
		writeFile(t, filepath.Join(d, "sans-id.json"), `{"installed":{"project_id":"p","redirect_uris":["http://localhost"]}}`),
		writeFile(t, filepath.Join(d, "pas-json.json"), "pas du JSON"),
		filepath.Join(d, "absent.json"),
	} {
		if _, err := LoadOAuthClient(spec); err == nil || !strings.Contains(err.Error(), "--oauth-client") {
			t.Errorf("%s : erreur attendue, %v", spec, err)
		}
	}
}

// ------------------------------------------------------------------ ADC

func TestGcloudConfigDir(t *testing.T) {
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	home := func() (string, error) { return "/home/x", nil }
	for _, c := range []struct {
		goos string
		env  map[string]string
		want string
	}{
		{"windows", map[string]string{"APPDATA": `C:\Users\x\AppData\Roaming`}, `C:\Users\x\AppData\Roaming\gcloud`},
		{"windows", map[string]string{"APPDATA": "", "SystemDrive": "D:"}, `D:\gcloud`}, // %APPDATA% vide
		{"windows", map[string]string{}, `C:\gcloud`},
		{"windows", map[string]string{"APPDATA": `C:\A`, "CLOUDSDK_CONFIG": `E:\cfg`}, `E:\cfg`},
		{"linux", map[string]string{}, filepath.Join("/home/x", ".config", "gcloud")},
		{"linux", map[string]string{"CLOUDSDK_CONFIG": "/etc/gcloud-cfg"}, "/etc/gcloud-cfg"},
	} {
		if got := configDir(c.goos, env(c.env), home); got != c.want {
			t.Errorf("%s %v -> %q, attendu %q", c.goos, c.env, got, c.want)
		}
	}
	// HOME introuvable : pas de chemin relatif au dossier courant
	if got := configDir("linux", env(nil), func() (string, error) { return "", errors.New("pas de HOME") }); got != "" {
		t.Fatal(got)
	}
}

func TestADCDiscovery(t *testing.T) {
	cfg := isolate(t)
	g := newGoogle(t, func(c call) (int, string) { return 200, `{"access_token":"ya29.adc","expires_in":3600}` })
	adc := writeFile(t, filepath.Join(cfg, "application_default_credentials.json"),
		`{"type":"authorized_user","client_id":"c","client_secret":"s","refresh_token":"1//r","quota_project_id":"perso"}`)
	// CLOUDSDK_CONFIG pris en compte
	if got := ADCFile(); got != adc {
		t.Fatalf("ADCFile = %q", got)
	}
	r, err := Build(Options{Mode: "adc", HTTP: g.client()})
	if err != nil || r.QuotaProject != "perso" {
		t.Fatal(r, err)
	}
	if tok, err := r.Tokens.Token(); err != nil || tok != "ya29.adc" {
		t.Fatal(tok, err)
	}
	// GOOGLE_APPLICATION_CREDENTIALS vers un fichier absent : erreur (google-auth), pas de repli sur les ADC gcloud
	missing := filepath.Join(t.TempDir(), "absent.json")
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", missing)
	n := len(g.all())
	if _, err := Build(Options{Mode: "adc", HTTP: g.client()}); err == nil || !strings.Contains(err.Error(), missing) {
		t.Fatal("repli silencieux sur une autre identité :", err)
	}
	if len(g.all()) != n {
		t.Fatal("aucune requête attendue")
	}
	// GOOGLE_APPLICATION_CREDENTIALS existant : prioritaire
	sa := writeFile(t, filepath.Join(t.TempDir(), "autre.json"), `{"type":"authorized_user","client_id":"c2","refresh_token":"1//r2"}`)
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", sa)
	if got := ADCFile(); got != sa {
		t.Fatal(got)
	}
	if r, err := Build(Options{Mode: "adc", HTTP: g.client()}); err != nil || r.QuotaProject != "" {
		t.Fatal(r, err)
	}
}

func TestMetadataServer(t *testing.T) {
	isolate(t)
	t.Setenv("GCE_METADATA_HOST", "")
	if h := metadataHost(); h != "169.254.169.254" { // jamais metadata.google.internal (requête DNS)
		t.Fatal(h)
	}
	var google atomic.Bool
	var mu sync.Mutex
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		got = append(got, fmt.Sprintf("%s flavor=%s ua=%s", r.URL.RequestURI(), r.Header.Get("Metadata-Flavor"), r.UserAgent()))
		mu.Unlock()
		if google.Load() {
			w.Header().Set("Metadata-Flavor", "Google")
		}
		if r.URL.Path == "/computeMetadata/v1/instance/service-accounts/default/token" {
			io.WriteString(w, `{"access_token":"ya29.vm","expires_in":3599,"token_type":"Bearer"}`)
			return
		}
		io.WriteString(w, "computeMetadata/\n")
	}))
	defer srv.Close()
	t.Setenv("GCE_METADATA_HOST", strings.TrimPrefix(srv.URL, "http://"))
	// réponse sans « Metadata-Flavor: Google » : ce n'est pas un serveur de métadonnées
	if _, err := Build(Options{Mode: "adc"}); err == nil || !strings.Contains(err.Error(), "Aucune ADC") {
		t.Fatal("serveur sans Metadata-Flavor accepté :", err)
	}
	google.Store(true)
	r, err := Build(Options{Mode: "adc", ReadonlyScope: true})
	if err != nil {
		t.Fatal(err)
	}
	if tok, err := r.Tokens.Token(); err != nil || tok != "ya29.vm" {
		t.Fatal(tok, err)
	}
	mu.Lock()
	seen := append([]string(nil), got...)
	mu.Unlock()
	want := []string{"/ flavor=Google", "/ flavor=Google",
		"/computeMetadata/v1/instance/service-accounts/default/token?scopes=https%3A%2F%2Fwww.googleapis.com%2Fauth%2Fcloud-platform.read-only flavor=Google"}
	if len(seen) != len(want) {
		t.Fatalf("requêtes : %q", seen)
	}
	for i := range want {
		// sonde puis un seul jeton ; User-Agent de gcpaudit non envoyé au serveur de métadonnées
		if !strings.HasPrefix(seen[i], want[i]+" ua=") || strings.Contains(seen[i], "ua="+UserAgent) {
			t.Fatalf("requête %d : %q, attendu %q", i, seen[i], want[i])
		}
	}
	// jeton servi sans Metadata-Flavor : refusé
	google.Store(false)
	r.Tokens.InvalidateToken("ya29.vm")
	if _, err := r.Tokens.Token(); err == nil {
		t.Fatal("jeton sans Metadata-Flavor accepté")
	}
}

// ------------------------------------------------------------------ points d'accès de jetons

func TestTokenEndpointRetries(t *testing.T) {
	fastRetries(t)
	defer func(ua string) { UserAgent = ua }(UserAgent)
	UserAgent = "gcpaudit/test"
	serve := func(codes ...int) (*httptest.Server, *atomic.Int32) {
		var n atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			i := int(n.Add(1)) - 1
			if r.UserAgent() != "gcpaudit/test" {
				w.WriteHeader(418)
				return
			}
			if i < len(codes) {
				w.WriteHeader(codes[i])
				io.WriteString(w, `{"error":"temporarily_unavailable"}`)
				return
			}
			io.WriteString(w, `{"access_token":"ya29.ok","expires_in":3600}`)
		}))
		t.Cleanup(srv.Close)
		return srv, &n
	}
	// 503 puis 502 : succès à la 3e tentative
	srv, n := serve(503, 502)
	if tr, err := postForm(srv.Client(), srv.URL, url.Values{"grant_type": {"refresh_token"}}); err != nil || tr.AccessToken != "ya29.ok" || n.Load() != 3 {
		t.Fatal(tr, err, n.Load())
	}
	for _, code := range []int{408, 429, 500, 504} {
		srv, n = serve(code)
		if _, err := postForm(srv.Client(), srv.URL, url.Values{}); err != nil || n.Load() != 2 {
			t.Fatal(code, err, n.Load())
		}
	}
	// 3 échecs : abandon, erreur non définitive
	srv, n = serve(500, 500, 500, 500)
	if _, err := postForm(srv.Client(), srv.URL, url.Values{}); err == nil || n.Load() != 3 || IsPermanent(err) || !strings.Contains(err.Error(), "HTTP 500") {
		t.Fatal(err, n.Load())
	}
	// connexion coupée deux fois puis réponse
	var m atomic.Int32
	flaky := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if m.Add(1) <= 2 {
			c, _, _ := w.(http.Hijacker).Hijack()
			c.Close()
			return
		}
		io.WriteString(w, `{"access_token":"ya29.net","expires_in":3600}`)
	}))
	defer flaky.Close()
	hc := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	if tr, err := postForm(hc, flaky.URL, url.Values{}); err != nil || tr.AccessToken != "ya29.net" || m.Load() != 3 {
		t.Fatal(tr, err, m.Load())
	}
	// point d'accès injoignable : message réseau après 3 tentatives
	dead := httptest.NewServer(http.NotFoundHandler())
	deadURL := dead.URL
	dead.Close()
	if _, err := postForm(hc, deadURL, url.Values{}); err == nil || !strings.Contains(err.Error(), "impossible de joindre "+strings.TrimPrefix(deadURL, "http://")) {
		t.Fatal(err)
	}
}

func TestTokenEndpointDefinitiveErrors(t *testing.T) {
	fastRetries(t)
	for body, want := range map[string]string{
		`{"error":"invalid_grant","error_description":"Token has been expired or revoked."}`:                                                                                           "invalid_grant: Token has been expired or revoked.",
		`{"error":"invalid_grant","error_description":"reauth related error (invalid_rapt)","error_uri":"https://support.google.com/a/answer/9368756","error_subtype":"invalid_rapt"}`: "invalid_grant: reauth related error (invalid_rapt)",
		`{"error":"invalid_grant","error_subtype":"invalid_rapt"}`:                                                                                                                     "invalid_grant (invalid_rapt)",
		`{"error":{"code":400,"message":"Request contains an invalid argument.","status":"INVALID_ARGUMENT"}}`:                                                                         "Request contains an invalid argument.",
	} {
		var n atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n.Add(1)
			w.WriteHeader(400)
			io.WriteString(w, body)
		}))
		// rafraîchissement : texte du serveur dans l'erreur (le client HTTP y reconnaît la fin de session), pas de relance
		s := &Source{fetch: refreshTokenSource(srv.Client(), GcloudClient, "1//r", srv.URL)}
		for i := 0; i < 5; i++ {
			if _, err := s.Token(); err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "HTTP 400") || !IsPermanent(err) {
				t.Fatalf("%s -> %v", body, err)
			}
		}
		// refus mémorisé : une seule requête (pas une par appel d'API), plus de rafraîchissement sur 401
		if n.Load() != 1 || s.Invalidate() {
			t.Fatalf("%d requêtes, Invalidate=%v", n.Load(), s.Invalidate())
		}
		srv.Close()
	}
}

func TestIntrospectUserAgent(t *testing.T) {
	defer func(ua string) { UserAgent = ua }(UserAgent)
	UserAgent = "gcpaudit/9.9"
	var ua, auth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ua = r.UserAgent()
		u, p, _ := r.BasicAuth()
		auth = u + ":" + p
		io.WriteString(w, `{"active":true,"username":"principal://iam.googleapis.com/locations/global/workforcePools/p/subject/jdoe"}`)
	}))
	defer srv.Close()
	who := introspect(srv.Client(), srv.URL, GcloudClient, "sts.x")
	if !strings.HasSuffix(who, "/subject/jdoe") || ua != "gcpaudit/9.9" || auth != GcloudClient.ID+":"+GcloudClient.Secret {
		t.Fatal(who, ua, auth)
	}
}

// ------------------------------------------------------------------ source de jetons

func TestSourceExpiredNotRefreshable(t *testing.T) {
	s := &Source{tok: "ya29.vieux", exp: time.Now().Add(-time.Minute)} // navigateur / workforce sans refresh token
	if _, err := s.Token(); err == nil || !strings.Contains(err.Error(), "jeton expiré (non rafraîchissable)") || !IsPermanent(err) {
		t.Fatal("jeton expiré réutilisé :", err)
	}
	if s.Invalidate() {
		t.Fatal("Invalidate : rien pour rafraîchir")
	}
	if tok, err := (&Source{tok: "ya29.ok", exp: time.Now().Add(time.Hour)}).Token(); err != nil || tok != "ya29.ok" {
		t.Fatal(tok, err)
	}
	if tok, err := (&Source{tok: "ya29.brut"}).Token(); err != nil || tok != "ya29.brut" { // --token : expiration inconnue
		t.Fatal(tok, err)
	}
}

func TestInvalidateConcurrent401(t *testing.T) {
	var n atomic.Int32
	s := &Source{fetch: func() (string, time.Time, error) {
		time.Sleep(50 * time.Millisecond)
		return fmt.Sprintf("t%d", n.Add(1)), time.Now().Add(time.Hour), nil
	}}
	if tok, _ := s.Token(); tok != "t1" {
		t.Fatal(tok)
	}
	s.mu.Lock()
	s.got = time.Now().Add(-time.Minute) // t1 obtenu il y a une minute
	s.mu.Unlock()
	// 8 réponses 401 simultanées pour des requêtes parties avec t1
	var wg sync.WaitGroup
	toks := make([]string, 8)
	for i := range toks {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if !s.Invalidate() {
				t.Error("Invalidate")
			}
			toks[i], _ = s.Token()
		}(i)
	}
	wg.Wait()
	if n.Load() != 2 {
		t.Fatalf("%d rafraîchissements pour 8 réponses 401 simultanées (1 attendu)", n.Load()-1)
	}
	for _, tok := range toks {
		if tok != "t2" {
			t.Fatal(toks)
		}
	}
	// variante exacte : un jeton déjà renouvelé n'est pas effacé
	if !s.InvalidateToken("t1") {
		t.Fatal("InvalidateToken")
	}
	if tok, _ := s.Token(); tok != "t2" || n.Load() != 2 {
		t.Fatal(tok, n.Load())
	}
	s.InvalidateToken("t2")
	if tok, _ := s.Token(); tok != "t3" {
		t.Fatal(tok)
	}
}

// ------------------------------------------------------------------ impersonation

func saKeyFile(t *testing.T, email string) string {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	b, _ := json.Marshal(map[string]string{"type": "service_account", "client_email": email,
		"private_key": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), "private_key_id": "1",
		"token_uri": TokenURI})
	return writeFile(t, filepath.Join(t.TempDir(), "cle.json"), string(b))
}

// googleTokens : oauth2 (JWT ou refresh token) et iamcredentials generateAccessToken.
func googleTokens(c call) (int, string) {
	switch {
	case c.url == TokenURI:
		return 200, `{"access_token":"ya29.source","expires_in":3600}`
	case strings.HasPrefix(c.url, "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/") &&
		strings.HasSuffix(c.url, ":generateAccessToken"):
		return 200, `{"accessToken":"ya29.cible","expireTime":"2099-01-01T00:00:00Z"}`
	}
	return 404, `{"error":"inattendu"}`
}

func TestImpersonationSourceScope(t *testing.T) {
	isolate(t)
	g := newGoogle(t, googleTokens)
	kf := saKeyFile(t, "source@proj.iam.gserviceaccount.com")
	// --impersonate avec espaces (TrimSpace) ; --readonly-scope : portée du jeton cible seulement
	r, err := Build(Options{Mode: "key", KeyFile: kf, Impersonate: "  cible@proj.iam.gserviceaccount.com \r\n",
		ReadonlyScope: true, HTTP: g.client()})
	if err != nil {
		t.Fatal(err)
	}
	if tok, err := r.Tokens.Token(); err != nil || tok != "ya29.cible" || r.Email != "cible@proj.iam.gserviceaccount.com" {
		t.Fatal(tok, err, r.Email)
	}
	calls := g.all()
	if len(calls) != 2 {
		t.Fatalf("%d requêtes", len(calls))
	}
	form, _ := url.ParseQuery(string(calls[0].body))
	if cl := jwtClaims(t, form.Get("assertion")); cl["scope"] != ScopeIAM || cl["iss"] != "source@proj.iam.gserviceaccount.com" {
		t.Fatalf("jeton source : portée %v (attendu %s, comme google-auth)", cl["scope"], ScopeIAM)
	}
	gen := calls[1]
	var body struct {
		Scope    []string `json:"scope"`
		Lifetime string   `json:"lifetime"`
	}
	_ = json.Unmarshal(gen.body, &body)
	if gen.url != "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/cible@proj.iam.gserviceaccount.com:generateAccessToken" ||
		gen.hdr.Get("Authorization") != "Bearer ya29.source" || len(body.Scope) != 1 || body.Scope[0] != ScopeRO ||
		body.Lifetime != "3600s" || gen.hdr.Get("x-goog-user-project") != "" {
		t.Fatalf("generateAccessToken : %s %v %s", gen.url, gen.hdr, gen.body)
	}
	for _, c := range calls {
		if c.hdr.Get("User-Agent") != UserAgent {
			t.Fatalf("User-Agent %q sur %s", c.hdr.Get("User-Agent"), c.url)
		}
	}
	// sans impersonation : la portée demandée s'applique au jeton du compte de service
	r, err = Build(Options{Mode: "key", KeyFile: kf, ReadonlyScope: true, HTTP: g.client()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Tokens.Token(); err != nil {
		t.Fatal(err)
	}
	calls = g.all()
	form, _ = url.ParseQuery(string(calls[len(calls)-1].body))
	if cl := jwtClaims(t, form.Get("assertion")); cl["scope"] != ScopeRO {
		t.Fatal(cl["scope"])
	}
}

func TestImpersonationQuotaNotPropagated(t *testing.T) {
	cfg := isolate(t)
	g := newGoogle(t, googleTokens)
	writeFile(t, filepath.Join(cfg, "application_default_credentials.json"),
		`{"type":"authorized_user","client_id":"c","client_secret":"s","refresh_token":"1//r","quota_project_id":"perso-quota"}`)
	r, err := Build(Options{Mode: "impersonate", Impersonate: "sa@cible.iam.gserviceaccount.com", HTTP: g.client()})
	if err != nil {
		t.Fatal(err)
	}
	// appels d'API avec le jeton du compte de service : pas de quota project hérité des ADC (comme Python)
	if r.QuotaProject != "" || strings.Contains(r.Desc, "quota") || r.Email != "sa@cible.iam.gserviceaccount.com" {
		t.Fatalf("%+v", r)
	}
	if tok, err := r.Tokens.Token(); err != nil || tok != "ya29.cible" {
		t.Fatal(tok, err)
	}
	calls := g.all()
	if len(calls) != 2 || calls[0].url != TokenURI {
		t.Fatalf("%d requêtes", len(calls))
	}
	// generateAccessToken porte le quota project des identifiants source (google-auth : source_credentials.apply)
	if q := calls[1].hdr.Get("x-goog-user-project"); q != "perso-quota" {
		t.Fatalf("generateAccessToken : x-goog-user-project=%q", q)
	}
	var body struct{ Scope []string }
	_ = json.Unmarshal(calls[1].body, &body)
	if len(body.Scope) != 1 || body.Scope[0] != ScopeFull {
		t.Fatal(body)
	}
	// --quota-project explicite : appliqué
	r, err = Build(Options{Mode: "impersonate", Impersonate: "sa@cible.iam.gserviceaccount.com", QuotaProject: "q-flag", HTTP: g.client()})
	if err != nil || r.QuotaProject != "q-flag" || !strings.HasSuffix(r.Desc, "[quota project q-flag]") {
		t.Fatal(r, err)
	}
	// sans impersonation : quota project des ADC appliqué
	r, err = Build(Options{Mode: "adc", HTTP: g.client()})
	if err != nil || r.QuotaProject != "perso-quota" {
		t.Fatal(r, err)
	}
}

func TestImpersonatedServiceAccountADCFile(t *testing.T) {
	cfg := isolate(t)
	g := newGoogle(t, googleTokens)
	writeFile(t, filepath.Join(cfg, "application_default_credentials.json"), `{"type":"impersonated_service_account",`+
		`"service_account_impersonation_url":"https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/cible@p.iam.gserviceaccount.com:generateAccessToken",`+
		`"delegates":["projects/-/serviceAccounts/relais@p.iam.gserviceaccount.com"],"quota_project_id":"q-imp",`+
		`"source_credentials":{"type":"authorized_user","client_id":"c","client_secret":"s","refresh_token":"1//r"}}`)
	r, err := Build(Options{Mode: "adc", HTTP: g.client()})
	if err != nil || r.Email != "cible@p.iam.gserviceaccount.com" || r.QuotaProject != "q-imp" {
		t.Fatal(r, err)
	}
	if tok, err := r.Tokens.Token(); err != nil || tok != "ya29.cible" {
		t.Fatal(tok, err)
	}
	calls := g.all()
	var body struct{ Delegates, Scope []string }
	_ = json.Unmarshal(calls[len(calls)-1].body, &body)
	if len(body.Delegates) != 1 || body.Delegates[0] != "projects/-/serviceAccounts/relais@p.iam.gserviceaccount.com" || body.Scope[0] != ScopeFull {
		t.Fatal(body)
	}
	for _, bad := range []string{
		"http://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/x@p.iam.gserviceaccount.com:generateAccessToken",
		"https://u:p@iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/x@p.iam.gserviceaccount.com:generateAccessToken",
		"https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/:generateAccessToken",
		"https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/x@p.iam.gserviceaccount.com:signBlob",
		"https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/x\n@p:generateAccessToken",
		"",
	} {
		if _, err := parseImpersonationURL(bad); err == nil {
			t.Errorf("URL acceptée : %q", bad)
		}
	}
}

func TestImpersonateValidation(t *testing.T) {
	for _, bad := range []string{"sa@p.iam.gserviceaccount.com&calc", "sa@p.iam\x00.gserviceaccount.com", "\"sa@p.iam.gserviceaccount.com\"", "../x"} {
		if _, err := Build(Options{Mode: "token", Token: "ya29.x", Impersonate: bad}); err == nil || !strings.Contains(err.Error(), "--impersonate") {
			t.Errorf("%q accepté : %v", bad, err)
		}
	}
	r, err := Build(Options{Mode: "token", Token: "ya29.x", Impersonate: " sa@p.iam.gserviceaccount.com\r\n"})
	if err != nil || r.Email != "sa@p.iam.gserviceaccount.com" || !strings.HasSuffix(r.Desc, "-> impersonation sa@p.iam.gserviceaccount.com") {
		t.Fatal(r, err)
	}
}

// ------------------------------------------------------------------ tokeninfo, --readonly-scope, gcloud, navigateur

func TestWhoamiTokeninfoPOST(t *testing.T) {
	g := newGoogle(t, func(c call) (int, string) {
		return 200, `{"azp":"32555940559.apps.googleusercontent.com","email":"auditeur@corp.example","expires_in":3000}`
	})
	r := &Result{Tokens: &Source{tok: "ya29.secret"}}
	if who := Whoami(g.client(), r); who != "auditeur@corp.example" {
		t.Fatal(who)
	}
	calls := g.all()
	if len(calls) != 1 {
		t.Fatal(len(calls))
	}
	c := calls[0]
	if c.method != "POST" || c.url != "https://oauth2.googleapis.com/tokeninfo" || strings.Contains(c.url, "ya29") ||
		c.hdr.Get("Authorization") != "Bearer ya29.secret" || c.hdr.Get("User-Agent") != UserAgent || len(c.body) != 0 {
		t.Fatalf("%s %s %v %q", c.method, c.url, c.hdr, c.body)
	}
}

func TestReadonlyScopeWarning(t *testing.T) {
	isolate(t)
	var logs []string
	logf := func(s string) { logs = append(logs, s) }
	want := "[!] --readonly-scope sans effet en mode token : la portée est fixée par le jeton obtenu " +
		"(lecture seule garantie seulement par les rôles accordés)."
	if _, err := Build(Options{Mode: "token", Token: "ya29.x", ReadonlyScope: true, Log: logf}); err != nil || len(logs) != 1 || logs[0] != want {
		t.Fatalf("%q %v", logs, err)
	}
	logs = nil
	if _, err := Build(Options{Mode: "workforce", ReadonlyScope: true, Log: logf}); err == nil || len(logs) != 1 || !strings.Contains(logs[0], "en mode workforce :") {
		t.Fatalf("%q %v", logs, err)
	}
	logs = nil
	_, _ = Build(Options{Mode: "key", KeyFile: filepath.Join(t.TempDir(), "absent.json"), ReadonlyScope: true, Log: logf})
	_, _ = Build(Options{Mode: "token", Token: "ya29.x", Log: logf})
	if len(logs) != 0 {
		t.Fatalf("avertissement inattendu : %q", logs)
	}
}

func TestGcloudTimeout(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("faux gcloud en script shell")
	}
	isolate(t)
	ok, stuck := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(ok, "gcloud"), []byte("#!/bin/sh\necho ya29.gcloud\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stuck, "gcloud"), []byte("#!/bin/sh\nsleep 30\necho ya29.trop-tard\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", ok+string(os.PathListSeparator)+"/usr/bin:/bin")
	var logs []string
	r, err := Build(Options{Mode: "gcloud", ReadonlyScope: true, Log: func(s string) { logs = append(logs, s) }})
	if err != nil || len(logs) != 1 || !strings.Contains(logs[0], "en mode gcloud :") {
		t.Fatal(err, logs)
	}
	if tok, err := r.Tokens.Token(); err != nil || tok != "ya29.gcloud" {
		t.Fatal(tok, err)
	}
	// gcloud bloqué (et son processus fils, comme python sous gcloud.cmd) : arrêté au bout du délai
	defer func(d, w time.Duration) { gcloudTimeout, gcloudWaitDelay = d, w }(gcloudTimeout, gcloudWaitDelay)
	gcloudTimeout, gcloudWaitDelay = 300*time.Millisecond, 300*time.Millisecond
	t.Setenv("PATH", stuck+string(os.PathListSeparator)+"/usr/bin:/bin")
	start := time.Now()
	_, err = Build(Options{Mode: "gcloud"})
	if err == nil || !strings.Contains(err.Error(), "pas de réponse") || time.Since(start) > 5*time.Second {
		t.Fatal(err, time.Since(start))
	}
}

func TestBrowserCallbackErrorWins(t *testing.T) {
	ts := newTokenServer(t, ScopeFull)
	var page string
	done := make(chan struct{})
	o := Options{Timeout: 10 * time.Second, OpenBrowser: func(link string) error {
		u, _ := url.Parse(link)
		q := u.Query()
		base := strings.Replace(q.Get("redirect_uri"), "localhost", "127.0.0.1", 1)
		go func() {
			defer close(done)
			resp, err := http.Get(base + "?" + url.Values{"code": {"4/abc"}, "error": {"<b>access_denied</b>"},
				"state": {q.Get("state")}}.Encode())
			if err == nil {
				b, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				page = string(b)
			}
		}()
		return nil
	}}
	_, _, _, err := browserLogin(http.DefaultClient, GcloudClient, []string{ScopeFull}, o, "https://accounts.example/auth", ts.URL)
	<-done
	// error présent : refus, même avec un code (comme Python et gcloud) ; page de retour échappée
	if err == nil || !strings.Contains(err.Error(), "access_denied") || ts.posted != nil {
		t.Fatal("code échangé malgré error :", err)
	}
	if strings.Contains(page, "<b>") || !strings.Contains(page, "&lt;b&gt;access_denied&lt;/b&gt;") {
		t.Fatal(page)
	}
}

func TestPermanentErrorContract(t *testing.T) {
	_, err := (&Source{tok: "ya29.x", exp: time.Now().Add(-time.Hour)}).Token()
	// détection par le client HTTP sans importer auth (erreur enveloppée comme httpc.tokenError)
	wrapped := fmt.Errorf("RefreshError: %w", err)
	var p interface{ Permanent() bool }
	if !errors.As(wrapped, &p) || !p.Permanent() || !IsPermanent(wrapped) {
		t.Fatal("refus définitif non détectable :", err)
	}
	// détection textuelle (AUTH_PERMANENT) : « expired »
	if !strings.Contains(err.Error(), "jeton expiré (non rafraîchissable)") || !strings.Contains(err.Error(), "expired") {
		t.Fatal(err)
	}
	if transient := errf("impossible de joindre x"); IsPermanent(transient) || (errors.As(transient, &p) && p.Permanent()) {
		t.Fatal("erreur transitoire marquée définitive")
	}
}

func TestImpersonationDeniedSticky(t *testing.T) {
	isolate(t)
	fastRetries(t)
	g := newGoogle(t, func(c call) (int, string) {
		if c.url == TokenURI {
			return 200, `{"access_token":"ya29.source","expires_in":3600}`
		}
		return 403, `{"error":{"code":403,"message":"Permission 'iam.serviceAccounts.getAccessToken' denied on resource (or it may not exist).","status":"PERMISSION_DENIED"}}`
	})
	r, err := Build(Options{Mode: "key", KeyFile: saKeyFile(t, "source@p.iam.gserviceaccount.com"),
		Impersonate: "cible@p.iam.gserviceaccount.com", HTTP: g.client()})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if _, err := r.Tokens.Token(); err == nil || !IsPermanent(err) || !strings.Contains(err.Error(), "iam.serviceAccounts.getAccessToken") {
			t.Fatal(err)
		}
	}
	// une seule tentative auprès d'iamcredentials (pas une par appel d'API dans les journaux du client)
	n := 0
	for _, c := range g.all() {
		if strings.Contains(c.url, "iamcredentials") {
			n++
		}
	}
	if n != 1 || r.Tokens.Invalidate() {
		t.Fatalf("%d appels generateAccessToken", n)
	}
}

func TestSourceExpiry(t *testing.T) {
	exp := time.Now().Add(time.Hour).Truncate(time.Second)
	var x interface{ Expiry() time.Time } = &Source{tok: "sts.x", exp: exp} // assertion d'interface de la CLI
	if got := x.Expiry(); !got.Equal(exp) {
		t.Fatal(got)
	}
	if got := (&Source{tok: "ya29.brut"}).Expiry(); !got.IsZero() { // --token : inconnue
		t.Fatal(got)
	}
	s := &Source{fetch: func() (string, time.Time, error) { return "t1", exp, nil }}
	if got := s.Expiry(); !got.IsZero() { // pas encore obtenu
		t.Fatal(got)
	}
	if _, err := s.Token(); err != nil || !s.Expiry().Equal(exp) {
		t.Fatal(err, s.Expiry())
	}
	if s.InvalidateToken("t1"); !s.Expiry().IsZero() { // invalidé
		t.Fatal(s.Expiry())
	}
}
