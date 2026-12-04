package auth

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type tokenServer struct {
	*httptest.Server
	posted url.Values
	scope  string
}

func newTokenServer(t *testing.T, scope string) *tokenServer {
	ts := &tokenServer{scope: scope}
	ts.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		ts.posted = r.PostForm
		claims := base64.RawURLEncoding.EncodeToString([]byte(`{"email":"auditeur@corp.example"}`))
		json.NewEncoder(w).Encode(map[string]any{"access_token": "ya29.test", "refresh_token": "1//rt", "expires_in": 3599,
			"scope": ts.scope, "id_token": "e30." + claims + ".sig"})
	}))
	t.Cleanup(ts.Close)
	return ts
}

func login(t *testing.T, ts *tokenServer, replies func(q url.Values) []url.Values) (*Source, string, bool, url.Values, []int, error) {
	var query url.Values
	var codes []int
	done := make(chan struct{})
	o := Options{Timeout: 10 * time.Second, OpenBrowser: func(link string) error {
		u, _ := url.Parse(link)
		query = u.Query()
		base := strings.Replace(query.Get("redirect_uri"), "localhost", "127.0.0.1", 1)
		go func() {
			defer close(done)
			for _, r := range replies(query) {
				resp, err := http.Get(base + "?" + r.Encode())
				if err == nil {
					codes = append(codes, resp.StatusCode)
					resp.Body.Close()
				}
			}
		}()
		return nil
	}}
	scopes := append([]string{ScopeFull}, ScopeID...)
	src, email, rt, err := browserLogin(http.DefaultClient, GcloudClient, scopes, o, "https://accounts.example/auth", ts.URL)
	<-done
	return src, email, rt, query, codes, err
}

func TestBrowserLoginPKCE(t *testing.T) {
	ts := newTokenServer(t, ScopeFull+" openid https://www.googleapis.com/auth/userinfo.email")
	src, email, rt, q, codes, err := login(t, ts, func(q url.Values) []url.Values {
		return []url.Values{{"code": {"x"}, "state": {"forged"}}, {"code": {"4/abc"}, "state": {q.Get("state")}}}
	})
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(codes) != "[400 200]" {
		t.Fatalf("codes %v", codes)
	}
	sum := sha256.Sum256([]byte(ts.posted.Get("code_verifier")))
	if base64.RawURLEncoding.EncodeToString(sum[:]) != q.Get("code_challenge") || q.Get("code_challenge_method") != "S256" {
		t.Fatal("PKCE")
	}
	if ts.posted.Get("code") != "4/abc" || ts.posted.Get("grant_type") != "authorization_code" || q.Get("access_type") != "offline" {
		t.Fatal(ts.posted, q)
	}
	if !strings.HasPrefix(q.Get("redirect_uri"), "http://localhost:") {
		t.Fatal(q.Get("redirect_uri"))
	}
	tok, _ := src.Token()
	if tok != "ya29.test" || email != "auditeur@corp.example" || !rt || !src.Invalidate() {
		t.Fatal(tok, email, rt)
	}
}

func TestBrowserLoginDeniedAndScope(t *testing.T) {
	ts := newTokenServer(t, "openid email")
	_, _, _, _, _, err := login(t, ts, func(q url.Values) []url.Values {
		return []url.Values{{"error": {"access_denied"}, "state": {q.Get("state")}}}
	})
	if err == nil || !strings.Contains(err.Error(), "access_denied") {
		t.Fatal(err)
	}
	_, _, _, _, _, err = login(t, ts, func(q url.Values) []url.Values {
		return []url.Values{{"code": {"4/abc"}, "state": {q.Get("state")}}}
	})
	if err == nil || !strings.Contains(err.Error(), "cloud-platform") {
		t.Fatal(err)
	}
}

func TestServiceAccountJWT(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	var claims map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.PostForm.Get("grant_type") != "urn:ietf:params:oauth:grant-type:jwt-bearer" {
			w.WriteHeader(400)
			return
		}
		parts := strings.Split(r.PostForm.Get("assertion"), ".")
		sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
		sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
		if rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, sum[:], sig) != nil {
			w.WriteHeader(401)
			return
		}
		b, _ := base64.RawURLEncoding.DecodeString(parts[1])
		_ = json.Unmarshal(b, &claims)
		json.NewEncoder(w).Encode(map[string]any{"access_token": "ya29.sa", "expires_in": 3600})
	}))
	defer srv.Close()
	kf := filepath.Join(t.TempDir(), "k.json")
	b, _ := json.Marshal(map[string]string{"type": "service_account", "client_email": "a@x.iam.gserviceaccount.com",
		"private_key": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), "private_key_id": "1",
		"token_uri": srv.URL})
	os.WriteFile(kf, b, 0o600)
	r, err := Build(Options{Mode: "key", KeyFile: kf, ReadonlyScope: true})
	if err != nil {
		t.Fatal(err)
	}
	tok, err := r.Tokens.Token()
	if err != nil || tok != "ya29.sa" {
		t.Fatal(tok, err)
	}
	if claims["iss"] != "a@x.iam.gserviceaccount.com" || claims["scope"] != ScopeRO || claims["aud"] != srv.URL {
		t.Fatal(claims)
	}
	if r.Desc != "clé de compte de service (a@x.iam.gserviceaccount.com)" || Whoami(nil, r) != "a@x.iam.gserviceaccount.com" {
		t.Fatal(r.Desc)
	}
}

func TestRawTokenNotRefreshable(t *testing.T) {
	r, err := Build(Options{Mode: "token", Token: " ya29.x "})
	if err != nil {
		t.Fatal(err)
	}
	if tok, _ := r.Tokens.Token(); tok != "ya29.x" || r.Tokens.Invalidate() {
		t.Fatal("jeton brut")
	}
	if _, err := Build(Options{Mode: "impersonate"}); err == nil {
		t.Fatal("impersonate sans SA")
	}
}
