package auth

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestParseWorkforce(t *testing.T) {
	want := "locations/global/workforcePools/corp-pool/providers/entra-id"
	for _, in := range []string{
		"https://auth.cloud.google/signin/locations/global/workforcePools/corp-pool/providers/entra-id?continueUrl=https://console.cloud.google/",
		"https://auth.cloud.google/signin/locations%2Fglobal%2FworkforcePools%2Fcorp-pool%2Fproviders%2Fentra-id?x=1",
		" \"//iam.googleapis.com/locations/global/workforcePools/corp-pool/providers/entra-id\" ",
		"locations/global/workforcePools/corp-pool/providers/entra-id",
		// Proofpoint URL Defense v3 et v2
		"https://urldefense.com/v3/__https://auth.cloud.google/signin/locations/global/workforcePools/corp-pool/providers/entra-id?continueUrl=https*3A*2F*2Fconsole.cloud.google*2F__;JSUlJQ!!Ab1Cd2!Ef3Gh4$",
		"https://urldefense.com/v3/__https://auth.cloud.google/signin/locations/global/workforcePools/corp-pool/providers/entra-id__;!!Ab1Cd2!Ef3Gh4$",
		"https://urldefense.proofpoint.com/v2/url?u=https-3A__auth.cloud.google_signin_locations_global_workforcePools_corp-2Dpool_providers_entra-2Did-3FcontinueUrl-3Dhttps-3A__console.cloud.google_&d=DwMFaQ&c=xyz&r=abc&m=def&s=ghi&e=",
	} {
		w, err := ParseWorkforce(in)
		if err != nil || w.Provider != want || w.AuthURL != WFAuthURL || w.TokenURL != WFTokenURL {
			t.Errorf("%q -> %+v, %v", in, w, err)
		}
	}
	if _, err := ParseWorkforce("https://accounts.google.com/x"); err == nil {
		t.Error("fournisseur absent : erreur attendue")
	}
	d := t.TempDir()
	good := filepath.Join(d, "login.json")
	os.WriteFile(good, []byte(`{"type":"external_account_authorized_user_login_config","audience":"//iam.googleapis.com/`+want+
		`","auth_url":"https://auth.cloud.google/authorize","token_url":"https://sts.googleapis.com/v1/oauthtoken",`+
		`"token_info_url":"https://sts.googleapis.com/v1/introspect"}`), 0o600)
	if w, err := ParseWorkforce(good); err != nil || w.Provider != want {
		t.Fatal(w, err)
	}
	evil := filepath.Join(d, "evil.json")
	os.WriteFile(evil, []byte(`{"type":"external_account_authorized_user_login_config","audience":"//iam.googleapis.com/`+want+
		`","token_url":"https://attacker.example/token"}`), 0o600)
	if _, err := ParseWorkforce(evil); err == nil || !strings.Contains(err.Error(), "refusé") {
		t.Fatal("point d'accès non Google accepté", err)
	}
}

func TestWorkforceLogin(t *testing.T) {
	var mu sync.Mutex
	var posts []url.Values
	var basics []string
	sts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		u, p, ok := r.BasicAuth()
		mu.Lock()
		posts = append(posts, r.PostForm)
		basics = append(basics, u+":"+p)
		mu.Unlock()
		if !ok || u != GcloudClient.ID || p != GcloudClient.Secret || r.PostForm.Has("client_secret") {
			w.WriteHeader(401)
			return
		}
		switch r.URL.Path {
		case "/v1/oauthtoken":
			tok := "sts.1"
			if r.PostForm.Get("grant_type") == "refresh_token" {
				tok = "sts.2"
			}
			json.NewEncoder(w).Encode(map[string]any{"access_token": tok, "refresh_token": "rt", "expires_in": 3600,
				"scope": "https://www.googleapis.com/auth/cloud-platform"})
		case "/v1/introspect":
			json.NewEncoder(w).Encode(map[string]any{"active": true,
				"username": "principal://iam.googleapis.com/locations/global/workforcePools/corp-pool/subject/jdoe@corp.example"})
		}
	}))
	defer sts.Close()
	wf := &Workforce{Provider: "locations/global/workforcePools/corp-pool/providers/entra-id",
		AuthURL: "https://auth.example/authorize", TokenURL: sts.URL + "/v1/oauthtoken", TokenInfoURL: sts.URL + "/v1/introspect"}
	var link *url.URL
	done := make(chan struct{})
	o := Options{Timeout: 10 * time.Second, OpenBrowser: func(s string) error {
		link, _ = url.Parse(s)
		q := link.Query()
		go func() {
			defer close(done)
			resp, err := http.Get(strings.Replace(q.Get("redirect_uri"), "localhost", "127.0.0.1", 1) +
				"?code=wf-code&state=" + url.QueryEscape(q.Get("state")))
			if err == nil {
				resp.Body.Close()
			}
		}()
		return nil
	}}
	src, who, rt, err := WorkforceLogin(http.DefaultClient, wf, o)
	<-done
	if err != nil {
		t.Fatal(err)
	}
	q := link.Query()
	if link.Host != "auth.example" || q.Get("provider_name") != wf.Provider || q.Get("client_id") != GcloudClient.ID ||
		q.Get("code_challenge_method") != "S256" || !strings.Contains(q.Get("scope"), "auth/cloud-platform") {
		t.Fatal(link)
	}
	ex := posts[0]
	if ex.Get("grant_type") != "authorization_code" || ex.Get("code") != "wf-code" || ex.Get("code_verifier") == "" ||
		ex.Has("client_id") {
		t.Fatal(ex)
	}
	if tok, _ := src.Token(); tok != "sts.1" || !rt || !strings.HasSuffix(who, "/subject/jdoe@corp.example") {
		t.Fatal(tok, rt, who)
	}
	if !src.Invalidate() {
		t.Fatal("rafraîchissable attendu")
	}
	if tok, err := src.Token(); err != nil || tok != "sts.2" {
		t.Fatal(tok, err)
	}
	if last := posts[len(posts)-1]; last.Get("grant_type") != "refresh_token" || last.Get("refresh_token") != "rt" {
		t.Fatal(last)
	}
	for _, b := range basics {
		if b != GcloudClient.ID+":"+GcloudClient.Secret {
			t.Fatal("authentification Basic attendue partout", b)
		}
	}
}
