package auth

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

// Workforce Identity Federation (identité fédérée : Entra ID, Okta, ADFS... via un pool d'identités de
// personnel) : même flux que `gcloud auth login --login-config=...` (googlecloudsdk 594,
// command_lib/auth/workforce_login_config.py et core/credentials/flow.py) :
//   - autorisation sur https://auth.cloud.google/authorize avec le client OAuth public de gcloud et le
//     paramètre provider_name=locations/<loc>/workforcePools/<pool>/providers/<fournisseur> ;
//   - échange du code et rafraîchissement sur STS (https://sts.googleapis.com/v1/oauthtoken), client
//     authentifié en HTTP Basic ;
//   - identité : introspection STS (https://sts.googleapis.com/v1/introspect), champ « username ».

const (
	WFAuthURL      = "https://auth.cloud.google/authorize"
	WFTokenURL     = "https://sts.googleapis.com/v1/oauthtoken"
	WFTokenInfoURL = "https://sts.googleapis.com/v1/introspect"
)

// WorkforceScopes : CLOUDSDK_EXTERNAL_ACCOUNT_SCOPES de gcloud.
var WorkforceScopes = []string{
	"https://www.googleapis.com/auth/cloud-platform",
	"https://www.googleapis.com/auth/appengine.admin",
	"https://www.googleapis.com/auth/sqlservice.login",
	"https://www.googleapis.com/auth/compute",
}

// Identifiants Google : minuscules, chiffres, tirets (le reste d'un lien enrobé est ignoré).
var providerRe = regexp.MustCompile(`locations/[a-z0-9-]+/workforcePools/[a-z0-9-]+/providers/[a-z0-9-]+`)

// unwrapLink : retire l'enrobage Proofpoint URL Defense v1/v2 (u=…, « / » codé « _ », « % » codé « - ») ;
// le format v3 (urldefense.com/v3/__<lien>__;…) garde le chemin en clair et n'a pas besoin d'être décodé.
func unwrapLink(s string) string {
	low := strings.ToLower(s)
	if !strings.Contains(low, "urldefense") {
		return s
	}
	i := strings.Index(s, "u=")
	if !strings.Contains(low, "/v2/url") && !strings.Contains(low, "/v1/url") || i < 0 {
		return s
	}
	u := s[i+2:]
	if j := strings.IndexAny(u, "&"); j >= 0 {
		u = u[:j]
	}
	if strings.Contains(low, "/v2/url") {
		u = strings.NewReplacer("-", "%", "_", "/").Replace(u)
	}
	if d, err := url.QueryUnescape(u); err == nil {
		return d
	}
	return s
}

// Workforce : paramètres de connexion d'un fournisseur d'identité de personnel.
type Workforce struct {
	Provider     string // locations/global/workforcePools/<pool>/providers/<fournisseur>
	AuthURL      string
	TokenURL     string
	TokenInfoURL string
}

// ParseWorkforce : accepte l'URL de connexion console (https://auth.cloud.google/signin/locations/...),
// le nom du fournisseur, l'audience (//iam.googleapis.com/locations/...) ou un fichier de configuration
// de connexion gcloud (external_account_authorized_user_login_config).
func ParseWorkforce(spec string) (*Workforce, error) {
	spec = strings.Trim(strings.TrimSpace(spec), `"'`)
	w := &Workforce{AuthURL: WFAuthURL, TokenURL: WFTokenURL, TokenInfoURL: WFTokenInfoURL}
	if st, err := os.Stat(spec); err == nil && !st.IsDir() {
		b, err := os.ReadFile(spec)
		if err != nil {
			return nil, errf("fichier de configuration illisible : %v", err)
		}
		var c struct {
			Type, Audience string
			AuthURL        string `json:"auth_url"`
			TokenURL       string `json:"token_url"`
			TokenInfoURL   string `json:"token_info_url"`
		}
		if err := json.Unmarshal(b, &c); err != nil || c.Type != "external_account_authorized_user_login_config" {
			return nil, errf("%s n'est pas une configuration de connexion gcloud (external_account_authorized_user_login_config)", spec)
		}
		for _, u := range []*string{&c.AuthURL, &c.TokenURL, &c.TokenInfoURL} {
			if *u != "" && !trustedEndpoint(*u) {
				return nil, errf("point d'accès refusé dans %s : %s (seuls *.googleapis.com et auth.cloud.google sont acceptés)", spec, *u)
			}
		}
		if c.AuthURL != "" {
			w.AuthURL = c.AuthURL
		}
		if c.TokenURL != "" {
			w.TokenURL = c.TokenURL
		}
		if c.TokenInfoURL != "" {
			w.TokenInfoURL = c.TokenInfoURL
		}
		spec = c.Audience
	}
	spec = unwrapLink(spec)
	if dec, err := url.QueryUnescape(spec); err == nil {
		spec = dec
	}
	m := providerRe.FindString(spec)
	if m == "" {
		return nil, errf("identité fédérée : fournisseur introuvable dans « %s » (attendu : URL https://auth.cloud.google/signin/locations/global/workforcePools/<pool>/providers/<fournisseur>..., ou locations/global/workforcePools/<pool>/providers/<fournisseur>)", spec)
	}
	w.Provider = m
	return w, nil
}

// trustedEndpoint : la documentation Google recommande de n'accepter que des points d'accès Google.
func trustedEndpoint(u string) bool {
	p, err := url.Parse(u)
	if err != nil || p.Scheme != "https" {
		return false
	}
	h := strings.ToLower(p.Hostname())
	return strings.HasSuffix(h, ".googleapis.com") || h == "auth.cloud.google"
}

// Audience : //iam.googleapis.com/<fournisseur>.
func (w *Workforce) Audience() string { return "//iam.googleapis.com/" + w.Provider }

// WorkforceLogin : connexion fédérée dans le navigateur ; renvoie la source de jetons (rafraîchie par STS)
// et l'identité (principal://.../subject/...).
func WorkforceLogin(hc *http.Client, w *Workforce, o Options) (*Source, string, bool, error) {
	client := GcloudClient
	t, err := runFlow(hc, flow{authURI: w.AuthURL, tokenURI: w.TokenURL, client: client, scopes: WorkforceScopes,
		extra: url.Values{"provider_name": {w.Provider}}, basic: true,
		optional: WorkforceScopes[1:]}, o) // seule cloud-platform est obligatoire (comme gcloud)
	if err != nil {
		return nil, "", false, err
	}
	src := &Source{tok: t.AccessToken, exp: expiry(t.ExpiresIn)}
	if t.RefreshToken != "" {
		refresh := t.RefreshToken
		src.fetch = func() (string, time.Time, error) {
			r, err := postFormAuth(hc, w.TokenURL, url.Values{"grant_type": {"refresh_token"},
				"refresh_token": {refresh}}, &client)
			if err != nil {
				return "", time.Time{}, err
			}
			if r.RefreshToken != "" {
				refresh = r.RefreshToken
			}
			return r.AccessToken, expiry(r.ExpiresIn), nil
		}
	}
	return src, introspect(hc, w.TokenInfoURL, client, t.AccessToken), t.RefreshToken != "", nil
}

// introspect : identité du jeton fédéré (« username » de l'introspection STS), "" si indisponible.
func introspect(hc *http.Client, uri string, client OAuthClient, tok string) string {
	req, err := newRequest("POST", uri, []byte(url.Values{"token": {tok},
		"token_type_hint": {"urn:ietf:params:oauth:token-type:access_token"}}.Encode()), "application/x-www-form-urlencoded")
	if err != nil {
		return ""
	}
	req.SetBasicAuth(client.ID, client.Secret)
	resp, err := hc.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	var r struct {
		Active   bool   `json:"active"`
		Username string `json:"username"`
	}
	if resp.StatusCode != 200 || json.Unmarshal(b, &r) != nil || !r.Active {
		return ""
	}
	return r.Username
}
