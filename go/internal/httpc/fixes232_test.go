package httpc

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gcpaudit/internal/j"
)

// Corrections 2.3.2 (tests Python QuotaProject et HttpFixes232 de tests/test_engine.py) : projet de quota envoyé aux
// seules API qui l'exigent, en-tête appris puis refusé par le projet de quota, quota épuisé du client OAuth partagé,
// 403 de limite de débit relancés, jeton expiré non rafraîchissable, emplacements injoignables.

const needQuota = "Your application is authenticating by using local Application Default Credentials. The " +
	"securitycenter.googleapis.com API requires a quota project, which is not set by default."

// hostWorld : faux transport : réponse selon (hôte, en-tête du projet de quota) ; journal « hôte quota ».
type hostWorld struct {
	mu    sync.Mutex
	calls []string
	world func(host, quota string) (int, string)
}

func (w *hostWorld) RoundTrip(req *http.Request) (*http.Response, error) {
	q := req.Header.Get(QuotaHeader)
	w.mu.Lock()
	w.calls = append(w.calls, req.URL.Host+" "+q)
	code, body := w.world(req.URL.Host, q)
	w.mu.Unlock()
	return &http.Response{StatusCode: code, Header: http.Header{"Content-Type": {"application/json"}}, Request: req,
		Body: io.NopCloser(strings.NewReader(body))}, nil
}

func (w *hostWorld) got() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]string(nil), w.calls...)
}

// gerr : erreur Google (QuotaProject.err Python) : détail ErrorInfo avec motif et consommateur si motif.
func gerr(code int, msg, reason, consumer string) (int, string) {
	e := j.M("code", code, "message", msg)
	if reason != "" {
		e.Set("details", []any{j.M("reason", reason, "metadata", j.M("consumer", consumer))})
	}
	return code, marshal(j.M("error", e))
}

// quotaWorld : Security Command Center exige un projet de quota ; Essential Contacts n'est pas activée dans le
// projet de quota (préflights WIF réels du 2026-12-04).
func quotaWorld(host, q string) (int, string) {
	switch {
	case host == "securitycenter.googleapis.com" && q == "":
		return gerr(403, needQuota, "SERVICE_DISABLED", "projects/764086051850")
	case host == "essentialcontacts.googleapis.com" && q != "":
		return gerr(403, "Essential Contacts API has not been used in project "+q+" before or it is disabled.",
			"SERVICE_DISABLED", "projects/999")
	}
	return 200, marshal(j.M("items", []any{host}))
}

func newQuotaClient(w *hostWorld, quota string) *Client {
	c, _ := client(&http.Client{Transport: w}, nil)
	c.Retries, c.QuotaProject = 0, quota
	return c
}

func TestQuotaSentOnlyWhereRequired(t *testing.T) {
	w := &hostWorld{world: quotaWorld}
	c := newQuotaClient(w, "qp")
	for _, u := range []string{"https://essentialcontacts.googleapis.com/v1/projects/p/contacts",
		"https://securitycenter.googleapis.com/v2/projects/p/sources/-/findings",
		"https://securitycenter.googleapis.com/v2/projects/p2/sources/-/findings"} {
		if r := c.Get(u, nil); status(r) != "ok" {
			t.Errorf("%s : %s", u, marshal(r))
		}
	}
	want := []string{"essentialcontacts.googleapis.com ",
		"securitycenter.googleapis.com ",   // refus : projet de quota exigé
		"securitycenter.googleapis.com qp", // rappel avec l'en-tête
		"securitycenter.googleapis.com qp"} // appris : d'emblée
	if g := w.got(); marshal(g) != marshal(want) {
		t.Errorf("appels %v", g)
	}
	if marshal(c.QuotaAPIs()) != `["securitycenter.googleapis.com"]` || c.Stats()["403"] != 1 {
		t.Errorf("API apprises %v, stats %v", c.QuotaAPIs(), c.Stats())
	}
}

func TestWithoutQuotaProject(t *testing.T) {
	w := &hostWorld{world: quotaWorld}
	r := newQuotaClient(w, "").Get("https://securitycenter.googleapis.com/v2/projects/p/sources/-/findings", nil)
	if status(r) != "disabled" || len(w.got()) != 1 || !NeedsQuota(r) || r.Has("quota_project") {
		t.Errorf("sans projet de quota : %s, appels %v", marshal(r), w.got())
	}
	for _, tc := range []struct {
		r    *j.OMap
		want bool
	}{
		// message gcloud (« billing/quota_project ») et consommateur partagé seul
		{j.M("http", 403, "error", "We recommend configuring the billing/quota_project setting"), true},
		{j.M("http", 403, "error", "refus [projet consommateur : projects/32555940559]"), true},
		{j.M("http", 403, "error", "Kubernetes Engine API has not been used in project p"), false},
		{j.M("http", 429, "error", "quota project"), false},
		// quota épuisé du client OAuth partagé (429) et ancien format d'erreur nommant ce projet : projet de quota
		{j.M("http", 429, "error", "Quota exceeded for consumer 'project_number:32555940559'"), true},
		{j.M("http", 403, "error", "API has not been used in project 32555940559 before"), true},
		{j.M("http", 429, "error", "Quota exceeded for consumer 'project_number:42'"), false},
		// Go : code en nombre JSON décodé, casse, code non numérique ou absent, erreur absente
		{j.M("http", json.Number("429"), "error", "Consumer PROJECTS/764086051850"), true},
		{j.M("http", "403", "error", "quota project"), false},
		{j.M("http", 500, "error", "projects/32555940559"), false},
		{j.M("error", "quota project"), false},
		{j.M("http", 403, "error", nil), false},
	} {
		if g := NeedsQuota(tc.r); g != tc.want {
			t.Errorf("NeedsQuota(%s) = %v", marshal(tc.r), g)
		}
	}
	for _, tc := range []struct {
		r    *j.OMap
		want bool
	}{
		{j.M("status", "disabled", "http", 403, "error", "API has not been used in project qp"), true},
		{j.M("status", "denied", "http", 403, "reason", "USER_PROJECT_DENIED", "error", "refus"), true},
		{j.M("status", "denied", "http", 403, "reason", "forbidden",
			"error", "a custom role with the serviceusage.services.use permission"), true},
		{j.M("status", "denied", "http", 403, "error", "SERVICEUSAGE.SERVICES.USE"), false}, // casse respectée
		{j.M("status", "denied", "http", 403, "reason", "IAM_PERMISSION_DENIED", "error", "refus"), false},
		{j.M("status", "error", "http", 400, "error", "serviceusage.services.use"), false},
		{j.M("status", "disabled", "http", 404, "reason", "USER_PROJECT_DENIED"), false},
		{j.M("status", "error", "error", "serviceusage.services.use"), false}, // sans réponse HTTP
	} {
		if g := QuotaRefused(tc.r); g != tc.want {
			t.Errorf("QuotaRefused(%s) = %v", marshal(tc.r), g)
		}
	}
}

// En-tête appris sur un autre appel de l'hôte, refusé par le projet de quota : l'appel est rejoué sans lui, le
// projet audité étant alors le consommateur ; si l'appel exige lui aussi un projet de quota, le refus du projet de
// quota est gardé.
func TestLearnedQuotaHeaderRefused(t *testing.T) {
	w := &hostWorld{world: quotaWorld}
	c := newQuotaClient(w, "qp")
	u := "https://essentialcontacts.googleapis.com/v1/projects/p/contacts"
	if r := c.Get(u, nil); status(r) != "ok" {
		t.Fatalf("premier appel : %s", marshal(r))
	}
	c.mu.Lock()
	c.quotaAPIs = map[string]bool{"essentialcontacts.googleapis.com": true}
	c.mu.Unlock()
	r := c.Get(u, nil)
	want := []string{"essentialcontacts.googleapis.com ", "essentialcontacts.googleapis.com qp",
		"essentialcontacts.googleapis.com "}
	if status(r) != "ok" || r.Has("quota_project") || marshal(w.got()) != marshal(want) {
		t.Errorf("rejeu sans en-tête : %s, appels %v", marshal(r), w.got())
	}
	if marshal(c.QuotaAPIs()) != `["essentialcontacts.googleapis.com"]` {
		t.Errorf("API apprises %v", c.QuotaAPIs()) // l'hôte garde l'en-tête pour ses autres appels
	}

	w = &hostWorld{world: func(host, q string) (int, string) {
		if q != "" {
			return gerr(403, "Caller does not have required permission to use project qp.", "USER_PROJECT_DENIED", "")
		}
		return gerr(403, needQuota, "SERVICE_DISABLED", "projects/764086051850")
	}}
	c = newQuotaClient(w, "qp")
	c.quotaAPIs = map[string]bool{"securitycenter.googleapis.com": true}
	r = c.Get("https://securitycenter.googleapis.com/v2/projects/p/sources/-/findings", nil)
	want = []string{"securitycenter.googleapis.com qp", "securitycenter.googleapis.com "}
	if j.Of(r).G("reason").Str() != "USER_PROJECT_DENIED" || j.Of(r).G("quota_project").Str() != "qp" ||
		marshal(w.got()) != marshal(want) {
		t.Errorf("rejeu qui exige le projet de quota : %s, appels %v", marshal(r), w.got())
	}
}

// Quota épuisé du client OAuth partagé de gcloud (429 qui le nomme) : rappel avec le projet de quota.
func TestSharedClientQuota429(t *testing.T) {
	w := &hostWorld{world: func(host, q string) (int, string) {
		if q == "" {
			return gerr(429, "Quota exceeded for quota metric 'Read requests' and limit 'Read requests per minute' of "+
				"service 'cloudresourcemanager.googleapis.com' for consumer 'project_number:32555940559'.", "", "")
		}
		return 200, `{"projectId": "p"}`
	}}
	c := newQuotaClient(w, "qp")
	r := c.Get("https://cloudresourcemanager.googleapis.com/v1/projects/p", nil)
	want := []string{"cloudresourcemanager.googleapis.com ", "cloudresourcemanager.googleapis.com qp"}
	if status(r) != "ok" || marshal(w.got()) != marshal(want) || len(c.QuotaAPIs()) != 1 {
		t.Errorf("429 du client partagé : %s, appels %v", marshal(r), w.got())
	}
}

func TestRateLimit403Retried(t *testing.T) {
	calls := 0
	w := &hostWorld{world: func(string, string) (int, string) {
		calls++
		if calls == 1 {
			return gerr(403, "Rate Limit Exceeded", "rateLimitExceeded", "")
		}
		return 200, `{"items": []}`
	}}
	c, sl := client(&http.Client{Transport: w}, nil)
	c.Retries = 2
	u := "https://compute.googleapis.com/compute/v1/projects/p/global/networks"
	r := c.Get(u, nil)
	if status(r) != "ok" || len(w.got()) != 2 {
		t.Errorf("403 de limite de débit : %s, %d appel(s)", marshal(r), len(w.got()))
	}
	if g := sl.got(); len(g) != 1 || g[0] < time.Second || g[0] >= 2*time.Second { // 2^0 + aléa, comme un 429
		t.Errorf("attentes %v", g)
	}
	// 403 de refus : jamais relancé
	w = &hostWorld{world: func(string, string) (int, string) {
		return gerr(403, "Required 'compute.networks.list' permission", "forbidden", "")
	}}
	c, sl = client(&http.Client{Transport: w}, nil)
	c.Retries = 2
	if r := c.Get(u, nil); status(r) != "denied" || len(w.got()) != 1 || len(sl.got()) != 0 {
		t.Errorf("403 de refus : %s, %d appel(s), attentes %v", marshal(r), len(w.got()), sl.got())
	}
}

func TestAccessTokenExpired(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		if r.Header.Get("Authorization") != "Bearer tok1" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(401)
			io.WriteString(w, `{"error": {"code": 401, "message": "Request had invalid authentication credentials.", `+
				`"status": "UNAUTHENTICATED", "details": [{"@type": "type.googleapis.com/google.rpc.ErrorInfo", `+
				`"reason": "ACCESS_TOKEN_EXPIRED", "domain": "googleapis.com"}]}}`)
			return
		}
		io.WriteString(w, `{"ok": 1}`)
	}))
	defer srv.Close()
	want := "jeton indisponible (session expirée ?) : jeton expiré (ACCESS_TOKEN_EXPIRED)"

	// jeton brut (non rafraîchissable) : session expirée, plus aucun appel réseau, y compris en parallèle
	c, sl := client(srv.Client(), &tokens{})
	var wg sync.WaitGroup
	res := make([]*j.OMap, 8)
	for i := range res {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res[i] = c.Get(srv.URL+"/x", nil)
		}()
	}
	wg.Wait()
	for _, r := range res {
		if marshal(r) != marshal(j.M("status", "error", "error", want)) {
			t.Fatalf("jeton expiré : %s", marshal(r))
		}
	}
	n := atomic.LoadInt32(&hits)
	if c.AuthFailed() != "jeton expiré (ACCESS_TOKEN_EXPIRED)" || n < 1 || n > 8 || c.Stats()["401"] != int(n) ||
		len(sl.got()) != 0 {
		t.Errorf("auth_failed %q, %d requête(s), stats %v, attentes %v", c.AuthFailed(), n, c.Stats(), sl.got())
	}
	if r := c.Paged(srv.URL+"/y", "items", nil, 0, "", ""); errText(r) != want || atomic.LoadInt32(&hits) != n {
		t.Errorf("après expiration : %s", marshal(r))
	}
	c.ResetAuth(&tokens{gen: 1}) // reconnexion
	if r := c.Get(srv.URL+"/x", nil); status(r) != "ok" || c.AuthFailed() != "" {
		t.Errorf("après ResetAuth : %s", marshal(r))
	}

	// jeton rafraîchissable : rafraîchi sur le 401, requête rejouée, pas de session expirée
	atomic.StoreInt32(&hits, 0)
	ts := &tokens{refreshable: true}
	c, _ = client(srv.Client(), ts)
	if r := c.Get(srv.URL+"/x", nil); status(r) != "ok" || c.AuthFailed() != "" || ts.invalidated != 1 ||
		atomic.LoadInt32(&hits) != 2 {
		t.Errorf("jeton rafraîchi : %s, auth_failed %q", marshal(r), c.AuthFailed())
	}
}

func TestUnreachableMarked(t *testing.T) {
	w := &hostWorld{world: func(string, string) (int, string) {
		return 200, `{"functions": [{"name": "f"}], "unreachable": ["us-east1"]}`
	}}
	c, _ := client(&http.Client{Transport: w}, nil)
	c.Retries = 0
	r := c.Paged("https://cloudfunctions.googleapis.com/v2/projects/p/locations/-/functions", "functions", nil, 0, "", "")
	if marshal(r) != `{"status":"ok","data":[{"name":"f"}],"unreachable":["us-east1"]}` {
		t.Errorf("emplacements injoignables : %s", marshal(r))
	}
}
