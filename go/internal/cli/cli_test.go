package cli

import (
	"archive/zip"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"gcpaudit/internal/console"
	"gcpaudit/internal/httpc"
	"gcpaudit/internal/j"
)

// TestMain : l'entrée standard réelle n'est jamais lue (go test lancé depuis un terminal ou un script de
// construction) : /dev/null (NUL) pendant tous les tests ; chaque test qui saisit injecte sa propre entrée
// (withStdin, tube) et stdinTTY vaut donc faux sauf forceTTY.
func TestMain(m *testing.M) {
	f, err := os.Open(os.DevNull)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	os.Stdin = f
	console.Reset()
	os.Exit(m.Run())
}

// captured : sorties standard et d'erreur de fn.
func captured(t *testing.T, fn func()) (stdout, stderr string) {
	ro, wo, _ := os.Pipe()
	re, we, _ := os.Pipe()
	oo, oe := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = wo, we
	var bo, be bytes.Buffer
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { io.Copy(&bo, ro); wg.Done() }()
	go func() { io.Copy(&be, re); wg.Done() }()
	defer func() {
		os.Stdout, os.Stderr = oo, oe
		wo.Close()
		we.Close()
		wg.Wait()
		stdout, stderr = bo.String(), be.String()
	}()
	fn()
	return
}

// waitPrompt : attend qu'une saisie postérieure à la saisie n° after attende une ligne ; renvoie son numéro.
func waitPrompt(t *testing.T, after int) int {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if n := console.Waiting(); n > after {
			return n
		}
		if time.Now().After(end) {
			t.Fatal("aucune saisie en attente")
		}
	}
}

func withStdin(t *testing.T, input string) {
	r, w, _ := os.Pipe()
	w.WriteString(input)
	w.Close()
	old := os.Stdin
	os.Stdin = r
	console.Reset()
	t.Cleanup(func() { os.Stdin = old; console.Reset() })
}

func forceTTY(t *testing.T) {
	old := stdinTTY
	stdinTTY = func() bool { return true }
	t.Cleanup(func() { stdinTTY = old })
}

func mustParse(t *testing.T, argv ...string) *Args {
	t.Helper()
	a, err := parse(argv)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// ------------------------------------------------------------------ faux Google Cloud (en mémoire)

type fakeGCP struct {
	projects []string
	noList   bool          // projects:search et v1 refusés
	block    string        // sous-chaîne d'URL : la requête attend unblock
	entered  chan struct{} // fermé à la première requête bloquée
	unblock  chan struct{}
	once     sync.Once
}

func newFake(projects ...string) *fakeGCP {
	return &fakeGCP{projects: projects, entered: make(chan struct{}), unblock: make(chan struct{})}
}

func (f *fakeGCP) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Body != nil {
		io.Copy(io.Discard, r.Body)
		r.Body.Close()
	}
	u := r.URL
	if f.block != "" && strings.Contains(u.String(), f.block) {
		f.once.Do(func() { close(f.entered) })
		<-f.unblock
	}
	code := 403
	body := fmt.Sprintf(`{"error": {"code": 403, "message": "Permission denied on %s", "status": "PERMISSION_DENIED"}}`, u.Path)
	crm := u.Host == "cloudresourcemanager.googleapis.com"
	switch {
	case u.Host == "oauth2.googleapis.com" && u.Path == "/tokeninfo":
		code, body = 200, `{"email": "auditeur@corp.example"}`
	case crm && u.Path == "/v3/projects:search" && !f.noList:
		var ps []string
		for i, p := range f.projects {
			ps = append(ps, fmt.Sprintf(`{"projectId": %q, "displayName": "Projet %d", "name": "projects/%d", "parent": "organizations/42"}`, p, i, 100+i))
		}
		code, body = 200, `{"projects": [`+strings.Join(ps, ",")+`]}`
	case crm && strings.HasPrefix(u.Path, "/v3/projects/"): // projet par numéro (100 + rang)
		n, err := strconv.Atoi(strings.TrimPrefix(u.Path, "/v3/projects/"))
		if err == nil && n >= 100 && n < 100+len(f.projects) {
			code, body = 200, fmt.Sprintf(`{"name": "projects/%d", "projectId": %q, "state": "ACTIVE"}`, n, f.projects[n-100])
		}
	case crm && strings.HasPrefix(u.Path, "/v1/projects/"):
		pid := strings.TrimPrefix(u.Path, "/v1/projects/")
		if j.Contains(f.projects, pid) {
			code, body = 200, fmt.Sprintf(`{"projectId": %q, "name": "Projet %s", "projectNumber": "123", "lifecycleState": "ACTIVE"}`, pid, pid)
		}
	}
	return &http.Response{StatusCode: code, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
}

type staticTS struct{}

func (staticTS) Token() (string, error) { return "jeton", nil }
func (staticTS) Invalidate() bool       { return false }

// failTS : jeton disponible pour les ok premiers appels, puis session expirée (échec définitif).
type failTS struct {
	mu    sync.Mutex
	n, ok int
}

func (f *failTS) Token() (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.n++; f.n > f.ok {
		return "", errors.New("invalid_grant: Session expired (workforce pool session duration)")
	}
	return "jeton", nil
}
func (f *failTS) Invalidate() bool { return false }

func fakeConn(f *fakeGCP, ts httpc.TokenSource) *conn {
	hc := &http.Client{Transport: f}
	return &conn{api: httpc.New(hc, ts), hc: hc, ident: "auditeur@corp.example", desc: "test"}
}

func runCmd(a *Args) (rc int, stdout, stderr string) {
	out := NewOut(false)
	stdout, stderr = captured(nil, func() { rc = run(out, func() int { return dispatch(a, out) }) })
	out.close()
	return
}

func readRaw(t *testing.T, p string) j.V {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	v, err := j.DecodeBytes(b)
	if err != nil {
		t.Fatal(err)
	}
	return j.Of(v)
}

// ------------------------------------------------------------------ hors ligne

func TestDemoAndAnalyze(t *testing.T) {
	d := t.TempDir()
	if rc := Main([]string{"--no-color", "demo", "--out", d}); rc != 0 {
		t.Fatal(rc)
	}
	for _, f := range []string{"index.html", "consolidated.json", "gcpaudit-demo-shop-prod/report.html",
		"gcpaudit-demo-shop-prod/findings.json", "gcpaudit-demo-shop-dev/raw.json"} {
		if st, err := os.Stat(filepath.Join(d, f)); err != nil || st.Size() == 0 {
			t.Fatalf("%s absent", f)
		}
	}
	if rc := Main([]string{"analyze", filepath.Join(d, "gcpaudit-demo-shop-prod"), "--out", filepath.Join(d, "re")}); rc != 0 {
		t.Fatal(rc)
	}
	a, _ := os.ReadFile(filepath.Join(d, "gcpaudit-demo-shop-prod", "findings.json"))
	b, _ := os.ReadFile(filepath.Join(d, "re", "findings.json"))
	if strings.Count(string(a), `"status"`) != strings.Count(string(b), `"status"`) {
		t.Fatal("réanalyse différente")
	}
	// jokers développés par l'outil ; une seule correspondance exigée
	var rc int
	_, stderr := captured(t, func() { rc = Main([]string{"analyze", filepath.Join(d, "gcpaudit-demo-shop-*")}) })
	if rc != 2 || !strings.Contains(stderr, "gcpaudit-demo-shop-* : 2 correspondances (consolidate pour plusieurs collectes)") {
		t.Fatal(rc, stderr)
	}
	_, stderr = captured(t, func() { rc = Main([]string{"analyze", filepath.Join(d, "gcpaudit-demo-shop-pr*")}) })
	if rc != 0 {
		t.Fatal(rc, stderr)
	}
	_, stderr = captured(t, func() { rc = Main([]string{"analyze", filepath.Join(d, "absent")}) })
	if rc != 2 || !strings.Contains(stderr, "[!] [Errno 2] No such file or directory: '"+filepath.Join(d, "absent")+"'") {
		t.Fatal(rc, stderr)
	}
}

// TestReport : sous-commande report (rapport Word) : fiche de mission jamais écrasée, options bornées, rapport
// écrit avec la limite --max-vln (le contenu est vérifié octet par octet dans internal/wordreport).
// TestReportCVSS : report --cvss 4.0 : risque affiché et méthodologie en CVSS 4.0 (vecteurs CVSS:4.0).
func TestReportCVSS(t *testing.T) {
	d := t.TempDir()
	chdir(t, d)
	if rc := Main([]string{"--no-color", "demo", "--out", "demo"}); rc != 0 {
		t.Fatal(rc)
	}
	var rc int
	stdout, stderr := captured(t, func() {
		rc = Main([]string{"--no-color", "report", "demo", "--cvss", "4.0", "--lang", "en", "-o", "r.docx"})
	})
	if rc != 0 {
		t.Fatal(rc, stdout, stderr)
	}
	z, err := zip.OpenReader("r.docx")
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	var doc []byte
	for _, f := range z.File {
		if f.Name == "word/document.xml" {
			rc, _ := f.Open()
			doc, _ = io.ReadAll(rc)
			rc.Close()
		}
	}
	for _, s := range []string{"CVSS 4.0 (CVSS-B) base score", "CVSS:4.0/AV:"} {
		if !bytes.Contains(doc, []byte(s)) {
			t.Fatalf("%q absent du rapport", s)
		}
	}
	if bytes.Contains(doc, []byte("CVSS:3.1/")) {
		t.Fatal("vecteur 3.1 dans un rapport --cvss 4.0")
	}
}

func TestReport(t *testing.T) {
	d := t.TempDir()
	chdir(t, d)
	if rc := Main([]string{"--no-color", "demo", "--out", "demo"}); rc != 0 {
		t.Fatal(rc)
	}
	var rc int
	stdout, _ := captured(t, func() { rc = Main([]string{"--no-color", "report", "--init-mission", "m.json"}) })
	if rc != 0 || !strings.Contains(stdout, "[+] Fiche de mission : ") {
		t.Fatal(rc, stdout)
	}
	_, stderr := captured(t, func() { rc = Main([]string{"--no-color", "report", "--init-mission", "m.json"}) })
	if rc != 2 || !strings.Contains(stderr, "m.json existe déjà (jamais écrasé)") {
		t.Fatal(rc, stderr)
	}
	m, _ := os.ReadFile("m.json")
	os.WriteFile("m.json", []byte(strings.Replace(string(m), `"report_date": ""`, `"report_date": "2026-12-10"`, 1)), 0o644)
	stdout, stderr = captured(t, func() {
		rc = Main([]string{"--no-color", "report", "-m", "m.json", "demo/gcpaudit-*", "--max-vln", "4", "--explain"})
	})
	if rc != 0 || !strings.Contains(stdout, "4 vulnérabilité(s) retenue(s)") || !strings.Contains(stdout, "CAP ") ||
		!strings.Contains(stderr, "--max-vln : ") {
		t.Fatal(rc, stdout, stderr)
	}
	if st, err := os.Stat("rapport-audit-gcp.docx"); err != nil || st.Size() == 0 {
		t.Fatal("rapport absent")
	}
	captured(t, func() { rc = Main([]string{"--no-color", "report", "demo/gcpaudit-demo-shop-prod"}) })
	if _, err := os.Stat("rapport-audit-gcp-2.docx"); rc != 0 || err != nil {
		t.Fatal("rapport existant écrasé ou non écrit", rc)
	}
	for _, args := range [][]string{{"report"}, {"report", "demo", "--max-vln", "-1"}, {"report", "demo", "--threshold", "nan"},
		{"report", "demo", "--max-rows", "-1"}, {"report", "demo", "--lang", "de"}} {
		captured(t, func() { rc = Main(append([]string{"--no-color"}, args...)) })
		if rc != 2 {
			t.Fatal(args, rc)
		}
	}
	_, stderr = captured(t, func() {
		rc = Main([]string{"--no-color", "report", "demo/gcpaudit-demo-shop-prod", "-t", "absent.docx"})
	})
	if rc != 2 || !strings.Contains(stderr, "[!] [Errno 2] No such file or directory: 'absent.docx'") {
		t.Fatal(rc, stderr)
	}
}

func snapshot(t *testing.T, root string) map[string]string {
	m := map[string]string{}
	filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			b, _ := os.ReadFile(p)
			m[p] = fmt.Sprintf("%x|%v", b, info.ModTime().UnixNano())
		}
		return nil
	})
	return m
}

func TestConsolidateOut(t *testing.T) {
	d := t.TempDir()
	chdir(t, d)
	if rc := Main([]string{"--no-color", "demo", "--out", "src"}); rc != 0 {
		t.Fatal(rc)
	}
	// même projet présent deux fois : dossiers -2 dans --out
	os.MkdirAll("autre/copie", 0o755)
	b, _ := os.ReadFile("src/gcpaudit-demo-shop-dev/raw.json")
	os.WriteFile("autre/copie/raw.json", b, 0o600)
	before := snapshot(t, "src")
	var rc int
	stdout, stderr := captured(t, func() {
		rc = Main([]string{"--no-color", "consolidate", "src/gcpaudit-*", "autre/copie/raw.json", "--out", "cons"})
	})
	if rc != 0 {
		t.Fatal(rc, stderr)
	}
	if after := snapshot(t, "src"); fmt.Sprint(after) != fmt.Sprint(before) {
		t.Fatal("rapports d'origine modifiés par consolidate --out")
	}
	for _, f := range []string{"cons/index.html", "cons/gcpaudit-demo-shop-dev/report.html", "cons/gcpaudit-demo-shop-prod/findings.json",
		"cons/gcpaudit-demo-shop-dev-2/report.html"} {
		if _, err := os.Stat(f); err != nil {
			t.Fatal(f, "absent")
		}
	}
	idx, _ := os.ReadFile("cons/index.html")
	if !strings.Contains(string(idx), "'gcpaudit-demo-shop-prod/report.html'") || strings.Contains(string(idx), d) {
		t.Fatal("liens de index.html non relatifs")
	}
	if strings.Contains(stdout, "[i] Rapports régénérés") {
		t.Fatal("message [i] inattendu avec --out")
	}
	// sans --out : rapports régénérés sur place, index au dossier commun
	stdout, _ = captured(t, func() {
		rc = Main([]string{"--no-color", "consolidate", "src/gcpaudit-demo-shop-prod", "src/gcpaudit-demo-shop-dev/raw.json"})
	})
	if rc != 0 || !strings.Contains(stdout, "[i] Rapports régénérés à côté de chaque raw.json (--out <dossier> pour ne pas les modifier).") ||
		!strings.Contains(stdout, "[+] Synthèse : "+filepath.Join(d, "src", "index.html")) {
		t.Fatal(rc, stdout)
	}
	_, stderr = captured(t, func() { rc = Main([]string{"consolidate", "rien-*"}) })
	if rc != 2 || !strings.Contains(stderr, "[!] rien-* : aucun fichier ni dossier correspondant") {
		t.Fatal(rc, stderr)
	}
}

func TestMainUsage(t *testing.T) {
	cases := []struct {
		argv   []string
		rc     int
		stdout string
		stderr string
	}{
		{[]string{"--version"}, 0, "gcpaudit ", ""},
		{[]string{"-h"}, 0, "Sous-commandes", ""},
		{[]string{"--no-color", "-h"}, 0, "usage : gcpaudit audit", ""},
		{[]string{"-p", "x", "-h"}, 0, "usage : gcpaudit audit", ""},
		{[]string{"list-checks", "--prowler", "-h"}, 0, "usage : gcpaudit list-checks", ""},
		{[]string{"--no-color", "--version"}, 2, "", "non reconnu(s) : --version"},
		{[]string{"audit", "--delay", "nan"}, 2, "", "gcpaudit : --delay : valeur attendue entre 0 et 3600 secondes"},
		{[]string{"audit", "--threads", "0"}, 2, "", "gcpaudit : --threads : valeur attendue entre 1 et 64"},
		{[]string{"audit", "--bogus"}, 2, "", "gcpaudit audit --help : aide"},
		{[]string{"--auth", "browser", "-p", "BAD_ID"}, 2, "", "[!] ID de projet invalide : BAD_ID"},
		{[]string{"--auth", "browser", "-p", "Prod Data"}, 2, "",
			"[!] ID de projet invalide : Prod Data\n    Attendu : ID (ex. mon-projet-123) ou numéro de projet"},
		{[]string{"preflight", "--auth", "browser", "-p", "proj-alpha,BAD_ID"}, 2, "", "[!] ID de projet invalide : BAD_ID"},
		{[]string{"report", "x", "--cvss", "5"}, 2, "", "argument --cvss : choix invalide : '5' (parmi 3.0, 3.1, 4.0)"},
		{[]string{"-p", "proj-alpha", "--only", "iam,foo", "--skip", "bar"}, 2, "", "[!] Service(s) inconnu(s) : bar, foo"},
		{[]string{"--no-color"}, 2, "", "[!] --project requis en mode non interactif"},
		{[]string{}, 2, "", "[!] --project requis en mode non interactif"},
	}
	withStdin(t, "")
	for _, c := range cases {
		var rc int
		stdout, stderr := captured(t, func() { rc = Main(c.argv) })
		if rc != c.rc || !strings.Contains(stdout, c.stdout) || !strings.Contains(stderr, c.stderr) {
			t.Errorf("%q : rc=%d\n%s\n%s", c.argv, rc, stdout, stderr)
		}
		if strings.Contains(stderr, "option inconnue : --help") {
			t.Errorf("%q : -h non reconnu", c.argv)
		}
	}
}

// ------------------------------------------------------------------ collecte (faux GCP)

func TestInterruptDuringCollection(t *testing.T) {
	d := t.TempDir()
	chdir(t, d)
	f := newFake("proj-alpha")
	f.block = "iam.googleapis.com"
	a := mustParse(t, "audit", "-p", "proj-alpha", "-y", "--threads", "2", "--only", "project,iam,storage")
	a.conn = fakeConn(f, staticTS{})
	go func() { <-f.entered; console.Interrupt() }()
	rc, stdout, stderr := runCmd(a)
	defer close(f.unblock)
	if rc != 130 {
		t.Fatal(rc, stdout, stderr)
	}
	m, _ := filepath.Glob("gcpaudit-proj-alpha-*/raw.json")
	if len(m) != 1 {
		t.Fatal(m)
	}
	want := fmt.Sprintf("\n[!] interrompu : collecte partielle de proj-alpha enregistrée dans %s\n\n[!] interrompu\n", filepath.Join(d, m[0]))
	if !strings.HasSuffix(stderr, want) {
		t.Fatalf("%q", stderr)
	}
	raw := readRaw(t, m[0])
	meta := raw.G("meta")
	if !meta.G("interrupted").IsTrue() || meta.G("identity").Str() != "auditeur@corp.example" ||
		meta.G("project_name").Str() != "Projet proj-alpha" || meta.Has("duration_s") ||
		j.Repr(meta.G("options").G("only").X) != "['iam', 'project', 'storage']" {
		t.Fatal(j.Repr(meta.X))
	}
	if raw.G("calls").Len() == 0 {
		t.Fatal("collecte partielle vide")
	}
	if st, _ := os.Stat(m[0]); runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Fatal(st.Mode().Perm())
	}
	log, _ := os.ReadFile(filepath.Join(filepath.Dir(m[0]), "gcpaudit.log"))
	if !strings.Contains(string(log), "[*] Collecte proj-alpha") || !strings.Contains(string(log), "[!] interrompu : collecte partielle") {
		t.Fatalf("%s", log)
	}
}

func TestProjectNumbers(t *testing.T) {
	d := t.TempDir()
	chdir(t, d)
	f := newFake("proj-alpha", "proj-beta")
	// guillemets simples transmis par cmd.exe ; numéro de projet résolu en ID avant la collecte
	a := mustParse(t, "audit", "-p", "'101'", "-y", "--out", "res", "--only", "project,iam")
	a.conn = fakeConn(f, staticTS{})
	rc, stdout, stderr := runCmd(a)
	if rc != 0 || !strings.Contains(stdout, "[*] Projet n° 101 : proj-beta\n") ||
		!strings.Contains(stdout, "[*] Projet(s)        : proj-beta\n") {
		t.Fatal(rc, stdout, stderr)
	}
	if raw := readRaw(t, "res/raw.json"); raw.G("meta").G("project").Str() != "proj-beta" {
		t.Fatal(j.Repr(raw.G("meta").X))
	}
	// numéro introuvable : rien n'est lancé
	a = mustParse(t, "preflight", "-p", "proj-alpha,999")
	a.conn = fakeConn(f, staticTS{})
	rc, stdout, stderr = runCmd(a)
	if rc != 1 || !strings.Contains(stderr, "[!] Projet n° 999 introuvable ou non visible (denied : ") ||
		strings.Contains(stdout, "[*] Préflight") {
		t.Fatal(rc, stdout, stderr)
	}
	// numéro et ID du même projet : un seul préflight
	a = mustParse(t, "preflight", "-p", "100,PROJ-ALPHA")
	a.conn = fakeConn(f, staticTS{})
	rc, stdout, stderr = runCmd(a)
	if rc != 0 || strings.Count(stdout, "[*] Préflight proj-alpha") != 1 || strings.Join(a.chosen, ",") != "proj-alpha" {
		t.Fatal(rc, stdout, stderr, a.chosen)
	}
}

func TestAuthFailedPartial(t *testing.T) {
	d := t.TempDir()
	chdir(t, d)
	f := newFake("proj-alpha", "proj-beta")
	a := mustParse(t, "audit", "-p", "proj-alpha,proj-beta", "-y", "--out", "res", "--only", "project,iam")
	a.conn = fakeConn(f, &failTS{ok: 3})
	rc, stdout, stderr := runCmd(a)
	if rc != 1 {
		t.Fatal(rc, stdout, stderr)
	}
	for _, s := range []string{"[!] Jeton indisponible pendant l'audit de proj-alpha : RefreshError: invalid_grant: Session expired",
		"    Collecte interrompue (session fédérée expirée ? durée de session du pool).",
		"    Projets à relancer : proj-alpha, proj-beta  (gcpaudit audit -p proj-alpha,proj-beta ...)"} {
		if !strings.Contains(stderr, s) {
			t.Fatalf("%q absent de\n%s", s, stderr)
		}
	}
	raw := readRaw(t, "res/gcpaudit-proj-alpha/raw.json")
	if !strings.HasPrefix(raw.G("meta").G("auth_failed").Str(), "RefreshError: invalid_grant") || !raw.G("meta").Has("duration_s") {
		t.Fatal(j.Repr(raw.G("meta").X))
	}
	if _, err := os.Stat("res/gcpaudit-proj-alpha/report.html"); err != nil {
		t.Fatal("collecte partielle non analysée")
	}
	if _, err := os.Stat("res/gcpaudit-proj-beta"); err == nil {
		t.Fatal("projet suivant collecté malgré le jeton indisponible")
	}
	log, _ := os.ReadFile("res/gcpaudit.log")
	if !strings.Contains(string(log), "Projets à relancer : proj-alpha, proj-beta") {
		t.Fatal(string(log))
	}
}

func TestAuthFailedReconnect(t *testing.T) {
	d := t.TempDir()
	chdir(t, d)
	forceTTY(t)
	withStdin(t, "o\no\n") // confirmation de l'audit, puis reconnexion
	f := newFake("proj-alpha", "proj-beta")
	a := mustParse(t, "audit", "-p", "proj-alpha,proj-beta", "--out", "res", "--only", "project", "--auth", "token", "--token", "nouveau")
	a.conn = fakeConn(f, &failTS{ok: 2})
	rc, stdout, stderr := runCmd(a)
	if rc != 0 {
		t.Fatal(rc, stdout, stderr)
	}
	for _, s := range []string{"Lancer l'audit (lecture seule) ? [O/n] ", "Se reconnecter et reprendre proj-alpha, proj-beta ? [O/n] ",
		"[*] Authentification : jeton d'accès fourni", "[*] Identité         : auditeur@corp.example"} {
		if !strings.Contains(stdout, s) {
			t.Fatalf("%q absent de\n%s", s, stdout)
		}
	}
	if strings.Count(stdout, "[*] Collecte proj-alpha") != 2 || strings.Count(stdout, "[*] Collecte proj-beta") != 1 {
		t.Fatal(stdout)
	}
	if raw := readRaw(t, "res/gcpaudit-proj-alpha/raw.json"); raw.G("meta").Has("auth_failed") {
		t.Fatal("collecte complète attendue après reconnexion")
	}
	if _, err := os.Stat("res/index.html"); err != nil {
		t.Fatal("synthèse absente")
	}
	if a.conn.api.AuthFailed() != "" {
		t.Fatal("ResetAuth non appelé")
	}
}

func TestPromptsEOF(t *testing.T) {
	d := t.TempDir()
	chdir(t, d)
	f := newFake("proj-alpha", "proj-beta")
	// preflight sans -p, entrée fermée : sélecteur abandonné, code 0 (comme Python)
	withStdin(t, "")
	a := mustParse(t, "preflight")
	a.conn = fakeConn(f, staticTS{})
	if rc, out, _ := runCmd(a); rc != 0 || !strings.Contains(out, "proj-beta") {
		t.Fatal(rc, out)
	}
	// liste refusée, entrée non interactive : invitation à --project
	f2 := newFake("proj-alpha")
	f2.noList = true
	a = mustParse(t, "preflight")
	a.conn = fakeConn(f2, staticTS{})
	if rc, out, errs := runCmd(a); rc != 0 || !strings.Contains(out, "    Indiquer directement le projet avec --project <ID>.") ||
		!strings.Contains(errs, "[!] Impossible de lister les projets (denied : ") {
		t.Fatal(rc, out, errs)
	}
	forceTTY(t)
	// audit sans -p (interactif), EOF au sélecteur : code 1
	withStdin(t, "")
	a = mustParse(t, "audit")
	a.conn = fakeConn(f, staticTS{})
	if rc, _, _ := runCmd(a); rc != 1 {
		t.Fatal(rc)
	}
	// confirmation : EOF -> 1 ; « non » -> 1
	for _, in := range []string{"", "non\n"} {
		withStdin(t, in)
		a = mustParse(t, "audit", "-p", "proj-alpha")
		a.conn = fakeConn(f, staticTS{})
		if rc, _, _ := runCmd(a); rc != 1 {
			t.Fatal(in, rc)
		}
	}
	// liste refusée en interactif : saisie directe des ID (ID invalide signalé, puis accepté)
	withStdin(t, "BAD ID, proj-alpha\nproj-alpha\n")
	a = mustParse(t, "preflight")
	a.conn = fakeConn(f2, staticTS{})
	rc, out, errs := runCmd(a)
	if rc != 0 || !strings.Contains(errs, "  ID invalide : BAD ID") || !strings.Contains(out, "[*] Préflight proj-alpha") ||
		!strings.Contains(out, "ID du ou des projets (virgules ; Entrée = abandon) : ") {
		t.Fatal(rc, out, errs)
	}
	if !strings.Contains(errs, "[!] Impossible de lister les projets") || !j.Contains(a.chosen, "proj-alpha") {
		t.Fatal(a.chosen)
	}
	// sélecteur : plage géante refusée sans boucle, puis « q »
	withStdin(t, "1-99999999999999999999\nq\n")
	a = mustParse(t, "audit")
	a.conn = fakeConn(f, staticTS{})
	if rc, _, _ := runCmd(a); rc != 1 {
		t.Fatal(rc)
	}
}

func TestPanicCode(t *testing.T) {
	out := NewOut(false)
	var rc int
	_, stderr := captured(t, func() { rc = run(out, func() int { panic("boum") }) })
	if rc != 1 || !strings.Contains(stderr, "[!] erreur inattendue : boum") {
		t.Fatal(rc, stderr)
	}
}

func TestInterruptPrompt(t *testing.T) {
	r, w, _ := os.Pipe()
	old := os.Stdin
	os.Stdin = r
	console.Reset()
	t.Cleanup(func() { os.Stdin = old; console.Reset(); w.Close() })
	console.CatchInterrupt()
	for _, hide := range []bool{false, true} {
		done := make(chan error, 1)
		go func() {
			var err error
			if hide {
				_, err = console.Password("secret : ")
			} else {
				_, err = console.Input("question : ")
			}
			done <- err
		}()
		waitPrompt(t, 0)
		console.Interrupt()
		if err := <-done; !errors.Is(err, console.ErrInterrupt) {
			t.Fatal(err)
		}
	}
	console.DrainInterrupts()
	// la lecture laissée en attente sert à la saisie suivante
	w.WriteString("ligne\n")
	if s, err := console.Input(""); err != nil || s != "ligne" {
		t.Fatal(s, err)
	}
}

func TestWizardDemo(t *testing.T) {
	d := t.TempDir()
	chdir(t, d)
	var opened string
	openReport = func(p string) { opened = p }
	withStdin(t, "3\n")
	if rc := Wizard(NewOut(false)); rc != 0 {
		t.Fatal(rc)
	}
	if !strings.HasSuffix(opened, "index.html") {
		t.Fatal(opened)
	}
}

func TestWizardInterruptAndEOF(t *testing.T) {
	d := t.TempDir()
	chdir(t, d)
	forceTTY(t)
	openReport = func(string) {}
	// EOF au premier choix : « [!] interrompu », 130, puis pause finale
	withStdin(t, "")
	var rc int
	stdout, stderr := captured(t, func() { rc = Main(nil) })
	if rc != 130 || !strings.Contains(stderr, "\n[!] interrompu") || !strings.Contains(stdout, "\nAppuie sur Entrée pour fermer… ") {
		t.Fatal(rc, stdout, stderr)
	}
	// Ctrl+C pendant une invite du mode guidé : même issue ; la pause finale lit la ligne suivante
	r, w, _ := os.Pipe()
	old := os.Stdin
	os.Stdin = r
	console.Reset()
	t.Cleanup(func() { os.Stdin = old; console.Reset(); w.Close() })
	done := make(chan struct{})
	go func() {
		defer close(done)
		stdout, stderr = captured(t, func() { rc = Main(nil) })
	}()
	n := waitPrompt(t, 0) // « Choix [1] : »
	console.Interrupt()
	waitPrompt(t, n) // « Appuie sur Entrée pour fermer… »
	w.WriteString("\n")
	<-done
	if rc != 130 || !strings.Contains(stderr, "\n[!] interrompu") || !strings.Contains(stdout, "Choix [1] : ") ||
		!strings.Contains(stdout, "\nAppuie sur Entrée pour fermer… ") {
		t.Fatal(rc, stdout, stderr)
	}
}

// TestReportAnnexes : report écrit, à côté du rapport Word et nommés d'après lui, les classeurs annexes des
// vulnérabilités dont un tableau de preuves est tronqué (--max-rows) ; un classeur impossible à écrire est une
// erreur (contenu vérifié partie par partie dans internal/wordreport).
// docXML : word/document.xml d'un rapport Word.
func docXML(t *testing.T, path string) []byte {
	t.Helper()
	z, err := zip.OpenReader(path)
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	for _, f := range z.File {
		if f.Name == "word/document.xml" {
			r, _ := f.Open()
			doc, _ := io.ReadAll(r)
			r.Close()
			return doc
		}
	}
	t.Fatal("word/document.xml absent", path)
	return nil
}

// writtenAnnexes : classeurs annexes écrits d'après la sortie de « report » (« [+] Classeur annexe VLNxx (...) :
// chemin »), noms de fichier dans l'ordre.
func writtenAnnexes(stdout string) []string {
	var out []string
	for _, l := range strings.Split(stdout, "\n") {
		if strings.HasPrefix(l, "[+] Classeur annexe ") {
			if _, p, ok := strings.Cut(l, " : "); ok {
				out = append(out, filepath.Base(strings.TrimSpace(p)))
			}
		}
	}
	return out
}

func baseNames(paths []string) []string {
	out := make([]string, len(paths))
	for i, p := range paths {
		out[i] = filepath.Base(p)
	}
	return out
}

func TestReportAnnexes(t *testing.T) {
	d := t.TempDir()
	chdir(t, d)
	if rc := Main([]string{"--no-color", "demo", "--out", "demo"}); rc != 0 {
		t.Fatal(rc)
	}
	os.Mkdir("sortie", 0o755)
	var rc int
	stdout, stderr := captured(t, func() {
		rc = Main([]string{"--no-color", "report", "demo", "--max-rows", "3", "-o", filepath.Join("sortie", "Audit.DOCX")})
	})
	if rc != 0 {
		t.Fatal(rc, stdout, stderr)
	}
	annexes, _ := filepath.Glob(filepath.Join("sortie", "Audit-VLN*.xlsx"))
	if len(annexes) == 0 || strings.Count(stdout, "[+] Classeur annexe VLN") != len(annexes) {
		t.Fatal(annexes, stdout)
	}
	for _, p := range annexes {
		z, err := zip.OpenReader(p)
		if err != nil {
			t.Fatal(err)
		}
		if len(z.File) < 6 || z.File[0].Name != "[Content_Types].xml" {
			t.Fatal(p, len(z.File))
		}
		z.Close()
	}
	doc := docXML(t, filepath.Join("sortie", "Audit.DOCX"))
	// une phrase par vulnérabilité cite son classeur et compte ce que les tableaux ne reprennent pas
	if !bytes.Contains(doc, []byte("Le classeur annexe "+filepath.Base(annexes[0])+" donne le détail complet de "+
		"ces constats")) || !bytes.Contains(doc, []byte(" autres constats")) ||
		bytes.Contains(doc, []byte("export détaillé")) || bytes.Contains(doc, []byte("donne en outre")) {
		t.Fatal("phrase du classeur annexe absente ou sans les constats tronqués")
	}
	// aucun tableau tronqué : classeurs des vulnérabilités ayant une commande de vérification ou un détail (CVE
	// retenues de la démo), cités par leur phrase, sans constat au-delà du plafond
	stdout, _ = captured(t, func() {
		rc = Main([]string{"--no-color", "report", "demo", "--max-rows", "500", "-o", "complet.docx"})
	})
	found, _ := filepath.Glob("complet-*.xlsx")
	if rc != 0 || len(found) == 0 || !slices.Equal(writtenAnnexes(stdout), baseNames(found)) {
		t.Fatal(rc, found, stdout)
	}
	doc = docXML(t, "complet.docx")
	if !bytes.Contains(doc, []byte("la liste détaillée (")) ||
		bytes.Contains(doc, []byte("un autre constat")) || bytes.Contains(doc, []byte(" autres constats")) {
		t.Fatal("phrases du rapport sans tableau tronqué")
	}
	// même rapport régénéré, un classeur d'un rapport précédent du même nom resté à côté (numérotation des
	// vulnérabilités changée) : signalé, jamais supprimé
	stale := filepath.Join("sortie", "Audit-VLN99.xlsx")
	if err := os.WriteFile(stale, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	stdout, stderr = captured(t, func() {
		rc = Main([]string{"--no-color", "report", "demo", "--max-rows", "500", "-o", filepath.Join("sortie", "Audit.DOCX")})
	})
	var names []string
	for _, p := range append(annexes, stale) {
		if !slices.Contains(writtenAnnexes(stdout), filepath.Base(p)) {
			names = append(names, filepath.Base(p))
		}
		if _, err := os.Stat(p); err != nil {
			t.Fatal("classeur supprimé", p)
		}
	}
	if !slices.Contains(names, "Audit-VLN99.xlsx") {
		t.Fatal(names, annexes, stdout)
	}
	if rc != 0 || !strings.Contains(stderr, "[!] classeur(s) annexe(s) d'un rapport précédent du même nom, non cité(s) "+
		"par ce rapport : "+strings.Join(names, ", ")+" (à ne pas remettre avec le rapport)") {
		t.Fatal(rc, stderr)
	}
	// classeur impossible à écrire (un dossier porte son nom)
	os.Mkdir("r-VLN01.xlsx", 0o755)
	_, stderr = captured(t, func() { rc = Main([]string{"--no-color", "report", "demo", "-o", "r.docx"}) })
	want := "[!] [Errno 21] Is a directory: 'r-VLN01.xlsx'"
	if runtime.GOOS == "windows" { // Python : PermissionError sous Windows
		want = "'r-VLN01.xlsx'"
	}
	if rc != 2 || !strings.Contains(stderr, want) {
		t.Fatal(rc, stderr)
	}
}
