package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"testing"

	"gcpaudit/internal/j"
)

func chdir(t *testing.T, d string) {
	t.Helper()
	cwd, _ := os.Getwd()
	if err := os.Chdir(d); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chdir(cwd) })
}

func touch(t *testing.T, p string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestFreeDir(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "gcpaudit-x-20261204-1200")
	if got := freeDir(p); got != p {
		t.Fatal(got)
	}
	os.Mkdir(p, 0o755)
	if got := freeDir(p); got != p+"-2" {
		t.Fatal(got)
	}
	os.Mkdir(p+"-2", 0o755)
	touch(t, p+"-3") // un fichier occupe aussi le nom
	if got := freeDir(p); got != p+"-4" {
		t.Fatal(got)
	}
}

func TestRelLink(t *testing.T) {
	d := t.TempDir()
	chdir(t, d)
	// base relative, cible absolue (consolidate --out relatif) : lien relatif, comme os.path.relpath
	target := filepath.Join(d, "gcpaudit-x", "report.html")
	if got := relLink(target, "out"); got != "../gcpaudit-x/report.html" {
		t.Fatal(got)
	}
	if got := relLink("gcpaudit-x/report.html", d); got != "gcpaudit-x/report.html" {
		t.Fatal(got)
	}
	if got := relLink(filepath.Join(d, "a", "r.html"), filepath.Join(d, "a")); got != "r.html" {
		t.Fatal(got)
	}
	if got := fileURI("/home/x y/é%/r.html"); got != "file:///home/x%20y/%C3%A9%25/r.html" {
		t.Fatal(got)
	}
	if runtime.GOOS == "windows" {
		if got := relLink(`D:\x\report.html`, `C:\out`); got != "file:///D:/x/report.html" {
			t.Fatal(got)
		}
	}
}

func TestCommonPath(t *testing.T) {
	sep := string(os.PathSeparator)
	cases := []struct {
		in   []string
		want string
	}{
		{[]string{sep + filepath.Join("a", "b", "c"), sep + filepath.Join("a", "b", "d")}, sep + filepath.Join("a", "b")},
		{[]string{sep + "a", sep + "b"}, sep},
		{[]string{sep + filepath.Join("a", "b")}, sep + filepath.Join("a", "b")},
		{[]string{sep + filepath.Join("a", ".", "b") + sep, sep + filepath.Join("a", "b", "c")}, sep + filepath.Join("a", "b")},
	}
	for _, c := range cases {
		if got, err := commonPath(c.in); err != nil || got != c.want {
			t.Errorf("%q -> %q %v, attendu %q", c.in, got, err, c.want)
		}
	}
	if _, err := commonPath([]string{sep + "a", "b"}); err == nil {
		t.Error("chemins absolu et relatif : erreur attendue")
	}
}

// pyGlobRef : glob Python de référence (sorted(glob.glob(p))), nil si python3 est absent.
func pyGlobRef(t *testing.T, dir string, pats []string) map[string][]string {
	t.Helper()
	py, err := exec.LookPath("python3")
	if err != nil {
		return nil
	}
	b, _ := json.Marshal(pats)
	cmd := exec.Command(py, "-I", "-c", "import glob,json,sys; print(json.dumps({p: sorted(glob.glob(p)) for p in json.loads(sys.argv[1])}))", string(b))
	cmd.Dir = dir
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	var m map[string][]string
	if err := json.Unmarshal(out, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestExpandInputs(t *testing.T) {
	d := t.TempDir()
	chdir(t, d)
	for _, f := range []string{"out/gcpaudit-a/raw.json", "out/gcpaudit-b/raw.json", "out/gcpaudit-c/x.json", "out/.gcpaudit-h/raw.json",
		"x[1].json", "gcpaudit-p-1/raw.json", "gcpaudit-p-2/raw.json", "out/gcpaudit-é/raw.json", "out/-z/raw.json"} {
		touch(t, f)
	}
	pats := []string{"out/gcpaudit-*", "out/*", "out/.*", "out/gcpaudit-[!a]", "out/gcpaudit-[a-b]", "out/gcpaudit-[b-a]x",
		"gcpaudit-p-*/raw.json", "*/gcpaudit-*/raw.json", "out/gcpaudit-?", "out/gcpaudit-[", "out/*[]-]*", "out/gcpaudit-[]a]",
		"./out/gcpaudit-a*", "out/gcpaudit-*/", "x[[]1].json"}
	ref := pyGlobRef(t, d, pats)
	for _, p := range pats {
		got := pyGlob(p)
		sort.Strings(got)
		if ref != nil {
			want := ref[p]
			if len(want) == 0 {
				want = nil
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("glob(%q) = %q, Python %q", p, got, want)
			}
		}
	}
	got, err := expandInputs([]string{"out/gcpaudit-*", "x[1].json", "gcpaudit-p-1"})
	want := []string{filepath.FromSlash("out/gcpaudit-a"), filepath.FromSlash("out/gcpaudit-b"), filepath.FromSlash("out/gcpaudit-c"),
		filepath.FromSlash("out/gcpaudit-é"), "x[1].json", "gcpaudit-p-1"}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("%q %v", got, err)
	}
	if _, err := expandInputs([]string{"nope-*"}); err == nil || err.Error() != "nope-* : aucun fichier ni dossier correspondant" {
		t.Fatal(err)
	}
}

// TestWriteRawBytes : raw.json identique octet pour octet à json.dump(raw, f, ensure_ascii=False, indent=1).
func TestWriteRawBytes(t *testing.T) {
	src := `{"meta": {"project": "p\u2028q", "n": 1.0E+2, "z": -0, "f": 1.50, "neg": -0.0, "big": 12345678901234567890,` +
		` "e": 1e-7, "s": "tab\t\"q\" \\ \u0001 \u007f é 😀 \u2029"}, "calls": {"k": {"status": "ok", "data": [1, [], {}, null, true]}}}`
	v, err := j.DecodeBytes([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	d := t.TempDir()
	p, _, err := writeRaw(v, filepath.Join(d, "o"))
	if err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(p)
	if runtime.GOOS != "windows" {
		if st, _ := os.Stat(p); st.Mode().Perm() != 0o600 {
			t.Errorf("droits %v", st.Mode().Perm())
		}
	}
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 absent")
	}
	in := filepath.Join(d, "in.json")
	os.WriteFile(in, []byte(src), 0o644)
	ref := filepath.Join(d, "ref.json")
	cmd := exec.Command(py, "-I", "-c", "import json,sys; raw=json.load(open(sys.argv[1], encoding='utf-8'))\n"+
		"with open(sys.argv[2], 'w', encoding='utf-8') as f: json.dump(raw, f, ensure_ascii=False, indent=1)", in, ref)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatal(string(out))
	}
	want, _ := os.ReadFile(ref)
	if !bytes.Equal(got, want) {
		t.Fatalf("raw.json différent du Python :\n%s\n---\n%s", got, want)
	}
	if !strings.Contains(string(got), "\u2028") || !strings.Contains(string(got), "100.0") {
		t.Fatal("U+2028 échappé ou nombre non normalisé")
	}
	// réécriture : le fichier existant reste réservé au propriétaire
	os.Chmod(p, 0o644)
	if _, _, err := writeRaw(v, filepath.Join(d, "o")); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(p); runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Errorf("droits après réécriture %v", st.Mode().Perm())
	}
}

func TestOutLog(t *testing.T) {
	d := t.TempDir()
	o := &Out{color: true, s: &sink{}}
	stdout, stderr := captured(t, func() {
		o.Info("avant " + o.C("1", "gras"))
		o.Warn("attention")
		o.LogTo(filepath.Join(d, "gcpaudit.log"))
		o.LogTo(filepath.Join(d, "autre.log")) // sans effet : journal déjà ouvert
		o.Err("erreur\nsur deux lignes")
		o.Ok("ok")
		o.close()
	})
	if !strings.Contains(stdout, "\033[1mgras\033[0m") || !strings.Contains(stderr, "attention") {
		t.Fatalf("%q %q", stdout, stderr)
	}
	b, _ := os.ReadFile(filepath.Join(d, "gcpaudit.log"))
	nl := "\n"
	if runtime.GOOS == "windows" {
		nl = "\r\n"
	}
	want := strings.Join([]string{"avant gras", "attention", "erreur", "sur deux lignes", "ok", ""}, nl)
	if string(b) != want {
		t.Fatalf("%q", b)
	}
	if _, err := os.Stat(filepath.Join(d, "autre.log")); err == nil {
		t.Fatal("second journal créé")
	}
}
