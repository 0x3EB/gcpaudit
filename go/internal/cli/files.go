package cli

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync/atomic"
	"syscall"
	"unicode/utf8"

	"gcpaudit/internal/j"
	"gcpaudit/internal/report"
)

const windows = runtime.GOOS == "windows"

// pyJoin : os.path.join(dir, name) pour un nom simple (pas de nettoyage du chemin, contrairement à filepath.Join).
func pyJoin(dir, name string) string {
	if dir == "" {
		return name
	}
	if strings.HasSuffix(dir, "/") || (windows && (strings.HasSuffix(dir, `\`) || (len(dir) == 2 && dir[1] == ':'))) {
		return dir + name
	}
	return dir + string(os.PathSeparator) + name
}

// abs : os.path.abspath.
func abs(p string) string {
	a, err := filepath.Abs(p)
	if err != nil {
		return p
	}
	return a
}

func exists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// freeDir : nom de dossier libre : path, sinon path-2, path-3... (jamais d'écrasement d'une collecte).
func freeDir(path string) string {
	if !exists(path) {
		return path
	}
	i := 2
	for exists(fmt.Sprintf("%s-%d", path, i)) {
		i++
	}
	return fmt.Sprintf("%s-%d", path, i)
}

// relLink : lien de index.html vers un rapport : relatif ; URI file:// absolue si impossible (lecteurs différents).
func relLink(target, base string) string {
	t := abs(target)
	if r, err := filepath.Rel(abs(base), t); err == nil {
		return filepath.ToSlash(r)
	}
	return fileURI(t)
}

// fileURI : pathlib.Path(p).as_uri() (p absolu).
func fileURI(p string) string {
	vol := filepath.VolumeName(p)
	slash := filepath.ToSlash(p)
	switch {
	case len(vol) == 2 && vol[1] == ':':
		return "file:///" + vol + quotePath(slash[2:])
	case vol != "":
		return "file:" + quotePath(slash)
	}
	return "file://" + quotePath(slash)
}

// quotePath : urllib.parse.quote_from_bytes(chemin) (sûrs : lettres, chiffres, « _.-~ » et « / »).
func quotePath(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("_.-~/", c) >= 0 {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

// commonPath : os.path.commonpath (même lecteur exigé ; casse ignorée sous Windows).
func commonPath(paths []string) (string, error) {
	if len(paths) == 0 {
		return "", errors.New("commonpath() arg is an empty sequence")
	}
	type split struct {
		abs   bool
		parts []string
	}
	vol0 := filepath.VolumeName(paths[0])
	var all []split
	for _, p := range paths {
		vol := filepath.VolumeName(p)
		if vol != vol0 && !(windows && strings.EqualFold(vol, vol0)) {
			return "", errors.New("Paths don't have the same drive")
		}
		rest := p[len(vol):]
		s := split{abs: rest != "" && os.IsPathSeparator(rest[0])}
		for _, c := range strings.FieldsFunc(rest, func(r rune) bool { return r < utf8.RuneSelf && os.IsPathSeparator(uint8(r)) }) {
			if c != "." {
				s.parts = append(s.parts, c)
			}
		}
		all = append(all, s)
	}
	for _, s := range all[1:] {
		if s.abs != all[0].abs {
			return "", errors.New("Can't mix absolute and relative paths")
		}
	}
	common := all[0].parts
	for _, s := range all[1:] {
		n := 0
		for n < len(common) && n < len(s.parts) && (common[n] == s.parts[n] || (windows && strings.EqualFold(common[n], s.parts[n]))) {
			n++
		}
		common = common[:n]
	}
	prefix := vol0
	if all[0].abs {
		prefix += string(os.PathSeparator)
	}
	return prefix + strings.Join(common, string(os.PathSeparator)), nil
}

// writeRaw : raw.json (sensible) : fichier temporaire créé vide et restreint au propriétaire, écrit
// (json.dump(indent=1) Python, CRLF sous Windows), puis renommé : une interruption pendant l'écriture ne laisse pas
// de raw.json tronqué. protected=false : restriction des droits impossible (FAT/exFAT, partage réseau...).
func writeRaw(raw any, outdir string) (rpath string, protected bool, err error) {
	if err := os.MkdirAll(outdir, 0o777); err != nil {
		return "", false, err
	}
	rpath = pyJoin(outdir, "raw.json")
	tmp := fmt.Sprintf("%s.%d.tmp", rpath, rawSeq.Add(1)) // distinct : l'écriture du hook de Ctrl+C peut se superposer
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return "", false, err
	}
	f.Close()
	protected = ownerOnly(tmp)
	if err := report.WriteText(tmp, report.PyJSON(raw, 1)); err != nil {
		return "", false, err
	}
	if err := os.Rename(tmp, rpath); err != nil {
		return "", false, err
	}
	return rpath, protected, nil
}

var rawSeq atomic.Int64

// rawUnprotected : avertissement quand les droits de raw.json n'ont pas pu être restreints au propriétaire.
func rawUnprotected(rpath string) string {
	return fmt.Sprintf("[!] Droits de %s non restreints au propriétaire (système de fichiers ou partage sans gestion "+
		"des droits) : préférer un dossier local NTFS.", abs(rpath))
}

// pyOSError : message d'une erreur de fichier à la manière de Python (« [Errno 2] No such file or directory: 'x' »).
func pyOSError(err error) string {
	var pe *fs.PathError
	if !errors.As(err, &pe) {
		return err.Error()
	}
	var no syscall.Errno
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "[Errno 2] No such file or directory: " + j.Repr(pe.Path)
	case errors.Is(err, fs.ErrPermission):
		return "[Errno 13] Permission denied: " + j.Repr(pe.Path)
	case errors.As(err, &no) && !windows && no == syscall.Errno(21):
		return "[Errno 21] Is a directory: " + j.Repr(pe.Path)
	}
	return err.Error()
}

// ------------------------------------------------------------------ jokers (glob.glob Python)

var magicRe = regexp.MustCompile(`[*?[]`)

func hasMagic(s string) bool { return magicRe.MatchString(s) }

// expandInputs : jokers développés par l'outil (PowerShell et cmd ne le font pas pour un exécutable). Un dossier sans
// raw.json (dossier d'un audit multi-projets) est remplacé par ses sous-dossiers qui en contiennent un ; parmi les
// fichiers d'un joker (out/*), seuls les raw*.json sont retenus (pas index.html ni consolidated.json).
func expandInputs(inputs []string) ([]string, error) {
	isDir := func(p string) bool { st, err := os.Stat(p); return err == nil && st.IsDir() }
	var res []string
	for _, i := range inputs {
		if strings.ContainsAny(i, "*?[") && !exists(i) {
			hits := pyGlob(i)
			if len(hits) == 0 {
				return nil, fmt.Errorf("%s : aucun fichier ni dossier correspondant", i)
			}
			sort.Strings(hits)
			for _, h := range hits {
				if _, base := splitPath(h); isDir(h) || (strings.HasPrefix(base, "raw") && strings.HasSuffix(h, ".json")) {
					res = append(res, h)
				}
			}
		} else {
			res = append(res, i)
		}
	}
	var out []string
	for _, i := range res {
		if isDir(i) && !exists(pyJoin(i, "raw.json")) {
			ents, err := os.ReadDir(i)
			if err != nil {
				return nil, errors.New(pyOSError(err))
			}
			var subs []string
			for _, e := range ents {
				if st, err := os.Stat(pyJoin(pyJoin(i, e.Name()), "raw.json")); err == nil && st.Mode().IsRegular() {
					subs = append(subs, pyJoin(i, e.Name()))
				}
			}
			if len(subs) > 0 {
				sort.Strings(subs)
				out = append(out, subs...)
				continue
			}
		}
		out = append(out, i)
	}
	return out, nil
}

// splitPath : os.path.split.
func splitPath(p string) (string, string) {
	vol := filepath.VolumeName(p)
	rest := p[len(vol):]
	i := len(rest)
	for i > 0 && !os.IsPathSeparator(rest[i-1]) {
		i--
	}
	head, tail := rest[:i], rest[i:]
	if trimmed := strings.TrimRightFunc(head, func(r rune) bool { return r < utf8.RuneSelf && os.IsPathSeparator(uint8(r)) }); trimmed != "" {
		head = trimmed
	}
	return vol + head, tail
}

// pyGlob : glob.glob(pattern) Python (non récursif) : un joker ne correspond pas aux noms commençant par « . »
// (sauf motif commençant par « . »), « [!...] » = négation, casse ignorée sous Windows ; ordre non garanti.
func pyGlob(pattern string) []string { return iglob(pattern, false) }

func iglob(pathname string, dironly bool) []string {
	dirname, basename := splitPath(pathname)
	if !hasMagic(pathname) {
		if basename != "" {
			if _, err := os.Lstat(pathname); err == nil {
				return []string{pathname}
			}
		} else if st, err := os.Stat(dirname); err == nil && st.IsDir() {
			return []string{pathname}
		}
		return nil
	}
	if dirname == "" {
		return glob1("", basename, dironly)
	}
	var dirs []string
	if dirname != pathname && hasMagic(dirname) {
		dirs = iglob(dirname, true)
	} else {
		dirs = []string{dirname}
	}
	var out []string
	for _, d := range dirs {
		var names []string
		if hasMagic(basename) {
			names = glob1(d, basename, dironly)
		} else if basename != "" {
			if _, err := os.Lstat(pyJoin(d, basename)); err == nil {
				names = []string{basename}
			}
		} else if st, err := os.Stat(d); err == nil && st.IsDir() {
			names = []string{basename}
		}
		for _, n := range names {
			out = append(out, pyJoin(d, n))
		}
	}
	return out
}

func glob1(dirname, pattern string, dironly bool) []string {
	d := dirname
	if d == "" {
		d = "."
	}
	ents, err := os.ReadDir(d)
	if err != nil {
		return nil
	}
	re := fnmatchRe(pattern)
	var out []string
	for _, e := range ents {
		n := e.Name()
		if dironly {
			if st, err := os.Stat(filepath.Join(d, n)); err != nil || !st.IsDir() {
				continue
			}
		}
		if strings.HasPrefix(n, ".") && !strings.HasPrefix(pattern, ".") {
			continue
		}
		if re != nil && re.MatchString(n) {
			out = append(out, n)
		}
	}
	return out
}

// fnmatchRe : fnmatch.translate Python (casse ignorée sous Windows, comme os.path.normcase) ; nil si le motif
// donne une expression invalide (Python lèverait re.error).
func fnmatchRe(pat string) *regexp.Regexp {
	var b strings.Builder
	if windows {
		b.WriteString("(?i)")
	}
	b.WriteString(`(?s)^`)
	p := []rune(pat)
	n := len(p)
	for i := 0; i < n; {
		c := p[i]
		i++
		switch c {
		case '*':
			b.WriteString(".*")
			for i < n && p[i] == '*' {
				i++
			}
		case '?':
			b.WriteString(".")
		case '[':
			k := i
			if k < n && p[k] == '!' {
				k++
			}
			if k < n && p[k] == ']' {
				k++
			}
			for k < n && p[k] != ']' {
				k++
			}
			if k >= n {
				b.WriteString(`\[`)
				continue
			}
			cls, ok := fnClass(p, i, k)
			if !ok {
				return nil
			}
			b.WriteString(cls)
			i = k + 1
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	b.WriteString(`$`)
	re, err := regexp.Compile(b.String())
	if err != nil {
		return nil
	}
	return re
}

// fnClass : classe « [...] » de fnmatch.translate (p[i:k] entre les crochets), en syntaxe RE2.
func fnClass(p []rune, i, k int) (string, bool) {
	esc := func(s []rune) string {
		return strings.NewReplacer(`\`, `\\`, `-`, `\-`).Replace(string(s))
	}
	stuff := p[i:k]
	var body string
	if !strings.ContainsRune(string(stuff), '-') {
		body = strings.ReplaceAll(string(stuff), `\`, `\\`)
	} else {
		var chunks [][]rune
		x := i + 1
		if p[i] == '!' {
			x = i + 2
		}
		for {
			f := -1
			for y := x; y < k; y++ {
				if p[y] == '-' {
					f = y
					break
				}
			}
			if f < 0 {
				break
			}
			chunks = append(chunks, append([]rune(nil), p[i:f]...))
			i = f + 1
			x = f + 3
		}
		if chunk := p[i:k]; len(chunk) > 0 {
			chunks = append(chunks, append([]rune(nil), chunk...))
		} else {
			chunks[len(chunks)-1] = append(chunks[len(chunks)-1], '-')
		}
		for y := len(chunks) - 1; y > 0; y-- { // plages vides retirées (invalides en expression régulière)
			prev := chunks[y-1]
			if len(prev) > 0 && len(chunks[y]) > 0 && prev[len(prev)-1] > chunks[y][0] {
				chunks[y-1] = append(prev[:len(prev)-1:len(prev)-1], chunks[y][1:]...)
				chunks = append(chunks[:y], chunks[y+1:]...)
			}
		}
		parts := make([]string, len(chunks))
		for y, ch := range chunks {
			parts[y] = esc(ch)
		}
		body = strings.Join(parts, "-")
	}
	body = regexp.MustCompile(`([&~|])`).ReplaceAllString(body, `\$1`)
	switch {
	case body == "":
		return `[^\x00-\x{10FFFF}]`, true // classe vide : aucun caractère
	case body == "!":
		return ".", true
	}
	// lecture de la classe Python obtenue (« ^ » initial, échappements « \x », plages « a-b ») -> RE2
	r := []rune(body)
	neg := false
	switch r[0] {
	case '!':
		neg, r = true, r[1:]
	case '^', '[':
		r = append([]rune{'\\'}, r...)
	}
	atom := func(y int) (rune, int) {
		if r[y] == '\\' && y+1 < len(r) {
			return r[y+1], y + 2
		}
		return r[y], y + 1
	}
	var out strings.Builder
	out.WriteByte('[')
	if neg {
		out.WriteByte('^')
	}
	for y := 0; y < len(r); {
		lo, ny := atom(y)
		y = ny
		hi := lo
		if y+1 < len(r) && r[y] == '-' {
			hi, y = atom(y + 1)
			if hi < lo {
				return "", false
			}
		}
		fmt.Fprintf(&out, `\x{%x}-\x{%x}`, lo, hi)
	}
	out.WriteByte(']')
	return out.String(), true
}
