package cli

import (
	"fmt"
	"os"
	"regexp"
	"runtime"
	"strings"
	"sync"

	"gcpaudit/internal/console"
)

var ansiRe = regexp.MustCompile(`\x1b\[[0-9;]*m`)

// sink : état partagé des sorties : copie de la console dans gcpaudit.log (historique conservé avant
// l'ouverture du journal), arrêt des sorties de la commande après Ctrl+C.
type sink struct {
	mu      sync.Mutex
	log     *os.File
	hist    []string
	stopped bool
}

// Out : sorties console (couleurs) avec copie sans couleurs dans le journal.
type Out struct {
	color bool
	s     *sink
	force bool // sorties de l'interruption : écrites même après l'arrêt
}

func NewOut(color bool) *Out {
	vt := console.EnableVT()
	return &Out{color: color && vt && console.IsTerminal(os.Stdout) && os.Getenv("NO_COLOR") == "", s: &sink{}}
}

func (o *Out) C(code, s string) string {
	if o.color {
		return "\033[" + code + "m" + s + "\033[0m"
	}
	return s
}

// textLine : ligne de journal en mode texte Python (« \n » -> CRLF sous Windows).
func textLine(s string) string {
	s += "\n"
	if runtime.GOOS == "windows" {
		s = strings.ReplaceAll(s, "\n", "\r\n")
	}
	return s
}

func (o *Out) emit(w *os.File, s string) {
	o.s.mu.Lock()
	if o.s.stopped && !o.force {
		o.s.mu.Unlock()
		select {} // commande interrompue (Ctrl+C) : plus aucune sortie ni action, le processus se termine
	}
	fmt.Fprintln(w, s)
	line := ansiRe.ReplaceAllString(s, "")
	if o.s.log != nil {
		if _, err := o.s.log.WriteString(textLine(line)); err != nil {
			o.s.log.Close()
			o.s.log = nil
		}
	} else if len(o.s.hist) < 5000 {
		o.s.hist = append(o.s.hist, line)
	}
	o.s.mu.Unlock()
}

func (o *Out) Info(s string) { o.emit(os.Stdout, s) }
func (o *Out) Ok(s string)   { o.emit(os.Stdout, o.C("32", s)) }
func (o *Out) Warn(s string) { o.emit(os.Stderr, o.C("33", s)) }
func (o *Out) Err(s string)  { o.emit(os.Stderr, o.C("31;1", s)) }

// LogTo : copie de la console (sans couleurs) dans un fichier, historique compris : trace de l'audit après la
// fermeture de la fenêtre. Sans effet si un journal est déjà ouvert ou si le fichier ne peut pas l'être.
func (o *Out) LogTo(path string) {
	o.s.mu.Lock()
	defer o.s.mu.Unlock()
	if o.s.log != nil {
		return
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o666)
	if err != nil {
		return
	}
	for _, line := range o.s.hist {
		_, _ = f.WriteString(textLine(line))
	}
	o.s.hist = nil
	o.s.log = f
}

// stop : après Ctrl+C, bloque les sorties de la commande en cours ; renvoie la sortie de l'interruption.
func (o *Out) stop() *Out {
	o.s.mu.Lock()
	o.s.stopped = true
	o.s.mu.Unlock()
	f := *o
	f.force = true
	return &f
}

func (o *Out) close() {
	o.s.mu.Lock()
	if o.s.log != nil {
		o.s.log.Close()
		o.s.log = nil
	}
	o.s.mu.Unlock()
}
