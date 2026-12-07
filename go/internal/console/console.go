// Package console : terminal (couleurs, saisie, saisie masquée, Ctrl+C, sélection rapide) et ouverture de
// fichiers / URL, sans dépendance externe ni processus intermédiaire sous Windows (pas de cmd.exe ni de rundll32).
//
// Ctrl+C (CatchInterrupt) : pendant une saisie, Input / Password renvoient ErrInterrupt (comme input() Python lève
// KeyboardInterrupt) ; hors saisie, l'interruption est remise sur le canal renvoyé par CatchInterrupt. Une lecture
// interrompue reste en attente et servira à la saisie suivante (la lecture bloquante de l'entrée ne peut pas être
// annulée proprement).
package console

import (
	"bufio"
	"errors"
	"io"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
)

// ErrInterrupt : saisie interrompue par Ctrl+C.
var ErrInterrupt = errors.New("interrompu")

type lineRes struct {
	s   string
	err error
}

var (
	inMu      sync.Mutex // une saisie à la fois
	in        *bufio.Reader
	pending   chan lineRes // lecture en cours (saisie interrompue) : servira à la saisie suivante
	abandoned bool         // la lecture en attente a été abandonnée sur Ctrl+C

	intrMu  sync.Mutex
	waiting chan struct{}            // saisie en attente : reçoit Ctrl+C
	seq     int                      // numéro de la dernière saisie
	outside = make(chan struct{}, 1) // Ctrl+C reçu hors saisie
	sigOnce sync.Once
)

func reader() *bufio.Reader {
	if in == nil {
		in = bufio.NewReader(os.Stdin)
	}
	return in
}

// startRead : lecture d'une ligne dans une goroutine (reprend la lecture laissée en attente par une saisie
// interrompue). Appelé sous inMu.
func startRead() chan lineRes {
	if pending == nil {
		ch := make(chan lineRes, 1)
		r := reader()
		go func() {
			s, err := r.ReadString('\n')
			ch <- lineRes{s, err}
		}()
		pending = ch
	}
	return pending
}

func readLine(prompt string, hide bool) (string, error) {
	inMu.Lock()
	defer inMu.Unlock()
	os.Stdout.WriteString(prompt)
	restore := func() {}
	if hide {
		restore = noEcho()
	}
	intr := make(chan struct{}, 1)
	intrMu.Lock()
	waiting = intr
	seq++
	intrMu.Unlock()
	res := startRead()
	var r lineRes
	interrupted := false
wait:
	for {
		select {
		case r = <-res:
			pending = nil
			if abandoned && r.err == io.EOF && r.s == "" {
				// Windows : Ctrl+C termine aussi la lecture console en cours (0 caractère, rendu comme une fin de
				// fichier) ; ce résultat de la saisie abandonnée n'est pas une fin d'entrée : nouvelle lecture
				abandoned = false
				res = startRead()
				continue wait
			}
			abandoned = false
		case <-intr:
			interrupted = true
			abandoned = true
		}
		break wait
	}
	intrMu.Lock()
	waiting = nil
	intrMu.Unlock()
	restore() // écho rétabli aussi après Ctrl+C
	if interrupted {
		return "", ErrInterrupt
	}
	if hide {
		os.Stdout.WriteString("\n")
	}
	if r.err != nil && (r.err != io.EOF || r.s == "") {
		return "", io.EOF
	}
	return strings.TrimRight(r.s, "\r\n"), nil
}

// Input : équivalent de input() Python : affiche le prompt, lit une ligne (sans fin de ligne).
// io.EOF si l'entrée est fermée, ErrInterrupt sur Ctrl+C (après CatchInterrupt).
func Input(prompt string) (string, error) { return readLine(prompt, false) }

// Password : saisie sans écho (repli : saisie visible si le terminal ne le permet pas) ; l'écho est rétabli dans
// tous les cas, Ctrl+C compris.
func Password(prompt string) (string, error) { return readLine(prompt, true) }

// CatchInterrupt : intercepte Ctrl+C (os/signal) pour le reste du processus et renvoie le canal des
// interruptions reçues hors saisie. SIGTERM aussi : sous Windows, le runtime Go traduit la fermeture de la fenêtre
// (CTRL_CLOSE_EVENT) en SIGTERM et ne laisse quelques secondes au programme (raw.json partiel) que s'il est écouté.
func CatchInterrupt() <-chan struct{} {
	sigOnce.Do(func() {
		c := make(chan os.Signal, 8)
		signal.Notify(c, os.Interrupt, syscall.SIGTERM)
		go func() {
			for range c {
				Interrupt()
			}
		}()
	})
	return outside
}

// Interrupt : remet une interruption (Ctrl+C) à la saisie en cours, sinon au canal de CatchInterrupt.
// Appelé par le gestionnaire de signal ; utilisable dans les tests.
func Interrupt() {
	intrMu.Lock()
	defer intrMu.Unlock()
	if waiting != nil {
		select {
		case waiting <- struct{}{}:
		default:
		}
		return
	}
	select {
	case outside <- struct{}{}:
	default:
	}
}

// Waiting : numéro de la saisie qui attend une ligne, 0 si aucune (tests).
func Waiting() int {
	intrMu.Lock()
	defer intrMu.Unlock()
	if waiting == nil {
		return 0
	}
	return seq
}

// DrainInterrupts : oublie les interruptions reçues hors saisie et pas encore traitées.
func DrainInterrupts() {
	for {
		select {
		case <-outside:
		default:
			return
		}
	}
}

// Reset : oublie le lecteur d'entrée et la lecture en attente (après remplacement de os.Stdin, dans les tests).
func Reset() {
	inMu.Lock()
	in = nil
	pending = nil
	abandoned = false
	inMu.Unlock()
}
