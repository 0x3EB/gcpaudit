package console

import (
	"bufio"
	"errors"
	"io"
	"testing"
	"time"
)

// ctrlCReader simule la lecture console Windows : au Ctrl+C, la lecture en cours se termine par 0 caractère
// (STATUS_ALERTED, rendu comme io.EOF par le runtime Go) ; les lectures suivantes attendent une vraie saisie.
type ctrlCReader struct {
	ctrlC chan struct{}
	lines chan string
	first bool
}

func (r *ctrlCReader) Read(p []byte) (int, error) {
	if !r.first {
		r.first = true
		select {
		case <-r.ctrlC:
			return 0, io.EOF
		case s := <-r.lines:
			return copy(p, s), nil
		}
	}
	return copy(p, <-r.lines), nil
}

func waitInput(t *testing.T, after int) int {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(2 * time.Millisecond) {
		if n := Waiting(); n > after {
			return n
		}
	}
	t.Fatal("aucune saisie en attente")
	return 0
}

// Ctrl+C pendant une saisie, signal livré avant la fin de la lecture : la saisie suivante (pause finale du
// double-clic) attend bien une ligne au lieu de rendre la fin de fichier de la lecture abandonnée.
func TestCtrlCDoesNotSkipNextInput(t *testing.T) {
	rd := &ctrlCReader{ctrlC: make(chan struct{}), lines: make(chan string, 1)}
	inMu.Lock()
	in, pending, abandoned = bufio.NewReader(rd), nil, false
	inMu.Unlock()
	t.Cleanup(Reset)

	done := make(chan error, 1)
	go func() { _, err := Input("Choix [1] : "); done <- err }()
	n := waitInput(t, 0)
	Interrupt()
	close(rd.ctrlC)
	if err := <-done; !errors.Is(err, ErrInterrupt) {
		t.Fatalf("saisie interrompue : %v", err)
	}
	res := make(chan string, 1)
	go func() { s, _ := Input("Appuie sur Entrée pour fermer… "); res <- s }()
	waitInput(t, n)
	select {
	case s := <-res:
		t.Fatalf("la pause rend la main sans attendre Entrée (%q)", s)
	case <-time.After(200 * time.Millisecond):
	}
	rd.lines <- "ok\n"
	if s := <-res; s != "ok" {
		t.Fatalf("ligne lue : %q", s)
	}
}
