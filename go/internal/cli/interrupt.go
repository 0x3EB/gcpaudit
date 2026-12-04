package cli

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"sync"

	"gcpaudit/internal/console"
	"gcpaudit/internal/httpc"
	"gcpaudit/internal/j"
)

// Ctrl+C (KeyboardInterrupt Python) :
//   - pendant une saisie : la saisie renvoie console.ErrInterrupt, traité sur place (sélecteur abandonné,
//     confirmation refusée) ou remonté en errInterrupted (mode guidé) ;
//   - ailleurs (connexion, collecte, analyse) : la commande tourne dans une goroutine ; Main exécute les actions
//     d'interruption enregistrées (raw.json partiel de la collecte en cours, restauration de la console), affiche
//     « [!] interrompu » et rend 130. La commande est figée : ses sorties, saisies et appels d'API bloquent
//     jusqu'à la fin du processus.

var errInterrupted = errors.New("interrompu")

type hook struct {
	mu   sync.Mutex
	fn   func(*Out)
	done bool // retiré par la commande, ou déjà exécuté
	ran  bool // exécuté par l'interruption
}

var hooks struct {
	mu   sync.Mutex
	list []*hook
}

// onInterrupt : enregistre une action d'interruption ; la fonction renvoyée la retire. Si l'interruption l'a déjà
// exécutée, elle ne rend pas la main (la commande s'arrête là pendant que le processus se termine).
func onInterrupt(fn func(*Out)) func() {
	h := &hook{fn: fn}
	hooks.mu.Lock()
	hooks.list = append(hooks.list, h)
	hooks.mu.Unlock()
	return func() {
		h.mu.Lock()
		ran := h.ran
		h.done = true
		h.mu.Unlock()
		hooks.mu.Lock()
		for i, x := range hooks.list {
			if x == h {
				hooks.list = append(hooks.list[:i], hooks.list[i+1:]...)
				break
			}
		}
		hooks.mu.Unlock()
		if ran {
			select {}
		}
	}
}

// runHooks : actions d'interruption, de la plus récente à la plus ancienne.
func runHooks(o *Out) {
	hooks.mu.Lock()
	list := hooks.list
	hooks.list = nil
	hooks.mu.Unlock()
	for i := len(list) - 1; i >= 0; i-- {
		h := list[i]
		h.mu.Lock()
		if !h.done {
			h.done, h.ran = true, true
			func() {
				defer func() {
					if r := recover(); r != nil {
						o.Err(fmt.Sprintf("[!] erreur inattendue : %v", r))
					}
				}()
				h.fn(o)
			}()
		}
		h.mu.Unlock()
	}
}

// run : exécute une commande (ou le mode guidé) avec la gestion de Ctrl+C et des erreurs inattendues.
func run(out *Out, fn func() int) int {
	intr := console.CatchInterrupt()
	console.DrainInterrupts()
	done := make(chan int, 1)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				if r == errInterrupted {
					out.Err("\n[!] interrompu")
					done <- 130
					return
				}
				buf := make([]byte, 64<<10)
				n := runtime.Stack(buf, false)
				fmt.Fprintf(os.Stderr, "%s\n", buf[:n])
				out.Err(fmt.Sprintf("[!] erreur inattendue : %v", r))
				done <- 1
			}
		}()
		done <- fn()
	}()
	select {
	case rc := <-done:
		return rc
	case <-intr:
		f := out.stop()
		runHooks(f)
		f.Err("\n[!] interrompu")
		return 130
	}
}

// guard : client d'API de la collecte, figé après Ctrl+C (plus aucun nouvel appel réseau pendant l'écriture du
// raw.json partiel).
type guard struct {
	httpc.API
	stop chan struct{}
}

func newGuard(api httpc.API) *guard { return &guard{API: api, stop: make(chan struct{})} }

func (g *guard) wait() {
	select {
	case <-g.stop:
		select {}
	default:
	}
}

func (g *guard) halt() {
	select {
	case <-g.stop:
	default:
		close(g.stop)
	}
}

func (g *guard) Get(u string, p *j.OMap) *j.OMap { g.wait(); return g.API.Get(u, p) }
func (g *guard) Post(u string, body any, p *j.OMap) *j.OMap {
	g.wait()
	return g.API.Post(u, body, p)
}
func (g *guard) Paged(u, field string, p *j.OMap, maxPages int, tokenParam, tokenField string) *j.OMap {
	g.wait()
	return g.API.Paged(u, field, p, maxPages, tokenParam, tokenField)
}
func (g *guard) Aggregated(u, kind string, maxPages int) *j.OMap {
	g.wait()
	return g.API.Aggregated(u, kind, maxPages)
}

// AuthFailed : relaie l'échec définitif du jeton du client sous-jacent.
func (g *guard) AuthFailed() string {
	if a, ok := g.API.(interface{ AuthFailed() string }); ok {
		return a.AuthFailed()
	}
	return ""
}
