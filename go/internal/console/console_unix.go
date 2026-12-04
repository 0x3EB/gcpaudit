//go:build !windows

package console

import (
	"os"
	"os/exec"
	"runtime"
	"sync"
)

func EnableVT() bool { return true }

// IsTerminal : f est un terminal (isatty : /dev/null, périphérique caractère, n'en est pas un).
func IsTerminal(f *os.File) bool { return isatty(f) }

func stty(arg string) bool {
	cmd := exec.Command("stty", arg)
	cmd.Stdin = os.Stdin
	return cmd.Run() == nil
}

func noEcho() func() {
	if !IsTerminal(os.Stdin) || !stty("-echo") {
		return func() {}
	}
	var once sync.Once
	return func() { once.Do(func() { stty("echo") }) }
}

// QuickEditOff : sans objet hors de la console Windows.
func QuickEditOff() func() { return func() {} }

// Open : ouvre un fichier ou une URL avec l'application par défaut.
func Open(target string) error {
	name := "xdg-open"
	if runtime.GOOS == "darwin" {
		name = "open"
	}
	cmd := exec.Command(name, target)
	cmd.Stdout, cmd.Stderr = nil, nil
	return cmd.Start()
}
