//go:build windows

package console

import (
	"os"
	"sync"
	"syscall"
	"unsafe"
)

var (
	kernel32         = syscall.NewLazyDLL("kernel32.dll")
	shell32          = syscall.NewLazyDLL("shell32.dll")
	procGetMode      = kernel32.NewProc("GetConsoleMode")
	procSetMode      = kernel32.NewProc("SetConsoleMode")
	procShellExecute = shell32.NewProc("ShellExecuteW")
)

const (
	enableVT        = 0x0004 // ENABLE_VIRTUAL_TERMINAL_PROCESSING (sortie)
	enableEcho      = 0x0004 // ENABLE_ECHO_INPUT (entrée)
	enableQuickEdit = 0x0040 // ENABLE_QUICK_EDIT_MODE (entrée)
	enableExtended  = 0x0080 // ENABLE_EXTENDED_FLAGS (entrée : requis pour modifier QUICK_EDIT)
)

func getMode(h syscall.Handle) (uint32, bool) {
	var m uint32
	r, _, _ := procGetMode.Call(uintptr(h), uintptr(unsafe.Pointer(&m)))
	return m, r != 0
}

func setMode(h syscall.Handle, m uint32) bool {
	r, _, _ := procSetMode.Call(uintptr(h), uintptr(m))
	return r != 0
}

// EnableVT : séquences ANSI sur la console Windows 10+ (SetConsoleMode).
func EnableVT() bool {
	ok := false
	for _, f := range []*os.File{os.Stdout, os.Stderr} {
		h := syscall.Handle(f.Fd())
		if m, got := getMode(h); got && setMode(h, m|enableVT) {
			ok = true
		}
	}
	return ok
}

// IsTerminal : f est une console.
func IsTerminal(f *os.File) bool {
	_, ok := getMode(syscall.Handle(f.Fd()))
	return ok
}

func noEcho() func() {
	h := syscall.Handle(os.Stdin.Fd())
	m, ok := getMode(h)
	if !ok || !setMode(h, m&^enableEcho) {
		return func() {}
	}
	var once sync.Once
	return func() { once.Do(func() { setMode(h, m) }) }
}

// QuickEditOff : désactive la sélection rapide (QuickEdit) de la console pendant la collecte : un clic dans la
// fenêtre suspendrait l'écriture, donc l'audit. Renvoie la restauration du mode d'origine (sans effet hors console).
func QuickEditOff() func() {
	h, err := syscall.GetStdHandle(syscall.STD_INPUT_HANDLE)
	if err != nil {
		return func() {}
	}
	old, ok := getMode(h)
	if !ok || !setMode(h, (old&^enableQuickEdit)|enableExtended) {
		return func() {}
	}
	var once sync.Once
	return func() { once.Do(func() { setMode(h, old) }) }
}

// Open : ouvre un fichier ou une URL avec l'application par défaut (ShellExecuteW « open »).
func Open(target string) error {
	verb, _ := syscall.UTF16PtrFromString("open")
	t, err := syscall.UTF16PtrFromString(target)
	if err != nil {
		return err
	}
	r, _, e := procShellExecute.Call(0, uintptr(unsafe.Pointer(verb)), uintptr(unsafe.Pointer(t)), 0, 0, 1)
	if r <= 32 {
		return e
	}
	return nil
}
