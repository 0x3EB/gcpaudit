//go:build !windows

package cli

import "os"

// ownerOnly : fichier sensible (raw.json) : mode 600 ; false si le mode n'a pas pu être posé.
func ownerOnly(path string) bool { return os.Chmod(path, 0o600) == nil }
