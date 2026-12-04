//go:build !windows

package cli

import "os"

// ownerOnly : fichier sensible (raw.json) : mode 600.
func ownerOnly(path string) { _ = os.Chmod(path, 0o600) }
