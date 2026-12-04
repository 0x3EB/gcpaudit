//go:build !windows && !linux && !darwin && !freebsd && !netbsd && !openbsd && !dragonfly

package console

import "os"

// isatty : repli (périphérique caractère).
func isatty(f *os.File) bool {
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}
