//go:build darwin || freebsd || netbsd || openbsd || dragonfly

package console

import "syscall"

const ioctlReadTermios = syscall.TIOCGETA
