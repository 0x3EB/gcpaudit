//go:build linux

package console

import "syscall"

const ioctlReadTermios = syscall.TCGETS
