//go:build windows

package cli

import (
	"path/filepath"
	"syscall"
	"unsafe"
)

var (
	advapi32        = syscall.NewLazyDLL("advapi32.dll")
	kernel32        = syscall.NewLazyDLL("kernel32.dll")
	procConvertSDDL = advapi32.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")
	procSetFileSec  = advapi32.NewProc("SetFileSecurityW")
	procLocalFree   = kernel32.NewProc("LocalFree")
)

const (
	sddlRevision1     = 1
	daclSecurityInfo  = 0x00000004
	protectedDACLInfo = 0x80000000
	ownerOnlySDDL     = "D:P(A;;FA;;;OW)" // DACL protégée (sans héritage) : accès complet aux seuls « droits du propriétaire »
)

// ownerOnly : fichier sensible (raw.json) : DACL protégée réservée au propriétaire (le chmod 600 n'a pas d'effet
// sous Windows : le fichier hériterait des droits du dossier). false si la DACL n'a pas pu être posée (FAT/exFAT,
// partage réseau sans droit de modifier les permissions).
func ownerOnly(path string) bool {
	p, err := filepath.Abs(path)
	if err != nil {
		return false
	}
	sddl, err := syscall.UTF16PtrFromString(ownerOnlySDDL)
	if err != nil {
		return false
	}
	wp, err := syscall.UTF16PtrFromString(p)
	if err != nil {
		return false
	}
	var sd uintptr
	if r, _, _ := procConvertSDDL.Call(uintptr(unsafe.Pointer(sddl)), sddlRevision1, uintptr(unsafe.Pointer(&sd)), 0); r == 0 || sd == 0 {
		return false
	}
	defer procLocalFree.Call(sd)
	r, _, _ := procSetFileSec.Call(uintptr(unsafe.Pointer(wp)), daclSecurityInfo|protectedDACLInfo, sd)
	return r != 0
}
