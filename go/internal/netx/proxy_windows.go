//go:build windows

package netx

// Proxy système Windows de l'utilisateur, résolu comme le fait Windows (portage de gcpaudit/winproxy.py) :
// WinHttpGetIEProxyConfigForCurrentUser, puis, si un script PAC (AutoConfigURL) ou la détection automatique
// est configuré, WinHttpGetProxyForUrl (script PAC, puis WPAD) ; sinon configuration statique et liste
// d'exclusion. Appels système directs (winhttp.dll de System32), sans processus ni dépendance. Toute erreur
// est silencieuse : pas de proxy système (connexion directe). Si WinHTTP est inutilisable, repli sur les
// valeurs du registre (ProxyEnable / ProxyServer / ProxyOverride), comme urllib Python.

import (
	"fmt"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"unsafe"
)

const (
	autoProxyAutoDetect       = 0x1 // WINHTTP_AUTOPROXY_AUTO_DETECT
	autoProxyConfigURL        = 0x2 // WINHTTP_AUTOPROXY_CONFIG_URL
	autoDetectDHCP            = 0x1 // WINHTTP_AUTO_DETECT_TYPE_DHCP
	autoDetectDNSA            = 0x2 // WINHTTP_AUTO_DETECT_TYPE_DNS_A
	accessNoProxy             = 1   // WINHTTP_ACCESS_TYPE_NO_PROXY
	accessNamedProxy          = 3   // WINHTTP_ACCESS_TYPE_NAMED_PROXY
	loadLibrarySearchSystem32 = 0x800

	srcPAC    = "script PAC"
	srcWPAD   = "détection automatique (WPAD)"
	srcStatic = "paramètres Windows"
)

// WINHTTP_CURRENT_USER_IE_PROXY_CONFIG (chaînes allouées par WinHTTP, libérées par GlobalFree).
type ieProxyConfig struct {
	AutoDetect    int32 // BOOL
	AutoConfigURL *uint16
	Proxy         *uint16
	ProxyBypass   *uint16
}

// WINHTTP_AUTOPROXY_OPTIONS.
type autoProxyOptions struct {
	Flags                 uint32
	AutoDetectFlags       uint32
	AutoConfigURL         *uint16
	Reserved              uintptr
	ReservedDW            uint32
	AutoLogonIfChallenged int32 // BOOL
}

// WINHTTP_PROXY_INFO (chaînes libérées par GlobalFree).
type proxyInfo struct {
	AccessType  uint32
	Proxy       *uint16
	ProxyBypass *uint16
}

var (
	kernel32         = syscall.NewLazyDLL("kernel32.dll") // DLL système connue : chargée depuis System32
	procLoadLibrary  = kernel32.NewProc("LoadLibraryExW")
	procGlobalFree   = kernel32.NewProc("GlobalFree")
	winhttpOnce      sync.Once
	winhttpErr       error
	winhttpMod       *syscall.DLL
	procGetIEConfig  *syscall.Proc
	procOpen         *syscall.Proc
	procGetProxy     *syscall.Proc
	procCloseHandle  *syscall.Proc
	internetSettings = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`
)

// loadWinHTTP : winhttp.dll de System32 uniquement (jamais une DLL déposée à côté de l'exécutable).
func loadWinHTTP() error {
	winhttpOnce.Do(func() {
		name, _ := syscall.UTF16PtrFromString("winhttp.dll")
		h, _, e := procLoadLibrary.Call(uintptr(unsafe.Pointer(name)), 0, loadLibrarySearchSystem32)
		if h == 0 {
			winhttpErr = e
			return
		}
		dll := &syscall.DLL{Name: "winhttp.dll", Handle: syscall.Handle(h)}
		winhttpMod = dll
		for _, p := range []struct {
			dst  **syscall.Proc
			name string
		}{{&procGetIEConfig, "WinHttpGetIEProxyConfigForCurrentUser"}, {&procOpen, "WinHttpOpen"},
			{&procGetProxy, "WinHttpGetProxyForUrl"}, {&procCloseHandle, "WinHttpCloseHandle"}} {
			if *p.dst, winhttpErr = dll.FindProc(p.name); winhttpErr != nil {
				return
			}
		}
	})
	return winhttpErr
}

// wstr : chaîne UTF-16 terminée par un zéro (mémoire WinHTTP).
func wstr(p *uint16) string {
	if p == nil {
		return ""
	}
	n := 0
	for ptr := unsafe.Pointer(p); *(*uint16)(ptr) != 0 && n < 1<<20; n++ {
		ptr = unsafe.Add(ptr, 2)
	}
	return syscall.UTF16ToString(unsafe.Slice(p, n))
}

// take : lit puis libère (GlobalFree) une chaîne allouée par WinHTTP.
func take(p *uint16) string {
	if p == nil {
		return ""
	}
	s := wstr(p)
	procGlobalFree.Call(uintptr(unsafe.Pointer(p)))
	return s
}

// systemProxyFor : (URL du proxy ou "", source) pour target, comme system_proxy Python ; source parmi
// « script PAC », « détection automatique (WPAD) », « paramètres Windows » ("" si aucun proxy configuré).
func systemProxyFor(target string) (proxy, source string) {
	defer func() {
		if recover() != nil {
			proxy, source = "", ""
		}
	}()
	if loadWinHTTP() != nil {
		return registryProxy(target)
	}
	var cfg ieProxyConfig
	if r, _, _ := procGetIEConfig.Call(uintptr(unsafe.Pointer(&cfg))); r == 0 {
		return registryProxy(target)
	}
	autoURL, static, bypass := take(cfg.AutoConfigURL), take(cfg.Proxy), take(cfg.ProxyBypass)
	pacErr := "" // script PAC configuré mais inutilisable (injoignable hors VPN, invalide) : signalé dans la source
	if autoURL != "" || cfg.AutoDetect != 0 {
		p, src, ok, perr := autoProxy(target, autoURL, cfg.AutoDetect != 0)
		if ok {
			return p, src
		}
		pacErr = perr
	}
	note := ""
	if pacErr != "" {
		note = " ; " + pacErr
	}
	if static != "" {
		if bypassed(hostname(target), bypass) {
			return "", srcStatic + note
		}
		return firstProxy(static, "https"), srcStatic + note
	}
	return "", pacErr
}

// autoProxy : script PAC (AutoConfigURL) puis détection automatique (WPAD, DHCP et DNS), évalués par WinHTTP
// pour target ; ok=false si aucun n'a abouti (repli sur la configuration statique).
func autoProxy(target, pac string, detect bool) (proxy, source string, ok bool, pacErr string) {
	agent, _ := syscall.UTF16PtrFromString("gcpaudit")
	h, _, _ := procOpen.Call(uintptr(unsafe.Pointer(agent)), accessNoProxy, 0, 0, 0)
	if h == 0 {
		return "", "", false, ""
	}
	defer procCloseHandle.Call(h)
	u16, err := syscall.UTF16PtrFromString(target)
	if err != nil {
		return "", "", false, ""
	}
	type try struct {
		flags, detect uint32
		pac, label    string
	}
	var tries []try
	if pac != "" {
		tries = append(tries, try{autoProxyConfigURL, 0, pac, srcPAC})
	}
	if detect {
		tries = append(tries, try{autoProxyAutoDetect, autoDetectDHCP | autoDetectDNSA, "", srcWPAD})
	}
	for _, t := range tries {
		opts := autoProxyOptions{Flags: t.flags, AutoDetectFlags: t.detect, AutoLogonIfChallenged: 1}
		if t.pac != "" {
			if opts.AutoConfigURL, err = syscall.UTF16PtrFromString(t.pac); err != nil {
				continue
			}
		}
		var info proxyInfo
		r, _, callErr := procGetProxy.Call(h, uintptr(unsafe.Pointer(u16)), uintptr(unsafe.Pointer(&opts)),
			uintptr(unsafe.Pointer(&info)))
		runtime.KeepAlive(opts.AutoConfigURL)
		runtime.KeepAlive(u16)
		if r == 0 {
			if t.pac != "" { // 12167 : script injoignable, 12166 : erreur dans le script...
				code := uint32(0)
				if en, ok := callErr.(syscall.Errno); ok {
					code = uint32(en)
				}
				pacErr = fmt.Sprintf("script PAC inutilisable : WinHTTP %d", code)
			}
			continue
		}
		list := take(info.Proxy)
		take(info.ProxyBypass)
		if info.AccessType == accessNamedProxy && list != "" {
			return firstProxy(list, "https"), t.label, true, ""
		}
		return "", t.label, true, "" // le script répond DIRECT
	}
	return "", "", false, pacErr
}

// ------------------------------------------------------------------ registre (repli)

func regValue(h syscall.Handle, name string) (uint32, []byte) {
	n, _ := syscall.UTF16PtrFromString(name)
	var typ, size uint32
	if syscall.RegQueryValueEx(h, n, nil, &typ, nil, &size) != nil || size == 0 {
		return 0, nil
	}
	buf := make([]byte, size)
	if syscall.RegQueryValueEx(h, n, nil, &typ, &buf[0], &size) != nil {
		return 0, nil
	}
	return typ, buf[:size]
}

func regString(h syscall.Handle, name string) string {
	typ, b := regValue(h, name)
	if (typ != syscall.REG_SZ && typ != syscall.REG_EXPAND_SZ) || len(b) < 2 {
		return ""
	}
	return syscall.UTF16ToString(unsafe.Slice((*uint16)(unsafe.Pointer(&b[0])), len(b)/2))
}

// regEnabled : valeur booléenne du registre : REG_DWORD / REG_QWORD non nul, ou REG_SZ numérique non nul
// (ProxyEnable est parfois écrit en chaîne par des scripts ou des GPO).
func regEnabled(h syscall.Handle, name string) bool {
	typ, b := regValue(h, name)
	switch typ {
	case syscall.REG_DWORD, 11: // REG_QWORD
		for _, x := range b {
			if x != 0 {
				return true
			}
		}
	case syscall.REG_SZ, syscall.REG_EXPAND_SZ:
		n, err := strconv.Atoi(strings.TrimSpace(regString(h, name)))
		return err == nil && n != 0
	}
	return false
}

// registryProxy : proxy statique des paramètres Internet de l'utilisateur (ProxyEnable, ProxyServer,
// ProxyOverride), utilisé seulement si WinHTTP ne répond pas.
func registryProxy(target string) (string, string) {
	var h syscall.Handle
	k, _ := syscall.UTF16PtrFromString(internetSettings)
	if syscall.RegOpenKeyEx(syscall.HKEY_CURRENT_USER, k, 0, syscall.KEY_READ, &h) != nil {
		return "", ""
	}
	defer syscall.RegCloseKey(h)
	if !regEnabled(h, "ProxyEnable") {
		return "", ""
	}
	static := regString(h, "ProxyServer")
	if static == "" {
		return "", ""
	}
	if bypassed(hostname(target), regString(h, "ProxyOverride")) {
		return "", srcStatic
	}
	return firstProxy(static, "https"), srcStatic
}
