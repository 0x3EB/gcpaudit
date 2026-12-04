//go:build windows

package netx

import (
	"encoding/binary"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"syscall"
	"testing"
	"unsafe"
)

// Disposition mémoire des structures WinHTTP (alignement C : BOOL/DWORD 4 octets, pointeurs alignés).
func TestWinHTTPStructLayout(t *testing.T) {
	p := unsafe.Sizeof(uintptr(0))
	check := func(name string, got, want uintptr) {
		if got != want {
			t.Errorf("%s = %d, attendu %d", name, got, want)
		}
	}
	var ie ieProxyConfig
	check("sizeof(WINHTTP_CURRENT_USER_IE_PROXY_CONFIG)", unsafe.Sizeof(ie), 4*p)
	check("offsetof(lpszAutoConfigUrl)", unsafe.Offsetof(ie.AutoConfigURL), p)
	check("offsetof(lpszProxyBypass)", unsafe.Offsetof(ie.ProxyBypass), 3*p)
	var ao autoProxyOptions
	check("sizeof(WINHTTP_AUTOPROXY_OPTIONS)", unsafe.Sizeof(ao), 8+3*p+map[uintptr]uintptr{4: 4, 8: 0}[p])
	check("offsetof(lpszAutoConfigUrl)", unsafe.Offsetof(ao.AutoConfigURL), 8)
	check("offsetof(dwReserved)", unsafe.Offsetof(ao.ReservedDW), 8+2*p)
	check("offsetof(fAutoLogonIfChallenged)", unsafe.Offsetof(ao.AutoLogonIfChallenged), 12+2*p)
	var pi proxyInfo
	check("sizeof(WINHTTP_PROXY_INFO)", unsafe.Sizeof(pi), 3*p)
	check("offsetof(lpszProxy)", unsafe.Offsetof(pi.Proxy), p)
	// appel réel : ne doit jamais échouer, source connue
	switch _, src := systemProxyFor(RefURL); src {
	case "", srcPAC, srcWPAD, srcStatic:
	default:
		t.Errorf("source %q", src)
	}
}

var (
	advapi32        = syscall.NewLazyDLL("advapi32.dll")
	procRegCreate   = advapi32.NewProc("RegCreateKeyExW")
	procRegSetValue = advapi32.NewProc("RegSetValueExW")
	procRegDelete   = advapi32.NewProc("RegDeleteValueW")
)

func regKey(t *testing.T, path string) syscall.Handle {
	t.Helper()
	var h syscall.Handle
	p, _ := syscall.UTF16PtrFromString(path)
	if r, _, e := procRegCreate.Call(uintptr(syscall.HKEY_CURRENT_USER), uintptr(unsafe.Pointer(p)), 0, 0, 0,
		uintptr(syscall.KEY_ALL_ACCESS), 0, uintptr(unsafe.Pointer(&h)), 0); r != 0 {
		t.Fatalf("RegCreateKeyEx %s : %v", path, e)
	}
	return h
}

func regSet(t *testing.T, h syscall.Handle, name string, typ uint32, data []byte) {
	t.Helper()
	n, _ := syscall.UTF16PtrFromString(name)
	if r, _, e := procRegSetValue.Call(uintptr(h), uintptr(unsafe.Pointer(n)), 0, uintptr(typ),
		uintptr(unsafe.Pointer(&data[0])), uintptr(len(data))); r != 0 {
		t.Fatalf("RegSetValueEx %s : %v", name, e)
	}
}

func regDel(h syscall.Handle, name string) {
	n, _ := syscall.UTF16PtrFromString(name)
	procRegDelete.Call(uintptr(h), uintptr(unsafe.Pointer(n)))
}

func sz(s string) []byte {
	u, _ := syscall.UTF16FromString(s)
	return unsafe.Slice((*byte)(unsafe.Pointer(&u[0])), 2*len(u))
}

// connSettings : valeur DefaultConnectionSettings (WinINet) : magic 0x46, compteur, drapeaux (2 proxy
// statique, 4 script PAC, 8 détection automatique), puis proxy, exclusions et URL du script (ANSI, préfixés
// de leur longueur).
func connSettings(flags uint32, proxy, bypass, pac string) []byte {
	b := binary.LittleEndian.AppendUint32(nil, 0x46)
	b = binary.LittleEndian.AppendUint32(b, 0)
	b = binary.LittleEndian.AppendUint32(b, flags)
	for _, s := range []string{proxy, bypass, pac} {
		b = binary.LittleEndian.AppendUint32(b, uint32(len(s)))
		b = append(b, s...)
	}
	return append(b, make([]byte, 32)...)
}

// Bout en bout sous Wine (GCPAUDIT_WINE=1 : modifie les paramètres Internet de l'utilisateur, à ne pas lancer
// sur un vrai poste) : repli registre, configuration statique et script PAC évalués par WinHTTP.
func TestWinHTTPEndToEnd(t *testing.T) {
	if os.Getenv("GCPAUDIT_WINE") != "1" {
		t.Skip("GCPAUDIT_WINE=1 requis (modifie HKCU\\...\\Internet Settings)")
	}
	if err := loadWinHTTP(); err != nil {
		t.Fatal(err)
	}
	set := regKey(t, internetSettings)
	defer syscall.RegCloseKey(set)
	conn := regKey(t, internetSettings+`\Connections`)
	defer syscall.RegCloseKey(conn)
	defer regDel(conn, "DefaultConnectionSettings")
	for _, v := range []string{"ProxyEnable", "ProxyServer", "ProxyOverride"} {
		defer regDel(set, v)
	}

	// repli registre : ProxyEnable en REG_SZ, liste par schéma, exclusions
	regSet(t, set, "ProxyServer", syscall.REG_SZ, sz("http=127.0.0.1:3128;https=127.0.0.1:3129"))
	regSet(t, set, "ProxyOverride", syscall.REG_SZ, sz("<local>;*.corp.example"))
	for _, c := range []struct {
		typ          uint32
		data         []byte
		target, want string
		src          string
	}{
		{syscall.REG_SZ, sz("1"), RefURL, "http://127.0.0.1:3129", srcStatic},
		{syscall.REG_SZ, sz("1"), "https://intranet/", "", srcStatic},
		{syscall.REG_SZ, sz("1"), "https://git.corp.example/", "", srcStatic},
		{syscall.REG_SZ, sz(" 0 "), RefURL, "", ""},
		{syscall.REG_SZ, sz("oui"), RefURL, "", ""},
		{syscall.REG_DWORD, []byte{1, 0, 0, 0}, RefURL, "http://127.0.0.1:3129", srcStatic},
		{syscall.REG_DWORD, []byte{0, 0, 0, 0}, RefURL, "", ""},
	} {
		regSet(t, set, "ProxyEnable", c.typ, c.data)
		if p, src := registryProxy(c.target); p != c.want || src != c.src {
			t.Errorf("registre %q %s : %q (%s), attendu %q (%s)", c.data, c.target, p, src, c.want, c.src)
		}
	}

	// sans DefaultConnectionSettings : aucun proxy (Wine : connexion directe)
	regDel(conn, "DefaultConnectionSettings")
	if p, src := systemProxyFor(RefURL); p != "" || src != "" {
		t.Errorf("sans configuration : %q (%s)", p, src)
	}

	// configuration statique lue par WinHttpGetIEProxyConfigForCurrentUser
	regSet(t, conn, "DefaultConnectionSettings", syscall.REG_BINARY,
		connSettings(2, "http=10.0.0.1:3128;https=10.0.0.2:3129", "<local>;*.corp.example", ""))
	for target, want := range map[string]string{RefURL: "http://10.0.0.2:3129", "https://wiki.corp.example/": "",
		"https://intranet/": ""} {
		if p, src := systemProxyFor(target); p != want || src != srcStatic {
			t.Errorf("statique %s : %q (%s), attendu %q", target, p, src, want)
		}
	}

	// script PAC servi localement, évalué par WinHttpGetProxyForUrl
	var hits int32
	pac := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.Header().Set("Content-Type", "application/x-ns-proxy-autoconfig")
		io.WriteString(w, `function FindProxyForURL(url, host) {
  if (shExpMatch(host, "*.googleapis.com")) return "PROXY pac-proxy.corp:8080; DIRECT";
  return "DIRECT";
}`)
	}))
	defer pac.Close()
	regSet(t, conn, "DefaultConnectionSettings", syscall.REG_BINARY,
		connSettings(4|2, "static:1", "", pac.URL+"/proxy.pac"))
	p, src := systemProxyFor(RefURL)
	if atomic.LoadInt32(&hits) == 0 { // URL du script transmise par WINHTTP_AUTOPROXY_OPTIONS
		t.Error("script PAC jamais téléchargé")
	}
	switch {
	case p == "http://static:1" && src == srcStatic:
		// Wine sans moteur JScript utilisable (COM) : WinHttpGetProxyForUrl échoue, repli statique
		t.Log("évaluation du script PAC indisponible dans ce Wine : repli sur la configuration statique")
	case p != "http://pac-proxy.corp:8080" || src != srcPAC:
		t.Errorf("PAC googleapis : %q (%s)", p, src)
	default:
		if p, src := systemProxyFor("https://accounts.google.com/"); p != "" || src != srcPAC {
			t.Errorf("PAC DIRECT : %q (%s)", p, src)
		}
	}
	// script PAC injoignable : repli sur la configuration statique
	regSet(t, conn, "DefaultConnectionSettings", syscall.REG_BINARY,
		connSettings(4|2, "static:1", "", "http://127.0.0.1:1/absent.pac"))
	if p, src := systemProxyFor(RefURL); p != "http://static:1" || src != srcStatic {
		t.Errorf("PAC injoignable : %q (%s)", p, src)
	}

	// WINHTTP_PROXY_INFO et chaînes allouées par WinHTTP (GlobalFree) : configuration par défaut écrite puis relue
	set16 := func(s string) *uint16 { u, _ := syscall.UTF16PtrFromString(s); return u }
	in := proxyInfo{AccessType: accessNamedProxy, Proxy: set16("http=a:1;https=b:2"), ProxyBypass: set16("<local>")}
	if r, _, e := winhttpDLL(t, "WinHttpSetDefaultProxyConfiguration").Call(uintptr(unsafe.Pointer(&in))); r == 0 {
		t.Fatalf("WinHttpSetDefaultProxyConfiguration : %v", e)
	}
	var out proxyInfo
	if r, _, e := winhttpDLL(t, "WinHttpGetDefaultProxyConfiguration").Call(uintptr(unsafe.Pointer(&out))); r == 0 {
		t.Fatalf("WinHttpGetDefaultProxyConfiguration : %v", e)
	}
	if l, b := take(out.Proxy), take(out.ProxyBypass); out.AccessType != accessNamedProxy || firstProxy(l, "https") != "http://b:2" ||
		b != "<local>" {
		t.Errorf("WINHTTP_PROXY_INFO : %d %q %q", out.AccessType, l, b)
	}
}

func winhttpDLL(t *testing.T, name string) *syscall.Proc {
	t.Helper()
	p, err := winhttpMod.FindProc(name)
	if err != nil {
		t.Fatal(err)
	}
	return p
}
