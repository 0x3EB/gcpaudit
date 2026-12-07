"""Proxy système Windows de l'utilisateur, résolu comme le fait Windows : configuration statique, script PAC
(AutoConfigURL) ou détection automatique (WPAD), via WinHTTP (winhttp.dll, sans dépendance ni processus lancé).

Ordre retenu par gcpaudit : --proxy > variables d'environnement (HTTPS_PROXY, ALL_PROXY...) > ce module > direct.
Toute erreur est silencieuse : on revient au comportement par défaut (connexion directe ou registre).
"""
from __future__ import annotations

import sys

AUTOPROXY_AUTO_DETECT = 0x1
AUTOPROXY_CONFIG_URL = 0x2
AUTO_DETECT_DHCP = 0x1
AUTO_DETECT_DNS_A = 0x2
ACCESS_NO_PROXY = 1
ACCESS_NAMED_PROXY = 3


def first_proxy(spec: str, scheme: str = "https"):
    """Liste WinHTTP / registre (« h:p », « h1:p;h2:p », « http=h:p;https=h:p », « PROXY h:p; DIRECT ») ->
    URL http:// du premier proxy pour le schéma, None si DIRECT ou vide."""
    spec = (spec or "").strip()
    if not spec:
        return None
    parts = [p.strip() for p in spec.replace(" ", ";").split(";") if p.strip()]
    if any("=" in p for p in parts):
        by = {}
        for p in parts:
            if "=" in p:
                k, v = p.split("=", 1)
                by.setdefault(k.strip().lower(), v.strip())
        pick = by.get(scheme) or by.get("http")
        parts = [pick] if pick else []
    parts = [p for p in parts if p.upper() not in ("PROXY", "DIRECT", "HTTPS")]
    if not parts:
        return None
    p = parts[0]
    if "://" not in p:
        p = "http://" + p
    return p


def bypassed(host: str, bypass: str) -> bool:
    """Liste d'exclusion (« <local>;*.corp.com ») : correspondance de motifs à jokers sur le nom d'hôte."""
    import fnmatch
    h = host.lower()
    for p in (bypass or "").replace(" ", ";").split(";"):
        p = p.strip().lower()
        if not p:
            continue
        if p == "<local>":
            if "." not in h:
                return True
            continue
        if fnmatch.fnmatchcase(h, p):
            return True
    return False


def system_proxy(url: str = "https://cloudresourcemanager.googleapis.com/"):
    """(URL du proxy ou None, source) : source parmi « script PAC », « détection automatique (WPAD) »,
    « paramètres Windows »."""
    if sys.platform != "win32":
        return None, ""
    try:
        return _winhttp(url)
    except Exception:
        return None, ""


def _winhttp(url):
    import ctypes
    from ctypes import wintypes
    from urllib.parse import urlsplit

    class IEConfig(ctypes.Structure):
        _fields_ = [("fAutoDetect", wintypes.BOOL), ("lpszAutoConfigUrl", ctypes.c_void_p),
                    ("lpszProxy", ctypes.c_void_p), ("lpszProxyBypass", ctypes.c_void_p)]

    class AutoProxyOptions(ctypes.Structure):
        _fields_ = [("dwFlags", wintypes.DWORD), ("dwAutoDetectFlags", wintypes.DWORD),
                    ("lpszAutoConfigUrl", wintypes.LPCWSTR), ("lpvReserved", ctypes.c_void_p),
                    ("dwReserved", wintypes.DWORD), ("fAutoLogonIfChallenged", wintypes.BOOL)]

    class ProxyInfo(ctypes.Structure):
        _fields_ = [("dwAccessType", wintypes.DWORD), ("lpszProxy", ctypes.c_void_p),
                    ("lpszProxyBypass", ctypes.c_void_p)]

    winhttp = ctypes.WinDLL("winhttp", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32")
    kernel32.GlobalFree.argtypes = [ctypes.c_void_p]
    winhttp.WinHttpOpen.restype = ctypes.c_void_p
    winhttp.WinHttpOpen.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR,
                                    wintypes.DWORD]
    winhttp.WinHttpGetProxyForUrl.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR, ctypes.c_void_p, ctypes.c_void_p]
    winhttp.WinHttpCloseHandle.argtypes = [ctypes.c_void_p]

    def take(ptr):
        if not ptr:
            return ""
        s = ctypes.wstring_at(ptr)
        kernel32.GlobalFree(ptr)
        return s

    cfg = IEConfig()
    if not winhttp.WinHttpGetIEProxyConfigForCurrentUser(ctypes.byref(cfg)):
        return None, ""
    auto_url, static, bypass = take(cfg.lpszAutoConfigUrl), take(cfg.lpszProxy), take(cfg.lpszProxyBypass)
    pac_err = ""  # script PAC configuré mais inutilisable (injoignable hors VPN, invalide) : signalé dans la source
    if auto_url or cfg.fAutoDetect:
        h = winhttp.WinHttpOpen("gcpaudit", ACCESS_NO_PROXY, None, None, 0)
        if h:
            try:
                tries = []
                if auto_url:
                    tries.append((AUTOPROXY_CONFIG_URL, 0, auto_url, "script PAC"))
                if cfg.fAutoDetect:
                    tries.append((AUTOPROXY_AUTO_DETECT, AUTO_DETECT_DHCP | AUTO_DETECT_DNS_A, None,
                                  "détection automatique (WPAD)"))
                for flags, det, pac, label in tries:
                    opts = AutoProxyOptions(flags, det, pac, None, 0, True)
                    info = ProxyInfo()
                    if winhttp.WinHttpGetProxyForUrl(h, url, ctypes.byref(opts), ctypes.byref(info)):
                        lst, _ = take(info.lpszProxy), take(info.lpszProxyBypass)
                        if info.dwAccessType == ACCESS_NAMED_PROXY and lst:
                            return first_proxy(lst, "https"), label
                        return None, label  # le script répond DIRECT
                    if pac:
                        pac_err = f"script PAC inutilisable : WinHTTP {ctypes.get_last_error()}"
            finally:
                winhttp.WinHttpCloseHandle(h)
    note = f" ; {pac_err}" if pac_err else ""
    if static:
        if bypassed(urlsplit(url).hostname or "", bypass):
            return None, "paramètres Windows" + note
        return first_proxy(static, "https"), "paramètres Windows" + note
    return None, pac_err
