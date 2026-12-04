//go:build !windows

package netx

// systemProxyFor : pas de proxy système hors Windows (variables d'environnement seulement).
func systemProxyFor(string) (proxy, source string) { return "", "" }
