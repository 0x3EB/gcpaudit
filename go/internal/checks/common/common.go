// Package common : aides partagées entre modules de contrôles (portage des fonctions de
// checks/compute.py et checks/data.py importées ailleurs : INTERNET, SENSITIVE, port_ranges, covers,
// all_open, is_windows, per_resource).
package common

import (
	"fmt"
	"strings"

	"gcpaudit/internal/j"
	"gcpaudit/internal/model"
)

var Internet = j.SetOf("0.0.0.0/0", "::/0")

var proto = map[string]string{"6": "tcp", "17": "udp", "132": "sctp"}

// SensitiveList : ports sensibles, dans l'ordre du dict Python SENSITIVE.
var SensitiveList = []struct {
	Port int
	Name string
}{
	{21, "FTP"}, {23, "Telnet"}, {111, "RPCbind"}, {135, "MS-RPC"}, {139, "NetBIOS"}, {445, "SMB"}, {1433, "MSSQL"},
	{1521, "Oracle"}, {2049, "NFS"}, {2375, "Docker API"}, {2376, "Docker API TLS"}, {2379, "etcd"}, {3306, "MySQL"},
	{5432, "PostgreSQL"}, {5601, "Kibana"}, {5900, "VNC"}, {5985, "WinRM"}, {5986, "WinRM HTTPS"}, {6379, "Redis"},
	{6443, "Kubernetes API"}, {7001, "WebLogic"}, {8500, "Consul"}, {9042, "Cassandra"}, {9200, "Elasticsearch"},
	{9300, "Elasticsearch"}, {10250, "Kubelet"}, {11211, "Memcached"}, {15672, "RabbitMQ"}, {27017, "MongoDB"},
}

// Sensitive : port -> service.
var Sensitive = func() map[int]string {
	m := map[int]string{}
	for _, s := range SensitiveList {
		m[s.Port] = s.Name
	}
	return m
}()

// SensitivePorts : clés de SENSITIVE dans l'ordre Python.
func SensitivePorts() []int {
	out := make([]int, len(SensitiveList))
	for i, s := range SensitiveList {
		out[i] = s.Port
	}
	return out
}

// Range : (protocole, bas, haut) ; HasPorts=false si Python a (p, None, None).
type Range struct {
	P        string
	Lo, Hi   int
	HasPorts bool
}

// PortRanges : port_ranges(rule) (règle VPC : allowed ou denied).
func PortRanges(rule j.V) []Range {
	var out []Range
	l := rule.G("allowed")
	if !l.Truthy() {
		l = rule.G("denied")
	}
	for _, a := range l.L() {
		p := j.PyLower(a.GD("IPProtocol", "").Py())
		if m, ok := proto[p]; ok {
			p = m
		}
		switch p {
		case "all":
			out = append(out, Range{"all", 0, 65535, true})
		case "tcp", "udp", "sctp":
			ports := a.G("ports").L()
			if len(ports) == 0 {
				out = append(out, Range{p, 0, 65535, true})
			}
			for _, x := range ports {
				lo, hi, _ := strings.Cut(x.Py(), "-")
				if hi == "" {
					hi = lo
				}
				out = append(out, Range{p, j.AtoiStrict(lo), j.AtoiStrict(hi), true})
			}
		default:
			out = append(out, Range{P: p})
		}
	}
	return out
}

// Covers : covers(rule, port, proto="tcp").
func Covers(rule j.V, port int, pr string) bool {
	for _, r := range PortRanges(rule) {
		if r.P == "all" || (r.P == pr && r.HasPorts && r.Lo <= port && port <= r.Hi) {
			return true
		}
	}
	return false
}

// KeyExpired : key_expired(c, k) : clé expirée (validBeforeTime dépassé, par exemple par la contrainte
// iam.serviceAccountKeyExpiryHours) : Google bloque son authentification (progressivement, en quelques jours) ; elle
// reste attachée au compte jusqu'à sa suppression, donc listée par IAM-004, mais n'est plus une clé active.
func KeyExpired(c *model.Ctx, k j.V) bool {
	t, ok := model.ParseTS(k.G("validBeforeTime").X)
	return ok && !t.After(c.Now)
}

// AllOpen : all_open(rule).
func AllOpen(rule j.V) bool {
	for _, r := range PortRanges(rule) {
		// 1-65535 vaut « tous les ports » : le port TCP 0 est réservé (forme fréquente dans Terraform)
		if r.P == "all" || (r.P == "tcp" && r.HasPorts && (r.Lo == 0 || r.Lo == 1) && r.Hi == 65535) {
			return true
		}
	}
	return false
}

// IsWindows : is_windows(instance).
func IsWindows(i j.V) bool {
	for _, d := range i.G("disks").L() {
		for _, l := range d.G("licenses").L() {
			if strings.Contains(l.Str(), "windows-cloud") {
				return true
			}
		}
		for _, f := range d.G("guestOsFeatures").L() {
			if f.G("type").Str() == "WINDOWS" {
				return true
			}
		}
	}
	return false
}

// Pair : (élément, données lues).
type Pair[T any] struct {
	Item T
	Data j.V
}

// PerResource : per_resource(c, items, keyfmt, name) : sous-résultats lisibles + notes ; panique Missing
// si aucun n'est lisible (alors qu'il y a des éléments).
func PerResource[T any](c *model.Ctx, items []T, keyfmt func(T) string, name string) ([]Pair[T], []string) {
	var ok []Pair[T]
	type badT struct {
		k string
		r j.V
	}
	var bad []badT
	for _, it := range items {
		k := keyfmt(it)
		r := c.Res(k)
		if r.G("status").Str() == "ok" {
			ok = append(ok, Pair[T]{it, r.G("data").Or(j.NewMap())})
		} else {
			bad = append(bad, badT{k, r})
		}
	}
	if len(items) > 0 && len(ok) == 0 {
		b := bad[0]
		model.Raise(b.k, b.r.GD("status", "absent").Str(), b.r.GD("error", "").Str())
	}
	var notes []string
	if len(bad) > 0 {
		notes = []string{fmt.Sprintf("%s illisible pour %d ressource(s)", name, len(bad))}
	}
	return ok, notes
}
