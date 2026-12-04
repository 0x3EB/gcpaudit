package compute

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"gcpaudit/internal/checks/common"
	"gcpaudit/internal/j"
	m "gcpaudit/internal/model"
	"gcpaudit/internal/parity"
)

// Valeurs attendues de ce fichier : produites par le moteur Python de référence (checks/compute.py).

func fwRule(name string, prio any, src []string, action string, l4 ...*j.OMap) j.V {
	r := j.M("name", name, "network", "n1", "sourceRanges", j.Any(src), action, j.Any(l4))
	if prio != nil {
		r.Set("priority", prio)
	}
	return j.Of(r)
}

func l4(proto string, ports ...string) *j.OMap {
	if len(ports) == 0 {
		return j.M("IPProtocol", proto)
	}
	return j.M("IPProtocol", proto, "ports", j.Any(ports))
}

func rng(p string, lo, hi int) common.Range {
	return common.Range{P: p, Lo: lo, Hi: hi, HasPorts: true}
}

var (
	v4, v6, v46 = []string{"0.0.0.0/0"}, []string{"::/0"}, []string{"0.0.0.0/0", "::/0"}
)

// TestOpenRangesShadowed : open_ranges / shadowed (familles IPv4 / IPv6, priorité <=, protocoles).
func TestOpenRangesShadowed(t *testing.T) {
	type sh struct {
		port  int
		proto string
		want  bool
	}
	allowMix := fwRule("a", 1000, v4, "allowed", l4("tcp", "20-25"), l4("udp", "53"))
	allow22 := fwRule("a", 1000, v4, "allowed", l4("tcp", "22"))
	allow22v46 := fwRule("a46", 1000, v46, "allowed", l4("tcp", "22"))
	deny22 := func(prio any, src []string) j.V { return fwRule("d", prio, src, "denied", l4("tcp", "22")) }
	deny22net := deny22(10, v4)
	deny22net.Map().Set("network", "n2")
	cases := []struct {
		name  string
		allow j.V
		deny  []j.V
		fams  []string
		want  []common.Range
		sh    []sh
	}{
		{"allow tcp:20-25 + udp:53, deny tcp:20,53 prioritaire", allowMix,
			[]j.V{fwRule("d", 900, v4, "denied", l4("tcp", "20", "53"))}, []string{"v4"},
			[]common.Range{rng("tcp", 21, 25), rng("udp", 53, 53)},
			[]sh{{20, "tcp", true}, {21, "tcp", false}, {53, "udp", false}, {53, "tcp", true}}},
		{"deny ::/0 seul ne masque pas 0.0.0.0/0", allow22, []j.V{deny22(100, v6)}, []string{"v4"},
			[]common.Range{rng("tcp", 22, 22)}, []sh{{22, "tcp", false}}},
		{"allow v4+v6, deny ::/0 seul", allow22v46, []j.V{deny22(100, v6)}, []string{"v4", "v6"},
			[]common.Range{rng("tcp", 22, 22)}, []sh{{22, "tcp", false}}},
		{"allow v4+v6, deny ::/0 seul, famille v6", allow22v46, []j.V{deny22(100, v6)}, []string{"v6"}, nil, nil},
		{"allow v4+v6, deny 0.0.0.0/0 seul", allow22v46, []j.V{deny22(100, v4)}, []string{"v4", "v6"},
			[]common.Range{rng("tcp", 22, 22)}, []sh{{22, "tcp", false}}},
		{"allow v4+v6, deny des deux familles", allow22v46, []j.V{deny22(100, v4), deny22(100, v6)},
			[]string{"v4", "v6"}, nil, []sh{{22, "tcp", true}}},
		{"deny à priorité égale : l'emporte", allow22, []j.V{deny22(1000, v4)}, []string{"v4"}, nil,
			[]sh{{22, "tcp", true}}},
		{"deny de priorité par défaut (1000) : l'emporte", allow22, []j.V{deny22(nil, v4)}, []string{"v4"}, nil,
			[]sh{{22, "tcp", true}}},
		{"deny moins prioritaire : sans effet", allow22, []j.V{deny22(1001, v4)}, []string{"v4"},
			[]common.Range{rng("tcp", 22, 22)}, []sh{{22, "tcp", false}}},
		{"deny d'un autre réseau : sans effet", allow22, []j.V{deny22net}, []string{"v4"},
			[]common.Range{rng("tcp", 22, 22)}, []sh{{22, "tcp", false}}},
		// union des familles : plages triées, fusionnées si elles se chevauchent ou se touchent (_merge)
		{"tcp tous ports, deny tcp:22 IPv4", fwRule("a", 1000, v46, "allowed", l4("tcp")),
			[]j.V{deny22(900, v4)}, []string{"v4", "v6"}, []common.Range{rng("tcp", 0, 65535)}, nil},
		{"tcp:20-25, deny tcp:24 IPv4 et tcp:22 IPv6", fwRule("a", 1000, v46, "allowed", l4("tcp", "20-25")),
			[]j.V{fwRule("d4", 900, v4, "denied", l4("tcp", "24")), fwRule("d6", 900, v6, "denied", l4("tcp", "22"))},
			[]string{"v4", "v6"}, []common.Range{rng("tcp", 20, 25)}, nil},
		{"plages contiguës de familles différentes", fwRule("a", 1000, v46, "allowed", l4("tcp", "20-25")),
			[]j.V{fwRule("d4", 900, v4, "denied", l4("tcp", "22-25")),
				fwRule("d6", 900, v6, "denied", l4("tcp", "20-21"))},
			[]string{"v4", "v6"}, []common.Range{rng("tcp", 20, 25)}, nil},
		{"trou commun aux deux familles", fwRule("a", 1000, v46, "allowed", l4("tcp", "20-25")),
			[]j.V{deny22(900, v4), deny22(900, v6)}, []string{"v4", "v6"},
			[]common.Range{rng("tcp", 20, 21), rng("tcp", 23, 25)}, []sh{{22, "tcp", true}, {23, "tcp", false}}},
		{"icmp ouvert en IPv6 seulement", fwRule("a", 1000, v46, "allowed", l4("all"), l4("icmp"), l4("udp", "53", "100-200")),
			[]j.V{fwRule("dicmp4", 900, v4, "denied", l4("icmp"), l4("udp", "150"))}, []string{"v4", "v6"},
			[]common.Range{rng("all", 0, 65535), {P: "icmp"}, rng("udp", 53, 53), rng("udp", 100, 200)}, nil},
		{"all + icmp + udp, deny all IPv6 et icmp + udp:150 IPv4",
			fwRule("a", 1000, v46, "allowed", l4("all"), l4("icmp"), l4("udp", "53", "100-200")),
			[]j.V{fwRule("dall6", 900, v6, "denied", l4("all")),
				fwRule("dicmp4", 900, v4, "denied", l4("icmp"), l4("udp", "150"))}, []string{"v4", "v6"},
			[]common.Range{rng("all", 0, 65535), rng("udp", 53, 53), rng("udp", 100, 149), rng("udp", 151, 200)},
			// IPv6 entièrement refusé ; IPv4 : seul udp:150 (icmp sans port : jamais « couvert »)
			[]sh{{53, "udp", false}, {150, "udp", true}, {151, "udp", false}, {22, "tcp", false}}},
	}
	for _, c := range cases {
		got := openRanges(c.allow, c.deny, j.SetOf(c.fams...))
		if !sameRanges(got, c.want) {
			t.Errorf("%s : open_ranges = %v, attendu %v", c.name, got, c.want)
		}
		for _, s := range c.sh {
			if g := shadowed(c.allow, c.deny, s.port, s.proto); g != s.want {
				t.Errorf("%s : shadowed(%d/%s) = %v, attendu %v", c.name, s.port, s.proto, g, s.want)
			}
		}
	}
}

// TestVPCFamilies : Shared VPC (NA, note), familles d'adresses et masquage, NET-011 (règles VPC seules et pare-feu
// effectif) ; collectes synthétiques dérivées de raw_prod.json, résultats attendus produits par le moteur Python
// (testdata/gen_vpcfam.py -> vpcfam.json).
func TestVPCFamilies(t *testing.T) {
	f, err := os.Open(filepath.Join("testdata", "vpcfam.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	doc, err := j.Decode(f)
	if err != nil {
		t.Fatal(err)
	}
	raws, err := parity.Raws()
	if err != nil {
		t.Fatal(err)
	}
	ours := map[string]bool{}
	for _, id := range m.Registered() {
		if strings.HasPrefix(id, "NET-") || strings.HasPrefix(id, "CE-") {
			ours[id] = true
		}
	}
	for _, cs := range j.Of(doc).G("cases").L() {
		raw := raws["prod"].Map().Copy()
		calls := raws["prod"].G("calls").Map().Copy()
		raw.Set("calls", calls)
		if cs.G("drop_eff").IsTrue() {
			for _, k := range calls.Keys() {
				if strings.HasPrefix(k, "compute.eff_fw:") {
					calls.Delete(k)
				}
			}
		}
		for _, kv := range cs.G("set").Items() {
			calls.Set(kv.K, kv.V.X)
		}
		_, res, cov := m.Run(j.Of(raw), cs.G("show").IsTrue(), []string{"example.com"}, func(id string) bool { return ours[id] })
		got, exp := parity.Outcome(res, cov), cs.G("expected")
		ids := exp.Keys()
		for id := range got {
			if !exp.Has(id) {
				ids = append(ids, id)
			}
		}
		sort.Strings(ids)
		for _, id := range ids {
			e, g := exp.G(id), got[id]
			switch {
			case e.Nil():
				t.Errorf("[%s] %s : Python : aucun résultat ; Go : %s", cs.G("name").Str(), id, j.Repr(g.X))
			case g.Nil():
				t.Errorf("[%s] %s : Go : aucun résultat ; Python : %s", cs.G("name").Str(), id, j.Repr(e.X))
			default:
				if d := parity.Diff("", e, g); d != "" {
					t.Errorf("[%s] %s : %s", cs.G("name").Str(), id, d)
				}
			}
		}
	}
}
