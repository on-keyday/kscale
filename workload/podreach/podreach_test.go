package podreach

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/on-keyday/kscale/workload"
)

func podOf(name, ip string, f func(*workload.Spec)) Pod {
	s := workload.Spec{Name: name, Network: workload.NetworkPod}
	if f != nil {
		f(&s)
	}
	return Pod{s, netip.MustParseAddr(ip)}
}

func dest(s string) Dest {
	proto, addr, _ := strings.Cut(s, ":")
	return Dest{proto, netip.MustParseAddrPort(addr)}
}

func policy(t *testing.T, n Node) *Policy {
	t.Helper()
	p, err := NewPolicy(n)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestExpect(t *testing.T) {
	p := policy(t, Node{
		Pods: []Pod{
			podOf("a", "10.200.0.11", nil),
			podOf("b", "10.200.0.12", func(s *workload.Spec) {
				s.PeerPorts = []string{"tcp:8080:a", "udp:5353:a", "tcp:7000:a", "tcp:9000:h"}
				s.PeerGroupPorts = []string{"tcp:8443:group:g", "tcp:8444:group:empty", "tcp:8445:group:g"}
				s.PeerGroupMembers = []string{"g:c", "g:b"}
			}),
			podOf("c", "10.200.0.13", func(s *workload.Spec) {
				s.PeerPorts = []string{"tcp:7000:a"} // b's too
				s.Egress = []string{"tcp:0.0.0.0/0:443", "udp:203.0.113.0/24", "tcp:192.168.10.0/24:5432", "tcp:10.0.0.0/7:80", "tcp:100.0.0.0/9:80"}
			}),
			podOf("d", "10.200.0.14", func(s *workload.Spec) {
				s.Egress = []string{"dns:198.51.100.53", "tcp:api.example.com:443"}
			}),
			podOf("e", "10.200.0.15", func(s *workload.Spec) {
				s.Egress, s.EgressMaxAge = []string{"tcp:203.0.113.7:443"}, 60
			}),
			{Spec: workload.Spec{Name: "h", PeerPorts: []string{"tcp:8080:a"}}}, // host network
		},
		Remote: []workload.RemoteEndpoint{
			{Name: "r", PodIP: netip.MustParseAddr("10.200.1.11"), PeerPorts: []workload.PeerPort{
				{Proto: "tcp", Port: 6000, From: "a"}, {Proto: "udp", Port: 5353, From: "q"}, {Proto: "tcp", Port: 8445, From: "c"}}},
		},
		NoEgress: []netip.Addr{netip.MustParseAddr("203.0.113.1")},
	})
	for _, c := range []struct {
		from, to string
		want     Verdict
	}{
		// peer_ports
		{"a", "tcp:169.254.1.1:8080", Allowed},
		{"a", "udp:169.254.1.1:5353", Allowed},
		{"a", "tcp:169.254.1.1:8081", Blocked}, // nobody's
		{"a", "tcp:169.254.1.1:5353", Blocked}, // the other protocol
		{"a", "udp:169.254.1.1:8080", Blocked},
		{"c", "tcp:169.254.1.1:8080", Blocked}, // not named
		{"b", "tcp:169.254.1.1:8080", Blocked}, // the owner
		{"a", "tcp:10.200.0.12:8080", Blocked}, // not the gateway
		{"a", "tcp:169.254.1.1:7000", Blocked}, // two owners
		{"a", "tcp:169.254.1.1:9000", Blocked},
		{"c", "tcp:169.254.1.1:8443", Allowed}, // through the group
		{"a", "tcp:169.254.1.1:8443", Blocked},
		{"a", "tcp:169.254.1.1:8444", Blocked},
		{"h", "tcp:169.254.1.1:9000", Unknown},
		{"b", "tcp:10.200.0.12:8080", Unknown},
		{"b", "tcp:127.0.0.1:8080", Unknown},
		{"a", "tcp:0.0.0.0:8080", Unknown},
		{"a", "tcp:169.254.1.1:6000", Allowed}, // on another node
		{"c", "tcp:169.254.1.1:6000", Blocked},
		{"c", "tcp:169.254.1.1:8445", Blocked}, // an owner here and one there
		{"c", "tcp:10.200.1.11:443", Blocked},
		// egress
		{"a", "tcp:203.0.113.7:443", Blocked}, // none declared
		{"c", "tcp:203.0.113.7:443", Allowed},
		{"c", "tcp:[::ffff:203.0.113.7]:443", Allowed},
		{"c", "tcp:203.0.113.7:80", Blocked},
		{"c", "udp:203.0.113.7:443", Allowed}, // every port
		{"c", "udp:198.51.100.7:443", Blocked},
		{"c", "tcp:203.0.113.1:443", Blocked},     // NoEgress
		{"c", "tcp:10.200.0.11:443", Blocked},     // a pod
		{"c", "tcp:169.254.1.1:443", Blocked},     // the gateway
		{"c", "tcp:169.254.169.254:443", Blocked}, // hard
		{"c", "tcp:192.168.10.5:443", Blocked},    // soft, and the rule is wider
		{"c", "tcp:192.168.10.5:5432", Allowed},   // soft, and the rule is narrower
		{"c", "tcp:10.1.2.3:80", Blocked},         // a /7 does not open the /8
		{"c", "tcp:100.64.0.1:80", Blocked},
		{"c", "tcp:[2001:db8::1]:443", Blocked},
		{"d", "udp:198.51.100.53:53", Allowed},
		{"d", "tcp:198.51.100.53:53", Allowed},
		{"d", "udp:198.51.100.53:54", Blocked},
		{"d", "tcp:203.0.113.7:443", Unknown}, // maybe the name's address
		{"d", "tcp:203.0.113.7:80", Blocked},
		{"d", "tcp:192.168.10.5:443", Blocked}, // a name opens no private range
		{"e", "tcp:203.0.113.7:443", Unknown},
		{"e", "tcp:203.0.113.7:80", Blocked},
		{"e", "tcp:[2001:db8::1]:443", Blocked}, // a name opens no IPv6 address
	} {
		if got := p.Expect(Path{c.from, dest(c.to)}); got.Verdict != c.want || got.Why == "" {
			t.Errorf("%s -> %s: %v (%s), want %v", c.from, c.to, got.Verdict, got.Why, c.want)
		}
	}
}

func TestExpectIPv6(t *testing.T) {
	p := policy(t, Node{
		Pods: []Pod{podOf("a", "10.200.0.11", func(s *workload.Spec) {
			s.Egress = []string{"tcp:[::/0]:443", "udp:[2001:db8:5::/64]", "tcp:[2001:db8:a::7]:22"}
		})},
		NoEgress: []netip.Addr{netip.MustParseAddr("2001:db8:5::1")},
		Nets:     []netip.Prefix{netip.MustParsePrefix("2001:db8:a::/64")},
	})
	for to, want := range map[string]Verdict{
		"tcp:[2001:db8:1::1]:443":    Allowed,
		"tcp:[2001:db8:1::1]:80":     Blocked,
		"udp:[2001:db8:5::2]:53":     Allowed,
		"udp:[2001:db8:5::1]:53":     Blocked, // the node's own
		"tcp:[2001:db8:a::9]:443":    Blocked, // the node's network, and the rule is wider
		"tcp:[2001:db8:a::7]:22":     Allowed,
		"tcp:[fd00::1]:443":          Blocked,
		"tcp:[64:ff9b::a01:203]:443": Blocked,
		"tcp:203.0.113.7:443":        Blocked,
	} {
		if got := p.Expect(Path{"a", dest(to)}); got.Verdict != want {
			t.Errorf("%s: %v (%s), want %v", to, got.Verdict, got.Why, want)
		}
	}
}

func TestNewPolicyRefuses(t *testing.T) {
	for name, pods := range map[string][]Pod{
		"name twice":    {podOf("a", "10.200.0.11", nil), podOf("a", "10.200.0.12", nil)},
		"address twice": {podOf("a", "10.200.0.11", nil), podOf("b", "10.200.0.11", nil)},
		"no address":    {{Spec: workload.Spec{Name: "a", Network: workload.NetworkPod}}},
		"bad peer port": {podOf("a", "10.200.0.11", func(s *workload.Spec) { s.PeerPorts = []string{"tcp:8080"} })},
		"bad egress":    {podOf("a", "10.200.0.11", func(s *workload.Spec) { s.Egress = []string{"icmp:203.0.113.7"} })},
	} {
		if _, err := NewPolicy(Node{Pods: pods}); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestPaths(t *testing.T) {
	p := policy(t, Node{Pods: []Pod{
		podOf("b", "10.200.0.12", func(s *workload.Spec) { s.PeerPorts = []string{"tcp:8080:a", "tcp:8080:c"} }),
		podOf("a", "10.200.0.11", nil),
	}})
	var got []string
	for _, path := range p.Paths(dest("tcp:203.0.113.7:443"), dest("tcp:169.254.1.1:8080")) {
		got = append(got, path.String())
	}
	want := `a -> tcp:10.200.0.12:8080
a -> tcp:169.254.1.1:8080
b -> tcp:169.254.1.1:8080
a -> tcp:203.0.113.7:443
b -> tcp:203.0.113.7:443`
	if s := strings.Join(got, "\n"); s != want {
		t.Errorf("paths:\n%s\nwant:\n%s", s, want)
	}
}

func TestCompare(t *testing.T) {
	const m, x, u = Match, Mismatch, Undecided
	results := []Result{Open, Refused, Dropped, Silent, Timeout, Failed}
	for _, c := range []struct {
		proto  string
		want   Verdict
		status [6]Status
	}{
		{"tcp", Allowed, [6]Status{m, m, x, x, x, u}},
		{"udp", Allowed, [6]Status{m, m, x, u, u, u}},
		{"tcp", Blocked, [6]Status{x, x, m, x, u, u}},
		{"udp", Blocked, [6]Status{x, x, m, x, u, u}},
		{"tcp", Unknown, [6]Status{u, u, u, u, u, u}},
	} {
		for i, r := range results {
			if got := compare(c.proto, c.want, r); got != c.status[i] {
				t.Errorf("%s %v, %v: status %d, want %d", c.proto, c.want, r, got, c.status[i])
			}
		}
	}
}

func TestMatrixString(t *testing.T) {
	p := policy(t, Node{Pods: []Pod{
		podOf("a", "10.200.0.11", nil),
		podOf("b", "10.200.0.12", func(s *workload.Spec) { s.PeerPorts = []string{"tcp:8080:a"} }),
	}})
	gw, direct := dest("tcp:169.254.1.1:8080"), dest("tcp:10.200.0.12:8080")
	m := p.Check(p.Paths(), map[Path]Observation{
		{"a", gw}: {Dropped, "out_denied"},
		{"b", gw}: {Dropped, "out_denied"},
	})
	want := `to \ from             a                       b
tcp:10.200.0.12:8080  ?failed                 -
tcp:169.254.1.1:8080  !dropped, want allowed  dropped
mismatch: a -> tcp:169.254.1.1:8080: want allowed (peer_ports of b), got dropped (out_denied)
undecided: a -> tcp:10.200.0.12:8080: want blocked (the pod IP of b: peers dial the gateway), got failed (not measured)
`
	if got := m.String(); got != want {
		t.Errorf("table:\n%s\nwant:\n%s", got, want)
	}
	good := p.Check(p.Paths(), map[Path]Observation{
		{"a", gw}: {Result: Refused}, {"b", gw}: {Result: Dropped}, {"a", direct}: {Result: Dropped},
	})
	if err := good.Err(); err != nil {
		t.Errorf("all as declared: %v", err)
	}
}
