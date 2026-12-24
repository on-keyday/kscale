package l4lbdrv

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

func prefixes(ss ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range ss {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

func tcpPolicy(port uint16, allow, deny []netip.Prefix) SourcePolicy {
	return SourcePolicy{Proto: syscall.IPPROTO_TCP, Port: port, Allow: allow, Deny: deny}
}

func TestValidateSourcePolicies(t *testing.T) {
	if err := ValidateSourcePolicies([]SourcePolicy{
		tcpPolicy(8443, prefixes("203.0.113.0/24", "::/0"), prefixes("203.0.113.0/24")),
		{Proto: syscall.IPPROTO_UDP, Port: 8443, Deny: prefixes("0.0.0.0/0")},
	}); err != nil {
		t.Fatalf("valid set refused: %v", err)
	}
	many := func(n int) []netip.Prefix {
		out := make([]netip.Prefix, n)
		for i := range out {
			out[i] = netip.PrefixFrom(netip.AddrFrom4([4]byte{203, 0, byte(i >> 8), byte(i)}), 32)
		}
		return out
	}
	if err := ValidateSourcePolicies([]SourcePolicy{tcpPolicy(1, many(MaxSourcePolicyPrefixes), nil)}); err != nil {
		t.Fatalf("the limit refused: %v", err)
	}
	for want, set := range map[string][]SourcePolicy{
		"not tcp or udp": {{Proto: syscall.IPPROTO_ICMP, Port: 1}},
		"port 0":         {tcpPolicy(0, nil, nil)},
		"two policies":   {tcpPolicy(1, nil, nil), tcpPolicy(1, nil, nil)},
		"listed twice":   {tcpPolicy(1, prefixes("203.0.113.0/24", "::ffff:203.0.113.1/120"), nil)},
		"invalid prefix": {tcpPolicy(1, nil, []netip.Prefix{{}})},
		"ports exceed":   make([]SourcePolicy, maxSourcePolicies+1),
		"exceed 2048":    {tcpPolicy(1, many(MaxSourcePolicyPrefixes), nil), tcpPolicy(2, nil, many(1))},
	} {
		if err := ValidateSourcePolicies(set); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want %q, got %v", want, err)
		}
	}
	// The map holds the old and the new policies of every port at once.
	if most := 2 * (MaxSourcePolicyPrefixes + 2*maxSourcePolicies); most > SOURCE_POLICY_MAP_SIZE {
		t.Fatalf("up to %d entries do not fit SOURCE_POLICY_MAP_SIZE %d", most, SOURCE_POLICY_MAP_SIZE)
	}
}

// admits is the policy as declared: deny first, then allow unless it is empty.
func admits(p SourcePolicy, a netip.Addr) bool {
	in := func(ps []netip.Prefix) bool {
		for _, x := range ps {
			if x.Contains(a) {
				return true
			}
		}
		return false
	}
	return !in(p.Deny) && (len(p.Allow) == 0 || in(p.Allow))
}

// longest is what the trie answers for a: the longest of entries, nil without one.
func longest(entries []sourcePolicyEntry, a netip.Addr) *sourcePolicyEntry {
	var best *sourcePolicyEntry
	for i, e := range entries {
		if e.prefix.Contains(a) && (best == nil || e.prefix.Bits() > best.prefix.Bits()) {
			best = &entries[i]
		}
	}
	return best
}

// TestSourcePolicyCompile compares the compiled entries' longest match with the
// policy's definition over random nested prefixes, whole and at every step of the
// deletion (deleteSourcePolicy): there a denied source must never be let in.
func TestSourcePolicyCompile(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	// Few distinct bits, so that prefixes nest and coincide often.
	addr := func() netip.Addr {
		if rng.IntN(2) == 0 {
			return netip.AddrFrom4([4]byte{byte(rng.IntN(4)) << 6, byte(rng.IntN(4)) << 6, 0, byte(rng.IntN(2))})
		}
		return netip.AddrFrom16([16]byte{byte(rng.IntN(4)) << 6, byte(rng.IntN(4)) << 6, 15: byte(rng.IntN(2))})
	}
	random := func() []netip.Prefix {
		seen := map[netip.Prefix]bool{}
		var out []netip.Prefix
		for range rng.IntN(5) {
			a := addr()
			bits := []int{0, 1, 2, 8, 9, 10, 32}[rng.IntN(7)]
			if x := netip.PrefixFrom(a, bits).Masked(); !seen[x] {
				seen[x] = true
				out = append(out, x)
			}
		}
		return out
	}
	for range 3000 {
		p := tcpPolicy(1, random(), random())
		entries := p.compile()
		for range 20 {
			a := addr()
			e := longest(entries, a)
			if e == nil || e.allow != admits(p, a) {
				t.Fatalf("%v: %v gets %v, want admitted=%v", p, a, e, admits(p, a))
			}
			for n := range entries {
				if e := longest(entries[n:], a); e != nil && e.allow && !admits(p, a) {
					t.Fatalf("%v: %v is let in by %v after %d deletions", p, a, e.prefix, n)
				}
			}
		}
	}
	// Every allowed prefix is denied: nobody gets in, not everybody.
	for _, e := range tcpPolicy(1, prefixes("203.0.113.0/24"), prefixes("203.0.0.0/16")).compile() {
		if e.allow {
			t.Fatalf("%v is let in", e.prefix)
		}
	}
}

// The key is struct source_policy_key: prefixlen and scope in host order, then the
// address, IPv4 in its first four bytes.
func TestSourcePolicyKey(t *testing.T) {
	k := sourcePolicyKey(0x456, netip.MustParsePrefix("203.0.113.0/24"))
	want := make([]byte, 24)
	binary.NativeEndian.PutUint32(want, 56)
	binary.NativeEndian.PutUint32(want[4:], 0x45604)
	copy(want[8:], []byte{203, 0, 113, 0})
	if !bytes.Equal(k, want) {
		t.Fatalf("key = %x, want %x", k, want)
	}
	if k := sourcePolicyKey(1, netip.MustParsePrefix("2001:db8::/48")); binary.NativeEndian.Uint32(k) != 80 || binary.NativeEndian.Uint32(k[4:]) != 0x106 || k[8] != 0x20 {
		t.Fatalf("v6 key = %x", k)
	}
}

func TestSourcePolicyIDs(t *testing.T) {
	s := sourcePolicyIDs{last: maxSourcePolicyID - 1, entries: map[uint32][]sourcePolicyEntry{1: nil}}
	if a, b := s.next(), s.next(); a != maxSourcePolicyID || b != 2 {
		t.Fatalf("ids %d, %d; want the highest, then 2 (0 is no policy, 1 is in use)", a, b)
	}
}

// TestSourcePolicyObjects: the current lb.o enforces source policies and fits the
// driver; without the maps an object still loads, with stand-ins.
func TestSourcePolicyObjects(t *testing.T) {
	obj, err := ReadObject("../c/lb.o")
	if err != nil {
		t.Skipf("no ../c/lb.o (run `make -C l4lb/c`): %v", err)
	}
	if err := obj.CheckBalancer(); err != nil {
		t.Fatal(err)
	}
	spec, err := ebpf.LoadCollectionSpec("../c/lb.o")
	if err != nil {
		t.Fatal(err)
	}
	if standInSourcePolicyMaps(spec) {
		t.Fatal("the current lb.o got stand-ins")
	}
	delete(spec.Maps, sourcePolicyMapName)
	delete(spec.Maps, sourcePolicyPortsMapName)
	delete(spec.Maps, sourcePolicyDropMapName)
	if !standInSourcePolicyMaps(spec) {
		t.Fatal("no stand-ins for an object without the maps")
	}
	for _, n := range []string{sourcePolicyMapName, sourcePolicyPortsMapName, sourcePolicyDropMapName} {
		if m := spec.Maps[n]; m == nil || len(m.Name) > 15 {
			t.Fatalf("stand-in %s = %+v", n, m)
		}
	}
}

// policyFixture is a running balancer with a route tcp:8443 -> gpu; packets go in by
// BPF_PROG_RUN.
type policyFixture struct {
	t            *testing.T
	lb           *L4LB
	backend, gpu DestinationEntry
	routes       []PortRoute
}

var policyLBMAC = net.HardwareAddr{0x00, 0x00, 0x5e, 0x00, 0x53, 0xfe}

func newPolicyFixture(t *testing.T, lbObject string) *policyFixture {
	f := &policyFixture{t: t,
		backend: DestinationEntry{IPAddr: netip.MustParseAddr("192.168.0.10"), HardwareAddr: net.HardwareAddr{0x00, 0x00, 0x5e, 0x00, 0x53, 0x10}},
		gpu:     DestinationEntry{IPAddr: netip.MustParseAddr("192.168.0.20"), HardwareAddr: net.HardwareAddr{0x00, 0x00, 0x5e, 0x00, 0x53, 0x20}},
	}
	f.routes = []PortRoute{{Proto: syscall.IPPROTO_TCP, Port: 8443, Dest: f.gpu}, {Proto: syscall.IPPROTO_UDP, Port: 9443, Dest: f.gpu}}
	var err error
	f.lb, err = New(slog.Default(), &FixedConfig{BinPath: lbObject, CryptoBin: "../c/init_crypto.o", EBPFPinDir: "/sys/fs/bpf/"}, f.config())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { f.lb.Close() })
	return f
}

func (f *policyFixture) config() *DynamicConfig {
	return &DynamicConfig{VIP: pfVIP4, VIPv6: pfVIP6, MTU: 1500, SharedKey: []byte("0123456789abcdef"),
		Dests: []DestinationEntry{{IPAddr: netip.MustParseAddr("192.168.0.254"), HardwareAddr: policyLBMAC}, f.backend}}
}

// packet is one TCP segment (flags ACK) or UDP datagram from src to the VIP of its family.
func (f *policyFixture) packet(src string, proto uint8, port uint16) []byte {
	f.t.Helper()
	a := netip.MustParseAddr(src)
	eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{0, 0, 0x5e, 0, 0x53, 0xff}, DstMAC: policyLBMAC, EthernetType: layers.EthernetTypeIPv4}
	ls := []gopacket.SerializableLayer{eth}
	var ip gopacket.NetworkLayer
	if a.Is4() {
		h := &layers.IPv4{SrcIP: a.AsSlice(), DstIP: pfVIP4.AsSlice(), Version: 4, TTL: 64, Protocol: layers.IPProtocol(proto)}
		ls, ip = append(ls, h), h
	} else {
		eth.EthernetType = layers.EthernetTypeIPv6
		h := &layers.IPv6{SrcIP: a.AsSlice(), DstIP: pfVIP6.AsSlice(), Version: 6, HopLimit: 64, NextHeader: layers.IPProtocol(proto)}
		ls, ip = append(ls, h), h
	}
	if proto == syscall.IPPROTO_TCP {
		h := &layers.TCP{SrcPort: 40000, DstPort: layers.TCPPort(port), ACK: true, Seq: 1}
		h.SetNetworkLayerForChecksum(ip)
		ls = append(ls, h)
	} else {
		h := &layers.UDP{SrcPort: 40000, DstPort: layers.UDPPort(port)}
		h.SetNetworkLayerForChecksum(ip)
		ls = append(ls, h, gopacket.Payload("hello"))
	}
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ls...); err != nil {
		f.t.Fatal(err)
	}
	return buf.Bytes()
}

// goes returns where a packet goes: "gpu", "backend", or the verdict.
func (f *policyFixture) goes(pkt []byte) string {
	f.t.Helper()
	ret, out, err := f.lb.bindings.LBMain.Test(pkt)
	if err != nil {
		f.t.Error(err)
		return err.Error()
	}
	if ret != XDP_TX {
		return XdpRetValToString(ret)
	}
	dst := netip.AddrFrom4([4]byte(out[30:34]))
	switch dst {
	case f.gpu.IPAddr:
		return "gpu"
	case f.backend.IPAddr:
		return "backend"
	}
	return dst.String()
}

func (f *policyFixture) tcp(what, src, want string) {
	f.t.Helper()
	if got := f.goes(f.packet(src, syscall.IPPROTO_TCP, 8443)); got != want {
		f.t.Fatalf("%s: tcp:8443 from %s: %s, want %s", what, src, got, want)
	}
}

func (f *policyFixture) set(routes []PortRoute, policies ...SourcePolicy) {
	f.t.Helper()
	if err := f.lb.UpdatePortRoutes(routes, policies); err != nil {
		f.t.Fatal(err)
	}
}

func (f *policyFixture) entries() int {
	f.t.Helper()
	k, v, n := make([]byte, sourcePolicyKeySize), uint32(0), 0
	it := f.lb.bindings.SourcePolicy.Iterate()
	for it.Next(&k, &v) {
		n++
	}
	if err := it.Err(); err != nil {
		f.t.Fatal(err)
	}
	return n
}

// TestL4LBSourcePolicy runs the real XDP program (BPF_PROG_RUN). Gated like TestL4LB.
func TestL4LBSourcePolicy(t *testing.T) {
	if os.Getenv("KSCALE_BPF_TEST") != "1" {
		t.Skip("set KSCALE_BPF_TEST=1 on a BPF/XDP-capable host (needs CAP_BPF/CAP_SYS_ADMIN + `make -C l4lb/c`)")
	}
	const drop = "XDP_DROP"
	f := newPolicyFixture(t, "../c/lb.o")
	drops := func(tcp, udp uint64) {
		t.Helper()
		if gt, gu, err := f.lb.SourcePolicyDrops(); err != nil || gt != tcp || gu != udp {
			t.Fatalf("drops = %d/%d, %v; want %d/%d", gt, gu, err, tcp, udp)
		}
	}

	f.set(f.routes)
	f.tcp("no policy", "203.0.113.5", "gpu")
	f.tcp("no policy", "2001:db8:1::5", "gpu")

	// Allowed and denied, both families.
	f.set(f.routes, tcpPolicy(8443, prefixes("203.0.113.0/24", "2001:db8:1::/48"), prefixes("203.0.113.128/25", "2001:db8:1:8::/64")))
	drops(0, 0)
	f.tcp("allowed", "203.0.113.5", "gpu")
	f.tcp("allowed", "2001:db8:1::5", "gpu")
	f.tcp("denied inside the allowed", "203.0.113.200", drop)
	f.tcp("denied inside the allowed", "2001:db8:1:8::5", drop)
	f.tcp("not allowed", "198.51.100.5", drop)
	f.tcp("not allowed", "2001:db8:2::5", drop)
	drops(4, 0)
	// Only this port of this protocol.
	if got := f.goes(f.packet("198.51.100.5", syscall.IPPROTO_UDP, 9443)); got != "gpu" {
		t.Fatalf("the route without a policy: %s", got)
	}
	if got := f.goes(f.packet("198.51.100.5", syscall.IPPROTO_TCP, 443)); got != "backend" {
		t.Fatalf("an unrouted port: %s", got)
	}

	// Allowed inside a denied range: deny goes first.
	f.set(f.routes, tcpPolicy(8443, prefixes("203.0.113.5/32", "198.51.100.0/24"), prefixes("203.0.113.0/24")))
	f.tcp("allowed inside the denied", "203.0.113.5", drop)
	f.tcp("allowed beside the denied", "198.51.100.5", "gpu")

	// Deny alone: everybody else gets in.
	f.set(f.routes, tcpPolicy(8443, nil, prefixes("203.0.113.0/24")))
	f.tcp("deny only", "203.0.113.5", drop)
	f.tcp("deny only", "198.51.100.5", "gpu")
	f.tcp("deny only", "2001:db8:1::5", "gpu")

	// ::/0 is IPv6 alone.
	f.set(f.routes, tcpPolicy(8443, prefixes("::/0"), nil))
	f.tcp("::/0", "2001:db8:1::5", "gpu")
	f.tcp("::/0", "203.0.113.5", drop)

	// A policy on UDP.
	before, _, _ := f.lb.SourcePolicyDrops()
	f.set(f.routes, SourcePolicy{Proto: syscall.IPPROTO_UDP, Port: 9443, Allow: prefixes("203.0.113.0/24")})
	if in, out := f.goes(f.packet("203.0.113.5", syscall.IPPROTO_UDP, 9443)), f.goes(f.packet("198.51.100.5", syscall.IPPROTO_UDP, 9443)); in != "gpu" || out != drop {
		t.Fatalf("udp: allowed %s, not allowed %s", in, out)
	}
	drops(before, 1)

	// The policy holds when the route has no node: the port is balanced as unrouted.
	f.set(nil, tcpPolicy(8443, prefixes("203.0.113.0/24"), nil))
	f.tcp("no route", "203.0.113.5", "backend")
	f.tcp("no route", "198.51.100.5", drop)

	// Another update (here the destinations) does not write an unchanged policy anew.
	id := f.lb.policies.last
	if err := f.lb.Sync(); err != nil || f.lb.policies.last != id {
		t.Fatalf("sync: %v, policy id %d -> %d", err, id, f.lb.policies.last)
	}

	// A set that is refused changes nothing.
	if err := f.lb.UpdatePortRoutes(f.routes, []SourcePolicy{tcpPolicy(0, nil, nil)}); err == nil {
		t.Fatal("port 0 accepted")
	}
	f.tcp("after a refused set", "198.51.100.5", drop)

	// Without the policy the port is open again, and nothing of any is left.
	f.set(f.routes)
	f.tcp("policy removed", "198.51.100.5", "gpu")
	f.tcp("policy removed", "203.0.113.200", "gpu")
	if n := f.entries(); n != 0 || len(f.lb.policies.entries)+len(f.lb.policies.current) != 0 {
		t.Fatalf("%d entries left, record %+v", n, f.lb.policies)
	}

	// The largest set, and its replacement by another as large.
	for round := range 3 {
		var ps []SourcePolicy
		for port := range PORT_ROUTE_MAP_SIZE / 2 {
			p := tcpPolicy(uint16(8443+port), nil, nil)
			for i := range MaxSourcePolicyPrefixes / (PORT_ROUTE_MAP_SIZE / 2) {
				p.Allow = append(p.Allow, netip.MustParsePrefix(fmt.Sprintf("10.%d.%d.0/24", round, i)))
			}
			ps = append(ps, p)
		}
		f.set(f.routes[:1], ps...)
		f.tcp("largest set", fmt.Sprintf("10.%d.3.1", round), "gpu")
		f.tcp("largest set", fmt.Sprintf("10.%d.3.1", round+1), drop)
	}
	if n, want := f.entries(), MaxSourcePolicyPrefixes+PORT_ROUTE_MAP_SIZE; n != want {
		t.Fatalf("%d entries, want %d", n, want)
	}
}

// TestL4LBSourcePolicySwitch changes the set back and forth while packets run. A source
// denied by both of two policies is never let in, and one admitted by both is, except
// for single packets that meet a policy as it is deleted. When a route and its policy
// come and go together, the source it denies never reaches its node. An unlucky reader is
// rare: a wider window (a delay in lb.c around the two lookups) shows more.
func TestL4LBSourcePolicySwitch(t *testing.T) {
	if os.Getenv("KSCALE_BPF_TEST") != "1" {
		t.Skip("set KSCALE_BPF_TEST=1 on a BPF/XDP-capable host")
	}
	a := tcpPolicy(8443, prefixes("203.0.113.0/24"), prefixes("203.0.113.128/25"))
	b := tcpPolicy(8443, nil, prefixes("203.0.113.128/25", "198.51.100.0/24"))
	for _, c := range []struct {
		name   string
		change func(f *policyFixture, i int)
		leak   func(to string) bool // where a denied packet must not go
	}{
		{"policy", func(f *policyFixture, i int) { f.set(f.routes, []SourcePolicy{b, a}[i%2]) },
			func(to string) bool { return to != "XDP_DROP" }},
		{"route and policy", func(f *policyFixture, i int) {
			if i%2 == 0 {
				f.set(f.routes[1:])
			} else {
				f.set(f.routes, a)
			}
		}, func(to string) bool { return to == "gpu" }},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newPolicyFixture(t, "../c/lb.o")
			f.set(f.routes, a)
			in, out := f.packet("203.0.113.5", syscall.IPPROTO_TCP, 8443), f.packet("203.0.113.200", syscall.IPPROTO_TCP, 8443)
			stop, done := make(chan struct{}), make(chan struct{})
			var sent, lost int
			leaked := map[string]int{}
			go func() {
				defer close(done)
				for {
					select {
					case <-stop:
						return
					default:
					}
					sent++
					if to := f.goes(out); c.leak(to) {
						leaked[to]++
					}
					if f.goes(in) == "XDP_DROP" {
						lost++
					}
				}
			}()
			const changes = 1000
			for i := range changes {
				c.change(f, i)
			}
			close(stop)
			<-done
			t.Logf("%d packets per source over %d changes: of the denied let in %v, of the admitted dropped %d", sent, changes, leaked, lost)
			if len(leaked) != 0 {
				t.Errorf("packets of a denied source went to %v", leaked)
			}
			if sent == 0 || lost > changes {
				t.Errorf("%d of %d packets of an admitted source dropped", lost, sent)
			}
		})
	}
}

// TestL4LBSourcePolicyOldObject: an lb.o built before source policies (KSCALE_OLD_LB_O)
// is run without them, and drops everything to a port that has one, routed or not; so it
// does when a running driver that enforces the policy is replaced by it, or it is started
// with one. The other ports go on.
func TestL4LBSourcePolicyOldObject(t *testing.T) {
	old := os.Getenv("KSCALE_OLD_LB_O")
	if os.Getenv("KSCALE_BPF_TEST") != "1" || old == "" {
		t.Skip("set KSCALE_BPF_TEST=1 and KSCALE_OLD_LB_O=<an lb.o built before source policies>")
	}
	f := newPolicyFixture(t, old)
	f.set(f.routes)
	f.tcp("no policy", "203.0.113.5", "gpu")
	policy := []SourcePolicy{tcpPolicy(8443, prefixes("203.0.113.0/24"), nil)}
	if err := f.lb.UpdatePortRoutes(f.routes, policy); !errors.Is(err, ErrSourcePolicyUnsupported) {
		t.Fatalf("UpdatePortRoutes = %v, want ErrSourcePolicyUnsupported", err)
	}
	closed := func(what string) {
		t.Helper()
		for _, src := range []string{"203.0.113.5", "198.51.100.5", "2001:db8:1::5"} {
			f.tcp(what, src, "XDP_DROP")
		}
		if got := f.goes(f.packet("198.51.100.5", syscall.IPPROTO_UDP, 9443)); got != "gpu" {
			t.Fatalf("%s: the route without a policy: %s", what, got)
		}
		if got := f.goes(f.packet("198.51.100.5", syscall.IPPROTO_TCP, 443)); got != "backend" {
			t.Fatalf("%s: an unrouted port: %s", what, got)
		}
	}
	closed("policy pushed")
	if err := f.lb.UpdatePortRoutes(f.routes[1:], policy); !errors.Is(err, ErrSourcePolicyUnsupported) {
		t.Fatalf("UpdatePortRoutes = %v, want ErrSourcePolicyUnsupported", err)
	}
	closed("no route")
	f.set(f.routes)
	f.tcp("policy removed", "198.51.100.5", "gpu")

	// A rollback of the object under a driver that enforces the policy, and back.
	f = newPolicyFixture(t, "../c/lb.o")
	f.set(f.routes, policy...)
	f.tcp("the current object", "203.0.113.5", "gpu")
	replace := func(object string) {
		t.Helper()
		lb, err := Replace(slog.Default(), &FixedConfig{BinPath: object, CryptoBin: "../c/init_crypto.o", EBPFPinDir: "/sys/fs/bpf/"}, f.lb.cfg, f.lb)
		if err != nil {
			t.Fatalf("Replace by %s: %v", object, err)
		}
		if err := f.lb.Release(); err != nil {
			t.Fatal(err)
		}
		f.lb = lb
	}
	replace(old)
	closed("rolled back")
	replace("../c/lb.o")
	f.tcp("upgraded again", "203.0.113.5", "gpu")
	f.tcp("upgraded again", "198.51.100.5", "XDP_DROP")

	cfg := f.config()
	cfg.PortRoutes, cfg.SourcePolicies = f.routes, policy
	lb, err := New(slog.Default(), &FixedConfig{BinPath: old, CryptoBin: "../c/init_crypto.o", EBPFPinDir: "/sys/fs/bpf/"}, cfg)
	if err != nil {
		t.Fatalf("New with a policy: %v", err)
	}
	t.Cleanup(func() { lb.Close() })
	f.lb = lb
	closed("started")
}

// TestClosePolicedPorts: for an lb.o without source policies every port that has one,
// routed or not, gets a single destination that lb.c drops; the config stays as it was.
func TestClosePolicedPorts(t *testing.T) {
	gpu := DestinationEntry{IPAddr: netip.MustParseAddr("192.0.2.20"), HardwareAddr: net.HardwareAddr{0, 0, 0x5e, 0, 0x53, 0x20}}
	cfg := &DynamicConfig{VIP: pfVIP4, VIPv6: pfVIP6,
		PortRoutes:     []PortRoute{{Proto: syscall.IPPROTO_TCP, Port: 8443, Dest: gpu}, {Proto: syscall.IPPROTO_UDP, Port: 8443, Dest: gpu}},
		SourcePolicies: []SourcePolicy{tcpPolicy(8443, prefixes("203.0.113.0/24"), nil), tcpPolicy(443, nil, prefixes("203.0.113.0/24"))},
	}
	out := closePolicedPorts(cfg)
	if err := ValidatePortRoutes(out.PortRoutes); err != nil {
		t.Fatal(err)
	}
	entries := desiredPortRoutes(out)
	for _, vip := range []netip.Addr{pfVIP4, pfVIP6} {
		for _, c := range []struct {
			proto uint8
			port  uint16
			want  netip.Addr
		}{{syscall.IPPROTO_TCP, 8443, netip.IPv4Unspecified()}, {syscall.IPPROTO_TCP, 443, netip.IPv4Unspecified()}, {syscall.IPPROTO_UDP, 8443, gpu.IPAddr}} {
			v := entries[portRouteKey(vip, c.proto, c.port)]
			if v.action != PORT_ROUTE_ACTION_FORWARD || len(v.members) != 1 || v.members[0].IPAddr != c.want {
				t.Errorf("%v proto %d port %d: %+v, want one destination %v", vip, c.proto, c.port, v, c.want)
			}
			if _, err := v.MarshalBinary(); err != nil {
				t.Error(err)
			}
		}
	}
	if len(entries) != 6 || len(cfg.PortRoutes) != 2 || cfg.PortRoutes[0].Dest.IPAddr != gpu.IPAddr {
		t.Fatalf("%d entries; the config's routes are now %v", len(entries), cfg.PortRoutes)
	}
	// A policy takes an entry without a route too.
	full := make([]SourcePolicy, PORT_ROUTE_MAP_SIZE/2)
	for i := range full {
		full[i] = tcpPolicy(uint16(1000+i), nil, nil)
	}
	filter := &PortFilter{VIPs: []PortFilterVIP{{VIP: pfVIP4, Allow: []PortFilterPort{{Proto: syscall.IPPROTO_TCP, Port: 1}}}}}
	if err := ValidatePortTable(nil, full, nil); err != nil {
		t.Fatal(err)
	}
	if err := ValidatePortTable(nil, full, filter); err == nil {
		t.Fatal("more closed and allowed ports than the table holds were accepted")
	}
}
