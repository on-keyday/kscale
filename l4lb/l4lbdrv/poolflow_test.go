package l4lbdrv

import (
	"encoding/binary"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

const (
	tfFIN = 0x01
	tfSYN = 0x02
	tfRST = 0x04
	tfACK = 0x10
)

// flowLB is a balancer with the flow table pinned in a directory of its own, and
// tcp:8443 / udp:9443 as the routed ports.
type flowLB struct {
	t    *testing.T
	lb   *L4LB
	cfg  *DynamicConfig
	fix  *FixedConfig
	salt uint32
}

func newFlowLB(t *testing.T) *flowLB {
	if os.Getenv("KSCALE_BPF_TEST") != "1" {
		t.Skip("set KSCALE_BPF_TEST=1 on a BPF/XDP-capable host (needs CAP_BPF/CAP_SYS_ADMIN + `make -C l4lb/c`)")
	}
	pinDir, err := os.MkdirTemp("/sys/fs/bpf", "kscale-poolflow-test-")
	if err != nil {
		t.Fatalf("pin dir on bpffs: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(pinDir) })
	f := &flowLB{t: t,
		fix: &FixedConfig{BinPath: "../c/lb.o", CryptoBin: "../c/init_crypto.o", EBPFPinDir: pinDir},
		cfg: &DynamicConfig{
			VIP: netip.MustParseAddr("192.0.2.10"), VIPv6: netip.MustParseAddr("2001:db8::10"),
			MTU: 1500, SharedKey: []byte("0123456789abcdef"), RoutingRandom: [4]byte{1, 2, 3, 4},
			Dests: []DestinationEntry{
				{IPAddr: netip.MustParseAddr("198.51.100.254"), HardwareAddr: net.HardwareAddr{0, 0, 0x5e, 0, 0x53, 0xfe}},
				{IPAddr: netip.MustParseAddr("198.51.100.200"), HardwareAddr: net.HardwareAddr{0, 0, 0x5e, 0, 0x53, 0xc8}},
			},
		}}
	f.salt = hostOrder.Uint32(f.cfg.RoutingRandom[:])
	f.start()
	t.Cleanup(func() { _ = f.lb.Close() })
	return f
}

func (f *flowLB) start() {
	f.t.Helper()
	lb, err := New(slog.Default(), f.fix, f.cfg)
	if err != nil {
		f.t.Fatalf("New: %v", err)
	}
	f.lb = lb
}

func flowNode(i byte) DestinationEntry {
	return DestinationEntry{IPAddr: netip.AddrFrom4([4]byte{198, 51, 100, i}), HardwareAddr: net.HardwareAddr{0, 0, 0x5e, 0, 0x53, i}}
}

func flowRoutes(nodes ...byte) []PortRoute {
	var rs []PortRoute
	for _, n := range nodes {
		rs = append(rs, PortRoute{Proto: syscall.IPPROTO_TCP, Port: 8443, Dest: flowNode(n)}, PortRoute{Proto: syscall.IPPROTO_UDP, Port: 9443, Dest: flowNode(n)})
	}
	return rs
}

func (f *flowLB) pool(nodes ...byte) {
	f.t.Helper()
	if err := f.lb.UpdatePortRoutes(flowRoutes(nodes...), nil); err != nil {
		f.t.Fatal(err)
	}
}

// hashed is where the hash alone sends src over a pool of nodes.
func (f *flowLB) hashed(src netip.AddrPort, nodes ...byte) netip.Addr {
	return poolPick(poolFlowHash(f.salt, src.Addr(), src.Port()), poolsOf(flowRoutes(nodes...))[protoPort{syscall.IPPROTO_TCP, 8443}]).IPAddr
}

// send runs the program on one packet from src (flags: the TCP flags byte; udp: a
// datagram instead) and returns the outer destination.
func (f *flowLB) send(src netip.AddrPort, udp bool, flags byte) netip.Addr {
	f.t.Helper()
	var ip interface {
		gopacket.SerializableLayer
		gopacket.NetworkLayer
	}
	et, proto := layers.EthernetTypeIPv4, layers.IPProtocolTCP
	if udp {
		proto = layers.IPProtocolUDP
	}
	if src.Addr().Is4() {
		ip = &layers.IPv4{SrcIP: src.Addr().AsSlice(), DstIP: f.cfg.VIP.AsSlice(), Version: 4, TTL: 64, Protocol: proto}
	} else {
		et = layers.EthernetTypeIPv6
		ip = &layers.IPv6{SrcIP: src.Addr().AsSlice(), DstIP: f.cfg.VIPv6.AsSlice(), Version: 6, HopLimit: 64, NextHeader: proto}
	}
	ls := []gopacket.SerializableLayer{&layers.Ethernet{SrcMAC: net.HardwareAddr{0, 0, 0x5e, 0, 0x53, 0xff}, DstMAC: f.cfg.Dests[0].HardwareAddr, EthernetType: et}, ip}
	if udp {
		u := &layers.UDP{SrcPort: layers.UDPPort(src.Port()), DstPort: 9443}
		_ = u.SetNetworkLayerForChecksum(ip)
		ls = append(ls, u, gopacket.Payload("not-quic"))
	} else {
		tc := &layers.TCP{SrcPort: layers.TCPPort(src.Port()), DstPort: 8443, Seq: 1,
			FIN: flags&tfFIN != 0, SYN: flags&tfSYN != 0, RST: flags&tfRST != 0, ACK: flags&tfACK != 0}
		_ = tc.SetNetworkLayerForChecksum(ip)
		ls = append(ls, tc)
	}
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ls...); err != nil {
		f.t.Fatal(err)
	}
	ret, out, err := f.lb.bindings.LBMain.Test(buf.Bytes())
	if err != nil {
		f.t.Fatalf("Test: %v", err)
	}
	if ret != XDP_TX || !encapsulated(buf.Bytes(), out) {
		f.t.Fatalf("%v: verdict %s, want an encapsulated packet", src, XdpRetValToString(ret))
	}
	return netip.AddrFrom4([4]byte(out[30:34]))
}

// encapsulated reports whether out is the frame in behind an outer IPv4 header with
// the protocol number of what in carries: 4 for IPv4, 41 for IPv6.
func encapsulated(in, out []byte) bool {
	proto := byte(syscall.IPPROTO_IPIP)
	if binary.BigEndian.Uint16(in[12:14]) == 0x86dd {
		proto = syscall.IPPROTO_IPV6
	}
	return len(out) >= 34 && binary.BigEndian.Uint16(out[12:14]) == 0x0800 && out[23] == proto
}

func (f *flowLB) want(what string, src netip.AddrPort, flags byte, want netip.Addr) {
	f.t.Helper()
	if got := f.send(src, false, flags); got != want {
		f.t.Fatalf("%s: %v sent to %v, want %v", what, src, got, want)
	}
}

// establish opens each flow over nodes (SYN, then ACK) and returns its member.
func (f *flowLB) establish(flows []netip.AddrPort, nodes ...byte) map[netip.AddrPort]netip.Addr {
	f.t.Helper()
	on := map[netip.AddrPort]netip.Addr{}
	for _, s := range flows {
		on[s] = f.hashed(s, nodes...)
		f.want("SYN", s, tfSYN, on[s])
		f.want("first ACK", s, tfACK, on[s])
	}
	return on
}

func (f *flowLB) entries() int {
	f.t.Helper()
	m, err := ebpf.LoadPinnedMap(filepath.Join(f.fix.EBPFPinDir, poolFlowMapName), nil)
	if err != nil {
		f.t.Fatal(err)
	}
	defer m.Close()
	var k, v []byte
	n := 0
	it := m.Iterate()
	for it.Next(&k, &v) {
		n++
	}
	if err := it.Err(); err != nil {
		f.t.Fatal(err)
	}
	return n
}

// testFlows is n flows, half over IPv4 and half over IPv6, from source port base on.
func testFlows(n int, base uint16) []netip.AddrPort {
	var out []netip.AddrPort
	for i := range n {
		a := netip.AddrFrom4([4]byte{203, 0, 113, byte(i)})
		if i%2 == 1 {
			b := netip.MustParseAddr("2001:db8:1::").As16()
			b[15] = byte(i)
			a = netip.AddrFrom16(b)
		}
		out = append(out, netip.AddrPortFrom(a, base+uint16(7*i)))
	}
	return out
}

// TestL4LBPoolFlowsStay: an established TCP flow keeps its member when one joins
// the pool, new connections spread over all, and when a member leaves only its
// flows move, and do not move back when it returns. UDP flows stay hashed.
func TestL4LBPoolFlowsStay(t *testing.T) {
	f := newFlowLB(t)
	f.pool(1, 2, 3)
	old := testFlows(120, 20000)
	on := f.establish(old, 1, 2, 3)

	f.pool(1, 2, 3, 4)
	wouldMove := 0
	for _, s := range old {
		if f.hashed(s, 1, 2, 3, 4) != on[s] {
			wouldMove++
		}
		f.want("4 joined", s, tfACK, on[s])
		f.want("4 joined, FIN", s, tfACK|tfFIN, on[s])
	}
	if wouldMove == 0 {
		t.Fatal("fixture: the hash alone would move no flow")
	}
	hit := map[netip.Addr]int{}
	for _, m := range f.establish(testFlows(120, 40000), 1, 2, 3, 4) {
		hit[m]++
	}
	if len(hit) != 4 {
		t.Fatalf("new connections reached %v, want 4 members", hit)
	}
	for _, s := range old {
		if got, want := f.send(s, true, 0), f.hashed(s, 1, 2, 3, 4); got != want {
			t.Fatalf("UDP %v sent to %v, the hash says %v", s, got, want)
		}
	}

	f.pool(1, 3, 4)
	two, moved := flowNode(2).IPAddr, 0
	for _, s := range old {
		if on[s] == two {
			on[s] = f.hashed(s, 1, 3, 4)
			moved++
		}
		f.want("2 left", s, tfACK, on[s])
	}
	if moved == 0 {
		t.Fatal("fixture: no flow was on the member that left")
	}
	f.pool(1, 2, 3, 4)
	for _, s := range old {
		f.want("2 is back", s, tfACK, on[s])
	}

	// A new connection from the same address and port is hashed, and stays there.
	for _, s := range old {
		now := f.hashed(s, 1, 2, 3, 4)
		f.want("reused port, SYN", s, tfSYN, now)
		f.want("reused port, ACK", s, tfACK, now)
	}
}

// TestL4LBPoolFlowsOneMember: the flows of a route to one node stay there when a
// second node joins.
func TestL4LBPoolFlowsOneMember(t *testing.T) {
	f := newFlowLB(t)
	f.pool(1)
	flows := testFlows(60, 20000)
	on := f.establish(flows, 1)
	f.pool(1, 2)
	for _, s := range flows {
		f.want("2 joined", s, tfACK, on[s])
	}
}

// TestL4LBPoolFlowsOutliveTheDriver: the table is taken over by the next driver
// (an agent restart), and a pinned one of another size is replaced, not an error.
func TestL4LBPoolFlowsOutliveTheDriver(t *testing.T) {
	f := newFlowLB(t)
	f.pool(1, 2, 3)
	flows := testFlows(60, 20000)
	on := f.establish(flows, 1, 2, 3)
	if err := f.lb.Close(); err != nil {
		t.Fatal(err)
	}
	f.cfg.PortRoutes = flowRoutes(1, 2, 3, 4)
	f.start()
	for _, s := range flows {
		f.want("restarted with 4", s, tfACK, on[s])
	}

	if err := f.lb.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(f.fix.EBPFPinDir, poolFlowMapName)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	other, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.LRUHash, KeySize: 8, ValueSize: 4, MaxEntries: 16})
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if err := other.Pin(path); err != nil {
		t.Fatal(err)
	}
	f.start()
	for _, s := range flows {
		f.want("empty table", s, tfACK, f.hashed(s, 1, 2, 3, 4))
	}
	if n := f.entries(); n != len(flows) {
		t.Fatalf("%d entries, want %d", n, len(flows))
	}
}

// TestL4LBPoolFlowsFull: SYNs and RSTs add no entry, so a SYN flood leaves the
// established flows where they are; a flood of ACKs fills the table, and then
// every packet still goes out, to the member the table or the hash gives.
func TestL4LBPoolFlowsFull(t *testing.T) {
	f := newFlowLB(t)
	f.pool(1, 2, 3)
	flows := testFlows(60, 20000)
	on := f.establish(flows, 1, 2, 3)
	f.pool(1, 2, 3, 4)
	// Two segments per flow: the table evicts entries used only once first.
	// Which entries go is the kernel's choice and differs from run to run: twice the table
	// leaves no run in which all the established flows stay.
	flood := func(flags byte, n int) {
		t.Helper()
		for i := range n {
			s := netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 18, byte(i >> 8), byte(i)}), uint16(1024+i>>16))
			f.want("flood", s, flags, f.hashed(s, 1, 2, 3, 4))
			f.want("flood", s, flags, f.hashed(s, 1, 2, 3, 4))
		}
	}
	flood(tfSYN, POOL_FLOW_MAP_SIZE+POOL_FLOW_MAP_SIZE/8)
	f.want("RST of no flow", netip.MustParseAddrPort("203.0.113.250:1"), tfRST, f.hashed(netip.MustParseAddrPort("203.0.113.250:1"), 1, 2, 3, 4))
	if n := f.entries(); n != len(flows) {
		t.Fatalf("%d entries after a SYN flood, want the %d established flows", n, len(flows))
	}
	for _, s := range flows {
		f.want("after a SYN flood", s, tfACK, on[s])
	}

	flood(tfACK, 2*POOL_FLOW_MAP_SIZE)
	if n := f.entries(); n > POOL_FLOW_MAP_SIZE || n < POOL_FLOW_MAP_SIZE/2 {
		t.Fatalf("%d entries after an ACK flood, want a full table of %d", n, POOL_FLOW_MAP_SIZE)
	}
	evicted := 0
	for _, s := range flows {
		got, hashed := f.send(s, false, tfACK), f.hashed(s, 1, 2, 3, 4)
		if got != on[s] && got != hashed {
			t.Fatalf("%v sent to %v, neither its member %v nor the hash's %v", s, got, on[s], hashed)
		}
		if got != on[s] {
			evicted++
		}
	}
	if evicted == 0 {
		t.Fatal("no flow was evicted: the overflow was not reached")
	}
}
