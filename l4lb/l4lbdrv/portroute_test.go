package l4lbdrv

import (
	"encoding/binary"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"syscall"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// TestPortRouteValueLayout: the hand-marshaled value matches the packed C struct
// (action, member count, PORT_ROUTE_POOL_MAX destination_entry slots).
func TestPortRouteValueLayout(t *testing.T) {
	m0 := DestinationEntry{IPAddr: netip.MustParseAddr("198.51.100.9"), HardwareAddr: net.HardwareAddr{1, 2, 3, 4, 5, 6}, ServerID: 0x11223344}
	m1 := DestinationEntry{IPAddr: netip.MustParseAddr("198.51.100.10"), HardwareAddr: net.HardwareAddr{1, 2, 3, 4, 5, 7}, ServerID: 0x55667788}
	v := portRouteValue{action: PORT_ROUTE_ACTION_FORWARD, members: []DestinationEntry{m0, m1}}
	b, err := v.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if len(b) != PORT_ROUTE_VALUE_SIZE || PORT_ROUTE_VALUE_SIZE != 8+PORT_ROUTE_POOL_MAX*DestinationEntrySize {
		t.Fatalf("len = %d, want %d", len(b), PORT_ROUTE_VALUE_SIZE)
	}
	if binary.NativeEndian.Uint32(b[0:4]) != PORT_ROUTE_ACTION_FORWARD || binary.NativeEndian.Uint32(b[4:8]) != 2 {
		t.Fatalf("header = %v", b[:8])
	}
	for i, m := range v.members {
		e := b[8+i*DestinationEntrySize:]
		if got := netip.AddrFrom4([4]byte(e[0:4])); got != m.IPAddr {
			t.Fatalf("member %d ip = %v", i, got)
		}
		if got := net.HardwareAddr(e[4:10]); got.String() != m.HardwareAddr.String() {
			t.Fatalf("member %d mac = %v", i, got)
		}
		if got := binary.NativeEndian.Uint32(e[10:14]); got != m.ServerID {
			t.Fatalf("member %d hash_key = %#x", i, got)
		}
	}
	for _, c := range b[8+2*DestinationEntrySize:] {
		if c != 0 {
			t.Fatal("unused member slots are not zero")
		}
	}
	for _, n := range []int{0, PORT_ROUTE_POOL_MAX + 1} {
		if _, err := (portRouteValue{action: PORT_ROUTE_ACTION_FORWARD, members: make([]DestinationEntry, n)}).MarshalBinary(); err == nil {
			t.Errorf("%d members marshaled", n)
		}
	}
}

func TestPortRouteKey(t *testing.T) {
	k := portRouteKey(netip.MustParseAddr("192.0.2.10"), syscall.IPPROTO_TCP, 8443)
	want := netip.MustParseAddr("::ffff:192.0.2.10").As16()
	if k.Vip != want {
		t.Fatalf("vip = %v, want v4-mapped", k.Vip)
	}
	// network byte order in memory: 8443 = 0x20fb
	b := []byte{byte(k.Port), byte(k.Port >> 8)} // little-endian host view of the field
	if b[0] != 0x20 || b[1] != 0xfb || k.Proto != syscall.IPPROTO_TCP || k.Pad != 0 {
		t.Fatalf("key = %+v", k)
	}
}

func TestValidatePortRoutes(t *testing.T) {
	mac := net.HardwareAddr{1, 2, 3, 4, 5, 6}
	ok := PortRoute{Proto: syscall.IPPROTO_TCP, Port: 8443, Dest: DestinationEntry{IPAddr: netip.MustParseAddr("10.0.0.9"), HardwareAddr: mac}}
	if err := ValidatePortRoutes([]PortRoute{ok}); err != nil {
		t.Fatal(err)
	}
	bad := []PortRoute{
		{Proto: 1, Port: 1, Dest: ok.Dest},
		{Proto: syscall.IPPROTO_TCP, Port: 0, Dest: ok.Dest},
		{Proto: syscall.IPPROTO_TCP, Port: 1, Dest: DestinationEntry{IPAddr: netip.MustParseAddr("::1"), HardwareAddr: mac}},
		{Proto: syscall.IPPROTO_TCP, Port: 1, Dest: DestinationEntry{IPAddr: ok.Dest.IPAddr}},
	}
	for _, r := range bad {
		if err := ValidatePortRoutes([]PortRoute{r}); err == nil {
			t.Errorf("%+v accepted", r)
		}
	}
	if err := ValidatePortRoutes([]PortRoute{ok, ok}); err == nil {
		t.Error("the same destination twice for one (proto, port) accepted")
	}
	// A pool: the same (proto, port) to different nodes, up to PORT_ROUTE_POOL_MAX.
	pool := make([]PortRoute, PORT_ROUTE_POOL_MAX+1)
	for i := range pool {
		pool[i] = ok
		pool[i].Dest.IPAddr = netip.AddrFrom4([4]byte{10, 0, 1, byte(i + 1)})
	}
	if err := ValidatePortRoutes(pool[:PORT_ROUTE_POOL_MAX]); err != nil {
		t.Fatalf("pool of %d refused: %v", PORT_ROUTE_POOL_MAX, err)
	}
	if err := ValidatePortRoutes(pool); err == nil {
		t.Errorf("pool of %d accepted", len(pool))
	}
	// Both VIPs take an entry per (proto, port).
	many := make([]PortRoute, PORT_ROUTE_MAP_SIZE/2+1)
	for i := range many {
		many[i] = ok
		many[i].Port = uint16(1000 + i)
	}
	if err := ValidatePortRoutes(many[:PORT_ROUTE_MAP_SIZE/2]); err != nil {
		t.Fatal(err)
	}
	if err := ValidatePortRoutes(many); err == nil {
		t.Errorf("%d (proto, port)s accepted", len(many))
	}
}

// poolFlowHash mirrors lb.c pool_flow_hash: FNV-1a over the v4-mapped source
// address, the source port in network order and the salt, big-endian.
func poolFlowHash(salt uint32, src netip.Addr, srcPort uint16) uint32 {
	a := src.As16() // an IPv4 address comes out v4-mapped
	var b []byte
	b = append(b, a[:]...)
	b = binary.BigEndian.AppendUint16(b, srcPort)
	b = binary.BigEndian.AppendUint32(b, salt)
	return fnv1a32(b)
}

// poolPick mirrors lb.c pick_pool_member over members in canonical order.
func poolPick(flow uint32, members []DestinationEntry) DestinationEntry {
	if len(members) == 1 {
		return members[0]
	}
	best, bestScore := 0, mix32(flow^members[0].ServerID)
	for i := 1; i < len(members); i++ {
		if s := mix32(flow ^ members[i].ServerID); s > bestScore {
			best, bestScore = i, s
		}
	}
	return members[best]
}

func poolMembers(ips ...string) []DestinationEntry {
	var rs []PortRoute
	for i, ip := range ips {
		rs = append(rs, PortRoute{Proto: syscall.IPPROTO_TCP, Port: 8443, Dest: DestinationEntry{IPAddr: netip.MustParseAddr(ip), HardwareAddr: net.HardwareAddr{0x02, 0, 0, 0, 0, byte(i)}}})
	}
	return poolsOf(rs)[protoPort{syscall.IPPROTO_TCP, 8443}]
}

// TestPoolSelection checks the selection model the XDP program implements (the
// BPF test below checks the program against this model): flows spread evenly,
// removing a member moves only that member's flows, and adding one moves flows
// only to the new member. Member order (push order) does not matter.
func TestPoolSelection(t *testing.T) {
	const salt = 0x01020304 // not byte-symmetric, so a byte-order slip shows
	const flows = 30000
	three := poolMembers("198.51.100.1", "198.51.100.2", "198.51.100.3")
	shuffled := poolMembers("198.51.100.3", "198.51.100.1", "198.51.100.2")
	two := poolMembers("198.51.100.1", "198.51.100.3")
	four := poolMembers("198.51.100.1", "198.51.100.2", "198.51.100.3", "198.51.100.4")
	count := map[netip.Addr]int{}
	for i := 0; i < flows; i++ {
		src := netip.AddrFrom4([4]byte{203, 0, 113, byte(i % 251)})
		port := uint16(1024 + i/251*7 + i%7)
		f := poolFlowHash(salt, src, port)
		got := poolPick(f, three)
		count[got.IPAddr]++
		if poolPick(f, shuffled).IPAddr != got.IPAddr {
			t.Fatal("the pick depends on the push order")
		}
		if after := poolPick(f, two).IPAddr; got.IPAddr.String() != "198.51.100.2" && after != got.IPAddr {
			t.Fatalf("removing .2 moved a flow from %v to %v", got.IPAddr, after)
		}
		if after := poolPick(f, four).IPAddr; after != got.IPAddr && after.String() != "198.51.100.4" {
			t.Fatalf("adding .4 moved a flow from %v to %v", got.IPAddr, after)
		}
	}
	for ip, n := range count {
		if n < flows/3*90/100 || n > flows/3*110/100 {
			t.Errorf("%v got %d of %d flows (want within 10%% of a third): %v", ip, n, flows, count)
		}
	}
	if len(count) != 3 {
		t.Fatalf("flows reached %d members: %v", len(count), count)
	}
}

// TestL4LBPortRoute runs the real XDP program (BPF_PROG_RUN): a routed
// (VIP, proto, port) is encapsulated to the route's node, everything else
// keeps the consistent hash / QUIC-LB path. Gated like TestL4LB.
func TestL4LBPortRoute(t *testing.T) {
	if os.Getenv("KSCALE_BPF_TEST") != "1" {
		t.Skip("set KSCALE_BPF_TEST=1 on a BPF/XDP-capable host (needs CAP_BPF/CAP_SYS_ADMIN + `make -C l4lb/c`)")
	}
	vip4 := netip.MustParseAddr("192.0.2.10")
	vip6 := netip.MustParseAddr("2001:db8::10")
	lbMAC := net.HardwareAddr{0x00, 0x00, 0x5e, 0x00, 0x53, 0xfe}
	backend := DestinationEntry{IPAddr: netip.MustParseAddr("192.168.0.10"), HardwareAddr: net.HardwareAddr{0x00, 0x00, 0x5e, 0x00, 0x53, 0x10}}
	gpu := DestinationEntry{IPAddr: netip.MustParseAddr("192.168.0.20"), HardwareAddr: net.HardwareAddr{0x00, 0x00, 0x5e, 0x00, 0x53, 0x20}}

	cfg := &DynamicConfig{
		VIP:       vip4,
		VIPv6:     vip6,
		MTU:       1500,
		SharedKey: []byte("0123456789abcdef"),
		Dests: []DestinationEntry{
			{IPAddr: netip.MustParseAddr("192.168.0.254"), HardwareAddr: lbMAC},
			backend,
		},
	}
	lb, err := New(slog.Default(), &FixedConfig{BinPath: "../c/lb.o", CryptoBin: "../c/init_crypto.o", EBPFPinDir: "/sys/fs/bpf/"}, cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer lb.Close()
	if err := lb.UpdatePortRoutes([]PortRoute{
		{Proto: syscall.IPPROTO_TCP, Port: 8443, Dest: gpu},
		{Proto: syscall.IPPROTO_UDP, Port: 9443, Dest: gpu},
	}, nil); err != nil {
		t.Fatalf("UpdatePortRoutes: %v", err)
	}

	eth := func(typ layers.EthernetType) *layers.Ethernet {
		return &layers.Ethernet{SrcMAC: net.HardwareAddr{0x00, 0x00, 0x5e, 0x00, 0x53, 0xff}, DstMAC: lbMAC, EthernetType: typ}
	}
	v4 := func(dst netip.Addr, proto layers.IPProtocol) *layers.IPv4 {
		return &layers.IPv4{SrcIP: net.IP{10, 0, 0, 123}, DstIP: dst.AsSlice(), Version: 4, TTL: 64, Protocol: proto}
	}
	ser := func(t *testing.T, ls ...gopacket.SerializableLayer) []byte {
		t.Helper()
		buf := gopacket.NewSerializeBuffer()
		if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ls...); err != nil {
			t.Fatalf("serialize: %v", err)
		}
		return buf.Bytes()
	}
	tcp4 := func(t *testing.T, dst netip.Addr, port uint16) []byte {
		ip := v4(dst, layers.IPProtocolTCP)
		tcp := &layers.TCP{SrcPort: 40000, DstPort: layers.TCPPort(port), SYN: true, Seq: 1}
		tcp.SetNetworkLayerForChecksum(ip)
		return ser(t, eth(layers.EthernetTypeIPv4), ip, tcp)
	}
	udp4 := func(t *testing.T, dst netip.Addr, port uint16, payload []byte) []byte {
		ip := v4(dst, layers.IPProtocolUDP)
		udp := &layers.UDP{SrcPort: 40000, DstPort: layers.UDPPort(port)}
		udp.SetNetworkLayerForChecksum(ip)
		return ser(t, eth(layers.EthernetTypeIPv4), ip, udp, gopacket.Payload(payload))
	}
	tcp6 := func(t *testing.T, dst netip.Addr, port uint16) []byte {
		ip := &layers.IPv6{SrcIP: netip.MustParseAddr("2001:db8::123").AsSlice(), DstIP: dst.AsSlice(), Version: 6, HopLimit: 64, NextHeader: layers.IPProtocolTCP}
		tcp := &layers.TCP{SrcPort: 40000, DstPort: layers.TCPPort(port), SYN: true, Seq: 1}
		tcp.SetNetworkLayerForChecksum(ip)
		return ser(t, eth(layers.EthernetTypeIPv6), ip, tcp)
	}
	// run returns the verdict and, for XDP_TX, the outer destination.
	run := func(t *testing.T, pkt []byte) (uint32, netip.Addr, net.HardwareAddr) {
		t.Helper()
		ret, out, err := lb.bindings.LBMain.Test(pkt)
		if err != nil {
			t.Fatalf("Test: %v", err)
		}
		if ret != XDP_TX {
			return ret, netip.Addr{}, nil
		}
		p := gopacket.NewPacket(out, layers.LayerTypeEthernet, gopacket.Default)
		e, _ := p.Layer(layers.LayerTypeEthernet).(*layers.Ethernet)
		outer, _ := p.Layer(layers.LayerTypeIPv4).(*layers.IPv4)
		if e == nil || outer == nil || !encapsulated(pkt, out) {
			t.Fatalf("XDP_TX output is not the packet encapsulated: %v", p)
		}
		// The encapsulated frame must hold exactly the outer IP packet: a frame
		// trimmed short (or left padded) is dropped by the receiver as invalid.
		if got, want := len(out), 14+int(outer.Length); got != want {
			t.Fatalf("encapsulated frame is %d bytes, outer IP total length says %d", got, want)
		}
		dst, _ := netip.AddrFromSlice(outer.DstIP)
		return ret, dst, e.DstMAC
	}
	expect := func(t *testing.T, name string, pkt []byte, want DestinationEntry) {
		t.Helper()
		ret, dst, mac := run(t, pkt)
		if ret != XDP_TX {
			t.Fatalf("%s: verdict %s, want XDP_TX", name, XdpRetValToString(ret))
		}
		if dst != want.IPAddr || mac.String() != want.HardwareAddr.String() {
			t.Fatalf("%s: encapsulated to %v / %v, want %v / %v", name, dst, mac, want.IPAddr, want.HardwareAddr)
		}
	}
	counters := func(t *testing.T) *StatCounters {
		t.Helper()
		c, err := lb.bindings.ReadStatCountersAggregate()
		if err != nil {
			t.Fatal(err)
		}
		return c
	}

	if err := lb.bindings.ResetStatCounters(); err != nil {
		t.Fatal(err)
	}
	expect(t, "tcp routed port", tcp4(t, vip4, 8443), gpu)
	expect(t, "tcp other port", tcp4(t, vip4, 443), backend)
	expect(t, "udp routed port, non-QUIC payload", udp4(t, vip4, 9443, []byte("objproto-hello")), gpu)
	expect(t, "udp routed port, empty payload", udp4(t, vip4, 9443, nil), gpu)
	// gopacket pads every frame to the 60-byte Ethernet minimum, as a NIC does on
	// the wire; a veth does not. Feed the unpadded form too: encapsulation must
	// keep exactly the IP packet, whether or not padding came with it.
	padded := udp4(t, vip4, 9443, []byte("hi"))
	unpadded := padded[:14+int(binary.BigEndian.Uint16(padded[16:18]))]
	if len(padded) != 60 || len(unpadded) >= 60 {
		t.Fatalf("fixture: padded %d bytes, unpadded %d", len(padded), len(unpadded))
	}
	expect(t, "udp routed port, padded short frame", padded, gpu)
	expect(t, "udp routed port, unpadded short frame (veth)", unpadded, gpu)
	expect(t, "tcp over the IPv6 VIP", tcp6(t, vip6, 8443), gpu)
	// tcp:8443 is routed, udp:8443 is not: it stays on the QUIC-LB path (a 1-byte
	// payload is too short for a QUIC header, so that path passes it up).
	if ret, dst, _ := run(t, udp4(t, vip4, 8443, []byte("x"))); ret == XDP_TX && dst == gpu.IPAddr {
		t.Fatal("udp:8443 followed the tcp:8443 route")
	}
	if got := counters(t).PortRouteForwardTotal; got != 6 {
		t.Fatalf("PortRouteForwardTotal = %d, want 6", got)
	}

	// The VIP moves: routes are re-keyed to the new VIP and the old key is gone.
	vip4b := netip.MustParseAddr("192.0.2.20")
	if err := lb.UpdateVIP(vip4b, false); err != nil {
		t.Fatal(err)
	}
	expect(t, "tcp routed port on the new VIP", tcp4(t, vip4b, 8443), gpu)
	if n := mapLen(t, lb); n != 4 { // 2 routes x (new v4 VIP + v6 VIP)
		t.Fatalf("port_route_map has %d entries after the VIP change, want 4", n)
	}

	// Removing the routes returns the port to the consistent hash.
	if err := lb.UpdatePortRoutes(nil, nil); err != nil {
		t.Fatal(err)
	}
	expect(t, "tcp after the route is removed", tcp4(t, vip4b, 8443), backend)
	if n := mapLen(t, lb); n != 0 {
		t.Fatalf("port_route_map has %d entries after removing every route", n)
	}
}

func mapLen(t *testing.T, lb *L4LB) int {
	t.Helper()
	var k PortRouteKey
	var v []byte
	n := 0
	it := lb.bindings.PortRouteMap.Iterate()
	for it.Next(&k, &v) {
		n++
	}
	if err := it.Err(); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestL4LBPortRoutePool runs the real XDP program (BPF_PROG_RUN) on a pool: one
// (proto, port) routed to three nodes. Flows from different sources spread over
// the members exactly as the Go model (poolPick) says, a source keeps its node,
// and removing a member moves only the flows that member had. Gated like
// TestL4LB.
func TestL4LBPortRoutePool(t *testing.T) {
	if os.Getenv("KSCALE_BPF_TEST") != "1" {
		t.Skip("set KSCALE_BPF_TEST=1 on a BPF/XDP-capable host (needs CAP_BPF/CAP_SYS_ADMIN + `make -C l4lb/c`)")
	}
	vip4 := netip.MustParseAddr("192.0.2.10")
	vip6 := netip.MustParseAddr("2001:db8::10")
	lbMAC := net.HardwareAddr{0x00, 0x00, 0x5e, 0x00, 0x53, 0xfe}
	backend := DestinationEntry{IPAddr: netip.MustParseAddr("192.168.0.10"), HardwareAddr: net.HardwareAddr{0x00, 0x00, 0x5e, 0x00, 0x53, 0x10}}
	node := func(i byte) DestinationEntry {
		return DestinationEntry{IPAddr: netip.AddrFrom4([4]byte{192, 168, 1, i}), HardwareAddr: net.HardwareAddr{0x00, 0x00, 0x5e, 0x00, 0x53, 0x20 + i}}
	}
	n1, n2, n3 := node(1), node(2), node(3)
	cfg := &DynamicConfig{
		VIP:           vip4,
		VIPv6:         vip6,
		MTU:           1500,
		SharedKey:     []byte("0123456789abcdef"),
		RoutingRandom: [4]byte{0x01, 0x02, 0x03, 0x04}, // not byte-symmetric, so a salt byte-order slip in the model shows
		Dests: []DestinationEntry{
			{IPAddr: netip.MustParseAddr("192.168.0.254"), HardwareAddr: lbMAC},
			backend,
		},
	}
	lb, err := New(slog.Default(), &FixedConfig{BinPath: "../c/lb.o", CryptoBin: "../c/init_crypto.o", EBPFPinDir: "/sys/fs/bpf/"}, cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer lb.Close()
	salt := hostOrder.Uint32(cfg.RoutingRandom[:])
	routes := func(members ...DestinationEntry) []PortRoute {
		var rs []PortRoute
		for _, m := range members {
			rs = append(rs, PortRoute{Proto: syscall.IPPROTO_TCP, Port: 8443, Dest: m}, PortRoute{Proto: syscall.IPPROTO_UDP, Port: 9443, Dest: m})
		}
		return rs
	}
	// Pushed in a scrambled order: the program must not care.
	if err := lb.UpdatePortRoutes(routes(n3, n1, n2), nil); err != nil {
		t.Fatalf("UpdatePortRoutes: %v", err)
	}

	ser := func(t *testing.T, ls ...gopacket.SerializableLayer) []byte {
		t.Helper()
		buf := gopacket.NewSerializeBuffer()
		if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ls...); err != nil {
			t.Fatalf("serialize: %v", err)
		}
		return buf.Bytes()
	}
	// pkt builds a TCP SYN or a UDP datagram from src:sport to the VIP of src's family.
	pkt := func(t *testing.T, udp bool, src netip.Addr, sport uint16) []byte {
		var ip interface {
			gopacket.SerializableLayer
			gopacket.NetworkLayer
		}
		et := layers.EthernetTypeIPv4
		proto := layers.IPProtocolTCP
		if udp {
			proto = layers.IPProtocolUDP
		}
		if src.Is4() {
			ip = &layers.IPv4{SrcIP: src.AsSlice(), DstIP: vip4.AsSlice(), Version: 4, TTL: 64, Protocol: proto}
		} else {
			et = layers.EthernetTypeIPv6
			ip = &layers.IPv6{SrcIP: src.AsSlice(), DstIP: vip6.AsSlice(), Version: 6, HopLimit: 64, NextHeader: proto}
		}
		e := &layers.Ethernet{SrcMAC: net.HardwareAddr{0x00, 0x00, 0x5e, 0x00, 0x53, 0xff}, DstMAC: lbMAC, EthernetType: et}
		if udp {
			u := &layers.UDP{SrcPort: layers.UDPPort(sport), DstPort: 9443}
			u.SetNetworkLayerForChecksum(ip)
			return ser(t, e, ip, u, gopacket.Payload("not-quic"))
		}
		tc := &layers.TCP{SrcPort: layers.TCPPort(sport), DstPort: 8443, SYN: true, Seq: 1}
		tc.SetNetworkLayerForChecksum(ip)
		return ser(t, e, ip, tc)
	}
	// dest runs the program and returns the outer destination.
	dest := func(t *testing.T, p []byte) netip.Addr {
		t.Helper()
		ret, out, err := lb.bindings.LBMain.Test(p)
		if err != nil {
			t.Fatalf("Test: %v", err)
		}
		if ret != XDP_TX {
			t.Fatalf("verdict %s, want XDP_TX", XdpRetValToString(ret))
		}
		outer, _ := gopacket.NewPacket(out, layers.LayerTypeEthernet, gopacket.Default).Layer(layers.LayerTypeIPv4).(*layers.IPv4)
		if outer == nil || !encapsulated(p, out) {
			t.Fatal("XDP_TX output is not the packet encapsulated")
		}
		d, _ := netip.AddrFromSlice(outer.DstIP)
		return d
	}

	type flow struct {
		udp  bool
		src  netip.Addr
		port uint16
	}
	var flowsList []flow
	for i := 0; i < 60; i++ {
		v4 := netip.AddrFrom4([4]byte{203, 0, 113, byte(1 + i)})
		var a [16]byte
		copy(a[:], netip.MustParseAddr("2001:db8:1::").AsSlice())
		a[15] = byte(1 + i)
		v6 := netip.AddrFrom16(a)
		port := uint16(40000 + 13*i)
		flowsList = append(flowsList, flow{false, v4, port}, flow{true, v4, port}, flow{false, v6, port}, flow{true, v6, port})
	}
	model := func(f flow, members ...DestinationEntry) netip.Addr {
		var rs []PortRoute
		for _, m := range members {
			rs = append(rs, PortRoute{Proto: syscall.IPPROTO_TCP, Port: 8443, Dest: m})
		}
		return poolPick(poolFlowHash(salt, f.src, f.port), poolsOf(rs)[protoPort{syscall.IPPROTO_TCP, 8443}]).IPAddr
	}

	before := map[flow]netip.Addr{}
	hits := map[bool]map[netip.Addr]int{false: {}, true: {}}
	for _, f := range flowsList {
		got := dest(t, pkt(t, f.udp, f.src, f.port))
		if want := model(f, n1, n2, n3); got != want {
			t.Fatalf("%+v: encapsulated to %v, the model says %v", f, got, want)
		}
		if again := dest(t, pkt(t, f.udp, f.src, f.port)); again != got {
			t.Fatalf("%+v: the same flow went to %v, then %v", f, got, again)
		}
		before[f] = got
		hits[f.udp][got]++
	}
	for udp, h := range hits {
		if len(h) != 3 {
			t.Fatalf("udp=%v: flows reached %d of 3 members: %v", udp, len(h), h)
		}
	}
	// A source port change is another flow; over the 60 sources at least one
	// must change node, or the port is not part of the hash.
	moved := false
	for _, f := range flowsList {
		g := f
		g.port++
		if dest(t, pkt(t, g.udp, g.src, g.port)) != before[f] {
			moved = true
			break
		}
	}
	if !moved {
		t.Fatal("no flow changed node with its source port")
	}

	// n2 leaves the pool: its flows spread over n1/n3, every other flow stays.
	if err := lb.UpdatePortRoutes(routes(n1, n3), nil); err != nil {
		t.Fatal(err)
	}
	movedFlows := 0
	for _, f := range flowsList {
		got := dest(t, pkt(t, f.udp, f.src, f.port))
		if before[f] != n2.IPAddr && got != before[f] {
			t.Fatalf("%+v: was on %v (still in the pool), moved to %v", f, before[f], got)
		}
		if got == n2.IPAddr {
			t.Fatalf("%+v: still sent to the removed member", f)
		}
		if want := model(f, n1, n3); got != want {
			t.Fatalf("%+v: encapsulated to %v, the model says %v", f, got, want)
		}
		if before[f] == n2.IPAddr {
			movedFlows++
		}
	}
	if movedFlows == 0 {
		t.Fatal("fixture: no flow was on the removed member")
	}

	// Down to one member: every flow goes there (the pinned route of before).
	if err := lb.UpdatePortRoutes(routes(n3), nil); err != nil {
		t.Fatal(err)
	}
	for _, f := range flowsList[:8] {
		if got := dest(t, pkt(t, f.udp, f.src, f.port)); got != n3.IPAddr {
			t.Fatalf("%+v: single-member route sent to %v", f, got)
		}
	}
	// No route: back to the consistent hash (one backend here).
	if err := lb.UpdatePortRoutes(nil, nil); err != nil {
		t.Fatal(err)
	}
	if got := dest(t, pkt(t, false, flowsList[0].src, flowsList[0].port)); got != backend.IPAddr {
		t.Fatalf("after removing the route: %v, want the backend %v", got, backend.IPAddr)
	}
}

func TestLeadsToNode(t *testing.T) {
	node := DestinationEntry{IPAddr: netip.MustParseAddr("198.51.100.9"), HardwareAddr: net.HardwareAddr{1, 2, 3, 4, 5, 6}}
	for _, tc := range []struct {
		name string
		v    portRouteValue
		want bool
	}{
		{"a node", portRouteValue{PORT_ROUTE_ACTION_FORWARD, []DestinationEntry{node}}, true},
		{"a pool", portRouteValue{PORT_ROUTE_ACTION_FORWARD, []DestinationEntry{closedDest, node}}, true},
		{"closed", portRouteValue{PORT_ROUTE_ACTION_FORWARD, []DestinationEntry{closedDest}}, false},
		{"allowed", portRouteValue{action: PORT_ROUTE_ACTION_ALLOW}, false},
	} {
		raw, err := tc.v.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		if got := leadsToNode(raw); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
	if leadsToNode(nil) {
		t.Error("nothing leads to a node")
	}
}

// TestL4LBRoutesAfterFailedUpdate runs the real XDP program (BPF_PROG_RUN): the routes from
// before forward on after an update that failed at any of the writes of Sync before it
// deletes the stale entries, and RoutesToNode says so. A map that refuses writes (frozen)
// stands for the failure, so the port table's entries cannot be deleted for room here.
// Gated like TestL4LB.
func TestL4LBRoutesAfterFailedUpdate(t *testing.T) {
	if os.Getenv("KSCALE_BPF_TEST") != "1" {
		t.Skip("set KSCALE_BPF_TEST=1 on a BPF/XDP-capable host (needs CAP_BPF/CAP_SYS_ADMIN + `make -C l4lb/c`)")
	}
	const src = "203.0.113.5"
	routesToNode := func(t *testing.T, f *policyFixture, step string, want bool) {
		t.Helper()
		if got, err := f.lb.RoutesToNode(); err != nil || got != want {
			t.Fatalf("%s: RoutesToNode = %v, %v, want %v", step, got, err, want)
		}
	}
	for _, tc := range []struct {
		name   string
		freeze func(*L4LB) error
	}{
		{"source policy", func(lb *L4LB) error { return lb.bindings.SourcePolicyPorts.Freeze() }},
		{"port table", func(lb *L4LB) error { return lb.bindings.PortRouteMap.Freeze() }},
		{"config", func(lb *L4LB) error { return lb.bindings.ConfigMap.Freeze() }},
		{"destinations", func(lb *L4LB) error { return lb.bindings.DestinationArray.Freeze() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newPolicyFixture(t, "../c/lb.o")
			routesToNode(t, f, "no route", false)
			f.set([]PortRoute{{Proto: syscall.IPPROTO_TCP, Port: 8443, Dest: closedDest}})
			routesToNode(t, f, "a closed port", false)
			f.set(f.routes)
			f.tcp("before", src, "gpu")
			if err := tc.freeze(f.lb); err != nil {
				t.Fatal(err)
			}
			next := []PortRoute{{Proto: syscall.IPPROTO_TCP, Port: 9000, Dest: f.gpu}}
			if err := f.lb.UpdatePortRoutes(next, []SourcePolicy{tcpPolicy(9000, prefixes("203.0.113.0/24"), nil)}); err == nil {
				t.Fatal("the update did not fail")
			}
			f.tcp("after the failed update", src, "gpu")
			routesToNode(t, f, "after the failed update", true)
		})
	}
}
