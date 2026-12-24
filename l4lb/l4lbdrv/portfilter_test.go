package l4lbdrv

import (
	"encoding/binary"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"syscall"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

var (
	pfVIP4 = netip.MustParseAddr("192.0.2.10")
	pfVIP6 = netip.MustParseAddr("2001:db8::10")
	tcp443 = PortFilterPort{Proto: syscall.IPPROTO_TCP, Port: 443}
	udp443 = PortFilterPort{Proto: syscall.IPPROTO_UDP, Port: 443}
)

func TestValidatePortFilter(t *testing.T) {
	ok := &PortFilter{VIPs: []PortFilterVIP{{VIP: pfVIP4, Allow: []PortFilterPort{tcp443, udp443}}, {VIP: pfVIP6}}}
	if err := ValidatePortFilter(ok); err != nil {
		t.Fatal(err)
	}
	if err := ValidatePortFilter(nil); err != nil {
		t.Fatal(err)
	}
	for name, f := range map[string]*PortFilter{
		"invalid vip":    {VIPs: []PortFilterVIP{{}}},
		"vip twice":      {VIPs: []PortFilterVIP{{VIP: pfVIP4}, {VIP: netip.MustParseAddr("::ffff:192.0.2.10")}}},
		"icmp":           {VIPs: []PortFilterVIP{{VIP: pfVIP4, Allow: []PortFilterPort{{Proto: syscall.IPPROTO_ICMP, Port: 1}}}}},
		"port 0":         {VIPs: []PortFilterVIP{{VIP: pfVIP4, Allow: []PortFilterPort{{Proto: syscall.IPPROTO_TCP}}}}},
		"port listed 2x": {VIPs: []PortFilterVIP{{VIP: pfVIP4, Allow: []PortFilterPort{tcp443, tcp443}}}},
	} {
		if err := ValidatePortFilter(f); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// TestPortTableDesired: ALLOW entries only on the VIPs the filter names, none
// for a routed port (the route allows it), and the per-family flag bits follow.
func TestPortTableDesired(t *testing.T) {
	gpu := DestinationEntry{IPAddr: netip.MustParseAddr("198.51.100.20"), HardwareAddr: net.HardwareAddr{2, 0, 0, 0, 0, 1}}
	cfg := &DynamicConfig{
		VIP:        pfVIP4,
		VIPv6:      pfVIP6,
		PortRoutes: []PortRoute{{Proto: syscall.IPPROTO_TCP, Port: 8443, Dest: gpu}},
	}
	// Never pushed: routes only, no flag.
	if got := desiredPortRoutes(cfg); len(got) != 2 {
		t.Fatalf("no filter: %d entries, want the route on both VIPs", len(got))
	}
	if f := configFlags(cfg); f&(LbConfigFlagPortFilterV4|LbConfigFlagPortFilterV6) != 0 {
		t.Fatalf("no filter: flags %#x", f)
	}
	// IPv4 VIP filtered with 443/tcp+udp and the routed 8443 listed too; IPv6 not.
	cfg.PortFilter = &PortFilter{VIPs: []PortFilterVIP{{VIP: pfVIP4, Allow: []PortFilterPort{tcp443, udp443, {Proto: syscall.IPPROTO_TCP, Port: 8443}}}}}
	got := desiredPortRoutes(cfg)
	if len(got) != 4 {
		t.Fatalf("v4 filtered: %d entries, want 2 routes + 2 ALLOW", len(got))
	}
	for _, p := range []PortFilterPort{tcp443, udp443} {
		v, ok := got[portRouteKey(pfVIP4, p.Proto, p.Port)]
		if !ok || v.action != PORT_ROUTE_ACTION_ALLOW || len(v.members) != 0 {
			t.Fatalf("%v on the v4 VIP: %+v %v", p, v, ok)
		}
		if _, ok := got[portRouteKey(pfVIP6, p.Proto, p.Port)]; ok {
			t.Fatalf("%v allowed on the unfiltered v6 VIP", p)
		}
	}
	if v := got[portRouteKey(pfVIP4, syscall.IPPROTO_TCP, 8443)]; v.action != PORT_ROUTE_ACTION_FORWARD {
		t.Fatalf("routed port became %d", v.action)
	}
	if f := configFlags(cfg); f&LbConfigFlagPortFilterV4 == 0 || f&LbConfigFlagPortFilterV6 != 0 {
		t.Fatalf("v4 filtered: flags %#x", f)
	}
	// A VIP named with no port: filtered, nothing but the route.
	cfg.PortFilter = &PortFilter{VIPs: []PortFilterVIP{{VIP: pfVIP6}}}
	if got := desiredPortRoutes(cfg); len(got) != 2 {
		t.Fatalf("v6 filtered empty: %d entries", len(got))
	}
	if f := configFlags(cfg); f&LbConfigFlagPortFilterV6 == 0 || f&LbConfigFlagPortFilterV4 != 0 {
		t.Fatalf("v6 filtered: flags %#x", f)
	}
	// A filter for a VIP this l4lb does not serve changes nothing.
	cfg.PortFilter = &PortFilter{VIPs: []PortFilterVIP{{VIP: netip.MustParseAddr("192.0.2.99"), Allow: []PortFilterPort{tcp443}}}}
	if got := desiredPortRoutes(cfg); len(got) != 2 || configFlags(cfg) != 0 {
		t.Fatalf("other VIP: %d entries, flags %#x", len(got), configFlags(cfg))
	}
	if cfg.PortFilter.enforces(cfg) {
		t.Fatal("a filter for another VIP counts as enforced")
	}
}

func TestPortFilterAllowValue(t *testing.T) {
	b, err := portRouteValue{action: PORT_ROUTE_ACTION_ALLOW}.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if len(b) != PORT_ROUTE_VALUE_SIZE || binary.NativeEndian.Uint32(b[0:4]) != PORT_ROUTE_ACTION_ALLOW || binary.NativeEndian.Uint32(b[4:8]) != 0 {
		t.Fatalf("ALLOW value = %v", b[:8])
	}
	for _, c := range b[8:] {
		if c != 0 {
			t.Fatal("ALLOW value has member bytes")
		}
	}
	if _, err := (portRouteValue{action: PORT_ROUTE_ACTION_ALLOW, members: make([]DestinationEntry, 1)}).MarshalBinary(); err == nil {
		t.Fatal("an ALLOW value with members marshaled")
	}
}

// TestValidatePortTable: routes and allowed ports share port_route_map, so
// together they are bounded by half its size (two VIPs).
func TestValidatePortTable(t *testing.T) {
	dest := DestinationEntry{IPAddr: netip.MustParseAddr("198.51.100.20"), HardwareAddr: net.HardwareAddr{2, 0, 0, 0, 0, 1}}
	var routes []PortRoute
	for i := 0; i < PORT_ROUTE_MAP_SIZE/4; i++ {
		routes = append(routes, PortRoute{Proto: syscall.IPPROTO_TCP, Port: uint16(1000 + i), Dest: dest})
	}
	allow := func(n, from int) *PortFilter {
		v := PortFilterVIP{VIP: pfVIP4}
		for i := 0; i < n; i++ {
			v.Allow = append(v.Allow, PortFilterPort{Proto: syscall.IPPROTO_TCP, Port: uint16(from + i)})
		}
		return &PortFilter{VIPs: []PortFilterVIP{v}}
	}
	if err := ValidatePortTable(routes, nil, allow(PORT_ROUTE_MAP_SIZE/4, 5000)); err != nil {
		t.Fatalf("exactly full: %v", err)
	}
	if err := ValidatePortTable(routes, nil, allow(PORT_ROUTE_MAP_SIZE/4+1, 5000)); err == nil {
		t.Fatal("one over accepted")
	}
	// An allowed port that is also routed takes no extra entry.
	if err := ValidatePortTable(routes, nil, allow(PORT_ROUTE_MAP_SIZE/2, 1000)); err != nil {
		t.Fatalf("overlapping: %v", err)
	}
}

// TestL4LBPortFilter runs the real XDP program (BPF_PROG_RUN): with the filter
// on, allowed ports are balanced as before, routed ports follow their route,
// anything else to the VIP is dropped and counted; the IPv6 VIP is filtered on
// its own; with the filter off (or for a VIP it does not name) every port is
// forwarded again. Gated like TestL4LB.
func TestL4LBPortFilter(t *testing.T) {
	if os.Getenv("KSCALE_BPF_TEST") != "1" {
		t.Skip("set KSCALE_BPF_TEST=1 on a BPF/XDP-capable host (needs CAP_BPF/CAP_SYS_ADMIN + `make -C l4lb/c`)")
	}
	lbMAC := net.HardwareAddr{0x00, 0x00, 0x5e, 0x00, 0x53, 0xfe}
	backend := DestinationEntry{IPAddr: netip.MustParseAddr("192.168.0.10"), HardwareAddr: net.HardwareAddr{0x00, 0x00, 0x5e, 0x00, 0x53, 0x10}}
	gpu := DestinationEntry{IPAddr: netip.MustParseAddr("192.168.0.20"), HardwareAddr: net.HardwareAddr{0x00, 0x00, 0x5e, 0x00, 0x53, 0x20}}
	cfg := &DynamicConfig{
		VIP:       pfVIP4,
		VIPv6:     pfVIP6,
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
	if !lb.PortFilterSupported() {
		t.Fatal("../c/lb.o has no port_filter_drop_map")
	}
	if err := lb.UpdatePortRoutes([]PortRoute{{Proto: syscall.IPPROTO_TCP, Port: 8443, Dest: gpu}}, nil); err != nil {
		t.Fatal(err)
	}

	ser := func(t *testing.T, ls ...gopacket.SerializableLayer) []byte {
		t.Helper()
		buf := gopacket.NewSerializeBuffer()
		if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ls...); err != nil {
			t.Fatalf("serialize: %v", err)
		}
		return buf.Bytes()
	}
	eth := func(typ layers.EthernetType) *layers.Ethernet {
		return &layers.Ethernet{SrcMAC: net.HardwareAddr{0x00, 0x00, 0x5e, 0x00, 0x53, 0xff}, DstMAC: lbMAC, EthernetType: typ}
	}
	// pkt: a TCP SYN or a UDP datagram (a QUIC-looking long header, so an
	// allowed UDP port goes through QUIC-LB to the backend) to vip:port.
	pkt := func(t *testing.T, udp bool, vip netip.Addr, port uint16) []byte {
		var ip interface {
			gopacket.SerializableLayer
			gopacket.NetworkLayer
		}
		et := layers.EthernetTypeIPv4
		proto := layers.IPProtocolTCP
		if udp {
			proto = layers.IPProtocolUDP
		}
		if vip.Is4() {
			ip = &layers.IPv4{SrcIP: net.IP{203, 0, 113, 5}, DstIP: vip.AsSlice(), Version: 4, TTL: 64, Protocol: proto}
		} else {
			et = layers.EthernetTypeIPv6
			ip = &layers.IPv6{SrcIP: netip.MustParseAddr("2001:db8:1::5").AsSlice(), DstIP: vip.AsSlice(), Version: 6, HopLimit: 64, NextHeader: proto}
		}
		if udp {
			u := &layers.UDP{SrcPort: 40000, DstPort: layers.UDPPort(port)}
			u.SetNetworkLayerForChecksum(ip)
			// QUIC v1 Initial, 8-byte DCID: routed by the hash (handle_initial).
			quic := append([]byte{0xc0, 0, 0, 0, 1, 8}, make([]byte, 40)...)
			return ser(t, eth(et), ip, u, gopacket.Payload(quic))
		}
		tc := &layers.TCP{SrcPort: 40000, DstPort: layers.TCPPort(port), SYN: true, Seq: 1}
		tc.SetNetworkLayerForChecksum(ip)
		return ser(t, eth(et), ip, tc)
	}
	// run returns the verdict and, for XDP_TX, the outer destination.
	run := func(t *testing.T, p []byte) (uint32, netip.Addr) {
		t.Helper()
		ret, out, err := lb.bindings.LBMain.Test(p)
		if err != nil {
			t.Fatalf("Test: %v", err)
		}
		if ret != XDP_TX {
			return ret, netip.Addr{}
		}
		outer, _ := gopacket.NewPacket(out, layers.LayerTypeEthernet, gopacket.Default).Layer(layers.LayerTypeIPv4).(*layers.IPv4)
		if outer == nil || !encapsulated(p, out) {
			t.Fatal("XDP_TX output is not the packet encapsulated")
		}
		d, _ := netip.AddrFromSlice(outer.DstIP)
		return ret, d
	}
	expectTX := func(t *testing.T, name string, p []byte, want DestinationEntry) {
		t.Helper()
		ret, dst := run(t, p)
		if ret != XDP_TX || dst != want.IPAddr {
			t.Fatalf("%s: %s to %v, want XDP_TX to %v", name, XdpRetValToString(ret), dst, want.IPAddr)
		}
	}
	expectDrop := func(t *testing.T, name string, p []byte) {
		t.Helper()
		if ret, _ := run(t, p); ret != XDP_DROP {
			t.Fatalf("%s: %s, want XDP_DROP", name, XdpRetValToString(ret))
		}
	}
	drops := func(t *testing.T) (uint64, uint64) {
		t.Helper()
		tcp, udp, err := lb.PortFilterDrops()
		if err != nil {
			t.Fatal(err)
		}
		return tcp, udp
	}

	// Off (never pushed): every port forwarded, as before.
	expectTX(t, "off: tcp 9999", pkt(t, false, pfVIP4, 9999), backend)
	expectTX(t, "off: udp 9999", pkt(t, true, pfVIP4, 9999), backend)

	// On for the IPv4 VIP: 443/tcp+udp allowed.
	if err := lb.UpdatePortFilter(&PortFilter{VIPs: []PortFilterVIP{{VIP: pfVIP4, Allow: []PortFilterPort{tcp443, udp443}}}}); err != nil {
		t.Fatal(err)
	}
	expectTX(t, "allowed tcp 443", pkt(t, false, pfVIP4, 443), backend)
	expectTX(t, "allowed udp 443 (QUIC-LB)", pkt(t, true, pfVIP4, 443), backend)
	expectTX(t, "routed tcp 8443 (not listed)", pkt(t, false, pfVIP4, 8443), gpu)
	expectDrop(t, "tcp 9999", pkt(t, false, pfVIP4, 9999))
	expectDrop(t, "udp 9999", pkt(t, true, pfVIP4, 9999))
	expectDrop(t, "udp 8443 (the route is tcp)", pkt(t, true, pfVIP4, 8443))
	if tcp, udp := drops(t); tcp != 1 || udp != 2 {
		t.Fatalf("drops tcp=%d udp=%d, want 1 / 2", tcp, udp)
	}
	// A non-first IPv4 fragment has no ports to check: dropped while filtered.
	frag := &layers.IPv4{SrcIP: net.IP{203, 0, 113, 5}, DstIP: pfVIP4.AsSlice(), Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP, FragOffset: 100}
	expectDrop(t, "non-first fragment", ser(t, eth(layers.EthernetTypeIPv4), frag, gopacket.Payload(make([]byte, 40))))
	// The IPv6 VIP is not named: unfiltered.
	expectTX(t, "v6 unfiltered tcp 9999", pkt(t, false, pfVIP6, 9999), backend)

	// On for the IPv6 VIP too, with nothing allowed there: only the route passes.
	if err := lb.UpdatePortFilter(&PortFilter{VIPs: []PortFilterVIP{{VIP: pfVIP4, Allow: []PortFilterPort{tcp443, udp443}}, {VIP: pfVIP6}}}); err != nil {
		t.Fatal(err)
	}
	expectDrop(t, "v6 tcp 443", pkt(t, false, pfVIP6, 443))
	expectTX(t, "v6 routed tcp 8443", pkt(t, false, pfVIP6, 8443), gpu)
	expectTX(t, "v4 still allowed tcp 443", pkt(t, false, pfVIP4, 443), backend)

	// Removing 443/tcp from the IPv4 VIP closes it; the route going away closes
	// its port too.
	if err := lb.UpdatePortFilter(&PortFilter{VIPs: []PortFilterVIP{{VIP: pfVIP4, Allow: []PortFilterPort{udp443}}}}); err != nil {
		t.Fatal(err)
	}
	expectDrop(t, "tcp 443 after removal", pkt(t, false, pfVIP4, 443))
	if err := lb.UpdatePortRoutes(nil, nil); err != nil {
		t.Fatal(err)
	}
	expectDrop(t, "tcp 8443 after the route is removed", pkt(t, false, pfVIP4, 8443))

	// Off again (an empty filter): every port forwarded, no ALLOW entry left.
	if err := lb.UpdatePortFilter(&PortFilter{}); err != nil {
		t.Fatal(err)
	}
	expectTX(t, "off again: tcp 9999", pkt(t, false, pfVIP4, 9999), backend)
	expectTX(t, "off again: v6 tcp 443", pkt(t, false, pfVIP6, 443), backend)
	if n := mapLen(t, lb); n != 0 {
		t.Fatalf("port_route_map has %d entries with no route and no filter", n)
	}

	// A VIP change under the filter: the ALLOW entries follow the new VIP.
	if err := lb.UpdatePortFilter(&PortFilter{VIPs: []PortFilterVIP{{VIP: pfVIP4, Allow: []PortFilterPort{tcp443}}, {VIP: netip.MustParseAddr("192.0.2.20"), Allow: []PortFilterPort{tcp443}}}}); err != nil {
		t.Fatal(err)
	}
	vip4b := netip.MustParseAddr("192.0.2.20")
	if err := lb.UpdateVIP(vip4b, false); err != nil {
		t.Fatal(err)
	}
	expectTX(t, "new VIP tcp 443", pkt(t, false, vip4b, 443), backend)
	expectDrop(t, "new VIP tcp 9999", pkt(t, false, vip4b, 9999))
	if n := mapLen(t, lb); n != 1 {
		t.Fatalf("port_route_map has %d entries after the VIP change, want 1", n)
	}
}

// TestStandInPortFilterDropMap: the current lb.o has port_filter_drop_map; a
// spec without it gets the stand-in (what an lb.o that predates the filter
// loads with).
func TestStandInPortFilterDropMap(t *testing.T) {
	spec, err := ebpf.LoadCollectionSpec("../c/lb.o")
	if err != nil {
		t.Skipf("no usable ../c/lb.o (run `make -C l4lb/c`): %v", err)
	}
	if standInPortFilterDropMap(spec) {
		t.Fatal("the current lb.o has no port_filter_drop_map")
	}
	delete(spec.Maps, portFilterDropMapName)
	if !standInPortFilterDropMap(spec) {
		t.Fatal("no stand-in for an object without the map")
	}
	if m := spec.Maps[portFilterDropMapName]; m == nil || m.MaxEntries != 2 || m.ValueSize != 8 || len(m.Name) > 15 {
		t.Fatalf("stand-in = %+v", m)
	}
}

// TestL4LBPortFilterOldObject loads an lb.o built before the port filter
// (KSCALE_OLD_LB_O: its path) with this driver: it loads, the filter is
// reported as not enforced (ErrPortFilterUnsupported) and every port is still
// forwarded. Gated like TestL4LB, and skipped without the old object.
func TestL4LBPortFilterOldObject(t *testing.T) {
	old := os.Getenv("KSCALE_OLD_LB_O")
	if os.Getenv("KSCALE_BPF_TEST") != "1" || old == "" {
		t.Skip("set KSCALE_BPF_TEST=1 and KSCALE_OLD_LB_O=<an lb.o built before the port filter>")
	}
	lbMAC := net.HardwareAddr{0x00, 0x00, 0x5e, 0x00, 0x53, 0xfe}
	backend := DestinationEntry{IPAddr: netip.MustParseAddr("192.168.0.10"), HardwareAddr: net.HardwareAddr{0x00, 0x00, 0x5e, 0x00, 0x53, 0x10}}
	cfg := &DynamicConfig{
		VIP: pfVIP4, VIPv6: pfVIP6, MTU: 1500, SharedKey: []byte("0123456789abcdef"),
		Dests:      []DestinationEntry{{IPAddr: netip.MustParseAddr("192.168.0.254"), HardwareAddr: lbMAC}, backend},
		PortFilter: &PortFilter{VIPs: []PortFilterVIP{{VIP: pfVIP4, Allow: []PortFilterPort{tcp443}}}},
	}
	lb, err := New(slog.Default(), &FixedConfig{BinPath: old, CryptoBin: "../c/init_crypto.o", EBPFPinDir: "/sys/fs/bpf/"}, cfg)
	if err != nil {
		t.Fatalf("New with the old object: %v", err)
	}
	defer lb.Close()
	if lb.PortFilterSupported() {
		t.Fatal("the old object is reported as filtering")
	}
	if err := lb.UpdatePortFilter(cfg.PortFilter); !errors.Is(err, ErrPortFilterUnsupported) {
		t.Fatalf("UpdatePortFilter = %v, want ErrPortFilterUnsupported", err)
	}
	ip := &layers.IPv4{SrcIP: net.IP{203, 0, 113, 5}, DstIP: pfVIP4.AsSlice(), Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP}
	tc := &layers.TCP{SrcPort: 40000, DstPort: 9999, SYN: true, Seq: 1}
	tc.SetNetworkLayerForChecksum(ip)
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true},
		&layers.Ethernet{SrcMAC: net.HardwareAddr{0, 0, 0x5e, 0, 0x53, 0xff}, DstMAC: lbMAC, EthernetType: layers.EthernetTypeIPv4}, ip, tc); err != nil {
		t.Fatal(err)
	}
	ret, _, err := lb.bindings.LBMain.Test(buf.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if ret != XDP_TX {
		t.Fatalf("undeclared port with the old object: %s, want XDP_TX (forwarded as before)", XdpRetValToString(ret))
	}
	if tcp, udp, err := lb.PortFilterDrops(); err != nil || tcp+udp != 0 {
		t.Fatalf("drops %d/%d %v", tcp, udp, err)
	}
}
