package l4lbdrv

import (
	"bytes"
	"log/slog"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// frame is a TCP segment (tcp) or an ICMP echo request from src to dst.
func (f *flowLB) frame(src, dst netip.Addr, tcp bool) []byte {
	f.t.Helper()
	eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{0, 0, 0x5e, 0, 0x53, 0xff}, DstMAC: f.cfg.Dests[0].HardwareAddr, EthernetType: layers.EthernetTypeIPv4}
	seg := &layers.TCP{SrcPort: 40000, DstPort: 8443, ACK: true, Window: 1000}
	var ls []gopacket.SerializableLayer
	if dst.Is4() {
		ip := &layers.IPv4{SrcIP: src.AsSlice(), DstIP: dst.AsSlice(), Version: 4, TTL: 60, Protocol: layers.IPProtocolICMPv4}
		if ls = []gopacket.SerializableLayer{eth, ip, &layers.ICMPv4{TypeCode: layers.CreateICMPv4TypeCode(layers.ICMPv4TypeEchoRequest, 0), Id: 1, Seq: 1}}; tcp {
			ip.Protocol = layers.IPProtocolTCP
			_ = seg.SetNetworkLayerForChecksum(ip)
			ls[2] = seg
		}
	} else {
		eth.EthernetType = layers.EthernetTypeIPv6
		ip := &layers.IPv6{SrcIP: src.AsSlice(), DstIP: dst.AsSlice(), Version: 6, HopLimit: 60, NextHeader: layers.IPProtocolICMPv6}
		icmp := &layers.ICMPv6{TypeCode: layers.CreateICMPv6TypeCode(layers.ICMPv6TypeEchoRequest, 0)}
		_ = icmp.SetNetworkLayerForChecksum(ip)
		if ls = []gopacket.SerializableLayer{eth, ip, icmp}; tcp {
			ip.NextHeader = layers.IPProtocolTCP
			_ = seg.SetNetworkLayerForChecksum(ip)
			ls[2] = seg
		}
	}
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true},
		append(ls, gopacket.Payload("0123456789abcdef"))...); err != nil {
		f.t.Fatal(err)
	}
	return bytes.Clone(buf.Bytes())
}

// verdict fails the test unless the program answers in with want.
func (f *flowLB) verdict(what string, in []byte, want uint32) {
	f.t.Helper()
	ret, _, err := f.lb.bindings.LBMain.Test(in)
	if err != nil {
		f.t.Fatal(err)
	}
	if ret != want {
		f.t.Fatalf("%s: verdict %s, want %s", what, XdpRetValToString(ret), XdpRetValToString(want))
	}
}

var (
	anyHost4, anyHost6 = netip.MustParseAddr("203.0.113.7"), netip.MustParseAddr("2001:db8:1::7")
	unset4, unset6     = netip.IPv4Unspecified(), netip.IPv6Unspecified()
)

// TestL4LBRemoveVIP: the packets of a removed VIP go to the kernel, the other family's
// VIP is served on, and none of the VIP's port entries stay. A family without a VIP
// matches nothing, not even the address that stands for none.
func TestL4LBRemoveVIP(t *testing.T) {
	f := newFlowLB(t)
	f.pool(1)
	v4, v6 := f.cfg.VIP, f.cfg.VIPv6
	entries := func(vip netip.Addr) (n int) {
		t.Helper()
		var key PortRouteKey
		var raw []byte
		it := f.lb.bindings.PortRouteMap.Iterate()
		for it.Next(&key, &raw) {
			if key.Vip == vip.As16() {
				n++
			}
		}
		if err := it.Err(); err != nil {
			t.Fatal(err)
		}
		return n
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	check := func(when string, vip, src, unset netip.Addr, served bool) {
		t.Helper()
		want := uint32(XDP_PASS)
		if served {
			want = XDP_TX
		}
		f.verdict(when+": TCP to "+vip.String(), f.frame(src, vip, true), want)
		f.verdict(when+": echo to "+vip.String(), f.frame(src, vip, false), want)
		f.verdict(when+": TCP to "+unset.String(), f.frame(src, unset, true), XDP_PASS)
		f.verdict(when+": echo to "+unset.String(), f.frame(src, unset, false), XDP_PASS)
		if n := entries(vip); (n > 0) != served {
			t.Fatalf("%s: %d port entries of %v", when, n, vip)
		}
	}
	must(f.lb.UpdateVIP(v4, true))
	must(f.lb.UpdateVIP(v6, true))
	check("both", v4, anyHost4, unset4, true)
	check("both", v6, anyHost6, unset6, true)

	must(f.lb.RemoveVIP(netip.MustParseAddr("2001:db8::77"))) // not the one it has
	check("another removed", v6, anyHost6, unset6, true)
	must(f.lb.RemoveVIP(v6))
	check("IPv6 removed", v6, anyHost6, unset6, false)
	check("IPv6 removed", v4, anyHost4, unset4, true)

	must(f.lb.UpdateVIP(v6, true))
	must(f.lb.RemoveVIP(v4))
	check("IPv4 removed", v4, anyHost4, unset4, false)
	check("IPv4 removed", v6, anyHost6, unset6, true)

	// Another object can take over from a balancer without any VIP; a balancer that
	// starts without one is refused, as an earlier process may have left one that serves.
	must(f.lb.RemoveVIP(v6))
	next, err := Replace(slog.New(slog.DiscardHandler), f.fix, f.cfg, f.lb)
	must(err)
	must(f.lb.Release())
	f.lb = next
	check("replaced without a VIP", v4, anyHost4, unset4, false)
	if lb, err := New(slog.New(slog.DiscardHandler), f.fix, f.cfg); err == nil {
		_ = lb.Close()
		t.Fatal("started without a VIP")
	}
}

// TestL4LBStartAfterTheLastVIPWasDeleted: the program of an earlier process serves a VIP
// that was deleted while no process was there. The next one has no VIP: it takes over if
// it knows of the deletion, and leaves the program alone if it was merely told of none.
func TestL4LBStartAfterTheLastVIPWasDeleted(t *testing.T) {
	lt := newLinkTest(t)
	earlier := lt.balancer()
	first := lt.attached()
	earlier.Release()

	none := *lt.cfg
	none.VIP = netip.Addr{}
	if lb, err := New(slog.New(slog.DiscardHandler), lt.fix, &none); err == nil {
		_ = lb.Close()
		t.Fatal("started without a VIP")
	}
	if got := lt.attached(); got != first {
		t.Fatalf("a refused start changed the program: %d -> %d", first, got)
	}
	none.VIPDeleted = true
	lb, err := New(slog.New(slog.DiscardHandler), lt.fix, &none)
	if err != nil {
		t.Fatal(err)
	}
	defer lb.Close()
	if got := lt.attached(); got == first || got == 0 {
		t.Fatalf("program %d is attached, want another than %d, which serves the deleted VIP", got, first)
	}
}

// TestL4LBEchoSource: no echo reply goes to an address that is no single host's.
func TestL4LBEchoSource(t *testing.T) {
	f := newFlowLB(t)
	for _, vip := range []netip.Addr{f.cfg.VIP, f.cfg.VIPv6} {
		if err := f.lb.UpdateVIP(vip, true); err != nil {
			t.Fatal(err)
		}
	}
	for src, want := range map[string]uint32{
		"203.0.113.7": XDP_TX, "0.0.0.0": XDP_DROP, "224.0.0.1": XDP_DROP, "239.1.2.3": XDP_DROP, "255.255.255.255": XDP_DROP,
		"2001:db8:1::7": XDP_TX, "fe80::1": XDP_TX, "::": XDP_DROP, "ff02::1": XDP_DROP,
	} {
		a, vip := netip.MustParseAddr(src), f.cfg.VIP
		if a.Is6() {
			vip = f.cfg.VIPv6
		}
		f.verdict("echo from "+src, f.frame(a, vip, false), want)
	}
}

// TestL4LBNeighborDiscovery: a neighbor solicitation or advertisement about the VIP goes
// to the kernel also from a blocked source, like ARP, but only from this link; so does a
// solicitation to the VIP's solicited-node multicast address, with an IPv6 VIP or none.
func TestL4LBNeighborDiscovery(t *testing.T) {
	f := newFlowLB(t)
	if err := f.lb.UpdateSourceBlocks([]SourceBlock{{Prefix: netip.PrefixFrom(testRouter6, 128), Expires: time.Now().Add(time.Hour)}}); err != nil {
		t.Fatal(err)
	}
	body := append(make([]byte, 4), f.cfg.VIPv6.AsSlice()...)
	for _, c := range []struct {
		name      string
		typ, hops uint8
		want      uint32
	}{
		{"solicitation", layers.ICMPv6TypeNeighborSolicitation, 255, XDP_PASS},
		{"advertisement", layers.ICMPv6TypeNeighborAdvertisement, 255, XDP_PASS},
		{"routed solicitation", layers.ICMPv6TypeNeighborSolicitation, 254, XDP_DROP},
		{"echo request", layers.ICMPv6TypeEchoRequest, 255, XDP_DROP},
	} {
		before := f.fnCounts().srcBlocked
		f.verdict(c.name+" from a blocked router", f.icmp6(testRouter6, c.hops, c.typ, 0, body), c.want)
		if n := f.fnCounts().srcBlocked - before; (n == 1) != (c.want == XDP_DROP) {
			t.Fatalf("%s: %d counted as blocked", c.name, n)
		}
	}
	to, vip := netip.MustParseAddr("ff02::1:ff00:0").As16(), f.cfg.VIPv6.As16()
	copy(to[13:], vip[13:])
	in := f.icmp6(testRouter6, 255, layers.ICMPv6TypeNeighborSolicitation, 0, body)
	copy(in[14+24:], to[:])
	f.verdict("solicited-node multicast", in, XDP_PASS)
	if err := f.lb.RemoveVIP(f.cfg.VIPv6); err != nil {
		t.Fatal(err)
	}
	f.verdict("solicited-node multicast without an IPv6 VIP", in, XDP_PASS)
	f.verdict("unicast solicitation without an IPv6 VIP", bytes.Join([][]byte{in[:14+24], anyHost6.AsSlice(), in[14+40:]}, nil), XDP_PASS)
}
