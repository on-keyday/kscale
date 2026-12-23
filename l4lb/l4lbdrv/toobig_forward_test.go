package l4lbdrv

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
	"syscall"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// tooBig is an ICMPv6 Packet Too Big to the VIP. The zero value of the fields below
// the first two is a valid one, about the reply to client from the VIP's port.
type tooBig struct {
	client netip.AddrPort
	port   uint16

	from    netip.Addr // the router (default 2001:db8:9::1)
	typ     uint8      // default 2, Packet Too Big
	code    uint8
	mtu     uint32     // default 1300
	src     netip.Addr // the quoted source (default the VIP)
	next    layers.IPProtocol
	version uint8 // the quoted IP version (default 6)
	quoted  int   // bytes quoted behind the IPv6 header (default 8)
	pad     int   // bytes behind the IPv6 packet (Ethernet padding)
}

var testRouter6 = netip.MustParseAddr("2001:db8:9::1")

// icmp6 is a frame with an ICMPv6 message to the VIP.
func (f *flowLB) icmp6(from netip.Addr, hopLimit, typ, code uint8, body []byte) []byte {
	f.t.Helper()
	ip := &layers.IPv6{SrcIP: from.AsSlice(), DstIP: f.cfg.VIPv6.AsSlice(), Version: 6, HopLimit: hopLimit, NextHeader: layers.IPProtocolICMPv6}
	icmp := &layers.ICMPv6{TypeCode: layers.CreateICMPv6TypeCode(typ, code)}
	_ = icmp.SetNetworkLayerForChecksum(ip)
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true},
		&layers.Ethernet{SrcMAC: net.HardwareAddr{0, 0, 0x5e, 0, 0x53, 0xff}, DstMAC: f.cfg.Dests[0].HardwareAddr, EthernetType: layers.EthernetTypeIPv6},
		ip, icmp, gopacket.Payload(body)); err != nil {
		f.t.Fatal(err)
	}
	return bytes.Clone(buf.Bytes())
}

func (f *flowLB) tooBig(p tooBig) []byte {
	f.t.Helper()
	if !p.from.IsValid() {
		p.from = testRouter6
	}
	if !p.src.IsValid() {
		p.src = f.cfg.VIPv6
	}
	if p.typ == 0 {
		p.typ = layers.ICMPv6TypePacketTooBig
	}
	if p.mtu == 0 {
		p.mtu = 1300
	}
	if p.next == 0 {
		p.next = layers.IPProtocolTCP
	}
	if p.version == 0 {
		p.version = 6
	}
	if p.quoted == 0 {
		p.quoted = 8
	}
	data := make([]byte, 1460)
	binary.BigEndian.PutUint16(data[0:], p.port)
	binary.BigEndian.PutUint16(data[2:], p.client.Port())
	q := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(q, gopacket.SerializeOptions{FixLengths: true},
		&layers.IPv6{SrcIP: p.src.AsSlice(), DstIP: p.client.Addr().AsSlice(), Version: p.version, HopLimit: 60, NextHeader: p.next},
		gopacket.Payload(data)); err != nil {
		f.t.Fatal(err)
	}
	body := binary.BigEndian.AppendUint32(nil, p.mtu)
	body = append(body, q.Bytes()[:40+p.quoted]...)
	return append(f.icmp6(p.from, 64, p.typ, p.code, body), make([]byte, p.pad)...)
}

// tooBigTo is errorTo for a Packet Too Big.
func (f *flowLB) tooBigTo(p tooBig) netip.Addr {
	f.t.Helper()
	return f.passedOn("Packet Too Big", f.tooBig(p), p.pad)
}

// TestL4LBTooBigChecks is TestL4LBFragNeededChecks for the ICMPv6 Packet Too Big.
func TestL4LBTooBigChecks(t *testing.T) {
	f := newFlowLB(t)
	f.pool(1)
	allow := []PortFilterPort{{Proto: syscall.IPPROTO_TCP, Port: 443}, {Proto: syscall.IPPROTO_TCP, Port: 444}}
	if err := f.lb.UpdatePortFilter(&PortFilter{VIPs: []PortFilterVIP{{VIP: f.cfg.VIPv6, Allow: allow}}}); err != nil {
		t.Fatal(err)
	}
	denied := netip.MustParsePrefix("2001:db8:1::/64")
	if err := f.lb.UpdatePortRoutes(flowRoutes(1), []SourcePolicy{tcpPolicy(444, nil, []netip.Prefix{denied})}); err != nil {
		t.Fatal(err)
	}
	blocked := netip.MustParseAddr("2001:db8:9::bad")
	if err := f.lb.UpdateSourceBlocks([]SourceBlock{{Prefix: netip.PrefixFrom(blocked, 128), Expires: time.Now().Add(time.Hour)}}); err != nil {
		t.Fatal(err)
	}

	const longest = 1500 - 20 - 40 - 8 - 40
	fwd, drop, otherICMP, block := fnCounts{forwarded: 1}, fnCounts{dropped: 1, icmpDropped: 1}, fnCounts{icmpDropped: 1}, fnCounts{srcBlocked: 1}
	for _, c := range []struct {
		name string
		p    tooBig
		want fnCounts
	}{
		{"routed port", tooBig{}, fwd},
		{"allowed port", tooBig{port: 443}, fwd},
		{"least MTU", tooBig{mtu: 1280}, fwd},
		{"a code, which receivers ignore", tooBig{code: 1}, fwd},
		{"Ethernet padding", tooBig{pad: 4}, fwd},
		{"longest quote that fits", tooBig{quoted: longest}, fwd},

		{"too long to encapsulate", tooBig{quoted: longest + 1}, drop},
		{"MTU below 1280", tooBig{mtu: 1279}, drop},
		{"port neither routed nor allowed", tooBig{port: 80}, drop},
		{"client the port's source policy denies", tooBig{port: 444}, drop},
		{"quoted source is not the VIP", tooBig{src: netip.MustParseAddr("2001:db8::11")}, drop},
		{"quoted UDP", tooBig{next: layers.IPProtocolUDP}, drop},
		{"quoted extension header", tooBig{next: layers.IPProtocolIPv6Fragment}, drop},
		{"quote is not IPv6", tooBig{version: 4}, drop},
		{"quote cut in the TCP header", tooBig{quoted: 7}, drop},
		{"quote cut, frame padded", tooBig{quoted: 7, pad: 10}, drop},

		{"port unreachable", tooBig{typ: layers.ICMPv6TypeDestinationUnreachable, code: 4}, otherICMP},
		{"time exceeded", tooBig{typ: layers.ICMPv6TypeTimeExceeded}, otherICMP},
		{"blocked router", tooBig{from: blocked}, block},
	} {
		t.Run(c.name, func(t *testing.T) {
			f.t = t
			c.p.client = netip.MustParseAddrPort("[2001:db8:1::7]:40000")
			if c.p.port == 0 {
				c.p.port = 8443
			}
			before := f.fnCounts()
			if c.want == fwd {
				want := flowNode(1).IPAddr
				if c.p.port == 443 {
					want = f.cfg.Dests[1].IPAddr
				}
				if got := f.tooBigTo(c.p); got != want {
					t.Fatalf("sent to %v, want %v", got, want)
				}
			} else if ret, _, err := f.lb.bindings.LBMain.Test(f.tooBig(c.p)); err != nil || ret != XDP_DROP {
				t.Fatalf("verdict %s (%v), want XDP_DROP", XdpRetValToString(ret), err)
			}
			got := f.fnCounts()
			got.forwarded -= before.forwarded
			got.dropped -= before.dropped
			got.icmpDropped -= before.icmpDropped
			got.srcBlocked -= before.srcBlocked
			if got != c.want {
				t.Fatalf("counted %+v, want %+v", got, c.want)
			}
		})
	}
}

// TestL4LBICMPv6: the rest of the ICMPv6 that the program sees: an echo request to
// the VIP is answered or dropped as the IPv6 VIP's own icmp_echo says, neighbor
// discovery goes to the kernel, and so does everything that is not to the VIP.
func TestL4LBICMPv6(t *testing.T) {
	f := newFlowLB(t)
	client := netip.MustParseAddr("2001:db8:1::7")
	body := append([]byte{0x12, 0x34, 0, 1}, "ping-payload!"...) // odd length
	echo := f.icmp6(client, 60, layers.ICMPv6TypeEchoRequest, 0, body)
	run := func(in []byte) (uint32, []byte) {
		t.Helper()
		ret, out, err := f.lb.bindings.LBMain.Test(in)
		if err != nil {
			t.Fatal(err)
		}
		return ret, out
	}
	set := func(vip netip.Addr, icmpEcho bool) {
		t.Helper()
		if err := f.lb.UpdateVIP(vip, icmpEcho); err != nil {
			t.Fatal(err)
		}
	}
	replies := func() uint64 {
		t.Helper()
		c, err := f.lb.GetCounters()
		if err != nil {
			t.Fatal(err)
		}
		return c.IcmpEchoReplyTotal
	}

	set(f.cfg.VIP, true) // the IPv4 VIP's flag is not the IPv6 VIP's
	if ret, _ := run(echo); ret != XDP_DROP {
		t.Fatalf("echo off: verdict %s, want XDP_DROP", XdpRetValToString(ret))
	}
	if n := f.fnCounts(); n != (fnCounts{icmpDropped: 1}) || replies() != 0 {
		t.Fatalf("echo off: counted %+v, %d replies", n, replies())
	}

	set(f.cfg.VIPv6, true)
	set(f.cfg.VIP, false)
	ret, out := run(echo)
	if ret != XDP_TX || len(out) != len(echo) || replies() != 1 {
		t.Fatalf("echo on: verdict %s, %d bytes, %d replies", XdpRetValToString(ret), len(out), replies())
	}
	// The reply as gopacket makes it, checksum included.
	ip := &layers.IPv6{SrcIP: f.cfg.VIPv6.AsSlice(), DstIP: client.AsSlice(), Version: 6, HopLimit: 64, NextHeader: layers.IPProtocolICMPv6}
	icmp := &layers.ICMPv6{TypeCode: layers.CreateICMPv6TypeCode(layers.ICMPv6TypeEchoReply, 0)}
	_ = icmp.SetNetworkLayerForChecksum(ip)
	want := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(want, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true},
		&layers.Ethernet{SrcMAC: f.cfg.Dests[0].HardwareAddr, DstMAC: net.HardwareAddr{0, 0, 0x5e, 0, 0x53, 0xff}, EthernetType: layers.EthernetTypeIPv6},
		ip, icmp, gopacket.Payload(body)); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out, want.Bytes()) {
		t.Fatalf("echo reply\n%x, want\n%x", out, want.Bytes())
	}

	// Neighbor discovery is on-link only: with a hop limit other than 255 it came
	// through a router, and is dropped like the rest.
	ns := append(make([]byte, 4), f.cfg.VIPv6.AsSlice()...)
	for _, c := range []struct {
		name      string
		typ, hops uint8
		want      uint32
	}{
		{"neighbor solicitation", layers.ICMPv6TypeNeighborSolicitation, 255, XDP_PASS},
		{"neighbor advertisement", layers.ICMPv6TypeNeighborAdvertisement, 255, XDP_PASS},
		{"routed neighbor solicitation", layers.ICMPv6TypeNeighborSolicitation, 254, XDP_DROP},
		{"redirect", layers.ICMPv6TypeRedirect, 255, XDP_DROP},
	} {
		if ret, _ := run(f.icmp6(testRouter6, c.hops, c.typ, 0, ns)); ret != c.want {
			t.Fatalf("%s: verdict %s, want %s", c.name, XdpRetValToString(ret), XdpRetValToString(c.want))
		}
	}

	// A next header that is neither TCP, UDP nor ICMPv6 goes to the kernel, but not
	// from a blocked source.
	if err := f.lb.UpdateSourceBlocks([]SourceBlock{{Prefix: netip.PrefixFrom(testRouter6, 128), Expires: time.Now().Add(time.Hour)}}); err != nil {
		t.Fatal(err)
	}
	for _, next := range []layers.IPProtocol{layers.IPProtocolIPv6Fragment, layers.IPProtocolGRE} {
		for from, want := range map[netip.Addr]uint32{client: XDP_PASS, testRouter6: XDP_DROP} {
			p := f.icmp6(from, 64, layers.ICMPv6TypePacketTooBig, 0, body)
			p[14+6] = byte(next)
			before := f.fnCounts().srcBlocked
			ret, _ := run(p)
			if blocked := f.fnCounts().srcBlocked - before; ret != want || (blocked == 1) != (want == XDP_DROP) {
				t.Fatalf("next header %d from %v: verdict %s, %d blocked; want %s", next, from, XdpRetValToString(ret), blocked, XdpRetValToString(want))
			}
		}
	}

	// Not to the VIP: the node's own, all of it.
	for _, p := range [][]byte{echo, f.tooBig(tooBig{client: netip.AddrPortFrom(client, 40000), port: 8443})} {
		p = bytes.Clone(p)
		p[14+39]++ // the last byte of the destination
		if ret, _ := run(p); ret != XDP_PASS {
			t.Fatalf("type %d not to the VIP: verdict %s, want XDP_PASS", p[54], XdpRetValToString(ret))
		}
	}
}
