package l4lbdrv

import (
	"bytes"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// ip6 is a frame to dst with next as the IPv6 header's next header and body behind it.
func (f *flowLB) ip6(from, dst netip.Addr, next layers.IPProtocol, body []byte) []byte {
	f.t.Helper()
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true},
		&layers.Ethernet{SrcMAC: net.HardwareAddr{0, 0, 0x5e, 0, 0x53, 0xff}, DstMAC: f.cfg.Dests[0].HardwareAddr, EthernetType: layers.EthernetTypeIPv6},
		&layers.IPv6{SrcIP: from.AsSlice(), DstIP: dst.AsSlice(), Version: 6, HopLimit: 64, NextHeader: next},
		gopacket.Payload(body)); err != nil {
		f.t.Fatal(err)
	}
	return bytes.Clone(buf.Bytes())
}

// TestL4LBIPv6NextHeader: a packet to the IPv6 VIP whose next header is not TCP, UDP or
// ICMPv6 is dropped, also when TCP or UDP to an open port is behind an extension header.
// The same packet to another address goes to the kernel.
func TestL4LBIPv6NextHeader(t *testing.T) {
	f := newFlowLB(t)
	f.pool(1)
	client, blocked := netip.MustParseAddr("2001:db8:1::7"), netip.MustParseAddr("2001:db8:9::bad")
	other := netip.MustParseAddr("2001:db8::11")
	if err := f.lb.UpdateSourceBlocks([]SourceBlock{{Prefix: netip.PrefixFrom(blocked, 128), Expires: time.Now().Add(time.Hour)}}); err != nil {
		t.Fatal(err)
	}

	// From port 40000 to the routed ports: a SYN to 8443 and a datagram to 9443.
	tcp := []byte{0x9c, 0x40, 0x20, 0xfb, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x02, 0xff, 0xff, 0, 0, 0, 0}
	udp := []byte{0x9c, 0x40, 0x24, 0xe3, 0, 12, 0, 0, 1, 2, 3, 4}
	// An extension header of 8 bytes: the next header, its length 0, then rest.
	ext := func(next layers.IPProtocol, rest [6]byte, body []byte) []byte {
		return append(append([]byte{byte(next), 0}, rest[:]...), body...)
	}
	pad := [6]byte{1, 4} // PadN over the whole header
	frag := func(offAndMore byte) [6]byte { return [6]byte{0, offAndMore, 0, 0, 0, 1} }
	tooBig := f.tooBig(tooBig{client: netip.AddrPortFrom(client, 40000), port: 8443})[14+40:]

	cases := []struct {
		name string
		next layers.IPProtocol
		body []byte
	}{
		{"first fragment, TCP", layers.IPProtocolIPv6Fragment, ext(layers.IPProtocolTCP, frag(1), tcp)},
		{"first fragment, UDP", layers.IPProtocolIPv6Fragment, ext(layers.IPProtocolUDP, frag(1), udp)},
		{"later fragment, UDP", layers.IPProtocolIPv6Fragment, ext(layers.IPProtocolUDP, frag(8), udp)},
		{"atomic fragment, TCP", layers.IPProtocolIPv6Fragment, ext(layers.IPProtocolTCP, frag(0), tcp)},
		{"fragment, Packet Too Big", layers.IPProtocolIPv6Fragment, ext(layers.IPProtocolICMPv6, frag(1), tooBig)},
		{"hop-by-hop options, TCP", layers.IPProtocolIPv6HopByHop, ext(layers.IPProtocolTCP, pad, tcp)},
		{"destination options, TCP", layers.IPProtocolIPv6Destination, ext(layers.IPProtocolTCP, pad, tcp)},
		{"routing header, TCP", layers.IPProtocolIPv6Routing, ext(layers.IPProtocolTCP, [6]byte{}, tcp)},
		{"no next header", layers.IPProtocolNoNextHeader, nil},
		{"GRE", layers.IPProtocolGRE, make([]byte, 24)},
		{"ESP", layers.IPProtocolESP, make([]byte, 24)},
		{"IPv6 in IPv6", layers.IPProtocolIPv6, f.ip6(client, f.cfg.VIPv6, layers.IPProtocolTCP, tcp)[14:]},
	}
	counters := func() *StatCounters {
		t.Helper()
		c, err := f.lb.GetCounters()
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	verdict := func(in []byte) uint32 {
		t.Helper()
		ret, _, err := f.lb.bindings.LBMain.Test(in)
		if err != nil {
			t.Fatal(err)
		}
		return ret
	}

	// The drop does not depend on the port filter, which is off at first. The routes
	// open their ports.
	for _, filter := range []*PortFilter{nil, {VIPs: []PortFilterVIP{{VIP: f.cfg.VIPv6}}}} {
		if err := f.lb.UpdatePortFilter(filter); err != nil {
			t.Fatal(err)
		}
		// The fixture: without an extension header both are forwarded.
		for next, body := range map[layers.IPProtocol][]byte{layers.IPProtocolTCP: tcp, layers.IPProtocolUDP: udp} {
			if ret := verdict(f.ip6(client, f.cfg.VIPv6, next, body)); ret != XDP_TX {
				t.Fatalf("plain %v (filter %v): verdict %s, want XDP_TX", next, filter != nil, XdpRetValToString(ret))
			}
		}
		for _, c := range cases {
			for _, to := range []struct {
				name                  string
				from, dst             netip.Addr
				want                  uint32
				proto, blocked, noVIP uint64 // counted
			}{
				{"to the VIP", client, f.cfg.VIPv6, XDP_DROP, 1, 0, 0},
				{"to the VIP from a blocked source", blocked, f.cfg.VIPv6, XDP_DROP, 0, 1, 0},
				{"to another address", client, other, XDP_PASS, 0, 0, 1},
			} {
				before := counters()
				ret := verdict(f.ip6(to.from, to.dst, c.next, c.body))
				after := counters()
				if ret != to.want {
					t.Errorf("%s %s (filter %v): verdict %s, want %s", c.name, to.name, filter != nil, XdpRetValToString(ret), XdpRetValToString(to.want))
				}
				proto, block, noVIP := after.NonSupportedProtoPacketTotal-before.NonSupportedProtoPacketTotal,
					after.SrcBlockDropTotal-before.SrcBlockDropTotal, after.NoVipMatchTotal-before.NoVipMatchTotal
				if proto != to.proto || block != to.blocked || noVIP != to.noVIP {
					t.Errorf("%s %s (filter %v): counted %d unsupported, %d blocked, %d not to the VIP", c.name, to.name, filter != nil, proto, block, noVIP)
				}
			}
		}
	}
}
