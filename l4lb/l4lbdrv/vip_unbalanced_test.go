package l4lbdrv

import (
	"bytes"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// ip4 is a frame to dst with body behind the IPv4 header; edit (nil: none) changes the
// header.
func (f *flowLB) ip4(from, dst netip.Addr, proto layers.IPProtocol, edit func(*layers.IPv4), body []byte) []byte {
	f.t.Helper()
	ip := &layers.IPv4{SrcIP: from.AsSlice(), DstIP: dst.AsSlice(), Version: 4, TTL: 64, Protocol: proto}
	if edit != nil {
		edit(ip)
	}
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true},
		&layers.Ethernet{SrcMAC: net.HardwareAddr{0, 0, 0x5e, 0, 0x53, 0xff}, DstMAC: f.cfg.Dests[0].HardwareAddr, EthernetType: layers.EthernetTypeIPv4},
		ip, gopacket.Payload(body)); err != nil {
		f.t.Fatal(err)
	}
	return bytes.Clone(buf.Bytes())
}

// TestL4LBVIPUnbalanced: a packet to a VIP that the l4lb cannot balance is dropped, not
// passed to the kernel: IPv4 with another protocol or with options, TCP and UDP cut
// short, UDP that is not QUIC on a port without a route. From a blocked source it counts
// as blocked. The same packet to another address goes to the kernel.
func TestL4LBVIPUnbalanced(t *testing.T) {
	f := newFlowLB(t)
	f.pool(1) // routes tcp:8443 and udp:9443
	client4, blocked4, other4 := netip.MustParseAddr("203.0.113.7"), netip.MustParseAddr("198.18.9.9"), netip.MustParseAddr("192.0.2.11")
	client6, blocked6, other6 := netip.MustParseAddr("2001:db8:1::7"), netip.MustParseAddr("2001:db8:9::bad"), netip.MustParseAddr("2001:db8::11")
	hour := time.Now().Add(time.Hour)
	if err := f.lb.UpdateSourceBlocks([]SourceBlock{
		{Prefix: netip.PrefixFrom(blocked4, 32), Expires: hour}, {Prefix: netip.PrefixFrom(blocked6, 128), Expires: hour},
	}); err != nil {
		t.Fatal(err)
	}

	const tcp, udp = layers.IPProtocolTCP, layers.IPProtocolUDP
	// A SYN from port 40000 to the routed port 8443.
	syn := []byte{0x9c, 0x40, 0x20, 0xfb, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x02, 0xff, 0xff, 0, 0, 0, 0}
	// A datagram from port 40000 to port (9443 is the routed one).
	dgram := func(port uint16, payload ...byte) []byte {
		n := 8 + len(payload)
		return append([]byte{0x9c, 0x40, byte(port >> 8), byte(port), byte(n >> 8), byte(n), 0, 0}, payload...)
	}
	long := func(dcidLen byte, rest int) []byte {
		return append([]byte{0xc0, 0, 0, 0, 1, dcidLen}, make([]byte, rest)...)
	}
	nops := func(ip *layers.IPv4) {
		ip.Options = []layers.IPv4Option{{OptionType: 1}, {OptionType: 1}, {OptionType: 1}, {OptionType: 1}}
	}
	later := func(ip *layers.IPv4) { ip.FragOffset = 185 }
	echo := []byte{8, 0, 0xf7, 0xfd, 0, 1, 0, 1}

	// What is counted, besides a drop by the source block.
	type counts struct{ options, proto, short, quicPort, quicShort, quicNoID uint64 }
	read := func() (n counts, blocked, noVIP, filtered uint64) {
		t.Helper()
		c, err := f.lb.GetCounters()
		if err != nil {
			t.Fatal(err)
		}
		dropTCP, dropUDP, err := f.lb.PortFilterDrops()
		if err != nil {
			t.Fatal(err)
		}
		return counts{c.IpOptionPacketTotal, c.NonSupportedProtoPacketTotal, c.TooShortPacketTotal, c.QuiclbNoDestPortMatchTotal,
			c.QuiclbTooShortLongPacketTotal, c.QuiclbNoConnectionIdTotal}, c.SrcBlockDropTotal, c.NoVipMatchTotal, dropTCP + dropUDP
	}
	verdict := func(in []byte) uint32 {
		t.Helper()
		ret, _, err := f.lb.bindings.LBMain.Test(in)
		if err != nil {
			t.Fatal(err)
		}
		return ret
	}

	type packet struct {
		name  string
		v4    bool // IPv4 only
		proto layers.IPProtocol
		edit  func(*layers.IPv4)
		body  []byte
		// port: the port filter, when on, drops it before the reason in want.
		port bool
		want counts
	}
	cases := []packet{
		{name: "GRE", v4: true, proto: layers.IPProtocolGRE, body: make([]byte, 24), want: counts{proto: 1}},
		{name: "ESP", v4: true, proto: layers.IPProtocolESP, body: make([]byte, 24), want: counts{proto: 1}},
		{name: "SCTP", v4: true, proto: layers.IPProtocolSCTP, body: make([]byte, 24), want: counts{proto: 1}},
		{name: "IPv4 in IPv4", v4: true, proto: layers.IPProtocolIPv4, body: f.ip4(client4, f.cfg.VIP, tcp, nil, syn)[14:], want: counts{proto: 1}},
		{name: "later fragment, GRE", v4: true, proto: layers.IPProtocolGRE, edit: later, body: make([]byte, 24), want: counts{proto: 1}},
		{name: "options, TCP to an open port", v4: true, proto: tcp, edit: nops, body: syn, want: counts{options: 1}},
		{name: "options, UDP to an open port", v4: true, proto: udp, edit: nops, body: dgram(9443, 1, 2, 3, 4), want: counts{options: 1}},
		{name: "options, echo request", v4: true, proto: layers.IPProtocolICMPv4, edit: nops, body: echo, want: counts{options: 1}},
		{name: "options, GRE", v4: true, proto: layers.IPProtocolGRE, edit: nops, body: make([]byte, 24), want: counts{options: 1}},
		{name: "options, later fragment", v4: true, proto: udp, edit: func(ip *layers.IPv4) { nops(ip); later(ip) }, body: make([]byte, 24), want: counts{options: 1}},

		{name: "TCP, 19 bytes to an open port", proto: tcp, body: syn[:19], want: counts{short: 1}},
		{name: "TCP, nothing", proto: tcp, want: counts{short: 1}},
		{name: "UDP, 7 bytes to an open port", proto: udp, body: dgram(9443)[:7], want: counts{short: 1}},
		{name: "UDP, nothing", proto: udp, want: counts{short: 1}},

		{name: "UDP without a route, empty", proto: udp, body: dgram(9999), port: true, want: counts{short: 1}},
		{name: "UDP without a route, short header cut", proto: udp, body: dgram(9999, make([]byte, 17)...), port: true, want: counts{short: 1}},
		{name: "UDP without a route, long header cut", proto: udp, body: dgram(9999, long(8, 0)...), port: true, want: counts{quicShort: 1}},
		{name: "UDP without a route, connection ID cut", proto: udp, body: dgram(9999, long(17, 16)...), port: true, want: counts{quicShort: 1}},
		{name: "UDP without a route, no connection ID", proto: udp, body: dgram(9999, long(0, 16)...), port: true, want: counts{quicNoID: 1}},
	}
	families := []struct {
		name                        string
		vip, client, blocked, other netip.Addr
	}{
		{"IPv4", f.cfg.VIP, client4, blocked4, other4},
		{"IPv6", f.cfg.VIPv6, client6, blocked6, other6},
	}
	// Without the Ethernet padding gopacket adds, as from a veth: the program takes the
	// end of the frame for the end of the packet, so padding would complete a short one.
	frame := func(p packet, from, dst netip.Addr) []byte {
		t.Helper()
		if dst.Is4() {
			in := f.ip4(from, dst, p.proto, p.edit, p.body)
			return in[:14+int(in[14]&0xf)*4+len(p.body)]
		}
		return f.ip6(from, dst, p.proto, p.body)[:14+40+len(p.body)]
	}
	check := func(what string, in []byte, verd uint32, want counts, blocked, noVIP, filtered uint64) {
		t.Helper()
		n0, b0, v0, f0 := read()
		ret := verdict(in)
		n1, b1, v1, f1 := read()
		if ret != verd {
			t.Errorf("%s: verdict %s, want %s", what, XdpRetValToString(ret), XdpRetValToString(verd))
		}
		got := counts{n1.options - n0.options, n1.proto - n0.proto, n1.short - n0.short, n1.quicPort - n0.quicPort,
			n1.quicShort - n0.quicShort, n1.quicNoID - n0.quicNoID}
		if got != want || b1-b0 != blocked || v1-v0 != noVIP || f1-f0 != filtered {
			t.Errorf("%s: counted %+v, %d blocked, %d not to the VIP, %d filtered; want %+v, %d, %d, %d",
				what, got, b1-b0, v1-v0, f1-f0, want, blocked, noVIP, filtered)
		}
	}

	// An IPv4 header length below the least counts as options.
	bad := frame(packet{proto: tcp, body: syn}, client4, f.cfg.VIP)
	bad[14] = 0x44
	check("IPv4: header length 16", bad, XDP_DROP, counts{options: 1}, 0, 0, 0)

	for _, filter := range []*PortFilter{nil, {VIPs: []PortFilterVIP{{VIP: f.cfg.VIP}, {VIP: f.cfg.VIPv6}}}} {
		if err := f.lb.UpdatePortFilter(filter); err != nil {
			t.Fatal(err)
		}
		on := "filter off"
		if filter != nil {
			on = "filter on"
		}
		for _, fam := range families {
			// The fixture: whole and without options, both are forwarded, an empty
			// datagram to the routed port included.
			for _, p := range []packet{{proto: tcp, body: syn}, {proto: udp, body: dgram(9443)}} {
				if ret := verdict(frame(p, fam.client, fam.vip)); ret != XDP_TX {
					t.Fatalf("%s, %s: plain %v: verdict %s, want XDP_TX", fam.name, on, p.proto, XdpRetValToString(ret))
				}
			}
			for _, p := range cases {
				if p.v4 && !fam.vip.Is4() {
					continue
				}
				what := fam.name + ", " + on + ": " + p.name
				want, filtered := p.want, uint64(0)
				if p.port && filter != nil {
					want, filtered = counts{}, 1
				}
				check(what, frame(p, fam.client, fam.vip), XDP_DROP, want, 0, 0, filtered)
				check(what+", blocked source", frame(p, fam.blocked, fam.vip), XDP_DROP, counts{}, 1, 0, 0)
				check(what+", to another address", frame(p, fam.client, fam.other), XDP_PASS, counts{}, 0, 1, 0)
			}
		}
	}

	// With a QUIC port set (the agent leaves it 0, any port), UDP to another one. The
	// filter is off: it would drop the packet first.
	if err := f.lb.UpdatePortFilter(nil); err != nil {
		t.Fatal(err)
	}
	var cfg LbConfig
	if err := f.lb.bindings.ConfigMap.Lookup(uint32(0), &cfg); err != nil {
		t.Fatal(err)
	}
	cfg.QuicDestPort = ntoh16(443)
	if err := f.lb.bindings.ConfigMap.Update(uint32(0), &cfg, ebpf.UpdateExist); err != nil {
		t.Fatal(err)
	}
	for _, fam := range families {
		p := packet{proto: udp, body: dgram(9999, long(8, 1200)...)}
		check(fam.name+": UDP not to the QUIC port", frame(p, fam.client, fam.vip), XDP_DROP, counts{quicPort: 1}, 0, 0, 0)
		p.body = dgram(443, long(8, 1200)...)
		check(fam.name+": UDP to the QUIC port", frame(p, fam.client, fam.vip), XDP_TX, counts{}, 0, 0, 0)
	}
}
