package l4lbdrv

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// fragNeeded is an ICMPv4 Fragmentation Needed to the VIP. The zero value of
// the fields below the first two is a valid one, about the reply to client from
// the VIP's port.
type fragNeeded struct {
	client netip.AddrPort
	port   uint16

	from    netip.Addr // the router (default 198.18.0.1)
	code    uint8      // default 4, Fragmentation Needed
	mtu     int        // default 1300; -1 is 0
	src     netip.Addr // the quoted source (default the VIP)
	proto   layers.IPProtocol
	options bool   // the quoted header has IP options
	offset  uint16 // the quoted fragment offset
	quoted  int    // bytes quoted behind the IP header (default 8)
	flags   layers.IPv4Flag
	outerAt uint16 // the error's own fragment offset
	pad     int    // bytes behind the IP packet (Ethernet padding)
}

func (f *flowLB) fragNeeded(p fragNeeded) []byte {
	f.t.Helper()
	def := func(a, b netip.Addr) netip.Addr {
		if a.IsValid() {
			return a
		}
		return b
	}
	if p.code == 0 {
		p.code = 4
	}
	if p.proto == 0 {
		p.proto = layers.IPProtocolTCP
	}
	switch p.mtu {
	case 0:
		p.mtu = 1300
	case -1:
		p.mtu = 0
	}
	if p.quoted == 0 {
		p.quoted = 8
	}
	opt := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	quote := &layers.IPv4{SrcIP: def(p.src, f.cfg.VIP).AsSlice(), DstIP: p.client.Addr().AsSlice(), Version: 4, TTL: 60, Protocol: p.proto, FragOffset: p.offset, Flags: layers.IPv4DontFragment}
	if p.options {
		quote.Options = []layers.IPv4Option{{OptionType: 1}, {OptionType: 1}, {OptionType: 1}, {OptionType: 1}}
	}
	data := make([]byte, 1480)
	binary.BigEndian.PutUint16(data[0:], p.port)
	binary.BigEndian.PutUint16(data[2:], p.client.Port())
	q := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(q, opt, quote, gopacket.Payload(data)); err != nil {
		f.t.Fatal(err)
	}
	hdr := len(q.Bytes()) - len(data)

	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, opt,
		&layers.Ethernet{SrcMAC: net.HardwareAddr{0, 0, 0x5e, 0, 0x53, 0xff}, DstMAC: f.cfg.Dests[0].HardwareAddr, EthernetType: layers.EthernetTypeIPv4},
		&layers.IPv4{SrcIP: def(p.from, netip.MustParseAddr("198.18.0.1")).AsSlice(), DstIP: f.cfg.VIP.AsSlice(), Version: 4, TTL: 64, Protocol: layers.IPProtocolICMPv4, Flags: p.flags, FragOffset: p.outerAt},
		&layers.ICMPv4{TypeCode: layers.CreateICMPv4TypeCode(3, p.code), Seq: uint16(p.mtu)},
		gopacket.Payload(q.Bytes()[:hdr+p.quoted])); err != nil {
		f.t.Fatal(err)
	}
	return append(bytes.Clone(buf.Bytes()), make([]byte, p.pad)...)
}

// errorTo runs the program on p and returns the destination it is encapsulated
// to; the inner packet must be the error as it came.
func (f *flowLB) errorTo(p fragNeeded) netip.Addr {
	f.t.Helper()
	return f.passedOn(fmt.Sprintf("%+v", p), f.fragNeeded(p), p.pad)
}

// passedOn runs the program on in, whose last pad bytes are Ethernet padding, and
// returns the destination it is encapsulated to; the inner packet must be in as it
// came.
func (f *flowLB) passedOn(what string, in []byte, pad int) netip.Addr {
	f.t.Helper()
	ret, out, err := f.lb.bindings.LBMain.Test(in)
	if err != nil {
		f.t.Fatal(err)
	}
	if ret != XDP_TX || !encapsulated(in, out) {
		f.t.Fatalf("%s: verdict %s, want an encapsulated packet", what, XdpRetValToString(ret))
	}
	if want := in[14 : len(in)-pad]; !bytes.Equal(out[34:], want) {
		f.t.Fatalf("%s: inner packet\n%x, want\n%x", what, out[34:], want)
	}
	if n := int(binary.BigEndian.Uint16(out[16:18])); n != len(out)-14 {
		f.t.Fatalf("%s: outer length %d, packet %d", what, n, len(out)-14)
	}
	return netip.AddrFrom4([4]byte(out[30:34]))
}

// pathMTUErrorTo is where the path MTU error about the reply to client from the
// VIP's port 8443 goes: a Fragmentation Needed, or a Packet Too Big for an IPv6
// client.
func (f *flowLB) pathMTUErrorTo(client netip.AddrPort) netip.Addr {
	f.t.Helper()
	if client.Addr().Is4() {
		return f.errorTo(fragNeeded{client: client, port: 8443})
	}
	return f.tooBigTo(tooBig{client: client, port: 8443})
}

type fnCounts struct{ forwarded, dropped, icmpDropped, srcBlocked uint64 }

func (f *flowLB) fnCounts() (n fnCounts) {
	f.t.Helper()
	var err error
	if n.forwarded, n.dropped, err = f.lb.FragNeededCounts(); err != nil {
		f.t.Fatal(err)
	}
	c, err := f.lb.GetCounters()
	if err != nil {
		f.t.Fatal(err)
	}
	n.icmpDropped, n.srcBlocked = c.IcmpDroppedTotal, c.SrcBlockDropTotal
	return n
}

// TestL4LBFragNeededFollowsRoutedFlow: a Fragmentation Needed or an ICMPv6
// Packet Too Big goes to the pool member that has the connection it quotes, also when the pool has changed since
// the connection opened, and changes nothing in the flow table.
func TestL4LBFragNeededFollowsRoutedFlow(t *testing.T) {
	f := newFlowLB(t)
	f.pool(1, 2, 3)
	flows := testFlows(120, 20000)
	on := map[netip.AddrPort]netip.Addr{}
	for _, s := range flows {
		f.want("SYN", s, tfSYN, f.hashed(s, 1, 2, 3))
		on[s] = f.hashed(s, 1, 2, 3)
		if got := f.pathMTUErrorTo(s); got != on[s] {
			t.Fatalf("%v: error before the first ACK sent to %v, the SYN to %v", s, got, on[s])
		}
	}
	if n := f.entries(); n != 0 {
		t.Fatalf("the errors added %d entries", n)
	}
	for _, s := range flows {
		f.want("ACK", s, tfACK, on[s])
	}

	f.pool(1, 2, 3, 4)
	moved := 0
	for _, s := range flows {
		if f.hashed(s, 1, 2, 3, 4) != on[s] {
			moved++
		}
		if got := f.pathMTUErrorTo(s); got != on[s] {
			t.Fatalf("%v: 4 joined: error sent to %v, the flow is on %v", s, got, on[s])
		}
		f.want("after the error", s, tfACK, on[s])
	}
	if moved == 0 {
		t.Fatal("fixture: the hash alone would move no flow")
	}

	// A member left: the error goes where the flow's next segment will, and does
	// not itself move the entry (when the member is back, the flow is still on it).
	f.pool(1, 3, 4)
	two := flowNode(2).IPAddr
	left := 0
	for _, s := range flows {
		want := on[s]
		if want == two {
			want = f.hashed(s, 1, 3, 4)
			left++
		}
		if got := f.pathMTUErrorTo(s); got != want {
			t.Fatalf("%v: 2 left: error sent to %v, want %v", s, got, want)
		}
	}
	if left == 0 {
		t.Fatal("fixture: no flow was on the member that left")
	}
	f.pool(1, 2, 3, 4)
	for _, s := range flows {
		f.want("2 is back", s, tfACK, on[s])
	}
	if n := f.entries(); n != len(flows) {
		t.Fatalf("%d entries, want %d", n, len(flows))
	}
	if n, want := f.fnCounts(), uint64(3*len(flows)); n != (fnCounts{forwarded: want}) {
		t.Fatalf("counts %+v, want %d forwarded", n, want)
	}
}

// TestL4LBFragNeededFollowsHash: on a port without a route the error goes where
// the consistent hash sends the client's segments.
func TestL4LBFragNeededFollowsHash(t *testing.T) {
	f := newFlowLB(t)
	dests := DestinationEntries{f.cfg.Dests[0]}
	for i := byte(1); i <= 5; i++ {
		dests = append(dests, flowNode(i))
	}
	for i := range dests[1:] {
		dests[i+1].ServerID = uint32(i+1) * 0x30000000
	}
	if err := f.lb.UpdateDestinations(dests); err != nil {
		t.Fatal(err)
	}
	hit := map[netip.Addr]bool{}
	for _, s := range testFlows(120, 20000) {
		// No route yet: send's port 8443 is balanced by the consistent hash.
		want := f.send(s, false, tfSYN)
		if got := f.pathMTUErrorTo(s); got != want {
			t.Fatalf("%v: error sent to %v, the SYN to %v", s, got, want)
		}
		hit[want] = true
	}
	if len(hit) < 3 {
		t.Fatalf("fixture: only %v were hit", hit)
	}
}

func TestL4LBFragNeededChecks(t *testing.T) {
	f := newFlowLB(t)
	f.pool(1)
	filter := &PortFilter{VIPs: []PortFilterVIP{{VIP: f.cfg.VIP, Allow: []PortFilterPort{{Proto: syscall.IPPROTO_TCP, Port: 443}}}}}
	if err := f.lb.UpdatePortFilter(filter); err != nil {
		t.Fatal(err)
	}
	blocked := netip.MustParseAddr("198.18.9.9")
	if err := f.lb.UpdateSourceBlocks([]SourceBlock{{Prefix: netip.PrefixFrom(blocked, 32), Expires: time.Now().Add(time.Hour)}}); err != nil {
		t.Fatal(err)
	}

	fwd, drop, otherICMP, block := fnCounts{forwarded: 1}, fnCounts{dropped: 1, icmpDropped: 1}, fnCounts{icmpDropped: 1}, fnCounts{srcBlocked: 1}
	for _, c := range []struct {
		name string
		p    fragNeeded
		want fnCounts
	}{
		{"routed port", fragNeeded{}, fwd},
		{"allowed port", fragNeeded{port: 443}, fwd},
		{"no next-hop MTU", fragNeeded{mtu: -1}, fwd},
		{"smallest MTU", fragNeeded{mtu: 68}, fwd},
		{"Ethernet padding", fragNeeded{pad: 4}, fwd},
		{"longest quote that fits", fragNeeded{quoted: 1500 - 20 - 20 - 8 - 20}, fwd},

		{"too long to encapsulate", fragNeeded{quoted: 1500 - 20 - 20 - 8 - 20 + 1}, drop},
		{"MTU below 68", fragNeeded{mtu: 67}, drop},
		{"port neither routed nor allowed", fragNeeded{port: 80}, drop},
		{"quoted source is not the VIP", fragNeeded{src: netip.MustParseAddr("192.0.2.11")}, drop},
		{"quoted UDP", fragNeeded{proto: layers.IPProtocolUDP}, drop},
		{"quoted IP options", fragNeeded{options: true}, drop},
		{"quoted later fragment", fragNeeded{offset: 100}, drop},
		{"quote cut in the TCP header", fragNeeded{quoted: 7}, drop},
		{"quote cut, frame padded", fragNeeded{quoted: 7, pad: 10}, drop},
		{"first fragment", fragNeeded{flags: layers.IPv4MoreFragments}, drop},
		{"later fragment", fragNeeded{outerAt: 100}, drop},

		{"host unreachable", fragNeeded{code: 1}, otherICMP},
		{"port unreachable", fragNeeded{code: 3}, otherICMP},
		{"blocked router", fragNeeded{from: blocked}, block},
	} {
		t.Run(c.name, func(t *testing.T) {
			f.t = t
			c.p.client = netip.MustParseAddrPort("203.0.113.7:40000")
			if c.p.port == 0 {
				c.p.port = 8443
			}
			before := f.fnCounts()
			if c.want == fwd {
				want := flowNode(1).IPAddr
				if c.p.port == 443 {
					want = f.cfg.Dests[1].IPAddr
				}
				if got := f.errorTo(c.p); got != want {
					t.Fatalf("sent to %v, want %v", got, want)
				}
			} else if ret, _, err := f.lb.bindings.LBMain.Test(f.fragNeeded(c.p)); err != nil || ret != XDP_DROP {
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

// TestStandInFragNeededMap: as TestStandInPortFilterDropMap, for frag_needed_map.
func TestStandInFragNeededMap(t *testing.T) {
	spec, err := ebpf.LoadCollectionSpec("../c/lb.o")
	if err != nil {
		t.Skipf("no usable ../c/lb.o (run `make -C l4lb/c`): %v", err)
	}
	if standInFragNeededMap(spec) {
		t.Fatal("the current lb.o has no frag_needed_map")
	}
	delete(spec.Maps, fragNeededMapName)
	if !standInFragNeededMap(spec) {
		t.Fatal("no stand-in for an object without the map")
	}
	if m := spec.Maps[fragNeededMapName]; m == nil || m.MaxEntries != 2 || m.ValueSize != 8 || len(m.Name) > 15 {
		t.Fatalf("stand-in = %+v", m)
	}
}

// TestL4LBFragNeededOldObject: an lb.o built before frag_needed_map
// (KSCALE_OLD_FRAG_LB_O: its path) still loads with this driver; it drops the
// error, as it always did, and the counts read zero.
func TestL4LBFragNeededOldObject(t *testing.T) {
	old := os.Getenv("KSCALE_OLD_FRAG_LB_O")
	if old == "" {
		t.Skip("set KSCALE_BPF_TEST=1 and KSCALE_OLD_FRAG_LB_O=<an lb.o built before frag_needed_map>")
	}
	f := newFlowLB(t)
	if err := f.lb.Close(); err != nil {
		t.Fatal(err)
	}
	f.fix.BinPath = old
	f.start()
	f.pool(1)
	ret, _, err := f.lb.bindings.LBMain.Test(f.fragNeeded(fragNeeded{client: netip.MustParseAddrPort("203.0.113.7:40000"), port: 8443}))
	if err != nil || ret != XDP_DROP {
		t.Fatalf("verdict %s (%v), want XDP_DROP", XdpRetValToString(ret), err)
	}
	if n := f.fnCounts(); n != (fnCounts{icmpDropped: 1}) {
		t.Fatalf("counts %+v", n)
	}
}
