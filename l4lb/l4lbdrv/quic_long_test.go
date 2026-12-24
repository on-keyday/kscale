package l4lbdrv

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// The Go key must be the C key: same size, and the fields where lb.c's
// _Static_asserts put them.
func TestQUICLongKeyLayout(t *testing.T) {
	var k quicLongKey
	if got := unsafe.Sizeof(k); got != quicLongKeySize {
		t.Fatalf("sizeof(quicLongKey) = %d, want %d", got, quicLongKeySize)
	}
	for name, got := range map[string]uintptr{
		"FirstBits":  unsafe.Offsetof(k.FirstBits) - 1,
		"DestPort":   unsafe.Offsetof(k.DestPort) - 2,
		"Version":    unsafe.Offsetof(k.Version) - 4,
		"DcidLen":    unsafe.Offsetof(k.DcidLen) - 8,
		"ScidLen":    unsafe.Offsetof(k.ScidLen) - 9,
		"Flags":      unsafe.Offsetof(k.Flags) - 10,
		"AddrPrefix": unsafe.Offsetof(k.AddrPrefix) - 12,
	} {
		if got != 0 {
			t.Errorf("offset of %s is off by %d", name, got)
		}
	}

	f, err := os.Open("../c/lb.o")
	if err != nil {
		t.Skipf("needs `make -C l4lb/c`: %v", err)
	}
	defer f.Close()
	spec, err := ebpf.LoadCollectionSpecFromReader(f)
	if err != nil {
		t.Fatal(err)
	}
	m := spec.Maps[quicLongCountersMapName]
	if m == nil {
		t.Fatalf("lb.o has no %s", quicLongCountersMapName)
	}
	if m.KeySize != quicLongKeySize || m.ValueSize != 8 || m.Type != ebpf.LRUCPUHash {
		t.Fatalf("%s: key %d value %d type %v", quicLongCountersMapName, m.KeySize, m.ValueSize, m.Type)
	}
	// Field by field, from the object's BTF: sizes alone would not notice two
	// one-byte fields swapped.
	st, ok := m.Key.(*btf.Struct)
	if !ok {
		t.Fatalf("%s key BTF is %T, want a struct", quicLongCountersMapName, m.Key)
	}
	wantOff := map[string]uintptr{
		"family": unsafe.Offsetof(k.Family), "first_bits": unsafe.Offsetof(k.FirstBits), "dest_port": unsafe.Offsetof(k.DestPort),
		"version": unsafe.Offsetof(k.Version), "dcid_len": unsafe.Offsetof(k.DcidLen), "scid_len": unsafe.Offsetof(k.ScidLen),
		"flags": unsafe.Offsetof(k.Flags), "pad": unsafe.Offsetof(k.Pad), "addr_prefix": unsafe.Offsetof(k.AddrPrefix),
	}
	if len(st.Members) != len(wantOff) {
		t.Fatalf("struct quic_long_key has %d members, quicLongKey mirrors %d", len(st.Members), len(wantOff))
	}
	for _, mem := range st.Members {
		want, ok := wantOff[mem.Name]
		if !ok || uintptr(mem.Offset.Bytes()) != want {
			t.Errorf("quic_long_key.%s at %d; quicLongKey has it at %d (known: %v)", mem.Name, mem.Offset.Bytes(), want, ok)
		}
	}
}

// An object built before the map gets a stand-in (so it still loads) and is
// not read; so is one whose map has another key size.
func TestQUICLongStandIn(t *testing.T) {
	spec := &ebpf.CollectionSpec{Maps: map[string]*ebpf.MapSpec{}}
	if !standInQUICLongCountersMap(spec) {
		t.Fatal("a spec without the map is readable")
	}
	m := spec.Maps[quicLongCountersMapName]
	if m == nil || m.KeySize != quicLongKeySize || len(m.Name) > 15 {
		t.Fatalf("stand-in = %+v", m)
	}

	spec = &ebpf.CollectionSpec{Maps: map[string]*ebpf.MapSpec{
		quicLongCountersMapName: {Type: ebpf.LRUCPUHash, KeySize: quicLongKeySize, ValueSize: 8, MaxEntries: 1024},
	}}
	if standInQUICLongCountersMap(spec) {
		t.Fatal("the object's own map is unreadable")
	}
	spec.Maps[quicLongCountersMapName].KeySize = 24
	if !standInQUICLongCountersMap(spec) {
		t.Fatal("a map with another key size is read as quicLongKey")
	}

	for _, b := range []*Bindings{{}, {quicLongUnreadable: true}} {
		if _, err := b.ReadQUICLongCounters(); err != ErrNoQUICLongCounters {
			t.Fatalf("err = %v, want ErrNoQUICLongCounters", err)
		}
	}
}

func TestQUICLongHeaderFromKey(t *testing.T) {
	k := quicLongKey{Family: IP_KEY_FAMILY_IPV4, FirstBits: 0xd0, DestPort: ntoh16(443),
		Version: [4]uint8{0x6b, 0x33, 0x43, 0xcf}, DcidLen: 8, ScidLen: 5, AddrPrefix: [8]uint8{203, 0, 113, 7}}
	h, err := quicLongHeaderFromKey(&k)
	if err != nil {
		t.Fatal(err)
	}
	want := QUICLongHeader{Src: netip.MustParseAddr("203.0.113.7"), DestPort: 443, Version: 0x6b3343cf, FirstBits: 0xd0, DCIDLen: 8, SCIDLen: 5}
	if h != want {
		t.Fatalf("got %+v, want %+v", h, want)
	}
	if !h.FixedBit() || h.LongType() != 1 || !h.HasSCIDLen() {
		t.Fatalf("fixed %v type %d scid %v", h.FixedBit(), h.LongType(), h.HasSCIDLen())
	}

	k = quicLongKey{Family: IP_KEY_FAMILY_IPV6, FirstBits: 0x80, Flags: QUICLongFlagNoSCIDLen,
		AddrPrefix: [8]uint8{0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 2}}
	h, err = quicLongHeaderFromKey(&k)
	if err != nil {
		t.Fatal(err)
	}
	if h.Src != netip.MustParseAddr("2001:db8:1:2::") || h.FixedBit() || h.LongType() != 0 || h.HasSCIDLen() {
		t.Fatalf("got %+v", h)
	}

	k.Family = 9
	if _, err := quicLongHeaderFromKey(&k); err == nil {
		t.Fatal("an unknown family was accepted")
	}
}

// The wire bytes, pinned independently of the generated encoder: per entry
// family(1) dest_port(2, big-endian) prefix(4 or 8) version(4, big-endian)
// first_bits dcid_len scid_len flags count(LEB128), IPv4 before IPv6.
func TestQUICLongCountWire(t *testing.T) {
	m := map[QUICLongHeader]uint64{
		{Src: netip.MustParseAddr("2001:db8:1:2::"), DestPort: 443, Version: 0xbabababa, FirstBits: 0x80, DCIDLen: 255, Flags: QUICLongFlagNoSCIDLen}: 1,
		{Src: netip.MustParseAddr("203.0.113.7"), DestPort: 443, Version: 1, FirstBits: 0xc0, DCIDLen: 8, SCIDLen: 5}:                                 300,
		{Src: netip.MustParseAddr("203.0.113.7"), DestPort: 443, Version: 1, FirstBits: 0xc0, DCIDLen: 8}:                                             2,
	}
	var want []byte
	entry := func(family byte, prefix []byte, version uint32, first, dcid, scid, flags byte, count uint64) {
		want = append(want, family)
		want = binary.BigEndian.AppendUint16(want, 443)
		want = append(want, prefix...)
		want = binary.BigEndian.AppendUint32(want, version)
		want = append(want, first, dcid, scid, flags)
		want = binary.AppendUvarint(want, count)
	}
	entry(1, []byte{203, 0, 113, 7}, 1, 0xc0, 8, 0, 0, 2)
	entry(1, []byte{203, 0, 113, 7}, 1, 0xc0, 8, 5, 0, 300)
	entry(2, []byte{0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 2}, 0xbabababa, 0x80, 255, 0, 1, 1)

	got := QUICLongCountToBytes(m)
	if !bytes.Equal(got, want) {
		t.Fatalf("wire bytes\n got %x\nwant %x", got, want)
	}
	back, err := QUICLongCountFromBytes(got)
	if err != nil {
		t.Fatal(err)
	}
	if back.Sum != 303 || len(back.Map) != len(m) {
		t.Fatalf("decoded %+v", back)
	}
	for k, v := range m {
		if back.Map[k] != v {
			t.Fatalf("decoded %v = %d, want %d", k, back.Map[k], v)
		}
	}
	if !EqualQUICLongCounts(m, back.Map) {
		t.Fatal("EqualQUICLongCounts: a map differs from its own round trip")
	}

	empty, err := QUICLongCountFromBytes(nil)
	if err != nil || len(empty.Map) != 0 {
		t.Fatalf("empty: %+v, %v", empty, err)
	}
	if _, err := QUICLongCountFromBytes(got[:len(got)-1]); err == nil {
		t.Fatal("a cut entry decoded")
	}
}

// TestL4LBQUICLongCounters runs the real XDP program (BPF_PROG_RUN): VIP-bound
// UDP datagrams whose payload starts with a long header are counted by source,
// port and header fields, whatever the program then does with them (balanced,
// port-routed, dropped by a source block or by the port filter); short
// headers, cut headers, other destinations, TCP and non-first fragments are
// not. Gated like TestL4LB.
func TestL4LBQUICLongCounters(t *testing.T) {
	if os.Getenv("KSCALE_BPF_TEST") != "1" {
		t.Skip("set KSCALE_BPF_TEST=1 on a BPF/XDP-capable host (needs CAP_BPF/CAP_SYS_ADMIN + `make -C l4lb/c`)")
	}
	vip4 := netip.MustParseAddr("192.0.2.10")
	vip6 := netip.MustParseAddr("2001:db8::10")
	lbMAC := net.HardwareAddr{0x00, 0x00, 0x5e, 0x00, 0x53, 0xfe}
	backend := DestinationEntry{IPAddr: netip.MustParseAddr("192.168.0.10"), HardwareAddr: net.HardwareAddr{0x00, 0x00, 0x5e, 0x00, 0x53, 0x10}}
	other := DestinationEntry{IPAddr: netip.MustParseAddr("192.168.0.20"), HardwareAddr: net.HardwareAddr{0x00, 0x00, 0x5e, 0x00, 0x53, 0x20}}
	cfg := &DynamicConfig{
		VIP: vip4, VIPv6: vip6, MTU: 1500, SharedKey: []byte("0123456789abcdef"),
		Dests: []DestinationEntry{{IPAddr: netip.MustParseAddr("192.168.0.254"), HardwareAddr: lbMAC}, backend},
	}
	lb, err := New(slog.Default(), &FixedConfig{BinPath: "../c/lb.o", CryptoBin: "../c/init_crypto.o", EBPFPinDir: "/sys/fs/bpf/"}, cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer lb.Close()

	ser := func(t *testing.T, ls ...gopacket.SerializableLayer) []byte {
		t.Helper()
		buf := gopacket.NewSerializeBuffer()
		if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ls...); err != nil {
			t.Fatalf("serialize: %v", err)
		}
		return append([]byte(nil), buf.Bytes()...)
	}
	eth := func(typ layers.EthernetType) *layers.Ethernet {
		return &layers.Ethernet{SrcMAC: net.HardwareAddr{0x00, 0x00, 0x5e, 0x00, 0x53, 0xff}, DstMAC: lbMAC, EthernetType: typ}
	}
	udp4 := func(t *testing.T, src, dst string, port uint16, payload []byte) []byte {
		ip := &layers.IPv4{SrcIP: netip.MustParseAddr(src).AsSlice(), DstIP: netip.MustParseAddr(dst).AsSlice(), Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP}
		udp := &layers.UDP{SrcPort: 40000, DstPort: layers.UDPPort(port)}
		udp.SetNetworkLayerForChecksum(ip)
		return ser(t, eth(layers.EthernetTypeIPv4), ip, udp, gopacket.Payload(payload))
	}
	udp6 := func(t *testing.T, src, dst string, port uint16, payload []byte) []byte {
		ip := &layers.IPv6{SrcIP: netip.MustParseAddr(src).AsSlice(), DstIP: netip.MustParseAddr(dst).AsSlice(), Version: 6, HopLimit: 64, NextHeader: layers.IPProtocolUDP}
		udp := &layers.UDP{SrcPort: 40000, DstPort: layers.UDPPort(port)}
		udp.SetNetworkLayerForChecksum(ip)
		return ser(t, eth(layers.EthernetTypeIPv6), ip, udp, gopacket.Payload(payload))
	}
	// long builds first byte, version, DCID (dcid bytes of 0xd1), SCID (scid
	// bytes of 0x5c; scid < 0 leaves the SCID length byte out too), then rest.
	long := func(first byte, version uint32, dcid, scid int, rest int) []byte {
		b := []byte{first}
		b = binary.BigEndian.AppendUint32(b, version)
		b = append(b, byte(dcid))
		b = append(b, bytes.Repeat([]byte{0xd1}, dcid)...)
		if scid >= 0 {
			b = append(b, byte(scid))
			b = append(b, bytes.Repeat([]byte{0x5c}, scid)...)
		}
		return append(b, bytes.Repeat([]byte{0xee}, rest)...)
	}
	run := func(t *testing.T, name string, pkt []byte, want ...uint32) {
		t.Helper()
		ret, _, err := lb.bindings.LBMain.Test(pkt)
		if err != nil {
			t.Fatalf("%s: Test: %v", name, err)
		}
		for _, w := range want {
			if ret == w {
				return
			}
		}
		if len(want) > 0 {
			t.Fatalf("%s: verdict %s, want one of %v", name, XdpRetValToString(ret), want)
		}
	}
	counts := func(t *testing.T) map[QUICLongHeader]uint64 {
		t.Helper()
		c, err := lb.GetQUICLongCounters()
		if err != nil {
			t.Fatalf("GetQUICLongCounters: %v", err)
		}
		sum := uint64(0)
		for _, n := range c.Map {
			sum += n
		}
		if sum != c.Sum {
			t.Fatalf("Sum = %d, entries add up to %d", c.Sum, sum)
		}
		return c.Map
	}
	const client = "203.0.113.5"
	src4 := netip.MustParseAddr(client)
	want := map[QUICLongHeader]uint64{}
	check := func(t *testing.T, step string) {
		t.Helper()
		got := counts(t)
		if !EqualQUICLongCounts(got, want) {
			t.Fatalf("%s:\n got %v\nwant %v", step, (&QUICLongCounts{Map: got}).String(), (&QUICLongCounts{Map: want}).String())
		}
	}

	check(t, "before any packet")

	// A v1 Initial (first byte 0xc3: the low four bits are left out), twice:
	// one key, count 2. It is balanced to the backend.
	v1 := QUICLongHeader{Src: src4, DestPort: 443, Version: 1, FirstBits: 0xc0, DCIDLen: 8, SCIDLen: 5}
	run(t, "v1 initial", udp4(t, client, vip4.String(), 443, long(0xc3, 1, 8, 5, 1200)), XDP_TX)
	run(t, "v1 initial again", udp4(t, client, vip4.String(), 443, long(0xcf, 1, 8, 5, 1200)), XDP_TX)
	want[v1] = 2
	check(t, "v1 initial")

	// Other header fields are other keys: a v2 packet with type bits 1, a
	// greasing version with the fixed bit clear and no SCID, Version
	// Negotiation's version 0, another port.
	run(t, "v2", udp4(t, client, vip4.String(), 443, long(0xd0, 0x6b3343cf, 8, 0, 1200)))
	want[QUICLongHeader{Src: src4, DestPort: 443, Version: 0x6b3343cf, FirstBits: 0xd0, DCIDLen: 8}] = 1
	run(t, "greasing version", udp4(t, client, vip4.String(), 443, long(0x8a, 0x1a2a3a4a, 20, 20, 100)))
	want[QUICLongHeader{Src: src4, DestPort: 443, Version: 0x1a2a3a4a, FirstBits: 0x80, DCIDLen: 20, SCIDLen: 20}] = 1
	run(t, "version 0", udp4(t, client, vip4.String(), 443, long(0xff, 0, 4, 4, 8)))
	want[QUICLongHeader{Src: src4, DestPort: 443, Version: 0, FirstBits: 0xf0, DCIDLen: 4, SCIDLen: 4}] = 1
	run(t, "another port", udp4(t, client, vip4.String(), 8443, long(0xc0, 1, 8, 5, 1200)))
	want[QUICLongHeader{Src: src4, DestPort: 8443, Version: 1, FirstBits: 0xc0, DCIDLen: 8, SCIDLen: 5}] = 1
	check(t, "other header fields")

	// Connection ID lengths past v1's 20, up to RFC 8999's 255: the SCID
	// length byte is read wherever the DCID ends.
	run(t, "dcid 21", udp4(t, client, vip4.String(), 443, long(0xc0, 1, 21, 33, 0)))
	want[QUICLongHeader{Src: src4, DestPort: 443, Version: 1, FirstBits: 0xc0, DCIDLen: 21, SCIDLen: 33}] = 1
	run(t, "dcid 255", udp4(t, client, vip4.String(), 443, long(0xc0, 1, 255, 255, 0)))
	want[QUICLongHeader{Src: src4, DestPort: 443, Version: 1, FirstBits: 0xc0, DCIDLen: 255, SCIDLen: 255}] = 1
	check(t, "long connection IDs")

	// The datagram ends before its SCID length byte: counted, flagged. The
	// DCID length byte may promise more than the datagram has.
	noSCID := QUICLongHeader{Src: src4, DestPort: 443, Version: 1, FirstBits: 0xc0, DCIDLen: 8, Flags: QUICLongFlagNoSCIDLen}
	run(t, "ends with the DCID", udp4(t, client, vip4.String(), 443, long(0xc0, 1, 8, -1, 0)))
	want[noSCID] = 1
	cut := long(0xc0, 1, 8, -1, 0)
	cut[5] = 200 // DCID length 200, eight bytes follow
	run(t, "DCID length past the end", udp4(t, client, vip4.String(), 443, cut))
	want[QUICLongHeader{Src: src4, DestPort: 443, Version: 1, FirstBits: 0xc0, DCIDLen: 200, Flags: QUICLongFlagNoSCIDLen}] = 1
	// Ethernet padding after a short datagram is not the header: the six
	// payload bytes end at the DCID length (0), and the padding's first byte
	// (7) is not an SCID length.
	padded := append(udp4(t, client, vip4.String(), 443, []byte{0xc0, 0, 0, 0, 1, 0}), bytes.Repeat([]byte{7}, 12)...)
	run(t, "padded frame", padded)
	want[QUICLongHeader{Src: src4, DestPort: 443, Version: 1, FirstBits: 0xc0, Flags: QUICLongFlagNoSCIDLen}] = 1
	// With the padding counted as payload by the UDP length, it is.
	run(t, "seven payload bytes", udp4(t, client, vip4.String(), 443, []byte{0xc0, 0, 0, 0, 1, 0, 7}))
	want[QUICLongHeader{Src: src4, DestPort: 443, Version: 1, FirstBits: 0xc0, SCIDLen: 7}] = 1
	check(t, "cut headers")

	// Not counted: a short header, a payload shorter than first byte +
	// version + DCID length (also when padding follows), an empty datagram,
	// a datagram to another address, TCP, a non-first fragment, IP options.
	run(t, "short header", udp4(t, client, vip4.String(), 443, long(0x43, 1, 8, 5, 100)))
	run(t, "five bytes", udp4(t, client, vip4.String(), 443, []byte{0xc0, 0, 0, 0, 1}))
	run(t, "five bytes, padded", append(udp4(t, client, vip4.String(), 443, []byte{0xc0, 0, 0, 0, 1}), bytes.Repeat([]byte{9}, 13)...))
	run(t, "empty", udp4(t, client, vip4.String(), 443, nil))
	run(t, "not the VIP", udp4(t, client, "192.0.2.99", 443, long(0xc0, 1, 8, 5, 1200)), XDP_PASS)
	{
		ip := &layers.IPv4{SrcIP: src4.AsSlice(), DstIP: vip4.AsSlice(), Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP}
		tcp := &layers.TCP{SrcPort: 40000, DstPort: 443, ACK: true, Seq: 1}
		tcp.SetNetworkLayerForChecksum(ip)
		run(t, "tcp", ser(t, eth(layers.EthernetTypeIPv4), ip, tcp, gopacket.Payload(long(0xc0, 1, 8, 5, 100))), XDP_TX)
		// A later fragment: what follows the IP header is payload, here bytes
		// that would read as a UDP header and a long header.
		frag := &layers.IPv4{SrcIP: src4.AsSlice(), DstIP: vip4.AsSlice(), Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP, FragOffset: 185}
		fake := append([]byte{0x9c, 0x40, 0x01, 0xbb, 0x00, 0x40, 0, 0}, long(0xc0, 1, 8, 5, 40)...)
		run(t, "non-first fragment", ser(t, eth(layers.EthernetTypeIPv4), frag, gopacket.Payload(fake)))
		// IP options: eight bytes that would read as the UDP header, and the UDP
		// header behind them (its first byte is 0x9c) as a long header.
		opts := &layers.IPv4{SrcIP: src4.AsSlice(), DstIP: vip4.AsSlice(), Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP}
		for range 8 {
			opts.Options = append(opts.Options, layers.IPv4Option{OptionType: 1})
		}
		run(t, "IP options", ser(t, eth(layers.EthernetTypeIPv4), opts, gopacket.Payload(fake)), XDP_DROP)
	}
	check(t, "what is not counted")

	// IPv6: keyed by the source's /64.
	run(t, "ipv6", udp6(t, "2001:db8:c1::1234", vip6.String(), 443, long(0xc0, 1, 8, 5, 1200)), XDP_TX)
	run(t, "ipv6, same /64", udp6(t, "2001:db8:c1::9", vip6.String(), 443, long(0xc0, 1, 8, 5, 1200)), XDP_TX)
	want[QUICLongHeader{Src: netip.MustParseAddr("2001:db8:c1::"), DestPort: 443, Version: 1, FirstBits: 0xc0, DCIDLen: 8, SCIDLen: 5}] = 2
	run(t, "ipv6, not the VIP", udp6(t, "2001:db8:c1::1234", "2001:db8::99", 443, long(0xc0, 1, 8, 5, 1200)), XDP_PASS)
	check(t, "ipv6")

	// What the program does next does not matter. A port route sends the port
	// to another node, skipping the QUIC parse of handle_transport: counted.
	if err := lb.UpdatePortRoutes([]PortRoute{{Proto: syscall.IPPROTO_UDP, Port: 443, Dest: other}}, nil); err != nil {
		t.Fatal(err)
	}
	run(t, "port-routed", udp4(t, client, vip4.String(), 443, long(0xc0, 1, 8, 5, 1200)), XDP_TX)
	want[v1]++
	if err := lb.UpdatePortRoutes(nil, nil); err != nil {
		t.Fatal(err)
	}
	// The port filter drops an undeclared port: counted.
	if err := lb.UpdatePortFilter(&PortFilter{VIPs: []PortFilterVIP{{VIP: vip4, Allow: []PortFilterPort{{Proto: syscall.IPPROTO_UDP, Port: 443}}}}}); err != nil {
		t.Fatal(err)
	}
	run(t, "port-filtered", udp4(t, client, vip4.String(), 9999, long(0xc0, 1, 8, 5, 1200)), XDP_DROP)
	want[QUICLongHeader{Src: src4, DestPort: 9999, Version: 1, FirstBits: 0xc0, DCIDLen: 8, SCIDLen: 5}] = 1
	if err := lb.UpdatePortFilter(nil); err != nil {
		t.Fatal(err)
	}
	// A source block drops the source: counted.
	if err := lb.UpdateSourceBlocks([]SourceBlock{{Prefix: netip.MustParsePrefix("203.0.113.0/24"), Expires: time.Now().Add(time.Hour)}}); err != nil {
		t.Fatal(err)
	}
	run(t, "source-blocked", udp4(t, client, vip4.String(), 443, long(0xc0, 1, 8, 5, 1200)), XDP_DROP)
	want[v1]++
	check(t, "whatever happens next")
}

// Series: the label values a scrape exports. Headers that only differ in
// what no label shows collapse into one series, so no label set repeats.
func TestQUICLongSeries(t *testing.T) {
	src := netip.MustParseAddr("203.0.113.7")
	c := &QUICLongCounts{Map: map[QUICLongHeader]uint64{
		{Src: src, DestPort: 443, Version: 1, FirstBits: 0xc0, DCIDLen: 8, SCIDLen: 5}:                                                 10,
		{Src: src, DestPort: 443, Version: 1, FirstBits: 0xc3, DCIDLen: 8, SCIDLen: 5}:                                                 1, // low bits: not what lb.c stores
		{Src: src, DestPort: 443, Version: 0x6b3343cf, FirstBits: 0x90, DCIDLen: 255, Flags: QUICLongFlagNoSCIDLen}:                    2,
		{Src: src, DestPort: 443, Version: 0x6b3343cf, FirstBits: 0x90, DCIDLen: 255, SCIDLen: 9, Flags: QUICLongFlagNoSCIDLen | 0x80}: 4,
		{Src: netip.MustParseAddr("2001:db8:c1::"), DestPort: 8443, FirstBits: 0xf0}:                                                   3,
	}}
	want := []QUICLongSeries{
		{SrcIP: "2001:db8:c1::", Port: "8443", Version: "0x00000000", FixedBit: "1", LongType: "3", DCIDLen: "0", SCIDLen: "0", Count: 3},
		{SrcIP: "203.0.113.7", Port: "443", Version: "0x00000001", FixedBit: "1", LongType: "0", DCIDLen: "8", SCIDLen: "5", Count: 11},
		{SrcIP: "203.0.113.7", Port: "443", Version: "0x6b3343cf", FixedBit: "0", LongType: "1", DCIDLen: "255", SCIDLen: "", Count: 6},
	}
	got := c.Series()
	if len(got) != len(want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("series %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}

// TestL4LBQUICLongOldObject loads an lb.o built before quic_long_counters_map
// (KSCALE_OLD_QUIC_LB_O: its path) with this driver: it loads and balances as
// before, and the counts are reported as unavailable. Gated like TestL4LB, and
// skipped without the old object.
func TestL4LBQUICLongOldObject(t *testing.T) {
	old := os.Getenv("KSCALE_OLD_QUIC_LB_O")
	if os.Getenv("KSCALE_BPF_TEST") != "1" || old == "" {
		t.Skip("set KSCALE_BPF_TEST=1 and KSCALE_OLD_QUIC_LB_O=<an lb.o built before quic_long_counters_map>")
	}
	vip4 := netip.MustParseAddr("192.0.2.10")
	lbMAC := net.HardwareAddr{0x00, 0x00, 0x5e, 0x00, 0x53, 0xfe}
	backend := DestinationEntry{IPAddr: netip.MustParseAddr("192.168.0.10"), HardwareAddr: net.HardwareAddr{0x00, 0x00, 0x5e, 0x00, 0x53, 0x10}}
	cfg := &DynamicConfig{
		VIP: vip4, VIPv6: netip.MustParseAddr("2001:db8::10"), MTU: 1500, SharedKey: []byte("0123456789abcdef"),
		Dests: []DestinationEntry{{IPAddr: netip.MustParseAddr("192.168.0.254"), HardwareAddr: lbMAC}, backend},
	}
	lb, err := New(slog.Default(), &FixedConfig{BinPath: old, CryptoBin: "../c/init_crypto.o", EBPFPinDir: "/sys/fs/bpf/"}, cfg)
	if err != nil {
		t.Fatalf("New with the old object: %v", err)
	}
	defer lb.Close()
	if _, err := lb.GetQUICLongCounters(); err != ErrNoQUICLongCounters {
		t.Fatalf("GetQUICLongCounters = %v, want ErrNoQUICLongCounters", err)
	}
	ip := &layers.IPv4{SrcIP: net.IP{203, 0, 113, 5}, DstIP: vip4.AsSlice(), Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP}
	udp := &layers.UDP{SrcPort: 40000, DstPort: 443}
	udp.SetNetworkLayerForChecksum(ip)
	payload := append([]byte{0xc0, 0, 0, 0, 1, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0}, make([]byte, 1185)...)
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true},
		&layers.Ethernet{SrcMAC: net.HardwareAddr{0, 0, 0x5e, 0, 0x53, 0xff}, DstMAC: lbMAC, EthernetType: layers.EthernetTypeIPv4}, ip, udp, gopacket.Payload(payload)); err != nil {
		t.Fatal(err)
	}
	ret, _, err := lb.bindings.LBMain.Test(buf.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if ret != XDP_TX {
		t.Fatalf("a QUIC Initial with the old object: %s, want XDP_TX", XdpRetValToString(ret))
	}
	if _, err := lb.GetSrcIPCounters(); err != nil {
		t.Fatalf("the other counters with the old object: %v", err)
	}
}

// The header is a JSON object key through its text form.
func TestQUICLongHeaderText(t *testing.T) {
	for _, h := range []QUICLongHeader{
		{Src: netip.MustParseAddr("203.0.113.7"), DestPort: 443, Version: 0xfaceb002, FirstBits: 0xd0, DCIDLen: 255, SCIDLen: 20},
		{Src: netip.MustParseAddr("2001:db8:c1::"), FirstBits: 0x80, Flags: QUICLongFlagNoSCIDLen},
	} {
		b, err := h.MarshalText()
		if err != nil {
			t.Fatal(err)
		}
		var back QUICLongHeader
		if err := back.UnmarshalText(b); err != nil || back != h {
			t.Fatalf("%s -> %+v, %v; want %+v", b, back, err, h)
		}
	}
	raw, err := json.Marshal(QUICLongCounts{Map: map[QUICLongHeader]uint64{{Src: netip.MustParseAddr("203.0.113.7"), DestPort: 443, Version: 1, FirstBits: 0xc0}: 3}, Sum: 3})
	if err != nil {
		t.Fatalf("json: %v", err)
	}
	var back QUICLongCounts
	if err := json.Unmarshal(raw, &back); err != nil || back.Sum != 3 || len(back.Map) != 1 {
		t.Fatalf("json round trip of %s: %+v, %v", raw, back, err)
	}
	var h QUICLongHeader
	for _, bad := range []string{"", "203.0.113.7", "nowhere|1|1|1|1|1|1", "203.0.113.7|1|1|1|1|1", "203.0.113.7|70000|1|1|1|1|1"} {
		if err := h.UnmarshalText([]byte(bad)); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}
