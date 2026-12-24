package l4lbdrv

import (
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"github.com/on-keyday/kscale/bgp/bfd/wire"
)

var (
	bfdPeer  = netip.MustParseAddr("198.51.100.1")
	bfdLocal = netip.MustParseAddr("198.51.100.254")
	bfdMAC   = net.HardwareAddr{0, 0, 0x5e, 0, 0x53, 0x01}
)

const bfdRouterDiscr = 0x0a0b0c0d

// bfdPkt is one BFD packet of the router. The zero value of a field is the valid one for
// the session.
type bfdPkt struct {
	sta         wire.State
	poll, final bool
	your        uint32 // default: the node's, once it is known
	noYour      bool
	txMs, rxMs  uint32 // default 100
	edit        func(*wire.Control)

	src, dst netip.Addr
	ttl      uint8
	port     uint16
	flags    layers.IPv4Flag
	options  bool // IP options that read as a UDP header to the BFD port
	trailer  int  // bytes in the datagram behind the BFD packet
	cut      int  // bytes cut off the end of the frame
}

// bfdLB is the program with a BFD session, and the router's side of it.
type bfdLB struct {
	*flowLB
	node uint32 // the node's discriminator, as it said it
	port uint16 // and its source port
}

func newBFDLB(t *testing.T) *bfdLB {
	b := &bfdLB{flowLB: newFlowLB(t)}
	b.declare(BFDSession{Peer: bfdPeer, Local: bfdLocal, Interval: 100 * time.Millisecond, DetectMult: 3})
	return b
}

func (b *bfdLB) declare(s BFDSession) {
	b.t.Helper()
	if err := b.lb.UpdateBFD(s); err != nil {
		b.t.Fatal(err)
	}
}

func (b *bfdLB) frame(p bfdPkt) []byte {
	b.t.Helper()
	def := func(v *uint32, d uint32) {
		if *v == 0 {
			*v = d
		}
	}
	if !p.noYour {
		def(&p.your, b.node)
	}
	def(&p.txMs, 100)
	def(&p.rxMs, 100)
	c := &wire.Control{DetectMult: 3, Length: 24, MyDiscriminator: bfdRouterDiscr, YourDiscriminator: p.your,
		DesiredMinTxInterval: p.txMs * 1000, RequiredMinRxInterval: p.rxMs * 1000}
	c.SetVersion(1)
	c.SetSta(p.sta)
	c.SetPoll(p.poll)
	c.SetFinal(p.final)
	if p.edit != nil {
		p.edit(c)
	}
	if !p.src.IsValid() {
		p.src = bfdPeer
	}
	if !p.dst.IsValid() {
		p.dst = bfdLocal
	}
	if p.ttl == 0 {
		p.ttl = 255
	}
	if p.port == 0 {
		p.port = 3784
	}
	ip := &layers.IPv4{SrcIP: p.src.AsSlice(), DstIP: p.dst.AsSlice(), Version: 4, TTL: p.ttl, Protocol: layers.IPProtocolUDP, Flags: p.flags}
	if p.options {
		ip.Options = []layers.IPv4Option{{OptionType: 1}, {OptionType: 1}, {OptionType: 1}, {OptionType: 1}}
	}
	udp := &layers.UDP{SrcPort: 50000, DstPort: layers.UDPPort(p.port)}
	_ = udp.SetNetworkLayerForChecksum(ip)
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true},
		&layers.Ethernet{SrcMAC: bfdMAC, DstMAC: b.cfg.Dests[0].HardwareAddr, EthernetType: layers.EthernetTypeIPv4},
		ip, udp, gopacket.Payload(append(c.MustEncodeCopy(nil), make([]byte, p.trailer)...))); err != nil {
		b.t.Fatal(err)
	}
	if p.options {
		binary.BigEndian.PutUint16(buf.Bytes()[14+20+2:], p.port)
	}
	return buf.Bytes()[:len(buf.Bytes())-p.cut]
}

// send gives the program p and returns the verdict and, for XDP_TX, the answer, whose
// headers it checks.
func (b *bfdLB) send(p bfdPkt) (uint32, *wire.Control) {
	b.t.Helper()
	ret, out, err := b.lb.bindings.LBMain.Test(b.frame(p))
	if err != nil {
		b.t.Fatal(err)
	}
	if ret != XDP_TX {
		return ret, nil
	}
	pkt := gopacket.NewPacket(out, layers.LayerTypeEthernet, gopacket.Default)
	eth := pkt.Layer(layers.LayerTypeEthernet).(*layers.Ethernet)
	ip := pkt.Layer(layers.LayerTypeIPv4).(*layers.IPv4)
	udp := pkt.Layer(layers.LayerTypeUDP).(*layers.UDP)
	if eth.DstMAC.String() != bfdMAC.String() || eth.SrcMAC.String() != b.cfg.Dests[0].HardwareAddr.String() {
		b.t.Fatalf("answer from %v to %v", eth.SrcMAC, eth.DstMAC)
	}
	if !ip.SrcIP.Equal(bfdLocal.AsSlice()) || !ip.DstIP.Equal(bfdPeer.AsSlice()) || ip.TTL != 255 || ip.Length != 52 {
		b.t.Fatalf("answer's IP header %+v", ip)
	}
	if udp.DstPort != 3784 || udp.SrcPort < 49152 || udp.Length != 32 {
		b.t.Fatalf("answer's UDP header %+v", udp)
	}
	if b.port != 0 && b.port != uint16(udp.SrcPort) {
		b.t.Fatalf("source port changed: %d, was %d", udp.SrcPort, b.port)
	}
	b.port = uint16(udp.SrcPort)
	sum := func(bs []byte, s uint32) uint16 {
		for ; len(bs) >= 2; bs = bs[2:] {
			s += uint32(binary.BigEndian.Uint16(bs))
		}
		for s>>16 != 0 {
			s = s>>16 + s&0xffff
		}
		return uint16(s)
	}
	if s := sum(out[14:34], 0); s != 0xffff {
		b.t.Fatalf("answer's IP checksum is wrong (%#x)", s)
	}
	if s := sum(out[26:66], 17+32); s != 0xffff {
		b.t.Fatalf("answer's UDP checksum is wrong (%#x)", s)
	}
	c := &wire.Control{}
	if err := c.DecodeExact(out[42:66]); err != nil {
		b.t.Fatal(err)
	}
	if c.Version() != 1 || c.Length != 24 || c.DetectMult != 3 || c.MyDiscriminator == 0 || c.YourDiscriminator != bfdRouterDiscr ||
		c.RequiredMinEchoRxInterval != 0 || !c.ControlPlaneIndependent() || c.AuthenticationPresent() || c.Demand() || c.Multipoint() || (c.Poll() && c.Final()) {
		b.t.Fatalf("answer %+v", c)
	}
	b.node = c.MyDiscriminator
	return ret, c
}

// answer is send for a packet that must be answered with the state want.
func (b *bfdLB) answer(p bfdPkt, want wire.State) *wire.Control {
	b.t.Helper()
	ret, c := b.send(p)
	if ret != XDP_TX || c.Sta() != want {
		b.t.Fatalf("%+v: verdict %s, answer %+v; want state %v", p, XdpRetValToString(ret), c, want)
	}
	return c
}

// up does the handshake as a router does it, ending with its Poll for the fast rate.
func (b *bfdLB) up() {
	b.t.Helper()
	b.node = 0
	if c := b.answer(bfdPkt{sta: wire.State_Down, txMs: 1000}, wire.State_Init); c.DesiredMinTxInterval < 1000000 {
		b.t.Fatalf("not Up, but Desired Min TX Interval %d us (RFC 5880 6.8.3: at least a second)", c.DesiredMinTxInterval)
	}
	c := b.answer(bfdPkt{sta: wire.State_Up, poll: true}, wire.State_Up)
	if !c.Final() || c.DesiredMinTxInterval != 100000 || c.RequiredMinRxInterval != 100000 {
		b.t.Fatalf("answer to the Poll: %+v", c)
	}
	if st := b.status(); !st.Up || st.Detect != 300*time.Millisecond {
		b.t.Fatalf("after the handshake: %+v", st)
	}
}

func (b *bfdLB) status() BFDStatus {
	b.t.Helper()
	st, err := b.lb.BFDStatus()
	if err != nil {
		b.t.Fatal(err)
	}
	return st
}

// TestL4LBBFDHandshake: Down, Init, Up from the router's side in both orders of RFC 5880
// 6.8.6, the router's Down, and a session that both sides start over.
func TestL4LBBFDHandshake(t *testing.T) {
	b := newBFDLB(t)
	if st := b.status(); st != (BFDStatus{}) {
		t.Fatalf("before any packet: %+v", st)
	}
	b.up()
	// The router lost the session (it restarted): Down, and up again.
	b.answer(bfdPkt{sta: wire.State_Down, noYour: true}, wire.State_Down)
	if st := b.status(); st.Up || st.Downs != 1 {
		t.Fatalf("after the router's Down: %+v", st)
	}
	b.answer(bfdPkt{sta: wire.State_Down}, wire.State_Init)
	b.answer(bfdPkt{sta: wire.State_Init}, wire.State_Up)
	// AdminDown is no failure.
	if c := b.answer(bfdPkt{sta: wire.State_AdminDown}, wire.State_Down); c.Diag() != wire.Diag_NeighborSignaledDown {
		t.Fatalf("diag %v", c.Diag())
	}
	if st := b.status(); st.Up || !st.AdminDown || st.Downs != 1 {
		t.Fatalf("after the router's AdminDown: %+v", st)
	}
}

// TestL4LBBFDDetection: nothing from the router for the detection time: the agent sees
// it without another packet, and the router's next packet is answered with Down, which
// makes it start over.
func TestL4LBBFDDetection(t *testing.T) {
	b := newBFDLB(t)
	b.up()
	time.Sleep(150 * time.Millisecond)
	b.answer(bfdPkt{sta: wire.State_Up}, wire.State_Up) // within the 300 ms
	time.Sleep(350 * time.Millisecond)
	if st := b.status(); st.Up || !st.Expired || st.Downs != 0 {
		t.Fatalf("after the detection time: %+v", st)
	}
	if c := b.answer(bfdPkt{sta: wire.State_Up}, wire.State_Down); c.Diag() != wire.Diag_DetectionTimeExpired {
		t.Fatalf("diag %v", c.Diag())
	}
	if st := b.status(); st.Up || st.Expired || st.Downs != 1 {
		t.Fatalf("after the late packet: %+v", st)
	}
	b.up()
}

// TestL4LBBFDDiscards: what RFC 5880 6.8.6 and RFC 5881 5 discard neither gets an answer
// nor counts as a sign of life or changes the state; what is not of the session goes on
// to the kernel.
func TestL4LBBFDDiscards(t *testing.T) {
	b := newBFDLB(t)
	b.up()
	before := b.rawState()
	discards := map[string]bfdPkt{
		"TTL 254":                    {sta: wire.State_Down, ttl: 254},
		"another discriminator":      {sta: wire.State_Down, your: b.node + 1},
		"Up without a discriminator": {sta: wire.State_Up, noYour: true},
		"Init without one":           {sta: wire.State_Init, noYour: true},
		"no discriminator of its own": {sta: wire.State_Down, edit: func(c *wire.Control) {
			c.MyDiscriminator = 0
		}},
		"version 0":             {sta: wire.State_Down, edit: func(c *wire.Control) { c.SetVersion(0) }},
		"length 23":             {sta: wire.State_Down, edit: func(c *wire.Control) { c.Length = 23 }},
		"length past the end":   {sta: wire.State_Down, edit: func(c *wire.Control) { c.Length = 25 }},
		"detect multiplier 0":   {sta: wire.State_Down, edit: func(c *wire.Control) { c.DetectMult = 0 }},
		"multipoint":            {sta: wire.State_Down, edit: func(c *wire.Control) { c.SetMultipoint(true) }},
		"authentication":        {sta: wire.State_Down, edit: func(c *wire.Control) { c.SetAuthenticationPresent(true) }},
		"a frame cut short":     {sta: wire.State_Down, cut: 1},
		"a frame without a BFD": {sta: wire.State_Down, cut: 24},
	}
	for name, p := range discards {
		if ret, _ := b.send(p); ret != XDP_DROP {
			t.Errorf("%s: verdict %s, want XDP_DROP", name, XdpRetValToString(ret))
		}
	}
	after := b.rawState()
	if n := after.Discarded - before.Discarded; int(n) != len(discards) {
		t.Errorf("%d discards counted, want %d", n, len(discards))
	}
	after.Discarded = before.Discarded
	if after != before {
		t.Errorf("the state changed:\n%+v, was\n%+v", after, before)
	}

	for name, p := range map[string]bfdPkt{
		"another host":   {sta: wire.State_Down, src: netip.MustParseAddr("198.51.100.2")},
		"to another one": {sta: wire.State_Down, dst: netip.MustParseAddr("198.51.100.3")},
		"another port":   {sta: wire.State_Down, port: 3785},
		"a fragment":     {sta: wire.State_Down, flags: layers.IPv4MoreFragments},
		"IP options":     {sta: wire.State_Down, options: true},
	} {
		if ret, _ := b.send(p); ret != XDP_PASS {
			t.Errorf("%s: verdict %s, want XDP_PASS", name, XdpRetValToString(ret))
		}
	}
	// A longer datagram is fine; the answer is of the plain length.
	time.Sleep(60 * time.Millisecond)
	b.answer(bfdPkt{sta: wire.State_Up, trailer: 8}, wire.State_Up)
}

func (b *bfdLB) rawState() (st bfdState) {
	b.t.Helper()
	if err := b.lb.bindings.BFDState.Lookup(uint32(0), &st); err != nil {
		b.t.Fatal(err)
	}
	return st
}

// TestL4LBBFDRate: packets are answered at the rate RFC 5880 6.8.7 allows, and the
// intervals sent never promise the router more packets than its own ones fetch.
func TestL4LBBFDRate(t *testing.T) {
	b := newBFDLB(t)
	b.up()
	if ret, _ := b.send(bfdPkt{sta: wire.State_Up}); ret != XDP_DROP {
		t.Errorf("a packet right after the last: verdict %s, want no answer", XdpRetValToString(ret))
	}
	b.answer(bfdPkt{sta: wire.State_Up, poll: true}, wire.State_Up) // a Poll always
	time.Sleep(60 * time.Millisecond)
	if ret, _ := b.send(bfdPkt{sta: wire.State_Up, final: true}); ret != XDP_DROP {
		t.Error("a Final was answered")
	}
	// The router wants at most one per 400 ms: a packet 60 ms on gets none.
	time.Sleep(60 * time.Millisecond)
	if ret, _ := b.send(bfdPkt{sta: wire.State_Up, rxMs: 400}); ret != XDP_DROP {
		t.Error("answered sooner than the router's Required Min RX Interval")
	}
	// The router sends more slowly than the node's interval.
	c := b.answer(bfdPkt{sta: wire.State_Up, txMs: 500, poll: true}, wire.State_Up)
	if c.DesiredMinTxInterval != 500000 {
		t.Errorf("Desired Min TX Interval %d us to a router that sends every 500 ms", c.DesiredMinTxInterval)
	}
	if st := b.status(); st.Detect != 1500*time.Millisecond {
		t.Errorf("detection time %v, want 1.5s", st.Detect)
	}
}

// TestL4LBBFDIntervalChange: a shorter interval declared while Up is announced by a Poll
// Sequence, and shortens the detection time only once the router has confirmed it (RFC
// 5880 6.8.3): until then the router sends at the old pace.
func TestL4LBBFDIntervalChange(t *testing.T) {
	b := newBFDLB(t)
	s := *b.lb.cfg.BFD
	s.Interval = 400 * time.Millisecond
	b.declare(s)
	b.answer(bfdPkt{sta: wire.State_Down}, wire.State_Init)
	b.answer(bfdPkt{sta: wire.State_Up, poll: true}, wire.State_Up)
	if st := b.status(); st.Detect != 1200*time.Millisecond {
		t.Fatalf("detection time %v, want 1.2s", st.Detect)
	}
	s.Interval = 100 * time.Millisecond
	b.declare(s)
	time.Sleep(300 * time.Millisecond)
	c := b.answer(bfdPkt{sta: wire.State_Up}, wire.State_Up)
	if !c.Poll() || c.RequiredMinRxInterval != 100000 {
		t.Fatalf("no Poll with the new interval: %+v", c)
	}
	if st := b.status(); st.Detect != 1200*time.Millisecond {
		t.Fatalf("before the Final: detection time %v, want 1.2s", st.Detect)
	}
	if ret, _ := b.send(bfdPkt{sta: wire.State_Up, final: true}); ret != XDP_DROP {
		t.Fatalf("Final: verdict %s", XdpRetValToString(ret))
	}
	if st := b.status(); !st.Up || st.Detect != 300*time.Millisecond {
		t.Fatalf("after the Final: %+v", st)
	}
	time.Sleep(80 * time.Millisecond)
	if c := b.answer(bfdPkt{sta: wire.State_Up}, wire.State_Up); c.Poll() {
		t.Fatal("still polling after the Final")
	}
}

// TestL4LBBFDSurvivesRestart: the agent goes away with its program attached and a new one
// builds its own; it has not been told of a session yet. The router's session goes on,
// with the same discriminator, and the declaration that arrives later changes nothing.
func TestL4LBBFDSurvivesRestart(t *testing.T) {
	b := newBFDLB(t)
	b.up()
	node, declared, old := b.node, *b.lb.cfg.BFD, b.lb
	next := *b.cfg
	next.BFD = nil
	b.cfg = &next
	b.start()
	// Nothing was sent during the load, which can take longer than the detection time. On
	// an interface the old program answers until it is replaced: bring the session up on
	// it again, as the new one is ready.
	time.Sleep(350 * time.Millisecond)
	b.lb, old = old, b.lb
	b.up()
	downs := b.status().Downs // the time without a program to send to
	b.lb, old = old, b.lb
	if err := old.Release(); err != nil {
		t.Fatal(err)
	}
	if c := b.answer(bfdPkt{sta: wire.State_Up, poll: true}, wire.State_Up); c.MyDiscriminator != node {
		t.Fatalf("discriminator %#x, was %#x", c.MyDiscriminator, node)
	}
	b.declare(declared)
	if c := b.answer(bfdPkt{sta: wire.State_Up, poll: true}, wire.State_Up); c.MyDiscriminator != node {
		t.Fatalf("after the declaration: discriminator %#x, was %#x", c.MyDiscriminator, node)
	}
	if st := b.status(); !st.Up || st.Downs != downs {
		t.Fatalf("%+v", st)
	}
	// Another router is another session.
	declared.Peer = netip.MustParseAddr("198.51.100.2")
	b.declare(declared)
	if ret, _ := b.send(bfdPkt{sta: wire.State_Up}); ret != XDP_PASS {
		t.Fatalf("the old router: verdict %s, want XDP_PASS", XdpRetValToString(ret))
	}
	if st := b.status(); st != (BFDStatus{}) {
		t.Fatalf("new session: %+v", st)
	}
}

// TestL4LBBFDTurnedOff: with the session no longer declared the router is told AdminDown,
// not left to time out; declared again, it comes up again.
func TestL4LBBFDTurnedOff(t *testing.T) {
	b := newBFDLB(t)
	b.up()
	on := *b.lb.cfg.BFD
	b.declare(BFDSession{})
	if c := b.answer(bfdPkt{sta: wire.State_Up}, wire.State_AdminDown); c.Diag() != wire.Diag_AdministrativelyDown {
		t.Fatalf("diag %v", c.Diag())
	}
	if st := b.status(); st.Up || st.Downs != 0 {
		t.Fatalf("%+v", st)
	}
	b.declare(on)
	b.answer(bfdPkt{sta: wire.State_Down}, wire.State_Init)
	b.answer(bfdPkt{sta: wire.State_Up}, wire.State_Up)
}

// TestL4LBBFDNeverDeclared: without a session BFD packets go to the kernel.
func TestL4LBBFDNeverDeclared(t *testing.T) {
	b := &bfdLB{flowLB: newFlowLB(t)}
	b.declare(BFDSession{})
	if ret, _ := b.send(bfdPkt{sta: wire.State_Down}); ret != XDP_PASS {
		t.Fatalf("verdict %s, want XDP_PASS", XdpRetValToString(ret))
	}
}

func TestBFDLayout(t *testing.T) {
	if n := unsafe.Sizeof(bfdConfig{}); n != bfdConfigSize {
		t.Errorf("bfdConfig is %d bytes, lb.c's is %d", n, bfdConfigSize)
	}
	if n := unsafe.Sizeof(bfdState{}); n != bfdStateSize {
		t.Errorf("bfdState is %d bytes, lb.c's is %d", n, bfdStateSize)
	}
}

func TestBFDSessionNext(t *testing.T) {
	s := BFDSession{Peer: bfdPeer, Local: bfdLocal, Interval: 300 * time.Millisecond, DetectMult: 3}
	a, err := s.next(bfdConfig{})
	if err != nil || a.Mode != bfdModeOn || a.MyDiscr == [4]byte{} || a.IntervalUs != 300000 || binary.BigEndian.Uint16(a.SrcPort[:]) < 49152 {
		t.Fatalf("%+v, %v", a, err)
	}
	s.Interval = 200 * time.Millisecond
	if b, _ := s.next(a); b.MyDiscr != a.MyDiscr || b.SrcPort != a.SrcPort || b.IntervalUs != 200000 {
		t.Errorf("another interval: %+v, was %+v; want the same session", b, a)
	}
	other := s
	other.Local = netip.MustParseAddr("198.51.100.253")
	if b, _ := other.next(a); b.MyDiscr == a.MyDiscr {
		t.Error("another address kept the discriminator")
	}
	off, _ := BFDSession{}.next(a)
	if off.Mode != bfdModeAdminDown || off.PeerIP != a.PeerIP || off.MyDiscr != a.MyDiscr {
		t.Errorf("turned off: %+v", off)
	}
	if never, _ := (BFDSession{}).next(bfdConfig{}); never != (bfdConfig{}) {
		t.Errorf("never declared: %+v", never)
	}
}

func TestStandInBFDMaps(t *testing.T) {
	spec := &ebpf.CollectionSpec{Maps: map[string]*ebpf.MapSpec{}}
	if !standInBFDMaps(spec) || spec.Maps[bfdConfigMapName] == nil || spec.Maps[bfdStateMapName] == nil {
		t.Fatalf("no stand-ins: %v", spec.Maps)
	}
	own := &ebpf.CollectionSpec{Maps: map[string]*ebpf.MapSpec{
		bfdConfigMapName: {KeySize: 4, ValueSize: bfdConfigSize}, bfdStateMapName: {KeySize: 4, ValueSize: bfdStateSize}}}
	if standInBFDMaps(own) {
		t.Fatal("an object with the maps was taken for one without")
	}
	own.Maps[bfdStateMapName].ValueSize++
	if !standInBFDMaps(own) {
		t.Fatal("maps of another layout would be written")
	}
}
