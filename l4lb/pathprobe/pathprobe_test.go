package pathprobe

import (
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/bpf"

	"github.com/on-keyday/kscale/l4lb/pathprobe/wire"
	"github.com/on-keyday/kscale/stat"
)

var (
	testVIP  = netip.MustParseAddr("192.0.2.10")
	testSelf = Node{Addr: netip.MustParseAddr("198.51.100.254"), MAC: net.HardwareAddr{2, 0, 0, 0, 0, 0xfe}}
	testD1   = Node{Addr: netip.MustParseAddr("198.51.100.11"), MAC: net.HardwareAddr{2, 0, 0, 0, 0, 0x11}}
	testD2   = Node{Addr: netip.MustParseAddr("198.51.100.12"), MAC: net.HardwareAddr{2, 0, 0, 0, 0, 0x12}}
)

// fakeLink keeps what the prober sends. Read blocks until Close.
type fakeLink struct {
	frames   [][]byte
	writeErr error
	closed   chan struct{}
}

func (l *fakeLink) Read([]byte) (int, error) { <-l.closed; return 0, io.EOF }
func (l *fakeLink) Close() error             { close(l.closed); return nil }
func (l *fakeLink) Write(b []byte) (int, error) {
	if l.writeErr != nil {
		return 0, l.writeErr
	}
	l.frames = append(l.frames, b)
	return len(b), nil
}

type bench struct {
	*Prober
	t       *testing.T
	now     time.Time
	targets *Targets
	err     error // of targets
	openErr error
	links   []*fakeLink
}

func newBench(t *testing.T) *bench {
	b := &bench{t: t, now: time.Now(), targets: &Targets{Interface: "eth0", VIP: testVIP, MTU: 1500, Self: testSelf, Dests: []Node{testD1, testD2}}}
	b.Prober = New(func() (*Targets, error) { return b.targets, b.err }, slog.New(slog.DiscardHandler))
	b.open = func(string, uint16) (io.ReadWriteCloser, error) {
		if b.openErr != nil {
			return nil, b.openErr
		}
		l := &fakeLink{closed: make(chan struct{})}
		b.links = append(b.links, l)
		return l, nil
	}
	b.hasAddr = func(netip.Addr) bool { return false }
	return b
}

// next runs a round and returns the frames it sent by destination. The probes of the
// round before are over by then.
func (b *bench) next() map[netip.Addr][]byte {
	b.t.Helper()
	b.now = b.now.Add(time.Hour)
	b.round(b.now)
	out := map[netip.Addr][]byte{}
	if len(b.links) == 0 {
		return out
	}
	l := b.links[len(b.links)-1]
	for _, f := range l.frames {
		out[netip.AddrFrom4(decodeRequest(b.t, f).Outer.Destination)] = f
	}
	l.frames = nil
	return out
}

func decodeRequest(t *testing.T, frame []byte) *wire.Request {
	t.Helper()
	var r wire.Request
	if err := r.DecodeExact(frame); err != nil {
		t.Fatal(err)
	}
	return &r
}

// answer is what a node's kernel makes of the probe; change alters it before the checksum.
func answer(t *testing.T, frame []byte, change func(*wire.Reply)) []byte {
	t.Helper()
	q := decodeRequest(t, frame)
	r := wire.Reply{
		Ethernet: wire.EthernetHeader{Destination: q.Ethernet.Source, Source: q.Ethernet.Destination, EtherType: etherTypeIPv4},
		Ip:       ipv4Header(netip.AddrFrom4(q.Inner.Destination), netip.AddrFrom4(q.Inner.Source), protoICMP, 64, q.Inner.TotalLength),
		Echo:     q.Echo,
	}
	r.Echo.Type, r.Echo.Checksum = icmpEchoReply, 0
	if change != nil {
		change(&r)
	}
	r.Echo.Checksum = internetChecksum(r.Echo.MustAppend(nil))
	return r.MustAppend(nil)
}

// reply gives the prober the answer rtt after the probe was sent.
func (b *bench) reply(frame []byte, rtt time.Duration, change func(*wire.Reply)) {
	b.t.Helper()
	b.mu.Lock()
	sent := b.pending[decodeRequest(b.t, frame).Echo.Sequence].sent
	b.mu.Unlock()
	b.receive(answer(b.t, frame, change), sent.Add(rtt))
}

func (b *bench) stat(d Node) stat.PathProbeStat {
	b.t.Helper()
	all, _ := b.Stat()
	for _, s := range all {
		if s.Dest == d.Addr.String() {
			return s
		}
	}
	b.t.Fatalf("no stat of %s in %+v", d.Addr, all)
	return stat.PathProbeStat{}
}

// TestRequestFrame: the probe is what lb_main sends for a packet of the full MTU.
func TestRequestFrame(t *testing.T) {
	b := newBench(t)
	frame := b.next()[testD1.Addr]
	if len(frame) != ethernetLen+1500 {
		t.Fatalf("frame of %d bytes", len(frame))
	}
	r := decodeRequest(t, frame)
	if r.Ethernet.Destination != [6]byte(testD1.MAC) || r.Ethernet.Source != [6]byte(testSelf.MAC) || r.Ethernet.EtherType != 0x0800 {
		t.Errorf("ethernet %+v", r.Ethernet)
	}
	o, i := r.Outer, r.Inner
	if o.Version() != 4 || o.Ihl() != 5 || o.Tos != 0 || o.TotalLength != 1500 || o.Identification != 0 || !o.DontFragment() ||
		o.MoreFragments() || o.Ttl != 64 || o.Protocol != 4 || o.Source != testSelf.Addr.As4() || o.Destination != testD1.Addr.As4() {
		t.Errorf("outer %+v", o)
	}
	if i.TotalLength != 1480 || i.Protocol != 1 || i.Ttl != 1 || i.Source != testSelf.Addr.As4() || i.Destination != testVIP.As4() {
		t.Errorf("inner %+v", i)
	}
	for name, part := range map[string][]byte{"outer": frame[14:34], "inner": frame[34:54], "icmp": frame[54:]} {
		if internetChecksum(part) != 0 {
			t.Errorf("%s checksum", name)
		}
	}
	if other := decodeRequest(t, b.next()[testD1.Addr]); other.Echo.Challenge == r.Echo.Challenge || other.Echo.Sequence == r.Echo.Sequence {
		t.Error("two probes with the same challenge or sequence number")
	}
	// The XDP program knows the answers by the tag: it is in every probe, at the start of
	// the echo data, and another prober's is another.
	tag := b.Tag()
	for d, f := range b.next() {
		if got := [tagLen]byte(f[54+8:]); got != tag || tag == [tagLen]byte{} {
			t.Errorf("probe to %s begins with %x, the tag is %x", d, got, tag)
		}
	}
	if newBench(t).Tag() == tag {
		t.Error("two probers with the same tag")
	}
}

// TestReplyChecks: only the answer to a probe under way counts, and once.
func TestReplyChecks(t *testing.T) {
	other := netip.MustParseAddr("203.0.113.5").As4()
	for name, change := range map[string]func(*wire.Reply){
		"challenge":   func(r *wire.Reply) { r.Echo.Challenge[15] ^= 1 },
		"identifier":  func(r *wire.Reply) { r.Echo.Identifier++ },
		"sequence":    func(r *wire.Reply) { r.Echo.Sequence += 100 },
		"type":        func(r *wire.Reply) { r.Echo.Type = icmpEcho },
		"source":      func(r *wire.Reply) { r.Ip.Source = other },
		"destination": func(r *wire.Reply) { r.Ip.Destination = other },
		"fragment":    func(r *wire.Reply) { r.Ip.SetMoreFragments(true) },
		"protocol":    func(r *wire.Reply) { r.Ip.Protocol = 17 },
		"length":      func(r *wire.Reply) { r.Echo.Padding = r.Echo.Padding[4:]; r.Ip.TotalLength -= 4 },
		"cut":         func(r *wire.Reply) { r.Echo.Padding = r.Echo.Padding[4:] },
	} {
		t.Run(name, func(t *testing.T) {
			b := newBench(t)
			b.reply(b.next()[testD1.Addr], time.Millisecond, change)
			b.next()
			if s := b.stat(testD1); s.SentTotal != 1 || s.LostTotal != 1 || s.LastSuccess != 0 {
				t.Errorf("counted: %+v", s)
			}
		})
	}

	// The answers are given at the rtt they claim: at b.now every one of them is an hour
	// old, and the prober would drop it as late before it sees what is wrong with it.
	b := newBench(t)
	frame := b.next()[testD1.Addr]
	b.mu.Lock()
	sent := b.pending[decodeRequest(b.t, frame).Echo.Sequence].sent
	b.mu.Unlock()
	corrupt := answer(t, frame, nil)
	corrupt[len(corrupt)-1] ^= 1
	b.receive(corrupt, sent.Add(time.Millisecond))
	for _, short := range [][]byte{nil, corrupt[:20], corrupt[:60]} {
		b.receive(short, sent.Add(time.Millisecond))
	}
	if s := b.stat(testD1); s.SentTotal != 0 {
		t.Fatalf("a corrupt reply counted: %+v", s)
	}
	b.reply(frame, 2*time.Millisecond, nil)
	b.receive(append(answer(t, frame, nil), 0, 0), sent.Add(3*time.Millisecond)) // again, with padding
	if s := b.stat(testD1); s.SentTotal != 1 || s.LostTotal != 0 || s.State != StateReachable || s.ProbeRTT != 2*time.Millisecond || s.LastSuccess == 0 {
		t.Fatalf("the answer: %+v", s)
	}
}

// TestLateReply: an answer after the timeout is a loss.
func TestLateReply(t *testing.T) {
	b := newBench(t)
	b.reply(b.next()[testD1.Addr], timeout, nil)
	b.next()
	if s := b.stat(testD1); s.SentTotal != 1 || s.LostTotal != 1 {
		t.Fatalf("%+v", s)
	}
}

// TestLossSettledByNextRound: a loss is known when the next probe leaves, so that the
// results are in the order of the probes.
func TestLossSettledByNextRound(t *testing.T) {
	b := newBench(t)
	b.round(time.Now())
	b.round(time.Now().Add(Interval - 50*time.Millisecond)) // a tick that is early
	if s := b.stat(testD1); s.LostTotal != 1 {
		t.Fatalf("%+v", s)
	}
}

// TestPairsApart: the pair whose probes are lost becomes unreachable after three, the
// other one stays, and one answer brings it back.
func TestPairsApart(t *testing.T) {
	b := newBench(t)
	round := func(d1 bool) {
		sent := b.next()
		b.reply(sent[testD2.Addr], 4*time.Millisecond, nil)
		if d1 {
			b.reply(sent[testD1.Addr], 2*time.Millisecond, nil)
		}
	}
	round(false)
	if s := b.stat(testD1); s.State != StateUnknown {
		t.Fatalf("before anything is known: %+v", s)
	}
	round(false)
	round(false)
	if s := b.stat(testD1); s.State != StateUnknown {
		t.Fatalf("after 2 lost: %+v", s)
	}
	round(false)
	if s := b.stat(testD1); s.State != StateUnreachable || s.LostTotal != 3 || s.Loss != 1 || s.ProbeRTT != 0 || s.LastSuccess != 0 {
		t.Fatalf("after 3 lost: %+v", s)
	}
	if s := b.stat(testD2); s.State != StateReachable || s.LostTotal != 0 || s.Loss != 0 || s.ProbeRTT != 4*time.Millisecond {
		t.Fatalf("the other pair: %+v", s)
	}
	round(true) // the 4th loss, then an answer
	if s := b.stat(testD1); s.State != StateReachable || s.LostTotal != 4 || s.SentTotal != 5 || s.Loss != 0.8 || s.ProbeRTT != 2*time.Millisecond {
		t.Fatalf("back: %+v", s)
	}
	round(false)
	round(true) // one loss does not make it unreachable
	if s := b.stat(testD1); s.State != StateReachable {
		t.Fatalf("after one loss: %+v", s)
	}
	for range window + 5 {
		round(true)
	}
	if s := b.stat(testD1); s.Loss != 0 || s.LostTotal != 5 {
		t.Fatalf("losses older than the window: %+v", s)
	}
}

// TestPathChange: what was measured on another path is dropped, with the probes under
// way; so is a destination that is gone.
func TestPathChange(t *testing.T) {
	b := newBench(t)
	b.reply(b.next()[testD1.Addr], time.Millisecond, nil)
	for range 4 {
		b.next()
	}
	if s := b.stat(testD1); s.State != StateUnreachable || s.LastSuccess == 0 {
		t.Fatalf("%+v", s)
	}
	old := b.next()[testD1.Addr]
	moved := testD1
	moved.MAC = net.HardwareAddr{2, 0, 0, 0, 1, 0x11}
	b.targets.Dests = []Node{moved}
	b.Prober.mu.Lock()
	for seq, p := range b.pending { // keep the round from settling them first
		p.sent = b.now.Add(time.Hour)
		b.pending[seq] = p
	}
	b.Prober.mu.Unlock()
	b.next()
	b.receive(answer(t, old, nil), time.Now())
	if s := b.stat(testD1); s.State != StateUnknown || s.Loss != 0 || s.LastSuccess != 0 {
		t.Fatalf("after the path changed: %+v", s)
	}
	if all, _ := b.Stat(); len(all) != 1 {
		t.Fatalf("a destination that is gone: %+v", all)
	}
	if len(b.pending) != 1 {
		t.Fatalf("%d probes under way, want 1", len(b.pending))
	}
}

// TestNotProbing: while nothing can be sent there is a reason and no old result.
func TestNotProbing(t *testing.T) {
	problem := func(b *bench, want string, pairs int) {
		t.Helper()
		all, got := b.Stat()
		if len(all) != pairs || (got == "") != (want == "") || !strings.Contains(got, want) {
			t.Fatalf("%d pairs, problem %q; want %d, %q", len(all), got, pairs, want)
		}
	}
	b := newBench(t)
	b.next()
	problem(b, "", 2)

	targets := b.targets
	b.targets = nil
	b.next()
	problem(b, "", 0)
	b.targets, b.err = targets, errors.New("no VIP")
	b.next()
	problem(b, "no VIP", 0)
	b.err, b.openErr = nil, errors.New("operation not permitted")
	b.next()
	problem(b, "operation not permitted", 0)

	b.openErr = nil
	b.hasAddr = func(a netip.Addr) bool { return a == testVIP }
	b.next()
	problem(b, "has the VIP", 0)
	b.hasAddr = func(netip.Addr) bool { return false }

	// Sending fails: a loss, and the reason.
	b.next()
	b.links[len(b.links)-1].writeErr = errors.New("message too long")
	for range 4 {
		b.next()
	}
	problem(b, "message too long", 2)
	if s := b.stat(testD1); s.State != StateUnreachable {
		t.Fatalf("%+v", s)
	}

	// The front itself, and one that is no IPv4 path, are not probed.
	b = newBench(t)
	b.targets.Dests = []Node{testSelf, testD1, {Addr: netip.MustParseAddr("2001:db8::1"), MAC: testD2.MAC}}
	b.next()
	problem(b, "not IPv4", 1)
	b.targets.MTU = 60
	b.next()
	problem(b, "MTU 60", 0)
}

// TestPauseKeepsCounts: a socket that cannot be opened any more drops the results of the
// last probes but keeps what was counted of each destination, and the probes go on from
// there. A problem that lasts a second would else make the totals begin again at 0.
func TestPauseKeepsCounts(t *testing.T) {
	b := newBench(t)
	round := func(answerD2 bool) {
		t.Helper()
		sent := b.next()
		b.reply(sent[testD1.Addr], time.Millisecond, nil)
		if answerD2 {
			b.reply(sent[testD2.Addr], 2*time.Millisecond, nil)
		}
	}
	round(true)
	round(true)
	before1, before2 := b.stat(testD1), b.stat(testD2)
	if before1.State != StateReachable || before1.SentTotal != 2 || before1.LostTotal != 0 ||
		before1.LastSuccess == 0 || before1.ProbeRTT == 0 {
		t.Fatalf("before: %+v", before1)
	}
	if before2.State != StateReachable || before2.SentTotal != 2 || before2.LostTotal != 0 || before2.LastSuccess == 0 {
		t.Fatalf("before: %+v", before2)
	}

	// The socket is gone and a new one cannot be opened.
	last := b.links[len(b.links)-1]
	close(last.closed) // Read fails
	for end := time.Now().Add(5 * time.Second); !b.link.ended.Load(); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the reader goes on")
		}
	}
	last.closed = make(chan struct{}) // for Close
	b.openErr = errors.New("operation not permitted")
	b.next()
	if len(b.pending) != 0 {
		t.Fatalf("%d probes under way while nothing can be sent", len(b.pending))
	}
	after1, after2 := b.stat(testD1), b.stat(testD2)
	for _, s := range []stat.PathProbeStat{after1, after2} {
		if s.State != StateUnknown || s.Loss != 0 || s.ProbeRTT != 0 {
			t.Errorf("the last results are not dropped: %+v", s)
		}
	}
	if after1.SentTotal != before1.SentTotal || after1.LostTotal != before1.LostTotal || after1.LastSuccess != before1.LastSuccess {
		t.Errorf("paused: %+v, want the counts of %+v", after1, before1)
	}
	if after2.SentTotal != before2.SentTotal || after2.LostTotal != before2.LostTotal || after2.LastSuccess != before2.LastSuccess {
		t.Errorf("paused: %+v, want the counts of %+v", after2, before2)
	}

	// The socket opens again: the counts go on from where they were.
	b.openErr = nil
	round(false) // what D2 does not answer settles as lost
	b.next()
	got1, got2 := b.stat(testD1), b.stat(testD2)
	if got1.SentTotal != before1.SentTotal+1 || got1.LostTotal != 0 || got1.State != StateReachable || got1.LastSuccess < before1.LastSuccess {
		t.Errorf("D1 goes on: %+v, want %d sent of %+v", got1, before1.SentTotal+1, before1)
	}
	if got2.SentTotal != before2.SentTotal+1 || got2.LostTotal != 1 || got2.LastSuccess != before2.LastSuccess {
		t.Errorf("D2 goes on: %+v, want %d sent and 1 lost of %+v", got2, before2.SentTotal+1, before2)
	}
}

// TestReopen: a socket that failed is replaced.
func TestReopen(t *testing.T) {
	b := newBench(t)
	b.next()
	close(b.links[0].closed) // Read fails
	for end := time.Now().Add(5 * time.Second); !b.link.ended.Load(); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the reader goes on")
		}
	}
	b.links[0].closed = make(chan struct{}) // for Close
	if sent := b.next(); len(b.links) != 2 || len(sent) != 2 {
		t.Fatalf("%d sockets, %d probes", len(b.links), len(sent))
	}
}

// TestReplyFilter runs the socket's filter on frames.
func TestReplyFilter(t *testing.T) {
	b := newBench(t)
	frame := b.next()[testD1.Addr]
	accepts := func(id uint16, frame []byte) bool {
		t.Helper()
		filter, err := replyFilter(id)
		if err != nil {
			t.Fatal(err)
		}
		var prog []bpf.Instruction
		for _, f := range filter {
			prog = append(prog, bpf.RawInstruction{Op: f.Code, Jt: f.Jt, Jf: f.Jf, K: f.K}.Disassemble())
		}
		vm, err := bpf.NewVM(prog)
		if err != nil {
			t.Fatal(err)
		}
		n, err := vm.Run(frame)
		if err != nil {
			t.Fatal(err)
		}
		return n > 0
	}
	if !accepts(b.id, answer(t, frame, nil)) {
		t.Error("the answer is refused")
	}
	if accepts(b.id+1, answer(t, frame, nil)) {
		t.Error("another identifier is accepted")
	}
	for name, change := range map[string]func(*wire.Reply){
		"udp":      func(r *wire.Reply) { r.Ip.Protocol = 17 },
		"request":  func(r *wire.Reply) { r.Echo.Type = icmpEcho },
		"fragment": func(r *wire.Reply) { r.Ip.SetFragmentOffset(8) },
	} {
		if accepts(b.id, answer(t, frame, change)) {
			t.Errorf("%s is accepted", name)
		}
	}
}
