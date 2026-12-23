package capture

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net/netip"
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// The BPF tests drive the real programs through BPF_PROG_TEST_RUN: craft a
// frame, run it, check the verdict, the counters and the ring buffer. Loading
// needs CAP_BPF, so they skip when unprivileged or when the object is not built
// (make -C observer/capture/c); run the compiled test binary in a privileged
// container to exercise them.

const objPath = "c/capture.o"

// tcxNext is TCX_NEXT (-1) as BPF_PROG_TEST_RUN reports it.
const tcxNext = 0xffffffff

var (
	watched4   = netip.MustParsePrefix("203.0.113.0/24")
	watched6   = netip.MustParsePrefix("2001:db8:1::/48")
	in4        = netip.MustParseAddr("203.0.113.7")
	in6        = netip.MustParseAddr("2001:db8:1::5")
	out4       = netip.MustParseAddr("198.51.100.1")
	out6       = netip.MustParseAddr("2001:db8:2::5")
	lb4        = netip.MustParseAddr("198.51.100.9")
	node4      = netip.MustParseAddr("198.51.100.20")
	node6      = netip.MustParseAddr("2001:db8:ff::20")
	ethertype4 = uint16(0x0800)
	ethertype6 = uint16(0x86dd)
)

func loadForTest(t *testing.T, cfg Config) *Capture {
	t.Helper()
	if _, err := os.Stat(objPath); err != nil {
		t.Skipf("%s not built (make -C observer/capture/c)", objPath)
	}
	c, err := Load(objPath, cfg)
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			t.Skipf("needs CAP_BPF: %v", err)
		}
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	if err := c.SetWatchlist([]netip.Prefix{watched4, watched6}); err != nil {
		t.Fatal(err)
	}
	return c
}

func eth(ethertype uint16, payload []byte) []byte {
	e := make([]byte, 14, 14+len(payload))
	copy(e[0:], []byte{0x02, 0, 0, 0, 0, 0x01})
	copy(e[6:], []byte{0x02, 0, 0, 0, 0, 0x02})
	binary.BigEndian.PutUint16(e[12:], ethertype)
	return append(e, payload...)
}

// ipv4 builds an IPv4 header (no options) + payload. fragOff is the fragment
// offset in 8-byte units.
func ipv4(src, dst netip.Addr, proto byte, fragOff uint16, payload []byte) []byte {
	h := make([]byte, 20, 20+len(payload))
	h[0] = 0x45
	binary.BigEndian.PutUint16(h[2:], uint16(20+len(payload)))
	binary.BigEndian.PutUint16(h[6:], fragOff)
	h[8] = 64
	h[9] = proto
	s, d := src.As4(), dst.As4()
	copy(h[12:], s[:])
	copy(h[16:], d[:])
	return append(h, payload...)
}

func ipv6(src, dst netip.Addr, next byte, payload []byte) []byte {
	h := make([]byte, 40, 40+len(payload))
	h[0] = 0x60
	binary.BigEndian.PutUint16(h[4:], uint16(len(payload)))
	h[6] = next
	h[7] = 64
	s, d := src.As16(), dst.As16()
	copy(h[8:], s[:])
	copy(h[24:], d[:])
	return append(h, payload...)
}

// syn is a TCP SYN with the options a scanner's SYN typically carries (MSS,
// SACK permitted, timestamps, NOP, window scale): 40 bytes.
func syn() []byte {
	t := make([]byte, 40)
	binary.BigEndian.PutUint16(t[0:], 40000)
	binary.BigEndian.PutUint16(t[2:], 443)
	t[12] = 10 << 4
	t[13] = 0x02
	binary.BigEndian.PutUint16(t[14:], 64240)
	copy(t[20:], []byte{2, 4, 0x05, 0xb4, 4, 2, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0, 1, 3, 3, 7})
	return t
}

func ip(src, dst netip.Addr, proto byte, payload []byte) []byte {
	if src.Is4() {
		return ipv4(src, dst, proto, 0, payload)
	}
	return ipv6(src, dst, proto, payload)
}

func frame(src, dst netip.Addr) []byte {
	if src.Is4() {
		return eth(ethertype4, ipv4(src, dst, 6, 0, syn()))
	}
	return eth(ethertype6, ipv6(src, dst, 6, syn()))
}

// ipip is what l4lb sends on: an outer IPv4 (protocol 4; for an inner IPv6 packet
// that is what an older object does, a newer one says 41) from lb4 to node4 around
// the client's SYN.
func ipip(outerSrc, client, dst netip.Addr) []byte {
	return eth(ethertype4, ipv4(outerSrc, node4, 4, 0, ip(client, dst, 6, syn())))
}

// run runs prog on in n times, one test run each, on one CPU: the token bucket
// is per CPU. (A single run with Repeat n may move CPUs between iterations, and
// is run again from the start if interrupted.)
func run(t *testing.T, prog *ebpf.Program, in []byte, n int) uint32 {
	t.Helper()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var was, one unix.CPUSet
	if err := unix.SchedGetaffinity(0, &was); err != nil {
		t.Fatal(err)
	}
	for cpu := 0; cpu < len(was)*64; cpu++ {
		if was.IsSet(cpu) {
			one.Set(cpu)
			break
		}
	}
	if err := unix.SchedSetaffinity(0, &one); err != nil {
		t.Fatal(err)
	}
	defer unix.SchedSetaffinity(0, &was)
	var ret uint32
	for range n {
		var err error
		if ret, err = prog.Run(&ebpf.RunOptions{Data: in}); err != nil {
			t.Fatalf("test run: %v", err)
		}
	}
	return ret
}

func counters(t *testing.T, c *Capture) Counters {
	t.Helper()
	n, err := c.Counters()
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// drain reads every record the ring buffer holds.
func drain(t *testing.T, c *Capture) []Record {
	t.Helper()
	rd, err := c.NewReader()
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			t.Skipf("ring buffer reader: %v", err)
		}
		t.Fatal(err)
	}
	defer rd.Close()
	var out []Record
	for {
		rd.SetDeadline(time.Now().Add(50 * time.Millisecond))
		r, err := rd.Read()
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
}

func TestLoadPassesVerifier(t *testing.T) {
	c := loadForTest(t, Config{})
	if c.TCX() == nil {
		t.Fatal("no tcx program")
	}
	for a, p := range c.Hook() {
		if p == nil {
			t.Fatalf("no hook program for action %d", a)
		}
	}
	if got := c.Config(); got.Snaplen != DefaultSnaplen || got.RatePerCPU != DefaultRate {
		t.Fatalf("defaults not filled: %+v", got)
	}
}

func TestMatch(t *testing.T) {
	frag := eth(ethertype4, ipv4(in4, node4, 4, 100, []byte("later fragment of an IPIP packet")))
	cases := []struct {
		name string
		in   []byte
		tcx  MatchedOn // 0: not recorded
		hook MatchedOn
		pfx  netip.Prefix
	}{
		{"ipv4 watched source", frame(in4, node4), MatchedSrc, MatchedSrc, watched4},
		{"ipv4 other source", frame(out4, node4), 0, 0, netip.Prefix{}},
		{"ipv6 watched source", frame(in6, node6), MatchedSrc, MatchedSrc, watched6},
		{"ipv6 other source", frame(out6, node6), 0, 0, netip.Prefix{}},
		{"ipip inner ipv4 watched", ipip(lb4, in4, node4), MatchedSrc, MatchedSrc, watched4},
		{"ipip inner ipv6 watched (protocol 4)", ipip(lb4, in6, node6), MatchedSrc, MatchedSrc, watched6},
		{"ipv6 in ipv6 (next header 41)", eth(ethertype6, ipv6(out6, node6, 41, ipv6(in6, node6, 6, syn()))), MatchedSrc, MatchedSrc, watched6},
		{"ipv6 in ipv4 watched (protocol 41)", eth(ethertype4, ipv4(lb4, node4, 41, 0, ip(in6, node6, 6, syn()))), MatchedSrc, MatchedSrc, watched6},
		{"ipip outer watched, inner not", ipip(in4, out4, node4), 0, 0, netip.Prefix{}},
		{"ipip later fragment: outer", frag, MatchedSrc, MatchedSrc, watched4},
		{"ipv4 watched destination", frame(node4, in4), 0, MatchedDst, watched4},
		{"ipv6 watched destination", frame(node6, in6), 0, MatchedDst, watched6},
		{"not ip", eth(0x0806, make([]byte, 28)), 0, 0, netip.Prefix{}},
		{"ipip truncated inner header: outer", eth(ethertype4, ipv4(in4, node4, 4, 0, []byte{0x45, 0, 0, 20, 0, 0, 0, 0, 64, 6})), MatchedSrc, MatchedSrc, watched4},
		{"ipv4 header length below 5", eth(ethertype4, append([]byte{0x44}, ipv4(in4, node4, 6, 0, syn())[1:]...)), 0, 0, netip.Prefix{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, mode := range []struct {
				name  string
				prog  func(*Capture) *ebpf.Program
				want  MatchedOn
				point Point
				ret   uint32
			}{
				{"tcx", (*Capture).TCX, tc.tcx, PointTCXIngress, tcxNext},
				{"hook", func(c *Capture) *ebpf.Program { return c.Hook()[XDPTx] }, tc.hook, PointXDPHook, XDPTx},
			} {
				c := loadForTest(t, Config{})
				if ret := run(t, mode.prog(c), tc.in, 1); ret != mode.ret {
					t.Fatalf("%s: returned %#x, want %#x", mode.name, ret, mode.ret)
				}
				recs := drain(t, c)
				n := counters(t, c)
				if mode.want == 0 {
					if len(recs) != 0 || n.Matched != 0 {
						t.Fatalf("%s: recorded %d, matched %d, want nothing", mode.name, len(recs), n.Matched)
					}
					continue
				}
				if len(recs) != 1 || n.Matched != 1 || n.Captured != 1 {
					t.Fatalf("%s: %d records, counters %+v, want 1 captured", mode.name, len(recs), n)
				}
				r := recs[0]
				if r.MatchedOn != mode.want || r.Point != mode.point || r.Prefix != tc.pfx {
					t.Fatalf("%s: record on %d at %v for %v, want on %d at %v for %v",
						mode.name, r.MatchedOn, r.Point, r.Prefix, mode.want, mode.point, tc.pfx)
				}
				if mode.point == PointXDPHook && r.Action != XDPTx {
					t.Fatalf("hook: action %d, want %d", r.Action, XDPTx)
				}
				if int(r.OrigLen) != len(tc.in) || !bytes.Equal(r.Data, tc.in) {
					t.Fatalf("%s: record of %d bytes (orig %d), want the whole %d-byte frame", mode.name, len(r.Data), r.OrigLen, len(tc.in))
				}
				if r.Ifindex != 1 { // BPF_PROG_TEST_RUN runs on the loopback device
					t.Fatalf("%s: ifindex %d", mode.name, r.Ifindex)
				}
				if r.Mono == 0 {
					t.Fatalf("%s: no timestamp", mode.name)
				}
				em, err := c.EntryMatched()
				if err != nil {
					t.Fatal(err)
				}
				if em[tc.pfx] != 1 {
					t.Fatalf("%s: entry counts %v, want 1 for %v", mode.name, em, tc.pfx)
				}
			}
		})
	}
}

func TestTCXAlwaysNext(t *testing.T) {
	c := loadForTest(t, Config{})
	for _, in := range [][]byte{
		frame(in4, node4),
		frame(out4, node4),
		ipip(lb4, in6, node6),
		eth(0x0806, make([]byte, 46)), // a NIC pads a frame to 60 bytes
		eth(ethertype4, append([]byte{0x44}, ipv4(in4, node4, 6, 0, syn())[1:]...)),
	} {
		if ret := run(t, c.TCX(), in, 1); ret != tcxNext {
			t.Fatalf("returned %#x for a %d-byte frame, want TCX_NEXT", ret, len(in))
		}
	}
}

func TestHookReturnsItsAction(t *testing.T) {
	c := loadForTest(t, Config{})
	for action, p := range c.Hook() {
		for _, in := range [][]byte{frame(in4, node4), frame(out4, node4), eth(0x0806, nil)} {
			if ret := run(t, p, in, 1); ret != uint32(action) {
				t.Fatalf("hook for action %d returned %d", action, ret)
			}
		}
	}
	recs := drain(t, c)
	if len(recs) != 4 {
		t.Fatalf("%d records, want one per hook program", len(recs))
	}
	seen := map[uint8]bool{}
	for _, r := range recs {
		seen[r.Action] = true
	}
	if len(seen) != 4 {
		t.Fatalf("actions recorded %v, want all four", seen)
	}
}

func TestRateLimit(t *testing.T) {
	// run keeps to one CPU, so 5 packets drain one bucket: 2 get through, and 1
	// token a second refills nothing meanwhile.
	c := loadForTest(t, Config{RatePerCPU: 1, BurstPerCPU: 2})
	run(t, c.TCX(), frame(in4, node4), 5)
	n := counters(t, c)
	if n.Matched != 5 || n.Captured != 2 || n.RateLimited != 3 {
		t.Fatalf("counters %+v, want matched 5, captured 2, rate_limited 3", n)
	}
	if recs := drain(t, c); len(recs) != 2 {
		t.Fatalf("%d records, want 2", len(recs))
	}
	em, err := c.EntryMatched()
	if err != nil {
		t.Fatal(err)
	}
	if em[watched4] != 5 {
		t.Fatalf("entry count %d, want 5 (rate limiting does not hide matches)", em[watched4])
	}
}

func TestSnaplen(t *testing.T) {
	c := loadForTest(t, Config{Snaplen: 64})
	long := ipip(lb4, in6, node6) // 14 + 20 + 40 + 40 = 114 bytes
	short := eth(ethertype4, ipv4(in4, node4, 17, 0, make([]byte, 8)))
	run(t, c.TCX(), long, 1)
	run(t, c.TCX(), short, 1)
	recs := drain(t, c)
	if len(recs) != 2 {
		t.Fatalf("%d records, want 2", len(recs))
	}
	if r := recs[0]; int(r.OrigLen) != len(long) || !bytes.Equal(r.Data, long[:64]) {
		t.Fatalf("long frame: %d of %d bytes, want the first 64 of %d", len(r.Data), r.OrigLen, len(long))
	}
	if r := recs[1]; int(r.OrigLen) != len(short) || !bytes.Equal(r.Data, short) {
		t.Fatalf("short frame: %d of %d bytes, want all %d", len(r.Data), r.OrigLen, len(short))
	}
}

func TestRingbufFull(t *testing.T) {
	c := loadForTest(t, Config{RingBytes: uint32(os.Getpagesize()), RatePerCPU: MaxRate, BurstPerCPU: 1000})
	run(t, c.TCX(), frame(in4, node4), 100)
	n := counters(t, c)
	if n.RingbufFull == 0 || n.Captured+n.RingbufFull != 100 || n.Matched != 100 {
		t.Fatalf("counters %+v, want 100 matched split between captured and ringbuf_full", n)
	}
	if recs := drain(t, c); uint64(len(recs)) != n.Captured {
		t.Fatalf("%d records, captured %d", len(recs), n.Captured)
	}
}

func TestSetWatchlistKeepsIndexes(t *testing.T) {
	c := loadForTest(t, Config{})
	other := netip.MustParsePrefix("198.51.100.0/28")
	run(t, c.TCX(), frame(in4, node4), 2)
	run(t, c.TCX(), frame(in6, node6), 1)
	if err := c.SetWatchlist([]netip.Prefix{watched4, other}); err != nil {
		t.Fatal(err)
	}
	run(t, c.TCX(), frame(out4, node4), 1)
	run(t, c.TCX(), frame(in6, node6), 1) // no longer watched
	em, err := c.EntryMatched()
	if err != nil {
		t.Fatal(err)
	}
	if len(em) != 2 || em[watched4] != 2 || em[other] != 1 {
		t.Fatalf("entry counts %v, want %v=2 (kept) and %v=1 (fresh)", em, watched4, other)
	}
	if n := counters(t, c); n.Matched != 4 {
		t.Fatalf("matched %d, want 4", n.Matched)
	}
	recs := drain(t, c)
	if len(recs) != 4 {
		t.Fatalf("%d records, want 4", len(recs))
	}
	// watched6 had index 0, which other took over: the record of watched6's
	// packet must not be read as other's.
	want := []netip.Prefix{watched4, watched4, {}, other}
	for i, r := range recs {
		if r.Prefix != want[i] {
			t.Fatalf("record %d for %v, want %v", i, r.Prefix, want[i])
		}
	}
}

func TestSetWatchlistIPv4Mapped(t *testing.T) {
	c := loadForTest(t, Config{})
	mapped := netip.MustParsePrefix("::ffff:203.0.113.0/120")
	if err := c.SetWatchlist([]netip.Prefix{watched4, mapped}); err != nil {
		t.Fatal(err)
	}
	if got := c.Watchlist(); len(got) != 1 || got[0] != watched4 {
		t.Fatalf("watchlist %v, want just %v", got, watched4)
	}
	run(t, c.TCX(), frame(in4, node4), 1)
	if em, err := c.EntryMatched(); err != nil || em[watched4] != 1 {
		t.Fatalf("entry counts %v, %v", em, err)
	}
}

func TestConfigLimits(t *testing.T) {
	for _, cfg := range []Config{
		{Snaplen: 1},
		{Snaplen: 13},
		{Snaplen: MaxSnaplen + 1},
		{RatePerCPU: MaxRate + 1},
		{BurstPerCPU: MaxBurst + 1},
		{RingBytes: 3 << 12},
		{RingBytes: 1024},
		{RingBytes: 8192, Snaplen: MaxSnaplen},
		{MaxWatch: MaxMaxWatch + 1},
	} {
		if _, err := cfg.withDefaults(); err == nil {
			t.Errorf("%+v accepted", cfg)
		}
	}
	for _, cfg := range []Config{{Snaplen: MinSnaplen}, {Snaplen: MaxSnaplen}} {
		got, err := cfg.withDefaults()
		if err != nil || got.Snaplen != cfg.Snaplen {
			t.Errorf("%+v: %+v, %v", cfg, got, err)
		}
	}
	got, err := Config{}.withDefaults()
	if err != nil || got.Snaplen != DefaultSnaplen || got.RingBytes != DefaultRingBytes || got.MaxWatch != DefaultMaxWatch {
		t.Fatalf("defaults %+v, %v", got, err)
	}
}

func TestKeyOf(t *testing.T) {
	k := keyOf(netip.MustParsePrefix("203.0.113.77/24"))
	want := netip.MustParseAddr("::ffff:203.0.113.0").As16()
	if k.Prefixlen != 120 || k.Addr != want {
		t.Fatalf("ipv4 key %+v", k)
	}
	k = keyOf(watched6)
	if k.Prefixlen != 48 || k.Addr != watched6.Addr().As16() {
		t.Fatalf("ipv6 key %+v", k)
	}
}

func TestDecodeRecord(t *testing.T) {
	h := recordHeader{TsNs: 5, Ifindex: 3, OrigLen: 100, CapLen: 4, Entry: 7, Point: 2, Action: 3, MatchedOn: 2, Gen: 9}
	var b bytes.Buffer
	if err := binary.Write(&b, binary.NativeEndian, h); err != nil {
		t.Fatal(err)
	}
	if b.Len() != recordHeaderLen {
		t.Fatalf("header is %d bytes, C's is %d", b.Len(), recordHeaderLen)
	}
	b.Write([]byte{1, 2, 3, 4, 0xee, 0xee}) // the snaplen tail past CapLen is not data
	r, v, err := decodeRecord(b.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if v != (watchVal{Index: 7, Gen: 9}) || r.Point != PointXDPHook || r.Action != 3 || r.MatchedOn != MatchedDst || !bytes.Equal(r.Data, []byte{1, 2, 3, 4}) {
		t.Fatalf("decoded %+v (entry %+v)", r, v)
	}
	if _, _, err := decodeRecord(b.Bytes()[:recordHeaderLen+2]); err == nil {
		t.Fatal("cap_len past the sample accepted")
	}
}
