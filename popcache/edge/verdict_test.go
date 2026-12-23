package edge

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func testVerdicts() (*sourceVerdicts, *time.Time) {
	now := time.Unix(1000, 0)
	s := newSourceVerdicts(func(id uint32) bool { return id != 0 })
	s.now = func() time.Time { return now }
	return s, &now
}

func TestSourceVerdictLifetime(t *testing.T) {
	s, now := testVerdicts()
	start := *now
	a := netip.MustParseAddr("::ffff:203.0.113.7")
	want := func(d time.Duration, reason string) {
		t.Helper()
		l := s.list()
		if len(l) != 1 || l[0].Addr.String() != "203.0.113.7" || l[0].Expires.Sub(start) != d || l[0].Reason != reason {
			t.Fatalf("%+v, want %v %q", l, d, reason)
		}
	}
	s.add(a, 1, 0, "default")
	want(defaultSourceVerdictTTL, "default")
	s.add(a, 1, time.Minute, "shorter")
	want(defaultSourceVerdictTTL, "default")
	s.add(a, 1, 40*time.Hour, strings.Repeat("r", 1000))
	want(MaxSourceVerdictTTL, strings.Repeat("r", MaxSourceVerdictReason))
	*now = now.Add(MaxSourceVerdictTTL)
	if l := s.list(); len(l) != 0 {
		t.Fatalf("after its end: %+v", l)
	}
	if s.add(netip.Addr{}, 1, 0, "") {
		t.Error("a verdict on no address")
	}
}

func TestSourceVerdictLimits(t *testing.T) {
	s, now := testVerdicts()
	for i := range 100 { // one IPv6 host
		held := s.add(netip.MustParseAddr(fmt.Sprintf("2001:db8::%x", i+1)), 1, time.Minute, "")
		if held != (i < MaxSourceVerdictsPerClient) {
			t.Fatalf("address %d of one /64: held = %v", i, held)
		}
	}
	for i := range 300 {
		held := s.add(netip.AddrFrom4([4]byte{203, 0, byte(i >> 8), byte(i)}), 2, time.Minute, "")
		if held != (i < MaxSourceVerdicts-MaxSourceVerdictsPerClient) {
			t.Fatalf("address %d: held = %v", i, held)
		}
	}
	if !s.add(netip.MustParseAddr("203.0.0.1"), 2, time.Hour, "") {
		t.Error("a full table does not extend what it holds")
	}
	s.dropModule(2)
	if n := len(s.list()); n != MaxSourceVerdictsPerClient {
		t.Errorf("%d verdicts left of the other module", n)
	}
	*now = now.Add(time.Minute)
	if !s.add(netip.MustParseAddr("2001:db8::ffff"), 1, 0, "") {
		t.Error("ended verdicts still count")
	}
}

// blockWasm is a module whose on_request calls block_source(ttlMs, the request body).
func blockWasm(ttlMs uint32) []byte {
	cat := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	sized := func(parts ...[]byte) []byte {
		b := cat(parts...)
		return append(binary.AppendUvarint(nil, uint64(len(b))), b...)
	}
	const i32 = 0x7f
	konst := func(v uint32) []byte { // i32.const, for v < 1<<27
		return []byte{0x41, byte(v) | 0x80, byte(v>>7) | 0x80, byte(v>>14) | 0x80, byte(v >> 21 & 0x3f)}
	}
	name := func(s string) []byte { return sized([]byte(s)) }
	imp := func(fn string, typ byte) []byte { return cat(name("kscale"), name(fn), []byte{0, typ}) }
	section := func(id byte, count byte, items ...[]byte) []byte {
		return append([]byte{id}, sized([]byte{count}, cat(items...))...)
	}
	return cat([]byte("\x00asm\x01\x00\x00\x00"),
		section(1, 3,
			[]byte{0x60, 0, 1, i32},
			[]byte{0x60, 2, i32, i32, 1, i32},
			[]byte{0x60, 3, i32, i32, i32, 1, i32}),
		section(2, 2, imp("get_request_body", 1), imp("block_source", 2)),
		section(3, 1, []byte{0}),
		section(5, 1, []byte{0, 1}),
		section(7, 2, name("memory"), []byte{2, 0}, name("on_request"), []byte{0, 2}),
		section(10, 1, sized([]byte{0},
			konst(ttlMs), konst(0), konst(0), konst(0x8000), []byte{0x10, 0}, // ttl, ptr, get_request_body(ptr, 32 KiB)
			[]byte{0x10, 1, 0x1a},      // block_source; drop
			[]byte{0x41, 0x7f, 0x0b})), // return -1
	)
}

// The host blocks the connection's peer address, whatever the request says, and
// takes the verdicts back with the module.
func TestBlockSourceHostCall(t *testing.T) {
	e := newStateEdge(t)
	register := func(may bool) {
		t.Helper()
		spec := ModuleSpec{ID: 7, Method: "*", Path: "/trap", CanBlockSources: may}
		if err := e.Register(context.Background(), spec, blockWasm(60_000)); err != nil {
			t.Fatal(err)
		}
	}
	register(true)
	send := func(remote string, change func(*http.Request)) {
		t.Helper()
		ctx := context.Background()
		req := httptest.NewRequest("POST", "/trap", strings.NewReader("asked for /.env"))
		req.RemoteAddr = remote
		req.Header.Set("X-Forwarded-For", "203.0.113.99")
		if change != nil {
			change(req)
		}
		id, err := e.StartRequest(ctx, req)
		if err != nil {
			t.Fatal(err)
		}
		if err := e.ProcessRequest(ctx, id, 42, req); err != nil {
			t.Fatal(err)
		}
		if err := e.FinishRequest(ctx, id); err != nil {
			t.Fatal(err)
		}
	}
	h3 := func(done bool) func(*http.Request) {
		return func(r *http.Request) {
			r.Proto, r.ProtoMajor, r.ProtoMinor = "HTTP/3.0", 3, 0
			r.TLS = &tls.ConnectionState{HandshakeComplete: done}
		}
	}
	before := time.Now()
	send("203.0.113.7:4000", nil)
	send("[2001:db8::7]:4000", h3(true))
	send("203.0.113.8:4000", h3(false)) // 0-RTT: the address may be forged

	got := map[string]SourceVerdict{}
	for _, v := range e.SourceVerdicts() {
		got[v.Addr.String()] = v
	}
	if len(got) != 2 {
		t.Fatalf("verdicts %+v", got)
	}
	for _, a := range []string{"203.0.113.7", "2001:db8::7"} {
		v := got[a]
		if d := v.Expires.Sub(before); v.ModuleID != 7 || v.Reason != "asked for /.env" || d < time.Minute || d > 2*time.Minute {
			t.Errorf("%s: %+v", a, v)
		}
	}
	none := func(when string) {
		t.Helper()
		if l := e.SourceVerdicts(); len(l) != 0 {
			t.Errorf("%s: %+v", when, l)
		}
	}
	register(false)
	none("after taking the permission away")
	send("203.0.113.7:4000", nil)
	none("without the permission")

	register(true)
	send("203.0.113.7:4000", nil)
	if len(e.SourceVerdicts()) != 1 {
		t.Fatal("no verdict with the permission back")
	}
	// The module goes away while a request of it is running.
	ctx := context.Background()
	req := httptest.NewRequest("POST", "/trap", strings.NewReader("late"))
	id, err := e.StartRequest(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Unregister(7); err != nil {
		t.Fatal(err)
	}
	none("after unregistering the module")
	if err := e.ProcessRequest(ctx, id, 42, req); err != nil {
		t.Fatal(err)
	}
	none("after a request that outlived its module")
}
