package edge

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tetratelabs/wazero"
)

func stateReq(op StateOp, key string, opts ...func(*StateRequest)) *StateRequest {
	r := &StateRequest{Op: op}
	r.Key.SetData([]byte(key))
	for _, o := range opts {
		o(r)
	}
	return r
}

func withValue(v []byte) func(*StateRequest) { return func(r *StateRequest) { r.SetValue(v) } }
func withTTL(d time.Duration) func(*StateRequest) {
	return func(r *StateRequest) { r.TtlMs = uint32(d / time.Millisecond) }
}
func withDelta(n int64) func(*StateRequest) { return func(r *StateRequest) { r.Delta = uint64(n) } }
func keepExpiry(r *StateRequest)            { r.SetKeepExpiry(true) }
func ifAbsent(r *StateRequest)              { r.Cond = StateCond_Absent }
func ifVersion(v uint64) func(*StateRequest) {
	return func(r *StateRequest) { r.Cond, r.Version = StateCond_Version, v }
}

func number(t *testing.T, r *StateResponse) int64 {
	t.Helper()
	if r.Result != StateResult_Ok || len(r.Value) != 8 {
		t.Fatalf("no number: %v %x", r.Result, r.Value)
	}
	return int64(binary.LittleEndian.Uint64(r.Value))
}

var (
	clientA = ClientKey(netip.MustParseAddr("203.0.113.1"))
	clientB = ClientKey(netip.MustParseAddr("203.0.113.2"))
)

// testState is a store with a clock the test moves.
func testState(lim stateLimits) (*moduleState, *time.Time) {
	now := time.Unix(1000, 0)
	s := newModuleState(lim, &stateCounters{})
	s.now = func() time.Time { return now }
	return s, &now
}

// check compares the store's sums with its entries and its limits.
func (s *moduleState) check(t *testing.T) {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	var sum int64
	byClient := map[netip.Prefix]int64{}
	for _, e := range s.items {
		sum += e.size()
		byClient[e.client.addr] += e.size()
	}
	if sum != s.bytes || s.bytes > s.lim.maxBytes || len(s.items) != s.all.Len() || len(byClient) != len(s.clients) {
		t.Fatalf("%d entries (%d listed) of %d bytes, counted %d, limit %d, %d clients (%d counted)",
			len(s.items), s.all.Len(), sum, s.bytes, s.lim.maxBytes, len(byClient), len(s.clients))
	}
	for a, n := range byClient {
		if c := s.clients[a]; c == nil || c.bytes != n || n > s.lim.maxClientBytes {
			t.Fatalf("client %v: %d bytes, counted %+v, limit %d", a, n, c, s.lim.maxClientBytes)
		}
	}
}

func TestStateExpiry(t *testing.T) {
	s, now := testState(defaultStateLimits)
	do := func(r *StateRequest) *StateResponse { return s.do(r, clientA) }
	get := func(k string) StateResult { return do(stateReq(StateOp_Get, k)).Result }

	do(stateReq(StateOp_Set, "minute", withValue([]byte("v")), withTTL(time.Minute)))
	do(stateReq(StateOp_Set, "default", withValue([]byte("v"))))
	do(stateReq(StateOp_Set, "max", withValue([]byte("v")), withTTL(40*24*time.Hour)))
	do(stateReq(StateOp_Add, "window", withDelta(1), withTTL(time.Minute)))
	do(stateReq(StateOp_Add, "sliding", withDelta(1), withTTL(time.Minute)))

	*now = now.Add(time.Minute - time.Millisecond)
	if r := get("minute"); r != StateResult_Ok {
		t.Fatalf("just before its expiry: %v", r)
	}
	if n := number(t, do(stateReq(StateOp_Add, "window", withDelta(1), withTTL(time.Minute), keepExpiry))); n != 2 {
		t.Fatalf("window = %d", n)
	}
	do(stateReq(StateOp_Add, "sliding", withDelta(1), withTTL(time.Minute)))

	*now = now.Add(time.Millisecond)
	if r := get("minute"); r != StateResult_NotFound {
		t.Fatalf("at its expiry: %v", r)
	}
	if n := number(t, do(stateReq(StateOp_Add, "window", withDelta(1), withTTL(time.Minute), keepExpiry))); n != 1 {
		t.Errorf("a kept expiry did not end the count: %d", n)
	}
	if n := number(t, do(stateReq(StateOp_Add, "sliding", withDelta(1), withTTL(time.Minute)))); n != 3 {
		t.Errorf("a renewed expiry ended the count: %d", n)
	}

	*now = time.Unix(1000, 0).Add(defaultStateLimits.defaultTTL)
	if entries, _ := s.sweep(); entries != 1 { // only "max" is left
		t.Errorf("%d entries after the default TTL, want 1", entries)
	}
	*now = time.Unix(1000, 0).Add(defaultStateLimits.maxTTL)
	if entries, bytes := s.sweep(); entries != 0 || bytes != 0 {
		t.Errorf("%d entries, %d bytes after the maximum TTL", entries, bytes)
	}
	s.check(t)
	if n := s.counters.evictions.Load(); n != 0 {
		t.Errorf("expiry counted as %d evictions", n)
	}
}

func TestStateConditions(t *testing.T) {
	s, _ := testState(defaultStateLimits)
	do := func(r *StateRequest) *StateResponse { return s.do(r, clientA) }
	want := func(r *StateResponse, res StateResult) *StateResponse {
		t.Helper()
		if r.Result != res {
			t.Fatalf("got %v, want %v", r.Result, res)
		}
		return r
	}
	want(do(stateReq(StateOp_Set, "k", withValue([]byte("x")), ifVersion(0))), StateResult_Conflict) // no value, no version
	v1 := want(do(stateReq(StateOp_Set, "k", withValue([]byte("one")), ifAbsent)), StateResult_Ok).Version
	want(do(stateReq(StateOp_Set, "k", withValue([]byte("two")), ifAbsent)), StateResult_Conflict)
	v2 := want(do(stateReq(StateOp_Set, "k", withValue([]byte("two")), ifVersion(v1))), StateResult_Ok).Version
	want(do(stateReq(StateOp_Set, "k", withValue([]byte("three")), ifVersion(v1))), StateResult_Conflict)
	want(do(stateReq(StateOp_Delete, "k", ifVersion(v1))), StateResult_Conflict)
	if r := want(do(stateReq(StateOp_Get, "k")), StateResult_Ok); string(r.Value) != "two" || r.Version != v2 {
		t.Fatalf("%q version %d, want two version %d", r.Value, r.Version, v2)
	}
	want(do(stateReq(StateOp_Add, "k", withDelta(1))), StateResult_NotNumber)
	want(do(stateReq(StateOp_Delete, "k", ifVersion(v2))), StateResult_Ok)
	want(do(stateReq(StateOp_Delete, "k")), StateResult_NotFound)
	// A version does not come back with a new value of the same key.
	want(do(stateReq(StateOp_Set, "k", withValue([]byte("one")))), StateResult_Ok)
	want(do(stateReq(StateOp_Set, "k", ifVersion(v1))), StateResult_Conflict)
	if n := number(t, do(stateReq(StateOp_Add, "n", withDelta(-5)))); n != -5 {
		t.Fatalf("n = %d", n)
	}
	want(do(stateReq(StateOp_Delete+1, "k")), StateResult_Unsupported)
	want(do(stateReq(StateOp_Set, "k", func(r *StateRequest) { r.Cond = StateCond_Version + 1 })), StateResult_Unsupported)
	s.check(t)
}

func TestStateTooLarge(t *testing.T) {
	s, _ := testState(defaultStateLimits)
	lim := s.lim
	key, value := string(make([]byte, lim.maxKey)), make([]byte, lim.maxValue)
	if r := s.do(stateReq(StateOp_Set, key, withValue(value)), clientA); r.Result != StateResult_Ok {
		t.Fatalf("at the limits: %v", r.Result)
	}
	if r := s.do(stateReq(StateOp_Set, key, withValue(make([]byte, lim.maxValue+1))), clientA); r.Result != StateResult_TooLarge {
		t.Fatalf("value over the limit: %v", r.Result)
	}
	if r := s.do(stateReq(StateOp_Add, key+"k", withDelta(1)), clientA); r.Result != StateResult_TooLarge {
		t.Fatalf("key over the limit: %v", r.Result)
	}
	if r := s.do(stateReq(StateOp_Get, key), clientA); !bytes.Equal(r.Value, value) {
		t.Fatalf("a refused write changed the value: %v, %d bytes", r.Result, len(r.Value))
	}
	if n := s.counters.tooLarge.Load(); n != 2 {
		t.Errorf("%d counted as too large, want 2", n)
	}
	s.check(t)
}

// One client that makes up keys evicts only its own; many clients evict what was
// not used for the longest time. The limits hold throughout.
func TestStateFloods(t *testing.T) {
	s, _ := testState(defaultStateLimits)
	value := make([]byte, 1000)
	has := func(k string) bool { return s.do(stateReq(StateOp_Get, k), clientB).Result == StateResult_Ok }

	s.do(stateReq(StateOp_Set, "b", withValue([]byte("session"))), clientB)
	for i := range 10000 {
		s.do(stateReq(StateOp_Set, fmt.Sprint("a", i), withValue(value)), clientA)
		if i%1000 == 0 {
			s.check(t)
		}
	}
	s.check(t)
	if !has("b") || !has("a9999") || has("a0") {
		t.Fatalf("after one client's flood: b %v, a9999 %v, a0 %v", has("b"), has("a9999"), has("a0"))
	}
	if n, left := s.counters.evictions.Load(), len(s.items); int(n) != 10001-left {
		t.Errorf("%d evictions, %d entries left of 10001", n, left)
	}

	s.do(stateReq(StateOp_Set, "idle", withValue([]byte("x"))), clientB)
	for i := range 10000 {
		c := ClientKey(netip.AddrFrom4([4]byte{198, 51, byte(i >> 8), byte(i)}))
		s.do(stateReq(StateOp_Set, fmt.Sprint("c", i), withValue(value)), c)
		if i%100 == 0 && !has("b") {
			t.Fatalf("a key in use was evicted after %d others", i)
		}
	}
	s.check(t)
	if has("idle") {
		t.Error("an idle key outlived the flood")
	}

	// A key counts against who wrote it last, and a refused write is a use of it.
	for _, touch := range []bool{true, false} {
		s.do(stateReq(StateOp_Set, "shared", withValue([]byte("x"))), clientB)
		s.do(stateReq(StateOp_Set, "shared", withValue([]byte("x"))), clientA)
		for i := range 1000 {
			s.do(stateReq(StateOp_Set, fmt.Sprint("d", i), withValue(value)), clientA)
			if touch {
				if r := s.do(stateReq(StateOp_Set, "shared", ifAbsent), clientA); r.Result != StateResult_Conflict {
					t.Fatalf("a key asked for was evicted after %d others: %v", i, r.Result)
				}
			}
		}
		if !touch && has("shared") {
			t.Error("a key its last writer left idle outlived that client's flood")
		}
	}

	// A value that grows makes room too, and counts against who wrote it.
	for i := range 200 {
		s.do(stateReq(StateOp_Set, fmt.Sprint("c", 9999-i), withValue(make([]byte, s.lim.maxValue))), clientA)
	}
	s.check(t)
}

func TestClientKey(t *testing.T) {
	for in, want := range map[string]string{
		"203.0.113.7": "203.0.113.7/32", "::ffff:203.0.113.7": "203.0.113.7/32", "2001:db8:1:2:3::4": "2001:db8:1:2::/64",
	} {
		if got := ClientKey(netip.MustParseAddr(in)).String(); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
}

// stateWasm is a module whose on_request and on_stream hand the request body to
// the host function `state` and log what it answers.
func stateWasm(hostFunc string, outSize uint32) []byte {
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
	const in, inSize, out = 0, 0x10000, 0x20000
	return cat([]byte("\x00asm\x01\x00\x00\x00"),
		section(1, 4,
			[]byte{0x60, 0, 1, i32},
			[]byte{0x60, 2, i32, i32, 1, i32},
			[]byte{0x60, 4, i32, i32, i32, i32, 1, i32},
			[]byte{0x60, 3, i32, i32, i32, 1, i32}),
		section(2, 3, imp("get_request_body", 1), imp(hostFunc, 2), imp("log_output", 3)),
		section(3, 1, []byte{0}),
		section(5, 1, []byte{0, 4}),
		section(7, 3, name("memory"), []byte{2, 0}, name("on_request"), []byte{0, 3}, name("on_stream"), []byte{0, 3}),
		section(10, 1, sized([]byte{0},
			konst(uint32(LogLevel_INFO)), konst(out), // log_output(level, ptr,
			konst(in), konst(in), konst(inSize), []byte{0x10, 0}, // state(in, get_request_body(in, inSize),
			konst(out), konst(outSize), []byte{0x10, 1}, // out, outSize)
			[]byte{0x10, 2, 0x1a},      // ); drop
			[]byte{0x41, 0x7f, 0x0b})), // return -1
	)
}

// stateEdge is a real runtime; it keeps what the modules log.
type stateEdge struct {
	*edgeComputing
	mu   sync.Mutex
	logs []string
}

func (e *stateEdge) Enabled(context.Context, slog.Level) bool { return true }
func (e *stateEdge) WithAttrs([]slog.Attr) slog.Handler       { return e }
func (e *stateEdge) WithGroup(string) slog.Handler            { return e }
func (e *stateEdge) Handle(_ context.Context, r slog.Record) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.logs = append(e.logs, r.Message)
	return nil
}

func newStateEdge(t *testing.T) *stateEdge {
	t.Helper()
	e := &stateEdge{}
	ec, err := NewEdgeComputing(wazero.NewRuntime(context.Background()), 10*time.Second, slog.New(e), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ec.Close() })
	e.edgeComputing = ec.(*edgeComputing)
	return e
}

func (e *stateEdge) register(t *testing.T, id uint32, path string, binary []byte) {
	t.Helper()
	spec := ModuleSpec{ID: id, Method: "*", Path: path, MatchType: MatchTypeExact, Answers: true}
	if err := e.Register(context.Background(), spec, binary); err != nil {
		t.Fatal(err)
	}
}

// request runs sr on a new instance of the module at path, in on_request or in
// on_stream.
func (e *stateEdge) request(path string, sr *StateRequest, inStream bool) error {
	ctx := context.Background()
	body, err := sr.Append(nil)
	if err != nil {
		return err
	}
	req := httptest.NewRequest("POST", path, bytes.NewReader(body))
	id, err := e.StartRequest(ctx, req)
	if err != nil {
		return err
	}
	if inStream { // only on_stream, as if on_request had been run
		h, _ := e.getHandleContext(id)
		h.rawReq = req
		h.req = &RequestInfo{}
		_, err = e.ProcessStream(ctx, id)
	} else {
		err = e.ProcessRequest(ctx, id, 42, req)
	}
	return errors.Join(err, e.FinishRequest(ctx, id))
}

// call is request; it returns what the module got from the host, nil for 0 bytes.
func (e *stateEdge) call(t *testing.T, path string, sr *StateRequest) *StateResponse {
	t.Helper()
	return e.callIn(t, path, sr, false)
}

func (e *stateEdge) callIn(t *testing.T, path string, sr *StateRequest, inStream bool) *StateResponse {
	t.Helper()
	if err := e.request(path, sr, inStream); err != nil {
		t.Fatal(err)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	last := e.logs[len(e.logs)-1]
	if last == "" {
		return nil
	}
	resp := &StateResponse{}
	if err := resp.DecodeExact([]byte(last)); err != nil {
		t.Fatalf("module got %q: %v", last, err)
	}
	return resp
}

const stateOut = 0x20000 // the module's whole out buffer

// What one request stores, a later one reads: each runs on an instance of its
// own, in a real runtime. Other modules do not see it; a new binary of the same
// module does, a module registered anew does not.
func TestStateOutlivesRequest(t *testing.T) {
	e := newStateEdge(t)
	wasm := stateWasm("state", stateOut)
	e.register(t, 1, "/one", wasm)
	e.register(t, 2, "/two", wasm)
	get := stateReq(StateOp_Get, "session")

	if r := e.call(t, "/one", get); r == nil || r.Result != StateResult_NotFound {
		t.Fatalf("before the write: %+v", r)
	}
	big := bytes.Repeat([]byte("v"), defaultStateLimits.maxValue)
	set := e.call(t, "/one", stateReq(StateOp_Set, "session", withValue(big)))
	if set == nil || set.Result != StateResult_Ok {
		t.Fatalf("set: %+v", set)
	}
	stored := func(r *StateResponse) bool {
		return r != nil && r.Result == StateResult_Ok && bytes.Equal(r.Value, big) && r.Version == set.Version
	}
	if r := e.call(t, "/one", get); !stored(r) {
		t.Fatal("the next request does not read what was stored")
	}
	if r := e.callIn(t, "/one", get, true); !stored(r) {
		t.Fatal("on_stream does not read what another request stored")
	}
	if r := e.call(t, "/two", get); r == nil || r.Result != StateResult_NotFound {
		t.Fatalf("another module reads it: %+v", r)
	}
	if st := e.SweepState(); st.Entries != 1 || st.Bytes != int64(stateEntryOverhead+len("session")+len(big)) {
		t.Fatalf("use: %+v", st)
	}

	e.register(t, 1, "/one", append(bytes.Clone(wasm), 0, 3, 1, 'x', 0)) // a custom section
	if r := e.call(t, "/one", get); !stored(r) {
		t.Fatal("a new binary lost the state")
	}
	if err := e.Unregister(1); err != nil {
		t.Fatal(err)
	}
	if st := e.SweepState(); st.Entries != 0 || st.Bytes != 0 {
		t.Fatalf("use after unregistering: %+v", st)
	}
	e.register(t, 1, "/one", wasm)
	if r := e.call(t, "/one", get); r == nil || r.Result != StateResult_NotFound {
		t.Fatalf("a module registered anew reads the old state: %+v", r)
	}
}

// What a request writes counts against the address it came from.
func TestStateCountsAgainstSender(t *testing.T) {
	e := newStateEdge(t)
	e.register(t, 1, "/one", stateWasm("state", stateOut))
	if r := e.call(t, "/one", stateReq(StateOp_Set, "k", withValue([]byte("v")))); r == nil || r.Result != StateResult_Ok {
		t.Fatalf("set: %+v", r)
	}
	// httptest.NewRequest's RemoteAddr.
	want := netip.MustParsePrefix("192.0.2.1/32")
	if got := e.routing.state(1).items["k"].client.addr; got != want {
		t.Errorf("the entry counts against %v, want %v", got, want)
	}
}

// Requests at the same time, each on its own instance: no addition is lost, and
// of the writes that expect one version a single one is done.
func TestStateConcurrentRequests(t *testing.T) {
	e := newStateEdge(t)
	e.register(t, 1, "/", stateWasm("state", stateOut))
	const workers, each = 8, 25
	start := e.call(t, "/", stateReq(StateOp_Set, "cas", withValue([]byte("start"))))
	e.mu.Lock()
	e.logs = nil
	e.mu.Unlock()

	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for range each {
				if err := e.request("/", stateReq(StateOp_Add, "n", withDelta(1)), false); err != nil {
					t.Error(err)
				}
			}
			if err := e.request("/", stateReq(StateOp_Set, "cas", ifVersion(start.Version)), false); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()

	seen, done, conflicts := map[uint64]bool{}, 0, 0
	for _, l := range e.logs {
		r := &StateResponse{}
		if err := r.DecodeExact([]byte(l)); err != nil {
			t.Fatalf("%q: %v", l, err)
		}
		switch {
		case r.Result == StateResult_Conflict:
			conflicts++
		case len(r.Value) == 8:
			seen[binary.LittleEndian.Uint64(r.Value)] = true
		default:
			done++
		}
	}
	if len(seen) != workers*each || done != 1 || conflicts != workers-1 {
		t.Errorf("%d different sums of %d additions; %d conditional writes done, %d refused", len(seen), workers*each, done, conflicts)
	}
	if n := number(t, e.call(t, "/", stateReq(StateOp_Get, "n"))); n != workers*each {
		t.Errorf("n = %d, want %d", n, workers*each)
	}
}

// A write whose answer would not fit is not done.
func TestStateSmallOutBuffer(t *testing.T) {
	e := newStateEdge(t)
	e.register(t, 1, "/", stateWasm("state", minStateOut-1))
	if r := e.call(t, "/", stateReq(StateOp_Add, "n", withDelta(1))); r != nil {
		t.Fatalf("got %+v", r)
	}
	if st := e.SweepState(); st.Entries != 0 {
		t.Fatalf("the write was done: %+v", st)
	}
	e.register(t, 1, "/", stateWasm("state", minStateOut))
	if n := number(t, e.call(t, "/", stateReq(StateOp_Add, "n", withDelta(1)))); n != 1 {
		t.Fatalf("n = %d", n)
	}
}

// How a module that needs a newer host fails: it registers, and each request
// fails to start, which for a module that answers everything is told apart so
// that the server drops the connection instead of asking the origin.
func TestUnknownHostFunction(t *testing.T) {
	e := newStateEdge(t)
	e.register(t, 1, "/", stateWasm("not_in_this_host", stateOut))
	if err := e.request("/", stateReq(StateOp_Get, "k"), false); !errors.Is(err, ErrAnswersModuleFailed) {
		t.Fatalf("got %v", err)
	}
}

// A request the host cannot describe to the module (its method is too long) does not
// leave the module's instance behind.
func TestFinishUnprocessedRequest(t *testing.T) {
	e := newStateEdge(t)
	e.register(t, 1, "/", stateWasm("state", 1<<10))
	ctx := context.Background()
	req := httptest.NewRequest(strings.Repeat("M", 300), "/", nil)
	id, err := e.StartRequest(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	h, err := e.getHandleContext(id)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.ProcessRequest(ctx, id, 1, req); err == nil {
		t.Fatal("the method was accepted")
	}
	if err := e.FinishRequest(ctx, id); err != nil || !h.mod.IsClosed() {
		t.Errorf("%v, instance closed: %v", err, h.mod.IsClosed())
	}
}
