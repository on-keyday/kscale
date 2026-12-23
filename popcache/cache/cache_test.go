package cache

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

type fakeClock struct{ t time.Time }

func (f *fakeClock) now() time.Time { return f.t }

func newTestCache(maxBytes, maxObject int64) (*Cache, *fakeClock) {
	c := NewCacheWithLimits(Limits{MaxBytes: maxBytes, MaxObjectBytes: maxObject})
	clk := &fakeClock{t: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}
	c.now = clk.now
	return c, clk
}

type exchange struct {
	method    string
	url       string
	reqHeader http.Header
	status    int
	header    http.Header
	body      string
	// unknownLength sends the body without a Content-Length (chunked / HTTP/1.0).
	unknownLength bool
	force         bool
}

// run passes one origin response through Store the way the proxy does: it
// reads the (possibly wrapped) body to its end, then closes it. It returns
// what the client received.
func run(t *testing.T, c *Cache, x exchange) (received string, arranged bool) {
	t.Helper()
	if x.method == "" {
		x.method = http.MethodGet
	}
	if x.status == 0 {
		x.status = http.StatusOK
	}
	req := httptest.NewRequest(x.method, x.url, nil)
	for k, v := range x.reqHeader {
		req.Header[k] = v
	}
	h := x.header.Clone()
	if h == nil {
		h = make(http.Header)
	}
	resp := &http.Response{
		StatusCode:    x.status,
		Header:        h,
		Body:          io.NopCloser(strings.NewReader(x.body)),
		ContentLength: int64(len(x.body)),
		Request:       req,
	}
	if x.unknownLength {
		resp.ContentLength = -1
	}
	arranged = c.Store(c.GenerateCacheKey(req), req, resp, StoreOptions{Force: x.force})
	got, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if err := resp.Body.Close(); err != nil {
		t.Fatalf("close body: %v", err)
	}
	return string(got), arranged
}

// keyOf is the key a GET of url is stored under.
func keyOf(c *Cache, url string) string {
	return c.GenerateCacheKey(httptest.NewRequest(http.MethodGet, url, nil))
}

func lookup(t *testing.T, c *Cache, url string, reqHeader http.Header) (*http.Response, string, bool) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, url, nil)
	for k, v := range reqHeader {
		req.Header[k] = v
	}
	_, k := c.Lookup(req)
	if k == nil || !k.Fresh() {
		return nil, "", false
	}
	resp := k.Response(req)
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, string(body), true
}

var fresh = http.Header{"Cache-Control": {"max-age=60"}}

// Unique URLs beyond the byte limit never take the stored size over it, and an
// entry that was hit survives them (S3-FIFO: the stream passes through the
// small queue), as does the newest entry.
func TestByteLimitHoldsAndHitEntrySurvivesScan(t *testing.T) {
	const maxBytes, bodySize = 64 << 10, 1 << 10
	c, _ := newTestCache(maxBytes, 8<<10)
	body := strings.Repeat("x", bodySize)

	run(t, c, exchange{url: "http://edge.example/hot", header: fresh, body: "hot body"})
	if _, _, ok := lookup(t, c, "http://edge.example/hot", nil); !ok {
		t.Fatal("hot entry was not stored")
	}
	const n = 1000 // about 16 times what fits
	for i := range n {
		run(t, c, exchange{url: fmt.Sprintf("http://edge.example/scan?i=%d", i), header: fresh, body: body})
		if st := c.Stats(); st.Bytes > maxBytes {
			t.Fatalf("after %d unique URLs: %d bytes stored, limit %d", i+1, st.Bytes, maxBytes)
		}
	}
	st := c.Stats()
	if st.Entries >= n || st.Entries < 2 {
		t.Fatalf("entries = %d, want a bounded part of %d", st.Entries, n)
	}
	if st.Evictions == 0 || int(st.Evictions)+st.Entries != n+1 {
		t.Fatalf("evictions = %d with %d entries left of %d stored", st.Evictions, st.Entries, n+1)
	}
	if _, got, ok := lookup(t, c, "http://edge.example/hot", nil); !ok || got != "hot body" {
		t.Fatalf("the entry that was hit did not survive the scan (ok=%v body=%q)", ok, got)
	}
	if _, _, ok := lookup(t, c, fmt.Sprintf("http://edge.example/scan?i=%d", n-1), nil); !ok {
		t.Fatal("the newest entry is gone")
	}
	if _, _, ok := lookup(t, c, "http://edge.example/scan?i=0", nil); ok {
		t.Fatal("the oldest never-hit entry is still stored")
	}
}

// A key evicted from the small queue and stored again enters the main queue,
// where a following scan does not reach it.
func TestEvictedKeyStoredAgainSurvivesScan(t *testing.T) {
	c, _ := newTestCache(64<<10, 8<<10)
	body := strings.Repeat("x", 1<<10)
	scan := func(tag string) {
		for i := range 200 {
			run(t, c, exchange{url: fmt.Sprintf("http://edge.example/%s?i=%d", tag, i), header: fresh, body: body})
		}
	}
	run(t, c, exchange{url: "http://edge.example/again", header: fresh, body: "v1"})
	scan("a")
	if _, _, ok := lookup(t, c, "http://edge.example/again", nil); ok {
		t.Fatal("a never-hit entry survived a scan; the test's premise is wrong")
	}
	run(t, c, exchange{url: "http://edge.example/again", header: fresh, body: "v2"})
	scan("b")
	if _, got, ok := lookup(t, c, "http://edge.example/again", nil); !ok || got != "v2" {
		t.Fatalf("an entry stored again after eviction did not survive a scan (ok=%v body=%q)", ok, got)
	}
}

func TestStoreConditions(t *testing.T) {
	auth := http.Header{"Authorization": {"Bearer abc"}}
	future := time.Date(2026, 1, 2, 4, 0, 0, 0, time.UTC).Format(http.TimeFormat)
	date := time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC).Format(http.TimeFormat)
	older := time.Date(2026, 1, 2, 2, 0, 0, 0, time.UTC).Format(http.TimeFormat)
	later := time.Date(2026, 1, 2, 5, 0, 0, 0, time.UTC).Format(http.TimeFormat)
	cases := []struct {
		name string
		x    exchange
		want bool
	}{
		{"200 without freshness or validator", exchange{}, false},
		{"404 without freshness", exchange{status: 404}, false},
		{"200 with only ETag (every use would ask the origin)", exchange{header: http.Header{"Etag": {`"v1"`}}}, false},
		{"200 with only Last-Modified (no heuristic freshness)", exchange{header: http.Header{"Last-Modified": {date}}}, false},
		{"max-age=0", exchange{header: http.Header{"Cache-Control": {"max-age=0"}}}, false},
		{"max-age=0 with a future Expires", exchange{header: http.Header{"Cache-Control": {"max-age=0"}, "Expires": {future}}}, false},
		{"Age has used up max-age", exchange{header: http.Header{"Cache-Control": {"max-age=60"}, "Age": {"60"}}}, false},
		{"no-store", exchange{header: http.Header{"Cache-Control": {"no-store, max-age=60"}}}, false},
		{"private", exchange{header: http.Header{"Cache-Control": {"private, max-age=60"}}}, false},
		{"Vary: *", exchange{header: http.Header{"Cache-Control": {"max-age=60"}, "Vary": {"*"}}}, false},
		{"Set-Cookie", exchange{header: http.Header{"Cache-Control": {"max-age=60"}, "Set-Cookie": {"session=abc; HttpOnly"}}}, false},
		{"Set-Cookie with public", exchange{header: http.Header{"Cache-Control": {"public, max-age=60"}, "Set-Cookie": {"session=abc"}}}, false},
		{"Set-Cookie forced", exchange{header: http.Header{"Cache-Control": {"max-age=60"}, "Set-Cookie": {"session=abc"}}, force: true}, false},
		{"Vary: * forced", exchange{header: http.Header{"Cache-Control": {"max-age=60"}, "Vary": {"*"}}, force: true}, false},
		{"206", exchange{status: 206, header: fresh}, false},
		{"206 forced", exchange{status: 206, header: fresh, force: true}, false},
		{"304", exchange{status: 304, header: fresh}, false},
		{"412", exchange{status: 412, header: fresh}, false},
		{"412 forced", exchange{status: 412, header: fresh, force: true}, false},
		{"416", exchange{status: 416, header: fresh}, false},
		{"416 forced", exchange{status: 416, header: fresh, force: true}, false},
		{"HEAD", exchange{method: http.MethodHead, header: fresh}, false},
		{"HEAD forced", exchange{method: http.MethodHead, header: fresh, force: true}, false},
		{"request with Authorization", exchange{reqHeader: auth, header: fresh}, false},
		{"forced without freshness", exchange{force: true}, false},
		{"expired Expires", exchange{header: http.Header{"Date": {future}, "Expires": {date}}}, false},
		{"invalid Expires", exchange{header: http.Header{"Expires": {"0"}}}, false},

		{"max-age", exchange{header: fresh}, true},
		{"404 with max-age", exchange{status: 404, header: fresh}, true},
		{"s-maxage over max-age=0", exchange{header: http.Header{"Cache-Control": {"max-age=0, s-maxage=60"}}}, true},
		{"Expires after Date", exchange{header: http.Header{"Date": {date}, "Expires": {future}}}, true},
		{"Expires after a Date ahead of this clock", exchange{header: http.Header{"Date": {future}, "Expires": {later}}}, true},
		{"Expires passed, Date older still", exchange{header: http.Header{"Date": {older}, "Expires": {date}}}, false},
		{"Expires without Date", exchange{header: http.Header{"Expires": {future}}}, true},
		{"Age below max-age", exchange{header: http.Header{"Cache-Control": {"max-age=60"}, "Age": {"59"}}}, true},
		{"request with Authorization, response public", exchange{reqHeader: auth, header: http.Header{"Cache-Control": {"public, max-age=60"}}}, true},
		{"no-store forced", exchange{header: http.Header{"Cache-Control": {"no-store, max-age=60"}}, force: true}, true},
		{"request with Authorization forced", exchange{reqHeader: auth, header: fresh, force: true}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := newTestCache(1<<20, 1<<16)
			x := tc.x
			x.url = "http://edge.example/x"
			x.body = "payload"
			got, arranged := run(t, c, x)
			if got != "payload" {
				t.Fatalf("client received %q", got)
			}
			st := c.Stats()
			if stored := st.Entries == 1; stored != tc.want || arranged != tc.want {
				t.Fatalf("stored = %v (Store returned %v), want %v", stored, arranged, tc.want)
			}
			if !tc.want && st.Bytes != 0 {
				t.Fatalf("%d bytes charged for a response that was not stored", st.Bytes)
			}
			// An unauthenticated GET is the request that must (not) be answered.
			_, body, ok := lookup(t, c, x.url, nil)
			if ok != tc.want || (ok && body != "payload") {
				t.Fatalf("lookup: ok=%v body=%q, want ok=%v", ok, body, tc.want)
			}
		})
	}
}

// A body over the limit of one entry reaches the client whole and is not
// stored, whether its length is announced or not; without an announced length
// it is not buffered beyond the limit either.
func TestOversizeBodyIsPassedThroughNotStored(t *testing.T) {
	big := strings.Repeat("0123456789abcdef", 1<<12) // 64 KiB
	for _, unknown := range []bool{false, true} {
		t.Run(fmt.Sprintf("unknownLength=%v", unknown), func(t *testing.T) {
			c, _ := newTestCache(1<<20, 16<<10)
			got, arranged := run(t, c, exchange{url: "http://edge.example/big", header: fresh, body: big, unknownLength: unknown})
			if got != big {
				t.Fatalf("client received %d bytes, want %d", len(got), len(big))
			}
			if arranged != unknown {
				t.Fatalf("Store returned %v; a body with an announced length over the limit must not be captured at all", arranged)
			}
			st := c.Stats()
			if st.Entries != 0 || st.Bytes != 0 || st.TooLarge != 1 {
				t.Fatalf("stats %+v, want nothing stored and TooLarge=1", st)
			}
			if _, _, ok := lookup(t, c, "http://edge.example/big", nil); ok {
				t.Fatal("the oversize response is served from the cache")
			}
			if n := c.capturing.Load(); n != 0 {
				t.Fatalf("%d bytes still charged as being captured", n)
			}
		})
	}
}

// A body of unknown length is not buffered beyond the limit of one entry.
func TestCaptureStopsBufferingAtTheLimit(t *testing.T) {
	c, _ := newTestCache(1<<20, 16<<10)
	req := httptest.NewRequest(http.MethodGet, "http://edge.example/stream", nil)
	resp := &http.Response{StatusCode: 200, Header: fresh.Clone(), Body: io.NopCloser(bytes.NewReader(make([]byte, 1<<20))), ContentLength: -1, Request: req}
	if !c.Store("k", req, resp, StoreOptions{}) {
		t.Fatal("not arranged")
	}
	cb := resp.Body.(*captureBody)
	p := make([]byte, 4096)
	for {
		_, err := resp.Body.Read(p)
		if int64(cap(cb.buf)) > 2*c.limits.MaxObjectBytes {
			t.Fatalf("capture buffer grew to %d, limit %d", cap(cb.buf), c.limits.MaxObjectBytes)
		}
		if inFlight := c.capturing.Load(); inFlight > c.limits.MaxObjectBytes {
			t.Fatalf("%d bytes charged as being captured, limit of one entry %d", inFlight, c.limits.MaxObjectBytes)
		}
		if err != nil {
			break
		}
	}
}

// Bodies being captured at the same time are bounded together by MaxBytes.
func TestBodiesInFlightShareTheByteLimit(t *testing.T) {
	c, _ := newTestCache(10<<10, 8<<10)
	open := func(i int) *http.Response {
		req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("http://edge.example/f%d", i), nil)
		resp := &http.Response{StatusCode: 200, Header: fresh.Clone(), Body: io.NopCloser(bytes.NewReader(make([]byte, 6<<10))), ContentLength: -1, Request: req}
		if !c.Store(c.GenerateCacheKey(req), req, resp, StoreOptions{}) {
			t.Fatal("not arranged")
		}
		return resp
	}
	a, b := open(0), open(1)
	half := make([]byte, 5<<10)
	if _, err := io.ReadFull(a.Body, half); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(b.Body, half); err != nil {
		t.Fatal(err)
	}
	if n := c.capturing.Load(); n > 10<<10 {
		t.Fatalf("%d bytes held by bodies in flight, limit %d", n, 10<<10)
	}
	io.Copy(io.Discard, a.Body)
	io.Copy(io.Discard, b.Body)
	a.Body.Close()
	b.Body.Close()
	if st := c.Stats(); st.Entries != 1 || st.TooLarge != 1 {
		t.Fatalf("stats %+v, want one body stored and the other given up", st)
	}
	if n := c.capturing.Load(); n != 0 {
		t.Fatalf("%d bytes still charged as being captured", n)
	}
}

// A body of an announced length holds none of the budget for bodies in flight
// before its bytes arrive, so responses waiting on slow origins or clients do
// not keep others from being stored; what has been reserved for it is charged.
func TestAnnouncedLengthIsChargedAsItArrives(t *testing.T) {
	c, _ := newTestCache(90<<10, 80<<10)
	const size = 60 << 10
	open := func(i int) *http.Response {
		req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("http://edge.example/k%d", i), nil)
		resp := &http.Response{StatusCode: 200, Header: fresh.Clone(), Body: io.NopCloser(bytes.NewReader(make([]byte, size))), ContentLength: size, Request: req}
		if !c.Store(c.GenerateCacheKey(req), req, resp, StoreOptions{}) {
			t.Fatalf("response %d was not arranged to be stored", i)
		}
		return resp
	}
	var waiting []*http.Response
	for i := range 16 {
		waiting = append(waiting, open(i))
	}
	if n := c.capturing.Load(); n != 0 {
		t.Fatalf("%d bytes charged for 16 bodies of which nothing has arrived", n)
	}
	// One of them arrives whole while the others wait: it is stored, and its
	// buffer was never larger than the announced length.
	a := waiting[0]
	cb := a.Body.(*captureBody)
	p := make([]byte, 1000)
	for {
		_, err := a.Body.Read(p)
		if cap(cb.buf) > size || c.capturing.Load() > size {
			t.Fatalf("buffer capacity %d, charged %d, announced length %d", cap(cb.buf), c.capturing.Load(), size)
		}
		if err != nil {
			break
		}
	}
	if st := c.Stats(); st.Entries != 1 || st.TooLarge != 0 {
		t.Fatalf("stats %+v, want the body that arrived stored", st)
	}
	// Two more arrive at the same time: 60 KiB + 60 KiB is over the budget of
	// 90 KiB, so one is given up; the client still receives both whole.
	b, d := waiting[1], waiting[2]
	half := make([]byte, 40<<10)
	for _, r := range []*http.Response{b, d} {
		if _, err := io.ReadFull(r.Body, half); err != nil {
			t.Fatal(err)
		}
	}
	if n := c.capturing.Load(); n > 90<<10 {
		t.Fatalf("%d bytes held by bodies in flight, limit %d", n, 90<<10)
	}
	for _, r := range waiting[1:] {
		rest, _ := io.ReadAll(r.Body)
		r.Body.Close()
		if r != b && r != d && len(rest) != size {
			t.Fatalf("client received %d bytes, want %d", len(rest), size)
		}
		if (r == b || r == d) && len(rest) != size-len(half) {
			t.Fatalf("client received %d more bytes, want %d", len(rest), size-len(half))
		}
	}
	if st := c.Stats(); st.TooLarge != 1 || c.capturing.Load() != 0 {
		t.Fatalf("stats %+v, capturing %d: want one body given up and nothing left charged", st, c.capturing.Load())
	}
}

// A response stored again under a key that is in the main queue stays there
// with its hits: a popular URL fetched again after it expired does not start
// over in the small queue, where a scan would push it out.
func TestReplacementKeepsItsPlaceInTheMainQueue(t *testing.T) {
	c, clk := newTestCache(64<<10, 8<<10)
	body := strings.Repeat("x", 1<<10)
	scan := func(tag string) {
		for i := range 200 {
			run(t, c, exchange{url: fmt.Sprintf("http://edge.example/%s?i=%d", tag, i), header: fresh, body: body})
		}
	}
	const url = "http://edge.example/popular"
	run(t, c, exchange{url: url, header: fresh, body: "v1"})
	lookup(t, c, url, nil)
	scan("a")
	if es := c.s.get(keyOf(c, url)); len(es) != 1 || !es[0].inMain {
		t.Fatalf("the entry that was hit is not in the main queue (%d stored); the test's premise is wrong", len(es))
	}
	// It expires; the miss fetches it again.
	clk.t = clk.t.Add(61 * time.Second)
	if _, _, ok := lookup(t, c, url, nil); ok {
		t.Fatal("an expired entry was served")
	}
	before := c.Stats()
	run(t, c, exchange{url: url, header: fresh, body: "v2"})
	if es := c.s.get(keyOf(c, url)); len(es) != 1 || !es[0].inMain {
		t.Fatalf("the replacement is not in the main queue (%d stored)", len(es))
	}
	if st := c.Stats(); st.Entries != before.Entries || st.Bytes != before.Bytes || st.Evictions != before.Evictions {
		t.Fatalf("replacing a same-size entry changed the stats from %+v to %+v", before, st)
	}
	scan("b")
	if _, got, ok := lookup(t, c, url, nil); !ok || got != "v2" {
		t.Fatalf("the replacement did not survive a scan (ok=%v body=%q)", ok, got)
	}
	if st := c.Stats(); st.Bytes > 64<<10 {
		t.Fatalf("%d bytes stored, limit %d", st.Bytes, 64<<10)
	}
}

// An HTTP/1 body that ends when the connection closes is not stored: a cut
// connection cannot be told from its end.
func TestCloseDelimitedBodyIsNotStored(t *testing.T) {
	c, _ := newTestCache(1<<20, 1<<16)
	req := httptest.NewRequest(http.MethodGet, "http://edge.example/old", nil)
	resp := &http.Response{StatusCode: 200, ProtoMajor: 1, Header: fresh.Clone(), Body: io.NopCloser(strings.NewReader("body")), ContentLength: -1, Request: req}
	if c.Store("k", req, resp, StoreOptions{}) {
		t.Fatal("arranged to store a close-delimited body")
	}
	resp.Uncompressed = true
	if !c.Store("k", req, resp, StoreOptions{}) {
		t.Fatal("a body the transport decompressed (no length left) was refused")
	}
	resp.Uncompressed = false
	resp.Body = io.NopCloser(strings.NewReader("body"))
	resp.TransferEncoding = []string{"chunked"}
	if !c.Store("k", req, resp, StoreOptions{}) {
		t.Fatal("a chunked body was refused")
	}
}

// A body the caller closes before its end (client gone, origin error) is not
// stored as if it were the whole response.
func TestBodyClosedEarlyIsNotStored(t *testing.T) {
	c, _ := newTestCache(1<<20, 1<<16)
	req := httptest.NewRequest(http.MethodGet, "http://edge.example/cut", nil)
	resp := &http.Response{StatusCode: 200, Header: fresh.Clone(), Body: io.NopCloser(strings.NewReader("whole body")), ContentLength: 10, Request: req}
	if !c.Store("k", req, resp, StoreOptions{}) {
		t.Fatal("not arranged")
	}
	if _, err := io.ReadFull(resp.Body, make([]byte, 5)); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if st := c.Stats(); st.Entries != 0 || st.Bytes != 0 {
		t.Fatalf("stats %+v after an early close", st)
	}
	if n := c.capturing.Load(); n != 0 {
		t.Fatalf("%d bytes still charged as being captured", n)
	}
}

// Entries and bytes follow what is stored, replaced, expired and evicted.
func TestStatsFollowStoreExpiryAndEviction(t *testing.T) {
	c, clk := newTestCache(8<<10, 4<<10)
	if st := c.Stats(); st != (Stats{}) {
		t.Fatalf("empty cache: %+v", st)
	}
	run(t, c, exchange{url: "http://edge.example/a", header: fresh, body: strings.Repeat("a", 1000)})
	one := c.Stats()
	if one.Entries != 1 || one.Bytes < 1000 || one.Bytes > 2000 {
		t.Fatalf("after one 1000-byte response: %+v", one)
	}
	// The same key again replaces the entry; that is not an eviction.
	run(t, c, exchange{url: "http://edge.example/a", header: fresh, body: strings.Repeat("a", 1500)})
	if st := c.Stats(); st.Entries != 1 || st.Bytes != one.Bytes+500 || st.Evictions != 0 {
		t.Fatalf("after replacing it with 1500 bytes: %+v (was %+v)", st, one)
	}
	run(t, c, exchange{url: "http://edge.example/b", header: http.Header{"Cache-Control": {"max-age=600"}}, body: strings.Repeat("b", 1000)})
	two := c.Stats()
	if two.Entries != 2 || two.Bytes <= one.Bytes+500 {
		t.Fatalf("after a second entry: %+v", two)
	}

	// /a (max-age=60) expires: it is not served and the sweep removes it; the
	// longer-lived /b stays.
	clk.t = clk.t.Add(61 * time.Second)
	if _, _, ok := lookup(t, c, "http://edge.example/a", nil); ok {
		t.Fatal("an expired entry was served")
	}
	if n := c.Sweep(); n != 1 {
		t.Fatalf("Sweep removed %d entries, want 1", n)
	}
	if st := c.Stats(); st.Entries != 1 || st.Bytes >= two.Bytes || st.Evictions != 0 {
		t.Fatalf("after the expired entry was swept: %+v", st)
	}
	resp, _, ok := lookup(t, c, "http://edge.example/b", nil)
	if !ok || resp.Header.Get("Age") != "61" {
		t.Fatalf("the fresh entry: ok=%v Age=%q, want Age 61", ok, resp.Header.Get("Age"))
	}
	// Sweep drops the expired entries nothing looks up.
	clk.t = clk.t.Add(600 * time.Second)
	if n := c.Sweep(); n != 1 {
		t.Fatalf("Sweep removed %d entries, want 1", n)
	}
	if st := c.Stats(); st.Entries != 0 || st.Bytes != 0 {
		t.Fatalf("after Sweep: %+v", st)
	}

	// Filling past the limit evicts; every eviction takes its bytes with it.
	for i := range 10 {
		run(t, c, exchange{url: "http://edge.example/fill" + strconv.Itoa(i), header: fresh, body: strings.Repeat("f", 2000)})
	}
	st := c.Stats()
	if st.Evictions == 0 || st.Entries+int(st.Evictions) != 10 || st.Bytes > 8<<10 || st.Bytes < int64(st.Entries)*2000 {
		t.Fatalf("after filling past the limit: %+v", st)
	}
}

// Only the request header fields that Vary names are kept, and they decide
// whether a later request may be answered.
func TestVaryKeepsOnlyNamedRequestFields(t *testing.T) {
	c, _ := newTestCache(1<<20, 1<<16)
	run(t, c, exchange{
		url:       "http://edge.example/v",
		reqHeader: http.Header{"Accept-Encoding": {"gzip"}, "Cookie": {"session=secret"}},
		header:    http.Header{"Cache-Control": {"max-age=60"}, "Vary": {"accept-encoding"}},
		body:      "gz",
	})
	es := c.s.get(keyOf(c, "http://edge.example/v"))
	if len(es) != 1 {
		t.Fatalf("%d stored", len(es))
	}
	if want := "\"Accept-Encoding\" \"gzip\"\n"; es[0].variant != want {
		t.Fatalf("kept %q of the request, want %q", es[0].variant, want)
	}
	if _, _, ok := lookup(t, c, "http://edge.example/v", http.Header{"Accept-Encoding": {"gzip"}}); !ok {
		t.Fatal("a request with the same Accept-Encoding was not answered")
	}
	if _, _, ok := lookup(t, c, "http://edge.example/v", http.Header{"Accept-Encoding": {"br"}}); ok {
		t.Fatal("a request with another Accept-Encoding was answered")
	}
	if _, _, ok := lookup(t, c, "http://edge.example/v", nil); ok {
		t.Fatal("a request without Accept-Encoding was answered")
	}
}

func TestZeroLimitStoresNothing(t *testing.T) {
	c, _ := newTestCache(0, 4<<10)
	if got, _ := run(t, c, exchange{url: "http://edge.example/x", header: fresh, body: "payload"}); got != "payload" {
		t.Fatalf("client received %q", got)
	}
	if st := c.Stats(); st.Entries != 0 || st.Bytes != 0 {
		t.Fatalf("stats %+v", st)
	}
}
