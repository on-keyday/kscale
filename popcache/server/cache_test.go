package server

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/on-keyday/kscale/popcache/cache"
)

// cacheTestServer is a popcache Server in front of an origin that answers by
// path, with small cache limits (16 KiB in all, 4 KiB for one response).
func cacheTestServer(t *testing.T) (h http.Handler, s *Server, originHits *atomic.Int64) {
	t.Helper()
	originHits = &atomic.Int64{}
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originHits.Add(1)
		switch {
		case r.URL.Path == "/fresh":
			w.Header().Set("Cache-Control", "max-age=60")
			io.WriteString(w, "fresh body")
		case r.URL.Path == "/plain":
			io.WriteString(w, "plain body")
		case r.URL.Path == "/big":
			// 64 KiB without a Content-Length, sent in pieces.
			w.Header().Set("Cache-Control", "max-age=60")
			for range 64 {
				io.WriteString(w, strings.Repeat("b", 1<<10))
				w.(http.Flusher).Flush()
			}
		case r.URL.Path == "/big-known":
			w.Header().Set("Cache-Control", "max-age=60")
			w.Header().Set("Content-Length", fmt.Sprint(64<<10))
			io.WriteString(w, strings.Repeat("k", 64<<10))
		case r.URL.Path == "/gzip":
			// Fresh by Expires only, body compressed by the origin.
			w.Header().Set("Expires", time.Now().Add(time.Hour).UTC().Format(http.TimeFormat))
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Encoding", "gzip")
			w.Header().Set("Etag", `"g1"`)
			w.Write(gzipBytes(`{"from":"origin"}`))
		case r.URL.Path == "/login":
			// Fresh, and sets a cookie that differs for every request.
			w.Header().Set("Cache-Control", "max-age=60")
			w.Header().Set("Set-Cookie", fmt.Sprintf("session=user%d; HttpOnly", originHits.Load()))
			io.WriteString(w, "welcome")
		case r.URL.Path == "/moved":
			w.Header().Set("Expires", time.Now().Add(time.Hour).UTC().Format(http.TimeFormat))
			w.Header().Set("Location", "https://edge.example/new-place")
			w.WriteHeader(http.StatusMovedPermanently)
		case strings.HasPrefix(r.URL.Path, "/fill/"):
			w.Header().Set("Cache-Control", "max-age=60")
			io.WriteString(w, strings.Repeat("f", 2<<10))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(origin.Close)
	s, err := NewServer(Config{
		NodeID:      "popcache",
		OriginURL:   origin.URL,
		CacheLimits: cache.Limits{MaxBytes: 16 << 10, MaxObjectBytes: 4 << 10},
	}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	return s.setHandlers(), s, originHits
}

func gzipBytes(s string) []byte {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	io.WriteString(zw, s)
	zw.Close()
	return buf.Bytes()
}

func edgeDo(h http.Handler, method, path string) *httptest.ResponseRecorder {
	return edgeDoHeader(h, method, path, nil)
}

func edgeDoHeader(h http.Handler, method, path string, header http.Header) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(method, "http://edge.example"+path, nil)
	for k, v := range header {
		req.Header[k] = v
	}
	h.ServeHTTP(rec, req)
	return rec
}

// A response with a freshness lifetime is stored while it is streamed and
// answers the next request without the origin.
func TestFreshResponseIsStoredAndServed(t *testing.T) {
	h, s, originHits := cacheTestServer(t)
	first := edgeDo(h, "GET", "/fresh")
	if first.Body.String() != "fresh body" || first.Header().Get("X-KScale-PoPCache-Hit") != "false" {
		t.Fatalf("first: %q hit=%q", first.Body.String(), first.Header().Get("X-KScale-PoPCache-Hit"))
	}
	second := edgeDo(h, "GET", "/fresh")
	if second.Body.String() != "fresh body" || second.Header().Get("X-KScale-PoPCache-Hit") != "true" {
		t.Fatalf("second: %q hit=%q", second.Body.String(), second.Header().Get("X-KScale-PoPCache-Hit"))
	}
	if n := originHits.Load(); n != 1 {
		t.Fatalf("origin was asked %d times, want 1", n)
	}
	if st := s.cache.Stats(); st.Entries != 1 {
		t.Fatalf("cache stats %+v", st)
	}
}

// Responses that could never be served from the cache are not stored: a 200
// without Cache-Control, Expires or a validator, and a 404 without freshness —
// one for each unique path a scanner asks for.
func TestResponsesWithoutFreshnessAreNotStored(t *testing.T) {
	h, s, originHits := cacheTestServer(t)
	for i := range 2 {
		if rec := edgeDo(h, "GET", "/plain"); rec.Code != 200 || rec.Body.String() != "plain body" {
			t.Fatalf("/plain #%d: %d %q", i, rec.Code, rec.Body.String())
		}
	}
	for i := range 50 {
		if rec := edgeDo(h, "GET", fmt.Sprintf("/scan/%d.php?x=%d", i, i)); rec.Code != 404 {
			t.Fatalf("scan #%d: %d", i, rec.Code)
		}
	}
	if n := originHits.Load(); n != 52 {
		t.Fatalf("origin was asked %d times, want 52 (nothing answered from the cache)", n)
	}
	if st := s.cache.Stats(); st.Entries != 0 || st.Bytes != 0 {
		t.Fatalf("cache stats %+v, want nothing stored", st)
	}
}

// A body over the limit of one response reaches the client whole and is not
// stored, with and without a Content-Length.
func TestOversizeResponseReachesClientAndIsNotStored(t *testing.T) {
	for path, fill := range map[string]string{"/big": "b", "/big-known": "k"} {
		t.Run(path, func(t *testing.T) {
			h, s, originHits := cacheTestServer(t)
			for i := range 2 {
				rec := edgeDo(h, "GET", path)
				if rec.Code != 200 || rec.Body.String() != strings.Repeat(fill, 64<<10) {
					t.Fatalf("#%d: status %d, %d bytes, want all %d", i, rec.Code, rec.Body.Len(), 64<<10)
				}
				if rec.Header().Get("X-KScale-PoPCache-Hit") != "false" {
					t.Fatalf("#%d was answered from the cache", i)
				}
			}
			if n := originHits.Load(); n != 2 {
				t.Fatalf("origin was asked %d times, want 2", n)
			}
			if st := s.cache.Stats(); st.Entries != 0 || st.Bytes != 0 || st.TooLarge != 2 {
				t.Fatalf("cache stats %+v, want nothing stored and TooLarge=2", st)
			}
			s.syncCacheMetrics()
			if m := s.connStat.GetMetrics(); m.CacheTooLargeTotal != 2 || m.CacheEntries != 0 {
				t.Fatalf("metrics: too_large=%d entries=%d", m.CacheTooLargeTotal, m.CacheEntries)
			}
		})
	}
}

// The entry, byte and eviction metrics follow the cache: they rise as responses
// are stored, the bytes stay within the limit, and evictions are counted once.
func TestCacheMetricsFollowStoreAndEviction(t *testing.T) {
	h, s, _ := cacheTestServer(t)
	metrics := func() (entries, bytes, evictions uint64) {
		s.syncCacheMetrics()
		m := s.connStat.GetMetrics()
		return m.CacheEntries, m.CacheBytes, m.CacheEvictionsTotal
	}
	if e, b, ev := metrics(); e != 0 || b != 0 || ev != 0 {
		t.Fatalf("empty: entries=%d bytes=%d evictions=%d", e, b, ev)
	}
	edgeDo(h, "GET", "/fill/0")
	e1, b1, ev1 := metrics()
	if e1 != 1 || b1 < 2<<10 || b1 > 4<<10 || ev1 != 0 {
		t.Fatalf("one 2 KiB response: entries=%d bytes=%d evictions=%d", e1, b1, ev1)
	}
	edgeDo(h, "GET", "/fill/1")
	if e, b, ev := metrics(); e != 2 || b != 2*b1 || ev != 0 {
		t.Fatalf("two: entries=%d bytes=%d evictions=%d", e, b, ev)
	}
	const total = 40 // 80 KiB of bodies into 16 KiB
	for i := 2; i < total; i++ {
		edgeDo(h, "GET", fmt.Sprintf("/fill/%d", i))
		if _, b, _ := metrics(); b > 16<<10 {
			t.Fatalf("after %d responses the byte metric is %d, limit %d", i+1, b, 16<<10)
		}
	}
	e, b, ev := metrics()
	if ev == 0 || e+ev != total || b < e*b1 || b > e*(b1+8) {
		t.Fatalf("after %d responses: entries=%d bytes=%d evictions=%d (one entry = %d bytes)", total, e, b, ev, b1)
	}
	// A second sync without a change adds nothing to the totals.
	if _, _, again := metrics(); again != ev {
		t.Fatalf("evictions went from %d to %d without an eviction", ev, again)
	}
}

// A hit returns the stored header fields with the stored body. The two
// responses here are fresh by Expires only: a compressed body is useless
// without its Content-Encoding, and a redirect without its Location.
func TestHitReturnsStoredHeader(t *testing.T) {
	h, _, originHits := cacheTestServer(t)

	// The client accepts gzip, so the origin's compressed body is passed on
	// (and stored) as it is.
	acceptGzip := http.Header{"Accept-Encoding": {"gzip"}}
	edgeDoHeader(h, "GET", "/gzip", acceptGzip)
	hit := edgeDoHeader(h, "GET", "/gzip", acceptGzip)
	if hit.Header().Get("X-KScale-PoPCache-Hit") != "true" || originHits.Load() != 1 {
		t.Fatalf("second request: hit=%q, origin asked %d times", hit.Header().Get("X-KScale-PoPCache-Hit"), originHits.Load())
	}
	for name, want := range map[string]string{
		"Content-Encoding": "gzip",
		"Content-Type":     "application/json",
		"Etag":             `"g1"`,
	} {
		if got := hit.Header().Get(name); got != want {
			t.Errorf("hit: %s = %q, want %q", name, got, want)
		}
	}
	if hit.Header().Get("Expires") == "" || hit.Header().Get("Age") == "" {
		t.Errorf("hit: Expires=%q Age=%q, want both", hit.Header().Get("Expires"), hit.Header().Get("Age"))
	}
	zr, err := gzip.NewReader(hit.Body)
	if err != nil {
		t.Fatalf("hit body is not the gzip the header announces: %v", err)
	}
	if plain, _ := io.ReadAll(zr); string(plain) != `{"from":"origin"}` {
		t.Fatalf("hit body decodes to %q", plain)
	}

	originHits.Store(0)
	edgeDo(h, "GET", "/moved")
	moved := edgeDo(h, "GET", "/moved")
	if moved.Header().Get("X-KScale-PoPCache-Hit") != "true" || originHits.Load() != 1 {
		t.Fatalf("second request: hit=%q, origin asked %d times", moved.Header().Get("X-KScale-PoPCache-Hit"), originHits.Load())
	}
	if moved.Code != http.StatusMovedPermanently || moved.Header().Get("Location") != "https://edge.example/new-place" {
		t.Fatalf("hit: status %d, Location %q", moved.Code, moved.Header().Get("Location"))
	}

	// A HEAD answered from the cache has the header fields and no body.
	head := edgeDoHeader(h, "HEAD", "/gzip", acceptGzip)
	if head.Header().Get("X-KScale-PoPCache-Hit") != "true" || head.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("HEAD: hit=%q Content-Encoding=%q", head.Header().Get("X-KScale-PoPCache-Hit"), head.Header().Get("Content-Encoding"))
	}
}

// Hop-by-hop fields, and the ones Connection names, stay out of a hit.
func TestCopyEndToEndHeader(t *testing.T) {
	src := http.Header{
		"Content-Type":      {"text/plain"},
		"Connection":        {"close, X-Per-Hop"},
		"X-Per-Hop":         {"1"},
		"Keep-Alive":        {"timeout=5"},
		"Transfer-Encoding": {"chunked"},
		"Set-Cookie":        {"a=1", "b=2"},
	}
	dst := http.Header{"X-Already": {"kept"}}
	copyEndToEndHeader(dst, src)
	want := http.Header{"X-Already": {"kept"}, "Content-Type": {"text/plain"}, "Set-Cookie": {"a=1", "b=2"}}
	if !reflect.DeepEqual(dst, want) {
		t.Fatalf("got %v, want %v", dst, want)
	}
}

// A client that does not ask for gzip gets the body the proxy's transport
// decompressed (the transport asks the origin for gzip by itself); that
// response has no length left and is stored all the same.
func TestTransportDecompressedResponseIsStored(t *testing.T) {
	h, _, originHits := cacheTestServer(t)
	for i := range 2 {
		rec := edgeDo(h, "GET", "/gzip")
		if rec.Body.String() != `{"from":"origin"}` || rec.Header().Get("Content-Encoding") != "" {
			t.Fatalf("#%d: body %q, Content-Encoding %q", i, rec.Body.String(), rec.Header().Get("Content-Encoding"))
		}
	}
	if n := originHits.Load(); n != 1 {
		t.Fatalf("origin was asked %d times, want 1", n)
	}
}

// A response with Set-Cookie is not stored, however fresh: a hit returns the
// stored header fields, so the second client would be given the first
// client's cookie.
func TestResponseWithSetCookieIsNotStored(t *testing.T) {
	h, s, originHits := cacheTestServer(t)
	first := edgeDo(h, "GET", "/login")
	second := edgeDo(h, "GET", "/login")
	c1, c2 := first.Header().Get("Set-Cookie"), second.Header().Get("Set-Cookie")
	if c1 != "session=user1; HttpOnly" || c2 != "session=user2; HttpOnly" {
		t.Fatalf("Set-Cookie: first %q, second %q; want each client its own from the origin", c1, c2)
	}
	if second.Header().Get("X-KScale-PoPCache-Hit") != "false" || second.Body.String() != "welcome" {
		t.Fatalf("second request: hit=%q body=%q", second.Header().Get("X-KScale-PoPCache-Hit"), second.Body.String())
	}
	if n := originHits.Load(); n != 2 {
		t.Fatalf("origin was asked %d times, want 2", n)
	}
	if st := s.cache.Stats(); st.Entries != 0 || st.Bytes != 0 {
		t.Fatalf("cache stats %+v, want nothing stored", st)
	}
}
