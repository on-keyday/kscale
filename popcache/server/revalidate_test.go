package server

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/on-keyday/kscale/popcache/edge"
)

// scriptedOrigin answers every request with answer and keeps the requests' headers.
type scriptedOrigin struct {
	*httptest.Server
	mu     sync.Mutex
	answer http.HandlerFunc
	asked  []*http.Request
}

func (o *scriptedOrigin) set(h http.HandlerFunc) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.answer = h
}

func (o *scriptedOrigin) requests() []*http.Request {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]*http.Request(nil), o.asked...)
}

// newServerMu: wazero fills in a package variable, unlocked, when the first runtime
// is made, and these tests run in parallel.
var newServerMu sync.Mutex

func revalidateServer(t *testing.T, answer http.HandlerFunc) (*Server, http.Handler, *scriptedOrigin) {
	t.Helper()
	o := &scriptedOrigin{answer: answer}
	o.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		o.mu.Lock()
		o.asked = append(o.asked, r.Clone(r.Context()))
		h := o.answer
		o.mu.Unlock()
		h(w, r)
	}))
	t.Cleanup(o.Close)
	newServerMu.Lock()
	s, err := NewServer(Config{NodeID: "popcache", OriginURL: o.URL}, slog.New(slog.DiscardHandler))
	newServerMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	return s, s.setHandlers(), o
}

// etagOrigin has body under etag and answers a matching If-None-Match with a 304.
func etagOrigin(cc, etag, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", cc)
		w.Header().Set("Etag", etag)
		if r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		io.WriteString(w, body)
	}
}

func answerWith(status int, cc, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if cc != "" {
			w.Header().Set("Cache-Control", cc)
		}
		w.WriteHeader(status)
		io.WriteString(w, body)
	}
}

func expect(t *testing.T, what string, rec *httptest.ResponseRecorder, code int, body, state string) {
	t.Helper()
	hit := "false"
	if state != "" {
		hit = "true"
	}
	if rec.Code != code || rec.Body.String() != body || rec.Header().Get(cacheStateHeader) != state || rec.Header().Get("X-KScale-PoPCache-Hit") != hit {
		t.Fatalf("%s: %d %q state=%q hit=%q, want %d %q state=%q hit=%s", what, rec.Code, rec.Body.String(),
			rec.Header().Get(cacheStateHeader), rec.Header().Get("X-KScale-PoPCache-Hit"), code, body, state, hit)
	}
}

// expire waits until a max-age=1 entry is stale.
func expire() { time.Sleep(1100 * time.Millisecond) }

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal(what)
		}
	}
}

func TestExpiredEntryIsRevalidated(t *testing.T) {
	t.Parallel()
	s, h, o := revalidateServer(t, etagOrigin("max-age=1", `"v1"`, "body one"))
	expect(t, "first", edgeDo(h, "GET", "/a"), 200, "body one", "")
	expect(t, "second", edgeDo(h, "GET", "/a"), 200, "body one", "fresh")
	expire()
	// This client has another version; the origin is asked about the stored one.
	expect(t, "expired", edgeDoHeader(h, "GET", "/a", http.Header{"If-None-Match": {`"v0"`}}), 200, "body one", "revalidated")
	asked := o.requests()
	if len(asked) != 2 || strings.Join(asked[1].Header.Values("If-None-Match"), "|") != `"v1"` {
		t.Fatalf("origin asked %d times, last with If-None-Match %q", len(asked), asked[len(asked)-1].Header.Values("If-None-Match"))
	}
	expect(t, "after the 304", edgeDo(h, "GET", "/a"), 200, "body one", "fresh")
	expire()
	// One that has the stored version gets a 304 itself.
	expect(t, "client has it", edgeDoHeader(h, "GET", "/a", http.Header{"If-None-Match": {`"v1"`}}), 304, "", "revalidated")
	expire()
	o.set(etagOrigin("max-age=1", `"v2"`, "body two"))
	expect(t, "changed", edgeDo(h, "GET", "/a"), 200, "body two", "")
	expect(t, "new one stored", edgeDo(h, "GET", "/a"), 200, "body two", "fresh")
	if m := s.connStat.GetMetrics(); m.CacheRevalidatedTotal != 2 || m.CacheHitsTotal != 5 || m.CacheMissesTotal != 2 {
		t.Fatalf("revalidated %d, hits %d, misses %d", m.CacheRevalidatedTotal, m.CacheHitsTotal, m.CacheMissesTotal)
	}
}

func TestStaleIfError(t *testing.T) {
	t.Parallel()
	hang := func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(2 * time.Second): // or closing the origin waits for the background
		}
	}
	for _, tc := range []struct {
		name, cc string
		fail     http.HandlerFunc // nil: the origin is gone
		code     int
		body     string
		state    string
	}{
		{"origin gone", "max-age=1, stale-if-error=60", nil, 200, "good", "stale-if-error"},
		{"503", "max-age=1, stale-if-error=60", answerWith(503, "", "down"), 200, "good", "stale-if-error"},
		{"no answer", "max-age=1, stale-if-error=60", hang, 200, "good", "stale-if-error"},
		{"503, must-revalidate", "max-age=1, stale-if-error=60, must-revalidate", answerWith(503, "", "down"), 503, "down", ""},
		{"503, not allowed", "max-age=1", answerWith(503, "", "down"), 503, "down", ""},
		{"404 is an answer", "max-age=1, stale-if-error=60", answerWith(404, "", "none"), 404, "none", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s, h, o := revalidateServer(t, etagOrigin(tc.cc, `"v1"`, "good"))
			s.impatientOrigin.(*http.Transport).ResponseHeaderTimeout = 200 * time.Millisecond
			expect(t, "first", edgeDo(h, "GET", "/a"), 200, "good", "")
			expire()
			if tc.fail == nil {
				o.Close()
			} else {
				o.set(tc.fail)
			}
			expect(t, "failing", edgeDo(h, "GET", "/a"), tc.code, tc.body, tc.state)
			want := uint64(0)
			if tc.state != "" {
				want = 1
			}
			if m := s.connStat.GetMetrics(); m.CacheStaleIfErrorTotal != want {
				t.Fatalf("metric %d, want %d", m.CacheStaleIfErrorTotal, want)
			}
			if tc.code == 404 { // what the origin removed does not come back
				o.set(answerWith(503, "", "down"))
				expect(t, "failing after the 404", edgeDo(h, "GET", "/a"), 503, "down", "")
			}
		})
	}
	t.Run("origin gone, must-revalidate", func(t *testing.T) {
		t.Parallel()
		_, h, o := revalidateServer(t, etagOrigin("max-age=1, stale-if-error=60, must-revalidate", `"v1"`, "good"))
		edgeDo(h, "GET", "/a")
		expire()
		o.Close()
		if rec := edgeDo(h, "GET", "/a"); rec.Code != 502 || rec.Body.Len() != 0 {
			t.Fatalf("%d %q", rec.Code, rec.Body.String())
		}
	})
}

func TestStaleWhileRevalidate(t *testing.T) {
	t.Parallel()
	const cc = "max-age=1, stale-while-revalidate=60"
	s, h, o := revalidateServer(t, etagOrigin(cc, `"v1"`, "one"))
	edgeDo(h, "GET", "/a")
	expire()
	release := make(chan struct{})
	o.set(func(w http.ResponseWriter, r *http.Request) {
		<-release
		etagOrigin(cc, `"v2"`, "two")(w, r)
	})
	// The origin does not answer yet: all get the stale one at once, a single
	// request goes to the origin.
	for range 5 {
		expect(t, "stale", edgeDoHeader(h, "GET", "/a", http.Header{"Range": {"bytes=0-0"}}), 200, "one", "stale-while-revalidate")
	}
	close(release)
	eventually(t, "the background revalidation did not store the new response", func() bool {
		return edgeDo(h, "GET", "/a").Body.String() == "two"
	})
	asked := o.requests()
	if len(asked) != 2 || asked[1].Header.Get("If-None-Match") != `"v1"` || asked[1].Header.Get("Range") != "" {
		t.Fatalf("origin asked %d times, last with %v", len(asked), asked[len(asked)-1].Header)
	}
	if m := s.connStat.GetMetrics(); m.CacheStaleWhileRevalidateTotal < 5 || m.CacheMissesTotal != 1 {
		t.Fatalf("stale %d, misses %d", m.CacheStaleWhileRevalidateTotal, m.CacheMissesTotal)
	}
	idle := func() bool {
		s.revalidating.mu.Lock()
		defer s.revalidating.mu.Unlock()
		return len(s.revalidating.running) == 0
	}
	eventually(t, "still marked as running", idle)

	// A failing one is counted, leaves the entry, and the next request tries again.
	expire()
	o.set(answerWith(503, "", "down"))
	for i := range 2 {
		expect(t, "origin down", edgeDo(h, "GET", "/a"), 200, "two", "stale-while-revalidate")
		eventually(t, "failure not counted", func() bool { return s.connStat.GetMetrics().CacheBackgroundFailuresTotal == uint64(i+1) })
		eventually(t, "still marked as running", idle)
	}
	// A 304 renews it.
	o.set(etagOrigin(cc, `"v2"`, "two"))
	edgeDo(h, "GET", "/a")
	eventually(t, "not renewed", func() bool { return s.connStat.GetMetrics().CacheRevalidatedTotal == 1 })
	expect(t, "renewed", edgeDo(h, "GET", "/a"), 200, "two", "fresh")
}

func TestVariantsBothHit(t *testing.T) {
	t.Parallel()
	_, h, o := revalidateServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "max-age=60")
		w.Header().Set("Vary", "Accept-Encoding")
		if strings.Contains(r.Header.Get("Accept-Encoding"), "br") {
			w.Header().Set("Content-Encoding", "br")
			io.WriteString(w, "for br")
			return
		}
		io.WriteString(w, "for others")
	})
	for i := range 3 {
		state := "fresh"
		if i == 0 {
			state = ""
		}
		expect(t, "br", edgeDoHeader(h, "GET", "/a", http.Header{"Accept-Encoding": {"gzip, br"}}), 200, "for br", state)
		expect(t, "identity", edgeDoHeader(h, "GET", "/a", http.Header{"Accept-Encoding": {"identity"}}), 200, "for others", state)
	}
	if n := len(o.requests()); n != 2 {
		t.Fatalf("origin asked %d times, want 2", n)
	}
}

// The cookie of a 304 goes to the client whose request it answers, no other.
func TestCookieOfA304IsNotStored(t *testing.T) {
	t.Parallel()
	_, h, _ := revalidateServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("If-None-Match") != "" {
			w.Header().Set("Set-Cookie", "session=one")
		}
		etagOrigin("max-age=1", `"v1"`, "body")(w, r)
	})
	edgeDo(h, "GET", "/a")
	expire()
	rec := edgeDo(h, "GET", "/a")
	expect(t, "revalidated", rec, 200, "body", "revalidated")
	if c := rec.Header().Get("Set-Cookie"); c != "session=one" {
		t.Fatalf("its client got %q", c)
	}
	rec = edgeDo(h, "GET", "/a")
	expect(t, "next client", rec, 200, "body", "fresh")
	if c := rec.Header().Get("Set-Cookie"); c != "" {
		t.Fatalf("another client got %q", c)
	}
}

// With a module on the route, its response phase shapes the response from a whole
// one each time: no condition of the cache's own, nothing in the background.
func TestModuleSeesWholeResponses(t *testing.T) {
	t.Parallel()
	s, _, o := revalidateServer(t, etagOrigin("no-store", `"v1"`, "body"))
	s.ec = &fakeEdge{respDiffs: []edge.DiffData{
		fieldDiff("Cache-Control", "max-age=1, stale-while-revalidate=60, stale-if-error=60"), statusDiff(200),
	}}
	h := http.HandlerFunc(s.mainHandler)
	for _, state := range []string{"", "fresh", "expired", "fresh"} {
		if state == "expired" {
			expire()
			state = ""
		}
		expect(t, "state "+state, edgeDo(h, "GET", "/a"), 200, "body", state)
	}
	asked := o.requests()
	if len(asked) != 2 || asked[1].Header.Get("If-None-Match") != "" {
		t.Fatalf("origin asked %d times, last with %v", len(asked), asked[len(asked)-1].Header)
	}
	expire()
	o.Close()
	expect(t, "origin gone", edgeDo(h, "GET", "/a"), 200, "body", "stale-if-error")
}

// An origin that is slower than clients are made to wait still renews the entry; a
// body that is cut in the background is a failure.
func TestSlowOriginRenewsInTheBackground(t *testing.T) {
	t.Parallel()
	const cc = "max-age=1, stale-if-error=60"
	s, h, o := revalidateServer(t, etagOrigin(cc, `"v1"`, "one"))
	s.impatientOrigin.(*http.Transport).ResponseHeaderTimeout = 50 * time.Millisecond
	edgeDo(h, "GET", "/a")
	expire()
	o.set(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(300 * time.Millisecond)
		w.Header().Set("Cache-Control", cc)
		w.Header().Set("Content-Length", "100")
		io.WriteString(w, "cut")
	})
	expect(t, "cut", edgeDo(h, "GET", "/a"), 200, "one", "stale-if-error")
	eventually(t, "the cut body is not counted", func() bool { return s.connStat.GetMetrics().CacheBackgroundFailuresTotal == 1 })
	eventually(t, "still marked as running", func() bool {
		s.revalidating.mu.Lock()
		defer s.revalidating.mu.Unlock()
		return len(s.revalidating.running) == 0
	})
	o.set(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(300 * time.Millisecond)
		etagOrigin("max-age=60", `"v2"`, "two")(w, r)
	})
	expect(t, "slow", edgeDo(h, "GET", "/a"), 200, "one", "stale-if-error")
	eventually(t, "not renewed", func() bool { return edgeDo(h, "GET", "/a").Body.String() == "two" })
}

// An origin that names Cookie in the Vary of the 200 only: one user's page stays
// that user's after a 304.
func TestA304DoesNotShareOneUsersPage(t *testing.T) {
	t.Parallel()
	_, h, _ := revalidateServer(t, func(w http.ResponseWriter, r *http.Request) {
		user := r.Header.Get("Cookie")
		w.Header().Set("Vary", "Accept-Encoding, Cookie")
		if r.Header.Get("If-None-Match") != "" {
			w.Header().Set("Vary", "Accept-Encoding")
		}
		etagOrigin("max-age=1", `"`+user+`"`, "page of "+user)(w, r)
	})
	a, b := http.Header{"Cookie": {"a"}}, http.Header{"Cookie": {"b"}}
	edgeDoHeader(h, "GET", "/me", a)
	expire()
	expect(t, "a again", edgeDoHeader(h, "GET", "/me", a), 200, "page of a", "revalidated")
	expect(t, "b", edgeDoHeader(h, "GET", "/me", b), 200, "page of b", "")
	expect(t, "a", edgeDoHeader(h, "GET", "/me", a), 200, "page of a", "fresh")
}

// A body a module may have shaped is not the one the origin's ETag names: the client
// gets it whole, and the origin is not asked about it, also once the module is gone.
func TestShapedBodyIsNotJudgedByTheOriginsETag(t *testing.T) {
	t.Parallel()
	s, _, o := revalidateServer(t, etagOrigin("max-age=1, stale-if-error=60", `"v1"`, "origin's"))
	h := http.HandlerFunc(s.mainHandler)
	has := http.Header{"If-None-Match": {`"v1"`}}
	module := &fakeEdge{
		reqDiffs:  []edge.DiffData{routingDiff(edge.Routing_SkipResponseExecIfCached)},
		respDiffs: []edge.DiffData{bodyDiff("shaped 1")},
	}
	none := s.ec
	s.ec = module
	expect(t, "first", edgeDo(h, "GET", "/a"), 200, "shaped 1", "")
	module.respDiffs = []edge.DiffData{bodyDiff("shaped 2")}
	expect(t, "shaped again on the hit", edgeDoHeader(h, "GET", "/a", has), 200, "shaped 2", "fresh")
	s.ec = none
	expect(t, "module gone", edgeDoHeader(h, "GET", "/a", has), 200, "shaped 1", "fresh")
	expire()
	expect(t, "expired", edgeDo(h, "GET", "/a"), 200, "origin's", "")
	if asked := o.requests(); len(asked) != 2 || asked[1].Header.Get("If-None-Match") != "" {
		t.Fatalf("origin asked %d times, last with %v", len(asked), asked[len(asked)-1].Header)
	}
	expect(t, "the origin's own body", edgeDoHeader(h, "GET", "/a", has), 304, "", "fresh")
}

// A Range on an expired entry gets the part from the origin, not the whole body
// that a 304 to the cache's own condition would make of it.
func TestRangeOnExpiredEntryGetsThePart(t *testing.T) {
	t.Parallel()
	_, h, o := revalidateServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "max-age=1")
		w.Header().Set("Etag", `"v1"`)
		http.ServeContent(w, r, "a.txt", time.Time{}, strings.NewReader("0123456789"))
	})
	edgeDo(h, "GET", "/a")
	expire()
	expect(t, "part", edgeDoHeader(h, "GET", "/a", http.Header{"Range": {"bytes=2-4"}}), 206, "234", "")
	if inm := o.requests()[1].Header.Get("If-None-Match"); inm != "" {
		t.Fatalf("asked with %s", inm)
	}
	expect(t, "the entry is still there", edgeDo(h, "GET", "/a"), 200, "0123456789", "revalidated")
}

// getEdge is a module for GET only.
type getEdge struct{ *fakeEdge }

func (e getEdge) StartRequest(_ context.Context, r *http.Request) (uint64, error) {
	if r.Method != http.MethodGet {
		return 0, edge.ErrNoEdgeFunction
	}
	return 1, nil
}

// A HEAD without a module does not bring the origin's own body, or header, into the
// entry that GETs with a module are answered from.
func TestHeadDoesNotBypassTheModuleOfGet(t *testing.T) {
	t.Parallel()
	for i, cc := range []string{
		"max-age=1, stale-while-revalidate=60", "max-age=1, stale-if-error=60",
		"max-age=1, stale-while-revalidate=60, stale-if-error=60", // stored before there was a module
	} {
		s, _, o := revalidateServer(t, etagOrigin(cc, `"v1"`, "secret"))
		s.impatientOrigin.(*http.Transport).ResponseHeaderTimeout = 50 * time.Millisecond
		h := http.HandlerFunc(s.mainHandler)
		module := getEdge{&fakeEdge{respDiffs: []edge.DiffData{bodyDiff("redacted")}}}
		if i < 2 {
			s.ec = module
		}
		edgeDo(h, "GET", "/a")
		s.ec = module
		expire()
		o.set(func(w http.ResponseWriter, r *http.Request) {
			time.Sleep(100 * time.Millisecond) // over the time an impatient request waits
			etagOrigin("max-age=60", `"v1"`, "secret")(w, r)
		})
		if rec := edgeDo(h, "HEAD", "/a"); rec.Code != 200 {
			t.Fatalf("HEAD: %d", rec.Code)
		}
		time.Sleep(300 * time.Millisecond) // for what would run in the background
		asked := o.requests()
		if len(asked) != 2 || asked[1].Method != http.MethodHead || asked[1].Header.Get("If-None-Match") != "" {
			t.Fatalf("%s: origin asked %d times, last %s %v", cc, len(asked), asked[len(asked)-1].Method, asked[len(asked)-1].Header)
		}
		if rec := edgeDo(h, "GET", "/a"); rec.Body.String() != "redacted" {
			t.Fatalf("%s: GET got %q", cc, rec.Body.String())
		}
	}
}

// The window that made the request impatient also covers its failure.
func TestWindowDoesNotCloseOnAWaitingRequest(t *testing.T) {
	t.Parallel()
	s, h, o := revalidateServer(t, etagOrigin("max-age=1, stale-if-error=1", `"v1"`, "good"))
	s.impatientOrigin.(*http.Transport).ResponseHeaderTimeout = time.Second
	edgeDo(h, "GET", "/a")
	expire()
	o.set(func(http.ResponseWriter, *http.Request) { time.Sleep(1500 * time.Millisecond) })
	expect(t, "slow origin", edgeDo(h, "GET", "/a"), 200, "good", "stale-if-error")
}
