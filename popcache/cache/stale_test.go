package cache

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func candidate(c *Cache, url string, h http.Header) (*http.Request, *Candidate) {
	req := httptest.NewRequest(http.MethodGet, url, nil)
	for k, v := range h {
		req.Header[k] = v
	}
	_, k := c.Lookup(req)
	return req, k
}

func bodyOf(t *testing.T, resp *http.Response) string {
	t.Helper()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// What an entry may be used for as it ages, by what its response said.
func TestStaleWindows(t *testing.T) {
	const url = "http://edge.example/x"
	at := func(s int) time.Duration { return time.Duration(s) * time.Second }
	for _, tc := range []struct {
		name, cc string
		status   int
		etag     string
		after    time.Duration
		// expected: an entry is found; fresh; servable while revalidating; on error
		found, fresh, swr, sie bool
	}{
		{name: "fresh", cc: "max-age=10, stale-while-revalidate=5, stale-if-error=20", after: at(9), found: true, fresh: true, swr: true, sie: true},
		{name: "in both windows", cc: "max-age=10, stale-while-revalidate=5, stale-if-error=20", after: at(14), found: true, swr: true, sie: true},
		{name: "in the longer one", cc: "max-age=10, stale-while-revalidate=5, stale-if-error=20", after: at(15), found: true, sie: true},
		{name: "past both", cc: "max-age=10, stale-while-revalidate=5, stale-if-error=20", after: at(30)},
		{name: "past both, with a validator", cc: "max-age=10, stale-if-error=20", etag: `"a"`, after: at(30), found: true},
		{name: "validator kept for a limited time", cc: "max-age=10", etag: `"a"`, after: at(10) + revalidateKeep},
		{name: "no directive, no validator", cc: "max-age=10", after: at(10)},
		{name: "max-age=0 with a window", cc: "max-age=0, stale-while-revalidate=5", after: at(4), found: true, swr: true},
		{name: "must-revalidate", cc: "max-age=10, must-revalidate, stale-while-revalidate=60, stale-if-error=60", etag: `"a"`, after: at(11), found: true},
		{name: "proxy-revalidate", cc: "max-age=10, proxy-revalidate, stale-if-error=60", etag: `"a"`, after: at(11), found: true},
		{name: "s-maxage", cc: "s-maxage=10, stale-if-error=60", etag: `"a"`, after: at(11), found: true},
		{name: "not a number", cc: "max-age=10, stale-if-error=-5, stale-while-revalidate=x", after: at(11)},
		{name: "a huge number", cc: "max-age=10, stale-if-error=99999999999999999999", after: at(1 << 30), found: true, sie: true},
		{name: "an error is not served stale", cc: "max-age=10, stale-if-error=60", status: 503, after: at(11)},
		{name: "a 404 is not revalidated", cc: "max-age=10", status: 404, etag: `"a"`, after: at(10)},
		{name: "an error with only a window is not stored", cc: "max-age=0, stale-if-error=60", status: 503},
		{name: "no lifetime, not even zero", cc: "stale-while-revalidate=60, stale-if-error=60", status: 302},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, clk := newTestCache(1<<20, 1<<16)
			h := http.Header{"Cache-Control": {tc.cc}}
			if tc.etag != "" {
				h.Set("Etag", tc.etag)
			}
			run(t, c, exchange{url: url, status: tc.status, header: h, body: "b"})
			clk.t = clk.t.Add(tc.after)
			_, k := candidate(c, url, nil)
			if (k != nil) != tc.found {
				t.Fatalf("found = %v", k != nil)
			}
			if k != nil && (k.Fresh() != tc.fresh || k.ServeWhileRevalidate() != tc.swr || k.ServeOnError() != tc.sie) {
				t.Fatalf("fresh %v, while revalidating %v, on error %v", k.Fresh(), k.ServeWhileRevalidate(), k.ServeOnError())
			}
			c.Sweep()
			if kept := c.Stats().Entries == 1; kept != tc.found {
				t.Fatal("the sweep and the lookup disagree on what is of use")
			}
		})
	}
}

func TestVariantsAreKeptSideBySide(t *testing.T) {
	const url = "http://edge.example/v"
	c, clk := newTestCache(1<<20, 1<<16)
	vary := http.Header{"Cache-Control": {"public, max-age=60"}, "Vary": {"Accept-Encoding, Authorization"}}
	put := func(h http.Header, body string) {
		run(t, c, exchange{url: url, reqHeader: h, header: vary, body: body})
	}
	put(http.Header{"Accept-Encoding": {"gzip, br"}}, "gz")
	put(nil, "plain")
	put(http.Header{"Accept-Encoding": {""}}, "empty")
	put(http.Header{"Authorization": {"Bearer a"}}, "for a")
	for _, tc := range []struct {
		h    http.Header
		want string
	}{
		{http.Header{"Accept-Encoding": {"BR,gzip"}}, "gz"},
		{http.Header{"Accept-Encoding": {"br", "gzip"}}, "gz"},
		{http.Header{"Accept-Encoding": {"gzip"}}, ""},
		{nil, "plain"},
		{http.Header{"Accept-Encoding": {""}}, "empty"},
		{http.Header{"Authorization": {"Bearer a"}}, "for a"},
		{http.Header{"Authorization": {"Bearer b"}}, ""}, // Vary names a field kyache parses apart
	} {
		if _, got, _ := lookup(t, c, url, tc.h); got != tc.want {
			t.Errorf("%v: got %q, want %q", tc.h, got, tc.want)
		}
	}
	if n := c.Stats().Entries; n != 4 {
		t.Fatalf("%d entries, want 4", n)
	}
	// A response without Vary replaces the variant its request matched; the old
	// one must not come back when the new one, which lives shorter, is gone.
	run(t, c, exchange{url: url, header: http.Header{"Cache-Control": {"max-age=10"}}, body: "new"})
	if _, got, _ := lookup(t, c, url, nil); got != "new" {
		t.Fatalf("got %q, want the newest", got)
	}
	clk.t = clk.t.Add(11 * time.Second)
	c.Sweep()
	if _, got, ok := lookup(t, c, url, nil); ok {
		t.Fatalf("%q came back", got)
	}
}

// The variants of one URL are bounded, and responses to requests with credentials
// that may not be used again do not pile up beside each other.
func TestVariantsAreBounded(t *testing.T) {
	const url = "http://edge.example/v"
	c, _ := newTestCache(1<<20, 1<<16)
	h := http.Header{"Cache-Control": {"max-age=60"}, "Vary": {"User-Agent"}}
	for i := range 3 * maxVariants {
		run(t, c, exchange{url: url, reqHeader: http.Header{"User-Agent": {fmt.Sprint(i)}}, header: h, body: "b"})
	}
	st := c.Stats()
	if st.Entries != maxVariants || st.Evictions != 2*maxVariants {
		t.Fatalf("stats %+v, want %d entries", st, maxVariants)
	}
	if _, _, ok := lookup(t, c, url, http.Header{"User-Agent": {fmt.Sprint(3*maxVariants - 1)}}); !ok {
		t.Fatal("the newest variant is gone")
	}
	c, _ = newTestCache(1<<20, 1<<16)
	for range 5 {
		run(t, c, exchange{url: url, reqHeader: http.Header{"Authorization": {"Bearer a"}}, header: fresh, body: "b", force: true})
	}
	if n := c.Stats().Entries; n != 1 {
		t.Fatalf("%d entries for one variant", n)
	}
}

// A 304 renews the entry: its header fields replace the stored ones, but not those
// about the body or for one client.
func TestRevalidatedUpdatesTheEntry(t *testing.T) {
	const url = "http://edge.example/x"
	c, clk := newTestCache(1<<20, 1<<16)
	run(t, c, exchange{url: url, body: "body", header: http.Header{
		"Cache-Control": {"max-age=10"}, "Etag": {`W/"a"`}, "Content-Type": {"text/css"}, "Age": {"5"}, "X-Version": {"1"}, "X-Kept": {"k"},
	}})
	clk.t = clk.t.Add(30 * time.Second)
	req, k := candidate(c, url, nil)
	got := k.Revalidated(req, http.Header{
		"Cache-Control": {"max-age=100"}, "Etag": {`"a"`}, "Content-Type": {"text/html"}, "Content-Length": {"0"}, "X-Version": {"2"}, "Set-Cookie": {"s=1"},
	})
	clk.t = clk.t.Add(99 * time.Second)
	_, stored := candidate(c, url, nil)
	if stored == nil || !stored.Fresh() || c.Stats().Entries != 1 {
		t.Fatalf("not renewed: %+v", c.Stats())
	}
	for name, k := range map[string]*Candidate{"returned": got, "stored": stored} {
		resp := k.Response(req)
		if b := bodyOf(t, resp); b != "body" {
			t.Errorf("%s: body %q", name, b)
		}
		for field, want := range map[string]string{"Etag": `W/"a"`, "Content-Type": "text/css", "Content-Length": "", "X-Version": "2", "X-Kept": "k", "Set-Cookie": "", "Age": "99"} {
			if v := resp.Header.Get(field); v != want {
				t.Errorf("%s: %s = %q, want %q", name, field, v, want)
			}
		}
	}
}

// A 304 does not widen whom the stored body is for, whatever its Vary says; it may
// narrow it.
func TestRevalidatedKeepsWhatSelectsTheEntry(t *testing.T) {
	const url = "http://edge.example/x"
	a := http.Header{"Cookie": {"user=a"}, "Accept-Language": {"ja"}}
	for _, tc := range []struct {
		name, vary string
		header     http.Header // of the 304
		others     []http.Header
	}{
		{"Vary without Cookie", "Accept-Encoding, Cookie", http.Header{"Vary": {"Accept-Encoding"}}, []http.Header{nil, {"Cookie": {"user=b"}}}},
		{"no Vary", "Cookie", http.Header{}, []http.Header{nil, {"Cookie": {"user=b"}}}},
		{"empty Vary", "Cookie", http.Header{"Vary": {""}}, []http.Header{nil}},
		{"one more field", "Cookie", http.Header{"Vary": {"accept-language"}}, []http.Header{nil, {"Cookie": {"user=a"}, "Accept-Language": {"en"}}, {"Accept-Language": {"ja"}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, clk := newTestCache(1<<20, 1<<16)
			run(t, c, exchange{url: url, reqHeader: a, body: "for a", header: http.Header{"Cache-Control": {"max-age=10"}, "Etag": {`"a"`}, "Vary": {tc.vary}}})
			for range 2 { // what the first 304 left must hold for the second
				clk.t = clk.t.Add(11 * time.Second)
				req, k := candidate(c, url, a)
				k.Revalidated(req, tc.header)
				if _, got, _ := lookup(t, c, url, a); got != "for a" {
					t.Fatalf("a gets %q", got)
				}
				for _, h := range tc.others {
					if _, k := candidate(c, url, h); k != nil {
						t.Fatalf("a's response is selected by %v", h)
					}
				}
			}
		})
	}
}

func TestRevalidatedRemovesOrLeavesTheEntry(t *testing.T) {
	const url = "http://edge.example/x"
	setup := func() (*Cache, *http.Request, *Candidate) {
		c, clk := newTestCache(1<<20, 1<<16)
		run(t, c, exchange{url: url, body: "old", header: http.Header{"Cache-Control": {"max-age=10"}, "Etag": {`"a"`}}})
		clk.t = clk.t.Add(11 * time.Second)
		req, k := candidate(c, url, nil)
		return c, req, k
	}
	t.Run("may not be stored any more", func(t *testing.T) {
		c, req, k := setup()
		got := k.Revalidated(req, http.Header{"Cache-Control": {"no-store"}})
		if b := bodyOf(t, got.Response(req)); b != "old" || c.Stats().Entries != 0 {
			t.Fatalf("body %q, stats %+v", b, c.Stats())
		}
	})
	t.Run("about another response", func(t *testing.T) {
		c, req, k := setup()
		got := k.Revalidated(req, http.Header{"Etag": {`"b"`}, "X-New": {"1"}})
		if resp := got.Response(req); resp.Header.Get("X-New") != "" || resp.Header.Get("Etag") != `"a"` || c.Stats().Entries != 0 {
			t.Fatalf("header %v, stats %+v", resp.Header, c.Stats())
		}
	})
	t.Run("the origin went back to an older file", func(t *testing.T) {
		c, clk := newTestCache(1<<20, 1<<16)
		run(t, c, exchange{url: url, body: "new", header: http.Header{"Cache-Control": {"max-age=10"}, "Last-Modified": {"Fri, 02 Jan 2026 00:00:00 GMT"}}})
		clk.t = clk.t.Add(11 * time.Second)
		req, k := candidate(c, url, nil)
		k.Revalidated(req, http.Header{"Last-Modified": {"Thu, 01 Jan 2026 00:00:00 GMT"}})
		if n := c.Stats().Entries; n != 0 {
			t.Fatal("the newer file was renewed")
		}
	})
	t.Run("a newer response came first", func(t *testing.T) {
		c, req, k := setup()
		run(t, c, exchange{url: url, body: "new", header: fresh})
		k.Revalidated(req, http.Header{})
		if _, got, _ := lookup(t, c, url, nil); got != "new" || c.Stats().Entries != 1 {
			t.Fatalf("got %q, stats %+v", got, c.Stats())
		}
	})
}

// The stale entry goes when the origin has something else that is not stored, and
// stays when the answer is about the request or the origin's trouble.
func TestSuperseded(t *testing.T) {
	const url = "http://edge.example/x"
	for status, gone := range map[int]bool{200: true, 302: true, 404: true, 410: true, 401: false, 403: false, 206: false, 304: false, 400: false, 416: false, 429: false, 500: false, 503: false} {
		c, _ := newTestCache(1<<20, 1<<16)
		run(t, c, exchange{url: url, header: fresh})
		_, k := candidate(c, url, nil)
		k.Superseded(status, http.Header{})
		if got := c.Stats().Entries == 0; got != gone {
			t.Errorf("%d: removed = %v, want %v", status, got, gone)
		}
	}
	for _, h := range []http.Header{{"Set-Cookie": {"a=1"}}, {"Cache-Control": {"private"}}} {
		c, _ := newTestCache(1<<20, 1<<16)
		run(t, c, exchange{url: url, header: fresh})
		_, k := candidate(c, url, nil)
		if k.Superseded(200, h); c.Stats().Entries != 1 {
			t.Errorf("removed by one client's answer %v", h)
		}
	}
	// A new body that turns out to be too large to store outdates the entry too.
	c, _ := newTestCache(1<<20, 2<<10)
	run(t, c, exchange{url: url, header: fresh, body: "small"})
	run(t, c, exchange{url: url, header: fresh, body: string(make([]byte, 4<<10)), unknownLength: true})
	if n := c.Stats().Entries; n != 0 {
		t.Errorf("%d entries after a response too large to store", n)
	}
}

func TestNotModified(t *testing.T) {
	const day, before, after = "Thu, 01 Jan 2026 00:00:00 GMT", "Wed, 31 Dec 2025 00:00:00 GMT", "Fri, 02 Jan 2026 00:00:00 GMT"
	have := http.Header{"Etag": {`W/"a,b"`}, "Last-Modified": {day}}
	for _, tc := range []struct {
		inm, ims string
		want     bool
	}{
		{"", "", false},
		{`"a,b"`, "", true},
		{`"x", W/"a,b"`, "", true},
		{`"x","y"`, "", false},
		{`"a`, "", false},
		{`a,b`, "", false},
		{`*`, "", true},
		{`"x"`, after, false}, // If-None-Match decides alone
		{"", day, true},
		{"", after, true},
		{"", before, false},
		{"", "yesterday", false},
	} {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		if tc.inm != "" {
			r.Header.Set("If-None-Match", tc.inm)
		}
		if tc.ims != "" {
			r.Header.Set("If-Modified-Since", tc.ims)
		}
		if got := NotModified(r, have); got != tc.want {
			t.Errorf("If-None-Match %q, If-Modified-Since %q: %v", tc.inm, tc.ims, got)
		}
	}
}
