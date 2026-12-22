// Package cache is popcache's in-memory HTTP response cache. The decisions that
// read header fields (Cache-Control directives, Vary matching) come from kyache;
// the store, its byte limit and eviction, the conditions for storing a response
// and the capture of the response body are here.
package cache

import (
	"bytes"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/kota-yata/kyache/cache"
)

const (
	// DefaultMaxBytes is the default limit of the charged size of all entries.
	DefaultMaxBytes int64 = 64 << 20
	// DefaultMaxObjectBytes is the default limit of the charged size of one entry.
	DefaultMaxObjectBytes int64 = 4 << 20
)

// Limits bounds the memory the cache holds. Sizes are charged sizes: key, body,
// header fields and a fixed overhead per entry and per header field.
type Limits struct {
	// MaxBytes limits the sum over all entries. Entries are evicted to stay
	// within it. Zero or less stores nothing.
	MaxBytes int64
	// MaxObjectBytes limits one entry. A larger response is passed to the client
	// and not stored. Values above MaxBytes act as MaxBytes.
	MaxObjectBytes int64
}

// Stats is a snapshot of the cache's counters.
type Stats struct {
	Entries int
	Bytes   int64
	// Evictions counts entries removed to stay within Limits.MaxBytes.
	Evictions uint64
	// TooLarge counts responses that passed the conditions for storing but
	// exceeded Limits.MaxObjectBytes (or the budget for bodies being captured).
	TooLarge uint64
}

type Cache struct {
	s      *store
	limits Limits
	now    func() time.Time

	// capturing is the capacity of the buffers held by responses that are still
	// being read. It is bounded by Limits.MaxBytes, so responses in flight
	// cannot hold more than the store itself may (the two bounds add up: the
	// process can hold up to twice Limits.MaxBytes, plus one copy of a body of
	// unknown length while it is stored).
	capturing atomic.Int64
	tooLarge  atomic.Uint64
}

// NewCache returns a cache with the default limits.
func NewCache() *Cache {
	return NewCacheWithLimits(Limits{MaxBytes: DefaultMaxBytes, MaxObjectBytes: DefaultMaxObjectBytes})
}

func NewCacheWithLimits(l Limits) *Cache {
	if l.MaxBytes < 0 {
		l.MaxBytes = 0
	}
	if l.MaxObjectBytes > l.MaxBytes {
		l.MaxObjectBytes = l.MaxBytes
	}
	return &Cache{s: newStore(l.MaxBytes), limits: l, now: time.Now}
}

func (c *Cache) Limits() Limits { return c.limits }

func (c *Cache) Stats() Stats {
	entries, bytes, evictions := c.s.stats()
	return Stats{Entries: entries, Bytes: bytes, Evictions: evictions, TooLarge: c.tooLarge.Load()}
}

// Sweep deletes the entries that are no longer fresh. Eviction drops such an
// entry when it reaches a queue's tail and a fetched response replaces it;
// Sweep removes the rest, so they do not hold space until then.
func (c *Cache) Sweep() int {
	return c.s.sweep(c.now())
}

// GenerateCacheKey returns the key of a request the server received: its target
// URI (RFC 9111 section 2), written "<scheme>://<host> <path and query>".
//
// The scheme and host are the ones the origin is told (X-Forwarded-Proto and
// X-Forwarded-Host, from the connection and Host / :authority), not req.URL's:
// those are empty for an HTTP/1.1 or HTTP/2 request and filled in for an
// HTTP/3 one. Without them one host's answer is served to another, and the
// redirect a plain HTTP request got to the HTTPS client that followed it.
func (c *Cache) GenerateCacheKey(req *http.Request) string {
	scheme, defaultPort := "http", "80"
	if req.TLS != nil {
		scheme, defaultPort = "https", "443"
	}
	// url.URL escapes a space or '/' in the host, so the first space ends the
	// host: no HTTP/2 or HTTP/3 :authority can pass for another host and path.
	site := url.URL{Scheme: scheme, Host: normalizeHost(req.Host, defaultPort)}
	return cache.GenerateCacheKey(site.String()+" "+req.URL.RequestURI(), cache.NewParsedHeaders(req.Header))
}

// normalizeHost writes the equivalent spellings of an authority one way
// (RFC 3986 section 6.2.2.1 and 6.2.3): ASCII letters in lower case, no empty
// or default port.
func normalizeHost(host, defaultPort string) string {
	if i := strings.LastIndexByte(host, ':'); i >= 0 && (host[i+1:] == "" || host[i+1:] == defaultPort) {
		// Not inside an IPv6 address: that has its port after the bracket.
		if name := host[:i]; !strings.Contains(name, ":") || strings.HasSuffix(name, "]") {
			host = name
		}
	}
	// Not strings.ToLower: it turns every invalid UTF-8 byte into the same rune.
	b := []byte(host)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

func (c *Cache) HasCache(r *http.Request) (string, *http.Response, bool) {
	key := c.GenerateCacheKey(r)
	e, found := c.s.get(key)
	if !found {
		return key, nil, false
	}
	now := c.now()
	if !now.Before(e.freshUntil) {
		// There is no revalidation, so a stale entry is not served. It is left
		// in place: the response this miss fetches replaces it where it stands
		// in its queue (see store.set); if that response is not stored, the
		// sweep or the queue's tail removes it.
		return key, nil, false
	}
	reqHeaderStruct := cache.NewParsedHeaders(r.Header)
	if !cache.IsReqAllowedToUseCache(reqHeaderStruct, cache.NewParsedHeaders(e.varyRequest), cache.NewParsedHeaders(e.header)) {
		return key, nil, false
	}
	e.touch()
	header := e.header.Clone()
	age := now.Sub(e.storedAt) + e.initialAge
	header.Set("Age", strconv.Itoa(int(age/time.Second)))
	resp := &http.Response{
		StatusCode:    e.statusCode,
		Header:        header,
		Body:          io.NopCloser(bytes.NewReader(e.body)),
		ContentLength: int64(len(e.body)),
		Request:       r,
		ProtoMajor:    1,
		ProtoMinor:    1,
		Proto:         "HTTP/1.1",
	}
	return key, resp, true
}

// freshnessLifetime is the explicit freshness lifetime of a response (RFC 9111
// section 4.2.1): s-maxage, then max-age, then Expires minus Date. Heuristic
// freshness (section 4.2.2) is not used.
func freshnessLifetime(h http.Header, parsed *cache.ParsedHeaders, now time.Time) time.Duration {
	if d := cache.GetFreshnessLifetime(parsed); d > 0 {
		return d
	}
	_, hasSMaxAge := parsed.GetDirective("Cache-Control", "s-maxage")
	_, hasMaxAge := parsed.GetDirective("Cache-Control", "max-age")
	if hasSMaxAge || hasMaxAge {
		// max-age takes precedence over Expires, also when it is zero or invalid.
		return 0
	}
	// kyache's own Expires fallback reads the field after splitting it at commas,
	// which an HTTP-date contains, so it never yields a lifetime; read the field
	// whole here.
	expires := h.Get("Expires")
	if expires == "" {
		return 0
	}
	expTime, err := http.ParseTime(expires)
	if err != nil {
		return 0 // an invalid Expires means "already expired" (RFC 9111 5.3)
	}
	// Expires minus Date, but not counted from before now: a response whose
	// Date is in the past (it aged on the way, with no Age field) is not kept
	// beyond its Expires.
	date := now
	if t, err := http.ParseTime(h.Get("Date")); err == nil && t.After(now) {
		date = t
	}
	return max(expTime.Sub(date), 0)
}

// storable decides whether resp may be stored for req and until when it is
// fresh. force (the wasm routing ForceCache) lifts only what the response and
// the request's credentials say against storing — Cache-Control no-cache /
// no-store / private and RFC 9111 section 3.5 — and nothing else.
//
// A response is stored only if it can be served later. The cache has no
// revalidation and no heuristic freshness, so that means: an explicit freshness
// lifetime that the response's Age has not used up.
func (c *Cache) storable(req *http.Request, resp *http.Response, force bool, now time.Time) (parsed *cache.ParsedHeaders, lifetime time.Duration, ok bool) {
	if req.Method != http.MethodGet {
		// The key has no method in it: the bodiless response to a HEAD would be
		// served to a later GET.
		return nil, 0, false
	}
	switch {
	case resp.StatusCode < 200,
		resp.StatusCode == http.StatusPartialContent,               // a part, not the representation
		resp.StatusCode == http.StatusNotModified,                  // the answer to the client's own condition
		resp.StatusCode == http.StatusPreconditionFailed,           // likewise (If-Match, If-Unmodified-Since)
		resp.StatusCode == http.StatusRequestedRangeNotSatisfiable: // the answer to the client's own Range
		return nil, 0, false
	}
	if len(resp.Header.Values("Set-Cookie")) > 0 {
		// A hit returns the stored header fields, and the cache does not tell
		// one client from another: a stored Set-Cookie would hand one client's
		// cookie (a session) to the next. RFC 9111 does not forbid storing it;
		// this cache does, also when forced. A wasm module that wants such a
		// response stored removes the field in its response phase, which runs
		// before this.
		return nil, 0, false
	}
	parsed = cache.NewParsedHeaders(resp.Header)
	if parsed.IsVaryWildcard() {
		return nil, 0, false // never matches a later request
	}
	if !force {
		if !cache.IsCacheable(req.Method, parsed) {
			return nil, 0, false
		}
		if req.Header.Get("Authorization") != "" {
			// RFC 9111 section 3.5: a shared cache stores the response to a request
			// with credentials only if the response allows it.
			_, public := parsed.GetDirective("Cache-Control", "public")
			_, mustRevalidate := parsed.GetDirective("Cache-Control", "must-revalidate")
			_, sMaxAge := parsed.GetDirective("Cache-Control", "s-maxage")
			if !public && !mustRevalidate && !sMaxAge {
				return nil, 0, false
			}
		}
	}
	lifetime = freshnessLifetime(resp.Header, parsed, now)
	if lifetime <= time.Duration(parsed.GetValidatedAge())*time.Second {
		return nil, 0, false
	}
	return parsed, lifetime, true
}

// Store arranges for resp to be stored under key if it may be (see storable)
// and reports whether it did. It does not read the body: it wraps resp.Body so
// that the bytes are captured while the caller copies them to the client, and
// the entry is stored when the body ends. A body that turns out to exceed the
// limit of one entry, or that the caller closes before its end, is not stored;
// the client receives it all the same.
func (c *Cache) Store(key string, req *http.Request, resp *http.Response, force bool) bool {
	if c.limits.MaxBytes <= 0 || resp.Body == nil {
		return false
	}
	if resp.ContentLength < 0 && resp.ProtoMajor == 1 && !slices.Contains(resp.TransferEncoding, "chunked") && !resp.Uncompressed {
		// An HTTP/1 body delimited by the connection's close: a cut connection
		// looks like its end, so a truncated body could be stored as the whole.
		// (Uncompressed: the transport asked for gzip itself and decodes it; it
		// drops the length then, and a cut gzip stream is an error, not an end.)
		return false
	}
	now := c.now()
	parsed, lifetime, ok := c.storable(req, resp, force, now)
	if !ok {
		return false
	}
	e := &entry{
		key:         key,
		statusCode:  resp.StatusCode,
		varyRequest: varyRequestHeader(req.Header, resp.Header),
		header:      resp.Header.Clone(),
		storedAt:    now,
		initialAge:  time.Duration(parsed.GetValidatedAge()) * time.Second,
	}
	e.freshUntil = now.Add(lifetime - e.initialAge)
	bodyLimit := c.limits.MaxObjectBytes - e.computeSize()
	if bodyLimit < 0 || resp.ContentLength > bodyLimit {
		c.tooLarge.Add(1)
		return false
	}
	// Nothing is allocated or charged here: a response whose body has not
	// arrived yet holds none of the budget for bodies in flight.
	resp.Body = &captureBody{rc: resp.Body, c: c, e: e, limit: bodyLimit, announced: max(resp.ContentLength, 0)}
	return true
}

// varyRequestHeader returns the request header fields that the response's Vary
// names.
func varyRequestHeader(req, resp http.Header) http.Header {
	out := make(http.Header)
	for _, v := range resp.Values("Vary") {
		for name := range strings.SplitSeq(v, ",") {
			name = http.CanonicalHeaderKey(strings.TrimSpace(name))
			if vals := req.Values(name); len(vals) > 0 {
				out[name] = append([]string(nil), vals...)
			}
		}
	}
	return out
}

// captureBody passes a response body through and keeps a copy for the cache
// while the copy stays within the limits.
type captureBody struct {
	rc    io.ReadCloser
	c     *Cache
	e     *entry
	limit int64
	// announced is the body's Content-Length, 0 if unknown. It is within limit.
	announced int64
	buf       []byte
	// charged is what this body has added to c.capturing.
	charged int64
	// ended: the copy was stored or given up; the rest is passed through only.
	ended bool
}

// charge raises what this body holds of the budget for bodies in flight to
// capacity and reports whether the budget allows it.
func (t *captureBody) charge(capacity int64) bool {
	delta := capacity - t.charged
	t.charged = capacity
	return t.c.capturing.Add(delta) <= t.c.limits.MaxBytes
}

// captureStep is the least a buffer of an announced length grows by.
const captureStep = 32 << 10

// grow makes room for need bytes and charges the buffer's capacity (not its
// length: what is reserved ahead is held too) to the budget for bodies in
// flight; it reports whether the budget allows it. A buffer of an announced
// length grows by doubling up to exactly that length, so a body that arrives
// slowly holds about what has arrived of it, and the finished body needs no
// copy to its size.
func (t *captureBody) grow(need int) bool {
	if need <= cap(t.buf) {
		return true
	}
	var grown []byte
	if int64(need) <= t.announced {
		newCap := min(t.announced, max(2*int64(cap(t.buf)), captureStep, int64(need)))
		grown = append(make([]byte, 0, newCap), t.buf...)
	} else {
		grown = slices.Grow(t.buf, need-len(t.buf))
	}
	if !t.charge(int64(cap(grown))) {
		return false
	}
	t.buf = grown
	return true
}

func (t *captureBody) giveUp() {
	t.ended = true
	t.buf = nil
	t.c.capturing.Add(-t.charged)
	t.charged = 0
}

func (t *captureBody) Read(p []byte) (int, error) {
	n, err := t.rc.Read(p)
	if !t.ended && n > 0 {
		if int64(len(t.buf)+n) > t.limit {
			t.c.tooLarge.Add(1)
			t.giveUp()
		} else if !t.grow(len(t.buf) + n) {
			t.c.tooLarge.Add(1)
			t.giveUp()
		} else {
			t.buf = append(t.buf, p[:n]...)
		}
	}
	if err == io.EOF && !t.ended {
		// The transport reports a body shorter than its Content-Length, or a
		// chunked body without its last chunk, as an error other than io.EOF
		// (and Store refuses bodies delimited by close), so io.EOF is a
		// complete body.
		body := t.buf
		if cap(body) != len(body) {
			body = append(make([]byte, 0, len(body)), body...)
		}
		t.giveUp()
		t.e.body = body
		t.c.s.set(t.e, t.c.now())
	}
	return n, err
}

func (t *captureBody) Close() error {
	if !t.ended {
		t.giveUp()
	}
	return t.rc.Close()
}
