package cache

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/kota-yata/kyache/cache"
)

// revalidateKeep is how long an entry with a validator is kept after it expired
// to ask the origin whether it is still current. A 304 starts it again.
const revalidateKeep = time.Hour

// maxDeltaSeconds is what a larger number of seconds counts as (RFC 9111 section
// 1.2.2).
const maxDeltaSeconds = 1 << 31

// policy is how long a stored response is of use.
type policy struct {
	// freshUntil is when it was stored + its freshness lifetime - its Age then.
	freshUntil time.Time
	// Until when it may be served stale while it is revalidated, and when the
	// origin fails (RFC 5861). Not after freshUntil = never.
	staleWhileRevalidateUntil time.Time
	staleIfErrorUntil         time.Time
	// usefulUntil: after it the entry is as good as absent.
	usefulUntil time.Time
	// authorized: requests with credentials may be answered (RFC 9111 section 3.5).
	authorized bool
	shaped     bool // StoreOptions.Shaped
}

// policyOf reads the policy of a response with status and the header h to req, and
// whether h allows storing it.
//
// A response is stored only if it can be served later without the origin's
// consent: it has an explicit freshness lifetime (RFC 9111 section 3), and its Age
// has not used that up or it may be served stale. One that has only a validator is not: every use would ask
// the origin, and such responses (most static files) would push out those that
// save the request.
func policyOf(req *http.Request, status int, h http.Header, opt StoreOptions, now time.Time) (policy, bool) {
	if len(h.Values("Set-Cookie")) > 0 {
		// A hit returns the stored header fields, and the cache does not tell
		// one client from another: a stored Set-Cookie would hand one client's
		// cookie (a session) to the next. RFC 9111 does not forbid storing it;
		// this cache does, also when forced. A wasm module that wants such a
		// response stored removes the field in its response phase, which runs
		// before this.
		return policy{}, false
	}
	parsed := cache.NewParsedHeaders(h)
	if parsed.IsVaryWildcard() {
		return policy{}, false // never matches a later request
	}
	has := func(directive string) bool {
		_, ok := parsed.GetDirective("Cache-Control", directive)
		return ok
	}
	// RFC 9111 section 3.5: a shared cache uses a response for requests with
	// credentials, and stores the response to one, only if the response allows it.
	p := policy{authorized: has("public") || has("must-revalidate") || has("s-maxage"), shaped: opt.Shaped}
	if !opt.Force && (!cache.IsCacheable(http.MethodGet, parsed) || req.Header.Get("Authorization") != "" && !p.authorized) {
		return policy{}, false
	}
	if !has("max-age") && !has("s-maxage") && h.Get("Expires") == "" {
		return policy{}, false
	}
	p.freshUntil = now.Add(freshnessLifetime(h, parsed, now) - responseAge(h))
	p.usefulUntil = p.freshUntil
	// RFC 9111 section 4.2.4: these forbid stale responses, whatever else the
	// response says; s-maxage does because it implies proxy-revalidate (5.2.2.10).
	// Nor is an error served stale: some origins put the same Cache-Control on all.
	if status < 500 && !has("no-cache") && !has("must-revalidate") && !has("proxy-revalidate") && !has("s-maxage") {
		window := func(directive string) time.Time {
			v, _ := parsed.GetDirective("Cache-Control", directive)
			until := p.freshUntil.Add(deltaSeconds(v))
			if until.After(p.usefulUntil) {
				p.usefulUntil = until
			}
			return until
		}
		p.staleWhileRevalidateUntil = window("stale-while-revalidate")
		p.staleIfErrorUntil = window("stale-if-error")
	}
	if !now.Before(p.usefulUntil) {
		return policy{}, false
	}
	if !opt.Shaped && hasValidator(status, h) {
		if until := p.freshUntil.Add(revalidateKeep); until.After(p.usefulUntil) {
			p.usefulUntil = until
		}
	}
	return p, true
}

// hasValidator reports whether the origin can be asked if the response is still
// current. Only of a 200: a 304 to the date of a stored 404 or redirect can be about
// the older file that has taken its place.
func hasValidator(status int, h http.Header) bool {
	return status == http.StatusOK && (h.Get("Etag") != "" || h.Get("Last-Modified") != "")
}

// deltaSeconds is 0 for anything but a number of seconds.
func deltaSeconds(v string) time.Duration {
	if v == "" || strings.Trim(v, "0123456789") != "" {
		return 0
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n > maxDeltaSeconds {
		n = maxDeltaSeconds
	}
	return time.Duration(n) * time.Second
}

func responseAge(h http.Header) time.Duration {
	return min(time.Duration(cache.NewParsedHeaders(http.Header{"Age": h.Values("Age")}).GetValidatedAge()), maxDeltaSeconds) * time.Second
}

// varyNames returns the request header fields that the response's Vary names,
// each once, sorted.
func varyNames(resp http.Header) []string {
	var names []string
	for _, v := range resp.Values("Vary") {
		for name := range strings.SplitSeq(v, ",") {
			if name = strings.TrimSpace(name); name != "" {
				names = append(names, http.CanonicalHeaderKey(name))
			}
		}
	}
	slices.Sort(names)
	return slices.Compact(names)
}

// variantOf writes what a request has in the fields names: two requests select the
// same response if it is equal (RFC 9111 section 4.1). Spellings are made one only
// where they mean the same: lines of one field, the space around commas, and in
// Accept-Encoding also case and order (preference is in the weights).
func variantOf(req http.Header, names []string) string {
	var b strings.Builder
	for _, name := range names {
		values := req.Values(name)
		if len(values) == 0 {
			fmt.Fprintf(&b, "%q absent\n", name) // not the same as empty
			continue
		}
		v := strings.Join(values, ",")
		if !strings.Contains(v, `"`) { // a comma could be inside a quoted string
			parts := strings.Split(v, ",")
			for i := range parts {
				parts[i] = strings.TrimSpace(parts[i])
			}
			if name == "Accept-Encoding" {
				for i := range parts {
					parts[i] = strings.ToLower(parts[i])
				}
				slices.Sort(parts)
			}
			v = strings.Join(parts, ",")
		}
		fmt.Fprintf(&b, "%q %q\n", name, v)
	}
	return b.String()
}

// matches reports whether e is of the variant that a request with the header req
// asks for.
func (e *entry) matches(req http.Header) bool { return variantOf(req, e.vary) == e.variant }

func (c *Cache) variant(key string, req http.Header) *entry {
	for _, e := range slices.Backward(c.s.get(key)) { // the newest first
		if e.matches(req) {
			return e
		}
	}
	return nil
}

// Candidate is the stored response a request selects. It may be stale: the caller
// asks what it may be used for.
type Candidate struct {
	c *Cache
	e *entry
}

// Lookup returns the key of r, and the stored response r selects; nil if there is
// none that is of any use.
func (c *Cache) Lookup(r *http.Request) (string, *Candidate) {
	key := c.GenerateCacheKey(r)
	e := c.variant(key, r.Header)
	if e == nil || !c.now().Before(e.usefulUntil) || !e.authorized && r.Header.Get("Authorization") != "" {
		// The entry is left in place: the response this miss fetches replaces it
		// where it stands in its queue (see store.set); if that response is not
		// stored, the sweep or the queue's tail removes it.
		return key, nil
	}
	return key, &Candidate{c: c, e: e}
}

func (k *Candidate) Fresh() bool { return k.c.now().Before(k.e.freshUntil) }

// ServeWhileRevalidate: it may be served stale if it is revalidated meanwhile.
func (k *Candidate) ServeWhileRevalidate() bool {
	return k.c.now().Before(k.e.staleWhileRevalidateUntil)
}

// ServeOnError: it may be served stale if the origin fails.
func (k *Candidate) ServeOnError() bool { return k.c.now().Before(k.e.staleIfErrorUntil) }

// Shaped is StoreOptions.Shaped.
func (k *Candidate) Shaped() bool { return k.e.shaped }

// ID tells the variants of all keys apart.
func (k *Candidate) ID() string { return k.e.key + "\n" + k.e.variant }

// Response returns the stored response, counted as a hit.
func (k *Candidate) Response(r *http.Request) *http.Response {
	e := k.e
	e.touch()
	header := e.header.Clone()
	header.Set("Age", strconv.FormatInt(int64((k.c.now().Sub(e.storedAt)+e.initialAge)/time.Second), 10))
	return &http.Response{
		StatusCode:    e.statusCode,
		Header:        header,
		Body:          io.NopCloser(bytes.NewReader(e.body)),
		ContentLength: int64(len(e.body)),
		Request:       r,
		ProtoMajor:    1,
		ProtoMinor:    1,
		Proto:         "HTTP/1.1",
	}
}

// SetConditions makes a request with the header h ask the origin whether the
// stored response is still current, and reports whether it has a validator to ask
// with. The client's own validators are taken out: a 304 must be about the stored
// response (see NotModified for the client's).
func (k *Candidate) SetConditions(h http.Header) bool {
	if k.e.shaped || !hasValidator(k.e.statusCode, k.e.header) {
		return false
	}
	etag, modified := k.e.header.Get("Etag"), k.e.header.Get("Last-Modified")
	h.Del("If-None-Match")
	h.Del("If-Modified-Since")
	if etag != "" {
		h.Set("If-None-Match", etag)
	}
	if modified != "" {
		h.Set("If-Modified-Since", modified)
	}
	return true
}

// notUpdated are the fields a 304 does not change in a stored response (RFC 9111
// section 3.2): those about the stored body — a 304 has none, and some origins
// send their default Content-Type with it — and those of one connection. The ETag
// is the same (sameValidator) but may have lost or got its W/, which is about the
// body too. Set-Cookie is for one client.
var notUpdated = map[string]bool{
	"Content-Length": true, "Content-Encoding": true, "Content-Type": true, "Content-Range": true, "Etag": true,
	"Connection": true, "Proxy-Connection": true, "Keep-Alive": true, "Proxy-Authenticate": true,
	"Proxy-Authorization": true, "Proxy-Authentication-Info": true, "Te": true, "Trailer": true,
	"Transfer-Encoding": true, "Upgrade": true, "Set-Cookie": true,
}

// Revalidated takes the header of the 304 with which the origin answered r, a
// request made with SetConditions, and returns the response to use for r: the
// stored one with the header fields updated (RFC 9111 section 4.3.4). It replaces
// the stored one, or removes it if it may not be stored any more.
func (k *Candidate) Revalidated(r *http.Request, header http.Header) *Candidate {
	old, now := k.e, k.c.now()
	if !sameValidator(old.header, header) {
		// A 304 about something else. What it says must not get into the entry, and
		// the next request has to get the whole response. This one gets what the
		// origin said is not modified.
		k.c.s.remove(old)
		return k
	}
	merged := old.header.Clone()
	merged.Del("Age")
	for name, values := range header {
		if !notUpdated[http.CanonicalHeaderKey(name)] {
			merged[name] = slices.Clone(values)
		}
	}
	// The 304 may add to what selects the response, not take away: the body was made
	// for a request with the values of all the fields named before. An origin that
	// leaves Cookie out of a 304's Vary has not made one user's page everyone's.
	if vary := varyNames(http.Header{"Vary": slices.Concat(old.header.Values("Vary"), header.Values("Vary"))}); len(vary) > 0 {
		merged.Set("Vary", strings.Join(vary, ", "))
	}
	p, ok := policyOf(r, old.statusCode, merged, StoreOptions{}, now)
	e := newEntry(old.key, r, old.statusCode, merged, p, now)
	e.body = old.body
	if !ok || e.computeSize() > k.c.limits.MaxObjectBytes {
		k.c.s.remove(old)
	} else {
		k.c.s.refresh(old, e, now)
	}
	return &Candidate{c: k.c, e: e}
}

// sameValidator: the 304 is about the stored response (RFC 9111 section 4.3.4).
// ETags are compared as the origin compared the If-None-Match: an origin that
// compresses on the way sends W/"x" with the body and "x" with the 304. Without
// ETags the dates have to be equal: an origin answers If-Modified-Since with a 304
// also when it went back to an older file.
func sameValidator(stored, header http.Header) bool {
	if a, b := stored.Get("Etag"), header.Get("Etag"); a != "" && b != "" {
		return strings.TrimPrefix(a, "W/") == strings.TrimPrefix(b, "W/")
	}
	a, b := stored.Get("Last-Modified"), header.Get("Last-Modified")
	return a == "" || b == "" || a == b
}

// Superseded is told the origin's answer to a GET that was not stored though the
// stored one was up for use. If it says that the stored one is no longer what the
// URL has, that is removed, so it is not served stale later. An answer for this
// client that says so (private, Set-Cookie, 401, 403) or about its request (its
// Range, its rate) does not count. One that does not say so, such as a redirect to
// a login page for some cookie or a 200 with no more than no-store, looks the same
// as the URL having changed and removes the stored one: losing it costs a fetch and
// the stale answer in a failure, keeping it could serve what the origin withdrew.
func (k *Candidate) Superseded(status int, h http.Header) {
	_, private := cache.NewParsedHeaders(h).GetDirective("Cache-Control", "private")
	if private || len(h.Values("Set-Cookie")) > 0 {
		return
	}
	switch {
	case status == http.StatusPartialContent, status == http.StatusNotModified:
	case status >= 200 && status < 400,
		status == http.StatusNotFound, status == http.StatusGone, status == http.StatusUnavailableForLegalReasons:
		k.c.s.remove(k.e)
	}
}

// NotModified reports whether r is a conditional request whose client already has
// the response with the header h (RFC 9111 section 4.3.2).
func NotModified(r *http.Request, h http.Header) bool {
	if values := r.Header.Values("If-None-Match"); len(values) > 0 {
		etag := strings.TrimPrefix(h.Get("Etag"), "W/")
		rest := strings.TrimSpace(strings.Join(values, ","))
		if rest == "*" {
			return true
		}
		for etag != "" {
			rest = strings.TrimPrefix(strings.TrimLeft(rest, " \t,"), "W/")
			if len(rest) < 2 || rest[0] != '"' {
				return false
			}
			end := strings.IndexByte(rest[1:], '"') // an ETag may have commas in it
			if end < 0 {
				return false
			}
			if rest[:end+2] == etag {
				return true
			}
			rest = rest[end+2:]
		}
		return false
	}
	since, err := http.ParseTime(r.Header.Get("If-Modified-Since"))
	if err != nil {
		return false
	}
	modified, err := http.ParseTime(h.Get("Last-Modified"))
	return err == nil && !modified.After(since)
}
