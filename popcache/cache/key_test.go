package cache

import (
	"crypto/tls"
	"net/http"
	"net/url"
	"testing"
)

func TestGenerateCacheKey(t *testing.T) {
	c := NewCache()
	key := func(secure bool, host string, u url.URL) string {
		r := &http.Request{Method: http.MethodGet, Host: host, URL: &u, Header: http.Header{}}
		if secure {
			r.TLS = &tls.ConnectionState{}
		}
		return c.GenerateCacheKey(r)
	}
	x := url.URL{Path: "/x", RawQuery: "q=1"}
	for _, tc := range []struct {
		secure     bool
		host, want string
	}{
		{false, "a.example", "http://a.example /x?q=1"},
		{true, "a.example", "https://a.example /x?q=1"},
		{false, "A.Example:80", "http://a.example /x?q=1"},
		{false, "a.example:", "http://a.example /x?q=1"},
		{false, "a.example:443", "http://a.example:443 /x?q=1"},
		{true, "a.example:443", "https://a.example /x?q=1"},
		{true, "a.example:80", "https://a.example:80 /x?q=1"},
		{true, "[2001:DB8::1]:443", "https://[2001:db8::1] /x?q=1"},
		{true, "[2001:db8::443]", "https://[2001:db8::443] /x?q=1"},
	} {
		if got := key(tc.secure, tc.host, x); got != tc.want {
			t.Errorf("tls=%v %q: %q, want %q", tc.secure, tc.host, got, tc.want)
		}
	}
	// quic-go fills in the URL's scheme and host; the key is the same.
	if a, b := key(true, "a.example", url.URL{Path: "/x"}), key(true, "a.example", url.URL{Scheme: "https", Host: "a.example", Path: "/x"}); a != b {
		t.Errorf("%q and %q differ", a, b)
	}
	// An :authority with bytes no host has does not pass for another host.
	seen := map[string]string{}
	for _, r := range []struct{ host, path string }{
		{"a", "/x/y"}, {"a/x", "/y"}, {"a /x", "/y"}, {"a%2Fx", "/y"}, {"a?", "/x/y"}, {"a\xff", "/x/y"}, {"a\xfe", "/x/y"}, {"", "/x/y"},
	} {
		k := key(true, r.host, url.URL{Path: r.path})
		if other, dup := seen[k]; dup {
			t.Errorf("%q and %q share the key %q", r.host, other, k)
		}
		seen[k] = r.host
	}
}
