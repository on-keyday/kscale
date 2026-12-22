package server

import (
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

// hostEcho is a popcache in front of an origin whose cacheable answer names the
// host and scheme the client used, as an origin that builds links does.
func hostEcho(t *testing.T) (f *streamFixture, originHits *atomic.Int64) {
	t.Helper()
	originHits = &atomic.Int64{}
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originHits.Add(1)
		w.Header().Set("Cache-Control", "max-age=60")
		fmt.Fprintf(w, "%s://%s%s", r.Header.Get("X-Forwarded-Proto"), r.Header.Get("X-Forwarded-Host"), r.URL.Path)
	}))
	t.Cleanup(origin.Close)
	s, err := NewServer(Config{NodeID: "popcache", OriginURL: origin.URL}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	return &streamFixture{Server: s, handler: s.setHandlers()}, originHits
}

// get asks for path at base with the Host (HTTP/1.1) or :authority (HTTP/2, HTTP/3) host.
func hostGet(t *testing.T, c *http.Client, base, host, path string) (body string, hit bool) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, base+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = host
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(b), resp.Header.Get("X-KScale-PoPCache-Hit") == "true"
}

// One host's cached answer is not given to another host asking for the same
// path; the same host's second request is a hit, however it spells itself.
func TestCacheKeepsHostsApart(t *testing.T) {
	for _, proto := range protos {
		t.Run(proto, func(t *testing.T) {
			f, originHits := hostEcho(t)
			base, c := f.serve(t, proto)
			for _, tc := range []struct {
				host, want string
				hit        bool
			}{
				{"a.example", "https://a.example/x", false},
				{"b.example", "https://b.example/x", false},
				{"a.example", "https://a.example/x", true},
				{"b.example", "https://b.example/x", true},
				{"A.Example:443", "https://a.example/x", true},
				{"a.example:8443", "https://a.example:8443/x", false},
			} {
				if body, hit := hostGet(t, c, base, tc.host, "/x"); body != tc.want || hit != tc.hit {
					t.Errorf("Host %s: %q hit=%v, want %q hit=%v", tc.host, body, hit, tc.want, tc.hit)
				}
			}
			if n := originHits.Load(); n != 3 {
				t.Errorf("origin was asked %d times, want 3", n)
			}
		})
	}
}

// The answer to a plain HTTP request (a redirect to https, often) is not given
// to an HTTPS one. An absolute-form request target is the same resource as the
// origin-form one with that Host.
func TestCacheKeepsSchemesApart(t *testing.T) {
	f, _ := hostEcho(t)
	plain := httptest.NewServer(f.handler)
	defer plain.Close()
	base, c := f.serve(t, "HTTP/1.1")
	if body, hit := hostGet(t, plain.Client(), plain.URL, "a.example", "/x"); body != "http://a.example/x" || hit {
		t.Fatalf("http: %q hit=%v", body, hit)
	}
	if body, hit := hostGet(t, c, base, "a.example", "/x"); body != "https://a.example/x" || hit {
		t.Fatalf("https after http: %q hit=%v", body, hit)
	}
	if _, hit := hostGet(t, plain.Client(), plain.URL, "a.example:80", "/x"); !hit {
		t.Fatal("http with the default port written out: want a hit")
	}
	// Through a proxy setting the client sends "GET http://a.example/x".
	addr := strings.TrimPrefix(plain.URL, "http://")
	if _, _, err := net.SplitHostPort(addr); err != nil {
		t.Fatal(err)
	}
	proxied := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: addr})}}
	if body, hit := hostGet(t, proxied, "http://a.example", "", "/x"); body != "http://a.example/x" || !hit {
		t.Fatalf("absolute-form: %q hit=%v", body, hit)
	}
}
