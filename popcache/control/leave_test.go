package control

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/on-keyday/kscale/popcache/cache"
)

// After Leave a node reports that it is leaving and goes on taking new connections, each
// for one answer; only then it closes, and Leave returns when the last answer is out.
func TestLeaveServesOnThenCloses(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			close(entered)
			<-release
		}
		io.WriteString(w, "ok")
	}))
	defer origin.Close()
	l, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()

	c, err := New(slog.New(slog.DiscardHandler), t.TempDir(), cache.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	c.SetHttpPort(uint16(port))
	c.SetServerID(7)
	c.BindInterface("eth0")
	if err := c.SetOrigin(origin.URL); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if err := c.Start(ctx); err != nil {
		t.Fatal(err)
	}
	leaving := func() bool {
		for _, s := range c.Stats() {
			if r := s.CdnAppRealtime; r != nil && r.LbId != nil {
				return r.Leaving != nil && *r.Leaving
			}
		}
		t.Fatal("the node reports no identity")
		return false
	}
	get := func(client *http.Client, path string) (closes bool, err error) {
		resp, err := client.Get(fmt.Sprintf("http://127.0.0.1:%d%s", port, path))
		if err != nil {
			return false, err
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		if err == nil && string(b) != "ok" {
			err = fmt.Errorf("status %d, body %q", resp.StatusCode, b)
		}
		return resp.Close, err
	}
	fresh := func() *http.Client { return &http.Client{Transport: &http.Transport{}, Timeout: 10 * time.Second} }

	if closes, err := get(fresh(), "/a"); err != nil || closes || leaving() {
		t.Fatalf("before: closes %v, %v, leaving %v", closes, err, leaving())
	}
	const wait = time.Second
	left := make(chan struct{})
	start := time.Now()
	go func() { c.Leave(wait); close(left) }()
	for !leaving() {
		time.Sleep(time.Millisecond)
	}
	slow := make(chan error, 1)
	go func() { _, err := get(fresh(), "/slow"); slow <- err }()
	<-entered
	for closes := false; !closes; { // Leave tells the server a moment after it reports
		if closes, err = get(fresh(), "/b"); err != nil {
			t.Fatalf("a new connection while leaving: %v", err)
		}
		if !closes && time.Since(start) > wait/2 {
			t.Fatal("the connection stays open after its answer")
		}
	}
	for { // the listener closes
		if _, err := get(fresh(), "/c"); err != nil {
			break
		}
		if time.Since(start) > 10*wait {
			t.Fatal("still serving")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if d := time.Since(start); d < wait {
		t.Fatalf("closed after %v, want %v", d, wait)
	}
	select {
	case <-left:
		t.Fatal("Leave returned before the last answer")
	default:
	}
	close(release)
	if err := <-slow; err != nil {
		t.Fatalf("the request that was open: %v", err)
	}
	<-left
}
