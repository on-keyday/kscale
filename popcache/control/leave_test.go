package control

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/on-keyday/kscale/popcache/cache"
)

// leaveNode is a started node with its URL. A request for /slow closes entered and is
// answered after release, or when the test ends.
func leaveNode(t *testing.T) (c *Controller, url string, entered chan struct{}, release func()) {
	t.Helper()
	entered = make(chan struct{})
	released := make(chan struct{})
	release = sync.OnceFunc(func() { close(released) })
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			close(entered)
			<-released
		}
		io.WriteString(w, "ok")
	}))
	t.Cleanup(origin.Close) // waits for its requests
	t.Cleanup(release)
	l, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()

	c, err = New(slog.New(slog.DiscardHandler), t.TempDir(), cache.Limits{})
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
	t.Cleanup(cancel)
	if err := c.Start(ctx); err != nil {
		t.Fatal(err)
	}
	return c, fmt.Sprintf("http://127.0.0.1:%d", port), entered, release
}

// getOK asks for url and wants the answer "ok".
func getOK(client *http.Client, url string) (closes bool, err error) {
	resp, err := client.Get(url)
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

func freshClient() *http.Client {
	return &http.Client{Transport: &http.Transport{}, Timeout: 10 * time.Second}
}

// After Leave a node reports that it is leaving and goes on taking new connections, each
// for one answer; only then it closes, and Leave returns when the last answer is out.
func TestLeaveServesOnThenCloses(t *testing.T) {
	c, url, entered, release := leaveNode(t)
	leaving := func() bool {
		for _, s := range c.Stats() {
			if r := s.CdnAppRealtime; r != nil && r.LbId != nil {
				return r.Leaving != nil && *r.Leaving
			}
		}
		t.Fatal("the node reports no identity")
		return false
	}
	if closes, err := getOK(freshClient(), url+"/a"); err != nil || closes || leaving() {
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
	go func() { _, err := getOK(freshClient(), url+"/slow"); slow <- err }()
	<-entered
	for closes := false; !closes; { // Leave tells the server a moment after it reports
		var err error
		if closes, err = getOK(freshClient(), url+"/b"); err != nil {
			t.Fatalf("a new connection while leaving: %v", err)
		}
		if !closes && time.Since(start) > wait/2 {
			t.Fatal("the connection stays open after its answer")
		}
	}
	for { // the listener closes
		if _, err := getOK(freshClient(), url+"/c"); err != nil {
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
	release()
	if err := <-slow; err != nil {
		t.Fatalf("the request that was open: %v", err)
	}
	<-left
}

// Told to end just after it was stopped (`node stop`), the process still answers the open
// HTTP/1.1 requests first.
func TestLeaveOfAStoppedNodeWaitsForTheLastAnswer(t *testing.T) {
	c, url, entered, release := leaveNode(t)
	slow := make(chan error, 1)
	go func() { _, err := getOK(freshClient(), url+"/slow"); slow <- err }()
	<-entered
	if err := c.Stop(); err != nil {
		t.Fatal(err)
	}
	left := make(chan struct{})
	go func() { c.Leave(0); close(left) }()
	select {
	case <-left:
		t.Fatal("Leave returned before the last answer")
	case <-time.After(300 * time.Millisecond):
	}
	release()
	if err := <-slow; err != nil {
		t.Fatalf("the request that was open: %v", err)
	}
	<-left
}
