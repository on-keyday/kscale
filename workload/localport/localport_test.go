package localport

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/on-keyday/kscale/workload"
)

var loopback = netip.MustParseAddr("127.0.0.1")

// freePort returns a 127.0.0.1 TCP port nobody listens on (right now).
func freePort(t *testing.T) uint16 {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return uint16(ln.Addr().(*net.TCPAddr).Port)
}

// backend serves on 127.0.0.1:<random> with handle per connection; it plays the
// pod (the relay dials PodIP = 127.0.0.1 in these tests).
func backend(t *testing.T, handle func(net.Conn)) uint16 {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); handle(c) }()
		}
	}()
	return uint16(ln.Addr().(*net.TCPAddr).Port)
}

func echo(c net.Conn) { io.Copy(c, c) }

// tagged answers with tag once the client has finished writing (half-close).
func tagged(tag string) func(net.Conn) {
	return func(c net.Conn) {
		io.Copy(io.Discard, c)
		io.WriteString(c, tag)
	}
}

func dial(t *testing.T, port uint16) *net.TCPConn {
	t.Helper()
	c, err := net.DialTimeout("tcp", netip.AddrPortFrom(loopback, port).String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(5 * time.Second))
	return c.(*net.TCPConn)
}

// ask writes msg, half-closes and returns everything the relay sends back.
func ask(t *testing.T, port uint16, msg string) string {
	t.Helper()
	c := dial(t, port)
	io.WriteString(c, msg)
	c.CloseWrite()
	b, err := io.ReadAll(c)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	return string(b)
}

func target(name string, host, ctr uint16) Target {
	return Target{Name: name, PodIP: loopback, Ports: []workload.LocalPort{{HostPort: host, ContainerPort: ctr}}}
}

func TestRelayRoundTrip(t *testing.T) {
	m := New(nil)
	t.Cleanup(func() { m.Close() })
	host, ctr := freePort(t), backend(t, echo)
	if err := m.Set([]Target{target("llm", host, ctr)}); err != nil {
		t.Fatal(err)
	}
	if got := ask(t, host, "hello"); got != "hello" {
		t.Fatalf("got %q", got)
	}
}

func TestRelayHalfClose(t *testing.T) {
	m := New(nil)
	t.Cleanup(func() { m.Close() })
	host, ctr := freePort(t), backend(t, tagged("bye"))
	if err := m.Set([]Target{target("llm", host, ctr)}); err != nil {
		t.Fatal(err)
	}
	// The backend answers only after it saw EOF: the client's CloseWrite must
	// reach it while the way back stays open.
	if got := ask(t, host, "request"); got != "bye" {
		t.Fatalf("got %q, want the answer sent after the half-close", got)
	}
}

func TestRelaySwitchesTarget(t *testing.T) {
	m := New(nil)
	t.Cleanup(func() { m.Close() })
	host := freePort(t)
	a, b := backend(t, tagged("a")), backend(t, tagged("b"))
	if err := m.Set([]Target{target("llm", host, a)}); err != nil {
		t.Fatal(err)
	}
	before := m.Listening()
	if got := ask(t, host, "x"); got != "a" {
		t.Fatalf("first target: %q", got)
	}
	if err := m.Set([]Target{target("llm", host, b)}); err != nil {
		t.Fatal(err)
	}
	if got := ask(t, host, "x"); got != "b" {
		t.Fatalf("after the switch: %q", got)
	}
	after := m.Listening()
	if len(before) != 1 || len(after) != 1 || !strings.HasPrefix(after[0], strings.SplitN(before[0], "->", 2)[0]+"->") {
		t.Fatalf("listening %v -> %v, want the same host side", before, after)
	}
}

func TestRelayPortTaken(t *testing.T) {
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { busy.Close() })
	taken := uint16(busy.Addr().(*net.TCPAddr).Port)
	m := New(nil)
	t.Cleanup(func() { m.Close() })
	other, ctr := freePort(t), backend(t, echo)
	errs := m.Set([]Target{target("a", taken, ctr), target("b", other, ctr)})
	if len(errs) != 1 || errs[0].Name != "a" || errs[0].HostPort != taken || errs[0].Reason != workload.ReasonListenFailed {
		t.Fatalf("errors %v, want one for a's taken host port", errs)
	}
	l := m.Listening()
	if len(l) != 1 || !strings.Contains(l[0], netip.AddrPortFrom(loopback, other).String()+"->") {
		t.Fatalf("listening %v, want only the free port", l)
	}
	if got := ask(t, other, "ok"); got != "ok" {
		t.Fatalf("the other port does not relay: %q", got)
	}
}

func TestRelayDuplicateHostPort(t *testing.T) {
	m := New(nil)
	t.Cleanup(func() { m.Close() })
	host := freePort(t)
	a, b := backend(t, tagged("a")), backend(t, tagged("b"))
	errs := m.Set([]Target{target("zeta", host, b), target("alpha", host, a)})
	if len(errs) != 1 || errs[0].Name != "zeta" || errs[0].Reason != workload.ReasonHostPortTaken {
		t.Fatalf("errors %v, want the later claimant (zeta) reported", errs)
	}
	if got := ask(t, host, "x"); got != "a" {
		t.Fatalf("host port went to %q, want alpha (first by name)", got)
	}
}

func TestRelayDialFailureClosesClient(t *testing.T) {
	m := New(nil)
	t.Cleanup(func() { m.Close() })
	host, dead := freePort(t), freePort(t)
	if err := m.Set([]Target{target("llm", host, dead)}); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	c := dial(t, host)
	io.WriteString(c, "x")
	c.CloseWrite()
	// The relay closes the client with "x" still unread, so the kernel may answer
	// with a reset instead of a FIN: either way the client learns it at once.
	b, err := io.ReadAll(c)
	if len(b) != 0 {
		t.Fatalf("got %q from a dead target", b)
	}
	if err != nil && !errors.Is(err, syscall.ECONNRESET) {
		t.Fatalf("read: %v, want EOF or a reset", err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("closing took %v", d)
	}
}

func TestRelayCloseStopsEverything(t *testing.T) {
	base := runtime.NumGoroutine()
	m := New(nil)
	host, ctr := freePort(t), backend(t, echo)
	base += 2 // the backend's accept loop and its connection goroutine
	if err := m.Set([]Target{target("llm", host, ctr)}); err != nil {
		t.Fatal(err)
	}
	c := dial(t, host)
	io.WriteString(c, "ping")
	buf := make([]byte, 4)
	if _, err := io.ReadFull(c, buf); err != nil {
		t.Fatal(err)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Read(buf); err == nil {
		t.Fatal("client connection still open after Close")
	}
	c.Close()
	deadline := time.Now().Add(3 * time.Second)
	for runtime.NumGoroutine() > base {
		if time.Now().After(deadline) {
			t.Fatalf("goroutines %d, want <= %d after Close", runtime.NumGoroutine(), base)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
