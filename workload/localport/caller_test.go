package localport

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/on-keyday/kscale/workload"
)

var me = uint32(os.Getuid())

// from is target for the uids given only.
func from(host, ctr uint16, uids ...uint32) []Target {
	return []Target{{Name: "llm", PodIP: loopback, Ports: []workload.LocalPort{{HostPort: host, ContainerPort: ctr, Callers: uids}}}}
}

func set(t *testing.T, m *Manager, targets []Target) {
	t.Helper()
	if errs := m.Set(targets); len(errs) != 0 {
		t.Fatal(errs)
	}
}

// refusedBy dials the port, wants the connection closed without an answer, and
// returns the counts of refused connections.
func refusedBy(t *testing.T, m *Manager, port uint16) (notAllowed, unidentified uint64) {
	t.Helper()
	c := dial(t, port)
	b, err := io.ReadAll(c)
	if len(b) != 0 || err != nil && !errors.Is(err, syscall.ECONNRESET) {
		t.Fatalf("got %q, %v, want the connection closed", b, err)
	}
	notAllowed, unidentified, _ = m.Refused()
	return notAllowed, unidentified
}

// counted is echo that counts the connections the pod's side accepted.
func counted(n *atomic.Int32) func(net.Conn) {
	return func(c net.Conn) { n.Add(1); echo(c) }
}

// With the kernel's own answer, not a stub.
func TestCallerAllowed(t *testing.T) {
	m := New(nil)
	t.Cleanup(func() { m.Close() })
	host, ctr := freePort(t), backend(t, echo)
	set(t, m, from(host, ctr, me+1, me))
	if got := ask(t, host, "hello"); got != "hello" { // half-closed right away: still known
		t.Fatalf("got %q", got)
	}
	if a, u, _ := m.Refused(); a != 0 || u != 0 {
		t.Fatalf("refused %d, %d", a, u)
	}
}

func TestCallerNotAllowed(t *testing.T) {
	m := New(nil)
	t.Cleanup(func() { m.Close() })
	var accepted atomic.Int32
	host, ctr := freePort(t), backend(t, counted(&accepted))
	set(t, m, from(host, ctr, me+1))
	if a, u := refusedBy(t, m, host); a != 1 || u != 0 {
		t.Errorf("refused %d not allowed, %d unidentified, want 1, 0", a, u)
	}
	// Whatever reached the backend came before this one.
	set(t, m, from(host, ctr, me))
	ask(t, host, "x")
	if n := accepted.Load(); n != 1 {
		t.Errorf("the pod's side accepted %d connections, want only the allowed one", n)
	}
}

func TestCallerUnidentifiedIsRefused(t *testing.T) {
	m := New(nil)
	t.Cleanup(func() { m.Close() })
	m.callerUID = func(net.Conn) (uint32, error) { return 0, errors.New("no answer") }
	var accepted atomic.Int32
	host, ctr := freePort(t), backend(t, counted(&accepted))
	set(t, m, from(host, ctr, 0, me)) // 0 is also what a failed lookup returns
	if a, u := refusedBy(t, m, host); a != 0 || u != 1 {
		t.Errorf("refused %d not allowed, %d unidentified, want 0, 1", a, u)
	}
	set(t, m, from(host, ctr))
	ask(t, host, "x")
	if n := accepted.Load(); n != 1 {
		t.Errorf("the pod's side accepted %d connections, want only the later one", n)
	}
}

// Without uid= everybody is let in, as before there were callers, and nobody is
// looked up.
func TestNoCallersIsEverybody(t *testing.T) {
	m := New(nil)
	t.Cleanup(func() { m.Close() })
	m.callerUID = func(net.Conn) (uint32, error) { t.Error("looked up"); return 0, errors.New("no") }
	host, ctr := freePort(t), backend(t, echo)
	set(t, m, from(host, ctr))
	if got := ask(t, host, "hello"); got != "hello" {
		t.Fatalf("got %q", got)
	}
}

// A change of the callers closes the connections of those not among them, and
// only a change does.
func TestCallersChange(t *testing.T) {
	m := New(nil)
	t.Cleanup(func() { m.Close() })
	host, ctr := freePort(t), backend(t, echo)
	works := func(c net.Conn) bool {
		_, err := io.WriteString(c, "ping")
		if err == nil {
			_, err = io.ReadFull(c, make([]byte, 4))
		}
		return err == nil
	}
	steps := []struct {
		name  string
		uids  []uint32
		stays bool
	}{
		{"the same", []uint32{me}, true},
		{"one more", []uint32{me, me + 1}, true},
		{"everybody", nil, true},
		{"another", []uint32{me + 1}, false},
	}
	set(t, m, from(host, ctr, me))
	c := dial(t, host)
	if !works(c) {
		t.Fatal("the allowed caller is not relayed")
	}
	for _, s := range steps {
		set(t, m, from(host, ctr, s.uids...))
		if got := works(c); got != s.stays {
			t.Fatalf("%s: the connection works: %v, want %v", s.name, got, s.stays)
		}
	}
	// Let in when the port was everybody's: nobody knows whose it is.
	set(t, m, from(host, ctr))
	c = dial(t, host)
	if !works(c) {
		t.Fatal("not relayed for everybody")
	}
	set(t, m, from(host, ctr, me))
	if works(c) {
		t.Fatal("a connection that was never looked up outlives the port's first callers")
	}
}

// The callers that count are those of after the lookup.
func TestCallersChangeDuringLookup(t *testing.T) {
	m := New(nil)
	t.Cleanup(func() { m.Close() })
	asked, answer := make(chan struct{}), make(chan struct{})
	m.callerUID = func(net.Conn) (uint32, error) { asked <- struct{}{}; <-answer; return me, nil }
	host, ctr := freePort(t), backend(t, echo)
	set(t, m, from(host, ctr, me))
	c := dial(t, host)
	<-asked
	set(t, m, from(host, ctr, me+1))
	close(answer)
	if b, _ := io.ReadAll(c); len(b) != 0 {
		t.Fatalf("got %q", b)
	}
	if a, _, _ := m.Refused(); a != 1 {
		t.Fatalf("refused %d, want 1", a)
	}
}

// accepted is a server whose connections the lookup is tried on.
type accepted struct {
	t  *testing.T
	ln net.Listener
}

func newAccepted(t *testing.T) accepted {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return accepted{t, ln}
}

// dial connects from the local address (nil: any) and returns both ends.
func (a accepted) dial(local *net.TCPAddr) (client *net.TCPConn, server net.Conn) {
	a.t.Helper()
	d := net.Dialer{Timeout: 2 * time.Second}
	if local != nil {
		d.LocalAddr = local
	}
	c, err := d.Dial("tcp4", a.ln.Addr().String())
	if err != nil {
		a.t.Fatal(err)
	}
	a.t.Cleanup(func() { c.Close() })
	s, err := a.ln.Accept()
	if err != nil {
		a.t.Fatal(err)
	}
	a.t.Cleanup(func() { s.Close() })
	return c.(*net.TCPConn), s
}

func wantUID(t *testing.T, server net.Conn) {
	t.Helper()
	if uid, err := callerUID(server); err != nil || uid != me {
		t.Fatalf("uid %d, %v, want %d", uid, err, me)
	}
}

func wantNoUID(t *testing.T, server net.Conn) {
	t.Helper()
	if uid, err := callerUID(server); err == nil {
		t.Fatalf("uid %d, want an error", uid)
	}
}

func TestCallerUID(t *testing.T) {
	a := newAccepted(t)
	c, s := a.dial(nil)
	wantUID(t, s)
	c.CloseWrite()
	wantUID(t, s)
	// The kernel gives a closed socket uid 0, which is not root's.
	c.Close()
	wantNoUID(t, s)
}

// Another connection has the caller's port, from another address of the node.
func TestCallerUIDSamePortOtherAddress(t *testing.T) {
	a := newAccepted(t)
	c1, s1 := a.dial(&net.TCPAddr{IP: net.IPv4(127, 0, 0, 2)})
	port := c1.LocalAddr().(*net.TCPAddr).Port
	_, s2 := a.dial(&net.TCPAddr{IP: net.IPv4(127, 0, 0, 3), Port: port})
	wantUID(t, s1)
	c1.Close()
	wantNoUID(t, s1)
	wantUID(t, s2)
}

// A connection that was reset, whose addresses are another's by now.
func TestCallerUIDAddressesReused(t *testing.T) {
	a := newAccepted(t)
	c1, s1 := a.dial(nil)
	local := c1.LocalAddr().(*net.TCPAddr)
	c1.SetLinger(0)
	c1.Close()
	wantNoUID(t, s1)
	_, s2 := a.dial(local)
	wantUID(t, s2)
	wantNoUID(t, s1)
}

// Without a connected socket the kernel answers with one that listens on the port.
func TestCallerUIDNotTheListeners(t *testing.T) {
	a := newAccepted(t)
	self := netip.MustParseAddrPort(a.ln.Addr().String())
	m, err := diagSocket(self, netip.AddrPortFrom(loopback, freePort(t)))
	if err == nil || !strings.Contains(err.Error(), "the kernel answered with the socket") {
		t.Fatalf("%+v, %v, want the listener's socket refused", m, err)
	}
}

// A caller whose socket is bound to lo (curl --interface lo).
func TestCallerUIDBoundToLoopback(t *testing.T) {
	a := newAccepted(t)
	d := net.Dialer{Timeout: 2 * time.Second, Control: func(_, _ string, c syscall.RawConn) error {
		var err error
		return errors.Join(c.Control(func(fd uintptr) { err = syscall.BindToDevice(int(fd), "lo") }), err)
	}}
	c, err := d.Dial("tcp4", a.ln.Addr().String())
	if errors.Is(err, syscall.EPERM) {
		t.Skipf("SO_BINDTODEVICE: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	s, err := a.ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	wantUID(t, s)
}

// A caller with an IPv6 socket that connects to ::ffff:127.0.0.1.
func TestCallerUIDMappedSocket(t *testing.T) {
	a := newAccepted(t)
	fd, err := syscall.Socket(syscall.AF_INET6, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Skipf("no IPv6 sockets here: %v", err)
	}
	t.Cleanup(func() { syscall.Close(fd) })
	sa := &syscall.SockaddrInet6{Port: a.ln.Addr().(*net.TCPAddr).Port}
	copy(sa.Addr[:], net.IPv4(127, 0, 0, 1).To16())
	if err := syscall.Connect(fd, sa); err != nil {
		t.Skipf("connect to a mapped address: %v", err)
	}
	s, err := a.ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	wantUID(t, s)
}
