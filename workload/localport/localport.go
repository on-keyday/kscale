// Package localport publishes pod-network containers' TCP ports on the node's
// 127.0.0.1 only (container local_ports, "tcp:<host port>:<container port>"):
// workloadagent listens on 127.0.0.1:<host port> and relays every connection to
// <pod IP>:<container port>. The host side is always loopback, so a declaration
// can never publish a port beyond the node. The caller (workloadagent) only
// hands over targets whose pod is fenced by the datapath (netdp LocalReady) and
// installs the host route to the pod (route_linux.go).
//
// Loopback keeps other machines out, not the node's own processes, and the pod
// sees every connection come from the node. A port declared with callers
// ("...:uid=<uid>") is therefore relayed only for those users of the node: the
// relay looks up who owns the other end (caller_linux.go) before it dials the pod,
// and netdp keeps everybody else from dialling the pod directly (netdp/localgate.go).
// See docs/local-ports.md.
// See notes/ai/2026_12_05_container_local_ports_design.md.
package localport

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"

	"github.com/on-keyday/kscale/workload"
)

// DialTimeout bounds the relay's connect to the pod; past it the client is closed.
const DialTimeout = 5 * time.Second

// maxConns is how many connections one port relays at a time. One more is closed; those
// that are there stay, however quiet they are.
const maxConns = 1024

// connFDs is how many file descriptors a relayed connection takes: its two sockets, and
// the pipe that io.Copy splices each direction through.
const connFDs = 6

// maxAllConns is how many connections all ports together may relay: what fits in half of
// the process's file descriptors. The rest is for everything else the agent does.
func maxAllConns() int64 {
	var fds unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &fds); err != nil {
		return maxConns
	}
	return int64(min(fds.Cur/2/connFDs, 1<<20))
}

// deadCheckEvery is how often a connection with one direction finished is checked for
// its other end being gone.
const deadCheckEvery = 15 * time.Second

// Target is one pod endpoint with the ports to publish.
type Target struct {
	Name  string
	PodIP netip.Addr
	Ports []workload.LocalPort
}

// Manager keeps one loopback listener per published host port.
type Manager struct {
	logger    *slog.Logger
	callerUID func(net.Conn) (uint32, error) // who owns the other end; a test replaces it
	refused   refusals
	open      openConns
	maxConns  int           // per port
	deadCheck time.Duration // deadCheckEvery

	mu        sync.Mutex
	listeners map[uint16]*listener
	closed    bool
}

// openConns counts the relayed connections of all ports, of which there are at most max.
type openConns struct{ n, max atomic.Int64 }

// refusals counts the connections closed without being relayed.
type refusals struct{ notAllowed, unidentified, tooMany atomic.Uint64 }

// Refused is how many connections were closed since the start because their caller
// is not one of the port's, because it could not be told who the caller is, and
// because the port, or all of them together, had as many as they may.
func (m *Manager) Refused() (notAllowed, unidentified, tooMany uint64) {
	return m.refused.notAllowed.Load(), m.refused.unidentified.Load(), m.refused.tooMany.Load()
}

// refusalLogEvery bounds the log lines about refused connections of one port:
// anybody on the node can cause them.
const refusalLogEvery = 10 * time.Second

// listener is one 127.0.0.1:<host port> and the connections it is relaying.
type listener struct {
	ln        net.Listener
	logger    *slog.Logger
	callerUID func(net.Conn) (uint32, error)
	refused   *refusals
	open      *openConns
	maxConns  int
	deadCheck time.Duration

	mu       sync.Mutex
	want     want // where new connections go, and whose
	conns    map[*conn]struct{}
	admitted int // of conns
	closing  bool
	loggedAt time.Time // the last line about a refused connection
	unlogged int       // refused since then
	wg       sync.WaitGroup
}

// conn is one accepted connection. Its fields are under listener.mu, except client.
type conn struct {
	client   net.Conn
	pod      net.Conn // nil until dialled
	admitted bool     // passed on to the pod's side
	known    bool     // uid was looked up: the port had callers
	uid      uint32
}

func (c *conn) close() {
	_ = c.client.Close()
	if c.pod != nil {
		_ = c.pod.Close()
	}
}

// New returns a Manager with nothing published.
func New(logger *slog.Logger) *Manager {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	m := &Manager{logger: logger, callerUID: callerUID, maxConns: maxConns, deadCheck: deadCheckEvery, listeners: map[uint16]*listener{}}
	m.open.max.Store(maxAllConns())
	return m
}

// PortError is one declared port that Set could not publish.
type PortError struct {
	Name     string // the Target's
	HostPort uint16
	Reason   string // workload.ReasonHostPortTaken or ReasonListenFailed
	Err      error
}

func (p PortError) Error() string { return fmt.Sprintf("localport: %s: %v", p.Name, p.Err) }
func (p PortError) Unwrap() error { return p.Err }

type want struct {
	owner   string
	dest    netip.AddrPort
	callers []uint32 // the uids whose connections are relayed; nil = everybody's
}

func (w want) allows(c *conn) bool {
	return w.callers == nil || c.known && slices.Contains(w.callers, c.uid)
}

// Set makes the published ports match targets. A host port claimed by two
// targets goes to the first by name and the other claim is reported. A host
// port whose target changed keeps its listener and sends new connections to the
// new destination (connections already relaying stay where they are, unless the
// port's callers changed and theirs is not among them: those are closed). A port
// that cannot be listened on is reported; the others are still published.
func (m *Manager) Set(targets []Target) []PortError {
	sorted := append([]Target(nil), targets...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })
	var errs []PortError
	desired := map[uint16]want{}
	for _, t := range sorted {
		for _, p := range t.Ports {
			if prev, taken := desired[p.HostPort]; taken {
				errs = append(errs, PortError{Name: t.Name, HostPort: p.HostPort, Reason: workload.ReasonHostPortTaken,
					Err: fmt.Errorf("host port %d already published by %s", p.HostPort, prev.owner)})
				continue
			}
			desired[p.HostPort] = want{owner: t.Name, dest: netip.AddrPortFrom(t.PodIP, p.ContainerPort), callers: p.Callers}
		}
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil // the agent is stopping
	}
	for port, l := range m.listeners {
		if _, ok := desired[port]; !ok {
			l.close()
			delete(m.listeners, port)
			m.logger.Info("localport: unpublished", "port", port)
		}
	}
	for port, w := range desired {
		if l, ok := m.listeners[port]; ok {
			l.retarget(w)
			continue
		}
		addr := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port).String()
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			errs = append(errs, PortError{Name: w.owner, HostPort: port, Reason: workload.ReasonListenFailed, Err: err})
			continue
		}
		l := &listener{ln: ln, logger: m.logger, callerUID: m.callerUID, refused: &m.refused, open: &m.open,
			maxConns: m.maxConns, deadCheck: m.deadCheck, want: w, conns: map[*conn]struct{}{}}
		m.listeners[port] = l
		l.wg.Add(1)
		go l.serve()
		m.logger.Info("localport: published", "listen", addr, "to", w.dest.String(), "container", w.owner, "callers", w.callersString())
	}
	sort.Slice(errs, func(i, j int) bool {
		return errs[i].Name < errs[j].Name || errs[i].Name == errs[j].Name && errs[i].HostPort < errs[j].HostPort
	})
	return errs
}

// Listening reports the published ports as "127.0.0.1:H->podIP:C", sorted.
func (m *Manager) Listening() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]string, 0, len(m.listeners))
	for _, l := range m.listeners {
		l.mu.Lock()
		out = append(out, l.ln.Addr().String()+"->"+l.want.dest.String())
		l.mu.Unlock()
	}
	sort.Strings(out)
	return out
}

// Close stops every listener and the connections they relay.
func (m *Manager) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = true
	for port, l := range m.listeners {
		l.close()
		delete(m.listeners, port)
	}
	return nil
}

func (w want) callersString() string {
	if w.callers == nil {
		return "every user of the node"
	}
	return "uid " + strings.Trim(fmt.Sprint(w.callers), "[]")
}

func (l *listener) retarget(w want) {
	l.mu.Lock()
	defer l.mu.Unlock()
	newCallers := !slices.Equal(l.want.callers, w.callers)
	if l.want.dest != w.dest || l.want.owner != w.owner || newCallers {
		l.logger.Info("localport: retargeted", "listen", l.ln.Addr().String(), "to", w.dest.String(), "container", w.owner, "callers", w.callersString())
	}
	l.want = w
	if !newCallers {
		return
	}
	cut := 0
	for c := range l.conns {
		// One not admitted yet is checked against the new callers when it is.
		if c.admitted && !w.allows(c) {
			c.close()
			cut++
		}
	}
	if cut > 0 {
		l.logger.Info("localport: closed connections of callers that are not allowed any more", "listen", l.ln.Addr().String(), "container", w.owner, "connections", cut)
	}
}

// close stops accepting, closes every relayed connection and waits for the
// goroutines to finish.
func (l *listener) close() {
	_ = l.ln.Close()
	l.mu.Lock()
	l.closing = true
	for c := range l.conns {
		c.close()
	}
	l.mu.Unlock()
	l.wg.Wait()
}

// track registers c so close can reach it; false once the listener is closing
// (the caller then drops c itself).
func (l *listener) track(c *conn) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closing {
		return false
	}
	l.conns[c] = struct{}{}
	return true
}

func (l *listener) serve() {
	defer l.wg.Done()
	for {
		client, err := l.ln.Accept()
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil { // out of file descriptors, say: the port must not die of it
			l.logger.Warn("localport: accept", "listen", l.ln.Addr().String(), "error", err)
			time.Sleep(time.Second)
			continue
		}
		c := &conn{client: client}
		if !l.track(c) {
			_ = client.Close()
			return
		}
		l.wg.Add(1)
		go l.relay(c)
	}
}

// admit decides whether c is relayed, and to where. Only a port with callers has
// its connections looked up.
func (l *listener) admit(c *conn) (dest netip.AddrPort, ok bool) {
	l.mu.Lock()
	check := l.want.callers != nil
	l.mu.Unlock()
	var uid uint32
	var err error
	if check {
		uid, err = l.callerUID(c.client)
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	c.uid, c.known = uid, check && err == nil
	// The callers of now: they may have changed during the lookup.
	if !l.want.allows(c) {
		if c.known {
			l.refused.notAllowed.Add(1)
			l.logRefusedLocked(c, "uid", c.uid)
			return netip.AddrPort{}, false
		}
		l.refused.unidentified.Add(1)
		if err == nil {
			err = errors.New("the port got callers while the connection was accepted")
		}
		l.logRefusedLocked(c, "error", err)
		return netip.AddrPort{}, false
	}
	// After the callers: those who may not connect cannot use the port up.
	if l.admitted >= l.maxConns {
		l.refused.tooMany.Add(1)
		l.logRefusedLocked(c, "error", fmt.Errorf("the port relays %d connections already", l.admitted))
		return netip.AddrPort{}, false
	}
	if n := l.open.n.Add(1); n > l.open.max.Load() {
		l.open.n.Add(-1)
		l.refused.tooMany.Add(1)
		l.logRefusedLocked(c, "error", fmt.Errorf("all ports together relay %d connections already", n-1))
		return netip.AddrPort{}, false
	}
	c.admitted = true
	l.admitted++
	return l.want.dest, true
}

// logRefusedLocked logs a refused connection with why, at most once per
// refusalLogEvery.
func (l *listener) logRefusedLocked(c *conn, why ...any) {
	if !l.loggedAt.IsZero() && time.Since(l.loggedAt) < refusalLogEvery {
		l.unlogged++
		return
	}
	l.logger.Warn("localport: connection refused", append([]any{"listen", l.ln.Addr().String(), "container", l.want.owner,
		"callers", l.want.callersString(), "from", c.client.RemoteAddr().String(), "not_logged", l.unlogged}, why...)...)
	l.loggedAt, l.unlogged = time.Now(), 0
}

// attach records the pod's side of c; false if c was closed meanwhile (the caller
// then drops pod itself).
func (l *listener) attach(c *conn, pod net.Conn) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closing || !l.want.allows(c) {
		return false
	}
	c.pod = pod
	return true
}

func (l *listener) relay(c *conn) {
	client := c.client
	defer l.wg.Done()
	defer func() {
		l.mu.Lock()
		delete(l.conns, c)
		if c.admitted {
			l.admitted--
			l.open.n.Add(-1)
		}
		l.mu.Unlock()
	}()
	defer client.Close()
	dest, ok := l.admit(c)
	if !ok {
		return
	}
	pod, err := net.DialTimeout("tcp", dest.String(), DialTimeout)
	if err != nil {
		l.logger.Warn("localport: dial pod", "to", dest.String(), "error", err)
		return
	}
	defer pod.Close()
	if !l.attach(c, pod) {
		return
	}

	l.splice(client, pod)
}

// splice relays between a and b until both directions are finished, or one is and
// nobody is left to read the other. If a side was reset, so is the other: an EOF would
// tell it that it had been sent everything.
func (l *listener) splice(a, b net.Conn) {
	type end struct {
		src, dst net.Conn
		err      error
	}
	done := make(chan end, 2)
	pipe := func(dst, src net.Conn) {
		_, err := io.Copy(dst, src)
		done <- end{src, dst, err}
	}
	go pipe(b, a)
	go pipe(a, b)

	first := <-done
	// The relay has not finished sending to first.src: if it is gone after an EOF, it was
	// reset, and the other direction got the error.
	reset := first.err != nil || gone(first.src)
	if !reset {
		closeWrite(first.dst) // pass the EOF on; the other direction stays open
	}
	// What is still relayed goes to first.src. If that is gone, only a write would tell,
	// and first.dst may never send anything. (If first.dst is gone, reading from it ends.)
	// A side that has finished sending but still reads is not gone, however long it waits.
	check := time.NewTicker(l.deadCheck)
	defer check.Stop()
	left := 1
	for left > 0 && !gone(first.src) {
		select {
		case second := <-done:
			left = 0
			reset = reset || second.err != nil
			if !reset {
				closeWrite(second.dst)
			}
		case <-check.C:
		}
	}
	if reset {
		for _, c := range []net.Conn{a, b} {
			if tc, ok := c.(*net.TCPConn); ok {
				_ = tc.SetLinger(0)
			}
		}
	}
	_ = a.Close()
	_ = b.Close()
	if left > 0 {
		<-done
	}
}

func closeWrite(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
}
