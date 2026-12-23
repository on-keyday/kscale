// Package localport publishes pod-network containers' TCP ports on the node's
// 127.0.0.1 only (container local_ports, "tcp:<host port>:<container port>"):
// workloadagent listens on 127.0.0.1:<host port> and relays every connection to
// <pod IP>:<container port>. The host side is always loopback, so a declaration
// can never publish a port beyond the node. The caller (workloadagent) only
// hands over targets whose pod is fenced by the datapath (netdp LocalReady) and
// installs the host route to the pod (route_linux.go).
// See notes/ai/2026_12_05_container_local_ports_design.md.
package localport

import (
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sort"
	"sync"
	"time"

	"github.com/on-keyday/kscale/workload"
)

// DialTimeout bounds the relay's connect to the pod; past it the client is closed.
const DialTimeout = 5 * time.Second

// Target is one pod endpoint with the ports to publish.
type Target struct {
	Name  string
	PodIP netip.Addr
	Ports []workload.LocalPort
}

// Manager keeps one loopback listener per published host port.
type Manager struct {
	logger *slog.Logger

	mu        sync.Mutex
	listeners map[uint16]*listener
	closed    bool
}

// listener is one 127.0.0.1:<host port> and the connections it is relaying.
type listener struct {
	ln     net.Listener
	logger *slog.Logger

	mu      sync.Mutex
	dest    netip.AddrPort // where new connections go
	owner   string
	conns   map[net.Conn]struct{}
	closing bool
	wg      sync.WaitGroup
}

// New returns a Manager with nothing published.
func New(logger *slog.Logger) *Manager {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	return &Manager{logger: logger, listeners: map[uint16]*listener{}}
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
	owner string
	dest  netip.AddrPort
}

// Set makes the published ports match targets. A host port claimed by two
// targets goes to the first by name and the other claim is reported. A host
// port whose target changed keeps its listener and sends new connections to the
// new destination (connections already relaying stay where they are). A port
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
			desired[p.HostPort] = want{owner: t.Name, dest: netip.AddrPortFrom(t.PodIP, p.ContainerPort)}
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
		l := &listener{ln: ln, logger: m.logger, dest: w.dest, owner: w.owner, conns: map[net.Conn]struct{}{}}
		m.listeners[port] = l
		l.wg.Add(1)
		go l.serve()
		m.logger.Info("localport: published", "listen", addr, "to", w.dest.String(), "container", w.owner)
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
		out = append(out, l.ln.Addr().String()+"->"+l.dest.String())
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

func (l *listener) retarget(w want) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.dest != w.dest || l.owner != w.owner {
		l.logger.Info("localport: retargeted", "listen", l.ln.Addr().String(), "to", w.dest.String(), "container", w.owner)
	}
	l.dest, l.owner = w.dest, w.owner
}

// close stops accepting, closes every relayed connection and waits for the
// goroutines to finish.
func (l *listener) close() {
	_ = l.ln.Close()
	l.mu.Lock()
	l.closing = true
	for c := range l.conns {
		_ = c.Close()
	}
	l.mu.Unlock()
	l.wg.Wait()
}

// track registers c so close can reach it; false once the listener is closing
// (the caller then drops c itself).
func (l *listener) track(c net.Conn) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closing {
		return false
	}
	l.conns[c] = struct{}{}
	return true
}

func (l *listener) untrack(c net.Conn) {
	l.mu.Lock()
	delete(l.conns, c)
	l.mu.Unlock()
}

func (l *listener) serve() {
	defer l.wg.Done()
	for {
		c, err := l.ln.Accept()
		if err != nil {
			return // closed
		}
		if !l.track(c) {
			_ = c.Close()
			return
		}
		l.wg.Add(1)
		go l.relay(c)
	}
}

func (l *listener) relay(client net.Conn) {
	defer l.wg.Done()
	defer l.untrack(client)
	defer client.Close()
	l.mu.Lock()
	dest := l.dest
	l.mu.Unlock()
	pod, err := net.DialTimeout("tcp", dest.String(), DialTimeout)
	if err != nil {
		l.logger.Warn("localport: dial pod", "to", dest.String(), "error", err)
		return
	}
	defer pod.Close()
	if !l.track(pod) {
		return
	}
	defer l.untrack(pod)

	done := make(chan struct{}, 2)
	pipe := func(dst, src net.Conn) {
		_, _ = io.Copy(dst, src)
		if tc, ok := dst.(*net.TCPConn); ok {
			_ = tc.CloseWrite() // pass the EOF on; the other direction stays open
		}
		done <- struct{}{}
	}
	go pipe(pod, client)
	go pipe(client, pod)
	<-done
	<-done
}
