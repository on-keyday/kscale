package server

import (
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"os"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// connTimeouts are the time limits of the HTTP and HTTPS listeners' connections.
// There is none for a whole request or answer: a stream may last for minutes. A
// request body has its own (bodyLimits).
type connTimeouts struct {
	header time.Duration // the TLS handshake, and then a request's header (slowloris対策)
	idle   time.Duration // between two requests
}

var defaultConnTimeouts = connTimeouts{header: 5 * time.Second, idle: 120 * time.Second}

func (s *Server) timeouts() connTimeouts {
	if s.connTimeouts == (connTimeouts{}) {
		return defaultConnTimeouts
	}
	return s.connTimeouts
}

// connLimits bounds the TCP connections open at once, over the HTTP and the HTTPS
// listener together.
type connLimits struct {
	maxOpen   int
	maxClient int // of those, by one client (clientKey)
}

var defaultConnLimits = connLimits{maxOpen: 4096, maxClient: 256}

// limitsOfConns is s.connLimits, or the default within half of the process's file
// descriptors: the rest is for the connections to the origin and for files.
func (s *Server) limitsOfConns() connLimits {
	if s.connLimits != (connLimits{}) {
		return s.connLimits
	}
	lim := defaultConnLimits
	var fds unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &fds); err == nil && fds.Cur/2 < uint64(lim.maxOpen) {
		lim.maxOpen = int(fds.Cur / 2)
	}
	return lim
}

// clientCounter counts what is open, in all and by client.
type clientCounter struct {
	mu       sync.Mutex
	total    int
	byClient map[netip.Prefix]int
}

// acquire takes a place for one more, or names the limit that is reached.
func (o *clientCounter) acquire(c netip.Prefix, maxOpen, maxClient int) (full string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.byClient[c] >= maxClient {
		return "client"
	}
	if o.total >= maxOpen {
		return "node"
	}
	if o.byClient == nil {
		o.byClient = make(map[netip.Prefix]int)
	}
	o.total++
	o.byClient[c]++
	return ""
}

func (o *clientCounter) release(c netip.Prefix) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.total--
	if o.byClient[c]--; o.byClient[c] == 0 {
		delete(o.byClient, c)
	}
}

func (o *clientCounter) count() int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.total
}

// limitConns makes l close connections over the limits as soon as it accepts them.
// Not accepting them instead would leave them in the kernel's queue, where they
// hold up everyone else's and nobody sees them. It goes directly on the socket; isTLS
// tells what the clients of l are to speak, for the record of a refused one.
func (s *Server) limitConns(l net.Listener, isTLS bool) net.Listener {
	return &limitedListener{Listener: l, s: s, isTLS: isTLS, limits: s.limitsOfConns()}
}

type limitedListener struct {
	net.Listener
	s      *Server
	isTLS  bool
	limits connLimits
}

func (l *limitedListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		tc, ok := c.(*net.TCPConn)
		if !ok {
			return c, nil
		}
		client := clientKey(c.RemoteAddr().String())
		full := l.s.openConns.acquire(client, l.limits.maxOpen, l.limits.maxClient)
		if full == "" {
			return &trackedConn{
				TCPConn: tc, limits: l.s.timeouts(), since: time.Now(),
				release: func() { l.s.openConns.release(client) },
			}, nil
		}
		if full == "client" {
			l.s.connStat.IncrementConnsRefusedClientTotal()
		} else {
			l.s.connStat.IncrementConnsRefusedNodeTotal()
		}
		l.s.logger.Info("Too many open connections, refusing one", "remote_address", c.RemoteAddr(), "limit", full)
		if l.s.connTracker != nil {
			l.s.connTracker.Refused(c, l.isTLS, "refused:"+full)
		}
		c.Close()
	}
}

// trackedConn gives its place back when it is closed, and finds out whether one of
// connTimeouts ended it: net/http does not tell.
type trackedConn struct {
	*net.TCPConn
	limits  connTimeouts
	release func()
	once    sync.Once

	mu    sync.Mutex
	state http.ConnState // the last one net/http told: StateNew, StateActive or StateIdle
	since time.Time      // when it began
	got   bool           // the client sent something since then
	ended bool           // a read failed, or the server began to close
	cut   string         // the limit that ended it: "header", "idle" or ""
}

func (c *trackedConn) Read(p []byte) (int, error) {
	n, err := c.TCPConn.Read(p)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.got = c.got || n > 0
	timeout := errors.Is(err, os.ErrDeadlineExceeded)
	if timeout && c.state == http.StateActive {
		return n, err // the body's, or net/http's way to stop its own read when the answer is done
	}
	if err != nil && !c.ended {
		c.ended = true
		if c.state == http.StateIdle && time.Since(c.since) >= c.limits.idle {
			c.cut = "idle" // an HTTP/2 client that leaves when it is told to (GOAWAY)
		}
		if timeout {
			c.cut = "header"
			if c.state == http.StateIdle && !c.got {
				c.cut = "idle"
			}
		}
	}
	return n, err
}

// Closing is called when the server begins to close the connection. HTTP/2 has
// timers of its own instead of read deadlines, so what they end shows only in how
// long the connection was waiting.
func (c *trackedConn) Closing() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ended {
		return
	}
	c.ended = true
	waited := time.Since(c.since)
	switch {
	case c.state == http.StateNew && waited >= c.limits.header:
		c.cut = "header"
	case c.state == http.StateIdle && waited >= c.limits.idle:
		c.cut = "idle"
	}
}

func (c *trackedConn) Close() error {
	c.Closing()
	c.once.Do(c.release)
	return c.TCPConn.Close()
}

func (c *trackedConn) setState(st http.ConnState) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.state, c.since, c.got = st, time.Now(), false
}

func (c *trackedConn) cutBy() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cut
}

// trackedOf finds the trackedConn under what net/http serves.
func trackedOf(c net.Conn) *trackedConn {
	for c != nil {
		if tc, ok := c.(*trackedConn); ok {
			return tc
		}
		u, ok := c.(interface{ NetConn() net.Conn })
		if !ok {
			return nil
		}
		c = u.NetConn()
	}
	return nil
}

// countTimeout follows c's state and, at its end, counts the limit that ended it.
func (s *Server) countTimeout(c net.Conn, st http.ConnState) {
	tc := trackedOf(c)
	if tc == nil {
		return
	}
	switch st {
	case http.StateActive, http.StateIdle:
		tc.setState(st)
	case http.StateClosed:
		switch cut := tc.cutBy(); cut {
		case "header":
			if t, ok := c.(*tls.Conn); ok && !t.ConnectionState().HandshakeComplete {
				s.connStat.IncrementConnsTimeoutHandshakeTotal()
			} else {
				s.connStat.IncrementConnsTimeoutHeaderTotal()
			}
		case "idle":
			s.connStat.IncrementConnsTimeoutIdleTotal()
		}
	}
}
