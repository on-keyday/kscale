package reqlog

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// KindConn marks a Record that describes a connection rather than a request.
const KindConn = "conn"

// ConnInfo is what a connection record adds: how far the connection got.
type ConnInfo struct {
	Transport    string       `json:"transport"` // tcp | quic
	TLS          bool         `json:"tls"`
	Hello        *ClientHello `json:"hello,omitempty"`
	HandshakeOK  bool         `json:"handshake_ok"`
	HandshakeErr string       `json:"handshake_err,omitempty"`
	Version      string       `json:"version,omitempty"` // negotiated TLS version
	ALPN         string       `json:"alpn,omitempty"`    // negotiated protocol
	CloseReason  string       `json:"close_reason,omitempty"`
	Requests     int64        `json:"requests"`
	// FirstBytes is what the client sent first, as it came off the TCP socket (below
	// TLS), up to FirstBytesLimit: a probe that is not HTTP, plaintext sent to the TLS
	// port, the raw ClientHello, a request line and headers in their original order.
	// nil = not captured (QUIC, or a listener without Listener); empty = nothing sent.
	// No omitempty: the JSONL file must keep nil and empty apart.
	FirstBytes          []byte `json:"first_bytes"`
	FirstBytesTruncated bool   `json:"first_bytes_truncated,omitempty"` // the client sent more than FirstBytesLimit
}

// FirstBytesLimit is how much of each TCP connection's first bytes is kept.
const FirstBytesLimit = 4096

// ClientHello is what the client offered — a scanner's or a library's signature.
type ClientHello struct {
	SNI         string   `json:"sni,omitempty"`
	Versions    []string `json:"versions,omitempty"`
	Ciphers     []uint16 `json:"ciphers,omitempty"`
	ALPN        []string `json:"alpn,omitempty"`
	Extensions  []uint16 `json:"extensions,omitempty"`
	Curves      []uint16 `json:"curves,omitempty"`
	SigSchemes  []uint16 `json:"sig_schemes,omitempty"`
	Fingerprint string   `json:"fingerprint"` // hash of the offered sets (order-insensitive), to group clients
}

type connEntry struct {
	id       string
	start    time.Time
	remote   net.Addr
	local    net.Addr
	tls      bool
	quic     bool
	requests atomic.Int64

	mu       sync.Mutex
	hello    *ClientHello
	hsErr    string
	hsOK     bool
	version  string
	alpn     string
	closeMsg string
	done     bool
	capture  *captureConn // nil when the listener was not wrapped by Listener
}

type connKey struct{}

// ConnTracker records one Record (Kind "conn") per TCP or QUIC connection,
// including the ones that never get to a request: a failed TLS handshake, a
// client that sends nothing, bytes that are not HTTP. Wire it into the HTTP
// servers (ConnContext, ConnState, ErrorLog), the TLS config (ClientHello) and
// the QUIC listener (QUICTracer, QUICConnContext).
type ConnTracker struct {
	node   string
	sink   Sink
	logger *slog.Logger
	boot   int64
	seq    atomic.Uint64

	mu    sync.Mutex
	conns map[string]*connEntry // by network/remote address
}

// NewConnTracker writes connection records for node to sink; logger receives the
// HTTP servers' other error-log lines.
func NewConnTracker(node string, sink Sink, logger *slog.Logger) *ConnTracker {
	return &ConnTracker{node: node, sink: sink, logger: logger, boot: time.Now().Unix(), conns: map[string]*connEntry{}}
}

func addrKey(a net.Addr) string {
	if a == nil {
		return ""
	}
	return a.Network() + "/" + a.String()
}

func (t *ConnTracker) register(remote, local net.Addr, isTLS, isQUIC bool) *connEntry {
	e := &connEntry{
		id:     fmt.Sprintf("%s-%d-c%d", t.node, t.boot, t.seq.Add(1)),
		start:  time.Now(),
		remote: remote, local: local, tls: isTLS, quic: isQUIC,
	}
	t.mu.Lock()
	t.conns[addrKey(remote)] = e
	t.mu.Unlock()
	return e
}

func (t *ConnTracker) lookup(key string) *connEntry {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.conns[key]
}

// ConnContext is http.Server.ConnContext: it opens the connection's record and
// hands it to the requests (Middleware counts them and links them by conn_id).
func (t *ConnTracker) ConnContext(ctx context.Context, c net.Conn) context.Context {
	tc, isTLS := c.(*tls.Conn)
	e := t.register(c.RemoteAddr(), c.LocalAddr(), isTLS, false)
	if isTLS {
		e.capture, _ = tc.NetConn().(*captureConn)
	} else {
		e.capture, _ = c.(*captureConn)
	}
	if e.capture != nil {
		e.capture.entry.Store(e)
	}
	return context.WithValue(ctx, connKey{}, e)
}

// Listener wraps a TCP listener so each connection's first bytes are kept on its
// record (ConnInfo.FirstBytes). Put it directly on the socket listener, under
// tls.NewListener on the TLS port, so what is kept is what was on the wire.
func (t *ConnTracker) Listener(l net.Listener) net.Listener {
	return captureListener{l}
}

type captureListener struct{ net.Listener }

func (l captureListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &captureConn{Conn: c, buf: []byte{}}, nil
}

// captureConn copies what is read from it, up to FirstBytesLimit; past that it
// only notes that there was more.
type captureConn struct {
	net.Conn
	entry     atomic.Pointer[connEntry] // its record, once ConnContext opened one
	mu        sync.Mutex
	buf       []byte
	truncated bool
}

func (c *captureConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.mu.Lock()
		room := FirstBytesLimit - len(c.buf)
		if n > room {
			c.truncated = true
		}
		if room > 0 {
			c.buf = append(c.buf, p[:min(n, room)]...)
		}
		c.mu.Unlock()
	}
	return n, err
}

// ReadFrom and CloseWrite pass through, so net/http keeps sendfile and its
// half-close on the plain port as with the bare *net.TCPConn.
func (c *captureConn) ReadFrom(r io.Reader) (int64, error) {
	if rf, ok := c.Conn.(io.ReaderFrom); ok {
		return rf.ReadFrom(r)
	}
	return io.Copy(struct{ io.Writer }{c.Conn}, r)
}

func (c *captureConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

// drainWait bounds how long Close waits for bytes when none are pending, on a
// connection that got a request; probeDrainWait on one that did not (a probe the
// server rejected, whose rest may come a round trip later: the client's Nagle
// holds a second small write for the first ACK). Only those are held open longer.
const (
	drainWait      = 20 * time.Millisecond
	probeDrainWait = 500 * time.Millisecond
)

// Close first reads what has arrived but nobody read — net/http answers a probe
// after its first line and closes, leaving the rest in the socket buffer — so the
// capture holds what the client sent, not only what the server parsed.
func (c *captureConn) Close() error {
	c.drain()
	return c.Conn.Close()
}

func (c *captureConn) drain() {
	wait := probeDrainWait
	if e := c.entry.Load(); e != nil && e.requests.Load() > 0 {
		wait = drainWait
	}
	if c.Conn.SetReadDeadline(time.Now().Add(wait)) != nil {
		return
	}
	var p [512]byte
	for {
		// Past the limit one more read is enough: it can only set truncated.
		c.mu.Lock()
		done := c.truncated
		c.mu.Unlock()
		if done {
			return
		}
		if _, err := c.Read(p[:]); err != nil {
			return
		}
	}
}

func (c *captureConn) snapshot() ([]byte, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.buf), c.truncated
}

// ConnState is http.Server.ConnState: a closed or hijacked connection is written out.
func (t *ConnTracker) ConnState(c net.Conn, st http.ConnState) {
	if st != http.StateClosed && st != http.StateHijacked {
		return
	}
	e := t.lookup(addrKey(c.RemoteAddr()))
	if e == nil {
		return
	}
	if tc, ok := c.(*tls.Conn); ok {
		cs := tc.ConnectionState()
		e.mu.Lock()
		e.hsOK = cs.HandshakeComplete
		if cs.HandshakeComplete {
			e.version, e.alpn = tlsVersion(cs.Version), cs.NegotiatedProtocol
		}
		e.mu.Unlock()
	}
	if st == http.StateHijacked {
		e.mu.Lock()
		e.closeMsg = "hijacked"
		e.mu.Unlock()
	}
	t.finish(e)
}

// ClientHello is tls.Config.GetConfigForClient: it keeps what the client offered
// on its connection's record (TCP, or QUIC whose ClientHelloInfo carries the
// addresses) and leaves the config as it is.
func (t *ConnTracker) ClientHello(chi *tls.ClientHelloInfo) (*tls.Config, error) {
	if chi.Conn == nil {
		return nil, nil
	}
	if e := t.lookup(addrKey(chi.Conn.RemoteAddr())); e != nil {
		h := helloFrom(chi)
		e.mu.Lock()
		e.hello = h
		e.mu.Unlock()
	}
	return nil, nil
}

func helloFrom(chi *tls.ClientHelloInfo) *ClientHello {
	h := &ClientHello{SNI: chi.ServerName, ALPN: append([]string(nil), chi.SupportedProtos...)}
	for _, v := range chi.SupportedVersions {
		h.Versions = append(h.Versions, tlsVersion(v))
	}
	h.Ciphers = append([]uint16(nil), chi.CipherSuites...)
	h.Extensions = append([]uint16(nil), chi.Extensions...)
	for _, c := range chi.SupportedCurves {
		h.Curves = append(h.Curves, uint16(c))
	}
	for _, s := range chi.SignatureSchemes {
		h.SigSchemes = append(h.SigSchemes, uint16(s))
	}
	h.Fingerprint = helloFingerprint(h)
	return h
}

// helloFingerprint hashes the offered sets, each sorted (clients shuffle some of
// them), so one tool's hellos group together across connections.
func helloFingerprint(h *ClientHello) string {
	sorted := func(v []uint16) string {
		s := slices.Clone(v)
		slices.Sort(s)
		return fmt.Sprint(s)
	}
	alpn := slices.Clone(h.ALPN)
	slices.Sort(alpn)
	sum := sha256.Sum256([]byte(strings.Join([]string{
		strings.Join(h.Versions, ","), sorted(h.Ciphers), sorted(h.Extensions),
		sorted(h.Curves), sorted(h.SigSchemes), strings.Join(alpn, ","),
	}, "|")))
	return hex.EncodeToString(sum[:8])
}

// ErrorLog is http.Server.ErrorLog: a TLS handshake failure ("http: TLS handshake
// error from <addr>: <err>") goes onto that connection's record; other lines go to
// the logger.
func (t *ConnTracker) ErrorLog() *log.Logger {
	return log.New(errorLogWriter{t}, "", 0)
}

type errorLogWriter struct{ t *ConnTracker }

const handshakeErrPrefix = "http: TLS handshake error from "

func (w errorLogWriter) Write(p []byte) (int, error) {
	line := strings.TrimSpace(string(p))
	if rest, ok := strings.CutPrefix(line, handshakeErrPrefix); ok {
		if addr, msg, ok := strings.Cut(rest, ": "); ok {
			if e := w.t.lookup("tcp/" + addr); e != nil {
				e.mu.Lock()
				e.hsErr = msg
				e.mu.Unlock()
				return len(p), nil
			}
		}
	}
	w.t.logger.Warn("http server", "msg", line)
	return len(p), nil
}

// finish writes the connection's record once.
func (t *ConnTracker) finish(e *connEntry) {
	t.mu.Lock()
	if t.conns[addrKey(e.remote)] == e {
		delete(t.conns, addrKey(e.remote))
	}
	t.mu.Unlock()
	e.mu.Lock()
	if e.done {
		e.mu.Unlock()
		return
	}
	e.done = true
	var first []byte
	var truncated bool
	if e.capture != nil {
		first, truncated = e.capture.snapshot()
	}
	transport := "tcp"
	if e.quic {
		transport = "quic"
	}
	rec := Record{
		Kind:       KindConn,
		ID:         e.id,
		TS:         e.start.UTC(),
		Node:       t.node,
		Proto:      transport,
		DurationMs: float64(time.Since(e.start).Microseconds()) / 1000,
		Conn: &ConnInfo{
			Transport: transport, TLS: e.tls, Hello: e.hello, HandshakeOK: e.hsOK, HandshakeErr: e.hsErr,
			Version: e.version, ALPN: e.alpn, CloseReason: e.closeMsg, Requests: e.requests.Load(),
			FirstBytes: first, FirstBytesTruncated: truncated,
		},
		Headers: map[string][]string{},
	}
	e.mu.Unlock()
	if ap, err := netip.ParseAddrPort(e.remote.String()); err == nil {
		rec.SrcIP, rec.SrcPort = ap.Addr().Unmap().String(), int(ap.Port())
	} else {
		rec.SrcIP = e.remote.String()
	}
	if e.local != nil {
		rec.LocalAddr = e.local.String()
	}
	t.sink.Write(rec)
}

// connFrom returns the connection a request arrived on, if a tracker opened one.
func connFrom(ctx context.Context) *connEntry {
	e, _ := ctx.Value(connKey{}).(*connEntry)
	return e
}
