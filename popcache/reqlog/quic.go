package reqlog

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/qlog"
	"github.com/quic-go/quic-go/qlogwriter"
)

// QUICTracer is quic.Config.Tracer: it opens a connection record when a QUIC
// connection starts (before any handshake) and writes it when the connection is
// gone, with why it closed. With the ClientHello hook on the same TLS config and
// QUICConnContext on the HTTP/3 server, a QUIC connection is recorded like a TCP one.
func (t *ConnTracker) QUICTracer(ctx context.Context, isClient bool, connID quic.ConnectionID) qlogwriter.Trace {
	if isClient {
		return nil
	}
	return &quicTrace{t: t, odcid: slices.Clone(connID.Bytes())}
}

// QUICConnContext is http3.Server.ConnContext: the connection finished its
// handshake (only those reach HTTP/3), and its requests count against its record.
func (t *ConnTracker) QUICConnContext(ctx context.Context, c *quic.Conn) context.Context {
	e := t.lookup(addrKey(c.RemoteAddr()))
	if e == nil {
		return ctx
	}
	cs := c.ConnectionState()
	e.mu.Lock()
	e.hsOK = true
	e.version, e.alpn = tlsVersion(cs.TLS.Version), cs.TLS.NegotiatedProtocol
	e.mu.Unlock()
	return context.WithValue(ctx, connKey{}, e)
}

type quicTrace struct {
	t     *ConnTracker
	odcid []byte // the client's first destination connection ID

	mu        sync.Mutex
	e         *connEntry
	producers int
}

func (q *quicTrace) SupportsSchemas(schema string) bool { return true }

func (q *quicTrace) AddProducer() qlogwriter.Recorder {
	q.mu.Lock()
	q.producers++
	q.mu.Unlock()
	return &quicRecorder{q: q}
}

type quicRecorder struct {
	q    *quicTrace
	once sync.Once
}

func udpAddr(ep qlog.PathEndpointInfo) net.Addr {
	ap := ep.IPv4
	if !ap.IsValid() {
		ap = ep.IPv6
	}
	if !ap.IsValid() {
		return nil
	}
	return net.UDPAddrFromAddrPort(netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()))
}

func (r *quicRecorder) RecordEvent(ev qlogwriter.Event) {
	q := r.q
	switch ev := ev.(type) {
	case qlog.StartedConnection:
		remote := udpAddr(ev.Remote)
		if remote == nil {
			return
		}
		e := q.t.register(remote, udpAddr(ev.Local), true, true)
		q.t.attachQUIC(e, q.odcid)
		q.mu.Lock()
		q.e = e
		q.mu.Unlock()
	case *qlog.StartedConnection:
		r.RecordEvent(*ev)
	case qlog.ALPNInformation:
		if e := q.entry(); e != nil {
			e.mu.Lock()
			e.alpn = ev.ChosenALPN
			e.mu.Unlock()
		}
	case qlog.ConnectionClosed:
		if e := q.entry(); e != nil {
			e.mu.Lock()
			e.closeMsg = closeReason(ev)
			if !e.hsOK && e.hsErr == "" {
				e.hsErr = e.closeMsg
			}
			e.mu.Unlock()
		}
	case *qlog.ConnectionClosed:
		r.RecordEvent(*ev)
	}
}

func (q *quicTrace) entry() *connEntry {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.e
}

// Close writes the record once every producer of the trace is done.
func (r *quicRecorder) Close() error {
	r.once.Do(func() {
		q := r.q
		q.mu.Lock()
		q.producers--
		last := q.producers <= 0
		e := q.e
		q.mu.Unlock()
		if last && e != nil {
			q.t.finish(e)
		}
	})
	return nil
}

func closeReason(ev qlog.ConnectionClosed) string {
	s := fmt.Sprintf("%v by %v", ev.Trigger, ev.Initiator)
	if ev.ConnectionError != nil {
		s += fmt.Sprintf(", transport error %v", *ev.ConnectionError)
	}
	if ev.ApplicationError != nil {
		s += fmt.Sprintf(", application error %v", *ev.ApplicationError)
	}
	if ev.Reason != "" {
		s += ": " + ev.Reason
	}
	return s
}

// TeeTrace sends a QUIC connection's qlog events to both traces (the request log's
// and, when qlog files are on, quic-go's own); nil sides are skipped.
func TeeTrace(a, b qlogwriter.Trace) qlogwriter.Trace {
	switch {
	case a == nil:
		return b
	case b == nil:
		return a
	}
	return teeTrace{a, b}
}

type teeTrace struct{ a, b qlogwriter.Trace }

func (t teeTrace) SupportsSchemas(s string) bool {
	return t.a.SupportsSchemas(s) || t.b.SupportsSchemas(s)
}

func (t teeTrace) AddProducer() qlogwriter.Recorder {
	return teeRecorder{t.a.AddProducer(), t.b.AddProducer()}
}

type teeRecorder struct{ a, b qlogwriter.Recorder }

func (r teeRecorder) RecordEvent(ev qlogwriter.Event) {
	r.a.RecordEvent(ev)
	r.b.RecordEvent(ev)
}

func (r teeRecorder) Close() error {
	ea, eb := r.a.Close(), r.b.Close()
	if ea != nil {
		return ea
	}
	return eb
}
