package peer

import (
	"container/list"
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"sync"
	"time"

	"github.com/on-keyday/objtrsf/objproto"
)

// Admission control of connections that have not authenticated yet.
//
// Anyone who can send a packet can open an objproto connection, and each one costs a
// goroutine and the connection's state until the Authenticator gives up on it. So the
// number that may be waiting at once is limited, in total and per source, and a connection
// over a limit never reaches the Authenticator.
//
// Refusing alone would let whoever fills the limit keep everyone else out for as long as
// the Authenticator waits, so at a limit the connection that has been silent longest makes
// room, once it has been silent for silentGrace. A client speaks first, right after the key
// exchange; one that has spoken is never evicted, because its request may already have taken
// effect (a bootstrap token is spent by it).
//
// What this does not stop: a flood that fills a limit within silentGrace, which takes about
// limit/3 connections a second, still keeps others out. As objproto does not validate a
// client's address, a flood over UDP can also do that to one source by using its address.
// And the key exchange is done in objproto before a connection gets here, so its CPU cost is
// not limited. All of these need address validation in objproto, before the key exchange.

const (
	// DefaultMaxUnauthenticated is AdmissionLimits.Total's default.
	DefaultMaxUnauthenticated = 1024
	// DefaultMaxUnauthenticatedPerSource is AdmissionLimits.PerSource's default.
	DefaultMaxUnauthenticatedPerSource = 128

	// silentGrace is how long a connection may be silent before it can be evicted. The wait
	// starts when the server answers the key exchange; a client that lost that answer twice
	// asks again 0.33s and 1s in (objproto doubles its retransmission delay).
	silentGrace = 3 * time.Second

	// admissionLogInterval is the least time between two log lines about limits.
	admissionLogInterval = 10 * time.Second
)

// AdmissionLimits is how many connections may be waiting for authentication at once. Zero
// means the default.
type AdmissionLimits struct {
	Total int
	// PerSource counts an IPv4 address, or an IPv6 /64 (one host can hold all of it).
	PerSource int
}

// AdmissionStats is a snapshot of the admission control. The rest are counts since the
// server was made, by the limit that was reached.
type AdmissionStats struct {
	Waiting          int // connections waiting for authentication now
	RefusedTotal     uint64
	RefusedPerSource uint64
	EvictedTotal     uint64
	EvictedPerSource uint64
}

var errEvicted = errors.New("connection evicted: silent while the limit of unauthenticated connections was reached")

type admission struct {
	limits AdmissionLimits
	logger *slog.Logger
	now    func() time.Time

	mu        sync.Mutex
	perSource map[netip.Prefix]int // only sources with a waiting connection, so at most limits.Total
	silent    *list.List           // of *waiting that sent nothing yet, oldest first
	stats     AdmissionStats
	lastLog   time.Time
	logged    AdmissionStats // stats at lastLog

	closing      []objproto.Connection
	closerActive bool
}

// waiting is an admitted connection until release.
type waiting struct {
	a      *admission
	conn   objproto.Connection
	source netip.Prefix
	since  time.Time
	elem   *list.Element // in a.silent; nil once it has spoken or left
	gone   bool          // released or evicted: no longer counted
}

func newAdmission(limits AdmissionLimits, logger *slog.Logger) *admission {
	if limits.Total <= 0 {
		limits.Total = DefaultMaxUnauthenticated
	}
	if limits.PerSource <= 0 {
		limits.PerSource = DefaultMaxUnauthenticatedPerSource
	}
	return &admission{
		limits:    limits,
		logger:    logger,
		now:       time.Now,
		perSource: map[netip.Prefix]int{},
		silent:    list.New(),
	}
}

func sourceOf(addr netip.Addr) netip.Prefix {
	addr = addr.Unmap().WithZone("")
	bits := 32
	if addr.Is6() {
		bits = 64
	}
	p, _ := addr.Prefix(bits) // fails only for the zero Addr, which then is a source of its own
	return p
}

// admit counts conn as waiting for authentication, or closes it and returns nil. It does
// not block: see closeLater.
func (a *admission) admit(conn objproto.Connection) *waiting {
	source := sourceOf(conn.ConnectionID().Addr.Addr())
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	if a.perSource[source] >= a.limits.PerSource {
		if !a.evictLocked(now, &source) {
			a.stats.RefusedPerSource++
			a.logLocked(now, source)
			a.closeLater(conn)
			return nil
		}
		a.stats.EvictedPerSource++
		a.logLocked(now, source)
	}
	if a.stats.Waiting >= a.limits.Total {
		if !a.evictLocked(now, nil) {
			a.stats.RefusedTotal++
			a.logLocked(now, source)
			a.closeLater(conn)
			return nil
		}
		a.stats.EvictedTotal++
		a.logLocked(now, source)
	}
	w := &waiting{a: a, conn: conn, source: source, since: now}
	w.elem = a.silent.PushBack(w)
	a.perSource[source]++
	a.stats.Waiting++
	return w
}

// evictLocked closes the connection silent for longest (of source, if given), if that is at
// least silentGrace.
func (a *admission) evictLocked(now time.Time, source *netip.Prefix) bool {
	for e := a.silent.Front(); e != nil; e = e.Next() {
		w := e.Value.(*waiting)
		if now.Sub(w.since) < silentGrace {
			return false
		}
		if source != nil && w.source != *source {
			continue
		}
		a.removeLocked(w)
		a.closeLater(w.conn)
		return true
	}
	return false
}

func (a *admission) removeLocked(w *waiting) {
	w.gone = true
	a.spokenLocked(w)
	a.stats.Waiting--
	if a.perSource[w.source]--; a.perSource[w.source] == 0 {
		delete(a.perSource, w.source)
	}
}

func (a *admission) spokenLocked(w *waiting) {
	if w.elem != nil {
		a.silent.Remove(w.elem)
		w.elem = nil
	}
}

// closeLater closes conn on another goroutine, one for all of them. The accept loop must not
// close a connection itself: objproto hands over a new connection while holding the lock
// that Close takes, so with the channel between them full each would wait for the other. The
// queue has no limit of its own; what is in it is still held by the endpoint anyway.
func (a *admission) closeLater(conn objproto.Connection) {
	a.closing = append(a.closing, conn)
	if a.closerActive {
		return
	}
	a.closerActive = true
	go func() {
		for {
			a.mu.Lock()
			conns := a.closing
			a.closing = nil
			if len(conns) == 0 {
				a.closerActive = false
				a.mu.Unlock()
				return
			}
			a.mu.Unlock()
			for _, c := range conns {
				c.Close()
			}
		}
	}()
}

func (a *admission) logLocked(now time.Time, source netip.Prefix) {
	if !a.lastLog.IsZero() && now.Sub(a.lastLog) < admissionLogInterval {
		return
	}
	s, l := a.stats, a.logged
	a.logger.Warn("limit of unauthenticated connections reached",
		"latest_source", source.String(), "waiting", s.Waiting,
		"max", a.limits.Total, "max_per_source", a.limits.PerSource,
		"refused_total", s.RefusedTotal-l.RefusedTotal, "refused_per_source", s.RefusedPerSource-l.RefusedPerSource,
		"evicted_total", s.EvictedTotal-l.EvictedTotal, "evicted_per_source", s.EvictedPerSource-l.EvictedPerSource)
	a.lastLog, a.logged = now, s
}

func (a *admission) snapshot() AdmissionStats {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.stats
}

// release gives the slot back. Calling it again, or after an eviction, does nothing.
func (w *waiting) release() {
	w.a.mu.Lock()
	defer w.a.mu.Unlock()
	if !w.gone {
		w.a.removeLocked(w)
	}
}

// isEvicted holds only before release.
func (w *waiting) isEvicted() bool {
	w.a.mu.Lock()
	defer w.a.mu.Unlock()
	return w.gone
}

// spoke notes that the client sent something, unless the connection was evicted first.
func (w *waiting) spoke() error {
	w.a.mu.Lock()
	defer w.a.mu.Unlock()
	if w.gone {
		return errEvicted
	}
	w.a.spokenLocked(w)
	return nil
}

// waitingConn is what the Authenticator gets: the connection, which reports to the
// admission control when a message is received.
type waitingConn struct {
	objproto.Connection
	w *waiting
}

func (c waitingConn) received(m *objproto.Message, err error) (*objproto.Message, error) {
	if err != nil {
		if c.w.isEvicted() {
			err = errEvicted // it is why the connection was closed
		}
		return nil, err
	}
	if err := c.w.spoke(); err != nil {
		return nil, err
	}
	return m, nil
}

func (c waitingConn) ReceiveMessage() (*objproto.Message, error) {
	return c.received(c.Connection.ReceiveMessage())
}

func (c waitingConn) ReceiveMessageTimeout(ctx context.Context, timeout time.Duration) (*objproto.Message, error) {
	return c.received(c.Connection.ReceiveMessageTimeout(ctx, timeout))
}

func (c waitingConn) ReceiveMessageContext(ctx context.Context) (*objproto.Message, error) {
	return c.received(c.Connection.ReceiveMessageContext(ctx))
}
