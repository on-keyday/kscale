package server

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sync"
	"time"
)

// bodyLimits bounds how long a client may keep the server waiting for a request
// body. Only the time spent waiting for the client counts, not what the handler
// does between two reads (a slow origin that takes an upload slowly).
type bodyLimits struct {
	// grace is the longest the server waits in one go. Waiting uses it up and
	// received bytes earn it back at minRate, up to grace again: a client slower
	// than minRate is cut in the end, a faster one never, however long the body.
	grace   time.Duration
	minRate int64 // bytes per second
	// pull bounds the whole wait of one get_request_body call, during which the
	// client holds a wasm instance.
	pull time.Duration
}

// grace and minRate are the defaults of Apache's mod_reqtimeout.
var defaultBodyLimits = bodyLimits{grace: 20 * time.Second, minRate: 500, pull: 30 * time.Second}

// bodyGuard is a request body whose client is held to bodyLimits. It sets the read
// deadline for each read and takes it off again: over HTTP/2 a deadline that
// passes ends the body for good, also when nobody is reading.
type bodyGuard struct {
	io.ReadCloser
	rc        *http.ResponseController
	limits    bodyLimits
	onTimeout func()

	// reading is held for a whole Read. The proxy may still be sending the body to
	// the origin when a module asks for it in on_response, and not every protocol's
	// body takes two readers.
	reading sync.Mutex

	mu       sync.Mutex
	credit   time.Duration // of grace, what is left
	until    time.Time     // no read waits longer than this; zero = no such limit
	deadline time.Time     // of the read that is under way, ours or net/http's; zero = none is
	// done: the body ended or failed, or the handler returned. The connection's
	// read deadline is net/http's again, maybe for the next request.
	done    bool
	expired bool
}

func (g *bodyGuard) Read(p []byte) (int, error) {
	g.reading.Lock()
	defer g.reading.Unlock()
	start := time.Now()
	if err := g.arm(start); err != nil {
		return 0, err
	}
	n, err := g.ReadCloser.Read(p)
	return n, g.account(time.Since(start), n, err)
}

// Close: over HTTP/1 net/http reads the rest of the body here too.
func (g *bodyGuard) Close() error {
	g.boundDiscard(false)
	err := g.ReadCloser.Close()
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.done && !g.expired {
		g.done, g.deadline = true, time.Time{}
		_ = g.rc.SetReadDeadline(time.Time{})
	}
	return err
}

func (g *bodyGuard) arm(now time.Time) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.expired {
		return os.ErrDeadlineExceeded
	}
	if g.done {
		return nil // the read returns at once
	}
	deadline := now.Add(g.credit)
	if !g.until.IsZero() && g.until.Before(deadline) {
		deadline = g.until
	}
	if !deadline.After(now) {
		_ = g.rc.SetReadDeadline(now) // net/http does not wait for the rest either
		g.expire()
		return os.ErrDeadlineExceeded
	}
	g.deadline = deadline
	_ = g.rc.SetReadDeadline(deadline)
	return nil
}

// account settles a read that took waited and returns the error to report for it.
func (g *bodyGuard) account(waited time.Duration, n int, err error) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	deadline := g.deadline
	g.deadline = time.Time{}
	if g.done || g.expired {
		return err
	}
	if errors.Is(err, os.ErrDeadlineExceeded) {
		g.expire() // the deadline stays, for the same reason
		return err
	}
	if err != nil && err != io.EOF && !time.Now().Before(deadline) {
		// net/http hides the cause when the end of a chunked body is missing.
		g.expire()
		return fmt.Errorf("%w: %w", os.ErrDeadlineExceeded, err)
	}
	g.credit = min(g.limits.grace, g.credit-waited+time.Duration(float64(n)/float64(g.limits.minRate)*float64(time.Second)))
	g.done = err != nil
	_ = g.rc.SetReadDeadline(time.Time{})
	return err
}

// expire is called with mu held.
func (g *bodyGuard) expire() {
	g.expired = true
	g.onTimeout()
}

// limitReads makes all reads until lift end within d.
func (g *bodyGuard) limitReads(d time.Duration) (lift func()) {
	if g == nil {
		return func() {}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	before := g.until
	g.until = time.Now().Add(d)
	return func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		g.until = before
	}
}

// timedOut: the client did not send the body in time.
func (g *bodyGuard) timedOut() bool {
	if g == nil {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.expired
}

// hookContext is the context for the hooks of the module that handles r. It ends with
// r's, but not once the body is late: over HTTP/1 net/http cancels the
// request on any failed read, which would kill the instance before on_finish.
func hookContext(r *http.Request) (context.Context, context.CancelFunc) {
	g := guardFrom(r)
	if g == nil {
		return r.Context(), func() {}
	}
	ctx, cancel := context.WithCancel(context.WithoutCancel(r.Context()))
	stop := context.AfterFunc(r.Context(), func() {
		if !g.late() {
			cancel()
		}
	})
	return ctx, func() { stop(); cancel() }
}

// late: timedOut, or about to be: net/http cancels before the failed read returns.
func (g *bodyGuard) late() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.expired || !g.deadline.IsZero() && !time.Now().Before(g.deadline)
}

// boundDiscard gives net/http's own reading of the rest of an HTTP/1 body (before
// it sends the head of the answer, or before the next request) a time limit.
func (g *bodyGuard) boundDiscard(last bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.done && !g.expired {
		g.deadline = time.Now().Add(g.limits.grace)
		_ = g.rc.SetReadDeadline(g.deadline)
	}
	g.done = g.done || last
}

// discardBounder is the ResponseWriter of an HTTP/1 request with a body. net/http
// reads what is left of the body when the head goes out: in a Write or Flush, or
// after the handler. The first one sets the limit, though net/http may still hold the
// head back then. Only the first: once the rest is read, net/http keeps a read open
// for the whole answer, and a deadline would make it look as if the client had left.
type discardBounder struct {
	http.ResponseWriter
	g    *bodyGuard
	once sync.Once
}

func (w *discardBounder) bound() { w.once.Do(func() { w.g.boundDiscard(false) }) }

func (w *discardBounder) Write(b []byte) (int, error) {
	w.bound()
	return w.ResponseWriter.Write(b)
}

func (w *discardBounder) Flush() { _ = w.FlushError() }

func (w *discardBounder) FlushError() error {
	w.bound()
	return http.NewResponseController(w.ResponseWriter).Flush()
}

func (w *discardBounder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hj, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, fmt.Errorf("popcache: the underlying ResponseWriter cannot hijack")
	}
	w.g.mu.Lock()
	w.g.done = true // to stop a read that is under way, Hijack makes it time out
	w.g.mu.Unlock()
	return hj.Hijack()
}

func (w *discardBounder) Unwrap() http.ResponseWriter { return w.ResponseWriter }

type bodyGuardKey struct{}

// guardFrom returns the guard of r's body; nil if it has none. A nil guard limits
// nothing.
func guardFrom(r *http.Request) *bodyGuard {
	g, _ := r.Context().Value(bodyGuardKey{}).(*bodyGuard)
	return g
}

// guardBodies puts a bodyGuard on every request body. It goes around everything
// that reads one, the request log included.
func (s *Server) guardBodies(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Body == nil || r.Body == http.NoBody {
			next.ServeHTTP(w, r)
			return
		}
		lim := s.bodyLimits
		if lim == (bodyLimits{}) {
			lim = defaultBodyLimits
		}
		g := &bodyGuard{
			ReadCloser: r.Body, rc: http.NewResponseController(w), limits: lim, credit: lim.grace,
			onTimeout: func() {
				s.connStat.IncrementRequestBodyTimeoutsTotal()
				s.logger.Info("Request body too slow", "path", r.URL.Path, "remote_address", r.RemoteAddr)
			},
		}
		defer g.boundDiscard(true)
		if r.ProtoMajor == 1 {
			w = &discardBounder{ResponseWriter: w, g: g}
		}
		r = r.WithContext(context.WithValue(r.Context(), bodyGuardKey{}, g))
		r.Body = g
		next.ServeHTTP(w, r)
	})
}
