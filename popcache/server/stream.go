package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/on-keyday/kscale/popcache/edge"
	"github.com/on-keyday/kscale/popcache/reqlog"
)

// streamLimits bounds the answers modules send piece by piece (routing stream).
// Each open one holds a wasm instance, so its memory, for as long as it lasts.
// They are fixed, like the fetch limits; the compute budget applies per piece.
type streamLimits struct {
	maxDuration time.Duration // of one stream, from its head
	maxBytes    int64         // of one stream's body
	maxOpen     int           // at once on this node, over all modules
	maxClient   int           // of those, by one client (clientKey)
	requestTime time.Duration // for the rest of the request body to arrive (drainRequest)
}

var defaultStreamLimits = streamLimits{
	maxDuration: 10 * time.Minute,
	maxBytes:    16 << 20,
	maxOpen:     128,
	maxClient:   16,
	requestTime: 5 * time.Second,
}

const (
	// minStreamGap is the least time between two on_stream calls, so a module
	// that asks for the next one at once does not spin.
	minStreamGap = 10 * time.Millisecond
	// streamWriteGrace is how long after maxDuration a write that is stuck on a
	// client that does not read is given up. (Over TLS on HTTP/1.1, crypto/tls then
	// waits up to 5s more to send its close_notify.)
	streamWriteGrace = time.Second
	// maxStreamRequestBody is how much of the request body, beyond what the module
	// read, is read before a stream starts.
	maxStreamRequestBody = 1 << 20
)

var (
	errStreamTooLong  = errors.New("open for the maximum time")
	errStreamTooBig   = errors.New("maximum body size reached")
	errServerStopping = errors.New("server is stopping")
	errStreamRequest  = errors.New("request body too long or too slow")
	errStreamClient   = errors.New("client does not take the answer")
	errStreamModule   = errors.New("module failed")
)

// cutReason is what the request log says about a stream that was cut (handler
// "wasm-stream-cut:<reason>"): a few fixed words, so that records can be counted
// by them.
func cutReason(err error) string {
	switch {
	case errors.Is(err, errStreamTooLong):
		return "time"
	case errors.Is(err, errStreamTooBig):
		return "bytes"
	case errors.Is(err, errServerStopping):
		return "server-stop"
	case errors.Is(err, errStreamRequest):
		return "request-body"
	case errors.Is(err, edge.ErrStreamAborted):
		return "abort"
	case errors.Is(err, errStreamModule):
		// on_stream trapped, spent its compute budget or is missing. The error of
		// a spent budget is a context.Canceled too, like that of a client leaving.
		return "module"
	}
	return "client" // it left, or a write to it failed
}

// clientBody is the request body as the client sends it. The module may put
// another one in r.Body; ended tells whether the client's was read to its end.
type clientBody struct {
	io.ReadCloser
	ended bool
}

func (b *clientBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err == io.EOF {
		b.ended = true
	}
	return n, err
}

// drainRequest reads what is left of the client's request body. Over HTTP/1.1
// net/http reads it when the head goes out, with no limit in time, and notices a
// client that leaves only after its end.
func drainRequest(rc *http.ResponseController, body *clientBody, limit time.Duration) error {
	if body == nil || body.ended {
		return nil
	}
	_ = rc.SetReadDeadline(time.Now().Add(limit))
	n, err := io.Copy(io.Discard, io.LimitReader(body, maxStreamRequestBody+1))
	if n > maxStreamRequestBody || errors.Is(err, os.ErrDeadlineExceeded) {
		return errStreamRequest
	}
	if err != nil {
		return fmt.Errorf("%w: %w", errStreamClient, err)
	}
	// Off again before anything is sent: net/http keeps a read open during the
	// answer, and takes any error of it for the client leaving. After a failure it
	// stays: net/http reads the body once more before it closes the connection.
	// (The end of the body can lie behind already, unseen here: the request log
	// reads a short one before the module starts.)
	_ = rc.SetReadDeadline(time.Time{})
	return nil
}

// dropLength removes the header fields that say how long the body is or how it
// is framed, however they are written: nobody knows the length of a stream, and
// the framing is the server's.
func dropLength(h http.Header) {
	for k := range h {
		if strings.EqualFold(k, "Content-Length") || strings.EqualFold(k, "Transfer-Encoding") {
			delete(h, k)
		}
	}
}

// openStreams counts the open streams, all and by client.
type openStreams struct {
	mu       sync.Mutex
	total    int
	byClient map[netip.Prefix]int
}

// clientKey is who a stream counts against: an IPv4 address, or an IPv6 /64,
// which one host has to itself.
func clientKey(remoteAddr string) netip.Prefix {
	ap, err := netip.ParseAddrPort(remoteAddr)
	if err != nil {
		return netip.Prefix{}
	}
	a, bits := ap.Addr().Unmap(), 64
	if a.Is4() {
		bits = 32
	}
	p, _ := a.Prefix(bits)
	return p
}

// acquire takes a place for one more stream, or names the limit that is reached.
func (o *openStreams) acquire(c netip.Prefix, lim streamLimits) (full string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.byClient[c] >= lim.maxClient {
		return "client"
	}
	if o.total >= lim.maxOpen {
		return "node"
	}
	if o.byClient == nil {
		o.byClient = make(map[netip.Prefix]int)
	}
	o.total++
	o.byClient[c]++
	return ""
}

func (o *openStreams) release(c netip.Prefix) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.total--
	if o.byClient[c]--; o.byClient[c] == 0 {
		delete(o.byClient, c)
	}
}

// streamable: an answer to method with this status can have a body.
func streamable(method string, status int) bool {
	return method != http.MethodHead && status >= 200 && status != http.StatusNoContent && status != http.StatusNotModified
}

// serveStream sends resp (what the module's response phase shaped) and then the
// pieces the module's on_stream hook makes, each flushed to the client. A stream
// the module does not end itself is broken off (the connection or HTTP stream is
// reset), so the client can tell it from a complete one; HTTP/1.0, where the end
// of the connection ends every answer, has no such difference.
//
// Over the limits a stream is refused: with a 503, or for a module that answers
// every request by dropping the connection, as whenever it gives no answer. The
// request log's handler tells both cases, and why, from an answer in full.
func (s *Server) serveStream(w http.ResponseWriter, r *http.Request, body *clientBody, reqID uint64, resp *http.Response, answers bool) {
	lim := s.streamLimits
	if lim == (streamLimits{}) {
		lim = defaultStreamLimits
	}
	client := clientKey(r.RemoteAddr)
	if full := s.openStreams.acquire(client, lim); full != "" {
		s.logger.Warn("Too many open streams, refusing one", "path", r.URL.Path, "remote_address", r.RemoteAddr, "limit", full)
		reqlog.SetHandler(r.Context(), "wasm-stream-refused:"+full)
		if answers {
			panic(http.ErrAbortHandler)
		}
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	defer s.openStreams.release(client)

	start := time.Now()
	ctx, cancel := context.WithCancelCause(r.Context())
	defer cancel(nil)
	ctx, stopTimer := context.WithDeadlineCause(ctx, start.Add(lim.maxDuration), errStreamTooLong)
	defer stopTimer()
	if run := s.runCtx.Load(); run != nil {
		// http.Server.Shutdown waits for open requests, it does not end them.
		defer context.AfterFunc(*run, func() { cancel(errServerStopping) })()
	}
	rc := http.NewResponseController(w)
	// ctx cannot interrupt a blocked write; the deadline does.
	if err := rc.SetWriteDeadline(start.Add(lim.maxDuration + streamWriteGrace)); err != nil {
		s.logger.Warn("No write deadline for a stream", "error", err)
	}

	var sent int64
	err := drainRequest(rc, body, lim.requestTime)
	if err == nil {
		sent, err = s.sendStream(ctx, w, rc, reqID, resp, lim.maxBytes)
	}
	if r := cutReason(err); err != nil && ctx.Err() != nil && (r == "client" || r == "module") {
		err = context.Cause(ctx) // why, not the write or wasm call it broke
	}
	s.logger.Info("Stream ended", "path", r.URL.Path, "req_id", reqID, "bytes", sent, "duration", time.Since(start), "cut", err)
	if err != nil {
		reqlog.SetHandler(r.Context(), "wasm-stream-cut:"+cutReason(err))
		panic(http.ErrAbortHandler)
	}
	// The connection may serve more requests; net/http keeps the deadline on it.
	_ = rc.SetWriteDeadline(time.Time{})
}

// sendStream writes the head, the first body and every piece; nil means the
// module ended the stream.
func (s *Server) sendStream(ctx context.Context, w http.ResponseWriter, rc *http.ResponseController, reqID uint64, resp *http.Response, maxBytes int64) (sent int64, err error) {
	send := func(b []byte) error {
		if sent+int64(len(b)) > maxBytes {
			return errStreamTooBig
		}
		n, err := w.Write(b)
		sent += int64(n)
		if err == nil {
			err = rc.Flush()
		}
		if err != nil {
			return fmt.Errorf("%w: %w", errStreamClient, err)
		}
		return nil
	}

	var first []byte
	if resp.Body != nil {
		if first, err = io.ReadAll(resp.Body); err != nil {
			return 0, err
		}
	}
	if int64(len(first)) > maxBytes {
		return 0, errStreamTooBig // before the head: nothing is sent
	}
	for k, v := range resp.Header {
		w.Header()[k] = v
	}
	w.WriteHeader(resp.StatusCode)
	// Also when it is empty: the client sees the head before the first piece.
	if err := send(first); err != nil {
		return sent, err
	}

	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return sent, ctx.Err()
		case <-timer.C:
			if err := ctx.Err(); err != nil { // both were ready
				return sent, err
			}
		}
		step, err := s.ec.ProcessStream(ctx, reqID)
		if err != nil {
			return sent, fmt.Errorf("%w: %w", errStreamModule, err)
		}
		if len(step.Chunk) > 0 {
			if err := send(step.Chunk); err != nil {
				return sent, err
			}
		}
		if step.End {
			return sent, nil
		}
		timer.Reset(max(step.Next, minStreamGap))
	}
}
