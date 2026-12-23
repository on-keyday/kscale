// Package reqlog records every HTTP request popcache receives — who sent it, what
// it carried, and how it was answered — one Record per request
// (notes/ai/2026_12_03_request_log.md). The records are the edge agent's raw
// material: what attacks arrive, and later how an attacker reacts to an answer.
// Everything in a Record except the node and timings is attacker-controlled: it is
// data to be stored and read, never acted on.
package reqlog

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
)

// DefaultMaxBody is how much of a request body a Record keeps.
const DefaultMaxBody = 64 << 10

// Record is one request and its answer.
type Record struct {
	Kind          string              `json:"kind,omitempty"` // "" = a request, KindConn = a connection
	ID            string              `json:"id"`
	ConnID        string              `json:"conn_id,omitempty"` // a request's connection record
	TS            time.Time           `json:"ts"`
	Node          string              `json:"node"`
	SrcIP         string              `json:"src_ip"`
	SrcPort       int                 `json:"src_port"`
	Geo           *Geo                `json:"geo,omitempty"`
	Proto         string              `json:"proto"`
	TLS           *TLSInfo            `json:"tls,omitempty"`
	LocalAddr     string              `json:"local_addr,omitempty"`
	Method        string              `json:"method"`
	Host          string              `json:"host"`
	Path          string              `json:"path"`
	Query         string              `json:"query,omitempty"`
	Headers       map[string][]string `json:"headers"`
	Body          []byte              `json:"body,omitempty"`           // first MaxBody bytes (base64 in JSON)
	BodyTruncated bool                `json:"body_truncated,omitempty"` // Body is only a part: over MaxBody, or the rest did not come
	Status        int                 `json:"status"`                   // 0 = no answer was sent
	Handler       string              `json:"handler,omitempty"`        // who answered, or why nobody did in full: origin, cache, wasm-deny, wasm-abort, wasm-stream-cut:<why>, ...
	RespBytes     int64               `json:"resp_bytes"`
	DurationMs    float64             `json:"duration_ms"`
	Conn          *ConnInfo           `json:"conn,omitempty"`      // KindConn only
	Packets       *PacketCount        `json:"packets,omitempty"`   // KindPackets only
	QUICLong      *QUICLongCount      `json:"quic_long,omitempty"` // KindQUICLong only
}

// Geo is the source address's geo-location.
type Geo struct {
	ASN     uint32 `json:"asn,omitempty"`
	Org     string `json:"org,omitempty"`
	Country string `json:"country,omitempty"`
	City    string `json:"city,omitempty"`
}

// TLSInfo is what the TLS handshake told us. Header order is not kept: Go's
// net/http hands over a map.
type TLSInfo struct {
	SNI     string `json:"sni,omitempty"`
	ALPN    string `json:"alpn,omitempty"`
	Version string `json:"version,omitempty"`
}

// Sink receives finished records. Write must not block the request for long.
type Sink interface {
	Write(Record)
}

// Options configures Middleware.
type Options struct {
	Node    string
	Sink    Sink
	MaxBody int                  // 0 = DefaultMaxBody
	Geo     func(ip string) *Geo // optional
}

type handlerKey struct{}

// SetHandler names who answered the request (origin, cache, wasm-deny, abort, ...);
// the last call wins. A no-op outside Middleware.
func SetHandler(ctx context.Context, name string) {
	if p, ok := ctx.Value(handlerKey{}).(*atomic.Pointer[string]); ok {
		p.Store(&name)
	}
}

var seq atomic.Uint64

// Middleware records every request that passes through it. The body's first
// MaxBody bytes are read up front (and handed on with the rest), so a request
// answered without reading its body still has it on record.
func Middleware(next http.Handler, o Options) http.Handler {
	maxBody := o.MaxBody
	if maxBody <= 0 {
		maxBody = DefaultMaxBody
	}
	boot := time.Now().Unix()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := Record{
			ID:      fmt.Sprintf("%s-%d-%d", o.Node, boot, seq.Add(1)),
			TS:      start.UTC(),
			Node:    o.Node,
			Proto:   r.Proto,
			Method:  r.Method,
			Host:    r.Host,
			Path:    r.URL.Path,
			Query:   r.URL.RawQuery,
			Headers: cloneHeader(r.Header),
		}
		if ap, err := netip.ParseAddrPort(r.RemoteAddr); err == nil {
			rec.SrcIP, rec.SrcPort = ap.Addr().Unmap().String(), int(ap.Port())
		} else {
			rec.SrcIP = r.RemoteAddr
		}
		if o.Geo != nil {
			rec.Geo = o.Geo(rec.SrcIP)
		}
		if a, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok {
			rec.LocalAddr = a.String()
		}
		if r.TLS != nil {
			rec.TLS = &TLSInfo{SNI: r.TLS.ServerName, ALPN: r.TLS.NegotiatedProtocol, Version: tlsVersion(r.TLS.Version)}
		}
		if r.Body != nil && r.Body != http.NoBody {
			head, err := io.ReadAll(io.LimitReader(r.Body, int64(maxBody)+1))
			if len(head) > maxBody {
				rec.Body, rec.BodyTruncated = head[:maxBody], true
			} else {
				// A read that failed (too slow, the client left) leaves a part.
				rec.Body, rec.BodyTruncated = head, err != nil
			}
			r.Body = struct {
				io.Reader
				io.Closer
			}{io.MultiReader(bytes.NewReader(head), r.Body), r.Body}
		}

		if e := connFrom(r.Context()); e != nil {
			e.requests.Add(1)
			rec.ConnID = e.id
		}
		var handler atomic.Pointer[string]
		r = r.WithContext(context.WithValue(r.Context(), handlerKey{}, &handler))
		rw := &recordingWriter{ResponseWriter: w}
		returned := false // stays false when the handler panics (http.ErrAbortHandler)
		defer func() {
			rec.Status = rw.status
			if rec.Status == 0 && !rw.hijacked && returned {
				rec.Status = http.StatusOK
			}
			rec.RespBytes = rw.bytes
			rec.DurationMs = float64(time.Since(start).Microseconds()) / 1000
			if h := handler.Load(); h != nil {
				rec.Handler = *h
			}
			o.Sink.Write(rec)
		}()
		next.ServeHTTP(rw, r)
		returned = true
	})
}

func cloneHeader(h http.Header) map[string][]string {
	out := make(map[string][]string, len(h))
	for k, v := range h {
		out[k] = append([]string(nil), v...)
	}
	return out
}

func tlsVersion(v uint16) string {
	switch v {
	case 0x0301:
		return "TLS1.0"
	case 0x0302:
		return "TLS1.1"
	case 0x0303:
		return "TLS1.2"
	case 0x0304:
		return "TLS1.3"
	}
	return fmt.Sprintf("0x%04x", v)
}

// recordingWriter notes the status and size of the answer, and keeps the
// Hijacker (edge-function abort) and Flusher (streaming) of the writer it wraps.
type recordingWriter struct {
	http.ResponseWriter
	status   int
	bytes    int64
	hijacked bool
}

func (w *recordingWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *recordingWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	n, err := w.ResponseWriter.Write(b)
	w.bytes += int64(n)
	return n, err
}

func (w *recordingWriter) Flush() { _ = w.FlushError() }

// FlushError is what http.ResponseController calls; it reports a client that is gone.
func (w *recordingWriter) FlushError() error {
	return http.NewResponseController(w.ResponseWriter).Flush()
}

func (w *recordingWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hj, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, fmt.Errorf("reqlog: the underlying ResponseWriter cannot hijack")
	}
	w.hijacked = true
	return hj.Hijack()
}

// Unwrap lets http.ResponseController reach the wrapped writer.
func (w *recordingWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// FileSink appends records as JSON lines to <dir>/requests.jsonl, rotating to
// requests.jsonl.1 when the current file passes half of MaxBytes, so the node
// never keeps more than MaxBytes of them.
type FileSink struct {
	mu       sync.Mutex
	dir      string
	maxBytes int64
	f        *os.File
	size     int64
}

// NewFileSink opens (creating) dir/requests.jsonl.
func NewFileSink(dir string, maxBytes int64) (*FileSink, error) {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, err
	}
	s := &FileSink{dir: dir, maxBytes: maxBytes}
	if err := s.open(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *FileSink) path() string { return filepath.Join(s.dir, "requests.jsonl") }

func (s *FileSink) open() error {
	f, err := os.OpenFile(s.path(), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		return err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	s.f, s.size = f, st.Size()
	return nil
}

// Write appends r. A failure is dropped: the request has already been answered,
// and the record log must never take the edge down.
func (s *FileSink) Write(r Record) {
	line, err := json.Marshal(r)
	if err != nil {
		return
	}
	line = append(line, '\n')
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.f == nil {
		return
	}
	if s.size > 0 && s.size+int64(len(line)) > s.maxBytes/2 {
		s.f.Close()
		os.Rename(s.path(), s.path()+".1")
		if err := s.open(); err != nil {
			s.f = nil
			return
		}
	}
	n, _ := s.f.Write(line)
	s.size += int64(n)
}

// Close closes the current file.
func (s *FileSink) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.f == nil {
		return nil
	}
	err := s.f.Close()
	s.f = nil
	return err
}
