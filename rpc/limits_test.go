package rpc_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/on-keyday/kscale/rpc"
	framewire "github.com/on-keyday/kscale/rpc/wire"
	"github.com/on-keyday/objtrsf/trsf"
	"github.com/on-keyday/objtrsf/trsf/mock"
)

// These tests drive HandleService with hand-built byte streams (what a hostile
// or broken peer sends), so they write frames byte by byte instead of going
// through the generated client.

const (
	limitSvc    = "ksdk.rpc.LimitTest"
	limitMethod = "Echo"
)

// setupRawPair starts a server dispatching to mgr (with an Echo method that
// records that it ran) and returns the client transport to open raw streams on.
func setupRawPair(t *testing.T, mgr *rpc.RPCManager) (trsf.Transport, *atomic.Bool) {
	t.Helper()
	called := &atomic.Bool{}
	mgr.RegisterMethod(limitSvc, limitMethod, func(ctx context.Context, body []byte) ([]byte, error) {
		called.Store(true)
		return body, nil
	})
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	clientT, serverT := mock.SetupClientServerEx(t, slog.LevelWarn)
	mock.BackgroundIO(t, clientT, serverT)
	runServerDispatch(t, t.Context(), mgr, serverT, logger)
	return clientT, called
}

func varint(v uint64) []byte {
	return (&framewire.Varint{Value: v}).MustEncodeCopy(nil)
}

func header(service, method string) []byte {
	b := append(varint(uint64(len(service))), service...)
	b = append(b, varint(uint64(len(method)))...)
	return append(b, method...)
}

type ctxReader struct {
	ctx context.Context
	s   trsf.BidirectionalStream
}

func (r ctxReader) Read(p []byte) (int, error) { return r.s.ReadContext(r.ctx, p) }

// openRaw opens a stream, sends the RPC magic and then each chunk (with gap
// between chunks), and never closes its send side: the server must end the
// stream on its own.
func openRaw(t *testing.T, clientT trsf.Transport, gap time.Duration, chunks ...[]byte) trsf.BidirectionalStream {
	t.Helper()
	s := clientT.CreateBidirectionalStream()
	t.Cleanup(func() { s.CloseBoth() })
	if err := s.AppendData(false, []byte(rpc.StreamMagicRPCS)); err != nil {
		t.Fatalf("send magic: %v", err)
	}
	go func() {
		for i, c := range chunks {
			if i > 0 && gap > 0 {
				time.Sleep(gap)
			}
			if err := s.AppendData(false, c); err != nil {
				return
			}
		}
	}()
	return s
}

// readStatus reads the server's single response frame within wait.
func readStatus(t *testing.T, s trsf.BidirectionalStream, wait time.Duration) (framewire.RPCStatus, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), wait)
	defer cancel()
	var resp framewire.RPCResponseMessage
	if err := resp.Read(ctxReader{ctx: ctx, s: s}); err != nil {
		t.Fatalf("no response within %v: %v", wait, err)
	}
	return resp.Status, string(resp.Body)
}

// longTimeouts keeps the deadlines out of the way, so a test of a size limit
// cannot pass because a deadline ended the stream.
func longTimeouts() *rpc.RPCManager {
	mgr := rpc.NewRPCManager()
	mgr.HeaderTimeout = time.Minute
	mgr.RequestTimeout = time.Minute
	return mgr
}

func garbage(n int) []byte { return bytes.Repeat([]byte{'x'}, n) }

// A declared service / method length over MAX_NAME_LEN is refused as soon as the
// varint is read: the answer comes while most of the declared bytes have not
// been sent (the stream stays open), and no handler runs.
func TestHandleService_NameOverLimit(t *testing.T) {
	cases := map[string][]byte{
		"service 2^60": append(varint(1<<60), garbage(4096)...),
		"service limit+1": append(varint(framewire.MAX_NAME_LEN+1), garbage(16)...),
		"method 2^60": append(append(append(varint(uint64(len(limitSvc))), limitSvc...),
			varint(1<<60)...), garbage(4096)...),
	}
	for name, frame := range cases {
		t.Run(name, func(t *testing.T) {
			clientT, called := setupRawPair(t, longTimeouts())
			s := openRaw(t, clientT, 0, frame)
			status, msg := readStatus(t, s, 5*time.Second)
			if status != framewire.RPCStatus_ResourceExhausted {
				t.Fatalf("status = %s (%q), want ResourceExhausted", status, msg)
			}
			if !strings.Contains(msg, "exceeds the limit") {
				t.Fatalf("message %q does not name the limit", msg)
			}
			if called.Load() {
				t.Fatal("handler ran for a refused request")
			}
		})
	}
}

// A declared request body over MAX_BODY_LEN is refused before reading it.
func TestHandleService_BodyOverLimit(t *testing.T) {
	for name, n := range map[string]uint64{"2^60": 1 << 60, "limit+1": framewire.MAX_BODY_LEN + 1} {
		t.Run(name, func(t *testing.T) {
			clientT, called := setupRawPair(t, longTimeouts())
			s := openRaw(t, clientT, 0, header(limitSvc, limitMethod), append(varint(n), garbage(4096)...))
			status, msg := readStatus(t, s, 5*time.Second)
			if status != framewire.RPCStatus_ResourceExhausted {
				t.Fatalf("status = %s (%q), want ResourceExhausted", status, msg)
			}
			if called.Load() {
				t.Fatal("handler ran for a refused request")
			}
		})
	}
}

// A header that never completes ends at HeaderTimeout.
func TestHandleService_HeaderDeadline(t *testing.T) {
	mgr := rpc.NewRPCManager()
	mgr.HeaderTimeout = 200 * time.Millisecond
	mgr.RequestTimeout = time.Minute
	clientT, called := setupRawPair(t, mgr)
	hdr := header(limitSvc, limitMethod)
	s := openRaw(t, clientT, 0, hdr[:len(hdr)-2]) // last 2 bytes of the method never sent
	start := time.Now()
	status, msg := readStatus(t, s, 5*time.Second)
	if status != framewire.RPCStatus_DeadlineExceeded {
		t.Fatalf("status = %s (%q), want DeadlineExceeded", status, msg)
	}
	if el := time.Since(start); el > 3*time.Second {
		t.Fatalf("took %v; HeaderTimeout is 200ms", el)
	}
	if called.Load() {
		t.Fatal("handler ran for an incomplete request")
	}
}

// A body that never completes ends at RequestTimeout, also when the sender keeps
// trickling bytes (the deadline counts the whole request, not idle gaps).
func TestHandleService_BodyDeadline(t *testing.T) {
	for name, gap := range map[string]time.Duration{"stalled": 0, "trickle": 50 * time.Millisecond} {
		t.Run(name, func(t *testing.T) {
			mgr := rpc.NewRPCManager()
			mgr.RequestTimeout = 300 * time.Millisecond
			clientT, called := setupRawPair(t, mgr)
			chunks := [][]byte{header(limitSvc, limitMethod), varint(1000)}
			if gap > 0 {
				for range 200 { // 200 bytes over ~10s: well past the deadline, short of 1000
					chunks = append(chunks, []byte{'x'})
				}
			} else {
				chunks = append(chunks, garbage(10))
			}
			s := openRaw(t, clientT, gap, chunks...)
			start := time.Now()
			status, msg := readStatus(t, s, 5*time.Second)
			if status != framewire.RPCStatus_DeadlineExceeded {
				t.Fatalf("status = %s (%q), want DeadlineExceeded", status, msg)
			}
			if el := time.Since(start); el > 3*time.Second {
				t.Fatalf("took %v; RequestTimeout is 300ms", el)
			}
			if called.Load() {
				t.Fatal("handler ran for an incomplete request")
			}
		})
	}
}

// A complete request still reaches the handler with the deadlines in force, also
// when sent in pieces.
func TestHandleService_CompleteRequestWithinDeadline(t *testing.T) {
	mgr := rpc.NewRPCManager()
	mgr.HeaderTimeout = 2 * time.Second
	mgr.RequestTimeout = 2 * time.Second
	clientT, called := setupRawPair(t, mgr)
	body := []byte("hello")
	s := openRaw(t, clientT, 20*time.Millisecond, header(limitSvc, limitMethod), varint(uint64(len(body))), body[:2], body[2:])
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var resp framewire.RPCResponseMessage
	if err := resp.Read(ctxReader{ctx: ctx, s: s}); err != nil {
		t.Fatalf("read response: %v", err)
	}
	if resp.Status != framewire.RPCStatus_Ok || string(resp.Body) != "hello" {
		t.Fatalf("got %s %q, want Ok %q", resp.Status, resp.Body, body)
	}
	if !called.Load() {
		t.Fatal("handler did not run")
	}
}

// The client holds a server to the same limit: a response declaring more than
// MAX_BODY_LEN fails ReadMessage before its body is read.
func TestClient_ResponseOverLimit(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	clientT, serverT := mock.SetupClientServerEx(t, slog.LevelWarn)
	mock.BackgroundIO(t, clientT, serverT)
	go func() {
		conn, err := serverT.AcceptBidirectionalStream(t.Context())
		if err != nil {
			return
		}
		if _, err := rpc.DecodeMagic(t.Context(), conn); err != nil {
			return
		}
		frame := append([]byte{byte(framewire.RPCStatus_Ok)}, varint(1<<60)...)
		conn.AppendData(false, append(frame, garbage(4096)...)) // stays open
	}()
	raw, err := rpc.NewTrsfStreamSource(clientT, logger).Create(limitSvc, limitMethod)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	start := time.Now()
	_, err = raw.ReadMessage(ctx)
	if err == nil || !strings.Contains(err.Error(), "exceeds the limit") {
		t.Fatalf("ReadMessage err = %v, want the response limit", err)
	}
	if el := time.Since(start); el > 3*time.Second {
		t.Fatalf("took %v: ended by waiting, not by the limit", el)
	}
}

// The client refuses to build a header the server would refuse.
func TestClient_NameOverLimit(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	clientT, _ := mock.SetupClientServerEx(t, slog.LevelWarn)
	_, err := rpc.NewTrsfStreamSource(clientT, logger).Create(strings.Repeat("s", int(framewire.MAX_NAME_LEN)+1), limitMethod)
	if err == nil || !strings.Contains(err.Error(), "exceeds the limit") {
		t.Fatalf("Create err = %v, want the name limit", err)
	}
}

// The client refuses to send a request body over the frame limit. The error names it
// by type, not only by its text: this side refused the bytes, so they are not an answer
// from the peer, and sending them again would refuse the same ones.
func TestClient_SendBodyOverLimit(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	clientT, _ := mock.SetupClientServerEx(t, slog.LevelWarn)
	raw, err := rpc.NewTrsfStreamSource(clientT, logger).Create(limitSvc, limitMethod)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	const over = framewire.MAX_BODY_LEN + 1
	err = raw.SendMessage(t.Context(), make([]byte, int(over)))
	var tooLarge *rpc.BodyTooLargeError
	if !errors.As(err, &tooLarge) {
		t.Fatalf("SendMessage err = %v, want a BodyTooLargeError", err)
	}
	if tooLarge.What != "request" || tooLarge.Bytes != over {
		t.Errorf("got %+v, want the request of %d bytes", tooLarge, over)
	}
	if !strings.Contains(err.Error(), "exceeds the limit") {
		t.Errorf("message %q does not name the limit", err.Error())
	}
	var rpcErr *rpc.RPCError
	if errors.As(err, &rpcErr) {
		t.Errorf("%v is an RPCError, want a refusal of this side's own", err)
	}
}

// The generated code puts the limit exactly at MAX_*: the limit itself is
// accepted, one more is refused, on both the encode and the decode side.
func TestFrameLimitBoundary(t *testing.T) {
	name := strings.Repeat("n", int(framewire.MAX_NAME_LEN))
	ok := framewire.RPCStreamHeader{Service: []byte(name), Method: []byte(name)}
	ok.ServiceLen.Value, ok.MethodLen.Value = uint64(len(name)), uint64(len(name))
	b, err := ok.Append(nil)
	if err != nil {
		t.Fatalf("append header at the limit: %v", err)
	}
	var back framewire.RPCStreamHeader
	if err := back.DecodeExact(b); err != nil {
		t.Fatalf("decode header at the limit: %v", err)
	}
	over := ok
	over.Service = append([]byte(name), 'n')
	over.ServiceLen.Value++
	if _, err := over.Append(nil); err == nil {
		t.Fatal("append header over the limit succeeded")
	}

	// Body: declare a length with no bytes behind it. At the limit the read gets
	// past the check and fails for lack of data; over it, the check refuses it.
	var atLimit, overLimit framewire.RPCMessage
	if err := atLimit.Read(bytes.NewReader(varint(framewire.MAX_BODY_LEN))); err == nil || err.Error() == "Assertion failed" {
		t.Fatalf("declared MAX_BODY_LEN: err = %v, want a short-read error", err)
	}
	if err := overLimit.Read(bytes.NewReader(varint(framewire.MAX_BODY_LEN + 1))); err == nil || err.Error() != "Assertion failed" {
		t.Fatalf("declared MAX_BODY_LEN+1: err = %v, want the limit", err)
	}
}
