package reqlog

import (
	"crypto/tls"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// serverWithTracker wires a tracker into an httptest server the way popcache does.
func serverWithTracker(t *testing.T, useTLS bool) (*httptest.Server, *memSink) {
	t.Helper()
	srv, sink, _ := serverWithTrackerConf(t, useTLS, nil)
	return srv, sink
}

// serverWithTrackerConf is serverWithTracker with the tracker returned and the TLS
// config adjustable (mutate runs before the server starts).
func serverWithTrackerConf(t *testing.T, useTLS bool, mutate func(*tls.Config)) (*httptest.Server, *memSink, *ConnTracker) {
	t.Helper()
	sink := &memSink{}
	tr := NewConnTracker("s1", sink, slog.New(slog.DiscardHandler))
	h := Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "ok")
	}), Options{Node: "s1", Sink: sink, MaxBody: 64})
	srv := httptest.NewUnstartedServer(h)
	srv.Listener = tr.Listener(srv.Listener) // StartTLS layers TLS above it, as popcache does
	srv.Config.ConnContext = tr.ConnContext
	srv.Config.ConnState = tr.ConnState
	srv.Config.ErrorLog = tr.ErrorLog()
	if useTLS {
		srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12, GetConfigForClient: tr.ClientHello}
		if mutate != nil {
			mutate(srv.TLS)
		}
		srv.EnableHTTP2 = true
		srv.StartTLS()
		tr.SetupTLS(srv.TLS) // the clone StartTLS serves with, before any connection
	} else {
		srv.Start()
	}
	return srv, sink, tr
}

func waitRecords(sink *memSink, pred func([]Record) bool) []Record {
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if rs := sink.all(); pred(rs) {
			return rs
		}
		time.Sleep(10 * time.Millisecond)
	}
	return sink.all()
}

func byKind(rs []Record, kind string) []Record {
	var out []Record
	for _, r := range rs {
		if r.Kind == kind {
			out = append(out, r)
		}
	}
	return out
}

// Two requests on one keep-alive connection: one conn record counting them, and
// both request records pointing at it.
func TestConnRecordCountsRequests(t *testing.T) {
	srv, sink := serverWithTracker(t, false)
	defer srv.Close()
	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	conn.Write([]byte("GET /a HTTP/1.1\r\nHost: x\r\n\r\nGET /b HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"))
	io.ReadAll(conn)
	conn.Close()

	rs := waitRecords(sink, func(rs []Record) bool { return len(byKind(rs, KindConn)) == 1 })
	conns, reqs := byKind(rs, KindConn), byKind(rs, "")
	if len(conns) != 1 || len(reqs) != 2 {
		t.Fatalf("want 1 conn + 2 requests, got %d + %d: %+v", len(conns), len(reqs), rs)
	}
	c := conns[0]
	if c.Conn == nil || c.Conn.Requests != 2 || c.Conn.TLS || c.SrcIP != "127.0.0.1" || c.ID == "" {
		t.Fatalf("conn record %+v %+v", c, c.Conn)
	}
	for _, r := range reqs {
		if r.ConnID != c.ID {
			t.Errorf("request %s has conn_id %q, want %q", r.Path, r.ConnID, c.ID)
		}
	}
}

// A connection that sends nothing is still recorded, with no requests.
func TestConnRecordSilentConnection(t *testing.T) {
	srv, sink := serverWithTracker(t, false)
	defer srv.Close()
	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	conn.Close()
	rs := waitRecords(sink, func(rs []Record) bool { return len(byKind(rs, KindConn)) == 1 })
	c := byKind(rs, KindConn)
	if len(c) != 1 || c[0].Conn.Requests != 0 {
		t.Fatalf("silent connection: %+v", rs)
	}
	// Captured, and nothing was sent: empty, not absent.
	if c[0].Conn.FirstBytes == nil || len(c[0].Conn.FirstBytes) != 0 || c[0].Conn.FirstBytesTruncated {
		t.Fatalf("silent connection first bytes %q truncated=%v", c[0].Conn.FirstBytes, c[0].Conn.FirstBytesTruncated)
	}
}

// sendRaw writes data on a fresh connection, half-closes it and drains the reply,
// then returns the one conn record.
func sendRaw(t *testing.T, srv *httptest.Server, sink *memSink, data []byte) *ConnInfo {
	t.Helper()
	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	conn.Write(data)
	conn.(*net.TCPConn).CloseWrite()
	io.ReadAll(conn)
	conn.Close()
	rs := waitRecords(sink, func(rs []Record) bool { return len(byKind(rs, KindConn)) == 1 })
	c := byKind(rs, KindConn)
	if len(c) != 1 {
		t.Fatalf("want 1 conn record, got %+v", rs)
	}
	return c[0].Conn
}

// Bytes that are not HTTP never reach a handler (net/http answers 400 itself);
// the connection record keeps them.
func TestConnRecordFirstBytesNotHTTP(t *testing.T) {
	srv, sink := serverWithTracker(t, false)
	defer srv.Close()
	probe := []byte("OPTIONS / RTSP/1.0\r\n\r\n\x00\x01\xff")
	ci := sendRaw(t, srv, sink, probe)
	if ci.Requests != 0 || string(ci.FirstBytes) != string(probe) || ci.FirstBytesTruncated {
		t.Fatalf("first bytes %q truncated=%v requests=%d", ci.FirstBytes, ci.FirstBytesTruncated, ci.Requests)
	}
	if ci.TLSFirstBytes != nil {
		t.Fatalf("plain connection has TLS plaintext %q", ci.TLSFirstBytes)
	}
}

// Only the first FirstBytesLimit bytes are kept, and the record says there was more.
func TestConnRecordFirstBytesTruncated(t *testing.T) {
	srv, sink := serverWithTracker(t, false)
	defer srv.Close()
	junk := []byte(strings.Repeat("A", FirstBytesLimit+100))
	ci := sendRaw(t, srv, sink, junk)
	if len(ci.FirstBytes) != FirstBytesLimit || string(ci.FirstBytes) != string(junk[:FirstBytesLimit]) || !ci.FirstBytesTruncated {
		t.Fatalf("got %d bytes truncated=%v", len(ci.FirstBytes), ci.FirstBytesTruncated)
	}
}

// Exactly FirstBytesLimit bytes fit: nothing was cut.
func TestConnRecordFirstBytesExactlyLimit(t *testing.T) {
	srv, sink := serverWithTracker(t, false)
	defer srv.Close()
	ci := sendRaw(t, srv, sink, []byte(strings.Repeat("A", FirstBytesLimit)))
	if len(ci.FirstBytes) != FirstBytesLimit || ci.FirstBytesTruncated {
		t.Fatalf("got %d bytes truncated=%v", len(ci.FirstBytes), ci.FirstBytesTruncated)
	}
}

// On the TLS port the capture sits below TLS: plaintext sent there is kept as sent.
func TestConnRecordFirstBytesPlaintextToTLS(t *testing.T) {
	srv, sink := serverWithTracker(t, true)
	defer srv.Close()
	req := []byte("GET / HTTP/1.0\r\n\r\n")
	ci := sendRaw(t, srv, sink, req)
	if !ci.TLS || ci.HandshakeOK || string(ci.FirstBytes) != string(req) {
		t.Fatalf("conn %+v first bytes %q", ci, ci.FirstBytes)
	}
}

// A TLS handshake that fails (the client offers only TLS 1.0) is recorded with the
// ClientHello it sent and why it failed.
func TestConnRecordFailedHandshake(t *testing.T) {
	srv, sink := serverWithTracker(t, true)
	defer srv.Close()
	c, err := tls.Dial("tcp", srv.Listener.Addr().String(), &tls.Config{
		ServerName: "probe.example", MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS10,
		InsecureSkipVerify: true, NextProtos: []string{"http/1.1"},
	})
	if err == nil {
		c.Close()
		t.Fatal("TLS 1.0 handshake succeeded; the test needs it to fail")
	}
	rs := waitRecords(sink, func(rs []Record) bool { return len(byKind(rs, KindConn)) == 1 })
	conns := byKind(rs, KindConn)
	if len(conns) != 1 {
		t.Fatalf("want 1 conn record, got %+v", rs)
	}
	ci := conns[0].Conn
	if !ci.TLS || ci.HandshakeOK || ci.HandshakeErr == "" || ci.Requests != 0 {
		t.Fatalf("conn %+v", ci)
	}
	if ci.Hello == nil || ci.Hello.SNI != "probe.example" || len(ci.Hello.Ciphers) == 0 ||
		!strings.Contains(strings.Join(ci.Hello.ALPN, ","), "http/1.1") || ci.Hello.Fingerprint == "" {
		t.Fatalf("hello %+v", ci.Hello)
	}
}

// A completed handshake is recorded as such, with what was negotiated.
func TestConnRecordGoodHandshake(t *testing.T) {
	srv, sink := serverWithTracker(t, true)
	defer srv.Close()
	client := srv.Client()
	client.Transport.(*http.Transport).TLSClientConfig.ServerName = "example.com"
	resp, err := client.Get(srv.URL + "/x")
	if err != nil {
		t.Fatal(err)
	}
	io.ReadAll(resp.Body)
	resp.Body.Close()
	client.CloseIdleConnections()
	rs := waitRecords(sink, func(rs []Record) bool { return len(byKind(rs, KindConn)) == 1 })
	conns := byKind(rs, KindConn)
	if len(conns) != 1 || !conns[0].Conn.HandshakeOK || conns[0].Conn.Requests != 1 || conns[0].Conn.Version == "" {
		t.Fatalf("conn %+v", rs)
	}
	// The raw bytes start with the ClientHello's TLS handshake record (0x16 0x03 ..).
	if fb := conns[0].Conn.FirstBytes; len(fb) < 6 || fb[0] != 0x16 || fb[1] != 0x03 || fb[5] != 0x01 {
		t.Fatalf("first bytes do not start with a ClientHello record: % x", fb[:min(len(fb), 8)])
	}
}

// The record goes through the JSONL file before Postgres: "captured, nothing sent"
// (empty) and "not captured" (nil) must both survive it.
func TestConnInfoFirstBytesJSON(t *testing.T) {
	for _, in := range [][]byte{nil, {}, []byte("\x00ab")} {
		raw, err := json.Marshal(ConnInfo{FirstBytes: in, TLSFirstBytes: in})
		if err != nil {
			t.Fatal(err)
		}
		var out ConnInfo
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatal(err)
		}
		if (in == nil) != (out.TLSFirstBytes == nil) || string(in) != string(out.TLSFirstBytes) {
			t.Errorf("TLS: %q (nil=%v) came back as %q (nil=%v) via %s", in, in == nil, out.TLSFirstBytes, out.TLSFirstBytes == nil, raw)
		}
		if (in == nil) != (out.FirstBytes == nil) || string(in) != string(out.FirstBytes) {
			t.Errorf("%q (nil=%v) came back as %q (nil=%v) via %s", in, in == nil, out.FirstBytes, out.FirstBytes == nil, raw)
		}
	}
}

// Bytes that arrived but the server never read (net/http rejects a probe after its
// first line and closes) are still captured: Close reads what is already there.
func TestCaptureConnKeepsUnreadBytesOnClose(t *testing.T) {
	tr := NewConnTracker("s1", &memSink{}, slog.New(slog.DiscardHandler))
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	lis := tr.Listener(inner)
	defer lis.Close()
	client, err := net.Dial("tcp", lis.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server, err := lis.Accept()
	if err != nil {
		t.Fatal(err)
	}
	client.Write([]byte("OPTIONS / RTSP/1.0\r\n"))
	one := make([]byte, 64)
	n, _ := server.Read(one)
	if string(one[:n]) != "OPTIONS / RTSP/1.0\r\n" {
		t.Fatalf("first read %q", one[:n])
	}
	client.Write([]byte("CSeq: 1\r\n\r\n"))
	time.Sleep(50 * time.Millisecond) // let it arrive; nobody reads it
	server.Close()
	got, trunc, _ := server.(*captureConn).snapshot()
	if string(got) != "OPTIONS / RTSP/1.0\r\nCSeq: 1\r\n\r\n" || trunc {
		t.Fatalf("captured %q truncated=%v", got, trunc)
	}
}

// A probe written in two pieces, the second one round trip later (Nagle holds it
// for the first ACK): net/http rejects the first line and closes, and a
// connection without a request waits long enough on Close for the rest.
func TestConnRecordFirstBytesSplitProbe(t *testing.T) {
	srv, sink := serverWithTracker(t, false)
	defer srv.Close()
	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	conn.Write([]byte("OPTIONS / RTSP/1.0\r\n"))
	time.Sleep(100 * time.Millisecond)
	conn.Write([]byte("CSeq: 2\r\n\r\n"))
	io.ReadAll(conn)
	rs := waitRecords(sink, func(rs []Record) bool { return len(byKind(rs, KindConn)) == 1 })
	c := byKind(rs, KindConn)
	if len(c) != 1 || string(c[0].Conn.FirstBytes) != "OPTIONS / RTSP/1.0\r\nCSeq: 2\r\n\r\n" {
		t.Fatalf("split probe captured as %+v", rs)
	}
}

// A connection that got a request is not held open: the server's close (here
// after Connection: close) reaches the client without the probe wait.
func TestServedConnectionClosesPromptly(t *testing.T) {
	srv, _ := serverWithTracker(t, false)
	defer srv.Close()
	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	start := time.Now()
	conn.Write([]byte("GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"))
	io.ReadAll(conn)
	if d := time.Since(start); d > probeDrainWait/2 {
		t.Fatalf("served connection closed after %v", d)
	}
}
