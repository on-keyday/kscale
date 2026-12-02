package reqlog

import (
	"crypto/tls"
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
	sink := &memSink{}
	tr := NewConnTracker("s1", sink, slog.New(slog.DiscardHandler))
	h := Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "ok")
	}), Options{Node: "s1", Sink: sink, MaxBody: 64})
	srv := httptest.NewUnstartedServer(h)
	srv.Config.ConnContext = tr.ConnContext
	srv.Config.ConnState = tr.ConnState
	srv.Config.ErrorLog = tr.ErrorLog()
	if useTLS {
		srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12, GetConfigForClient: tr.ClientHello}
		srv.StartTLS()
	} else {
		srv.Start()
	}
	return srv, sink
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
	if c := byKind(rs, KindConn); len(c) != 1 || c[0].Conn.Requests != 0 {
		t.Fatalf("silent connection: %+v", rs)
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
}
