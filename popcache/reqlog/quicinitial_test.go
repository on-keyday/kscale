package reqlog

import (
	"context"
	"crypto/tls"
	"encoding/hex"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// observedUDP hands every datagram it reads to the tracker before quic-go sees
// it, as popcache's ObservedPacketConn does. Only net.PacketConn: quic-go then
// reads through ReadFrom instead of the socket's own batch reads.
type observedUDP struct {
	*net.UDPConn
	t *ConnTracker
}

func (c observedUDP) ReadFrom(b []byte) (int, net.Addr, error) {
	n, addr, err := c.UDPConn.ReadFrom(b)
	if n > 0 {
		c.t.QUICDatagram(addr, b[:n])
	}
	return n, addr, err
}

type plainPacketConn struct{ net.PacketConn }

// quicObservedServer is quicServer with the datagrams passed to QUICDatagram.
func quicObservedServer(t *testing.T) (addr string, sink *memSink, stop func()) {
	t.Helper()
	return quicObservedServerRetry(t, nil)
}

// quicObservedServerRetry: with onRetry, it answers every client without a token with
// a Retry, and calls onRetry first.
func quicObservedServerRetry(t *testing.T, onRetry func(*ConnTracker, net.Addr)) (addr string, sink *memSink, stop func()) {
	t.Helper()
	sink = &memSink{}
	tr := NewConnTracker("s1", sink, slog.New(slog.DiscardHandler))
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	qt := &quic.Transport{Conn: plainPacketConn{observedUDP{udp, tr}}, VerifySourceAddress: func(a net.Addr) bool {
		if onRetry != nil {
			onRetry(tr, a)
		}
		return onRetry != nil
	}}
	tlsConf := &tls.Config{Certificates: []tls.Certificate{selfSigned(t)}, GetConfigForClient: tr.ClientHello}
	ln, err := qt.Listen(http3.ConfigureTLSConfig(tlsConf), &quic.Config{
		Tracer: tr.QUICTracer, Versions: []quic.Version{quic.Version1, quic.Version2},
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			c.CloseWithError(0, "")
		}
	}()
	return udp.LocalAddr().String(), sink, func() { ln.Close(); qt.Close() }
}

// A real client's Initial, v1 and v2: the record carries its version, its
// connection IDs and the transport parameters it sent — among them
// initial_source_connection_id, which must equal the SCID of its header.
func TestQUICInitialOnConnRecord(t *testing.T) {
	shortAttemptWait(t)
	for _, v := range []quic.Version{quic.Version1, quic.Version2} {
		t.Run(v.String(), func(t *testing.T) {
			addr, sink, stop := quicObservedServer(t)
			defer stop()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			c, err := quic.DialAddr(ctx, addr, &tls.Config{InsecureSkipVerify: true, ServerName: "edge.test", NextProtos: []string{"h3"}},
				&quic.Config{Versions: []quic.Version{v}})
			if err != nil {
				t.Fatal(err)
			}
			c.CloseWithError(0, "")
			rs := waitRecords(sink, func(rs []Record) bool { return len(byKind(rs, KindConn)) == 1 })
			conns := byKind(rs, KindConn)
			if len(conns) != 1 {
				t.Fatalf("want 1 conn record, got %+v", rs)
			}
			q := conns[0].Conn.QUIC
			if q == nil {
				t.Fatal("no QUIC Initial facts on the record")
			}
			if q.Version != uint32(v) || !q.Connection || q.Err != "" || len(q.DCID) < 8 || q.DatagramLen < 1200 ||
				q.Packets < 1 || q.TokenLen == nil || *q.TokenLen != 0 || q.TPFingerprint == "" {
				t.Fatalf("quic %+v", q)
			}
			var iscid string
			for _, p := range q.TransportParams {
				if p.ID == 0x0f {
					iscid = p.Value
				}
			}
			if iscid != hex.EncodeToString(q.SCID) {
				t.Fatalf("initial_source_connection_id %q, header SCID %x; params %+v", iscid, q.SCID, q.TransportParams)
			}
			if !containsFrame(q.Frames, 0x06) {
				t.Fatalf("frames %v: no CRYPTO", q.Frames)
			}
			// Nothing else is written once the attempt times out.
			time.Sleep(3 * quicAttemptWait)
			if rs := byKind(sink.all(), KindConn); len(rs) != 1 {
				t.Fatalf("want 1 conn record after the wait, got %+v", rs)
			}
		})
	}
}

// A client that was sent a Retry is one record, not also a refused attempt, with
// what its first Initial said; one that does not come back is recorded as that.
func TestQUICInitialRetry(t *testing.T) {
	shortAttemptWait(t)
	addr, sink, stop := quicObservedServerRetry(t, (*ConnTracker).QUICRetry)
	defer stop()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := quic.DialAddr(ctx, addr, &tls.Config{InsecureSkipVerify: true, ServerName: "edge.test", NextProtos: []string{"h3"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c.CloseWithError(0, "")
	waitRecords(sink, func(rs []Record) bool { return len(byKind(rs, KindConn)) >= 1 })
	time.Sleep(3 * quicAttemptWait)
	conns := byKind(sink.all(), KindConn)
	if len(conns) != 1 {
		t.Fatalf("want 1 conn record, got %+v", conns)
	}
	q := conns[0].Conn.QUIC
	if q == nil || !q.Retry || !q.Connection || q.Err != "" || q.Packets < 2 || q.TPFingerprint == "" || q.TokenLen == nil || *q.TokenLen != 0 {
		t.Fatalf("quic %+v", q)
	}

	// The first Initial alone, as from a made-up address: no Retry reaches the client.
	var first []byte
	catch, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer catch.Close()
	dctx, dcancel := context.WithCancel(ctx)
	defer dcancel()
	go quic.DialAddr(dctx, catch.LocalAddr().String(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h3"}}, nil)
	b := make([]byte, 2048)
	catch.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, _, err := catch.ReadFromUDP(b)
	if err != nil {
		t.Fatal(err)
	}
	first = b[:n]
	raddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := catch.WriteToUDP(first, raddr); err != nil {
		t.Fatal(err)
	}
	waitRecords(sink, func(rs []Record) bool { return len(byKind(rs, KindConn)) == 2 })
	conns = byKind(sink.all(), KindConn)
	if len(conns) != 2 || conns[1].Conn.QUIC.Connection || !strings.Contains(conns[1].Conn.HandshakeErr, "Retry sent") {
		t.Fatalf("records %+v", conns)
	}
}

// Under a flood the client's first Initial may find the table full and the one after
// the Retry not: still one record, with what the second one said.
func TestQUICInitialRetryFirstNotKept(t *testing.T) {
	shortAttemptWait(t)
	addr, sink, stop := quicObservedServerRetry(t, func(tr *ConnTracker, a net.Addr) {
		tr.quicMu.Lock()
		for _, at := range tr.quic[addrKey(a)] {
			at.mu.Lock()
			at.closed = true // its timer writes nothing
			at.mu.Unlock()
			tr.quicOpen--
		}
		delete(tr.quic, addrKey(a))
		tr.quicMu.Unlock()
		tr.QUICRetry(a)
	})
	defer stop()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := quic.DialAddr(ctx, addr, &tls.Config{InsecureSkipVerify: true, ServerName: "edge.test", NextProtos: []string{"h3"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c.CloseWithError(0, "")
	waitRecords(sink, func(rs []Record) bool { return len(byKind(rs, KindConn)) >= 1 })
	time.Sleep(3 * quicAttemptWait)
	conns := byKind(sink.all(), KindConn)
	if len(conns) != 1 {
		t.Fatalf("want 1 conn record, got %+v", conns)
	}
	if q := conns[0].Conn.QUIC; q == nil || !q.Retry || !q.Connection || q.TPFingerprint == "" {
		t.Fatalf("quic %+v", q)
	}
}

// shortAttemptWait makes attempts time out within the test.
func shortAttemptWait(t *testing.T) {
	old := quicAttemptWait
	quicAttemptWait = 300 * time.Millisecond
	t.Cleanup(func() { quicAttemptWait = old })
}

// Two connections over one client socket (one source address and port), their
// Initials interleaved: each record gets its own Initial, and no refused
// attempt is invented.
func TestQUICInitialTwoConnsOneSocket(t *testing.T) {
	shortAttemptWait(t)
	addr, sink, stop := quicObservedServer(t)
	defer stop()
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	ct := &quic.Transport{Conn: udp}
	defer ct.Close()
	raddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	errs := make(chan error, 2)
	for range 2 {
		go func() {
			c, err := ct.Dial(ctx, raddr, &tls.Config{InsecureSkipVerify: true, ServerName: "edge.test", NextProtos: []string{"h3"}}, nil)
			if err == nil {
				c.CloseWithError(0, "")
			}
			errs <- err
		}()
	}
	for range 2 {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	waitRecords(sink, func(rs []Record) bool { return len(byKind(rs, KindConn)) == 2 })
	time.Sleep(3 * quicAttemptWait)
	conns := byKind(sink.all(), KindConn)
	if len(conns) != 2 {
		t.Fatalf("want 2 conn records, got %+v", conns)
	}
	q0, q1 := conns[0].Conn.QUIC, conns[1].Conn.QUIC
	if q0 == nil || q1 == nil || !q0.Connection || !q1.Connection || len(q0.TransportParams) == 0 ||
		len(q1.TransportParams) == 0 || hex.EncodeToString(q0.DCID) == hex.EncodeToString(q1.DCID) ||
		conns[0].SrcPort != conns[1].SrcPort {
		t.Fatalf("records %+v / %+v", conns[0], conns[1])
	}
}

func containsFrame(fs []uint64, f uint64) bool {
	for _, x := range fs {
		if x == f {
			return true
		}
	}
	return false
}

// An Initial of a version the server does not speak makes no connection; it is
// still recorded, with its version and connection ID lengths and why.
func TestQUICInitialRefusedIsRecorded(t *testing.T) {
	shortAttemptWait(t)
	addr, sink, stop := quicObservedServer(t)
	defer stop()
	conn, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// Long header, version 0x1a2a3a4a (reserved for greasing), DCID 5 bytes,
	// SCID 3 bytes, padded to 1200.
	pkt := []byte{0xc0, 0x1a, 0x2a, 0x3a, 0x4a, 5, 1, 2, 3, 4, 5, 3, 6, 7, 8}
	pkt = append(pkt, make([]byte, 1200-len(pkt))...)
	if _, err := conn.Write(pkt); err != nil {
		t.Fatal(err)
	}
	// The server answers with version negotiation.
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	vn := make([]byte, 1500)
	if n, err := conn.Read(vn); err != nil || n < 5 || vn[1]|vn[2]|vn[3]|vn[4] != 0 {
		t.Fatalf("no version negotiation: n=%d err=%v", n, err)
	}
	rs := waitRecords(sink, func(rs []Record) bool { return len(byKind(rs, KindConn)) == 1 })
	conns := byKind(rs, KindConn)
	if len(conns) != 1 {
		t.Fatalf("want 1 conn record, got %+v", rs)
	}
	c := conns[0].Conn
	q := c.QUIC
	if q == nil || q.Connection || q.Version != 0x1a2a3a4a || len(q.DCID) != 5 || len(q.SCID) != 3 ||
		q.DatagramLen != 1200 || q.TokenLen != nil {
		t.Fatalf("quic %+v", q)
	}
	if c.Transport != "quic" || c.HandshakeOK || !strings.Contains(c.HandshakeErr, "version 0x1a2a3a4a") ||
		conns[0].SrcIP != "127.0.0.1" {
		t.Fatalf("conn %+v src %s", c, conns[0].SrcIP)
	}
}

// Transport parameters are kept as sent: a duplicate stays, a malformed one
// ends the list and says where.
func TestParseTransportParams(t *testing.T) {
	// max_idle_timeout (0x01) = 30000 twice, then a reserved id 0x1b (27) with a
	// 2-byte value, then id 0x04 claiming 4 bytes with 1 left.
	raw := []byte{0x01, 0x04, 0x80, 0x00, 0x75, 0x30, 0x01, 0x04, 0x80, 0x00, 0x75, 0x30, 0x1b, 0x02, 0xab, 0xcd, 0x04, 0x04, 0x01}
	ps, errText := parseTransportParams(raw)
	if len(ps) != 3 || ps[0].ID != 1 || ps[0].Value != "80007530" || ps[1] != ps[0] || ps[2].ID != 0x1b || ps[2].Value != "abcd" {
		t.Fatalf("params %+v", ps)
	}
	if errText != "transport parameters malformed at byte 16 of 19" {
		t.Fatalf("err %q", errText)
	}
	// The fingerprint ignores order and which greasing id was drawn.
	a := tpFingerprint([]TransportParam{{ID: 1, Value: "01"}, {ID: 0x0f, Value: "aa"}, {ID: 27, Value: ""}})
	b := tpFingerprint([]TransportParam{{ID: 0x0f, Value: "bb"}, {ID: 58, Value: "00"}, {ID: 1, Value: "01"}})
	c := tpFingerprint([]TransportParam{{ID: 0x0f, Value: "bb"}, {ID: 1, Value: "02"}})
	if a != b || a == c {
		t.Fatalf("fingerprints a=%s b=%s c=%s", a, b, c)
	}
}

// Datagrams that are not client long headers cost nothing and record nothing.
func TestQUICDatagramIgnoresShortHeaders(t *testing.T) {
	sink := &memSink{}
	tr := NewConnTracker("s1", sink, slog.New(slog.DiscardHandler))
	remote := &net.UDPAddr{IP: net.ParseIP("203.0.113.7"), Port: 4433}
	tr.QUICDatagram(remote, []byte{0x40, 1, 2, 3})
	tr.QUICDatagram(remote, nil)
	// A v1 Handshake packet with no Initial before it.
	tr.QUICDatagram(remote, []byte{0xe0, 0, 0, 0, 1, 0, 0})
	if len(tr.quic) != 0 {
		t.Fatalf("attempts %v", tr.quic)
	}
}
