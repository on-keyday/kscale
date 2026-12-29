package reqlog

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/qlog"
	"github.com/quic-go/quic-go/qlogwriter"
)

func selfSigned(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "edge.test"},
		DNSNames: []string{"edge.test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// quicServer runs an HTTP/3 server wired the way popcache wires it.
func quicServer(t *testing.T) (addr string, sink *memSink, stop func()) {
	t.Helper()
	sink = &memSink{}
	tr := NewConnTracker("s1", sink, slog.New(slog.DiscardHandler))
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	qt := &quic.Transport{Conn: udp}
	tlsConf := &tls.Config{Certificates: []tls.Certificate{selfSigned(t)}, GetConfigForClient: tr.ClientHello}
	ln, err := qt.Listen(http3.ConfigureTLSConfig(tlsConf), &quic.Config{Tracer: tr.QUICTracer})
	if err != nil {
		t.Fatal(err)
	}
	srv := &http3.Server{
		Handler: Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			io.WriteString(w, "ok")
		}), Options{Node: "s1", Sink: sink, MaxBody: 64}),
		ConnContext: tr.QUICConnContext,
	}
	go srv.ServeListener(ln)
	return udp.LocalAddr().String(), sink, func() { srv.Close(); ln.Close(); qt.Close() }
}

// An HTTP/3 request: its QUIC connection is recorded with the handshake done,
// the ClientHello it offered and the request it carried.
func TestQUICConnRecord(t *testing.T) {
	addr, sink, stop := quicServer(t)
	defer stop()
	rt := &http3.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: "edge.test"}}
	resp, err := (&http.Client{Transport: rt, Timeout: 5 * time.Second}).Get("https://" + addr + "/h3")
	if err != nil {
		t.Fatal(err)
	}
	io.ReadAll(resp.Body)
	resp.Body.Close()
	rt.Close()

	rs := waitRecords(sink, func(rs []Record) bool { return len(byKind(rs, KindConn)) == 1 })
	conns, reqs := byKind(rs, KindConn), byKind(rs, "")
	if len(conns) != 1 || len(reqs) != 1 {
		t.Fatalf("want 1 conn + 1 request, got %+v", rs)
	}
	c := conns[0].Conn
	if c.Transport != "quic" || !c.HandshakeOK || c.Requests != 1 || c.ALPN != "h3" ||
		c.Hello == nil || c.Hello.SNI != "edge.test" || reqs[0].ConnID != conns[0].ID {
		t.Fatalf("conn %+v hello %+v request conn_id %q", c, c.Hello, reqs[0].ConnID)
	}
}

// A QUIC handshake that fails (the client wants an application protocol the
// server does not speak) is still recorded, with why it closed.
func TestQUICFailedHandshakeRecord(t *testing.T) {
	addr, sink, stop := quicServer(t)
	defer stop()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if c, err := quic.DialAddr(ctx, addr, &tls.Config{InsecureSkipVerify: true, ServerName: "probe.test", NextProtos: []string{"not-h3"}}, nil); err == nil {
		c.CloseWithError(0, "")
		t.Fatal("handshake with an unknown ALPN succeeded")
	}
	rs := waitRecords(sink, func(rs []Record) bool { return len(byKind(rs, KindConn)) == 1 })
	conns := byKind(rs, KindConn)
	if len(conns) != 1 {
		t.Fatalf("want 1 conn record, got %+v", rs)
	}
	c := conns[0].Conn
	if c.Transport != "quic" || c.HandshakeOK || c.HandshakeErr == "" || c.Requests != 0 || c.Hello == nil || c.Hello.SNI != "probe.test" {
		t.Fatalf("conn %+v hello %+v", c, c.Hello)
	}
}

type closedTrace struct{}

func (closedTrace) AddProducer() qlogwriter.Recorder { return nil }

type countingTrace struct{ events int }

func (c *countingTrace) AddProducer() qlogwriter.Recorder { return c }
func (c *countingTrace) RecordEvent(qlogwriter.Event)     { c.events++ }
func (c *countingTrace) Close() error                     { return nil }

// HTTP/3 may start to record when quic-go's trace has ended: the other one goes on.
func TestTeeTraceOneSideEnded(t *testing.T) {
	c := &countingTrace{}
	for _, tr := range []qlogwriter.Trace{TeeTrace(c, closedTrace{}), TeeTrace(closedTrace{}, c)} {
		r := tr.AddProducer()
		r.RecordEvent(qlog.MTUUpdated{})
		if err := r.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if c.events != 2 {
		t.Errorf("%d events, want 2", c.events)
	}
	if r := TeeTrace(closedTrace{}, closedTrace{}).AddProducer(); r != nil {
		t.Errorf("both ended: got %v, want nil", r)
	}
}
