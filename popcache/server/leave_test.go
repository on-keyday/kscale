package server

import (
	"context"
	"crypto/tls"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptrace"
	"testing"
	"testing/synctest"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// Leave tells the clients of open HTTP/2 and HTTP/3 connections to open another, and the
// server answers there. A QUIC client that does not go is disconnected.
func TestLeaveMovesOpenConnections(t *testing.T) {
	s, _, tcpAddr, udpAddr := siteServer(t)
	conf := func(protos ...string) *tls.Config { return &tls.Config{InsecureSkipVerify: true, NextProtos: protos} }

	h2 := &http.Transport{TLSClientConfig: conf(), ForceAttemptHTTP2: true}
	defer h2.CloseIdleConnections()
	// get reports over which protocol it was answered and whether on an open connection.
	get := func() (proto string, reused bool) {
		t.Helper()
		req, _ := http.NewRequestWithContext(httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{
			GotConn: func(i httptrace.GotConnInfo) { reused = i.Reused },
		}), "GET", "https://"+tcpAddr+"/", nil)
		resp, err := h2.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.Proto, reused
	}
	get()
	if proto, reused := get(); proto != "HTTP/2.0" || !reused {
		t.Fatalf("before: %s, reused %v", proto, reused)
	}
	idle, err := quic.DialAddr(t.Context(), udpAddr, conf("h3"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer idle.CloseWithError(0, "")
	// The server's SETTINGS: it has accepted the connection, which Dial does not wait for.
	if _, err := idle.AcceptUniStream(t.Context()); err != nil {
		t.Fatal(err)
	}

	s.Leave()

	for end := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if _, reused := get(); !reused {
			break // the GOAWAY came with an earlier answer
		}
		if time.Now().After(end) {
			t.Fatal("HTTP/2: the client stays on its connection")
		}
	}
	h3 := &http3.Transport{TLSClientConfig: conf()}
	defer h3.Close()
	resp, err := (&http.Client{Transport: h3, Timeout: 10 * time.Second}).Get("https://" + udpAddr + "/")
	if err != nil {
		t.Fatalf("HTTP/3, a new connection: %v", err)
	}
	resp.Body.Close()
	select {
	case <-idle.Context().Done():
	case <-time.After(2 * shutdownTimeout):
		t.Fatal("HTTP/3: the open connection was not closed")
	}
	if s.instanceDone == nil || s.runningInstanceCancel == nil {
		t.Fatal("the server stopped")
	}
	h3.Close()
	s.StopAndWait()
}

// shutdownInAccept shuts srv down between the first Accept and its return.
type shutdownInAccept struct {
	http3.QUICListener
	srv  *http3.Server
	done bool
}

func (l *shutdownInAccept) Accept(ctx context.Context) (*quic.Conn, error) {
	c, err := l.QUICListener.Accept(ctx)
	if err == nil && !l.done {
		l.done = true
		go l.srv.Shutdown(context.Background())
		<-ctx.Done()
	}
	return c, err
}

// A connection that is accepted at the moment the first HTTP/3 server is shut down is
// served by the next one.
func TestServeInTurnKeepsTheConnectionInBetween(t *testing.T) {
	s, _, _, _ := siteServer(t)
	defer s.StopAndWait()
	cert := s.storedCert.Load()
	ql, err := quic.ListenAddr("127.0.0.1:0", http3.ConfigureTLSConfig(&tls.Config{Certificates: []tls.Certificate{*cert}}), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ql.Close()
	answer := func(by string) *http3.Server {
		return &http3.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, by) })}
	}
	first, next := answer("first"), answer("next")
	served := make(chan error, 1)
	go func() {
		served <- serveInTurn(t.Context(), &shutdownInAccept{QUICListener: ql, srv: first}, first, next)
	}()

	for range 2 { // the connection in between, and one after it
		tr := &http3.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
		resp, err := (&http.Client{Transport: tr, Timeout: 3 * time.Second}).Get("https://" + ql.Addr().String() + "/")
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		tr.Close()
		if string(b) != "next" {
			t.Fatalf("answered by %q", b)
		}
	}
	next.Close()
	if err := <-served; err != http.ErrServerClosed {
		t.Fatal(err)
	}
}

// A handler that does not end does not keep the process, or a restart of the listeners.
func TestStopAndWaitIsBounded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &Server{logger: slog.New(slog.DiscardHandler), runningInstanceCancel: func() {}, instanceDone: make(chan struct{})}
		start := time.Now()
		done := make(chan struct{})
		go func() { s.StopAndWait(); close(done) }()
		select {
		case <-done:
		case <-time.After(time.Minute):
			close(s.instanceDone)
			t.Fatal("still waiting after a minute")
		}
		if d := time.Since(start); d <= shutdownTimeout {
			t.Fatalf("gave up after %v, before the open requests were cut", d)
		}
	})
}
