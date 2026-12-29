package server

import (
	"crypto/tls"
	"net/http"
	"net/http/httptrace"
	"testing"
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
