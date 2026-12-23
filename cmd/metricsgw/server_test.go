package main

import (
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

// A client that never sends its request header does not hold its connection to the gateway.
func TestHTTPServerCutsOffASilentClient(t *testing.T) {
	srv := (&gateway{}).httpServer("")
	if srv.ReadHeaderTimeout <= 0 {
		t.Fatal("no ReadHeaderTimeout")
	}
	srv.ReadHeaderTimeout = 200 * time.Millisecond
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(lis)
	defer srv.Close()
	c, err := net.Dial("tcp", lis.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err = io.ReadAll(c)
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		t.Fatal("the server still holds the connection")
	}
}
