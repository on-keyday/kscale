package server

import (
	"context"
	"crypto/tls"
	"net"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

// smallPathConn is a client's socket behind a path that loses the server's datagrams of
// more than max bytes. Only net.PacketConn: quic-go then reads with ReadFrom.
type smallPathConn struct {
	net.PacketConn
	max int
}

func (c smallPathConn) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		n, from, err := c.PacketConn.ReadFrom(b)
		if err != nil || n <= c.max {
			return n, from, err
		}
	}
}

// TestQUICOverLeastMTU: the handshake completes over the smallest path QUIC is for, with
// UDP payloads of 1200 bytes (RFC 9000 14). An IPv6 link with an MTU of 1280 has 1232.
func TestQUICOverLeastMTU(t *testing.T) {
	_, addr := quicNode(t, func(*Server) {})
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	tr := &quic.Transport{Conn: smallPathConn{udp, 1200}}
	defer tr.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	c, err := tr.Dial(ctx, addr, &tls.Config{ServerName: "edge.test", InsecureSkipVerify: true, NextProtos: []string{"h3"}}, nil)
	if err != nil {
		t.Fatalf("handshake: %v", err)
	}
	c.CloseWithError(0, "")
}
