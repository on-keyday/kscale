package server

import (
	"log/slog"
	"net"
	"testing"
	"time"

	"golang.org/x/net/ipv4"
)

// ReadBatch hands each datagram it read, cut to its length, to observe before
// returning it (the request log reads QUIC Initials there).
func TestObservedPacketConnObserves(t *testing.T) {
	c, err := ListenObservedPacketConn("udp", "127.0.0.1:0", slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	var from net.Addr
	var got []byte
	c.observe = func(remote net.Addr, b []byte) { from, got = remote, append([]byte(nil), b...) }

	snd, err := net.Dial("udp", c.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer snd.Close()
	if _, err := snd.Write([]byte{0xc0, 0, 0, 0, 1}); err != nil {
		t.Fatal(err)
	}
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	ms := []ipv4.Message{{Buffers: [][]byte{make([]byte, 1500)}}}
	n, err := c.ReadBatch(ms, 0)
	if err != nil || n != 1 {
		t.Fatalf("ReadBatch n=%d err=%v", n, err)
	}
	if string(got) != "\xc0\x00\x00\x00\x01" || from == nil || from.String() != snd.LocalAddr().String() {
		t.Fatalf("observed %x from %v", got, from)
	}
}
