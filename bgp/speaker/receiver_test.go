package speaker

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"testing"
	"time"
)

// TestReceiverDropsSilentPeerAtHoldExpiry: a peer that stops sending without a
// Cease (a crashed node, a cut link) loses its routes when the hold timer
// expires. Takes the 3-second minimum hold time.
func TestReceiverDropsSilentPeerAtHoldExpiry(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := NewReceiver(ReceiverConfig{LocalAS: 64496, RouterID: netip.MustParseAddr("198.51.100.1"), HoldTime: 3,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- r.Serve(ctx, ln) }()
	defer func() { cancel(); <-done }()

	// A peer driven by hand: OPEN, KEEPALIVE, one UPDATE, then silence.
	nc, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()
	go io.Copy(io.Discard, nc) // read the receiver's OPEN and KEEPALIVEs
	c := &conn{c: nc}
	if err := c.send(encodeOpen(64497, 3, nh1, Families, nil)); err != nil {
		t.Fatal(err)
	}
	if err := c.send(encodeKeepalive()); err != nil {
		t.Fatal(err)
	}
	msgs, _, _, err := encodeDiff(nil, map[netip.Prefix]Route{p1: {Prefix: p1, NextHop: nh1}}, 64497, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.send(msgs[0], nil); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	waitFor(t, "route learned", func() bool { return len(r.NextHops(p1)) == 1 })
	waitFor(t, "route dropped at hold expiry", func() bool { return len(r.Prefixes()) == 0 && r.Established() == 0 })
	if el := time.Since(start); el < 2*time.Second {
		t.Fatalf("dropped after %v, before the 3s hold timer could expire", el)
	}
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for: %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
