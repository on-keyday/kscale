package speaker

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/on-keyday/kscale/bgp/wire"
)

// TestReadPacketRefusesCutLists: a list whose last element is cut is refused, wherever
// the list is; the generated reader alone takes most of these for the end of the list.
func TestReadPacketRefusesCutLists(t *testing.T) {
	update := func(withdrawn, attrs, nlri []byte) []byte {
		return rawMessage(byte(wire.BGPType_Update), slices.Concat([]byte{0, byte(len(withdrawn))}, withdrawn,
			[]byte{0, byte(len(attrs))}, attrs, nlri))
	}
	open := func(options ...byte) []byte {
		return rawMessage(byte(wire.BGPType_Open), append([]byte{4, 0xfb, 0xf0, 0, 9, 198, 51, 100, 1, byte(len(options))}, options...))
	}
	good := slices.Concat(attrOrigin, attrASPath, attrNextHop)
	for _, tc := range []struct {
		name string
		msg  []byte
		bad  bool
	}{
		{"NLRI", update(nil, good, []byte{24, 203, 0, 113, 24}), true},
		{"NLRI, within the prefix", update(nil, good, []byte{24, 203, 0}), true},
		{"withdrawn routes, within the prefix", update([]byte{24, 203, 0}, nil, nil), true},
		{"AS_PATH segment, between two ASes", update(nil, []byte{0x40, 2, 4, 2, 2, 0xfb, 0xf0}, nil), true},
		{"capability, within its data", open(2, 3, 200, 4, 1), true},
		{"withdrawn routes", update([]byte{24, 203, 0, 113, 24}, nil, nil), true},
		{"path attributes", update(nil, append(slices.Clone(good), 0xc0, 99, 4), nil), true},
		{"AS_PATH segment", update(nil, []byte{0x40, 2, 2, 2, 1}, nil), true},
		{"MP_REACH_NLRI", update(nil, slices.Concat([]byte{0x80, 14, 22, 0, 2, 1, 16}, nh6.AsSlice(), []byte{0, 128}), nil), true},
		{"MP_UNREACH_NLRI", update(nil, []byte{0x80, 15, 4, 0, 2, 1, 128}, nil), true},
		{"capability", open(2, 2, 200, 4), true},

		// Unusual but whole: nothing of them may be taken for cut.
		{"default route", update(nil, good, []byte{0}), false},
		{"extended length for a short attribute", update(nil, slices.Concat(good, []byte{0xd0, 99, 0, 2, 1, 2}), []byte{24, 203, 0, 113}), false},
		{"AS_PATH segment without an AS", update(nil, []byte{0x40, 2, 2, 2, 0}, nil), false},
		{"host bits set in a prefix", update(nil, good, []byte{20, 203, 0, 127}), false},
		{"unknown capability and option", open(2, 4, 200, 2, 1, 2, 1, 1, 0), false},
		{"two options, one empty", open(2, 0, 2, 2, 2, 0), false},
		{"no options", open(), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := readPacket(bytes.NewReader(tc.msg))
			var me *malformedError
			if tc.bad && !errors.As(err, &me) {
				t.Fatalf("err = %v, want a malformed message", err)
			}
			if !tc.bad && err != nil {
				t.Fatalf("err = %v, want it read", err)
			}
		})
	}
}

// dialReceiver is a peer's connection to a Receiver with AS 64496 and identifier
// 198.51.100.1.
func dialReceiver(t *testing.T) (*conn, <-chan readResult) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := NewReceiver(ReceiverConfig{LocalAS: 64496, RouterID: netip.MustParseAddr("198.51.100.1"), HoldTime: 9, Logger: quiet()})
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan struct{})
	go func() { defer close(served); r.Serve(ctx, ln) }()
	t.Cleanup(func() { cancel(); <-served })
	nc, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	t.Cleanup(func() { close(done); nc.Close() })
	return &conn{c: nc, log: quiet()}, readLoop(nc, done)
}

// receiverEstablished is dialReceiver taken to Established over eBGP.
func receiverEstablished(t *testing.T) (*conn, <-chan readResult) {
	t.Helper()
	c, msgs := dialReceiver(t)
	if err := c.send(encodeOpen(64497, 9, nh1, Families, nil)); err != nil {
		t.Fatal(err)
	}
	for _, want := range []wire.BGPType{wire.BGPType_Open, wire.BGPType_Keepalive} {
		p, err := c.next(context.Background(), msgs, 5*time.Second)
		if err != nil || p.Header.Type != want {
			t.Fatalf("got %v, %v; want %v", p.Header.Type, err, want)
		}
	}
	if err := c.send(encodeKeepalive()); err != nil {
		t.Fatal(err)
	}
	return c, msgs
}

func wantNotification(t *testing.T, c *conn, msgs <-chan readResult, code, subcode uint8, data []byte) {
	t.Helper()
	_, err := c.next(context.Background(), msgs, 5*time.Second)
	var ne *NotificationError
	if !errors.As(err, &ne) || !ne.FromPeer || ne.Code != code || ne.Subcode != subcode || !bytes.Equal(ne.Data, data) {
		t.Fatalf("got %v, want NOTIFICATION %d/%d data %x", err, code, subcode, data)
	}
}

// TestReceiverRejectsPeerWithItsOwnBGPIdentifier is the speaker's check of the same
// name from the other end.
func TestReceiverRejectsPeerWithItsOwnBGPIdentifier(t *testing.T) {
	id := netip.MustParseAddr("198.51.100.1")
	for _, tc := range []struct {
		name    string
		as      uint16
		id      netip.Addr
		rejects bool
	}{
		{"iBGP, the same identifier", 64496, id, true},
		{"eBGP, the same identifier", 64497, id, false},
		{"iBGP, another identifier", 64496, nh1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, msgs := dialReceiver(t)
			if err := c.send(encodeOpen(tc.as, 9, tc.id, Families, nil)); err != nil {
				t.Fatal(err)
			}
			if tc.rejects {
				wantNotification(t, c, msgs, 2, 3, nil)
				return
			}
			if p, err := c.next(context.Background(), msgs, 5*time.Second); err != nil || p.Header.Type != wire.BGPType_Open {
				t.Fatalf("got %v, %v; want an OPEN", p.Header.Type, err)
			}
		})
	}
}

// TestReceiverRefusesBadUpdates: what a router must not take from an UPDATE.
func TestReceiverRefusesBadUpdates(t *testing.T) {
	t.Run("NEXT_HOP is no host address", func(t *testing.T) {
		c, msgs := receiverEstablished(t)
		zero := []byte{0x40, 3, 4, 0, 0, 0, 0}
		if err := c.send(rawUpdate(attrOrigin, attrASPath, zero), nil); err != nil {
			t.Fatal(err)
		}
		wantNotification(t, c, msgs, 3, 8, zero)
	})
	t.Run("NLRI cut after a length", func(t *testing.T) {
		c, msgs := receiverEstablished(t)
		attrs := slices.Concat(attrOrigin, attrASPath, attrNextHop)
		body := slices.Concat([]byte{0, 0, 0, byte(len(attrs))}, attrs, []byte{24, 203, 0, 113, 24})
		if err := c.send(rawMessage(byte(wire.BGPType_Update), body), nil); err != nil {
			t.Fatal(err)
		}
		wantNotification(t, c, msgs, 3, 0, nil)
	})
}

func TestCheckNextHop(t *testing.T) {
	for _, tc := range []struct {
		f  Family
		nh string
		ok bool
	}{
		{IPv4Unicast, "198.51.100.11", true},
		{IPv4Unicast, "10.0.0.1", true},
		{IPv4Unicast, "0.0.0.0", false},
		{IPv4Unicast, "127.0.0.1", false},
		{IPv4Unicast, "224.0.0.5", false},
		{IPv4Unicast, "255.255.255.255", false},
		{IPv4Unicast, "169.254.0.1", false},
		{IPv4Unicast, "2001:db8::1", false},
		{IPv6Unicast, "2001:db8::1", true},
		{IPv6Unicast, "fd00::1", true},
		{IPv6Unicast, "::", false},
		{IPv6Unicast, "::1", false},
		{IPv6Unicast, "ff02::1", false},
		{IPv6Unicast, "fe80::1", false},
		{IPv6Unicast, "::ffff:198.51.100.11", false},
		{IPv6Unicast, "198.51.100.11", false},
	} {
		if err := CheckNextHop(tc.f, netip.MustParseAddr(tc.nh)); (err == nil) != tc.ok {
			t.Errorf("%v next hop %s: %v, want ok %v", tc.f, tc.nh, err, tc.ok)
		}
	}
	if CheckNextHop(IPv4Unicast, netip.Addr{}) == nil || CheckNextHop(IPv6Unicast, netip.Addr{}) == nil {
		t.Error("the zero Addr is accepted")
	}
}

// TestSetRoutesRefusesThePeerAsNextHop: RFC 4271 5.1.3.
func TestSetRoutesRefusesThePeerAsNextHop(t *testing.T) {
	sp := New(Config{Peer: "198.51.100.1:179", LocalAS: 64497, RouterID: nh1, Logger: quiet()})
	if err := sp.SetRoutes([]Route{{Prefix: p1, NextHop: netip.MustParseAddr("198.51.100.1")}}); err == nil {
		t.Fatal("accepted")
	}
	if err := sp.SetRoutes([]Route{{Prefix: p1, NextHop: nh1}}); err != nil {
		t.Fatal(err)
	}
}

func TestRedialWaits(t *testing.T) {
	const s = time.Second
	r := newRedial(5*s, 60*s)
	step := func(what string, established bool, lasted time.Duration, want ...time.Duration) {
		t.Helper()
		for i, w := range want {
			if got := r.wait(established, lasted); got != w {
				t.Fatalf("%s, wait %d: %v, want %v", what, i, got, w)
			}
		}
	}
	step("the peer cannot be reached", false, 0, 5*s, 10*s, 20*s, 40*s, 60*s, 60*s)
	step("a session after a long outage ends early", true, s, 5*s)
	step("and so do the next ones", true, s, 10*s, 20*s, 40*s, 60*s, 60*s)
	step("a session that lasted", true, 60*s, 5*s)
	step("a short one after it", true, s, 10*s)
	step("then the peer is gone", false, 0, 20*s, 40*s)
	r.pathUp()
	step("the path came back", false, 0, 5*s)
	step("a session still ends early", true, s, 20*s)
}

// TestSpeakerBacksOffFromPeerThatEndsSessions: a peer that takes every session to
// Established and ends it at once (over its prefix limit, say) is not dialed every
// RetryMin.
func TestSpeakerBacksOffFromPeerThatEndsSessions(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	sp := New(Config{Peer: ln.Addr().String(), LocalAS: 64497, PeerAS: 64496, RouterID: nh1, RetryMin: 50 * time.Millisecond, Logger: quiet()})
	ctx, cancel := context.WithCancel(context.Background())
	ran := make(chan struct{})
	go func() { defer close(ran); sp.Run(ctx) }()
	defer func() { cancel(); <-ran }()

	var dialed []time.Time
	for range 6 {
		_ = ln.(*net.TCPListener).SetDeadline(time.Now().Add(10 * time.Second))
		nc, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		dialed = append(dialed, time.Now())
		done := make(chan struct{})
		c, msgs := &conn{c: nc, log: quiet()}, readLoop(nc, done)
		_ = c.send(encodeOpen(64496, 90, netip.MustParseAddr("198.51.100.1"), Families, nil))
		_ = c.send(encodeKeepalive())
		waitFor(t, "established", func() bool { return sp.Status().Established })
		_ = c.send(encodeNotification(6, 1, nil))
		for r := range msgs { // until the speaker has closed
			if r.err != nil {
				break
			}
		}
		close(done)
		nc.Close()
	}
	// 50 + 100 + 200 + 400 + 800 ms, against 5 x 50 ms.
	if d := dialed[5].Sub(dialed[0]); d < 1550*time.Millisecond {
		t.Fatalf("6 dials within %v", d)
	}
}

// TestSpeakerDialsFromLocalAddr: the peer sees the configured address, and an address
// the node does not have is an error, not another source.
func TestSpeakerDialsFromLocalAddr(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	local := netip.MustParseAddr("127.0.0.2")
	run := func(local netip.Addr) *Speaker {
		sp := New(Config{Peer: ln.Addr().String(), LocalAddr: local, LocalAS: 64497, PeerAS: 64496, RouterID: nh1, RetryMin: time.Minute, Logger: quiet()})
		ctx, cancel := context.WithCancel(context.Background())
		ran := make(chan struct{})
		go func() { defer close(ran); sp.Run(ctx) }()
		t.Cleanup(func() { cancel(); <-ran })
		return sp
	}
	run(local)
	_ = ln.(*net.TCPListener).SetDeadline(time.Now().Add(5 * time.Second))
	nc, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()
	if got := netip.MustParseAddrPort(nc.RemoteAddr().String()).Addr(); got != local {
		t.Errorf("dialed from %v, want %v", got, local)
	}
	if _, err := io.ReadFull(nc, make([]byte, headerLen)); err != nil {
		t.Errorf("no OPEN: %v", err)
	}

	sp := run(nh1) // a documentation address
	waitFor(t, "the dial to fail", func() bool { return sp.Status().LastError != "" })
}
