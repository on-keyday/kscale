package speaker

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/on-keyday/kscale/bgp/wire"
)

// The fixtures below are written as bytes on purpose: they are what a broken
// or unusual peer sends, which the generated writer cannot produce.

// rawMessage is a message with a correct marker and Length.
func rawMessage(typ byte, body []byte) []byte {
	n := headerLen + len(body)
	b := append(slices.Clone(marker[:]), byte(n>>8), byte(n), typ)
	return append(b, body...)
}

// rawUpdate announces 203.0.113.0/24 with the given path attributes.
func rawUpdate(attrs ...[]byte) []byte {
	a := slices.Concat(attrs...)
	body := []byte{0, 0, byte(len(a) >> 8), byte(len(a))}
	body = append(body, a...)
	return rawMessage(byte(wire.BGPType_Update), append(body, 24, 203, 0, 113))
}

var (
	attrOrigin        = []byte{0x40, 1, 1, 0}
	attrASPath        = []byte{0x40, 2, 0}
	attrNextHop       = []byte{0x40, 3, 4, 198, 51, 100, 1}
	attrNextHopLen5   = []byte{0x40, 3, 5, 198, 51, 100, 1, 0}
	attrCommunities3  = []byte{0xc0, 8, 3, 0, 1, 2}
	attrUnknownOptTra = []byte{0xc0, 99, 4, 0xde, 0xad, 0xbe, 0xef} // optional transitive, code 99
)

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func TestReadPacketHeaderErrors(t *testing.T) {
	badMarker := rawMessage(byte(wire.BGPType_Keepalive), nil)
	badMarker[3] = 0
	for _, tc := range []struct {
		name    string
		in      []byte
		subcode uint8
		data    []byte
	}{
		{"marker", badMarker, 1, nil},
		{"length below 19", append(slices.Clone(marker[:]), 0, 18, 4), 2, []byte{0, 18}},
		{"length above 4096", append(slices.Clone(marker[:]), 0x10, 0x01, 2), 2, []byte{0x10, 0x01}},
		{"unknown type", rawMessage(9, nil), 3, []byte{9}},
		// The length is checked before the type: a message too short to hold a
		// header is a bad length (1/2) whatever its type claims, even one no
		// message we know has a minimum length for.
		{"unknown type below 19", append(slices.Clone(marker[:]), 0, 18, 9), 2, []byte{0, 18}},
		{"keepalive with a body", rawMessage(byte(wire.BGPType_Keepalive), []byte{0}), 2, []byte{0, 20}},
		{"short open", rawMessage(byte(wire.BGPType_Open), make([]byte, 9)), 2, []byte{0, 28}},
		{"short update", rawMessage(byte(wire.BGPType_Update), make([]byte, 3)), 2, []byte{0, 22}},
		{"short notification", rawMessage(byte(wire.BGPType_Notification), make([]byte, 1)), 2, []byte{0, 20}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := readPacket(bytes.NewReader(tc.in))
			var ne *NotificationError
			if !errors.As(err, &ne) || ne.Code != 1 || ne.Subcode != tc.subcode || !bytes.Equal(ne.Data, tc.data) {
				t.Fatalf("err = %v, want NOTIFICATION 1/%d data %x", err, tc.subcode, tc.data)
			}
		})
	}
}

// TestReadPacketKeepsFraming: after an UPDATE the generated reader refuses,
// the next message is read from where it starts.
func TestReadPacketKeepsFraming(t *testing.T) {
	ka, err := encodeKeepalive()
	if err != nil {
		t.Fatal(err)
	}
	good := rawUpdate(attrOrigin, attrASPath, attrNextHop)
	for _, tc := range []struct {
		name string
		msg  []byte
		bad  bool
	}{
		{"fixture builder", good, false},
		{"unknown optional transitive attribute", rawUpdate(attrOrigin, attrASPath, attrNextHop, attrUnknownOptTra), false},
		{"NEXT_HOP of 5 octets", rawUpdate(attrOrigin, attrASPath, attrNextHopLen5), true},
		{"COMMUNITIES of 3 octets", rawUpdate(attrOrigin, attrASPath, attrNextHop, attrCommunities3), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := bytes.NewReader(slices.Concat(tc.msg, ka))
			p, err := readPacket(r)
			var me *malformedError
			if tc.bad {
				if !errors.As(err, &me) || me.Type != wire.BGPType_Update || !bytes.Equal(me.Msg, tc.msg) || p.Header.Type != wire.BGPType_Update {
					t.Fatalf("got %+v, %v; want a malformed UPDATE carrying the whole message", p.Header, err)
				}
			} else if err != nil || p.Header.Type != wire.BGPType_Update {
				t.Fatalf("got %+v, %v; want a readable UPDATE", p.Header, err)
			}
			p, err = readPacket(r)
			if err != nil || p.Header.Type != wire.BGPType_Keepalive {
				t.Fatalf("message after it: %+v, %v; want the KEEPALIVE", p.Header, err)
			}
		})
	}
}

// testRouter is the router's side of one session with a Speaker, driven by
// the test through the same generated reader and writer the speaker uses.
type testRouter struct {
	t    *testing.T
	c    *conn
	msgs <-chan readResult
	sp   *Speaker
}

// speakerDialing starts a Speaker announcing p1 (hold time 3s, so a
// KEEPALIVE every second) with the usual eBGP configuration, accepts its
// connection and reads the OPEN it sent.
func speakerDialing(t *testing.T) *testRouter {
	t.Helper()
	return dialingSpeaker(t, 64497, 64496, nh1)
}

// dialingSpeaker is speakerDialing with the given ASes and router id; equal
// ASes make the session an iBGP one.
func dialingSpeaker(t *testing.T, localAS, peerAS uint16, routerID netip.Addr) *testRouter {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	sp := New(Config{Peer: ln.Addr().String(), LocalAS: localAS, PeerAS: peerAS, RouterID: routerID, HoldTime: 3,
		RetryMin: time.Minute, Logger: quiet()})
	if err := sp.SetRoutes([]Route{{Prefix: p1, NextHop: nh1}}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	ran := make(chan struct{})
	go func() { defer close(ran); sp.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-ran })

	nc, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	t.Cleanup(func() { close(done); nc.Close() })
	r := &testRouter{t: t, c: &conn{c: nc, log: quiet()}, msgs: readLoop(nc, done), sp: sp}
	if p := r.next(); p.Header.Type != wire.BGPType_Open {
		t.Fatalf("first message %v, want OPEN", p.Header.Type)
	}
	return r
}

// establishWithSpeaker is speakerDialing plus the OPEN exchange and the
// announcement of p1: the session is in Established.
func establishWithSpeaker(t *testing.T) *testRouter {
	t.Helper()
	return establish(speakerDialing(t))
}

func establish(r *testRouter) *testRouter {
	r.t.Helper()
	open, err := encodeOpen(64496, 3, netip.MustParseAddr("198.51.100.1"), []Family{IPv4Unicast}, nil)
	return establishedWith(r, open, err)
}

// establishedWith is establish with the given OPEN as the answer to the
// speaker's: the exchange ends with the announcement of p1 in Established.
func establishedWith(r *testRouter, open []byte, err error) *testRouter {
	t := r.t
	t.Helper()
	r.send(open, err)
	r.send(encodeKeepalive())
	if p := r.next(); p.Header.Type != wire.BGPType_Keepalive {
		t.Fatalf("answer to OPEN %v, want KEEPALIVE", p.Header.Type)
	}
	for {
		p := r.next()
		if p.Header.Type != wire.BGPType_Update {
			continue
		}
		if u := p.Update(); len(u.Nlri) == 1 {
			if got, _ := fromPrefix(IPv4Unicast, u.Nlri[0]); got == p1 {
				// The route set was complete: End-of-RIB follows it.
				if f, ok := r.endOfRIB(); !ok || f != IPv4Unicast {
					t.Fatal("after the announcement: want the IPv4 unicast End-of-RIB")
				}
				return r
			}
		}
		t.Fatalf("unexpected UPDATE %+v", p.Update())
	}
}

func (r *testRouter) send(b []byte, err error) {
	r.t.Helper()
	if err := r.c.send(b, err); err != nil {
		r.t.Fatal(err)
	}
}

// next is the speaker's next message; a NOTIFICATION or a read error fails the
// test.
func (r *testRouter) next() wire.BGPPacket {
	r.t.Helper()
	p, err := r.c.next(context.Background(), r.msgs, 5*time.Second)
	if err != nil {
		r.t.Fatalf("from the speaker: %v", err)
	}
	return p
}

// endOfRIB reads the next message, which must be an UPDATE, and says which
// family's End-of-RIB it is, if one.
func (r *testRouter) endOfRIB() (Family, bool) {
	r.t.Helper()
	p := r.next()
	if p.Header.Type != wire.BGPType_Update {
		r.t.Fatalf("speaker sent %v, want an UPDATE", p.Header.Type)
	}
	return endOfRIBOf(p.Update())
}

// drain: read whatever the speaker has already sent, which must be KEEPALIVEs.
// It does not wait for one, so a session that sends nothing is not a failure.
func (r *testRouter) drain() {
	r.t.Helper()
	for {
		select {
		case res := <-r.msgs:
			if res.err != nil {
				r.t.Fatalf("from the speaker: %v", res.err)
			}
			if res.pkt.Header.Type != wire.BGPType_Keepalive {
				r.t.Fatalf("speaker sent %v, want only KEEPALIVEs", res.pkt.Header.Type)
			}
		default:
			return
		}
	}
}

// expectNotification waits for the speaker to send NOTIFICATION code/subcode
// with data and close the connection, which is what a header or an FSM error
// must end in. KEEPALIVEs before it are the speaker's own and allowed.
func (r *testRouter) expectNotification(code, subcode uint8, data []byte) {
	r.t.Helper()
	for {
		p, err := r.c.next(context.Background(), r.msgs, 5*time.Second)
		var ne *NotificationError
		if errors.As(err, &ne) {
			if !ne.FromPeer || ne.Code != code || ne.Subcode != subcode || !bytes.Equal(ne.Data, data) {
				r.t.Fatalf("got %v, want NOTIFICATION %d/%d data %x", ne, code, subcode, data)
			}
			break
		}
		if err != nil {
			r.t.Fatalf("before any NOTIFICATION: %v", err)
		}
		if p.Header.Type != wire.BGPType_Keepalive {
			r.t.Fatalf("speaker sent %v, want a KEEPALIVE or a NOTIFICATION", p.Header.Type)
		}
	}
	if _, err := r.c.next(context.Background(), r.msgs, 5*time.Second); !errors.Is(err, io.EOF) {
		r.t.Fatalf("after the NOTIFICATION: %v, want the connection closed", err)
	}
	waitFor(r.t, "session down", func() bool { return !r.sp.Status().Established })
}

// TestSpeakerKeepsSessionOverUnreadableUpdates: UPDATEs the generated reader
// refuses, and one with an attribute it does not know, leave the session in
// Established: KEEPALIVEs go on, nothing is withdrawn, and the refused ones
// are counted.
func TestSpeakerKeepsSessionOverUnreadableUpdates(t *testing.T) {
	r := establishWithSpeaker(t)
	r.send(rawUpdate(attrOrigin, attrASPath, attrNextHopLen5), nil)
	r.send(rawUpdate(attrOrigin, attrASPath, attrNextHop, attrCommunities3), nil)
	r.send(rawUpdate(attrOrigin, attrASPath, attrNextHop, attrUnknownOptTra), nil)
	r.send(encodeKeepalive())

	// Two KEEPALIVEs (one per second) prove the session outlived the UPDATEs.
	// Each is answered, so the speaker's hold timer never comes near expiry.
	for keepalives := 0; keepalives < 2; {
		switch p := r.next(); p.Header.Type {
		case wire.BGPType_Keepalive:
			keepalives++
			r.send(encodeKeepalive())
		default:
			t.Fatalf("speaker sent %v, want only KEEPALIVEs (our route stays announced)", p.Header.Type)
		}
	}
	st := r.sp.Status()
	if !st.Established || !slices.Equal(st.Advertised, []netip.Prefix{p1}) || st.UpdatesDiscarded != 2 || st.LastDiscard == "" {
		t.Fatalf("status %+v; want established, advertising %v, 2 UPDATEs discarded", st, p1)
	}
}

// TestSpeakerHoldTimerOutlivesOnlyUnreadableUpdates: the router sends nothing
// but UPDATEs the generated reader refuses, one per second, and never answers
// the speaker's KEEPALIVEs. The speaker's hold timer is restarted by every
// message it receives (RFC 4271 4.2), a discarded one included; its own
// KEEPALIVEs do not restart it. Without that the session would end at the 3s
// hold timer before the fifth UPDATE.
func TestSpeakerHoldTimerOutlivesOnlyUnreadableUpdates(t *testing.T) {
	r := establishWithSpeaker(t)
	bad := rawUpdate(attrOrigin, attrASPath, attrNextHopLen5)
	for range 5 {
		r.send(bad, nil)
		time.Sleep(time.Second)
		r.drain() // the speaker's own KEEPALIVEs; nothing else may come
	}
	st := r.sp.Status()
	if !st.Established || !slices.Equal(st.Advertised, []netip.Prefix{p1}) || st.UpdatesDiscarded != 5 || st.LastDiscard == "" {
		t.Fatalf("status %+v; want established, advertising %v, 5 UPDATEs discarded", st, p1)
	}
}

// openTruncatedOptions is an OPEN whose optional-parameters length claims 255
// octets with none following. The header is sound and Length matches the
// octets sent, so readPacket reads the whole message: it is the generated
// reader that runs out, which makes it a *malformedError.
var openTruncatedOptions = rawMessage(byte(wire.BGPType_Open),
	[]byte{4, 0, 0xf0, 0, 3, 198, 51, 100, 1, 0xff}) // version 4, AS 240, hold 3, id, optlen 255

// TestSpeakerNotifiesUnreadableOpen: an OPEN the generated reader refuses ends
// the session, since no session can be built from it: the unspecific OPEN
// message error while the speaker waits for the peer's OPEN (RFC 4271 4.5),
// and an FSM error when an OPEN arrives in Established, where none is expected.
func TestSpeakerNotifiesUnreadableOpen(t *testing.T) {
	t.Run("before Established", func(t *testing.T) {
		r := speakerDialing(t)
		r.send(openTruncatedOptions, nil)
		r.expectNotification(2, 0, nil)
	})
	t.Run("in Established", func(t *testing.T) {
		r := establishWithSpeaker(t)
		r.send(openTruncatedOptions, nil)
		r.expectNotification(5, 0, nil)
	})
}

// TestSpeakerNotifiesHeaderErrors: a header error leaves no way to find the
// next message; the speaker sends the NOTIFICATION RFC 4271 6.1 asks for and
// ends the session.
func TestSpeakerNotifiesHeaderErrors(t *testing.T) {
	badMarker := rawMessage(byte(wire.BGPType_Keepalive), nil)
	badMarker[0] = 0
	for _, tc := range []struct {
		name    string
		in      []byte
		subcode uint8
		data    []byte
	}{
		{"marker", badMarker, 1, nil},
		{"length above 4096", append(slices.Clone(marker[:]), 0x10, 0x01, 2), 2, []byte{0x10, 0x01}},
		{"unknown type", rawMessage(9, nil), 3, []byte{9}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := establishWithSpeaker(t)
			r.send(tc.in, nil)
			r.expectNotification(1, tc.subcode, tc.data)
		})
	}
}

// TestSpeakerRejectsPeerWithItsOwnBGPIdentifier: a peer whose OPEN carries the
// speaker's own BGP identifier ends the session with Bad BGP Identifier (2/3)
// in iBGP, where one identifier is the AS's loop detector and the session
// would make our announcements look like the peer's own to the rest of the AS
// (RFC 4271 6.2, RFC 6286 2.2). The same identifier passes when the ASes
// differ: every AS names its own speakers.
func TestSpeakerRejectsPeerWithItsOwnBGPIdentifier(t *testing.T) {
	ourID := netip.MustParseAddr("198.51.100.1") // nh1 is another identifier
	for _, tc := range []struct {
		name    string
		localAS uint16
		peerAS  uint16
		speaker netip.Addr // the speaker's router id
		peer    netip.Addr // the identifier in the peer's OPEN
		rejects bool
	}{
		{"iBGP, the peer's identifier is ours", 64496, 64496, ourID, ourID, true},
		{"eBGP, the peer's identifier is ours", 64497, 64496, ourID, ourID, false},
		{"iBGP, the peer's identifier is another", 64496, 64496, ourID, nh1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			open, err := encodeOpen(tc.peerAS, 3, tc.peer, []Family{IPv4Unicast}, nil)
			if err != nil {
				t.Fatal(err)
			}
			r := dialingSpeaker(t, tc.localAS, tc.peerAS, tc.speaker)
			if tc.rejects {
				r.send(open, err)
				r.expectNotification(2, 3, nil)
				return
			}
			establishedWith(r, open, err)
			if st := r.sp.Status(); !st.Established || !slices.Equal(st.Advertised, []netip.Prefix{p1}) {
				t.Fatalf("status %+v; want established, advertising %v", st, p1)
			}
		})
	}
}

// TestPathDownEndsSession: a failed path (BFD) ends the session with Cease / BFD Down
// (RFC 9384) at once, and one reported before the session is not about it.
func TestPathDownEndsSession(t *testing.T) {
	r := speakerDialing(t)
	r.sp.PathDown("an earlier path")
	r = establish(r)
	r.drain()
	r.sp.PathDown("bfd: down")
	r.expectNotification(6, 10, nil)
	waitFor(t, "the reason in the status", func() bool { return strings.Contains(r.sp.Status().LastError, "bfd: down") })
}

// TestPathUpRedials: a speaker that waits out its backoff (a minute here) dials when the
// path is reported up.
func TestPathUpRedials(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	sp := New(Config{Peer: ln.Addr().String(), LocalAS: 64497, PeerAS: 64496, RouterID: nh1, RetryMin: time.Minute, Logger: quiet()})
	ctx, cancel := context.WithCancel(context.Background())
	ran := make(chan struct{})
	go func() { defer close(ran); sp.Run(ctx) }()
	defer func() { cancel(); <-ran }()
	for range 3 {
		_ = ln.(*net.TCPListener).SetDeadline(time.Now().Add(5 * time.Second))
		c, err := ln.Accept()
		if err != nil {
			t.Fatalf("not dialed: %v", err)
		}
		c.Close()
		sp.PathUp()
	}
}

func TestCheckBFD(t *testing.T) {
	for _, tc := range []struct {
		interval, mult uint32
		ok             bool
	}{
		{0, 0, true}, {100, 0, true}, {10000, 255, true}, {300, 2, true},
		{0, 3, false}, {99, 3, false}, {10001, 3, false}, {300, 1, false}, {300, 256, false},
	} {
		if err := CheckBFD(tc.interval, tc.mult); (err == nil) != tc.ok {
			t.Errorf("CheckBFD(%d, %d) = %v, want ok %v", tc.interval, tc.mult, err, tc.ok)
		}
	}
}
