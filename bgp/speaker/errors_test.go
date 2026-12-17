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

// establishWithSpeaker starts a Speaker announcing p1 (hold time 3s, so a
// KEEPALIVE every second), accepts its connection, completes the OPEN
// exchange and waits for the announcement.
func establishWithSpeaker(t *testing.T) *testRouter {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	sp := New(Config{Peer: ln.Addr().String(), LocalAS: 64497, PeerAS: 64496, RouterID: nh1, HoldTime: 3,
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
	r.send(encodeOpen(64496, 3, netip.MustParseAddr("198.51.100.1"), nil))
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
			if got, _ := fromPrefix(u.Nlri[0]); got == p1 {
				// The route set was complete: End-of-RIB follows it.
				if p := r.next(); p.Header.Type != wire.BGPType_Update || !isEndOfRIB(p.Update()) {
					t.Fatalf("after the announcement: %v, want End-of-RIB", p.Header.Type)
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
			for {
				p, err := r.c.next(context.Background(), r.msgs, 5*time.Second)
				var ne *NotificationError
				if errors.As(err, &ne) {
					if !ne.FromPeer || ne.Code != 1 || ne.Subcode != tc.subcode || !bytes.Equal(ne.Data, tc.data) {
						t.Fatalf("got %v, want NOTIFICATION 1/%d data %x", ne, tc.subcode, tc.data)
					}
					break
				}
				if err != nil {
					t.Fatalf("before any NOTIFICATION: %v", err)
				}
				if p.Header.Type != wire.BGPType_Keepalive {
					t.Fatalf("speaker sent %v", p.Header.Type)
				}
			}
			if _, err := r.c.next(context.Background(), r.msgs, 5*time.Second); !errors.Is(err, io.EOF) {
				t.Fatalf("after the NOTIFICATION: %v, want the connection closed", err)
			}
			waitFor(t, "session down", func() bool { return !r.sp.Status().Established })
		})
	}
}
