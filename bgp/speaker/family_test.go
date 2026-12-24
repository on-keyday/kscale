package speaker

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/on-keyday/kscale/bgp/wire"
)

var (
	v6a = netip.MustParsePrefix("2001:db8::10/128")
	v6b = netip.MustParsePrefix("2001:db8::11/128")
	nh6 = netip.MustParseAddr("2001:db8:1::11")
)

func bothFamilies(v4 []netip.Prefix, v6 ...netip.Prefix) []Route {
	out := routes(v4...)
	for _, p := range v6 {
		out = append(out, Route{Prefix: p, NextHop: nh6, MED: 7})
	}
	return out
}

// TestIPv6UpdateBytes pins the encoding of the IPv6 unicast messages to the
// octets RFC 4760 3 and 4, RFC 2545 3 and RFC 4724 2 give, independently of the
// reader the other tests use.
func TestIPv6UpdateBytes(t *testing.T) {
	prefix := append([]byte{128}, v6a.Addr().AsSlice()...)
	reach := slices.Concat([]byte{0x80, 14, 38, 0, 2, 1, 16}, nh6.AsSlice(), []byte{0}, prefix)
	origin, asPath, med := []byte{0x40, 1, 1, 0}, []byte{0x40, 2, 4, 2, 1, 0xfb, 0xf1}, []byte{0x80, 4, 4, 0, 0, 0, 7}
	update := func(attrs ...[]byte) []byte {
		a := slices.Concat(attrs...)
		return rawMessage(byte(wire.BGPType_Update), slices.Concat([]byte{0, 0, 0, byte(len(a))}, a))
	}
	check := func(what string, got []byte, err error, want []byte) {
		t.Helper()
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("%s:\n got %x (%v)\nwant %x", what, got, err, want)
		}
	}
	got, err := encodeAnnounce(IPv6Unicast, []netip.Prefix{v6a}, updateAttrs{localAS: 64497, nextHop: nh6, med: 7})
	check("announce: MP_REACH_NLRI first, no NEXT_HOP", got, err, update(reach, origin, asPath, med))
	got, err = encodeWithdraw(IPv6Unicast, []netip.Prefix{v6a})
	check("withdraw: MP_UNREACH_NLRI alone", got, err, update(slices.Concat([]byte{0x80, 15, 20, 0, 2, 1}, prefix)))
	got, err = encodeEndOfRIB(IPv6Unicast)
	check("End-of-RIB", got, err, update([]byte{0x80, 15, 3, 0, 2, 1}))
}

// TestIPv4UpdateBytes pins the encoding of the IPv4 unicast messages to the octets
// RFC 4271 4.3 and 5.1 and RFC 4724 2 give: prefixes in the UPDATE's own fields, a
// NEXT_HOP, no multiprotocol attribute.
func TestIPv4UpdateBytes(t *testing.T) {
	host, wide := netip.MustParsePrefix("203.0.113.10/32"), netip.MustParsePrefix("198.51.100.0/22")
	hostBytes, wideBytes := []byte{32, 203, 0, 113, 10}, []byte{22, 198, 51, 100}
	origin, asPath, emptyPath := []byte{0x40, 1, 1, 0}, []byte{0x40, 2, 4, 2, 1, 0xfb, 0xf1}, []byte{0x40, 2, 0}
	nextHop, med, localPref := []byte{0x40, 3, 4, 198, 51, 100, 11}, []byte{0x80, 4, 4, 0, 1, 0x11, 0x70}, []byte{0x40, 5, 4, 0, 0, 0, 100}
	update := func(withdrawn, attrs, nlri []byte) []byte {
		return rawMessage(2, slices.Concat([]byte{0, byte(len(withdrawn))}, withdrawn, []byte{0, byte(len(attrs))}, attrs, nlri))
	}
	attrs := updateAttrs{localAS: 64497, nextHop: netip.MustParseAddr("198.51.100.11"), med: 70000}
	ibgp := attrs
	ibgp.ibgp = true
	both := []netip.Prefix{host, wide}
	for _, tc := range []struct {
		what   string
		encode func() ([]byte, error)
		want   []byte
	}{
		{"announce, eBGP", func() ([]byte, error) { return encodeAnnounce(IPv4Unicast, both, attrs) },
			update(nil, slices.Concat(origin, asPath, nextHop, med), slices.Concat(hostBytes, wideBytes))},
		{"announce, iBGP", func() ([]byte, error) { return encodeAnnounce(IPv4Unicast, both[:1], ibgp) },
			update(nil, slices.Concat(origin, emptyPath, nextHop, med, localPref), hostBytes)},
		{"withdraw", func() ([]byte, error) { return encodeWithdraw(IPv4Unicast, both) },
			update(slices.Concat(hostBytes, wideBytes), nil, nil)},
		{"End-of-RIB", func() ([]byte, error) { return encodeEndOfRIB(IPv4Unicast) }, update(nil, nil, nil)},
	} {
		if got, err := tc.encode(); err != nil || !bytes.Equal(got, tc.want) {
			t.Errorf("%s:\n got %x (%v)\nwant %x", tc.what, got, err, tc.want)
		}
	}
}

// TestEncodeDiffKeepsFamiliesApart: no UPDATE mixes families, or announcing and
// withdrawing (RFC 7606 5.1), and large IPv6 sets are split under 4096 octets.
func TestEncodeDiffKeepsFamiliesApart(t *testing.T) {
	have := map[netip.Prefix]Route{p1: {Prefix: p1, NextHop: nh1}, v6a: {Prefix: v6a, NextHop: nh6}}
	want := map[netip.Prefix]Route{p2: {Prefix: p2, NextHop: nh1}}
	for i := range 450 {
		a := v6b.Addr().As16()
		a[12], a[13] = byte(i>>8), byte(i)
		p := netip.PrefixFrom(netip.AddrFrom16(a), 128)
		want[p] = Route{Prefix: p, NextHop: nh6}
	}
	msgs, add, del, err := encodeDiff(have, want, 64497, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(add) != 451 || !slices.Equal(del, []netip.Prefix{p1, v6a}) || len(msgs) != 2+1+3 {
		t.Fatalf("%d messages, %d announced, %v withdrawn; want 6, 451, both old prefixes", len(msgs), len(add), del)
	}
	n := 0
	for _, m := range msgs {
		p, err := readPacket(bytes.NewReader(m))
		if err != nil {
			t.Fatalf("%d octets: %v", len(m), err)
		}
		u, fields := p.Update(), 0
		if len(u.WithdrawnRoutes.Data) > 0 {
			fields++
		}
		if len(u.Nlri) > 0 {
			fields++
		}
		for i := range u.PathAttr.Data {
			if mp := u.PathAttr.Data[i].MpReachNlri(); mp != nil {
				fields++
				n += len(mp.Nlri)
			}
			if u.PathAttr.Data[i].MpUnreachNlri() != nil {
				fields++
			}
		}
		if fields != 1 {
			t.Errorf("an UPDATE with %d of withdrawn / NLRI / MP_REACH / MP_UNREACH, want 1", fields)
		}
	}
	if n != 450 {
		t.Errorf("%d IPv6 prefixes read back, want 450", n)
	}
}

// TestIPv6OverOneSession: speaker and receiver agree on both families; the /128
// arrives with its own next hop and MED, is withdrawn, and leaves the IPv4 route
// alone.
func TestIPv6OverOneSession(t *testing.T) {
	r, peer := startPlainReceiver(t)
	sp, _ := runSpeaker(t, peer, 0, nil)
	if err := sp.SetRoutes(bothFamilies([]netip.Prefix{p1}, v6a, v6b)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "three routes", func() bool { return slices.Equal(r.Prefixes(), []netip.Prefix{p1, v6a, v6b}) })
	if ps := r.Paths(v6a); len(ps) != 1 || ps[0].NextHop != nh6 || ps[0].MED != 7 {
		t.Fatalf("IPv6 path %+v, want via %v MED 7", ps, nh6)
	}
	if nh := r.NextHops(p1); !slices.Equal(nh, []netip.Addr{nh1}) {
		t.Fatalf("IPv4 next hops %v", nh)
	}
	waitFor(t, "status", func() bool {
		st := sp.Status()
		return st.EndOfRIBSent && slices.Equal(st.Advertised, []netip.Prefix{p1, v6a, v6b}) && len(st.NotOffered) == 0
	})
	if err := sp.SetRoutes(bothFamilies([]netip.Prefix{p1}, v6b)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "one /128 withdrawn", func() bool { return slices.Equal(r.Prefixes(), []netip.Prefix{p1, v6b}) })
	if r.Established() != 1 {
		t.Fatal("the session did not survive")
	}
}

// TestPeerWithoutIPv6: a peer that does not offer IPv6 unicast (by naming IPv4
// alone, or with no Multiprotocol capability at all) is sent nothing of it: the
// IPv4 route and End-of-RIB go out, the IPv6 route is reported as not offered.
// A peer that offers IPv6 alone gets that alone.
func TestPeerWithoutIPv6(t *testing.T) {
	for _, tc := range []struct {
		name     string
		offer    []Family
		sent     Family
		adv, not netip.Prefix
	}{
		{"IPv4 alone", []Family{IPv4Unicast}, IPv4Unicast, p1, v6a},
		{"no multiprotocol capability", nil, IPv4Unicast, p1, v6a},
		{"IPv6 alone", []Family{IPv6Unicast}, IPv6Unicast, v6a, p1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := speakerDialing(t)
			if err := r.sp.SetRoutes(bothFamilies([]netip.Prefix{p1}, v6a)); err != nil {
				t.Fatal(err)
			}
			r.send(encodeOpen(64496, 3, netip.MustParseAddr("198.51.100.1"), tc.offer, nil))
			r.send(encodeKeepalive())
			if p := r.next(); p.Header.Type != wire.BGPType_Keepalive {
				t.Fatalf("answer to OPEN %v", p.Header.Type)
			}
			p := r.next()
			u := p.Update()
			if u == nil || (len(u.Nlri) == 1) != (tc.sent == IPv4Unicast) {
				t.Fatalf("first UPDATE %+v, want the %v route", u, tc.sent)
			}
			if f, ok := r.endOfRIB(); !ok || f != tc.sent {
				t.Fatalf("End-of-RIB %v %v, want %v", f, ok, tc.sent)
			}
			// Nothing but KEEPALIVEs after it.
			for range 2 {
				if p := r.next(); p.Header.Type != wire.BGPType_Keepalive {
					t.Fatalf("speaker sent %v, want only KEEPALIVEs", p.Header.Type)
				}
				r.send(encodeKeepalive())
			}
			st := r.sp.Status()
			if !st.Established || !st.EndOfRIBSent || !slices.Equal(st.Advertised, []netip.Prefix{tc.adv}) || !slices.Equal(st.NotOffered, []netip.Prefix{tc.not}) {
				t.Fatalf("status %+v; want %v advertised, %v not offered", st, tc.adv, tc.not)
			}
		})
	}
}

// TestReceiverIPv4Only: the receiver standing in for a router without IPv6
// unicast learns the IPv4 route only.
func TestReceiverIPv4Only(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := NewReceiver(ReceiverConfig{LocalAS: 64496, RouterID: netip.MustParseAddr("198.51.100.1"), HoldTime: 9, Logger: quiet(), IPv4Only: true})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- r.Serve(ctx, ln) }()
	t.Cleanup(func() { cancel(); <-done })
	sp, _ := runSpeaker(t, ln.Addr().String(), 0, nil)
	if err := sp.SetRoutes(bothFamilies([]netip.Prefix{p1}, v6a)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "End-of-RIB", func() bool { return sp.Status().EndOfRIBSent && len(r.Prefixes()) > 0 })
	if got, st := r.Prefixes(), sp.Status(); !slices.Equal(got, []netip.Prefix{p1}) || !slices.Equal(st.NotOffered, []netip.Prefix{v6a}) {
		t.Fatalf("router has %v, status %+v", got, st)
	}
}

// TestGracefulRestartPerFamily: over a restart each family's stale routes wait
// for that family's End-of-RIB.
func TestGracefulRestartPerFamily(t *testing.T) {
	r, peer := startHelper(t, time.Minute)
	fw := &forwarding{}
	fw.kept.Store(true)
	sp, stop := runSpeaker(t, peer, 30, fw)
	if err := sp.SetRoutes(bothFamilies([]netip.Prefix{p1}, v6a)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "routes", func() bool { return len(r.Prefixes()) == 2 && sp.Status().EndOfRIBSent })
	stop(ErrRestart)
	waitFor(t, "session gone", func() bool { return r.Established() == 0 })
	if got := staleOf(t, r); !sameStale(got, map[netip.Prefix]bool{p1: true, v6a: true}) {
		t.Fatalf("after the restart close: %v; want both stale", got)
	}

	sp2, _ := runSpeaker(t, peer, 30, fw)
	if err := sp2.SetPendingRoutes(nil, IPv6Unicast); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "IPv4 End-of-RIB deletes p1 alone", func() bool { return sameStale(staleOf(t, r), map[netip.Prefix]bool{v6a: true}) })
	// Two more changes, each seen at the router: a wrong IPv6 End-of-RIB goes out with a
	// change, so one sent up to the first has arrived before the second.
	for _, rs := range [][]Route{routes(p2), nil} {
		if err := sp2.SetPendingRoutes(rs, IPv6Unicast); err != nil {
			t.Fatal(err)
		}
		waitFor(t, "the change", func() bool { return len(r.Paths(p2)) == len(rs) })
	}
	if got := staleOf(t, r); !sameStale(got, map[netip.Prefix]bool{v6a: true}) || sp2.Status().EndOfRIBSent {
		t.Fatalf("IPv6 End-of-RIB held: %v, sent %v", got, sp2.Status().EndOfRIBSent)
	}
	if err := sp2.SetRoutes(nil); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "IPv6 End-of-RIB deletes the /128", func() bool { return len(r.Prefixes()) == 0 && sp2.Status().EndOfRIBSent })
}

// TestReceiverMPErrors: what the receiver takes and refuses in MP attributes.
func TestReceiverMPErrors(t *testing.T) {
	r := NewReceiver(ReceiverConfig{Logger: quiet()})
	r.sessions[1] = map[netip.Prefix]Path{}
	reach := func(nh []byte, bits uint8) wire.PathAttribute {
		m := wire.MPReachNLRI{Afi: 2, Safi: 1, Nlri: []wire.Prefix{{PrefixLen: bits, Prefix: v6a.Addr().AsSlice()}}}
		m.SetNextHop(nh)
		a, err := attr(wire.AttributeCode_MP_REACH_NLRI, true, false, 0, func(a *wire.PathAttribute) bool { return a.SetMpReachNlri(m) })
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	global := nh6.AsSlice()
	withLinkLocal := append(slices.Clone(global), netip.MustParseAddr("fe80::1").AsSlice()...)
	for _, tc := range []struct {
		name     string
		attrs    []wire.PathAttribute
		families familySet
		subcode  uint8 // 0: taken
		learned  bool
	}{
		{"global next hop", []wire.PathAttribute{reach(global, 128)}, setOf(Families...), 0, true},
		{"global and link-local next hop", []wire.PathAttribute{reach(withLinkLocal, 128)}, setOf(Families...), 0, true},
		{"family not carried", []wire.PathAttribute{reach(global, 128)}, setOf(IPv4Unicast), 0, false},
		{"next hop of 4 octets", []wire.PathAttribute{reach(global[:4], 128)}, setOf(Families...), 9, false},
		{"prefix length 129", []wire.PathAttribute{reach(global, 129)}, setOf(Families...), 10, false},
		{"MP_REACH_NLRI twice", []wire.PathAttribute{reach(global, 128), reach(global, 128)}, setOf(Families...), 1, false},
	} {
		clear(r.sessions[1])
		err := r.apply(1, 64497, nh1, tc.families, &wire.Update{PathAttr: wire.PathAttributes{Data: tc.attrs}})
		var ne *NotificationError
		if tc.subcode == 0 && err != nil || tc.subcode != 0 && (!errors.As(err, &ne) || ne.Code != 3 || ne.Subcode != tc.subcode) {
			t.Errorf("%s: err = %v, want subcode %d", tc.name, err, tc.subcode)
		}
		if got := r.NextHops(v6a); (len(got) == 1 && got[0] == nh6) != tc.learned {
			t.Errorf("%s: next hops %v, learned want %v", tc.name, got, tc.learned)
		}
	}
}
