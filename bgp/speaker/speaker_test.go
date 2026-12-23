package speaker

import (
	"bytes"
	"net/netip"
	"slices"
	"testing"

	"github.com/on-keyday/kscale/bgp/wire"
)

var (
	p1  = netip.MustParsePrefix("203.0.113.10/32")
	p2  = netip.MustParsePrefix("203.0.113.11/32")
	nh1 = netip.MustParseAddr("198.51.100.11")
	nh2 = netip.MustParseAddr("198.51.100.12")
)

// decoded is one UPDATE as the generated reader sees it.
type decoded struct {
	withdrawn, nlri []netip.Prefix
	nextHop         netip.Addr
	med             uint32
	hasMED          bool
	asPath          []uint16
}

func decodeUpdate(t *testing.T, b []byte) decoded {
	t.Helper()
	var p wire.BGPPacket
	if err := p.Read(bytes.NewReader(b)); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if p.Header.Type != wire.BGPType_Update || int(p.Header.Length) != len(b) {
		t.Fatalf("header %+v for %d bytes", p.Header, len(b))
	}
	u := p.Update()
	var d decoded
	for _, w := range u.WithdrawnRoutes.Data {
		pp, err := fromPrefix(IPv4Unicast, w)
		if err != nil {
			t.Fatal(err)
		}
		d.withdrawn = append(d.withdrawn, pp)
	}
	for _, w := range u.Nlri {
		pp, err := fromPrefix(IPv4Unicast, w)
		if err != nil {
			t.Fatal(err)
		}
		d.nlri = append(d.nlri, pp)
	}
	for i := range u.PathAttr.Data {
		a := &u.PathAttr.Data[i]
		if nh := a.NextHop(); nh != nil {
			d.nextHop = netip.AddrFrom4(*nh)
		}
		if med := a.MultiExitDisc(); med != nil {
			d.med, d.hasMED = *med, true
			if !a.Type.Optional() || a.Type.Transitive() {
				t.Errorf("MED flags: optional=%v transitive=%v, want optional non-transitive", a.Type.Optional(), a.Type.Transitive())
			}
		}
		if ap := a.AsPath(); ap != nil {
			for _, s := range ap.Segments {
				d.asPath = append(d.asPath, s.Data...)
			}
		}
	}
	return d
}

func TestEncodeDiff(t *testing.T) {
	have := map[netip.Prefix]Route{}
	want := map[netip.Prefix]Route{
		p1: {Prefix: p1, NextHop: nh1, MED: 0},
		p2: {Prefix: p2, NextHop: nh2, MED: 10},
	}
	msgs, add, del, err := encodeDiff(have, want, 64497, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 2 || !slices.Equal(add, []netip.Prefix{p1, p2}) || len(del) != 0 {
		t.Fatalf("first diff: %d msgs add %v del %v; want one UPDATE per (next hop, MED)", len(msgs), add, del)
	}
	u := decodeUpdate(t, msgs[0])
	if !slices.Equal(u.nlri, []netip.Prefix{p1}) || u.nextHop != nh1 || !u.hasMED || u.med != 0 || !slices.Equal(u.asPath, []uint16{64497}) {
		t.Fatalf("first UPDATE = %+v", u)
	}
	u = decodeUpdate(t, msgs[1])
	if !slices.Equal(u.nlri, []netip.Prefix{p2}) || u.nextHop != nh2 || u.med != 10 {
		t.Fatalf("second UPDATE = %+v", u)
	}

	// Unchanged: nothing to send.
	if msgs, _, _, _ := encodeDiff(want, want, 64497, false); len(msgs) != 0 {
		t.Fatalf("no change sent %d messages", len(msgs))
	}

	// p1 moves to another next hop (re-announced, not withdrawn); p2 goes.
	next := map[netip.Prefix]Route{p1: {Prefix: p1, NextHop: nh2, MED: 0}}
	msgs, add, del, err = encodeDiff(want, next, 64497, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 2 || !slices.Equal(add, []netip.Prefix{p1}) || !slices.Equal(del, []netip.Prefix{p2}) {
		t.Fatalf("second diff: %d msgs add %v del %v", len(msgs), add, del)
	}
	u = decodeUpdate(t, msgs[0])
	if !slices.Equal(u.withdrawn, []netip.Prefix{p2}) || len(u.nlri) != 0 || u.nextHop.IsValid() {
		t.Fatalf("withdraw UPDATE = %+v (a withdraw-only UPDATE carries no attributes)", u)
	}
	u = decodeUpdate(t, msgs[1])
	if !slices.Equal(u.nlri, []netip.Prefix{p1}) || u.nextHop != nh2 {
		t.Fatalf("re-announce UPDATE = %+v", u)
	}
}

func TestEncodeDiffSplitsLargeSets(t *testing.T) {
	want := map[netip.Prefix]Route{}
	for i := range 1200 {
		p := netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i >> 8), byte(i), 0}), 24)
		want[p] = Route{Prefix: p, NextHop: nh1}
	}
	msgs, add, _, err := encodeDiff(nil, want, 64497, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(add) != 1200 || len(msgs) != 3 {
		t.Fatalf("%d prefixes in %d messages, want 1200 in 3", len(add), len(msgs))
	}
	n := 0
	for _, m := range msgs {
		if len(m) > 4096 {
			t.Fatalf("UPDATE of %d bytes", len(m))
		}
		n += len(decodeUpdate(t, m).nlri)
	}
	if n != 1200 {
		t.Fatalf("decoded %d prefixes", n)
	}
}

func TestSetRoutesRefusesMixedFamilies(t *testing.T) {
	s := New(Config{})
	if err := s.SetRoutes([]Route{{Prefix: netip.MustParsePrefix("2001:db8::/64"), NextHop: nh1}}); err == nil {
		t.Fatal("IPv6 prefix with an IPv4 next hop accepted")
	}
	if err := s.SetRoutes([]Route{{Prefix: p1, NextHop: netip.MustParseAddr("2001:db8::1")}}); err == nil {
		t.Fatal("IPv4 prefix with an IPv6 next hop accepted")
	}
	for _, nh := range []string{"fe80::1", "::ffff:198.51.100.1", "::1", "::"} {
		if err := s.SetRoutes([]Route{{Prefix: v6a, NextHop: netip.MustParseAddr(nh)}}); err == nil {
			t.Errorf("IPv6 next hop %s accepted: not a global address", nh)
		}
	}
	if err := s.SetRoutes([]Route{{Prefix: netip.PrefixFrom(netip.MustParseAddr("::ffff:203.0.113.10"), 128), NextHop: nh6}}); err == nil {
		t.Error("IPv4-mapped prefix accepted")
	}
	if err := s.SetRoutes([]Route{{Prefix: netip.MustParsePrefix("203.0.113.10/24"), NextHop: nh1}}); err != nil {
		t.Fatal(err)
	}
	if want, _, _ := s.wanted(setOf(Families...)); want[netip.MustParsePrefix("203.0.113.0/24")] == (Route{}) {
		t.Fatalf("prefix not masked: %v", want)
	}
}
