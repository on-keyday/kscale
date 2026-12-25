package main

import (
	"net"
	"net/netip"
	"slices"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func TestNodeNets(t *testing.T) {
	cidr := func(s string) *net.IPNet {
		p := netip.MustParsePrefix(s)
		return &net.IPNet{IP: p.Addr().AsSlice(), Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen())}
	}
	gw := net.ParseIP("fe80::1")
	onLink := func(s string) netlink.Route { return netlink.Route{Dst: cidr(s), Type: unix.RTN_UNICAST} }
	for name, c := range map[string]struct {
		addrs  []string
		routes []netlink.Route
		want   []string
	}{
		"the network of an address": {[]string{"2001:db8:a::4/64", "192.0.2.4/24"}, nil, []string{"2001:db8:a::/64"}},
		"DHCPv6, and no route that says who is near": {[]string{"2001:db8:a::4/128"},
			[]netlink.Route{{Dst: cidr("::/0"), Gw: gw, Type: unix.RTN_UNICAST}, {Gw: gw, Type: unix.RTN_UNICAST}}, []string{"2001:db8:a::/64"}},
		"without a gateway":  {nil, []netlink.Route{onLink("2001:db8:b::/56"), onLink("2001:db8:c::9/128")}, []string{"2001:db8:b::/56", "2001:db8:c::9/128"}},
		"through a gateway":  {nil, []netlink.Route{{Dst: cidr("2001:db8:d::/48"), Gw: gw, Type: unix.RTN_UNICAST}}, nil},
		"through several":    {nil, []netlink.Route{{Dst: cidr("2001:db8:d::/48"), MultiPath: []*netlink.NexthopInfo{{Gw: gw}}, Type: unix.RTN_UNICAST}}, nil},
		"to nowhere":         {nil, []netlink.Route{{Dst: cidr("2001:db8:d::/48"), Type: unix.RTN_UNREACHABLE}}, nil},
		"the whole internet": {nil, []netlink.Route{onLink("::/0"), onLink("2000::/3"), onLink("::/1"), onLink("8000::/1")}, nil},
	} {
		var addrs []netlink.Addr
		for _, a := range c.addrs {
			addrs = append(addrs, netlink.Addr{IPNet: cidr(a)})
		}
		var got []string
		for _, p := range nodeNets(addrs, c.routes) {
			got = append(got, p.String())
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

func TestNodeIPv4AddrsHasLoopback(t *testing.T) {
	addrs, err := nodeIPv4Addrs()
	if err != nil {
		t.Skip(err)
	}
	if !slices.Contains(addrs, netip.MustParseAddr("127.0.0.1")) {
		t.Errorf("addresses %v, without the loopback", addrs)
	}
}

func TestDumpAgainWhenInterrupted(t *testing.T) {
	calls := 0
	got, err := dump(func() ([]int, error) {
		if calls++; calls < 3 {
			return nil, netlink.ErrDumpInterrupted
		}
		return []int{1}, nil
	})
	if err != nil || len(got) != 1 || calls != 3 {
		t.Errorf("%v, %v after %d calls", got, err, calls)
	}
	calls = 0
	if _, err := dump(func() ([]int, error) { calls++; return nil, netlink.ErrDumpInterrupted }); err == nil || calls != 5 {
		t.Errorf("always interrupted: %v after %d calls", err, calls)
	}
}
