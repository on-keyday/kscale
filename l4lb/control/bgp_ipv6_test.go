package control

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/on-keyday/kscale/bgp/speaker"
	"github.com/on-keyday/kscale/dataplane"
	"github.com/on-keyday/kscale/l4lb/l4lbdrv"
)

// TestBGPIPv6VIP: the IPv6 VIP goes out as a /128 via the node's IPv6 address
// over the same session, and each family follows its own port filter, next hop
// and VIP update.
func TestBGPIPv6VIP(t *testing.T) {
	r, router := startBGPRouter(t)
	c, _ := newBGPController(t)
	has := func(ps ...netip.Prefix) func() bool {
		return func() bool { return slices.Equal(r.Prefixes(), ps) }
	}
	must(t, c.BindInterface("eth-test"))
	must(t, c.UpdateVip(bgpVIP, false))
	must(t, c.UpdateVip(bgpVIP6, false)) // staged: Start programs it
	must(t, c.Start(context.Background()))
	filterPorts(t, c, bgpVIP, bgpVIP6)
	must(t, c.SetBgpSpeaker(dataplane.BgpSpeakerSetting{Speaker: session(router), VIPs: []netip.Addr{bgpVIP, bgpVIP6}}))
	waitFor(t, "both VIPs", has(bgpVIPNet, bgpVIP6Net))
	if nh := r.NextHops(bgpVIP6Net); !slices.Equal(nh, []netip.Addr{bgpNode6}) {
		t.Fatalf("IPv6 VIP via %v, want %v", nh, bgpNode6)
	}

	filterPorts(t, c, bgpVIP)
	waitFor(t, "no filter on the IPv6 VIP: it alone goes", has(bgpVIPNet))
	waitFor(t, "reason in status", func() bool { return leftOutMentions(bgpStat(c), "all IPv6 VIPs: balancer does not drop") })
	filterPorts(t, c, bgpVIP6)
	waitFor(t, "no filter on the IPv4 VIP: it alone goes", has(bgpVIP6Net))
	filterPorts(t, c, bgpVIP, bgpVIP6)
	waitFor(t, "both again", has(bgpVIPNet, bgpVIP6Net))

	must(t, c.Stop())
	waitFor(t, "stopped: both withdrawn", has())
	must(t, c.Start(context.Background()))
	waitFor(t, "started: both back", has(bgpVIPNet, bgpVIP6Net))
}

// TestBGPIPv6Missing: a node without an IPv6 address, and a router without IPv6
// unicast, each keep the IPv4 VIP and report the IPv6 one with the reason.
func TestBGPIPv6Missing(t *testing.T) {
	start := func(t *testing.T, c *Controller, router netip.AddrPort) {
		must(t, c.BindInterface("eth-test"))
		must(t, c.UpdateVip(bgpVIP, false))
		must(t, c.UpdateVip(bgpVIP6, false))
		must(t, c.Start(context.Background()))
		filterPorts(t, c, bgpVIP, bgpVIP6)
		must(t, c.SetBgpSpeaker(dataplane.BgpSpeakerSetting{Speaker: session(router), VIPs: []netip.Addr{bgpVIP, bgpVIP6}}))
	}
	t.Run("no address", func(t *testing.T) {
		r, router := startBGPRouter(t)
		c, _ := newBGPController(t)
		c.ifaceAddr6 = func(string) (netip.Addr, error) { return netip.Addr{}, errors.New("none") }
		start(t, c, router)
		waitFor(t, "IPv4 VIP", func() bool { return slices.Equal(r.Prefixes(), []netip.Prefix{bgpVIPNet}) })
		waitFor(t, "reason", func() bool { return leftOutMentions(bgpStat(c), "no IPv6 next hop") })
	})
	t.Run("router without IPv6 unicast", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		must(t, err)
		r := speaker.NewReceiver(speaker.ReceiverConfig{LocalAS: bgpRouterAS, RouterID: netip.MustParseAddr("198.51.100.1"), HoldTime: 9, Logger: quietLogger(), IPv4Only: true})
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- r.Serve(ctx, ln) }()
		t.Cleanup(func() { cancel(); <-done })
		c, _ := newBGPController(t)
		start(t, c, netip.MustParseAddrPort(ln.Addr().String()))
		waitFor(t, "IPv4 VIP", func() bool { return slices.Equal(r.Prefixes(), []netip.Prefix{bgpVIPNet}) })
		waitFor(t, "reason", func() bool { return leftOutMentions(bgpStat(c), "2001:db8::10: the peer did not offer IPv6 unicast") })
	})
}

// failingV6Driver refuses updates of the IPv6 VIP.
type failingV6Driver struct{ portFilterDriver }

func (d *failingV6Driver) UpdateVIP(v netip.Addr, echo bool) error {
	if v.Is6() {
		return errors.New("refused")
	}
	return d.StubDriver.UpdateVIP(v, echo)
}

// TestServingVIPPerFamily: a failed IPv6 VIP update leaves only the IPv6 VIP
// unknown.
func TestServingVIPPerFamily(t *testing.T) {
	d := &failingV6Driver{}
	d.logger = quietLogger()
	c := New(&l4lbdrv.FixedConfig{}, func(_ *l4lbdrv.FixedConfig, _ *l4lbdrv.DynamicConfig, _ Driver) (Driver, error) { return d, nil }, quietLogger())
	must(t, c.BindInterface("eth-test"))
	must(t, c.UpdateVip(bgpVIP, false))
	must(t, c.UpdateVip(bgpVIP6, false))
	must(t, c.Start(context.Background()))
	serving := func() []netip.Addr { c.mu.Lock(); defer c.mu.Unlock(); return c.bgpHealthLocked().Serving }
	if got := serving(); !slices.Equal(got, []netip.Addr{bgpVIP, bgpVIP6}) {
		t.Fatalf("serving %v, want both", got)
	}
	if err := c.UpdateVip(netip.MustParseAddr("2001:db8::11"), false); err == nil {
		t.Fatal("the driver's error was lost")
	}
	if got := serving(); !slices.Equal(got, []netip.Addr{bgpVIP}) {
		t.Fatalf("serving %v after the failed update, want the IPv4 VIP", got)
	}
}

func TestPickIPv6(t *testing.T) {
	addr := func(s string, flags int) netlink.Addr {
		return netlink.Addr{IPNet: &net.IPNet{IP: net.ParseIP(s), Mask: net.CIDRMask(64, 128)}, Flags: flags}
	}
	for _, tc := range []struct {
		name  string
		addrs []netlink.Addr
		want  string // "": none
	}{
		{"none", nil, ""},
		{"link-local only", []netlink.Addr{addr("fe80::1", unix.IFA_F_PERMANENT)}, ""},
		{"lowest, global before unique local", []netlink.Addr{addr("fd00::1", 0), addr("2001:db8:1::12", 0), addr("2001:db8:1::11", 0)}, "2001:db8:1::11"},
		{"temporary, tentative and duplicate skipped", []netlink.Addr{addr("2001:db8:1::1", unix.IFA_F_TEMPORARY), addr("2001:db8:1::2", unix.IFA_F_TENTATIVE),
			addr("2001:db8:1::3", unix.IFA_F_DADFAILED), addr("2001:db8:1::11", 0)}, "2001:db8:1::11"},
		{"deprecated after the others", []netlink.Addr{addr("2001:db8:1::1", unix.IFA_F_DEPRECATED), addr("2001:db8:1::11", 0)}, "2001:db8:1::11"},
		{"deprecated when alone", []netlink.Addr{addr("2001:db8:1::1", unix.IFA_F_DEPRECATED)}, "2001:db8:1::1"},
	} {
		var want netip.Addr
		if tc.want != "" {
			want = netip.MustParseAddr(tc.want)
		}
		if got := pickIPv6(tc.addrs); got != want {
			t.Errorf("%s: %v, want %v", tc.name, got, want)
		}
	}
}

// TestPendingFamilies: End-of-RIB waits for a family's port filter only when
// the family has a desired VIP.
func TestPendingFamilies(t *testing.T) {
	both := []netip.Addr{bgpVIP, bgpVIP6}
	c, _ := newBGPController(t)
	must(t, c.BindInterface("eth-test"))
	must(t, c.UpdateVip(bgpVIP, false))
	must(t, c.UpdateVip(bgpVIP6, false))
	pending := func(vips []netip.Addr) []speaker.Family {
		c.mu.Lock()
		defer c.mu.Unlock()
		return pendingFamilies(vips, c.bgpHealthLocked())
	}
	if got := pending(both); !slices.Equal(got, speaker.Families) {
		t.Errorf("not started: pending %v, want both", got)
	}
	if got := pending(both[:1]); !slices.Equal(got, []speaker.Family{speaker.IPv4Unicast}) {
		t.Errorf("not started, no IPv6 VIP: pending %v, want IPv4", got)
	}
	must(t, c.Start(context.Background()))
	filterPorts(t, c, bgpVIP)
	if got := pending(both); !slices.Equal(got, []speaker.Family{speaker.IPv6Unicast}) {
		t.Errorf("filter on the IPv4 VIP only: pending %v, want IPv6", got)
	}
	filterPorts(t, c, bgpVIP, bgpVIP6)
	if got := pending(both); len(got) != 0 {
		t.Errorf("filter on both: pending %v", got)
	}
}

// TestBGPAgentRestartPerFamily: over an agent restart with the XDP program left
// attached, the stale route of a VIP waits for that VIP's port filter: the IPv4
// one is back while the IPv6 one is still stale, neither is dropped on the way.
func TestBGPAgentRestartPerFamily(t *testing.T) {
	r, router := startGRRouter(t)
	link := &xdpLink{}
	set := dataplane.BgpSpeakerSetting{Speaker: session(router), VIPs: []netip.Addr{bgpVIP, bgpVIP6}}
	staleIs := func(v4, v6 bool) bool {
		is := func(p netip.Prefix, want bool) bool {
			ps := r.Paths(p)
			return len(ps) == 1 && ps[0].Stale == want
		}
		return is(bgpVIPNet, v4) && is(bgpVIP6Net, v6)
	}
	c1, _ := newNodeController(t, bgpNode, link)
	must(t, c1.UpdateVip(bgpVIP6, false))
	filterPorts(t, c1, bgpVIP, bgpVIP6)
	must(t, c1.Start(context.Background()))
	must(t, c1.SetBgpSpeaker(set))
	waitFor(t, "both VIPs", func() bool { return staleIs(false, false) })
	c1.CloseBGP()
	waitFor(t, "session closed, both stale", func() bool { return r.Established() == 0 && staleIs(true, true) })

	c2, _ := newNodeController(t, bgpNode, link) // its filter covers the IPv4 VIP only
	must(t, c2.UpdateVip(bgpVIP6, false))
	must(t, c2.Start(context.Background()))
	must(t, c2.SetBgpSpeaker(set))
	waitFor(t, "IPv4 VIP announced again", func() bool { return staleIs(false, true) })
	time.Sleep(300 * time.Millisecond) // several decisions
	if !staleIs(false, true) {
		t.Fatalf("IPv6 paths %+v; want the stale one kept until its port filter is on", r.Paths(bgpVIP6Net))
	}
	filterPorts(t, c2, bgpVIP, bgpVIP6)
	waitFor(t, "IPv6 VIP announced again", func() bool { return staleIs(false, false) })
}
