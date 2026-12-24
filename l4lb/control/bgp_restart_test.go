package control

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/on-keyday/kscale/bgp/speaker"
	"github.com/on-keyday/kscale/dataplane"
	"github.com/on-keyday/kscale/l4lb/l4lbdrv"
)

// startGRRouter runs a Receiver that helps graceful restart, standing in for
// the router.
func startGRRouter(t *testing.T) (*speaker.Receiver, netip.AddrPort) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := speaker.NewReceiver(speaker.ReceiverConfig{LocalAS: bgpRouterAS, RouterID: netip.MustParseAddr("198.51.100.1"), HoldTime: 9,
		Logger: quietLogger(), GracefulRestart: true, StalePathTime: time.Minute})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- r.Serve(ctx, ln) }()
	t.Cleanup(func() { cancel(); <-done })
	return r, netip.MustParseAddrPort(ln.Addr().String())
}

// xdpLink stands in for the bound interface's XDP attachment: a driver built
// on it attaches, Close detaches, and the process exiting leaves it as it is
// (as l4lbdrv's pinned link does).
type xdpLink struct{ attached atomic.Bool }

func (l *xdpLink) query(string, string) (bool, error) { return l.attached.Load(), nil }

// linkDriver is a port-filtering stub driver on an xdpLink; onClose runs
// before it detaches.
type linkDriver struct {
	portFilterDriver
	link    *xdpLink
	onClose func()
}

func (d *linkDriver) Close() error {
	if d.onClose != nil {
		d.onClose()
	}
	d.link.attached.Store(false)
	return d.StubDriver.Close()
}

// newNodeController is one l4lb node's agent: bound to eth-test with address
// node, the VIP programmed and its port filter on, its balancer on link.
// Start is left to the test.
func newNodeController(t *testing.T, node netip.Addr, link *xdpLink) (*Controller, *linkDriver) {
	t.Helper()
	d := &linkDriver{link: link}
	d.logger = quietLogger()
	d.supported.Store(true)
	c := New(&l4lbdrv.FixedConfig{}, func(_ *l4lbdrv.FixedConfig, _ *l4lbdrv.DynamicConfig, _ Driver) (Driver, error) {
		link.attached.Store(true)
		return d, nil
	}, quietLogger())
	c.ifaceAddr = func(name string) (netip.Addr, error) {
		if name != "eth-test" {
			return interfaceIPv4(name)
		}
		return node, nil
	}
	c.ifaceAddr6 = func(name string, vips []netip.Addr) (netip.Addr, error) {
		if name != "eth-test" {
			return interfaceIPv6(name, vips)
		}
		return bgpNode6, nil
	}
	c.xdpAttached = link.query
	c.bgpPollEvery = 50 * time.Millisecond
	c.bgpRetryMin = 50 * time.Millisecond
	c.bgpDrainSettle = 200 * time.Millisecond
	t.Cleanup(c.CloseBGP)
	must(t, c.BindInterface("eth-test"))
	must(t, c.UpdateVip(bgpVIP, false))
	filterPorts(t, c, bgpVIP)
	return c, d
}

func stale(r *speaker.Receiver) []bool {
	var out []bool
	for _, p := range r.Paths(bgpVIPNet) {
		out = append(out, p.Stale)
	}
	return out
}

// TestBGPAgentRestartKeepsVIPRoute: the agent exits with its XDP program left
// attached (a deploy, a rollback, a crash); the router keeps the VIP route,
// stale, and keeps forwarding to the node. The restarted agent's session comes
// up before its balancer is built: the route stays (End-of-RIB is held while
// the old program forwards). Once the balancer runs the route is announced
// again and End-of-RIB clears the stale mark.
func TestBGPAgentRestartKeepsVIPRoute(t *testing.T) {
	r, router := startGRRouter(t)
	link := &xdpLink{}
	set := dataplane.BgpSpeakerSetting{Speaker: session(router), VIPs: []netip.Addr{bgpVIP}}

	c1, _ := newNodeController(t, bgpNode, link)
	must(t, c1.Start(context.Background()))
	must(t, c1.SetBgpSpeaker(set))
	waitFor(t, "VIP route", func() bool { return slices.Equal(stale(r), []bool{false}) })

	c1.CloseBGP() // the agent exits; the program stays attached
	waitFor(t, "session closed", func() bool { return r.Established() == 0 })
	if got := stale(r); !slices.Equal(got, []bool{true}) {
		t.Fatalf("after the agent exited: paths stale=%v; want the route kept, stale", got)
	}
	if nh := r.NextHops(bgpVIPNet); !slices.Equal(nh, []netip.Addr{bgpNode}) {
		t.Fatalf("router forwards to %v", nh)
	}

	// The new process restores the session before Start (dataplane restore
	// order), and the balancer takes a while to build.
	c2, _ := newNodeController(t, bgpNode, link)
	must(t, c2.SetBgpSpeaker(set))
	waitFor(t, "new session", func() bool { return r.Established() == 1 })
	if present, f := r.PeerGracefulRestart(bgpNode); !present || !f {
		t.Fatalf("restarted agent's OPEN: capability %v, F %v; want F set while the program is attached", present, f)
	}
	time.Sleep(300 * time.Millisecond) // several decisions without a balancer
	if got := stale(r); !slices.Equal(got, []bool{true}) {
		t.Fatalf("before the balancer is back: paths stale=%v; want the stale route kept", got)
	}
	must(t, c2.Start(context.Background()))
	waitFor(t, "announced again, stale mark gone", func() bool { return slices.Equal(stale(r), []bool{false}) })
}

// TestBGPAgentExitWithoutDataPlaneCeases: an agent that leaves with nothing
// attached (its dataplane stopped) sends Cease, and the router drops the
// route at once.
func TestBGPAgentExitWithoutDataPlaneCeases(t *testing.T) {
	r, router := startGRRouter(t)
	link := &xdpLink{}
	c, d := newNodeController(t, bgpNode, link)
	must(t, c.Start(context.Background()))
	must(t, c.SetBgpSpeaker(dataplane.BgpSpeakerSetting{Speaker: session(router), VIPs: []netip.Addr{bgpVIP}}))
	waitFor(t, "VIP route", func() bool { return len(r.Paths(bgpVIPNet)) == 1 })
	// Something else took the program away (an operator, a reboot of the
	// interface): the routes cannot be kept.
	d.link.attached.Store(false)
	c.CloseBGP()
	waitFor(t, "dropped at once", func() bool { return r.Established() == 0 && len(r.Prefixes()) == 0 })
}

// TestBGPRestartedAgentWithoutProgramDropsStale: the program did not survive
// (the node rebooted): the restarted agent's OPEN carries F = 0 and the router
// drops the stale route as soon as the session is up, before any balancer.
func TestBGPRestartedAgentWithoutProgramDropsStale(t *testing.T) {
	r, router := startGRRouter(t)
	link := &xdpLink{}
	set := dataplane.BgpSpeakerSetting{Speaker: session(router), VIPs: []netip.Addr{bgpVIP}}
	c1, _ := newNodeController(t, bgpNode, link)
	must(t, c1.Start(context.Background()))
	must(t, c1.SetBgpSpeaker(set))
	waitFor(t, "VIP route", func() bool { return len(r.Paths(bgpVIPNet)) == 1 })
	c1.CloseBGP()
	waitFor(t, "kept as stale", func() bool { return r.Established() == 0 && slices.Equal(stale(r), []bool{true}) })

	link.attached.Store(false) // gone with the reboot
	c2, _ := newNodeController(t, bgpNode, link)
	must(t, c2.SetBgpSpeaker(set))
	waitFor(t, "stale route dropped on the new session", func() bool { return r.Established() == 1 && len(r.Prefixes()) == 0 })
	if present, f := r.PeerGracefulRestart(bgpNode); !present || f {
		t.Fatalf("restarted agent's OPEN: capability %v, F %v; want F clear with nothing attached", present, f)
	}
}

// TestBGPStopWithdrawsBeforeDetach: two nodes announce the VIP, A preferred
// (lower MED). StopDataplane on A withdraws A's route before the program is
// detached: when the detach happens the router already forwards to B.
func TestBGPStopWithdrawsBeforeDetach(t *testing.T) {
	r, router := startGRRouter(t)
	nodeB := netip.MustParseAddr("198.51.100.12")
	a, da := newNodeController(t, bgpNode, &xdpLink{})
	b, _ := newNodeController(t, nodeB, &xdpLink{})
	for i, c := range []*Controller{a, b} {
		sp := session(router)
		sp.MED = uint32(10 * i)
		must(t, c.Start(context.Background()))
		must(t, c.SetBgpSpeaker(dataplane.BgpSpeakerSetting{Speaker: sp, VIPs: []netip.Addr{bgpVIP}}))
	}
	waitFor(t, "A preferred, B standing by", func() bool {
		return len(r.Paths(bgpVIPNet)) == 2 && slices.Equal(r.NextHops(bgpVIPNet), []netip.Addr{bgpNode})
	})

	var (
		mu         sync.Mutex
		atDetach   []netip.Addr
		detachSeen bool
	)
	da.onClose = func() {
		mu.Lock()
		defer mu.Unlock()
		atDetach, detachSeen = r.NextHops(bgpVIPNet), true
	}
	must(t, a.Stop())
	mu.Lock()
	defer mu.Unlock()
	if !detachSeen {
		t.Fatal("Stop did not detach")
	}
	if !slices.Equal(atDetach, []netip.Addr{nodeB}) {
		t.Fatalf("at the detach the router forwarded to %v; want B (%v) only", atDetach, nodeB)
	}
	if r.Established() != 2 {
		t.Fatal("the stop ended A's session")
	}
}

// TestBGPStopWaitsWhileSessionDown: StopDataplane while the session is down
// does not detach at once: a session that ended without a NOTIFICATION may
// have left the route stale at the router, and only the next session's
// End-of-RIB clears it. Stop waits for that, at most bgpDrainWait, and then
// stops anyway.
func TestBGPStopWaitsWhileSessionDown(t *testing.T) {
	c, _ := newNodeController(t, bgpNode, &xdpLink{})
	c.bgpDrainWait = time.Second
	must(t, c.Start(context.Background()))
	// A peer that is not listening: the speaker keeps redialing.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	down := netip.MustParseAddrPort(ln.Addr().String())
	ln.Close()
	must(t, c.SetBgpSpeaker(dataplane.BgpSpeakerSetting{Speaker: session(down), VIPs: []netip.Addr{bgpVIP}}))
	waitFor(t, "speaker running", func() bool { c.mu.Lock(); defer c.mu.Unlock(); return c.bgpSp != nil })
	start := time.Now()
	must(t, c.Stop())
	if el := time.Since(start); el < 900*time.Millisecond {
		t.Fatalf("Stop detached after %v, without waiting for a session", el)
	}
}

// TestBGPRestartHoldsEndOfRIBUntilPortFilter: the control plane may push Start
// before SetPortFilter. A balancer that runs without its port filter is not
// announced (vipadvert), so End-of-RIB then would drop the stale route while
// the program still forwards: it is held until the port filter is on.
func TestBGPRestartHoldsEndOfRIBUntilPortFilter(t *testing.T) {
	r, router := startGRRouter(t)
	link := &xdpLink{}
	set := dataplane.BgpSpeakerSetting{Speaker: session(router), VIPs: []netip.Addr{bgpVIP}}
	c1, _ := newNodeController(t, bgpNode, link)
	must(t, c1.Start(context.Background()))
	must(t, c1.SetBgpSpeaker(set))
	waitFor(t, "VIP route", func() bool { return slices.Equal(stale(r), []bool{false}) })
	c1.CloseBGP()
	waitFor(t, "kept as stale", func() bool { return r.Established() == 0 && slices.Equal(stale(r), []bool{true}) })

	c2, _ := newNodeController(t, bgpNode, link)
	filterPorts(t, c2) // no VIP filtered yet: the restored set lacks it
	must(t, c2.SetBgpSpeaker(set))
	must(t, c2.Start(context.Background()))
	waitFor(t, "new session", func() bool { return r.Established() == 1 })
	time.Sleep(300 * time.Millisecond) // several decisions with the balancer running, unfiltered
	if got := stale(r); !slices.Equal(got, []bool{true}) {
		t.Fatalf("running without the port filter: paths stale=%v; want the stale route kept", got)
	}
	filterPorts(t, c2, bgpVIP)
	waitFor(t, "announced again, stale mark gone", func() bool { return slices.Equal(stale(r), []bool{false}) })
}

// TestBGPRestartEndOfRIBHoldIsBounded: a restarted agent whose balancer never
// comes back sends End-of-RIB once bgpRestartTime has passed, and the router
// drops the stale route then (its own restart timer stopped when the new
// session came up; the stale-path timer is a minute).
func TestBGPRestartEndOfRIBHoldIsBounded(t *testing.T) {
	r, router := startGRRouter(t)
	link := &xdpLink{}
	set := dataplane.BgpSpeakerSetting{Speaker: session(router), VIPs: []netip.Addr{bgpVIP}}
	c1, _ := newNodeController(t, bgpNode, link)
	must(t, c1.Start(context.Background()))
	must(t, c1.SetBgpSpeaker(set))
	waitFor(t, "VIP route", func() bool { return slices.Equal(stale(r), []bool{false}) })
	c1.CloseBGP()
	waitFor(t, "kept as stale", func() bool { return r.Established() == 0 && slices.Equal(stale(r), []bool{true}) })

	c2, _ := newNodeController(t, bgpNode, link)
	c2.bgpRestartTime = time.Second // the hold bound (and the advertised restart time)
	start := time.Now()
	must(t, c2.SetBgpSpeaker(set)) // never Started
	waitFor(t, "new session", func() bool { return r.Established() == 1 })
	waitFor(t, "stale route dropped by End-of-RIB", func() bool { return len(r.Paths(bgpVIPNet)) == 0 })
	if el := time.Since(start); el < 900*time.Millisecond {
		t.Fatalf("stale route dropped after %v; want End-of-RIB held for about the restart time", el)
	}
}
