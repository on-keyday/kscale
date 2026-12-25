package control

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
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
	return startRouterAt(t, "127.0.0.1:0", true)
}

// startRouterAt is startGRRouter on addr; without gr it does not help graceful restart.
func startRouterAt(t *testing.T, addr string, gr bool) (*speaker.Receiver, netip.AddrPort) {
	t.Helper()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	r := speaker.NewReceiver(speaker.ReceiverConfig{LocalAS: bgpRouterAS, RouterID: netip.MustParseAddr("198.51.100.1"), HoldTime: 9,
		Logger: quietLogger(), GracefulRestart: gr, StalePathTime: time.Minute})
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
	c.ifaceAddr = func(name string, router netip.Addr, vips []netip.Addr) (netip.Addr, bool, error) {
		if name != "eth-test" {
			return interfaceIPv4(name, router, vips)
		}
		return node, false, nil // the router stand-in is on loopback
	}
	c.ifaceAddr6 = func(name string, vips []netip.Addr) (netip.Addr, error) {
		if name != "eth-test" {
			return interfaceIPv6(name, vips)
		}
		return bgpNode6, nil
	}
	c.xdpAttached = link.query
	c.hostStopping = func() bool { return false }
	must(t, c.UpdateDestinations(bgpDests))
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

// downPeer is the address of a router that does not listen.
func downPeer(t *testing.T) netip.AddrPort {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	must(t, err)
	defer ln.Close()
	return netip.MustParseAddrPort(ln.Addr().String())
}

// TestBGPStopRedialsAtOnce: Stop does not leave the withdrawal to the backoff of a
// speaker whose router was down for long (a minute here).
func TestBGPStopRedialsAtOnce(t *testing.T) {
	router := downPeer(t)
	c, d := newNodeController(t, bgpNode, &xdpLink{})
	c.bgpRetryMin, c.bgpDrainWait = time.Minute, 10*time.Second
	must(t, c.Start(context.Background()))
	must(t, c.SetBgpSpeaker(dataplane.BgpSpeakerSetting{Speaker: session(router), VIPs: []netip.Addr{bgpVIP}}))
	waitFor(t, "failed dial", func() bool { return bgpStat(c).BgpLastError != "" })
	r, _ := startRouterAt(t, router.String(), true)
	atDetach := -1
	d.onClose = func() { atDetach = r.Established() }
	must(t, c.Stop())
	if atDetach != 1 {
		t.Fatalf("%d sessions at the detach; want the router told in a new one", atDetach)
	}
}

// TestBGPStopWithoutAddress: without an address on the interface no speaker runs, and what
// the last one sent may not have arrived. Stop waits as long as the router may still have
// routes of this node, also those of an agent before this one.
func TestBGPStopWithoutAddress(t *testing.T) {
	for _, tc := range []struct {
		name string
		// router and up: what the speaker talks to, and when the address may go
		// (nil: it is gone from the start).
		router func(*testing.T) netip.AddrPort
		up     func(*Controller) bool
		waits  bool
	}{
		{"session down", downPeer, func(c *Controller) bool { return bgpStat(c).BgpLastError != "" }, true},
		{"session up", func(t *testing.T) netip.AddrPort { _, a := startGRRouter(t); return a }, announced, true},
		{"the router keeps no stale routes", func(t *testing.T) netip.AddrPort { _, a := startRouterAt(t, "127.0.0.1:0", false); return a }, announced, false},
		{"no speaker yet", downPeer, nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := newNodeController(t, bgpNode, &xdpLink{})
			c.bgpDrainWait = 2 * time.Second
			loseAddress := func() {
				c.mu.Lock()
				defer c.mu.Unlock()
				c.dyn.InterfaceName = "eth-gone"
			}
			must(t, c.Start(context.Background()))
			if tc.up == nil {
				loseAddress()
			}
			must(t, c.SetBgpSpeaker(dataplane.BgpSpeakerSetting{Speaker: session(tc.router(t)), VIPs: []netip.Addr{bgpVIP}}))
			if tc.up != nil {
				waitFor(t, "speaker", func() bool { return tc.up(c) })
				loseAddress()
			}
			waitFor(t, "no speaker", func() bool { return strings.HasPrefix(bgpStat(c).BgpSession, "not running") })
			start := time.Now()
			must(t, c.Stop())
			if el := time.Since(start); (el >= c.bgpDrainWait) != tc.waits {
				t.Fatalf("Stop took %v; want it to wait: %v", el, tc.waits)
			}
		})
	}
}

func announced(c *Controller) bool { return len(bgpStat(c).BgpAnnounced.Items) == 1 }

// TestSystemStopping: only systemd's "stopping" counts, whatever the exit status.
func TestSystemStopping(t *testing.T) {
	for _, tc := range []struct {
		name, script string
		want         bool
	}{
		{"stopping", "echo stopping; exit 1", true},
		{"running", "echo running", false},
		{"degraded", "echo degraded; exit 1", false},
		{"no bus", "echo offline; exit 1", false},
		{"no systemctl", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if tc.script != "" {
				script := "#!/bin/sh\n[ \"$*\" = is-system-running ] || exit 2\n" + tc.script + "\n"
				must(t, os.WriteFile(filepath.Join(dir, "systemctl"), []byte(script), 0o755))
			}
			t.Setenv("PATH", dir)
			if got := systemStopping(); got != tc.want {
				t.Errorf("systemStopping() = %v, want %v", got, tc.want)
			}
		})
	}
}

// restartedNode is a node whose agent announced the VIP and left for a restart: the
// router keeps the route as stale, and link has the program.
func restartedNode(t *testing.T, r *speaker.Receiver, set dataplane.BgpSpeakerSetting) *xdpLink {
	t.Helper()
	link := &xdpLink{}
	c, _ := newNodeController(t, bgpNode, link)
	must(t, c.Start(context.Background()))
	must(t, c.SetBgpSpeaker(set))
	waitFor(t, "VIP route", func() bool { return slices.Equal(stale(r), []bool{false}) })
	c.CloseBGP()
	waitFor(t, "kept as stale", func() bool { return r.Established() == 0 && slices.Equal(stale(r), []bool{true}) })
	return link
}

// TestBGPRestartUnreadyBalancerDropsStale: the stale route is kept for the program of the
// earlier agent. Once the restarted agent's own has replaced it without what the route
// needs, the router drops the route at once, and has it again when that has arrived.
func TestBGPRestartUnreadyBalancerDropsStale(t *testing.T) {
	for _, tc := range []struct {
		name           string
		without, bring func(*testing.T, *Controller)
		why            string
	}{
		{"no port filter",
			func(t *testing.T, c *Controller) { filterPorts(t, c) },
			func(t *testing.T, c *Controller) { filterPorts(t, c, bgpVIP) }, "undeclared ports"},
		{"no destinations",
			func(t *testing.T, c *Controller) { must(t, c.UpdateDestinations(nil)) },
			func(t *testing.T, c *Controller) { must(t, c.UpdateDestinations(bgpDests)) }, reasonNoDestinations},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, router := startGRRouter(t)
			set := dataplane.BgpSpeakerSetting{Speaker: session(router), VIPs: []netip.Addr{bgpVIP}}
			c, _ := newNodeController(t, bgpNode, restartedNode(t, r, set))
			tc.without(t, c)
			must(t, c.SetBgpSpeaker(set))
			waitFor(t, "new session", func() bool { return r.Established() == 1 })
			time.Sleep(300 * time.Millisecond) // several decisions
			if got := stale(r); !slices.Equal(got, []bool{true}) {
				t.Fatalf("the earlier program forwards: paths stale=%v; want the stale route kept", got)
			}
			must(t, c.Start(context.Background()))
			waitFor(t, "stale route dropped", func() bool { return len(r.Paths(bgpVIPNet)) == 0 })
			waitFor(t, "reason in status", func() bool { return leftOutMentions(bgpStat(c), tc.why) })
			tc.bring(t, c)
			waitFor(t, "announced", func() bool { return slices.Equal(stale(r), []bool{false}) })
		})
	}
}

// TestBGPForwardingPreserved: the F bit is not set for a program of this agent that has no
// destinations, although one is attached.
func TestBGPForwardingPreserved(t *testing.T) {
	link := &xdpLink{}
	link.attached.Store(true)
	c, _ := newNodeController(t, bgpNode, link)
	must(t, c.UpdateDestinations(nil))
	if !c.bgpForwarding.ForwardingPreserved() {
		t.Error("not preserved while the earlier agent's program forwards")
	}
	must(t, c.Start(context.Background()))
	if c.bgpForwarding.ForwardingPreserved() {
		t.Error("preserved by a program without destinations")
	}
	must(t, c.UpdateDestinations(bgpDests))
	if !c.bgpForwarding.ForwardingPreserved() {
		t.Error("not preserved by a program that has everything")
	}
}

// failingDests is a driver that cannot program destinations while fail is set; like the
// real one it has them in the shared config all the same.
type failingDests struct {
	*linkDriver
	dyn  *l4lbdrv.DynamicConfig
	fail bool
}

func (d *failingDests) UpdateDestinations(e l4lbdrv.DestinationEntries) error {
	d.dyn.Dests = e
	if d.fail {
		return errors.New("map update failed")
	}
	return nil
}

// TestBGPDestinationsNotProgrammed: destinations that the driver could not program do not
// count as there.
func TestBGPDestinationsNotProgrammed(t *testing.T) {
	c, ld := newNodeController(t, bgpNode, &xdpLink{})
	d := &failingDests{linkDriver: ld, fail: true}
	c.factory = func(_ *l4lbdrv.FixedConfig, dyn *l4lbdrv.DynamicConfig, _ Driver) (Driver, error) {
		d.dyn = dyn
		return d, nil
	}
	running := func() bool { c.mu.Lock(); defer c.mu.Unlock(); return c.bgpHealthLocked().Running }
	must(t, c.Start(context.Background()))
	if !running() {
		t.Fatal("not running with the staged destinations")
	}
	if err := c.UpdateDestinations(bgpDests); err == nil || running() {
		t.Fatalf("after a failed update (%v): running %v", err, running())
	}
	d.fail = false
	must(t, c.UpdateDestinations(bgpDests))
	if !running() {
		t.Fatal("not running after the retry")
	}
}

// TestBGPMachineStoppingCeases: when the machine goes down the program goes too, so the
// agent does not leave as for a restart.
func TestBGPMachineStoppingCeases(t *testing.T) {
	r, router := startGRRouter(t)
	c, _ := newNodeController(t, bgpNode, &xdpLink{})
	c.hostStopping = func() bool { return true }
	must(t, c.Start(context.Background()))
	must(t, c.SetBgpSpeaker(dataplane.BgpSpeakerSetting{Speaker: session(router), VIPs: []netip.Addr{bgpVIP}}))
	waitFor(t, "VIP route", func() bool { return len(r.Paths(bgpVIPNet)) == 1 })
	c.CloseBGP()
	waitFor(t, "dropped at once", func() bool { return r.Established() == 0 && len(r.Prefixes()) == 0 })
}

// TestBGPStopWithoutStaleRoutes: Stop does not wait for a session that is down when the
// router cannot hold a route: it never helped graceful restart.
func TestBGPStopWithoutStaleRoutes(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	must(t, err)
	r := speaker.NewReceiver(speaker.ReceiverConfig{LocalAS: bgpRouterAS, RouterID: netip.MustParseAddr("198.51.100.1"), HoldTime: 9, Logger: quietLogger()})
	ctx, stopRouter := context.WithCancel(context.Background())
	defer stopRouter()
	served := make(chan struct{})
	go func() { defer close(served); r.Serve(ctx, ln) }()
	c, _ := newNodeController(t, bgpNode, &xdpLink{})
	c.bgpDrainWait = 4 * time.Second
	must(t, c.Start(context.Background()))
	must(t, c.SetBgpSpeaker(dataplane.BgpSpeakerSetting{Speaker: session(netip.MustParseAddrPort(ln.Addr().String())), VIPs: []netip.Addr{bgpVIP}}))
	waitFor(t, "VIP route", func() bool { return len(r.Paths(bgpVIPNet)) == 1 })
	stopRouter()
	<-served
	waitFor(t, "session down", func() bool { return strings.HasPrefix(bgpStat(c).BgpSession, "connecting") })
	start := time.Now()
	must(t, c.Stop())
	if el := time.Since(start); el > 2*time.Second {
		t.Fatalf("Stop took %v", el)
	}
}

// TestBGPStopFollowsNewSpeaker: a speaker that is replaced while Stop waits is the one it
// then waits for.
func TestBGPStopFollowsNewSpeaker(t *testing.T) {
	_, router := startGRRouter(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	must(t, err)
	down := netip.MustParseAddrPort(ln.Addr().String())
	ln.Close()
	c, _ := newNodeController(t, bgpNode, &xdpLink{})
	c.bgpDrainWait = 10 * time.Second
	must(t, c.Start(context.Background()))
	vips := []netip.Addr{bgpVIP}
	must(t, c.SetBgpSpeaker(dataplane.BgpSpeakerSetting{Speaker: session(down), VIPs: vips}))
	waitFor(t, "speaker running", func() bool { c.mu.Lock(); defer c.mu.Unlock(); return c.bgpSp != nil })
	start := time.Now()
	stopped := make(chan error, 1)
	go func() { stopped <- c.Stop() }()
	waitFor(t, "Stop draining", func() bool { c.mu.Lock(); defer c.mu.Unlock(); return c.bgpStopping })
	must(t, c.SetBgpSpeaker(dataplane.BgpSpeakerSetting{Speaker: session(router), VIPs: vips}))
	must(t, <-stopped)
	if el := time.Since(start); el > 5*time.Second {
		t.Fatalf("Stop took %v: it waited for the speaker that was replaced", el)
	}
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
