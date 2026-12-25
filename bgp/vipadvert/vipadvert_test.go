package vipadvert

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/on-keyday/kscale/bgp/speaker"
)

var (
	vip     = netip.MustParseAddr("203.0.113.10")
	vip2    = netip.MustParseAddr("203.0.113.11")
	vip6    = netip.MustParseAddr("2001:db8::10")
	nodeA6  = netip.MustParseAddr("2001:db8:1::11")
	vipNet  = netip.PrefixFrom(vip, 32)
	nodeA   = netip.MustParseAddr("198.51.100.11")
	nodeB   = netip.MustParseAddr("198.51.100.12")
	routerI = netip.MustParseAddr("198.51.100.1")
)

// Documentation ASNs (RFC 5398).
const (
	routerAS = 64496
	kscaleAS = 64497
)

func healthy(vips ...netip.Addr) Health {
	return Health{Running: true, Serving: vips, DropsUndeclaredPorts: true, DropsUndeclaredPorts6: true}
}

func TestDecide(t *testing.T) {
	route := func(v, nh netip.Addr, med uint32) speaker.Route {
		return speaker.Route{Prefix: netip.PrefixFrom(v, v.BitLen()), NextHop: nh, MED: med}
	}
	cases := []struct {
		name    string
		in      Input
		want    []speaker.Route
		leftOut []string // substrings, one per LeftOut entry
	}{
		{
			name: "healthy: every served VIP, sorted, own next hop and MED",
			in:   Input{VIPs: []netip.Addr{vip2, vip, vip}, NextHop: nodeA, MED: 10, Health: healthy(vip, vip2)},
			want: []speaker.Route{route(vip, nodeA, 10), route(vip2, nodeA, 10)},
		},
		{
			name:    "a desired VIP the balancer has not programmed is left out",
			in:      Input{VIPs: []netip.Addr{vip, vip2}, NextHop: nodeA, Health: healthy(vip)},
			want:    []speaker.Route{route(vip, nodeA, 0)},
			leftOut: []string{"203.0.113.11: not programmed"},
		},
		{
			name: "a served VIP that is not desired is not announced",
			in:   Input{VIPs: []netip.Addr{vip}, NextHop: nodeA, Health: healthy(vip, vip2)},
			want: []speaker.Route{route(vip, nodeA, 0)},
		},
		{
			name: "both families: /32 and /128, each over its own next hop",
			in:   Input{VIPs: []netip.Addr{vip6, vip}, NextHop: nodeA, NextHop6: nodeA6, MED: 10, Health: healthy(vip, vip6)},
			want: []speaker.Route{route(vip, nodeA, 10), route(vip6, nodeA6, 10)},
		},
		{
			name:    "no IPv6 next hop: IPv4 goes on",
			in:      Input{VIPs: []netip.Addr{vip, vip6}, NextHop: nodeA, Health: healthy(vip, vip6)},
			want:    []speaker.Route{route(vip, nodeA, 0)},
			leftOut: []string{"all IPv6 VIPs: the node has no IPv6 next hop"},
		},
		{
			name:    "no IPv4 next hop: IPv6 goes on",
			in:      Input{VIPs: []netip.Addr{vip, vip6}, NextHop6: nodeA6, Health: healthy(vip, vip6)},
			want:    []speaker.Route{route(vip6, nodeA6, 0)},
			leftOut: []string{"all IPv4 VIPs: the node has no IPv4 next hop"},
		},
		{
			name:    "a link-local address is no IPv6 next hop",
			in:      Input{VIPs: []netip.Addr{vip6}, NextHop: nodeA, NextHop6: netip.MustParseAddr("fe80::1"), Health: healthy(vip6)},
			leftOut: []string{"not a global IPv6 address"},
		},
		{
			name: "undeclared IPv6 ports not dropped: IPv4 goes on",
			in: Input{VIPs: []netip.Addr{vip, vip6}, NextHop: nodeA, NextHop6: nodeA6,
				Health: Health{Running: true, Serving: []netip.Addr{vip, vip6}, DropsUndeclaredPorts: true}},
			want:    []speaker.Route{route(vip, nodeA, 0)},
			leftOut: []string{"all IPv6 VIPs: balancer does not drop undeclared ports"},
		},
		{
			name: "undeclared IPv4 ports not dropped: IPv6 goes on",
			in: Input{VIPs: []netip.Addr{vip, vip6}, NextHop: nodeA, NextHop6: nodeA6,
				Health: Health{Running: true, Serving: []netip.Addr{vip, vip6}, DropsUndeclaredPorts6: true}},
			want:    []speaker.Route{route(vip6, nodeA6, 0)},
			leftOut: []string{"all IPv4 VIPs: balancer does not drop undeclared ports"},
		},
		{
			name:    "an IPv6 VIP the balancer has not programmed is left out",
			in:      Input{VIPs: []netip.Addr{vip, vip6}, NextHop: nodeA, NextHop6: nodeA6, Health: healthy(vip)},
			want:    []speaker.Route{route(vip, nodeA, 0)},
			leftOut: []string{"2001:db8::10: not programmed"},
		},
		{
			name:    "drained: both families, one reason",
			in:      Input{VIPs: []netip.Addr{vip, vip6}, NextHop: nodeA, NextHop6: nodeA6, Drain: true, Health: healthy(vip, vip6)},
			leftOut: []string{"all VIPs: " + ReasonDrained},
		},
		{
			name:    "IPv4-mapped VIP left out",
			in:      Input{VIPs: []netip.Addr{netip.MustParseAddr("::ffff:203.0.113.10")}, NextHop: nodeA, NextHop6: nodeA6, Health: healthy(vip)},
			leftOut: []string{"IPv4-mapped"},
		},
		{
			name: "VIPs that are no host address, or the router's: the others go on",
			in: Input{VIPs: []netip.Addr{netip.MustParseAddr("0.0.0.0"), netip.MustParseAddr("127.0.0.1"), routerI, vip, netip.MustParseAddr("224.0.0.5"), netip.MustParseAddr("::1"), vip6},
				NextHop: nodeA, NextHop6: nodeA6, Router: routerI,
				Health: healthy(netip.MustParseAddr("0.0.0.0"), netip.MustParseAddr("127.0.0.1"), routerI, vip, netip.MustParseAddr("224.0.0.5"), netip.MustParseAddr("::1"), vip6)},
			want:    []speaker.Route{route(vip, nodeA, 0), route(vip6, nodeA6, 0)},
			leftOut: []string{"0.0.0.0: not the address of a host", "127.0.0.1: not the", "198.51.100.1: the router's own", "224.0.0.5: not the", "::1: not the"},
		},
		{
			name:    "a loopback address is no IPv4 next hop",
			in:      Input{VIPs: []netip.Addr{vip}, NextHop: netip.MustParseAddr("127.0.0.1"), Health: healthy(vip)},
			leftOut: []string{"all IPv4 VIPs: next hop 127.0.0.1 is not the address of a host"},
		},
		{
			name:    "the router is no next hop",
			in:      Input{VIPs: []netip.Addr{vip, vip6}, NextHop: routerI, NextHop6: nodeA6, Router: routerI, Health: healthy(vip, vip6)},
			want:    []speaker.Route{route(vip6, nodeA6, 0)},
			leftOut: []string{"all IPv4 VIPs: next hop 198.51.100.1 is the router's own"},
		},
		{
			name:    "balancer not running",
			in:      Input{VIPs: []netip.Addr{vip}, NextHop: nodeA, Health: Health{Serving: []netip.Addr{vip}, DropsUndeclaredPorts: true}},
			leftOut: []string{"not running"},
		},
		{
			name:    "undeclared ports not dropped: nothing, even when running",
			in:      Input{VIPs: []netip.Addr{vip}, NextHop: nodeA, Health: Health{Running: true, Serving: []netip.Addr{vip}}},
			leftOut: []string{"undeclared ports"},
		},
		{
			name:    "drained",
			in:      Input{VIPs: []netip.Addr{vip}, NextHop: nodeA, Drain: true, Health: healthy(vip)},
			leftOut: []string{"drained"},
		},
		{
			name:    "no next hop",
			in:      Input{VIPs: []netip.Addr{vip}, Health: healthy(vip)},
			leftOut: []string{"next hop"},
		},
		{
			name: "no VIPs: nothing and nothing to explain",
			in:   Input{NextHop: nodeA, Health: Health{}},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := Decide(c.in)
			if !slices.Equal(d.Routes, c.want) {
				t.Errorf("routes = %v, want %v", d.Routes, c.want)
			}
			if len(d.LeftOut) != len(c.leftOut) {
				t.Fatalf("left out = %q, want %d entries like %q", d.LeftOut, len(c.leftOut), c.leftOut)
			}
			for i, s := range c.leftOut {
				if !strings.Contains(d.LeftOut[i], s) {
					t.Errorf("left out[%d] = %q, want it to mention %q", i, d.LeftOut[i], s)
				}
			}
		})
	}
}

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// startRouter runs a Receiver standing in for the router and returns its
// address.
func startRouter(t *testing.T) (*speaker.Receiver, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := speaker.NewReceiver(speaker.ReceiverConfig{LocalAS: routerAS, RouterID: routerI, HoldTime: 9, Logger: quiet()})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- r.Serve(ctx, ln) }()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	return r, ln.Addr().String()
}

// node is one l4lb node: its speaker and the inputs of its decision.
type node struct {
	t      *testing.T
	sp     *speaker.Speaker
	in     Input
	cancel context.CancelFunc
	done   chan error
}

func startNode(t *testing.T, router string, addr netip.Addr, med uint32) *node {
	t.Helper()
	sp := speaker.New(speaker.Config{
		Peer: router, LocalAS: kscaleAS, PeerAS: routerAS, RouterID: addr,
		HoldTime: 9, RetryMin: 50 * time.Millisecond, Logger: quiet(),
	})
	ctx, cancel := context.WithCancel(context.Background())
	n := &node{t: t, sp: sp, cancel: cancel, done: make(chan error, 1),
		in: Input{VIPs: []netip.Addr{vip}, NextHop: addr, MED: med, Health: healthy(vip)}}
	go func() { n.done <- sp.Run(ctx) }()
	t.Cleanup(n.stop)
	n.apply()
	return n
}

func (n *node) apply() {
	n.t.Helper()
	if _, err := Apply(n.sp, n.in); err != nil {
		n.t.Fatal(err)
	}
}

func (n *node) setRunning(on bool) {
	n.t.Helper()
	n.in.Health.Running = on
	n.apply()
}

// stop stops the speaker: it sends Cease and the router drops its routes.
func (n *node) stop() {
	if n.cancel == nil {
		return
	}
	n.cancel()
	<-n.done
	n.cancel = nil
}

// waitNextHops waits until the router forwards the VIP over exactly want.
func waitNextHops(t *testing.T, r *speaker.Receiver, step string, want ...netip.Addr) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		got := r.NextHops(vipNet)
		if slices.Equal(got, want) {
			if len(want) == 0 && len(r.Prefixes()) != 0 {
				t.Fatalf("%s: VIP gone but the router still has %v", step, r.Prefixes())
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: router forwards %v over %v, want %v (paths %+v)", step, vipNet, got, want, r.Paths(vipNet))
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// waitPaths waits until the router holds n paths for the VIP.
func waitPaths(t *testing.T, r *speaker.Receiver, step string, n int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for len(r.Paths(vipNet)) != n {
		if time.Now().After(deadline) {
			t.Fatalf("%s: router holds %+v, want %d paths", step, r.Paths(vipNet), n)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestRouterFollowsNodeHealth runs two nodes' speakers against a router
// stand-in and checks where the router sends the VIP as the nodes' health
// changes and as their speakers stop.
func TestRouterFollowsNodeHealth(t *testing.T) {
	t.Run("ECMP: equal MED", func(t *testing.T) {
		r, addr := startRouter(t)
		a := startNode(t, addr, nodeA, 0)
		b := startNode(t, addr, nodeB, 0)

		waitNextHops(t, r, "both healthy", nodeA, nodeB)
		a.setRunning(false)
		waitNextHops(t, r, "A unhealthy: A leaves the set", nodeB)
		b.setRunning(false)
		waitNextHops(t, r, "no healthy node: VIP withdrawn")

		a.setRunning(true)
		b.setRunning(true)
		waitNextHops(t, r, "both healthy again", nodeA, nodeB)
		a.stop()
		waitNextHops(t, r, "A's speaker stopped", nodeB)
		b.stop()
		waitNextHops(t, r, "every speaker stopped: VIP gone")
	})

	t.Run("active/standby: distinct MED", func(t *testing.T) {
		r, addr := startRouter(t)
		a := startNode(t, addr, nodeA, 0)
		b := startNode(t, addr, nodeB, 10)

		waitPaths(t, r, "both healthy: the standby path is held too", 2)
		waitNextHops(t, r, "both healthy: lowest MED is active", nodeA)
		a.setRunning(false)
		waitNextHops(t, r, "active unhealthy: moves to standby", nodeB)
		b.setRunning(false)
		waitNextHops(t, r, "no healthy node: VIP withdrawn")

		a.setRunning(true)
		b.setRunning(true)
		waitPaths(t, r, "both healthy again: standby back", 2)
		waitNextHops(t, r, "both healthy again", nodeA)
		a.stop()
		waitNextHops(t, r, "active's speaker stopped: standby", nodeB)
		b.stop()
		waitNextHops(t, r, "every speaker stopped: VIP gone")
	})
}

// TestLeavesOut: which entries of LeftOut are about one VIP in particular.
func TestLeavesOut(t *testing.T) {
	for _, tc := range []struct {
		s      string
		v4, v6 bool
	}{
		{"all IPv4 VIPs: x", true, false},
		{"all IPv6 VIPs: x", false, true},
		{"all VIPs: " + ReasonDrained, false, false},
		{"all VIPs: balancer is not running", true, true},
		{"203.0.113.10: not programmed in the balancer", true, false},
		{"203.0.113.101: not programmed in the balancer", false, false},
		{"2001:db8::10: not IPv4", false, true}, // an agent from before IPv6 routes
	} {
		if g4, g6 := LeavesOut(tc.s, vip), LeavesOut(tc.s, vip6); g4 != tc.v4 || g6 != tc.v6 {
			t.Errorf("%q: %v, %v; want %v, %v", tc.s, g4, g6, tc.v4, tc.v6)
		}
	}
	// Decide's own entries are recognized.
	d := Decide(Input{VIPs: []netip.Addr{vip, vip6}, NextHop: nodeA, Health: healthy()})
	if len(d.LeftOut) != 2 || !slices.ContainsFunc(d.LeftOut, func(s string) bool { return LeavesOut(s, vip) }) || !slices.ContainsFunc(d.LeftOut, func(s string) bool { return LeavesOut(s, vip6) }) {
		t.Errorf("left out %q", d.LeftOut)
	}
}
