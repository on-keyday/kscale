package control

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"

	"github.com/on-keyday/kscale/dataplane"
	"github.com/on-keyday/kscale/l4lb/l4lbdrv"
	"github.com/on-keyday/kscale/stat"
)

// refusingUpdates refuses what fail names; like the real one it drops undeclared ports.
type refusingUpdates struct {
	portFilterDriver
	fail string
}

func (d *refusingUpdates) SourcePolicySupported() bool { return d.fail != "policies" }

func (d *refusingUpdates) refuse(what string) error {
	if d.fail == what {
		return errors.New("map update failed")
	}
	return nil
}

func (d *refusingUpdates) UpdateVIP(netip.Addr, bool) error                    { return d.refuse("vip") }
func (d *refusingUpdates) UpdatePortFilter(*l4lbdrv.PortFilter) error          { return d.refuse("filter") }
func (d *refusingUpdates) UpdateDestinations(l4lbdrv.DestinationEntries) error { return nil }
func (d *refusingUpdates) UpdatePortRoutes(_ []l4lbdrv.PortRoute, p []l4lbdrv.SourcePolicy) error {
	if d.fail == "policies" && len(p) > 0 {
		return l4lbdrv.ErrSourcePolicyUnsupported
	}
	return d.refuse("routes")
}

// newRefusingNode is a started l4lb with the VIP, its port filter and bgpDests.
func newRefusingNode(t *testing.T) (*Controller, *refusingUpdates) {
	t.Helper()
	d := &refusingUpdates{}
	d.logger = quietLogger()
	d.supported.Store(true)
	c, _ := newBGPController(t)
	c.factory = func(*l4lbdrv.FixedConfig, *l4lbdrv.DynamicConfig, Driver) (Driver, error) { return d, nil }
	must(t, c.BindInterface("eth-test"))
	must(t, c.UpdateVip(bgpVIP, false))
	filterPorts(t, c, bgpVIP)
	must(t, c.Start(context.Background()))
	return c, d
}

func routeTo(ip string) []dataplane.PortRoute {
	return []dataplane.PortRoute{{Proto: "tcp", Port: 8443, Dest: stat.DestEntry{IPAddr: netip.MustParseAddr(ip), HardwareAddr: bgpDests[1].HardwareAddr}}}
}

// TestBGPWithdrawsWithoutBackend: a balancer that has nobody to forward to announces
// nothing, and does again as soon as a port route or a popcache node is there.
func TestBGPWithdrawsWithoutBackend(t *testing.T) {
	r, router := startBGPRouter(t)
	c, _ := newBGPController(t)
	must(t, c.BindInterface("eth-test"))
	must(t, c.UpdateVip(bgpVIP, false))
	filterPorts(t, c, bgpVIP)
	must(t, c.Start(context.Background()))
	must(t, c.SetBgpSpeaker(dataplane.BgpSpeakerSetting{Speaker: session(router), VIPs: []netip.Addr{bgpVIP}}))
	announced := func() bool { return len(r.NextHops(bgpVIPNet)) == 1 }
	gone := func() bool {
		return len(r.Prefixes()) == 0 && leftOutMentions(bgpStat(c), reasonNoBackend)
	}
	waitFor(t, "a popcache node: announced", announced)
	must(t, c.UpdateDestinations(bgpDests[:1]))
	waitFor(t, "the node itself only: withdrawn", gone)
	must(t, c.SetPortRoutes(routeTo("198.51.100.30"), nil))
	waitFor(t, "a port route: announced", announced)
	must(t, c.SetPortRoutes(nil, nil))
	waitFor(t, "no route: withdrawn", gone)
	must(t, c.UpdateDestinations(bgpDests))
	waitFor(t, "a popcache node again: announced", announced)
	if r.Established() != 1 {
		t.Fatal("the session did not stay")
	}
}

// TestBGPBackends: what counts as a node to forward to.
func TestBGPBackends(t *testing.T) {
	policy := func(port uint16) []dataplane.SourcePolicy {
		return []dataplane.SourcePolicy{{Proto: "tcp", Port: port, Allow: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}}}
	}
	for _, tc := range []struct {
		name     string
		dests    []stat.DestEntry
		routes   []dataplane.PortRoute
		policies []dataplane.SourcePolicy
		fail     string
		running  bool
	}{
		{name: "popcache", dests: bgpDests, running: true},
		{name: "popcache, routes refused", dests: bgpDests, routes: routeTo("198.51.100.30"), fail: "routes", running: true},
		{name: "itself only", dests: bgpDests[:1]},
		{name: "a route", dests: bgpDests[:1], routes: routeTo("198.51.100.30"), running: true},
		{name: "a closed port", dests: bgpDests[:1], routes: routeTo("0.0.0.0")},
		{name: "a refused route", dests: bgpDests[:1], routes: routeTo("198.51.100.30"), fail: "routes"},
		{name: "a route with a policy", dests: bgpDests[:1], routes: routeTo("198.51.100.30"), policies: policy(8443), running: true},
		{name: "policies unsupported, on another port", dests: bgpDests[:1], routes: routeTo("198.51.100.30"), policies: policy(9443), fail: "policies", running: true},
		{name: "policies unsupported, on the route's port", dests: bgpDests[:1], routes: routeTo("198.51.100.30"), policies: policy(8443), fail: "policies"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, d := newRefusingNode(t)
			must(t, c.UpdateDestinations(tc.dests))
			d.fail = tc.fail
			<-c.bgpKick
			if err := c.SetPortRoutes(tc.routes, tc.policies); (err != nil) != (tc.fail != "") {
				t.Fatalf("SetPortRoutes: %v", err)
			}
			if len(c.bgpKick) != 1 { // nobody takes them: no speaker runs
				t.Fatal("bgpLoop was not told")
			}
			running := func() bool { c.mu.Lock(); defer c.mu.Unlock(); return c.bgpHealthLocked().Running }
			if running() != tc.running {
				t.Fatalf("running %v, want %v", running(), tc.running)
			}
			// A rebuilt driver has the routes, whatever the one before it said.
			must(t, c.Stop())
			must(t, c.Start(context.Background()))
			if want := tc.running || tc.fail == "routes"; running() != want {
				t.Fatalf("after a rebuild: running %v, want %v", running(), want)
			}
		})
	}
}

// TestBGPHealthAfterRefusedUpdate: an IPv4 VIP or a port filter that the driver refused
// is not taken to be in force, until one is accepted.
func TestBGPHealthAfterRefusedUpdate(t *testing.T) {
	c, d := newRefusingNode(t)
	want := func(step string, serving, filtered bool) {
		t.Helper()
		c.mu.Lock()
		h := c.bgpHealthLocked()
		c.mu.Unlock()
		if slices.Contains(h.Serving, bgpVIP) != serving || h.DropsUndeclaredPorts != filtered {
			t.Fatalf("%s: serving %v, drops undeclared ports %v", step, h.Serving, h.DropsUndeclaredPorts)
		}
	}
	filter := []dataplane.PortFilterVIP{{VIP: bgpVIP}}
	want("started", true, true)
	d.fail = "filter"
	if err := c.SetPortFilter(filter); err == nil {
		t.Fatal("the driver's error was lost")
	}
	want("filter refused", true, false)
	d.fail = ""
	must(t, c.SetPortFilter(filter))
	want("filter accepted", true, true)
	d.fail = "vip"
	if err := c.UpdateVip(bgpVIP, false); err == nil {
		t.Fatal("the driver's error was lost")
	}
	want("VIP refused", false, false)
	d.fail = ""
	must(t, c.UpdateVip(bgpVIP, false))
	want("VIP accepted", true, true)
}

// leftRoutes is a refusingUpdates whose port table still leads to a node, or not,
// whatever it refused.
type leftRoutes struct {
	refusingUpdates
	left    bool
	readErr error
}

func (d *leftRoutes) RoutesToNode() (bool, error) { return d.left, d.readErr }

// TestBGPBackendAfterRefusedRoutes: routes that the driver refused do not count, the ones
// from before that are still programmed do; the next update that goes through programs
// the declared ones.
func TestBGPBackendAfterRefusedRoutes(t *testing.T) {
	filter := []dataplane.PortFilterVIP{{VIP: bgpVIP}}
	for name, update := range map[string]func(*Controller) error{
		"destinations": func(c *Controller) error { return c.UpdateDestinations(bgpDests[:1]) },
		"VIP":          func(c *Controller) error { return c.UpdateVip(bgpVIP, true) },
		"port filter":  func(c *Controller) error { return c.SetPortFilter(filter) },
		"MTU":          func(c *Controller) error { return c.UpdateMtu(1400) },
		"routes":       func(c *Controller) error { return c.SetPortRoutes(routeTo("198.51.100.31"), nil) },
	} {
		t.Run(name, func(t *testing.T) {
			d := &leftRoutes{left: true}
			d.logger = quietLogger()
			d.supported.Store(true)
			c, _ := newBGPController(t)
			c.factory = func(*l4lbdrv.FixedConfig, *l4lbdrv.DynamicConfig, Driver) (Driver, error) { return d, nil }
			must(t, c.BindInterface("eth-test"))
			must(t, c.UpdateVip(bgpVIP, false))
			must(t, c.SetPortFilter(filter))
			must(t, c.Start(context.Background()))
			must(t, c.UpdateDestinations(bgpDests[:1]))
			must(t, c.SetPortRoutes(routeTo("198.51.100.30"), nil))
			refused := func(step string, want bool) {
				t.Helper()
				d.fail = "routes"
				if err := c.SetPortRoutes(routeTo("198.51.100.31"), nil); err == nil {
					t.Fatal("the driver's error was lost")
				}
				d.fail = ""
				c.mu.Lock()
				defer c.mu.Unlock()
				if got := c.bgpHealthLocked().Running; got != want {
					t.Fatalf("%s: running %v, want %v", step, got, want)
				}
			}
			refused("the routes from before are there", true)
			d.readErr = errors.New("cannot read")
			refused("not known", false)
			d.left, d.readErr = true, nil
			refused("known again", true)
			d.left, d.readErr = false, nil
			refused("no route is there", false)
			for len(c.bgpKick) > 0 {
				<-c.bgpKick
			}
			must(t, update(c))
			c.mu.Lock()
			defer c.mu.Unlock()
			if !c.bgpHealthLocked().Running || len(c.bgpKick) != 1 {
				t.Fatalf("after an update that went through: %+v, bgpLoop told %v", c.bgpHealthLocked(), len(c.bgpKick) == 1)
			}
		})
	}
}
