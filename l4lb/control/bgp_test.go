package control

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/on-keyday/kscale/bgp/speaker"
	"github.com/on-keyday/kscale/dataplane"
	"github.com/on-keyday/kscale/l4lb/l4lbdrv"
	pbstat "github.com/on-keyday/kscale/protobuf/proto/stat"
	"github.com/on-keyday/kscale/stat"
)

var (
	bgpVIP     = netip.MustParseAddr("203.0.113.10")
	bgpVIP2    = netip.MustParseAddr("203.0.113.11")
	bgpVIPNet  = netip.PrefixFrom(bgpVIP, 32)
	bgpNode    = netip.MustParseAddr("198.51.100.11") // the node's address on the router's segment
	bgpVIP6    = netip.MustParseAddr("2001:db8::10")
	bgpVIP6Net = netip.PrefixFrom(bgpVIP6, 128)
	bgpNode6   = netip.MustParseAddr("2001:db8:1::11")
)

// Documentation ASNs (RFC 5398).
const (
	bgpRouterAS = 64496
	bgpNodeAS   = 64497
)

// bgpDests is what the control plane tells the node to forward to, itself first.
var bgpDests = []stat.DestEntry{
	{IPAddr: bgpNode, HardwareAddr: net.HardwareAddr{0, 0, 0x5e, 0, 0x53, 1}},
	{ServerID: 1, IPAddr: netip.MustParseAddr("198.51.100.20"), HardwareAddr: net.HardwareAddr{0, 0, 0x5e, 0, 0x53, 2}},
}

// portFilterDriver is a stub driver whose balancer object enforces the port
// filter (B7) while supported is set, as l4lbdrv.L4LB reports it.
type portFilterDriver struct {
	StubDriver
	supported atomic.Bool
}

func (d *portFilterDriver) PortFilterSupported() bool { return d.supported.Load() }

// filterPorts switches the port filter on for vips (each accepting tcp:443),
// off for every other VIP, as the control plane's SetPortFilter push does.
func filterPorts(t *testing.T, c *Controller, vips ...netip.Addr) {
	t.Helper()
	set := []dataplane.PortFilterVIP{}
	for _, v := range vips {
		set = append(set, dataplane.PortFilterVIP{VIP: v, Ports: []dataplane.PortFilterPort{{Proto: "tcp", Port: 443}}})
	}
	must(t, c.SetPortFilter(set))
}

func quietLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// startBGPRouter runs a Receiver standing in for the router.
func startBGPRouter(t *testing.T) (*speaker.Receiver, netip.AddrPort) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := speaker.NewReceiver(speaker.ReceiverConfig{LocalAS: bgpRouterAS, RouterID: netip.MustParseAddr("198.51.100.1"), HoldTime: 9, Logger: quietLogger()})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- r.Serve(ctx, ln) }()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	return r, netip.MustParseAddrPort(ln.Addr().String())
}

// newBGPController is an l4lb controller on a stub driver, bound to an
// interface whose address is bgpNode, with fast BGP pacing.
func newBGPController(t *testing.T) (*Controller, *portFilterDriver) {
	t.Helper()
	d := &portFilterDriver{StubDriver: StubDriver{logger: quietLogger()}}
	d.supported.Store(true)
	c := New(&l4lbdrv.FixedConfig{}, func(_ *l4lbdrv.FixedConfig, _ *l4lbdrv.DynamicConfig, _ Driver) (Driver, error) {
		return d, nil
	}, quietLogger())
	c.ifaceAddr = func(name string, router netip.Addr, vips []netip.Addr) (netip.Addr, bool, error) {
		if name != "eth-test" {
			return interfaceIPv4(name, router, vips) // "" -> no interface bound
		}
		return bgpNode, false, nil // the router stand-in is on loopback
	}
	c.ifaceAddr6 = func(name string, vips []netip.Addr) (netip.Addr, error) {
		if name != "eth-test" {
			return interfaceIPv6(name, vips)
		}
		return bgpNode6, nil
	}
	c.xdpAttached = func(string, string) (bool, error) { return false, nil } // a stub driver attaches nothing
	c.hostStopping = func() bool { return false }
	must(t, c.UpdateDestinations(bgpDests))
	c.bgpDrainSettle = 50 * time.Millisecond
	c.bgpPollEvery = 50 * time.Millisecond
	c.bgpRetryMin = 50 * time.Millisecond
	t.Cleanup(c.CloseBGP)
	return c, d
}

func session(router netip.AddrPort) *dataplane.BgpSpeakerConfig {
	return &dataplane.BgpSpeakerConfig{Peer: router, LocalAS: bgpNodeAS, PeerAS: bgpRouterAS, HoldTime: 9}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for: %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// bgpStat is the controller's bgp Stats entry (nil when none).
func bgpStat(c *Controller) *pbstat.BgpStat {
	for _, s := range c.Stats() {
		if s.Bgp != nil {
			return s.Bgp
		}
	}
	return nil
}

func leftOutMentions(b *pbstat.BgpStat, s string) bool {
	if b == nil || b.BgpLeftOut == nil {
		return false
	}
	return slices.ContainsFunc(b.BgpLeftOut.Items, func(e string) bool { return strings.Contains(e, s) })
}

// TestBGPFollowsDeclarationAndHealth drives one l4lb controller against a
// router stand-in through the life of a VIP route.
func TestBGPFollowsDeclarationAndHealth(t *testing.T) {
	r, router := startBGPRouter(t)
	c, d := newBGPController(t)
	must(t, c.BindInterface("eth-test"))
	must(t, c.UpdateVip(bgpVIP, false))
	must(t, c.Start(context.Background()))
	set := dataplane.BgpSpeakerSetting{Speaker: session(router), VIPs: []netip.Addr{bgpVIP}}

	// Before the port filter covers the VIP (off, or on for another VIP only):
	// the session comes up and nothing is announced, and the node says why.
	filterPorts(t, c, bgpVIP2)
	must(t, c.SetBgpSpeaker(set))
	waitFor(t, "session established", func() bool { return r.Established() == 1 })
	waitFor(t, "reason in status", func() bool {
		b := bgpStat(c)
		return b != nil && strings.HasPrefix(b.BgpSession, "established") && leftOutMentions(b, "undeclared ports")
	})
	time.Sleep(200 * time.Millisecond) // several decisions
	if got := r.Prefixes(); len(got) != 0 {
		t.Fatalf("announced %v while the balancer does not drop undeclared ports", got)
	}
	if b := bgpStat(c); len(b.BgpAnnounced.Items) != 0 {
		t.Fatalf("status reports announced %v", b.BgpAnnounced.Items)
	}

	// Health complete: VIP/32 with this node as the next hop.
	filterPorts(t, c, bgpVIP)
	waitFor(t, "VIP/32 via the node", func() bool { return slices.Equal(r.NextHops(bgpVIPNet), []netip.Addr{bgpNode}) })
	if paths := r.Best(bgpVIPNet); len(paths) != 1 || paths[0].PeerAS != bgpNodeAS || paths[0].PeerID != bgpNode {
		t.Fatalf("best paths %+v", paths)
	}
	waitFor(t, "status lists the route", func() bool {
		b := bgpStat(c)
		return b != nil && slices.Equal(b.BgpAnnounced.Items, []string{bgpVIPNet.String()})
	})

	// The filter goes off for the VIP: withdrawn. A balancer object that does
	// not enforce the filter (one built before B7) counts as off too.
	filterPorts(t, c)
	waitFor(t, "filter off: withdrawn", func() bool { return len(r.Prefixes()) == 0 })
	filterPorts(t, c, bgpVIP)
	waitFor(t, "filter on: announced", func() bool { return len(r.NextHops(bgpVIPNet)) == 1 })
	d.supported.Store(false)
	waitFor(t, "object without the filter: withdrawn", func() bool { return len(r.Prefixes()) == 0 })
	waitFor(t, "reason in status", func() bool { return leftOutMentions(bgpStat(c), "undeclared ports") })
	d.supported.Store(true)
	waitFor(t, "filtering object: announced", func() bool { return len(r.NextHops(bgpVIPNet)) == 1 })

	// A desired VIP the balancer has not programmed is left out, with a reason.
	set.VIPs = []netip.Addr{bgpVIP, bgpVIP2}
	must(t, c.SetBgpSpeaker(set))
	waitFor(t, "unprogrammed VIP explained", func() bool { return leftOutMentions(bgpStat(c), "203.0.113.11: not programmed") })
	if got := r.Prefixes(); !slices.Equal(got, []netip.Prefix{bgpVIPNet}) {
		t.Fatalf("router has %v", got)
	}

	// The running speaker: a change that must not restart the session keeps it.
	running := func() *speaker.Speaker { c.mu.Lock(); defer c.mu.Unlock(); return c.bgpSp }
	sp := running()

	// MED follows the declaration.
	s2 := *set.Speaker
	s2.MED = 20
	set.Speaker = &s2
	must(t, c.SetBgpSpeaker(set))
	waitFor(t, "MED 20", func() bool { p := r.Best(bgpVIPNet); return len(p) == 1 && p[0].MED == 20 })
	if running() != sp {
		t.Fatal("a MED change restarted the session")
	}

	// Drain: the route goes, the session stays.
	s3 := *set.Speaker
	s3.Drain = true
	set.Speaker = &s3
	must(t, c.SetBgpSpeaker(set))
	waitFor(t, "drained: withdrawn", func() bool { return len(r.Prefixes()) == 0 })
	waitFor(t, "drain in status", func() bool { return leftOutMentions(bgpStat(c), "drained") })
	if running() != sp || r.Established() != 1 {
		t.Fatal("drain ended the session")
	}
	s4 := *set.Speaker
	s4.Drain = false
	set.Speaker = &s4
	must(t, c.SetBgpSpeaker(set))
	waitFor(t, "undrained: announced again", func() bool { return len(r.NextHops(bgpVIPNet)) == 1 })

	// The VIP leaves the declaration: its /32 is withdrawn (the balancer still
	// has it programmed; UpdateVip never removes).
	set.VIPs = nil
	must(t, c.SetBgpSpeaker(set))
	waitFor(t, "deleted VIP withdrawn", func() bool { return len(r.Prefixes()) == 0 })
	set.VIPs = []netip.Addr{bgpVIP}
	must(t, c.SetBgpSpeaker(set))
	waitFor(t, "VIP back", func() bool { return len(r.NextHops(bgpVIPNet)) == 1 })

	// The dataplane stops: withdrawn. Starts again: announced.
	must(t, c.Stop())
	waitFor(t, "stopped: withdrawn", func() bool { return len(r.Prefixes()) == 0 })
	waitFor(t, "not running in status", func() bool { return leftOutMentions(bgpStat(c), "not running") })
	must(t, c.Start(context.Background()))
	waitFor(t, "restarted: announced", func() bool { return len(r.NextHops(bgpVIPNet)) == 1 })

	// The declaration goes: the speaker stops (Cease), the router drops the
	// route at once, and the node reports no BGP state.
	must(t, c.SetBgpSpeaker(dataplane.BgpSpeakerSetting{VIPs: []netip.Addr{bgpVIP}}))
	waitFor(t, "session closed", func() bool { return r.Established() == 0 && len(r.Prefixes()) == 0 })
	if b := bgpStat(c); b != nil {
		t.Fatalf("bgp status without a declaration: %+v", b)
	}
}

// TestBGPNotRunWithoutDeclaration: a node with no bgp_speaker entry dials
// nothing and reports nothing, whatever its balancer does.
func TestBGPNotRunWithoutDeclaration(t *testing.T) {
	c, _ := newBGPController(t)
	filterPorts(t, c, bgpVIP)
	must(t, c.BindInterface("eth-test"))
	must(t, c.UpdateVip(bgpVIP, false))
	must(t, c.Start(context.Background()))
	// The control plane pushes "no session" to an l4lb no entry matches.
	must(t, c.SetBgpSpeaker(dataplane.BgpSpeakerSetting{VIPs: []netip.Addr{bgpVIP}}))
	time.Sleep(300 * time.Millisecond)
	c.bgpMu.Lock()
	running := c.bgpCancel != nil
	c.bgpMu.Unlock()
	if running {
		t.Fatal("bgp loop runs without a declaration")
	}
	if b := bgpStat(c); b != nil {
		t.Fatalf("bgp status without a declaration: %+v", b)
	}
}

// TestBGPNoAddressNoSession: without an IPv4 address on the bound interface
// there is no router ID or next hop; no session is opened and the status says
// why.
func TestBGPNoAddressNoSession(t *testing.T) {
	r, router := startBGPRouter(t)
	c, _ := newBGPController(t)
	filterPorts(t, c, bgpVIP)
	must(t, c.UpdateVip(bgpVIP, false))
	must(t, c.SetBgpSpeaker(dataplane.BgpSpeakerSetting{Speaker: session(router), VIPs: []netip.Addr{bgpVIP}}))
	waitFor(t, "reason in status", func() bool {
		b := bgpStat(c)
		return b != nil && strings.Contains(b.BgpSession, "no interface bound")
	})
	if r.Established() != 0 {
		t.Fatal("session opened without a router ID")
	}
	// Binding the interface is enough to bring the session up.
	must(t, c.BindInterface("eth-test"))
	waitFor(t, "session after bind", func() bool { return r.Established() == 1 })
}

// TestSetBgpSpeakerRefusesBadSession: a session the speaker could not run is
// refused at the push and changes nothing.
func TestSetBgpSpeakerRefusesBadSession(t *testing.T) {
	c, _ := newBGPController(t)
	good := dataplane.BgpSpeakerConfig{Peer: netip.MustParseAddrPort("198.51.100.1:179"), LocalAS: bgpNodeAS, PeerAS: bgpRouterAS}
	for name, mod := range map[string]func(*dataplane.BgpSpeakerConfig){
		"IPv6 peer":  func(s *dataplane.BgpSpeakerConfig) { s.Peer = netip.MustParseAddrPort("[2001:db8::1]:179") },
		"no port":    func(s *dataplane.BgpSpeakerConfig) { s.Peer = netip.AddrPortFrom(s.Peer.Addr(), 0) },
		"AS 0":       func(s *dataplane.BgpSpeakerConfig) { s.LocalAS = 0 },
		"AS_TRANS":   func(s *dataplane.BgpSpeakerConfig) { s.PeerAS = 23456 },
		"hold 2":     func(s *dataplane.BgpSpeakerConfig) { s.HoldTime = 2 },
		"no peer AS": func(s *dataplane.BgpSpeakerConfig) { s.PeerAS = 0 },
	} {
		s := good
		mod(&s)
		if err := c.SetBgpSpeaker(dataplane.BgpSpeakerSetting{Speaker: &s}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	c.bgpMu.Lock()
	defer c.bgpMu.Unlock()
	if c.bgpCancel != nil {
		t.Fatal("a refused session started the loop")
	}
}

// TestPickIPv4: the address in the router's subnet goes before the ones listed earlier,
// and only that one is a source to dial from.
func TestPickIPv4(t *testing.T) {
	addrs := func(cidrs ...string) []net.Addr {
		var out []net.Addr
		for _, c := range cidrs {
			ip, n, err := net.ParseCIDR(c)
			must(t, err)
			out = append(out, &net.IPNet{IP: ip, Mask: n.Mask})
		}
		return out
	}
	for _, tc := range []struct {
		name   string
		addrs  []net.Addr
		router string
		want   string // "": none
		onLink bool
	}{
		{"one address", addrs("198.51.100.11/24"), "198.51.100.1", "198.51.100.11", true},
		{"the second is in the router's subnet", addrs("192.0.2.11/24", "2001:db8::11/64", "198.51.100.11/24"), "198.51.100.1", "198.51.100.11", true},
		{"two in the router's subnet", addrs("198.51.100.11/24", "198.51.100.12/24"), "198.51.100.1", "198.51.100.11", true},
		{"the router is in no subnet", addrs("192.0.2.11/24", "198.51.100.11/24"), "203.0.113.1", "192.0.2.11", false},
		{"a host address", addrs("198.51.100.11/32"), "198.51.100.1", "198.51.100.11", false},
		{"a VIP in the router's subnet", addrs("198.51.100.11/24", "203.0.113.10/24"), "203.0.113.1", "198.51.100.11", false},
		{"link-local only", addrs("169.254.0.11/16"), "169.254.0.1", "", false},
		{"IPv6 only", addrs("2001:db8::11/64"), "198.51.100.1", "", false},
	} {
		var want netip.Addr
		if tc.want != "" {
			want = netip.MustParseAddr(tc.want)
		}
		if got, onLink := pickIPv4(tc.addrs, netip.MustParseAddr(tc.router), []netip.Addr{bgpVIP}); got != want || onLink != tc.onLink {
			t.Errorf("%s: %v on link %v, want %v on link %v", tc.name, got, onLink, want, tc.onLink)
		}
	}
	c, _ := newBGPController(t)
	for _, onLink := range []bool{true, false} {
		cfg, err := c.speakerConfig(session(netip.MustParseAddrPort("198.51.100.1:179")), bgpNode, onLink)
		must(t, err)
		if cfg.RouterID != bgpNode || cfg.LocalAddr.IsValid() != onLink || onLink && cfg.LocalAddr != bgpNode {
			t.Errorf("on link %v: router ID %v, source %v", onLink, cfg.RouterID, cfg.LocalAddr)
		}
	}
}
