//go:build linux

package pathprobe

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"

	"github.com/on-keyday/kscale/netmgr"
	"github.com/on-keyday/kscale/stat"
)

// TestBrokenDecapIsSeenPerPair probes two nodes from a front, over veths and a bridge.
// Both are set up by netmgr as netagent does it. The decapsulation is then broken on
// one, in each of the ways below; only that pair becomes unreachable, and it comes back
// with the repair.
//
// Needs CAP_NET_ADMIN and CAP_NET_RAW over a network namespace and the ipip, veth and
// bridge modules; guarded so plain `go test ./...` skips it. Run with:
//
//	unshare -rn env KSCALE_NETNS_TEST=1 go test -run TestBrokenDecap ./l4lb/pathprobe/
func TestBrokenDecapIsSeenPerPair(t *testing.T) {
	if os.Getenv("KSCALE_NETNS_TEST") != "1" {
		t.Skip("set KSCALE_NETNS_TEST=1 under `unshare -rn` (needs CAP_NET_ADMIN, CAP_NET_RAW, ipip)")
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	link := func(name string) netlink.Link {
		t.Helper()
		l, err := netlink.LinkByName(name)
		must(err)
		return l
	}
	sysctl := func(path, value string) {
		t.Helper()
		must(os.WriteFile("/proc/sys/net/ipv4/"+path, []byte(value), 0o644))
	}
	home, err := netns.Get()
	must(err)
	defer home.Close()
	defer func() { _ = netns.Set(home) }()
	front, err := netns.New() // and enters it
	must(err)
	defer front.Close()
	in := func(ns netns.NsHandle, f func()) {
		t.Helper()
		must(netns.Set(ns))
		defer func() { must(netns.Set(front)) }()
		f()
	}

	la := netlink.NewLinkAttrs()
	la.Name = "br0"
	must(netlink.LinkAdd(&netlink.Bridge{LinkAttrs: la}))
	must(netlink.LinkSetUp(link("br0")))
	// join puts name, with addr, on the bridge from ns.
	join := func(ns netns.NsHandle, name, addr string) Node {
		t.Helper()
		la := netlink.NewLinkAttrs()
		la.Name = name
		must(netlink.LinkAdd(&netlink.Veth{LinkAttrs: la, PeerName: "p" + name}))
		must(netlink.LinkSetMaster(link("p"+name), link("br0")))
		must(netlink.LinkSetUp(link("p" + name)))
		must(netlink.LinkSetNsFd(link(name), int(ns)))
		n := Node{Addr: netip.MustParseAddr(addr)}
		in(ns, func() {
			a, err := netlink.ParseAddr(addr + "/24")
			must(err)
			must(netlink.AddrAdd(link(name), a))
			must(netlink.LinkSetUp(link(name)))
			must(netlink.LinkSetUp(link("lo")))
			n.MAC = link(name).Attrs().HardwareAddr
		})
		return n
	}
	self := join(front, "kfront", testSelf.Addr.String())
	// A front has a default route. Without a way back to the VIP its rp_filter, if set
	// (new namespaces inherit the host's), drops the ARP request by which a node looks
	// the front up to answer: it comes from the VIP.
	must(netlink.RouteAdd(&netlink.Route{LinkIndex: link("kfront").Attrs().Index, Gw: net.ParseIP("198.51.100.1")}))
	nodeNS := func() netns.NsHandle {
		ns, err := netns.New()
		must(err)
		must(netns.Set(front))
		t.Cleanup(func() { ns.Close() })
		return ns
	}
	ns1, ns2 := nodeNS(), nodeNS()
	d1, d2 := join(ns1, "knode1", testD1.Addr.String()), join(ns2, "knode2", testD2.Addr.String())
	remotes := []netmgr.RemoteInfo{{Address: self.Addr, MacAddress: [6]byte(self.MAC)}}
	quiet := slog.New(slog.DiscardHandler)
	// decap sets the node up, or repairs it.
	decap := func(ns netns.NsHandle, dev string) {
		t.Helper()
		in(ns, func() {
			sysctl("conf/all/rp_filter", "0") // the effective value is the larger of all's and the device's
			m, err := netmgr.NewVIPManager()
			must(err)
			must(m.UpdateVIP(netip.PrefixFrom(testVIP, 32), quiet))
			must(m.BindToDevice(dev, quiet))
			must(m.UpdateRemote(remotes, quiet))
		})
	}
	decap(ns1, "knode1")
	decap(ns2, "knode2")
	tunnel := strings.ReplaceAll(self.MAC.String(), ":", "")

	p := New(func() (*Targets, error) {
		return &Targets{Interface: "kfront", VIP: testVIP, MTU: 1500, Self: self, Dests: []Node{d1, d2}}, nil
	}, slog.Default())
	// Opened here: Run's goroutine is on another thread, in another namespace.
	conn, err := openPacket("kfront", p.id)
	must(err)
	opened := false
	p.open = func(string, uint16) (io.ReadWriteCloser, error) {
		if opened {
			return nil, net.ErrClosed
		}
		opened = true
		return conn, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); p.Run(ctx) }()
	defer func() { cancel(); <-done }()

	// wait until node 1 is in the state; node 2 must be reachable all the time.
	seen2 := false
	wait := func(when, state string) (s1, s2 stat.PathProbeStat) {
		t.Helper()
		for end := time.Now().Add(10 * time.Second); ; time.Sleep(50 * time.Millisecond) {
			all, problem := p.Stat()
			if len(all) == 2 {
				s1, s2 = all[0], all[1]
				seen2 = seen2 || s2.State == StateReachable
				if seen2 && (s2.State != StateReachable || s2.LostTotal != 0) {
					t.Fatalf("%s: node 2 is touched: %+v", when, s2)
				}
				if s1.State == state && seen2 {
					t.Logf("%s: %+v / %+v", when, s1, s2)
					return s1, s2
				}
			}
			if time.Now().After(end) {
				t.Fatalf("%s: node 1 is not %s: %+v, problem %q", when, state, all, problem)
			}
		}
	}
	if s1, s2 := wait("set up", StateReachable); s1.ProbeRTT <= 0 || s2.ProbeRTT <= 0 || s1.LastSuccess == 0 {
		t.Fatalf("%+v / %+v", s1, s2)
	}
	for _, b := range []struct {
		name string
		do   func()
	}{
		{"rp_filter strict on the tunnel", func() { sysctl("conf/"+tunnel+"/rp_filter", "1") }},
		{"the tunnel is gone", func() { must(netlink.LinkDel(link(tunnel))) }},
		// The node forwards, and its way to the VIP is node 2, which would answer: only
		// the probe's TTL keeps node 1 from looking reachable.
		{"the VIP is not on lo", func() {
			sysctl("ip_forward", "1")
			must(netlink.AddrDel(link("lo"), &netlink.Addr{IPNet: &net.IPNet{IP: testVIP.AsSlice(), Mask: net.CIDRMask(32, 32)}}))
			must(netlink.RouteReplace(&netlink.Route{Dst: &net.IPNet{IP: testVIP.AsSlice(), Mask: net.CIDRMask(32, 32)}, Gw: d2.Addr.AsSlice()}))
		}},
		{"a smaller MTU at the node", func() { must(netlink.LinkSetMTU(link("knode1"), 1400)) }},
	} {
		in(ns1, b.do)
		wait(b.name, StateUnreachable)
		in(ns1, func() { must(netlink.LinkSetMTU(link("knode1"), 1500)) })
		decap(ns1, "knode1")
		wait("after: "+b.name, StateReachable)
	}
}
