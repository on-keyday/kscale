//go:build linux

package control

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"

	"github.com/on-keyday/kscale/bgp/speaker"
	"github.com/on-keyday/kscale/dataplane"
)

// TestProtectedSessionWithFRR runs the l4lb's BGP session with GTSM and TCP MD5 against
// FRR's bgpd (neighbor ttl-security hops, neighbor password) on a veth: turning
// each on, and a new key, at the node first and then at FRR, does not take the VIP route
// out, and
// a node without the key gets no session. What FRR does with a node that lacks GTSM is
// only logged: FRR 10.2.1 fails its first session and lets a later one come up.
//
// It needs KSCALE_FRR_TEST=1, FRR's daemons in /usr/lib/frr and CAP_NET_ADMIN, and it
// writes /etc/frr: run it in a privileged container of the frrouting/frr image.
func TestProtectedSessionWithFRR(t *testing.T) {
	if os.Getenv("KSCALE_FRR_TEST") != "1" {
		t.Skip("set KSCALE_FRR_TEST=1 in a privileged container of the frrouting/frr image")
	}
	routerIP := netip.MustParseAddr("198.51.100.1")
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	home, err := netns.Get()
	must(t, err)
	defer home.Close()
	router, err := netns.New()
	must(t, err)
	defer router.Close()
	must(t, netns.Set(home))
	inRouter := func(f func() error) {
		t.Helper()
		must(t, netns.Set(router))
		err := f()
		must(t, netns.Set(home))
		must(t, err)
	}
	up := func(name, addr string) error {
		l, err := netlink.LinkByName(name)
		if err != nil {
			return err
		}
		if addr != "" {
			a, err := netlink.ParseAddr(addr)
			if err != nil {
				return err
			}
			if err := netlink.AddrAdd(l, a); err != nil {
				return err
			}
		}
		return netlink.LinkSetUp(l)
	}
	la := netlink.NewLinkAttrs()
	la.Name = "protlb"
	must(t, netlink.LinkAdd(&netlink.Veth{LinkAttrs: la, PeerName: "protrt", PeerNamespace: netlink.NsFd(router)}))
	t.Cleanup(func() {
		if l, err := netlink.LinkByName("protlb"); err == nil {
			_ = netlink.LinkDel(l)
		}
	})
	must(t, up("protlb", bgpNode.String()+"/24"))
	inRouter(func() error {
		if err := up("lo", ""); err != nil {
			return err
		}
		return up("protrt", routerIP.String()+"/24")
	})

	must(t, os.WriteFile("/etc/frr/frr.conf", fmt.Appendf(nil, `
router bgp %d
 bgp router-id %v
 no bgp ebgp-requires-policy
 neighbor %v remote-as %d
 neighbor %v passive
`, bgpRouterAS, routerIP, bgpNode, bgpNodeAS, bgpNode), 0o644))
	must(t, os.WriteFile("/etc/frr/vtysh.conf", nil, 0o644))
	run := func(args ...string) []byte {
		t.Helper()
		var out []byte
		inRouter(func() error {
			var err error
			if out, err = exec.Command("vtysh", args...).Output(); err != nil {
				return fmt.Errorf("vtysh %v: %w\n%s", args, err, out)
			}
			return nil
		})
		return out
	}
	for _, d := range []string{"mgmtd", "zebra", "bgpd"} {
		inRouter(exec.Command("/usr/lib/frr/"+d, "-d", "-A", "127.0.0.1").Run)
		pid := "/var/run/frr/" + d + ".pid"
		t.Cleanup(func() {
			if b, err := os.ReadFile(pid); err == nil {
				_ = exec.Command("kill", string(b[:len(b)-1])).Run()
			}
		})
	}
	run("-b")
	neighbor := func(what string) {
		t.Helper()
		run("-c", "configure terminal", "-c", fmt.Sprintf("router bgp %d", bgpRouterAS), "-c", fmt.Sprintf("neighbor %v %s", bgpNode, what))
	}
	// route is whether FRR has the VIP route, and whether it is stale.
	route := func() (has, stale bool) {
		t.Helper()
		var b struct {
			Routes map[string][]struct {
				Stale bool `json:"stale"`
			} `json:"routes"`
		}
		out := run("-c", "show bgp ipv4 unicast json")
		if err := json.Unmarshal(out, &b); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		p := b.Routes[bgpVIPNet.String()]
		return len(p) > 0, len(p) > 0 && p[0].Stale
	}
	fresh := func() bool { has, stale := route(); return has && !stale }
	within := func(what string, limit time.Duration, cond func() bool) time.Duration {
		t.Helper()
		start := time.Now()
		for !cond() {
			if time.Since(start) > limit {
				t.Fatalf("not within %v: %s\n%s", limit, what, run("-c", "show bgp neighbors"))
			}
			time.Sleep(20 * time.Millisecond)
		}
		return time.Since(start)
	}

	c, _ := newNodeController(t, bgpNode, &xdpLink{})
	c.bgpRetryMin = 500 * time.Millisecond
	must(t, c.Start(context.Background()))
	set := func(hops uint8, key string) {
		t.Helper()
		sp := session(netip.AddrPortFrom(routerIP, 179))
		sp.GTSMHops, sp.TCPMD5Key = hops, speaker.Key(key)
		must(t, c.SetBgpSpeaker(dataplane.BgpSpeakerSetting{Speaker: sp, VIPs: []netip.Addr{bgpVIP}}))
	}

	set(0, "")
	within("route", 20*time.Second, fresh)

	// Each change: the node first, then, a while later, the router. The route stays.
	for _, tc := range []struct {
		hops        uint8
		key, atPeer string
	}{
		{1, "", "ttl-security hops 1"},
		{1, "first-key", "password first-key"},
		{1, "second-key", "password second-key"},
	} {
		set(tc.hops, tc.key)
		within("route stale", 5*time.Second, func() bool { _, stale := route(); return stale })
		check := func() bool {
			has, stale := route()
			if !has {
				t.Fatalf("%s: the route is gone at FRR", tc.atPeer)
			}
			return !stale
		}
		for end := time.Now().Add(13 * time.Second); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
			check()
		}
		s := bgpStat(c)
		if !strings.HasPrefix(s.BgpSession, "connecting") {
			t.Errorf("%s, not yet at the router: %s", tc.atPeer, s.BgpSession)
		}
		t.Logf("%s, not yet at the router: %s", tc.atPeer, s.BgpLastError)
		neighbor(tc.atPeer)
		t.Logf("%s: route fresh again after %v; node: %s", tc.atPeer, within("route fresh", 60*time.Second, check), bgpStat(c).BgpSession)
	}

	set(1, "")
	time.Sleep(12 * time.Second) // longer than a dial takes to give up
	s := bgpStat(c)
	if !strings.HasPrefix(s.BgpSession, "connecting") || fresh() {
		t.Errorf("node without the key: %+v", s)
	}
	t.Logf("node without the key: %s; %s", s.BgpSession, s.BgpLastError)
	set(0, "second-key")
	time.Sleep(15 * time.Second)
	s = bgpStat(c)
	t.Logf("node without GTSM: %s; %s", s.BgpSession, s.BgpLastError)
	set(1, "second-key")
	t.Logf("route back %v after both are on again", within("route back", 60*time.Second, fresh))
}
