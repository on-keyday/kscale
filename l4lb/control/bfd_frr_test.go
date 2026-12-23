//go:build linux

package control

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"

	"github.com/on-keyday/kscale/dataplane"
	"github.com/on-keyday/kscale/l4lb/l4lbdrv"
	"github.com/on-keyday/kscale/stat"
)

// TestBFDWithFRR runs the l4lb with its real XDP program against FRR's bgpd and bfdd on
// a veth, and looks at the VIP route in FRR:
//   - it goes away within about the detection time once the router hears nothing, with a
//     BGP hold time of 90 s, and comes back after;
//   - it stays, and BFD stays up, over a restart of the agent whose new balancer runs
//     before the control plane has declared the BGP session again;
//   - a node that dies during such a restart is noticed by BFD as fast. Whether the
//     stale route goes then is up to the router (RFC 5882 4.3): FRR 10.2 keeps it until
//     the restart time, so the test only logs it.
//   - BFD can be turned off at the router and then at the node, and on again in the other
//     order, with one BGP reset; off at the node only, FRR keeps BGP down.
//
// It needs KSCALE_FRR_TEST=1, FRR's daemons in /usr/lib/frr, CAP_BPF, CAP_NET_ADMIN, a
// bpffs on /sys/fs/bpf and `make -C l4lb/c`, and it writes /etc/frr: run it in a
// privileged container of the frrouting/frr image.
func TestBFDWithFRR(t *testing.T) {
	if os.Getenv("KSCALE_FRR_TEST") != "1" {
		t.Skip("set KSCALE_FRR_TEST=1 in a privileged container of the frrouting/frr image")
	}
	const ifname, rtname = "bfdlb", "bfdrt"
	routerIP := netip.MustParseAddr("198.51.100.1")

	// The router's netns. The test stays on its thread, which goes there for a moment.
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
	la.Name = ifname
	must(t, netlink.LinkAdd(&netlink.Veth{LinkAttrs: la, PeerName: rtname, PeerNamespace: netlink.NsFd(router)}))
	t.Cleanup(func() {
		if l, err := netlink.LinkByName(ifname); err == nil {
			_ = netlink.LinkDel(l)
		}
	})
	must(t, up(ifname, bgpNode.String()+"/24"))
	inRouter(func() error {
		if err := up("lo", ""); err != nil {
			return err
		}
		return up(rtname, routerIP.String()+"/24")
	})
	// hears(false): the router receives nothing more from the node, as if it had died.
	// XDP_TX on a veth needs an XDP program at the other end in any case.
	hears := func(yes bool) {
		t.Helper()
		verdict := int32(l4lbdrv.XDP_DROP)
		if yes {
			verdict = l4lbdrv.XDP_PASS
		}
		p, err := ebpf.NewProgram(&ebpf.ProgramSpec{Type: ebpf.XDP, License: "GPL",
			Instructions: asm.Instructions{asm.Mov.Imm(asm.R0, verdict), asm.Return()}})
		must(t, err)
		defer p.Close()
		inRouter(func() error {
			l, err := netlink.LinkByName(rtname)
			if err != nil {
				return err
			}
			return netlink.LinkSetXdpFd(l, p.FD())
		})
	}
	hears(true)

	must(t, os.WriteFile("/etc/frr/frr.conf", fmt.Appendf(nil, `
router bgp %d
 bgp router-id %v
 no bgp ebgp-requires-policy
 neighbor %v remote-as %d
 neighbor %v passive
 neighbor %v bfd 3 200 200
`, bgpRouterAS, routerIP, bgpNode, bgpNodeAS, bgpNode, bgpNode), 0o644))
	must(t, os.WriteFile("/etc/frr/vtysh.conf", nil, 0o644))
	run := func(cmd string, args ...string) []byte {
		t.Helper()
		var out []byte
		inRouter(func() error {
			var stderr bytes.Buffer
			c := exec.Command(cmd, args...)
			c.Stderr = &stderr
			var err error
			if out, err = c.Output(); err != nil {
				return fmt.Errorf("%s %v: %w\n%s%s", cmd, args, err, out, stderr.Bytes())
			}
			return nil
		})
		return out
	}
	for _, d := range []string{"mgmtd", "zebra", "bfdd", "bgpd"} {
		// Not run: the daemon would keep the pipe of its output open.
		inRouter(exec.Command("/usr/lib/frr/"+d, "-d", "-A", "127.0.0.1").Run)
		pid := "/var/run/frr/" + d + ".pid"
		t.Cleanup(func() {
			if b, err := os.ReadFile(pid); err == nil {
				_ = exec.Command("kill", string(b[:len(b)-1])).Run()
			}
		})
	}
	run("vtysh", "-b")
	show := func(cmd string, into any) {
		t.Helper()
		out := run("vtysh", "-c", cmd)
		if err := json.Unmarshal(out, into); err != nil {
			t.Fatalf("%s: %v\n%s", cmd, err, out)
		}
	}
	bfdUp := func() bool {
		var ps []struct{ Status string }
		show("show bfd peers json", &ps)
		return len(ps) == 1 && ps[0].Status == "up"
	}
	bfdDowns := func() int {
		var ps []struct {
			Downs int `json:"session-down"`
		}
		show("show bfd peers counters json", &ps)
		if len(ps) != 1 {
			t.Fatalf("%d bfd peers", len(ps))
		}
		return ps[0].Downs
	}
	hasRoute := func() bool {
		var routes map[string]any
		show("show ip route bgp json", &routes)
		return routes[bgpVIPNet.String()] != nil
	}
	within := func(what string, limit time.Duration, cond func() bool) time.Duration {
		t.Helper()
		start := time.Now()
		for !cond() {
			if time.Since(start) > limit {
				t.Fatalf("not within %v: %s\n%s\n%s", limit, what, run("vtysh", "-c", "show bfd peers"), run("vtysh", "-c", "show bgp neighbors"))
			}
			time.Sleep(20 * time.Millisecond)
		}
		return time.Since(start)
	}
	stays := func(what string, d time.Duration, cond func() bool) {
		t.Helper()
		for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
			if !cond() {
				t.Fatalf("did not last: %s\n%s\n%s", what, run("vtysh", "-c", "show bfd peers"), run("vtysh", "-c", "show bgp neighbors"))
			}
		}
	}

	pinDir, err := os.MkdirTemp("/sys/fs/bpf", "kscale-bfd-test-")
	must(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(pinDir) })
	obj, err := filepath.Abs("../c")
	must(t, err)
	agent := func() *Controller {
		t.Helper()
		log := slog.New(slog.DiscardHandler)
		c := New(&l4lbdrv.FixedConfig{BinPath: obj + "/lb.o", CryptoBin: obj + "/init_crypto.o", EBPFPinDir: pinDir}, L4lbdrvFactory(log), log)
		c.bgpRetryMin = 500 * time.Millisecond
		must(t, c.BindInterface(ifname))
		must(t, c.SyncSecret(dataplane.SecretConfig{Key: []byte("0123456789abcdef")}))
		must(t, c.UpdateDestinations([]stat.DestEntry{
			{IPAddr: bgpNode, HardwareAddr: net.HardwareAddr{0, 0, 0x5e, 0, 0x53, 1}},
			{IPAddr: netip.MustParseAddr("198.51.100.20"), HardwareAddr: net.HardwareAddr{0, 0, 0x5e, 0, 0x53, 2}}}))
		must(t, c.UpdateVip(bgpVIP, false))
		filterPorts(t, c, bgpVIP)
		must(t, c.Start(context.Background()))
		return c
	}
	// exit is the agent process going away: its program stays on the interface.
	exit := func(c *Controller) {
		t.Helper()
		c.CloseBGP()
		must(t, c.drv.Release())
	}
	set := dataplane.BgpSpeakerSetting{VIPs: []netip.Addr{bgpVIP}, Speaker: &dataplane.BgpSpeakerConfig{
		Peer: netip.AddrPortFrom(routerIP, 179), LocalAS: bgpNodeAS, PeerAS: bgpRouterAS, BFDInterval: 200}}
	off := set
	noBFD := *set.Speaker
	noBFD.BFDInterval = 0
	off.Speaker = &noBFD

	c1 := agent()
	must(t, c1.SetBgpSpeaker(set))
	within("route and BFD", 20*time.Second, func() bool { return hasRoute() && bfdUp() })
	downs := bfdDowns()
	stays("the route with BFD up", 3*time.Second, func() bool { return hasRoute() && bfdUp() })

	// The path fails, and comes back.
	hears(false)
	t.Logf("route gone %v after the last packet of the node", within("route gone", 2*time.Second, func() bool { return !hasRoute() }))
	hears(true)
	t.Logf("route back %v after the path", within("route back", 15*time.Second, func() bool { return hasRoute() && bfdUp() }))
	if n := bfdDowns(); n != downs+1 {
		t.Errorf("BFD went down %d times, want once", n-downs)
	}
	downs = bfdDowns()

	// The agent restarts.
	exit(c1)
	stays("the route without an agent", time.Second, func() bool { return hasRoute() && bfdUp() })
	c2 := agent()
	stays("the route before the session is declared again", 2*time.Second, func() bool { return hasRoute() && bfdUp() })
	must(t, c2.SetBgpSpeaker(set))
	stays("the route over the new session", 3*time.Second, func() bool { return hasRoute() && bfdUp() })
	if n := bfdDowns(); n != downs {
		t.Errorf("BFD went down %d times over the restart", n-downs)
	}

	// BFD turned off at the router, then at the node: the router says Down, not AdminDown,
	// so the node resets the BGP session once, and the route comes back without BFD.
	neighbor := func(cmd string) {
		t.Helper()
		run("vtysh", "-c", "configure terminal", "-c", fmt.Sprintf("router bgp %d", bgpRouterAS), "-c", cmd)
	}
	bothUp := func() bool { return hasRoute() && bfdUp() }
	offAtRouter, onAtRouter := fmt.Sprintf("no neighbor %v bfd", bgpNode), fmt.Sprintf("neighbor %v bfd 3 200 200", bgpNode)
	neighbor(offAtRouter)
	within("BGP reset", 3*time.Second, func() bool { return !hasRoute() })
	t.Logf("BFD off at the router: route back after %v", within("route back without BFD", 15*time.Second, hasRoute))
	must(t, c2.SetBgpSpeaker(off))
	stays("the route with BFD off at both", 2*time.Second, hasRoute)
	// On again: the node first.
	must(t, c2.SetBgpSpeaker(set))
	stays("the route with BFD on at the node only", time.Second, hasRoute)
	neighbor(onAtRouter)
	within("BFD up again", 10*time.Second, bothUp)
	stays("the route with BFD on again", time.Second, bothUp)
	// Off at the node only: FRR keeps BGP down for as long as its BFD is.
	must(t, c2.SetBgpSpeaker(off))
	within("BGP reset", 3*time.Second, func() bool { return !hasRoute() })
	stays("no route while the router has BFD on", 5*time.Second, func() bool { return !hasRoute() })
	must(t, c2.SetBgpSpeaker(set))
	t.Logf("BFD on at the node again: route back after %v", within("route back", 40*time.Second, bothUp))

	// The node dies while its agent restarts.
	exit(c2)
	stays("the stale route", time.Second, hasRoute)
	hears(false)
	t.Logf("BFD down %v after the last packet of the node", within("BFD down", 2*time.Second, func() bool { return !bfdUp() }))
	time.Sleep(500 * time.Millisecond)
	t.Logf("the stale route is there after that: %v", hasRoute())
}
