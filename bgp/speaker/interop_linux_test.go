package speaker_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"

	"github.com/on-keyday/kscale/bgp/speaker"
)

const (
	routerAS = 64496
	nodeAS   = 64497
	// peerLocalPref is what the router assumes for a route without LOCAL_PREF. It is
	// not the 100 the speaker sends, so that 100 in the RIB was read from the UPDATE.
	peerLocalPref = 50
)

var (
	routerIP = netip.MustParseAddr("198.51.100.1")
	nodeIP   = netip.MustParseAddr("198.51.100.11")
)

// routerRoute is a route as the router's own CLI shows it.
type routerRoute struct {
	NextHop, ASPath, Origin string
	MED                     int
	LocalPref               int // compared on iBGP only
}

// routerConfig is what a test case needs of the router's configuration.
type routerConfig struct {
	as, hold int
}

// router is a BGP implementation that is not ours. Its state is read with its own CLI.
type router interface {
	// start runs it in the network namespace of the calling thread until the test ends.
	start(t *testing.T, cfg routerConfig)
	routes(t *testing.T) map[string]routerRoute
	// session is whether the session is Established, and its negotiated hold time.
	session(t *testing.T) (established bool, hold int)
	// gotShutdown is whether the last session ended with a Cease / Administrative
	// Shutdown from the speaker, and the router's words for why it ended.
	gotShutdown(t *testing.T) (bool, string)
}

// TestInterop runs the speaker against another BGP implementation and compares that
// one's RIB with what was announced. The other tests here have Receiver as the peer,
// which shares the reader and writer generated from bgp.bgn with the speaker: a
// misreading of the RFC that both share does not show there.
//
// KSCALE_BGP_INTEROP names the peer, bird or frr. It needs that peer's programs,
// CAP_NET_ADMIN and CAP_SYS_ADMIN (a network namespace for the router), and writes the
// peer's configuration under /etc: e2e/compose/phase25_bgp_interop.sh runs it in
// containers.
func TestInterop(t *testing.T) {
	var r router
	switch v := os.Getenv("KSCALE_BGP_INTEROP"); v {
	case "":
		t.Skip("run e2e/compose/phase25_bgp_interop.sh")
	case "bird":
		r = bird{}
	case "frr":
		r = frr{}
	default:
		t.Fatalf("KSCALE_BGP_INTEROP=%q: want bird or frr", v)
	}
	home, err := netns.Get()
	must(t, err)
	defer home.Close()
	var routerNS netns.NsHandle
	// inRouter runs f with its thread in the router's network namespace. f starts no
	// goroutine that needs that: only this thread is there.
	inRouter := func(f func()) {
		runtime.LockOSThread()
		must(t, netns.Set(routerNS))
		defer func() {
			if netns.Set(home) == nil {
				runtime.UnlockOSThread()
			} // else the thread, still locked, ends with the goroutine
		}()
		f()
	}
	runtime.LockOSThread()
	routerNS, err = netns.New()
	must(t, err)
	defer routerNS.Close()
	must(t, netns.Set(home))
	runtime.UnlockOSThread()
	la := netlink.NewLinkAttrs()
	la.Name = "node0"
	must(t, netlink.LinkAdd(&netlink.Veth{LinkAttrs: la, PeerName: "router0", PeerNamespace: netlink.NsFd(routerNS)}))
	up(t, "node0", nodeIP.String()+"/24")
	inRouter(func() {
		up(t, "lo")
		up(t, "router0", routerIP.String()+"/24", "2001:db8:1::1/64")
	})

	for _, tc := range []struct {
		name                 string
		routerAS             int
		routerHold, nodeHold int // the lower one is the session's (RFC 4271 4.2)
		asPath               string
	}{
		{"eBGP", routerAS, 6, 90, strconv.Itoa(nodeAS)},
		{"iBGP", nodeAS, 90, 6, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const hold = 6
			inRouter(func() { r.start(t, routerConfig{as: tc.routerAS, hold: tc.routerHold}) })
			var received receivedRoutes
			sp := speaker.New(speaker.Config{
				Peer: netip.AddrPortFrom(routerIP, speaker.Port).String(), RouterID: nodeIP,
				LocalAS: nodeAS, PeerAS: uint16(tc.routerAS), HoldTime: uint16(tc.nodeHold),
				RetryMin: 500 * time.Millisecond, RetryMax: 500 * time.Millisecond,
				Logger: slog.New(&received),
			})
			route := func(prefix, nextHop string, med uint32) speaker.Route {
				return speaker.Route{Prefix: netip.MustParsePrefix(prefix), NextHop: netip.MustParseAddr(nextHop), MED: med}
			}
			routes := []speaker.Route{
				route("203.0.113.10/32", "198.51.100.11", 10),
				route("203.0.113.11/32", "198.51.100.12", 70000),
				route("2001:db8::10/128", "2001:db8:1::11", 20),
				route("2001:db8::11/128", "2001:db8:1::12", 70001),
				// Never withdrawn. A stray zero octet in an UPDATE's list of prefixes is a
				// default route to the router, which these show: withdrawn lengths sent as
				// two octets (00 20 for a /32) take the /32 out as they should, and with it
				// 0.0.0.0/0.
				route("0.0.0.0/0", "198.51.100.11", 30),
				route("::/0", "2001:db8:1::11", 40),
			}
			announce := func(rs ...speaker.Route) map[string]routerRoute {
				t.Helper()
				must(t, sp.SetRoutes(rs))
				want := map[string]routerRoute{}
				for _, r := range rs {
					want[r.Prefix.String()] = routerRoute{NextHop: r.NextHop.String(), ASPath: tc.asPath, Origin: "IGP", MED: int(r.MED), LocalPref: 100}
				}
				return want
			}
			// got is the router's RIB, without what the case does not define.
			got := func() map[string]routerRoute {
				m := r.routes(t)
				if tc.name == "eBGP" {
					// A router ignores LOCAL_PREF from an eBGP peer (RFC 4271 5.1.5), so its
					// RIB does not show whether the speaker left it out, as it must.
					for p, r := range m {
						r.LocalPref = 100
						m[p] = r
					}
				}
				return m
			}
			within := func(limit time.Duration, what string, ok func() bool) time.Duration {
				t.Helper()
				start := time.Now()
				for !ok() {
					if time.Since(start) > limit {
						_, why := r.gotShutdown(t)
						t.Fatalf("not within %v: %s\nRIB: %+v\nrouter's last error: %s\nspeaker: %+v\nprefixes received: %d", limit, what, got(), why, sp.Status(), received.nlri.Load())
					}
					time.Sleep(50 * time.Millisecond)
				}
				return time.Since(start)
			}

			want := announce(routes...)
			ctx, cancel := context.WithCancel(context.Background())
			ended := make(chan struct{})
			go func() {
				defer close(ended)
				_ = sp.Run(ctx)
			}()
			stop := func() {
				cancel()
				<-ended
			}
			defer stop()

			within(20*time.Second, "all routes in the router's RIB, as announced", func() bool { return maps.Equal(got(), want) })
			since := sp.Status().Since
			if up, h := r.session(t); !up || h != hold {
				t.Errorf("router: established %v, hold time %d; want true, %d", up, h, hold)
			}
			// The speaker's reader takes what another writer encoded. Only how many prefixes,
			// and below that no UPDATE was refused: the speaker uses no route from the peer
			// and logs counts alone. At least: a router may send a route again.
			within(5*time.Second, "4 prefixes from the router read by the speaker", func() bool { return received.nlri.Load() >= 4 })
			// Longer than the hold time: each side takes the other's KEEPALIVEs.
			time.Sleep((hold + 3) * time.Second)
			if st := sp.Status(); st.Since != since || st.UpdatesDiscarded != 0 {
				t.Errorf("the session of %v did not last, or the router's UPDATEs were not all read: %+v", since, st)
			}
			if g := got(); !maps.Equal(g, want) {
				t.Errorf("RIB after the hold time: %+v\nwant %+v", g, want)
			}

			// The first of each family goes, the others stay.
			want = announce(routes[1], routes[3], routes[4], routes[5])
			t.Logf("withdrawn routes gone after %v", within(3*time.Second, "one route of each family withdrawn, the others kept", func() bool { return maps.Equal(got(), want) }))
			if st := sp.Status(); st.Since != since {
				t.Errorf("the withdrawal ended the session: %+v", st)
			}

			// The router last heard from us at most hold/3 (a KEEPALIVE interval) ago, so
			// its hold timer has 4 s left at least.
			stop()
			t.Logf("routes gone %v after the speaker stopped", within(2*time.Second, "no routes once the speaker stopped", func() bool { return len(got()) == 0 }))
			// The closed connection alone takes the routes out too: the router must have
			// read the NOTIFICATION.
			if ok, why := r.gotShutdown(t); !ok {
				t.Errorf("router's reason for the end of the session: %s; want Cease / Administrative Shutdown received", why)
			}
		})
	}
}

// receivedRoutes counts the prefixes the speaker logs as received, and passes on nothing.
type receivedRoutes struct{ nlri atomic.Int64 }

func (*receivedRoutes) Enabled(context.Context, slog.Level) bool { return true }
func (r *receivedRoutes) WithAttrs([]slog.Attr) slog.Handler     { return r }
func (r *receivedRoutes) WithGroup(string) slog.Handler          { return r }
func (r *receivedRoutes) Handle(_ context.Context, rec slog.Record) error {
	rec.Attrs(func(a slog.Attr) bool {
		if a.Key == "nlri" {
			r.nlri.Add(a.Value.Int64())
		}
		return true
	})
	return nil
}

// bird is BIRD 3 (Alpine's package).
type bird struct{}

const birdConf = "/etc/bird-interop.conf"

func (bird) start(t *testing.T, cfg routerConfig) {
	must(t, os.WriteFile(birdConf, fmt.Appendf(nil, `
log stderr all;
router id %[1]v;
protocol device {}
protocol direct { ipv4; ipv6; }
protocol static own4 {
	ipv4;
	route 192.0.2.0/25 blackhole;
	route 192.0.2.128/25 blackhole;
}
protocol static own6 {
	ipv6;
	route 2001:db8:a::/48 blackhole;
	route 2001:db8:b::/48 blackhole;
}
filter own {
	if source != RTS_STATIC then reject;
	bgp_community.add((64496, 1));
	bgp_large_community.add((64496, 1, 2)); # an attribute the speaker does not know
	accept;
}
protocol bgp node {
	local %[1]v as %[2]d;
	neighbor %[3]v as %[4]d;
	direct;
	passive;
	hold time %[5]d;
	default bgp_local_pref %[6]d;
	ipv4 { import all; export filter own; };
	ipv6 { import all; export filter own; next hop address 2001:db8:1::1; };
}
`, routerIP, cfg.as, nodeIP, nodeAS, cfg.hold, peerLocalPref), 0o644))
	daemon(t, "bird", "-f", "-c", birdConf)
	eventually(t, "birdc", "show", "status")
}

func (bird) routes(t *testing.T) map[string]routerRoute {
	return parseBIRDRoutes(t, run(t, "birdc", "show", "route", "protocol", "node", "all"))
}

var (
	birdPrefix = regexp.MustCompile(`^([0-9a-f.:]+/\d+)\s`)
	birdAttr   = regexp.MustCompile(`^\s+(bgp_\w+): ?(.*)$`)
)

func parseBIRDRoutes(t *testing.T, out []byte) map[string]routerRoute {
	t.Helper()
	routes, prefix := map[string]routerRoute{}, ""
	for sc := bufio.NewScanner(bytes.NewReader(out)); sc.Scan(); {
		if m := birdPrefix.FindStringSubmatch(sc.Text()); m != nil {
			prefix = m[1]
			routes[prefix] = routerRoute{MED: -1, LocalPref: -1}
			continue
		}
		m := birdAttr.FindStringSubmatch(sc.Text())
		if m == nil || prefix == "" {
			continue
		}
		r, v := routes[prefix], strings.TrimSpace(m[2])
		switch m[1] {
		case "bgp_origin":
			r.Origin = v
		case "bgp_path":
			r.ASPath = v
		case "bgp_next_hop":
			r.NextHop = v
		case "bgp_med":
			r.MED = atoi(t, v)
		case "bgp_local_pref":
			r.LocalPref = atoi(t, v)
		}
		routes[prefix] = r
	}
	return routes
}

var birdHold = regexp.MustCompile(`Hold timer:\s+[\d.]+/(\d+)`)

func (bird) session(t *testing.T) (bool, int) {
	out := run(t, "birdc", "show", "protocols", "all", "node")
	m := birdHold.FindSubmatch(out)
	if m == nil {
		return false, 0
	}
	return regexp.MustCompile(`BGP state:\s+Established`).Match(out), atoi(t, string(m[1]))
}

func (bird) gotShutdown(t *testing.T) (bool, string) {
	why := string(regexp.MustCompile(`Last error:.*`).Find(run(t, "birdc", "show", "protocols", "all", "node")))
	return regexp.MustCompile(`Received: Administrative shutdown`).MatchString(why), why
}

// frr is FRR (the project's own image).
type frr struct{}

func (frr) start(t *testing.T, cfg routerConfig) {
	// OUT is for its own routes only: FRR also announces an eBGP peer's routes back to it.
	must(t, os.WriteFile("/etc/frr/frr.conf", fmt.Appendf(nil, `
ip prefix-list OWN4 permit 192.0.2.0/24 le 32
ipv6 prefix-list OWN6 permit 2001:db8:a::/47 le 48
route-map OUT permit 10
 match ip address prefix-list OWN4
 set community 64496:1
 set large-community 64496:1:2
route-map OUT permit 20
 match ipv6 address prefix-list OWN6
 set community 64496:1
 set large-community 64496:1:2
 set ipv6 next-hop global 2001:db8:1::1
router bgp %[2]d
 bgp router-id %[1]v
 bgp default local-preference %[6]d
 no bgp ebgp-requires-policy
 no bgp network import-check
 neighbor %[3]v remote-as %[4]d
 neighbor %[3]v passive
 neighbor %[3]v timers %[7]d %[5]d
 address-family ipv4 unicast
  network 192.0.2.0/25
  network 192.0.2.128/25
  neighbor %[3]v route-map OUT out
 exit-address-family
 address-family ipv6 unicast
  network 2001:db8:a::/48
  network 2001:db8:b::/48
  neighbor %[3]v activate
  neighbor %[3]v route-map OUT out
 exit-address-family
`, routerIP, cfg.as, nodeIP, nodeAS, cfg.hold, peerLocalPref, cfg.hold/3), 0o644))
	must(t, os.WriteFile("/etc/frr/vtysh.conf", nil, 0o644))
	for _, d := range []string{"mgmtd", "zebra", "bgpd"} {
		daemon(t, "/usr/lib/frr/"+d, "-A", "127.0.0.1", "--log", "stdout")
		eventually(t, "vtysh", "-d", d, "-c", "show version")
	}
	run(t, "vtysh", "-b")
}

func (frr) routes(t *testing.T) map[string]routerRoute {
	routes := map[string]routerRoute{}
	for _, family := range []string{"ipv4", "ipv6"} {
		var rib struct {
			Routes map[string][]struct {
				PeerID    string `json:"peerId"`
				Path      string `json:"path"`
				Origin    string `json:"origin"`
				Metric    *int   `json:"metric"`
				LocalPref *int   `json:"locPrf"`
				NextHops  []struct {
					IP string `json:"ip"`
				} `json:"nexthops"`
			} `json:"routes"`
		}
		frrJSON(t, &rib, "show bgp "+family+" unicast json")
		for prefix, paths := range rib.Routes {
			for _, p := range paths {
				if p.PeerID != nodeIP.String() {
					continue // its own network statement
				}
				r := routerRoute{ASPath: p.Path, Origin: p.Origin, MED: -1, LocalPref: -1}
				if len(p.NextHops) == 1 {
					r.NextHop = p.NextHops[0].IP
				}
				if p.Metric != nil {
					r.MED = *p.Metric
				}
				if p.LocalPref != nil {
					r.LocalPref = *p.LocalPref
				}
				routes[prefix] = r
			}
		}
	}
	return routes
}

type frrNeighbor struct {
	State      string `json:"bgpState"`
	HoldMsecs  int    `json:"bgpTimerHoldTimeMsecs"`
	ResetDueTo string `json:"lastResetDueTo"`
	LastNotify string `json:"lastNotificationReason"`
}

func (frr) neighbor(t *testing.T) frrNeighbor {
	var n map[string]frrNeighbor
	frrJSON(t, &n, "show bgp neighbors "+nodeIP.String()+" json")
	return n[nodeIP.String()]
}

func (f frr) session(t *testing.T) (bool, int) {
	n := f.neighbor(t)
	return n.State == "Established", n.HoldMsecs / 1000
}

func (f frr) gotShutdown(t *testing.T) (bool, string) {
	n := f.neighbor(t)
	return strings.Contains(n.ResetDueTo, "Notification received") && n.LastNotify == "Cease/Administrative Shutdown", n.ResetDueTo + ": " + n.LastNotify
}

func frrJSON(t *testing.T, into any, command string) {
	t.Helper()
	out := run(t, "vtysh", "-c", command)
	if err := json.Unmarshal(out, into); err != nil {
		t.Fatalf("%s: %v\n%s", command, err, out)
	}
}

// daemon runs a program in the calling thread's network namespace until the test ends,
// and shows its output if the test failed.
func daemon(t *testing.T, name string, args ...string) {
	t.Helper()
	var out bytes.Buffer
	cmd := exec.Command(name, args...)
	cmd.Stdout, cmd.Stderr = &out, &out
	must(t, cmd.Start())
	t.Cleanup(func() {
		_ = cmd.Process.Signal(syscall.SIGTERM)
		kill := time.AfterFunc(10*time.Second, func() { _ = cmd.Process.Kill() })
		_ = cmd.Wait()
		kill.Stop()
		if t.Failed() {
			t.Logf("%s:\n%s", name, out.Bytes())
		}
	})
}

// eventually waits until a command of the router's CLI works.
func eventually(t *testing.T, name string, args ...string) {
	t.Helper()
	for end := time.Now().Add(15 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		out, err := exec.Command(name, args...).CombinedOutput()
		if err == nil {
			return
		}
		if time.Now().After(end) {
			t.Fatalf("%s %v: %v\n%s", name, args, err, out)
		}
	}
}

func run(t *testing.T, name string, args ...string) []byte {
	t.Helper()
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v: %v\n%s", name, args, err, out)
	}
	return out
}

func up(t *testing.T, link string, addrs ...string) {
	t.Helper()
	l, err := netlink.LinkByName(link)
	must(t, err)
	must(t, netlink.LinkSetUp(l))
	for _, s := range addrs {
		a, err := netlink.ParseAddr(s)
		must(t, err)
		if a.IP.To4() == nil {
			a.Flags = syscall.IFA_F_NODAD
		}
		must(t, netlink.AddrAdd(l, a))
	}
}

func atoi(t *testing.T, s string) int {
	t.Helper()
	n, err := strconv.Atoi(s)
	must(t, err)
	return n
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
