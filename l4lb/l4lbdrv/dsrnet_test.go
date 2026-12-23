//go:build linux

package l4lbdrv

import (
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"github.com/on-keyday/kscale/netmgr"
)

// dsrNet is a client, a router, the l4lb and a node, joined by veths, with IPv4
// and IPv6 addresses everywhere. The node is set up by netmgr as netagent does it;
// its replies go straight to the router.
//
//	client --linkMTU-- router ==bridge== l4lb (the test's netns)
//	                                 \== node
type dsrNet struct {
	t                          *testing.T
	home, router, node, client netns.NsHandle
	lbMAC, nodeMAC             net.HardwareAddr
	mgr                        *netmgr.VIPManager // the node's
}

var (
	dsrVIP    = netip.MustParseAddr("192.0.2.10")
	dsrVIPv6  = netip.MustParseAddr("2001:db8::10")
	dsrLBIP   = netip.MustParseAddr("198.51.100.254")
	dsrNodeIP = netip.MustParseAddr("198.51.100.11")
)

// newDSRNet locks the test to its thread, whose netns `in` changes. It skips the
// test unless KSCALE_BPF_TEST=1; it needs CAP_BPF, CAP_NET_ADMIN and the ipip, sit,
// veth and bridge modules, and creates links in its own netns: run it in a
// container.
func newDSRNet(t *testing.T, linkMTU int, vips ...netip.Addr) *dsrNet {
	t.Helper()
	if os.Getenv("KSCALE_BPF_TEST") != "1" {
		t.Skip("set KSCALE_BPF_TEST=1 in a privileged container (needs CAP_BPF, CAP_NET_ADMIN, ipip, sit + `make -C l4lb/c`)")
	}
	d := &dsrNet{t: t}
	must := d.must
	runtime.LockOSThread()
	t.Cleanup(runtime.UnlockOSThread)
	var err error
	d.home, err = netns.Get()
	must(err)
	t.Cleanup(func() { _ = netns.Set(d.home); _ = d.home.Close() })
	newNS := func() netns.NsHandle {
		t.Helper()
		ns, err := netns.New() // and enters it
		must(err)
		t.Cleanup(func() { _ = ns.Close() })
		d.in(ns, func() { must(netlink.LinkSetUp(d.link("lo"))) })
		return ns
	}
	d.router, d.node, d.client = newNS(), newNS(), newNS()
	// A veth from ns (name) to the router (peer).
	veth := func(ns netns.NsHandle, name, peer string) {
		t.Helper()
		la := netlink.NewLinkAttrs()
		la.Name = name
		must(netlink.LinkAdd(&netlink.Veth{LinkAttrs: la, PeerName: peer, PeerNamespace: netlink.NsFd(d.router)}))
		t.Cleanup(func() {
			if l, err := netlink.LinkByName(name); err == nil {
				_ = netlink.LinkDel(l)
			}
		})
		if ns != d.home {
			must(netlink.LinkSetNsFd(d.link(name), int(ns)))
		}
	}
	veth(d.home, "fnlb", "rlb")
	veth(d.node, "fnnode", "rnode")
	veth(d.client, "fnclient", "rclient")

	d.in(d.router, func() {
		la := netlink.NewLinkAttrs()
		la.Name = "br0"
		must(netlink.LinkAdd(&netlink.Bridge{LinkAttrs: la}))
		for _, p := range []string{"rlb", "rnode"} {
			must(netlink.LinkSetMaster(d.link(p), d.link("br0")))
			d.up(p)
		}
		d.up("br0", "198.51.100.1/24", "2001:db8:1::1/64")
		must(netlink.LinkSetMTU(d.link("rclient"), linkMTU))
		d.up("rclient", "203.0.113.1/24", "2001:db8:2::1/64")
		d.sysctl("net/ipv4/ip_forward", "1")
		d.sysctl("net/ipv6/conf/all/forwarding", "1")
		must(disableTxChecksum("rlb"))
		// What XDP_TX puts on a veth arrives only if the peer runs XDP too.
		pass, err := ebpf.NewProgram(&ebpf.ProgramSpec{Type: ebpf.XDP, License: "GPL",
			Instructions: asm.Instructions{asm.Mov.Imm(asm.R0, int32(XDP_PASS)), asm.Return()}})
		must(err)
		defer pass.Close()
		must(netlink.LinkSetXdpFd(d.link("rlb"), pass.FD()))
	})
	d.up("fnlb", dsrLBIP.String()+"/24", "2001:db8:1::fe/64")
	d.lbMAC = d.link("fnlb").Attrs().HardwareAddr
	d.in(d.router, func() {
		d.route(dsrVIP.String()+"/32", dsrLBIP.String())
		d.route(dsrVIPv6.String()+"/128", "2001:db8:1::fe")
	})
	d.in(d.node, func() {
		d.up("fnnode", dsrNodeIP.String()+"/24", "2001:db8:1::b/64")
		d.nodeMAC = d.link("fnnode").Attrs().HardwareAddr
		d.route("0.0.0.0/0", "198.51.100.1")
		d.route("::/0", "2001:db8:1::1")
		// No other way to find the path MTU than the ICMP error (RFC 4821 off).
		d.sysctl("net/ipv4/tcp_mtu_probing", "0")
		d.mgr, err = netmgr.NewVIPManager()
		must(err)
		for _, vip := range vips {
			must(d.mgr.UpdateVIP(netip.PrefixFrom(vip, vip.BitLen()), slog.Default()))
		}
		must(d.mgr.BindToDevice("fnnode", slog.Default()))
		must(d.mgr.UpdateRemote([]netmgr.RemoteInfo{{Address: dsrLBIP, MacAddress: [6]byte(d.lbMAC)}}, slog.Default()))
	})
	d.in(d.client, func() {
		d.up("fnclient", "203.0.113.9/24", "2001:db8:2::9/64")
		must(disableTxChecksum("fnclient")) // XDP encapsulates the packet as it is
		d.route("0.0.0.0/0", "203.0.113.1")
		d.route("::/0", "2001:db8:2::1")
	})
	return d
}

func (d *dsrNet) must(err error) {
	d.t.Helper()
	if err != nil {
		d.t.Fatal(err)
	}
}

// in runs f in ns, on this thread.
func (d *dsrNet) in(ns netns.NsHandle, f func()) {
	d.t.Helper()
	d.must(netns.Set(ns))
	defer func() { d.must(netns.Set(d.home)) }() // also when f fails the test: the cleanups need it
	f()
}

func (d *dsrNet) link(name string) netlink.Link {
	d.t.Helper()
	l, err := netlink.LinkByName(name)
	d.must(err)
	return l
}

func (d *dsrNet) up(name string, addrs ...string) {
	d.t.Helper()
	d.sysctl("net/ipv6/conf/"+name+"/disable_ipv6", "0") // a container's default is 1
	d.sysctl("net/ipv6/conf/"+name+"/accept_dad", "0")   // no neighbor is solicited before the link-local address is checked
	for _, addr := range addrs {
		a, err := netlink.ParseAddr(addr)
		d.must(err)
		if a.IP.To4() == nil {
			a.Flags = unix.IFA_F_NODAD // usable at once
		}
		d.must(netlink.AddrAdd(d.link(name), a))
	}
	d.must(netlink.LinkSetUp(d.link(name)))
}

func (d *dsrNet) route(dst, via string) {
	d.t.Helper()
	_, n, err := net.ParseCIDR(dst)
	d.must(err)
	d.must(netlink.RouteAdd(&netlink.Route{Dst: n, Gw: net.ParseIP(via)}))
}

func (d *dsrNet) sysctl(path, value string) {
	d.t.Helper()
	d.must(os.WriteFile("/proc/sys/"+path, []byte(value), 0o644))
}

// balancer starts the l4lb on fnlb for both VIPs, with the ports routed to the node.
func (d *dsrNet) balancer(routes ...protoPort) *L4LB {
	d.t.Helper()
	pinDir, err := os.MkdirTemp("/sys/fs/bpf", "kscale-dsrnet-test-")
	d.must(err)
	d.t.Cleanup(func() { _ = os.RemoveAll(pinDir) })
	cfg := &DynamicConfig{
		VIP: dsrVIP, VIPv6: dsrVIPv6, MTU: 1500, InterfaceName: "fnlb", SharedKey: []byte("0123456789abcdef"),
		Dests: []DestinationEntry{{IPAddr: dsrLBIP, HardwareAddr: d.lbMAC}, flowNode(200)},
	}
	for _, r := range routes {
		cfg.PortRoutes = append(cfg.PortRoutes, PortRoute{Proto: r.proto, Port: r.port,
			Dest: DestinationEntry{IPAddr: dsrNodeIP, HardwareAddr: d.nodeMAC}})
	}
	lb, err := New(slog.Default(), &FixedConfig{BinPath: "../c/lb.o", CryptoBin: "../c/init_crypto.o", EBPFPinDir: pinDir}, cfg)
	d.must(err)
	d.t.Cleanup(func() { _ = lb.Close() })
	return lb
}

// nodeState is what the node's kernel says about the packets it got: its tunnels'
// counters and the IP counters that a refused packet raises.
func (d *dsrNet) nodeState() string {
	d.t.Helper()
	var b strings.Builder
	d.in(d.node, func() {
		links, err := netlink.LinkList()
		d.must(err)
		for _, l := range links {
			if s := l.Attrs().Statistics; s != nil && (l.Type() == "ipip" || l.Type() == "sit") {
				fmt.Fprintf(&b, "\n %s %s: rx %d errors %d dropped %d", l.Type(), l.Attrs().Name, s.RxPackets, s.RxErrors, s.RxDropped)
			}
		}
		read := func(f string) []string {
			raw, err := os.ReadFile("/proc/thread-self/net/" + f)
			d.must(err)
			return strings.Split(string(raw), "\n")
		}
		counter := func(name, value string) {
			if value != "0" {
				b.WriteString("\n " + name + " " + value)
			}
		}
		// snmp has a line of names, then one of values.
		snmp := read("snmp")
		names, values := strings.Fields(snmp[0]), strings.Fields(snmp[1])
		for i, n := range names {
			if n == "InHdrErrors" || n == "InAddrErrors" || n == "InUnknownProtos" || n == "InDiscards" {
				counter("Ip"+n, values[i])
			}
		}
		for _, line := range read("snmp6") {
			if f := strings.Fields(line); len(f) == 2 && strings.HasPrefix(f[0], "Ip6In") && (strings.HasSuffix(f[0], "Errors") || strings.HasSuffix(f[0], "Protos") || strings.HasSuffix(f[0], "Discards")) {
				counter(f[0], f[1])
			}
		}
	})
	return b.String()
}
