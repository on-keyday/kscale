package netdp

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"github.com/on-keyday/kscale/workload"
	"github.com/on-keyday/kscale/workload/podnet"
)

// TestVIPRealPathMTU: a client behind a link with an MTU of 1300 downloads 1 MiB
// over TCP from a pod's VIP port, with real sockets. The router answers the pod's
// full-size segments with Fragmentation Needed (IPv6: Packet Too Big) to the VIP;
// the download completes only if that reaches the pod's kernel.
//
//	client --1300-- router ==1500== node [pod]
//
// The router stands in for the l4lb front too: its route to the VIP is an IPIP
// (IPv6: sit) tunnel to the node, so the client's segments and the router's own
// ICMP errors arrive as the front sends them (l4lb/l4lbdrv's
// TestL4LBPathMTUDiscovery has the real one). Needs what TestXPeerRealFullSize
// needs, and the ipip and sit modules.
func TestVIPRealPathMTU(t *testing.T) {
	t.Run("ipv4", func(t *testing.T) {
		testVIPRealPathMTU(t, vip, netip.MustParsePrefix("203.0.113.9/24"), netip.MustParseAddr("203.0.113.1"))
	})
	t.Run("ipv6", func(t *testing.T) {
		testVIPRealPathMTU(t, vip6, netip.PrefixFrom(client6, 64), netip.MustParseAddr("2001:db8:5::1"))
	})
}

// testVIPRealPathMTU downloads from the VIP to; the client has the address
// client, the router clientGW on that link.
func testVIPRealPathMTU(t *testing.T, to netip.Addr, client netip.Prefix, clientGW netip.Addr) {
	if _, err := os.Stat(objPath); err != nil {
		cannotRun(t, "%s not built", objPath)
	}
	if _, err := os.Stat(podnet.BPFFSRoot); err != nil {
		cannotRun(t, "no %s: %v", podnet.BPFFSRoot, err)
	}
	const linkMTU, port, size = 1300, 8080, 1 << 20
	routerIP, nodeAddr := netip.MustParseAddr("198.51.100.1"), netip.MustParseAddr("198.51.100.2")
	v6 := to.Is6()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	home, err := netns.Get()
	must(err)
	defer home.Close()
	defer func() { _ = netns.Set(home) }()
	newNS := func() netns.NsHandle {
		t.Helper()
		ns, err := netns.New() // and enters it
		if errors.Is(err, os.ErrPermission) {
			cannotRun(t, "needs CAP_SYS_ADMIN for a netns: %v", err)
		}
		must(err)
		t.Cleanup(func() { ns.Close() })
		must(netns.Set(home))
		return ns
	}
	router, node, cli, pod := newNS(), newNS(), newNS(), newNS()
	in := func(ns netns.NsHandle, f func()) {
		t.Helper()
		must(netns.Set(ns))
		defer func() { must(netns.Set(home)) }()
		f()
	}
	link := func(name string) netlink.Link {
		t.Helper()
		l, err := netlink.LinkByName(name)
		must(err)
		return l
	}
	up := func(name, addr string, mtu int) {
		t.Helper()
		a, err := netlink.ParseAddr(addr)
		must(err)
		if a.IP.To4() == nil {
			a.Flags = unix.IFA_F_NODAD
		}
		must(netlink.AddrAdd(link(name), a))
		must(netlink.LinkSetMTU(link(name), mtu))
		must(netlink.LinkSetUp(link(name)))
	}
	defaultVia := func(gw netip.Addr) {
		t.Helper()
		all := &net.IPNet{IP: make(net.IP, gw.BitLen()/8), Mask: make(net.IPMask, gw.BitLen()/8)}
		must(netlink.RouteAdd(&netlink.Route{Dst: all, Gw: gw.AsSlice()}))
	}
	sysctl := func(name, value string) {
		t.Helper()
		must(os.WriteFile("/proc/sys/net/"+name, []byte(value), 0o644))
	}

	in(router, func() {
		for _, p := range []struct {
			name, peer string
			ns         netns.NsHandle
		}{{"rnode", "lan0", node}, {"rclient", "eth0", cli}} {
			must(netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: p.name, MTU: 1500},
				PeerName: p.peer, PeerNamespace: netlink.NsFd(int(p.ns))}))
		}
		up("rnode", routerIP.String()+"/24", 1500)
		up("rclient", netip.PrefixFrom(clientGW, client.Bits()).String(), linkMTU)
		var front netlink.Link = &netlink.Iptun{LinkAttrs: netlink.LinkAttrs{Name: "front"},
			Local: routerIP.AsSlice(), Remote: nodeAddr.AsSlice()}
		if v6 {
			up("rnode", "2001:db8:6::1/64", 1500)
			front = &netlink.Sittun{LinkAttrs: netlink.LinkAttrs{Name: "front"},
				Local: routerIP.AsSlice(), Remote: nodeAddr.AsSlice()}
		}
		must(netlink.LinkAdd(front))
		must(netlink.LinkSetUp(link("front")))
		toVIP := &netlink.Route{LinkIndex: link("front").Attrs().Index,
			Dst: &net.IPNet{IP: to.AsSlice(), Mask: net.CIDRMask(to.BitLen(), to.BitLen())}}
		if !v6 {
			toVIP.Scope = netlink.SCOPE_LINK
		}
		must(netlink.RouteAdd(toVIP))
		sysctl("ipv4/ip_forward", "1")
		if v6 {
			sysctl("ipv6/conf/all/forwarding", "1")
		}
		// The pod's replies come in on rnode, but the VIP is routed to the tunnel.
		sysctl("ipv4/conf/all/rp_filter", "0")
		sysctl("ipv4/conf/rnode/rp_filter", "0")
	})

	pinDir := podnet.GuardPinDir
	podnet.GuardPinDir = filepath.Join(podnet.BPFFSRoot, "kscale-cni-test", filepath.Base(t.Name()))
	defer func() {
		_ = os.RemoveAll(podnet.GuardPinDir)
		_ = os.Remove(filepath.Dir(podnet.GuardPinDir))
		podnet.GuardPinDir = pinDir
	}()
	const sandbox = "e1e1e1e1e1e1e1e1"
	d := New(nil)
	defer d.Close()
	in(node, func() {
		up("lan0", nodeAddr.String()+"/24", 1500)
		defaultVia(routerIP)
		if v6 {
			up("lan0", "2001:db8:6::2/64", 1500)
			defaultVia(netip.MustParseAddr("2001:db8:6::1"))
		}
		w, err := podnet.Setup(sandbox, fmt.Sprintf("/proc/self/fd/%d", int(pod)), "eth0", podIP, 1500)
		if err != nil {
			t.Fatalf("podnet.Setup: %v", err)
		}
		if v6 {
			must(w.IPv6Err)
		}
		if err := d.LoadObject(objPath); err != nil {
			if errors.Is(err, os.ErrPermission) {
				cannotRun(t, "needs CAP_BPF: %v", err)
			}
			t.Fatal(err)
		}
		must(d.BindInterface("lan0"))
		must(d.SetVIP(to))
		must(d.SetLBSources([]netip.Addr{routerIP}))
		must(d.SetEndpoints([]workload.Endpoint{{Name: "web", SandboxID: sandbox, PodIP: podIP, PodIP6: w.PodIP6,
			Ports: []workload.Port{{Proto: "tcp", Port: port}}}}))
	})

	var ln net.Listener
	in(pod, func() {
		probing, err := os.ReadFile("/proc/sys/net/ipv4/tcp_mtu_probing")
		must(err)
		if string(probing) != "1\n" {
			t.Errorf("tcp_mtu_probing is %q in the pod, want 1 (podnet.Setup)", probing)
		}
		// No other way to find the path MTU than the ICMP error.
		sysctl("ipv4/tcp_mtu_probing", "0")
		ln, err = net.Listen("tcp", fmt.Sprintf(":%d", port))
		must(err)
	})
	defer ln.Close()

	type served struct {
		before, after uint32 // the connection's path MTU
		err           error
	}
	done := make(chan served, 1)
	go func() {
		var s served
		defer func() { done <- s }()
		var conn net.Conn
		if conn, s.err = ln.Accept(); s.err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
		pmtu := func() uint32 {
			raw, err := conn.(*net.TCPConn).SyscallConn()
			if err != nil {
				s.err = err
				return 0
			}
			var info *unix.TCPInfo
			if cerr := raw.Control(func(fd uintptr) { info, err = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO) }); cerr != nil || err != nil {
				s.err = errors.Join(cerr, err)
				return 0
			}
			return info.Pmtu
		}
		s.before = pmtu()
		if _, err := conn.Write(make([]byte, size)); err != nil {
			s.err = err
			return
		}
		// Wait for the client to close: the path MTU the download ended with.
		if _, err := io.Copy(io.Discard, conn); err != nil {
			s.err = err
			return
		}
		s.after = pmtu()
	}()

	var conn net.Conn
	in(cli, func() {
		// The client announces an MSS for 1500: only the router knows the 1300.
		up("eth0", client.String(), 1500)
		defaultVia(clientGW)
		// Dialled on this thread: it is the one in the client's netns.
		conn, err = net.DialTCP("tcp", nil, net.TCPAddrFromAddrPort(netip.AddrPortFrom(to, port)))
		must(err)
	})
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	n, err := io.ReadFull(conn, make([]byte, size))
	passed, stale := counter(t, d, "in_vip_icmp"), counter(t, d, "in_vip_icmp_stale")
	if err != nil {
		t.Fatalf("the download stopped after %d of %d bytes: %v (in_vip_icmp %d, in_vip_icmp_stale %d)", n, size, err, passed, stale)
	}
	conn.Close()
	s := <-done
	must(s.err)
	if s.before != 1500 || s.after != linkMTU {
		t.Errorf("the pod's connection had path MTU %d, then %d; want 1500, then %d", s.before, s.after, linkMTU)
	}
	if passed == 0 || stale != 0 {
		t.Errorf("in_vip_icmp = %d, in_vip_icmp_stale = %d; want some and 0", passed, stale)
	}
	t.Logf("path MTU %d, then %d after %d ICMP errors", s.before, s.after, passed)
}
