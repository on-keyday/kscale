package netdp

import (
	"bytes"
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

// TestVIP6RealPod: a client reaches a pod over TCP and UDP on the IPv6 VIP, and
// on the IPv4 VIP beside it, with real sockets.
//
//	client -- router == node [pod]
//
// The router stands in for the l4lb front: its route to the IPv6 VIP is a sit
// tunnel to the node (protocol 41), to the IPv4 VIP an IPIP one. Needs a netns,
// a bpffs, and the sit and ipip modules.
func TestVIP6RealPod(t *testing.T) {
	if _, err := os.Stat(objPath); err != nil {
		cannotRun(t, "%s not built", objPath)
	}
	if _, err := os.Stat(podnet.BPFFSRoot); err != nil {
		cannotRun(t, "no %s: %v", podnet.BPFFSRoot, err)
	}
	const tcpPort, udpPort, size = 8080, 4433, 1 << 20
	routerIP, nodeAddr := netip.MustParseAddr("198.51.100.1"), netip.MustParseAddr("198.51.100.2")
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
	up := func(name string, addrs ...string) {
		t.Helper()
		must(netlink.LinkSetUp(link(name)))
		for _, s := range addrs {
			a, err := netlink.ParseAddr(s)
			must(err)
			if a.IP.To4() == nil {
				a.Flags = unix.IFA_F_NODAD
			}
			must(netlink.AddrAdd(link(name), a))
		}
	}
	route := func(dst string, r netlink.Route) {
		t.Helper()
		_, n, err := net.ParseCIDR(dst)
		must(err)
		r.Dst = n
		must(netlink.RouteAdd(&r))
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
		up("rnode", routerIP.String()+"/24", "2001:db8:6::1/64")
		up("rclient", "203.0.113.1/24", "2001:db8:5::1/64")
		must(netlink.LinkAdd(&netlink.Iptun{LinkAttrs: netlink.LinkAttrs{Name: "front4"}, Local: routerIP.AsSlice(), Remote: nodeAddr.AsSlice()}))
		must(netlink.LinkAdd(&netlink.Sittun{LinkAttrs: netlink.LinkAttrs{Name: "front6"}, Local: routerIP.AsSlice(), Remote: nodeAddr.AsSlice()}))
		must(netlink.LinkSetUp(link("front4")))
		must(netlink.LinkSetUp(link("front6")))
		route(vip.String()+"/32", netlink.Route{LinkIndex: link("front4").Attrs().Index, Scope: netlink.SCOPE_LINK})
		route(vip6.String()+"/128", netlink.Route{LinkIndex: link("front6").Attrs().Index})
		sysctl("ipv4/ip_forward", "1")
		sysctl("ipv6/conf/all/forwarding", "1")
		sysctl("ipv4/conf/all/rp_filter", "0")
		sysctl("ipv4/conf/rnode/rp_filter", "0")
	})

	pinDir := podnet.GuardPinDir
	podnet.GuardPinDir = filepath.Join(podnet.BPFFSRoot, "kscale-cni-test", t.Name())
	defer func() {
		_ = os.RemoveAll(podnet.GuardPinDir)
		_ = os.Remove(filepath.Dir(podnet.GuardPinDir))
		podnet.GuardPinDir = pinDir
	}()
	const sandbox = "e6e6e6e6e6e6e6e6"
	d := New(nil)
	defer d.Close()
	in(node, func() {
		up("lan0", nodeAddr.String()+"/24", "2001:db8:6::2/64")
		route("0.0.0.0/0", netlink.Route{Gw: routerIP.AsSlice()})
		route("::/0", netlink.Route{Gw: net.ParseIP("2001:db8:6::1")})
	})
	// As on a node with IPv6 off, whose new namespaces have it off too.
	in(pod, func() { sysctl("ipv6/conf/default/disable_ipv6", "1") })
	in(node, func() {
		w, err := podnet.Setup(sandbox, fmt.Sprintf("/proc/self/fd/%d", int(pod)), "eth0", podIP, 1500)
		must(err)
		must(w.IPv6Err)
		if err := d.LoadObject(objPath); err != nil {
			if errors.Is(err, os.ErrPermission) {
				cannotRun(t, "needs CAP_BPF: %v", err)
			}
			t.Fatal(err)
		}
		must(d.BindInterface("lan0"))
		must(d.SetVIP(vip))
		must(d.SetVIP(vip6))
		must(d.SetLBSources([]netip.Addr{routerIP}))
		must(d.SetEndpoints([]workload.Endpoint{{Name: "web", SandboxID: sandbox, PodIP: podIP, PodIP6: w.PodIP6,
			Ports: []workload.Port{{Proto: "tcp", Port: tcpPort}, {Proto: "udp", Port: udpPort}}}}))
	})

	// The pod echoes, on wildcard sockets of both families: a UDP answer then
	// has no source address until the pod routes it.
	var ln net.Listener
	var pc net.PacketConn
	in(pod, func() {
		ln, err = net.Listen("tcp", fmt.Sprintf(":%d", tcpPort))
		must(err)
		pc, err = net.ListenPacket("udp", fmt.Sprintf(":%d", udpPort))
		must(err)
	})
	defer ln.Close()
	defer pc.Close()
	froms := make(chan string, 8)
	host := func(a net.Addr) string { return netip.MustParseAddrPort(a.String()).Addr().Unmap().String() }
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			froms <- "tcp " + host(c.RemoteAddr())
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	go func() {
		b := make([]byte, 2048)
		for {
			n, a, err := pc.ReadFrom(b)
			if err != nil {
				return
			}
			froms <- "udp " + host(a)
			_, _ = pc.WriteTo(b[:n], a)
		}
	}()

	in(cli, func() {
		up("eth0", "203.0.113.9/24", client6.String()+"/64")
		route("0.0.0.0/0", netlink.Route{Gw: net.ParseIP("203.0.113.1")})
		route("::/0", netlink.Route{Gw: net.ParseIP("2001:db8:5::1")})
	})
	want := bytes.Repeat([]byte("0123456789abcdef"), size/16)
	for _, c := range []struct {
		vip  netip.Addr
		from string
	}{{vip6, client6.String()}, {vip, "203.0.113.9"}} {
		var conn, uc net.Conn
		in(cli, func() {
			// On this thread: it is the one in the client's netns.
			conn, err = net.DialTimeout("tcp", netip.AddrPortFrom(c.vip, tcpPort).String(), 5*time.Second)
			if err != nil {
				t.Fatalf("tcp %v: %v", c.vip, err)
			}
			uc, err = net.Dial("udp", netip.AddrPortFrom(c.vip, udpPort).String())
			must(err)
		})
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		go func() { _, _ = conn.Write(want) }()
		got := make([]byte, size)
		if n, err := io.ReadFull(conn, got); err != nil || !bytes.Equal(got, want) {
			t.Errorf("tcp %v: echo stopped after %d of %d bytes, or differs: %v", c.vip, n, size, err)
		}
		conn.Close()
		if from := <-froms; from != "tcp "+c.from {
			t.Errorf("tcp %v: the pod saw %q, want the client's own address %s", c.vip, from, c.from)
		}
		_ = uc.SetDeadline(time.Now().Add(5 * time.Second))
		_, err := uc.Write([]byte("ping"))
		must(err)
		if n, err := uc.Read(got); err != nil || string(got[:n]) != "ping" {
			t.Errorf("udp %v: got %q, %v; want ping", c.vip, got[:n], err)
		} else if from := <-froms; from != "udp "+c.from {
			t.Errorf("udp %v: the pod saw %q, want %s", c.vip, from, c.from)
		}
		uc.Close()
	}
	if n := counter(t, d, "in_err") + counter(t, d, "out_err") + counter(t, d, "in_no_pod_ip6"); n != 0 {
		t.Errorf("%d packets counted as errors or without a pod IPv6 address", n)
	}
}
