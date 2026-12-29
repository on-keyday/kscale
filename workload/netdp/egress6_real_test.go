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
	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/sys/unix"

	"github.com/on-keyday/kscale/workload"
	"github.com/on-keyday/kscale/workload/podnet"
)

// TestEgress6RealPod: a pod reaches a declared IPv6 host over TCP and UDP with real
// sockets, and one that a declared name's AAAA record gave it, and no other.
//
//	[pod] node == router -- host
//
// The last link has a smaller MTU, so that what the pod sends arrives only if the router's
// Packet Too Big finds the pod. Needs a netns and a bpffs.
func TestEgress6RealPod(t *testing.T) {
	if _, err := os.Stat(objPath); err != nil {
		cannotRun(t, "%s not built", objPath)
	}
	if _, err := os.Stat(podnet.BPFFSRoot); err != nil {
		cannotRun(t, "no %s: %v", podnet.BPFFSRoot, err)
	}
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
	router, node, host, pod := newNS(), newNS(), newNS(), newNS()
	in := func(ns netns.NsHandle, f func()) {
		t.Helper()
		must(netns.Set(ns))
		defer func() { must(netns.Set(home)) }()
		f()
	}
	up := func(name, addr, gw string) {
		t.Helper()
		l, err := netlink.LinkByName(name)
		must(err)
		must(netlink.LinkSetUp(l))
		a, err := netlink.ParseAddr(addr)
		must(err)
		a.Flags = unix.IFA_F_NODAD
		must(netlink.AddrAdd(l, a))
		if gw != "" {
			must(netlink.RouteAdd(&netlink.Route{Dst: &net.IPNet{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)}, Gw: net.ParseIP(gw)}))
		}
	}
	hostAddr, other := netip.MustParseAddr("2001:db8:c::7"), netip.MustParseAddr("2001:db8:c::8")
	up4 := func(name, addr, gw string) {
		t.Helper()
		l, err := netlink.LinkByName(name)
		must(err)
		a, err := netlink.ParseAddr(addr)
		must(err)
		must(netlink.AddrAdd(l, a))
		if gw != "" {
			must(netlink.RouteAdd(&netlink.Route{Dst: &net.IPNet{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)}, Gw: net.ParseIP(gw)}))
		}
	}
	in(router, func() {
		for _, p := range []struct {
			name, peer string
			mtu        int
			ns         netns.NsHandle
		}{{"rnode", "lan0", 1500, node}, {"rhost", "eth0", 1300, host}} {
			must(netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: p.name, MTU: p.mtu},
				PeerName: p.peer, PeerMTU: 1500, PeerNamespace: netlink.NsFd(int(p.ns))}))
		}
		up("rnode", "2001:db8:a::1/64", "")
		up("rhost", "2001:db8:c::1/64", "")
		must(os.WriteFile("/proc/sys/net/ipv6/conf/all/forwarding", []byte("1"), 0o644))
		up4("rnode", "203.0.113.1/24", "")
		up4("rhost", "198.51.100.1/24", "")
		must(os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1"), 0o644))
	})
	in(node, func() {
		up("lan0", node6.String()+"/64", "2001:db8:a::1")
		up4("lan0", "203.0.113.4/24", "203.0.113.1")
	})
	in(host, func() {
		up("eth0", hostAddr.String()+"/64", "2001:db8:c::1")
		l, err := netlink.LinkByName("eth0")
		must(err)
		must(netlink.AddrAdd(l, &netlink.Addr{IPNet: &net.IPNet{IP: other.AsSlice(), Mask: net.CIDRMask(64, 128)}, Flags: unix.IFA_F_NODAD}))
		up4("eth0", remoteDNS.String()+"/24", "198.51.100.1")
	})

	pinDir := podnet.GuardPinDir
	podnet.GuardPinDir = filepath.Join(podnet.BPFFSRoot, "kscale-cni-test", t.Name())
	defer func() {
		_ = os.RemoveAll(podnet.GuardPinDir)
		_ = os.Remove(filepath.Dir(podnet.GuardPinDir))
		podnet.GuardPinDir = pinDir
	}()
	const sandbox = "e7e7e7e7e7e7e7e7"
	d := New(nil)
	defer d.Close()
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
		if d.snat6 != (snat6Cfg{}) {
			t.Error("an IPv6 source before the node's networks are known")
		}
		must(d.SetLocal6([]netip.Addr{node6}, []netip.Prefix{lanNet6}))
		if a := d.snat6Addr(); a != node6 {
			t.Errorf("the IPv6 source is %v, want %v", a, node6)
		}
		must(d.SetEndpoints([]workload.Endpoint{{Name: "web", SandboxID: sandbox, PodIP: podIP, PodIP6: w.PodIP6,
			Egress: egressRules(t, "tcp:["+hostAddr.String()+"]:443", "udp:["+hostAddr.String()+"]:53",
				"dns:"+remoteDNS.String(), "tcp:api.example.com:443")}}))
	})

	var ln net.Listener
	var pc, dns net.PacketConn
	// The net package looks once per process whether sockets take both families, by binding to
	// the loopback: here, not in a netns where that is down.
	if l, err := net.Listen("tcp", ":0"); err == nil {
		l.Close()
	}
	in(host, func() {
		ln, err = net.Listen("tcp6", ":443")
		must(err)
		pc, err = net.ListenPacket("udp6", netip.AddrPortFrom(hostAddr, 53).String())
		must(err)
		dns, err = net.ListenPacket("udp4", netip.AddrPortFrom(remoteDNS, 53).String())
		must(err)
	})
	defer ln.Close()
	defer pc.Close()
	defer dns.Close()
	aaaa := dnsMsgOf(t, dnsmessage.TypeAAAA, "api.example.com", rec{name: "api.example.com", ttl: 300, addr: other})
	go func() {
		b := make([]byte, 512)
		for {
			_, a, err := dns.ReadFrom(b)
			if err != nil {
				return
			}
			_, _ = dns.WriteTo(aaaa, a)
		}
	}()
	froms := make(chan string, 8)
	from := func(a net.Addr) string { return netip.MustParseAddrPort(a.String()).Addr().String() }
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			froms <- from(c.RemoteAddr())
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
			froms <- from(a)
			_, _ = pc.WriteTo(b[:n], a)
		}
	}()

	var conn, uc net.Conn
	in(pod, func() {
		// On this thread: it is the one in the pod's netns.
		conn, err = net.DialTimeout("tcp", netip.AddrPortFrom(hostAddr, 443).String(), 5*time.Second)
		if err != nil {
			t.Fatalf("tcp: %v", err)
		}
		uc, err = net.Dial("udp", netip.AddrPortFrom(hostAddr, 53).String())
		must(err)
		if c, err := net.DialTimeout("tcp", netip.AddrPortFrom(other, 443).String(), time.Second); err == nil {
			c.Close()
			t.Error("the pod reaches an address that it does not declare")
		}
		q, err := net.Dial("udp", netip.AddrPortFrom(remoteDNS, 53).String())
		must(err)
		defer q.Close()
		_ = q.SetDeadline(time.Now().Add(5 * time.Second))
		_, err = q.Write([]byte("which address?")) // the server above answers anything
		must(err)
		b := make([]byte, 512)
		if n, err := q.Read(b); err != nil || !bytes.Equal(b[:n], aaaa) {
			t.Fatalf("the DNS answer: %x, %v", b[:n], err)
		}
		c, err := net.DialTimeout("tcp", netip.AddrPortFrom(other, 443).String(), 5*time.Second)
		if err != nil {
			t.Fatalf("the address in the AAAA record: %v", err)
		}
		c.Close()
	})
	defer conn.Close()
	defer uc.Close()
	const size = 1 << 20
	want := bytes.Repeat([]byte("0123456789abcdef"), size/16)
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	go func() { _, _ = conn.Write(want) }()
	got := make([]byte, size)
	if n, err := io.ReadFull(conn, got); err != nil || !bytes.Equal(got, want) {
		t.Errorf("tcp: echo stopped after %d of %d bytes, or differs: %v", n, size, err)
	}
	_ = uc.SetDeadline(time.Now().Add(5 * time.Second))
	_, err = uc.Write([]byte("ping"))
	must(err)
	if n, err := uc.Read(got); err != nil || string(got[:n]) != "ping" {
		t.Errorf("udp: got %q, %v; want ping", got[:n], err)
	}
	for range 3 {
		if a := <-froms; a != node6.String() {
			t.Errorf("the host saw %s, want the node's address %v", a, node6)
		}
	}
	if n := counter(t, d, "in_err") + counter(t, d, "out_err"); n != 0 {
		t.Errorf("%d packets counted as errors", n)
	}
	if n := counter(t, d, "in_egress_icmp"); n == 0 {
		t.Error("no Packet Too Big reached the pod: the path has none, and the test shows less than it says")
	}
}
