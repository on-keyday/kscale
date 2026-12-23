//go:build linux

package l4lbdrv

import (
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"runtime"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"github.com/on-keyday/kscale/netmgr"
)

// TestL4LBPathMTUDiscovery: a client behind a link with an MTU of 1300 downloads
// over TCP from a node behind the l4lb, with real XDP on veths and the decap that
// netagent sets up on the node. The replies go straight to the client's router
// (DSR), which answers the full-size ones with Fragmentation Needed to the VIP;
// the download completes only if that reaches the node's kernel through the l4lb.
//
//	client --1300-- router ==bridge== l4lb (this netns)
//	                              \== node
//
// Gated like TestL4LB; also needs CAP_NET_ADMIN and the ipip, veth and bridge
// modules. It creates links in its own netns: run it in a container.
func TestL4LBPathMTUDiscovery(t *testing.T) {
	if os.Getenv("KSCALE_BPF_TEST") != "1" {
		t.Skip("set KSCALE_BPF_TEST=1 in a privileged container (needs CAP_BPF, CAP_NET_ADMIN, ipip + `make -C l4lb/c`)")
	}
	const linkMTU, port, size = 1300, 8443, 1 << 20
	vip := netip.MustParseAddr("192.0.2.10")
	lbIP, nodeIP := netip.MustParseAddr("198.51.100.254"), netip.MustParseAddr("198.51.100.11")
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
		must(err)
		t.Cleanup(func() { _ = ns.Close() })
		lo, err := netlink.LinkByName("lo")
		must(err)
		must(netlink.LinkSetUp(lo))
		must(netns.Set(home))
		return ns
	}
	router, node, client := newNS(), newNS(), newNS()
	in := func(ns netns.NsHandle, f func()) {
		t.Helper()
		must(netns.Set(ns))
		f()
		must(netns.Set(home))
	}
	link := func(name string) netlink.Link {
		t.Helper()
		l, err := netlink.LinkByName(name)
		must(err)
		return l
	}
	up := func(name, addr string) {
		t.Helper()
		if addr != "" {
			a, err := netlink.ParseAddr(addr)
			must(err)
			must(netlink.AddrAdd(link(name), a))
		}
		must(netlink.LinkSetUp(link(name)))
	}
	route := func(dst, via string) {
		t.Helper()
		_, n, err := net.ParseCIDR(dst)
		must(err)
		must(netlink.RouteAdd(&netlink.Route{Dst: n, Gw: net.ParseIP(via)}))
	}
	// A veth from this netns or ns (name) to the router (peer).
	veth := func(ns netns.NsHandle, name, peer string) {
		t.Helper()
		la := netlink.NewLinkAttrs()
		la.Name = name
		must(netlink.LinkAdd(&netlink.Veth{LinkAttrs: la, PeerName: peer, PeerNamespace: netlink.NsFd(router)}))
		t.Cleanup(func() {
			if l, err := netlink.LinkByName(name); err == nil {
				_ = netlink.LinkDel(l)
			}
		})
		if ns != home {
			must(netlink.LinkSetNsFd(link(name), int(ns)))
		}
	}
	veth(home, "fnlb", "rlb")
	veth(node, "fnnode", "rnode")
	veth(client, "fnclient", "rclient")

	in(router, func() {
		la := netlink.NewLinkAttrs()
		la.Name = "br0"
		must(netlink.LinkAdd(&netlink.Bridge{LinkAttrs: la}))
		for _, p := range []string{"rlb", "rnode"} {
			must(netlink.LinkSetMaster(link(p), link("br0")))
			up(p, "")
		}
		up("br0", "198.51.100.1/24")
		must(netlink.LinkSetMTU(link("rclient"), linkMTU))
		up("rclient", "203.0.113.1/24")
		must(os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1"), 0o644))
		// What XDP_TX puts on a veth arrives only if the peer runs XDP too.
		pass, err := ebpf.NewProgram(&ebpf.ProgramSpec{Type: ebpf.XDP, License: "GPL",
			Instructions: asm.Instructions{asm.Mov.Imm(asm.R0, int32(XDP_PASS)), asm.Return()}})
		must(err)
		defer pass.Close()
		must(netlink.LinkSetXdpFd(link("rlb"), pass.FD()))
	})
	up("fnlb", lbIP.String()+"/24")
	in(router, func() { route(vip.String()+"/32", lbIP.String()) })

	var nodeMAC net.HardwareAddr
	lbMAC := link("fnlb").Attrs().HardwareAddr
	var ln net.Listener
	in(node, func() {
		up("fnnode", nodeIP.String()+"/24")
		nodeMAC = link("fnnode").Attrs().HardwareAddr
		route("0.0.0.0/0", "198.51.100.1")
		// No other way to find the path MTU than the ICMP error (RFC 4821 off).
		must(os.WriteFile("/proc/sys/net/ipv4/tcp_mtu_probing", []byte("0"), 0o644))
		m, err := netmgr.NewVIPManager()
		must(err)
		must(m.UpdateVIP(netip.PrefixFrom(vip, 32), slog.Default()))
		must(m.BindToDevice("fnnode", slog.Default()))
		must(m.UpdateRemote([]netmgr.RemoteInfo{{Address: lbIP, MacAddress: [6]byte(lbMAC)}}, slog.Default()))
		ln, err = net.ListenTCP("tcp4", net.TCPAddrFromAddrPort(netip.AddrPortFrom(vip, port)))
		must(err)
	})
	defer ln.Close()

	pinDir, err := os.MkdirTemp("/sys/fs/bpf", "kscale-fragneeded-test-")
	must(err)
	defer os.RemoveAll(pinDir)
	lb, err := New(slog.Default(), &FixedConfig{BinPath: "../c/lb.o", CryptoBin: "../c/init_crypto.o", EBPFPinDir: pinDir}, &DynamicConfig{
		VIP: vip, MTU: 1500, InterfaceName: "fnlb", SharedKey: []byte("0123456789abcdef"),
		Dests:      []DestinationEntry{{IPAddr: lbIP, HardwareAddr: lbMAC}, flowNode(200)},
		PortRoutes: []PortRoute{{Proto: syscall.IPPROTO_TCP, Port: port, Dest: DestinationEntry{IPAddr: nodeIP, HardwareAddr: nodeMAC}}},
	})
	must(err)
	defer lb.Close()

	type served struct {
		pmtu uint32
		err  error
	}
	done := make(chan served, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			done <- served{err: err}
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
		if _, err := conn.Write(make([]byte, size)); err != nil {
			done <- served{err: err}
			return
		}
		// Wait for the client to close, so that the path MTU is the one the
		// download ended with.
		_, err = io.Copy(io.Discard, conn)
		var s served
		s.err = err
		raw, err := conn.(*net.TCPConn).SyscallConn()
		if err != nil {
			done <- served{err: err}
			return
		}
		_ = raw.Control(func(fd uintptr) {
			info, err := unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
			if err != nil {
				s.err = err
				return
			}
			s.pmtu = info.Pmtu
		})
		done <- s
	}()

	var conn net.Conn
	in(client, func() {
		up("fnclient", "203.0.113.9/24")
		must(disableTxChecksum("fnclient")) // XDP encapsulates the packet as it is
		route("0.0.0.0/0", "203.0.113.1")
		// Dialled on this thread (one address, no Happy Eyeballs): it is the one in
		// the client's netns.
		conn, err = net.DialTCP("tcp4", nil, net.TCPAddrFromAddrPort(netip.AddrPortFrom(vip, port)))
		must(err)
	})
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	n, err := io.ReadFull(conn, make([]byte, size))
	forwarded, dropped, cerr := lb.FragNeededCounts()
	must(cerr)
	if err != nil {
		t.Fatalf("the download stopped after %d of %d bytes: %v (frag needed: %d forwarded, %d dropped)", n, size, err, forwarded, dropped)
	}
	conn.Close()
	s := <-done
	must(s.err)
	if s.pmtu != linkMTU {
		t.Fatalf("the node's connection has path MTU %d, want %d", s.pmtu, linkMTU)
	}
	if forwarded == 0 || dropped != 0 {
		t.Fatalf("frag needed: %d forwarded, %d dropped", forwarded, dropped)
	}
	t.Logf("path MTU %d after %d Fragmentation Needed", s.pmtu, forwarded)
}

// disableTxChecksum turns the checksum offload of a veth off: without it a TCP
// packet leaves with an unfinished checksum, which only a kernel receiver on the
// same host accepts.
func disableTxChecksum(iface string) error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	val := struct{ cmd, data uint32 }{cmd: unix.ETHTOOL_STXCSUM}
	var ifr struct {
		name [unix.IFNAMSIZ]byte
		data unsafe.Pointer
		_    [16]byte
	}
	copy(ifr.name[:], iface)
	ifr.data = unsafe.Pointer(&val)
	if _, _, e := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.SIOCETHTOOL, uintptr(unsafe.Pointer(&ifr))); e != 0 {
		return e
	}
	return nil
}
