package netdp

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"github.com/on-keyday/kscale/workload"
	"github.com/on-keyday/kscale/workload/podnet"
)

// TestXPeerRealFullSize runs real sockets through two nodes: each a netns with
// a NIC on a shared LAN (a veth pair, MTU 1500), a pod wired by the CNI's own
// podnet.Setup with the default MTU (1500, the NIC's) and a Datapath of its
// own. Pods on node A dial B's peer ports at the gateway, in IPIP between the nodes.
// Full-size packets leave no room for the outer header: a 1 MiB TCP transfer
// each way must still complete, both as GSO packets (the datapath sizes
// their segments) and as single full-size segments (the pods learn the
// tunnel's MTU from the datapath's Fragmentation Needed), and a UDP socket
// must learn that MTU too.
// Needs CAP_BPF, CAP_NET_ADMIN, CAP_SYS_ADMIN (netns) and a bpffs (the pod
// guard is pinned): it skips without them. e2e/compose/phase17_workload_xpeer_mtu.sh
// runs it in a privileged container.
func TestXPeerRealFullSize(t *testing.T) {
	if _, err := os.Stat(objPath); err != nil {
		cannotRun(t, "%s not built", objPath)
	}
	if _, err := os.Stat(podnet.BPFFSRoot); err != nil {
		cannotRun(t, "no %s: %v", podnet.BPFFSRoot, err)
	}
	runtime.LockOSThread()
	orig, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	nodeA, err := netns.New() // the thread is in it from here
	if err != nil {
		runtime.UnlockOSThread()
		orig.Close()
		cannotRun(t, "needs CAP_SYS_ADMIN for a netns: %v", err)
	}
	nodeB, err := netns.New()
	if err != nil {
		t.Fatal(err)
	}
	pinDir := podnet.GuardPinDir
	podnet.GuardPinDir = filepath.Join(podnet.BPFFSRoot, "kscale-cni-test", t.Name())
	t.Cleanup(func() {
		_ = os.RemoveAll(podnet.GuardPinDir)
		_ = os.Remove(filepath.Dir(podnet.GuardPinDir))
		podnet.GuardPinDir = pinDir
		_ = netns.Set(orig)
		nodeA.Close()
		nodeB.Close()
		orig.Close()
		runtime.UnlockOSThread()
	})
	// enter runs f with the thread in ns, then returns it to the original
	// netns. It locks the thread itself: a subtest runs on a goroutine of its
	// own, which no LockOSThread above covers.
	enter := func(ns netns.NsHandle, f func()) {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		if err := netns.Set(ns); err != nil {
			panic(fmt.Sprintf("enter netns: %v", err))
		}
		defer func() {
			if err := netns.Set(orig); err != nil {
				panic(fmt.Sprintf("leave netns: %v", err))
			}
		}()
		f()
	}

	// The LAN: lan0 in node A, lan1 in node B.
	addrA, addrB := netip.MustParseAddr("198.51.100.1"), netip.MustParseAddr("198.51.100.2")
	const lanMTU = 1500
	enter(nodeA, func() {
		if err := netlink.LinkAdd(&netlink.Veth{
			LinkAttrs:     netlink.LinkAttrs{Name: "lan0", MTU: lanMTU},
			PeerName:      "lan1",
			PeerNamespace: netlink.NsFd(int(nodeB)),
		}); err != nil {
			t.Fatalf("lan veth: %v", err)
		}
	})
	lanUp := func(node netns.NsHandle, name string, addr netip.Addr) {
		enter(node, func() {
			l, err := netlink.LinkByName(name)
			if err != nil {
				t.Fatal(err)
			}
			if err := netlink.LinkSetMTU(l, lanMTU); err != nil {
				t.Fatal(err)
			}
			if err := netlink.AddrAdd(l, &netlink.Addr{IPNet: &net.IPNet{IP: addr.AsSlice(), Mask: net.CIDRMask(24, 32)}}); err != nil {
				t.Fatal(err)
			}
			if err := netlink.LinkSetUp(l); err != nil {
				t.Fatal(err)
			}
		})
	}
	lanUp(nodeA, "lan0", addrA)
	lanUp(nodeB, "lan1", addrB)

	newPod := func(node netns.NsHandle, sandboxID string, ip netip.Addr) netns.NsHandle {
		t.Helper()
		ns, err := netns.New()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ns.Close() })
		enter(node, func() {
			if _, err := podnet.Setup(sandboxID, fmt.Sprintf("/proc/self/fd/%d", int(ns)), "eth0", ip, 1500); err != nil {
				t.Fatalf("podnet.Setup %s: %v", sandboxID, err)
			}
		})
		return ns
	}
	// B on node B; on node A one dialler per subtest (A, C, D), each starting
	// with no path MTU learned: a pod learns it per destination, and the MSS
	// either side announces in the handshake follows what it learned.
	sbA, sbB, sbC, sbD := "a1a1a1a1a1a1a1a1", "b1b1b1b1b1b1b1b1", "c1c1c1c1c1c1c1c1", "d1d1d1d1d1d1d1d1"
	ipA, ipB := netip.MustParseAddr("10.200.1.11"), netip.MustParseAddr("10.200.2.12")
	ipC, ipD := netip.MustParseAddr("10.200.1.13"), netip.MustParseAddr("10.200.1.14")
	nsA, nsB := newPod(nodeA, sbA, ipA), newPod(nodeB, sbB, ipB)
	nsC, nsD := newPod(nodeA, sbC, ipC), newPod(nodeA, sbD, ipD)

	bPorts := []workload.PeerPort{{Proto: "tcp", Port: 8080, From: "a"}, {Proto: "tcp", Port: 8080, From: "c"}, {Proto: "udp", Port: 5353, From: "d"}}
	newNode := func(node netns.NsHandle, nic string, eps []workload.Endpoint, remote []workload.RemoteEndpoint) *Datapath {
		t.Helper()
		var d *Datapath
		enter(node, func() {
			d = New(nil)
			if err := d.LoadObject(objPath); err != nil {
				if errors.Is(err, os.ErrPermission) {
					cannotRun(t, "needs CAP_BPF: %v", err)
				}
				t.Fatal(err)
			}
			t.Cleanup(func() { d.Close() })
			if err := d.BindInterface(nic); err != nil {
				t.Fatalf("BindInterface %s: %v", nic, err)
			}
			if err := d.SetEndpoints(eps); err != nil {
				t.Fatalf("SetEndpoints: %v", err)
			}
			if err := d.SetRemoteEndpoints(remote); err != nil {
				t.Fatalf("SetRemoteEndpoints: %v", err)
			}
		})
		return d
	}
	dA := newNode(nodeA, "lan0",
		[]workload.Endpoint{{Name: "a", SandboxID: sbA, PodIP: ipA}, {Name: "c", SandboxID: sbC, PodIP: ipC}, {Name: "d", SandboxID: sbD, PodIP: ipD}},
		[]workload.RemoteEndpoint{{Name: "b", Node: addrB, PodIP: ipB, PeerPorts: bPorts}})
	dB := newNode(nodeB, "lan1",
		[]workload.Endpoint{{Name: "b", SandboxID: sbB, PodIP: ipB, PeerPorts: bPorts}},
		[]workload.RemoteEndpoint{{Name: "a", Node: addrA, PodIP: ipA}, {Name: "c", Node: addrA, PodIP: ipC}, {Name: "d", Node: addrA, PodIP: ipD}})

	// B: on tcp 8080, reads what A sends until A closes its side, then sends
	// it back; on udp 5353, echoes.
	const size = 1 << 20
	var ln net.Listener
	var pc net.PacketConn
	enter(nsB, func() {
		if ln, err = net.Listen("tcp4", ":8080"); err != nil {
			t.Fatal(err)
		}
		if pc, err = net.ListenPacket("udp4", ":5353"); err != nil {
			t.Fatal(err)
		}
	})
	t.Cleanup(func() { ln.Close(); pc.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(30 * time.Second))
				b, err := io.ReadAll(c)
				if err != nil {
					return
				}
				_, _ = c.Write(b)
			}()
		}
	}()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(buf[:n], from)
		}
	}()

	gw := podnet.GatewayIP.String()
	logCounters := func() {
		for _, c := range []struct {
			node string
			d    *Datapath
		}{{"A", dA}, {"B", dB}} {
			t.Logf("node %s: xpeer_out %d xpeer_reply %d xpeer_in %d xpeer_in_reply %d xpeer_too_big %d out_err %d",
				c.node, counter(t, c.d, "xpeer_out"), counter(t, c.d, "xpeer_reply"), counter(t, c.d, "xpeer_in"),
				counter(t, c.d, "xpeer_in_reply"), counter(t, c.d, "xpeer_too_big"), counter(t, c.d, "out_err"))
		}
	}

	// 1 MiB from a dialler to B (the dialler's requests) and back (the owner's answers).
	transfer := func(t *testing.T, from netns.NsHandle) {
		t.Helper()
		var c net.Conn
		enter(from, func() { c, err = net.DialTimeout("tcp4", gw+":8080", 2*time.Second) })
		if err != nil {
			t.Fatalf("dial gateway:8080: %v", err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(20 * time.Second))
		want := make([]byte, size)
		_, _ = rand.Read(want)
		sent := make(chan error, 1)
		go func() {
			_, err := c.Write(want)
			if err == nil {
				err = c.(*net.TCPConn).CloseWrite()
			}
			sent <- err
		}()
		got, rerr := io.ReadAll(c)
		if err := <-sent; err != nil {
			logCounters()
			t.Fatalf("sent %d bytes: %v", size, err)
		}
		if rerr != nil {
			logCounters()
			t.Fatalf("got %d of %d bytes back: %v", len(got), size, rerr)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("got %d bytes back, not the %d sent", len(got), size)
		}
	}
	// The pods' TCP hands their veths GSO packets: one encapsulation each,
	// cut into segments that fit on the way out.
	t.Run("tcp", func(t *testing.T) { transfer(t, nsA) })
	// Without segmentation offload on the pods' veths, every full-size
	// segment reaches the datapath alone (as a retransmission or a lone
	// segment does): too big once encapsulated, in both directions.
	t.Run("tcp without offload", func(t *testing.T) {
		enter(nsC, func() { offloadOff(t, "eth0") })
		enter(nsB, func() { offloadOff(t, "eth0") })
		bigA, bigB := counter(t, dA, "xpeer_too_big"), counter(t, dB, "xpeer_too_big")
		transfer(t, nsC)
		if counter(t, dA, "xpeer_too_big") == bigA || counter(t, dB, "xpeer_too_big") == bigB {
			logCounters()
			t.Error("no packet too big on one of the nodes: the transfer did not exercise both directions")
		}
	})

	// A UDP socket learns the tunnel's MTU from its first datagram that does
	// not fit, and what fits it is echoed.
	t.Run("udp", func(t *testing.T) {
		var c net.Conn
		enter(nsD, func() { c, err = net.Dial("udp4", gw+":5353") })
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		raw, err := c.(*net.UDPConn).SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		sockopt := func(set bool) (v int, err error) {
			cerr := raw.Control(func(fd uintptr) {
				if set {
					err = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_MTU_DISCOVER, syscall.IP_PMTUDISC_DO)
				} else {
					v, err = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_MTU)
				}
			})
			return v, errors.Join(cerr, err)
		}
		if _, err := sockopt(true); err != nil {
			t.Fatal(err)
		}
		if mtu, err := sockopt(false); err != nil || mtu != lanMTU {
			t.Fatalf("IP_MTU before = %d (%v), want %d", mtu, err, lanMTU)
		}
		// 1472 bytes: an IPv4 packet of the pod's MTU.
		_, _ = c.Write(make([]byte, lanMTU-28))
		deadline := time.Now().Add(2 * time.Second)
		mtu := 0
		for time.Now().Before(deadline) {
			if mtu, err = sockopt(false); err == nil && mtu == lanMTU-20 {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if mtu != lanMTU-20 {
			logCounters()
			t.Fatalf("IP_MTU after a full-size datagram = %d (%v), want %d (the NIC's minus the outer header)", mtu, err, lanMTU-20)
		}
		// Take the socket's pending error (EMSGSIZE), if it reports one.
		_ = c.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		_, _ = c.Read(make([]byte, 1))
		msg := make([]byte, mtu-28)
		_, _ = rand.Read(msg)
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := c.Write(msg); err != nil {
			t.Fatalf("write %d bytes: %v", len(msg), err)
		}
		buf := make([]byte, 2048)
		n, err := c.Read(buf)
		if err != nil || !bytes.Equal(buf[:n], msg) {
			logCounters()
			t.Fatalf("echo of %d bytes: got %d (%v)", len(msg), n, err)
		}
	})
	logCounters()
}

// offloadOff turns TCP segmentation offload and GSO off on the device name of
// the thread's netns, so the stack hands it one segment at a time.
func offloadOff(t *testing.T, name string) {
	t.Helper()
	ethtoolSet(t, name, 0x1f, 0) // ETHTOOL_STSO
	ethtoolSet(t, name, 0x24, 0) // ETHTOOL_SGSO
}

// ethtoolSet does an ethtool command that takes one value on the device name of
// the thread's netns.
func ethtoolSet(t *testing.T, name string, cmd, data uint32) {
	t.Helper()
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	v := struct{ cmd, data uint32 }{cmd, data}
	var ifr struct {
		name [unix.IFNAMSIZ]byte
		data unsafe.Pointer
		_    [16]byte
	}
	copy(ifr.name[:], name)
	ifr.data = unsafe.Pointer(&v)
	if _, _, e := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.SIOCETHTOOL, uintptr(unsafe.Pointer(&ifr))); e != 0 {
		t.Fatalf("ethtool %#x on %s: %v", cmd, name, e)
	}
}
