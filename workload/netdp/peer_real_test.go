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

	"github.com/vishvananda/netns"

	"github.com/on-keyday/kscale/workload"
	"github.com/on-keyday/kscale/workload/podnet"
)

// TestPeerRealVeths runs real sockets through the kernel: two pods wired by
// the CNI's own podnet.Setup in a node netns of their own, netdp attached by
// SetEndpoints. Pod A reaches B's declared peer ports at the gateway and
// nothing else of B. Needs CAP_BPF, CAP_NET_ADMIN, CAP_SYS_ADMIN (netns) and a
// bpffs (the pod guard is pinned): it skips without them.
func TestPeerRealVeths(t *testing.T) {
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
	node, err := netns.New() // the thread is in it from here
	if err != nil {
		runtime.UnlockOSThread()
		orig.Close()
		cannotRun(t, "needs CAP_SYS_ADMIN for a netns: %v", err)
	}
	pinDir := podnet.GuardPinDir
	podnet.GuardPinDir = filepath.Join(podnet.BPFFSRoot, "kscale-cni-test", t.Name())
	t.Cleanup(func() {
		_ = os.RemoveAll(podnet.GuardPinDir)
		_ = os.Remove(filepath.Dir(podnet.GuardPinDir))
		podnet.GuardPinDir = pinDir
		_ = netns.Set(orig)
		node.Close()
		orig.Close()
		runtime.UnlockOSThread()
	})
	// enter runs f with the thread in ns, then returns it to the node netns.
	enter := func(ns netns.NsHandle, f func()) {
		t.Helper()
		if err := netns.Set(ns); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := netns.Set(node); err != nil {
				t.Fatal(err)
			}
		}()
		f()
	}
	newPod := func(sandboxID string, ip netip.Addr) netns.NsHandle {
		t.Helper()
		ns, err := netns.New()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ns.Close() })
		if err := netns.Set(node); err != nil {
			t.Fatal(err)
		}
		if _, err := podnet.Setup(sandboxID, fmt.Sprintf("/proc/self/fd/%d", int(ns)), "eth0", ip, 1500); err != nil {
			t.Fatalf("podnet.Setup %s: %v", sandboxID, err)
		}
		return ns
	}
	sbA, sbB, sbC := "a0a0a0a0a0a0a0a0", "b0b0b0b0b0b0b0b0", "c0c0c0c0c0c0c0c0"
	ipA, ipB, ipC := netip.MustParseAddr("10.200.0.11"), netip.MustParseAddr("10.200.0.12"), netip.MustParseAddr("10.200.0.13")
	nsA, nsB, nsC := newPod(sbA, ipA), newPod(sbB, ipB), newPod(sbC, ipC)

	d := New(nil)
	if err := d.LoadObject(objPath); err != nil {
		if errors.Is(err, os.ErrPermission) {
			cannotRun(t, "needs CAP_BPF: %v", err)
		}
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	eps := []workload.Endpoint{
		{Name: "a", SandboxID: sbA, PodIP: ipA},
		{Name: "b", SandboxID: sbB, PodIP: ipB, PeerPorts: []workload.PeerPort{{Proto: "tcp", Port: 8080, From: "a"}, {Proto: "udp", Port: 5353, From: "a"}}},
		{Name: "c", SandboxID: sbC, PodIP: ipC},
	}
	if err := d.SetEndpoints(eps); err != nil {
		t.Fatalf("SetEndpoints: %v", err)
	}

	// B: echo servers on tcp 8080 (declared for A), tcp 8081 (declared for
	// no one) and udp 5353 (declared for A).
	var lns []net.Listener
	var pc net.PacketConn
	enter(nsB, func() {
		for _, port := range []int{8080, 8081} {
			ln, err := net.Listen("tcp4", fmt.Sprintf(":%d", port))
			if err != nil {
				t.Fatal(err)
			}
			lns = append(lns, ln)
		}
		if pc, err = net.ListenPacket("udp4", ":5353"); err != nil {
			t.Fatal(err)
		}
	})
	seen := make(chan string, 8) // the remote address B saw, per TCP connection
	for _, ln := range lns {
		t.Cleanup(func() { ln.Close() })
		go func(ln net.Listener) {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				seen <- c.RemoteAddr().(*net.TCPAddr).IP.String()
				go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
			}
		}(ln)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 64)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(buf[:n], from)
		}
	}()

	tcpEcho := func(from netns.NsHandle, addr string) error {
		var c net.Conn
		var err error
		enter(from, func() { c, err = net.DialTimeout("tcp4", addr, 500*time.Millisecond) })
		if err != nil {
			return err
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(time.Second))
		if _, err := c.Write([]byte("ping")); err != nil {
			return err
		}
		buf := make([]byte, 4)
		if _, err := io.ReadFull(c, buf); err != nil {
			return err
		}
		if string(buf) != "ping" {
			return fmt.Errorf("echo %q", buf)
		}
		return nil
	}
	udpEcho := func(from netns.NsHandle, addr string) error {
		var c net.Conn
		var err error
		enter(from, func() { c, err = net.Dial("udp4", addr) })
		if err != nil {
			return err
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(500 * time.Millisecond))
		if _, err := c.Write([]byte("ping")); err != nil {
			return err
		}
		buf := make([]byte, 16)
		n, err := c.Read(buf)
		if err != nil {
			return err
		}
		if string(buf[:n]) != "ping" {
			return fmt.Errorf("echo %q", buf[:n])
		}
		return nil
	}

	gw := podnet.GatewayIP.String()
	if err := tcpEcho(nsA, gw+":8080"); err != nil {
		t.Fatalf("A -> gateway:8080 (declared for A): %v", err)
	}
	select {
	case who := <-seen:
		if who != ipA.String() {
			t.Errorf("B saw the connection from %s, want A's pod IP %v", who, ipA)
		}
	case <-time.After(time.Second):
		t.Error("B accepted nothing")
	}
	if err := udpEcho(nsA, gw+":5353"); err != nil {
		t.Errorf("A -> gateway:5353/udp (declared for A): %v", err)
	}
	for _, c := range []struct {
		name string
		from netns.NsHandle
		addr string
	}{
		{"A -> gateway:8081 (declared for no one)", nsA, gw + ":8081"},
		{"A -> B's pod IP:8080 (not the gateway)", nsA, ipB.String() + ":8080"},
		{"C -> gateway:8080 (B did not name C)", nsC, gw + ":8080"},
	} {
		if err := tcpEcho(c.from, c.addr); err == nil {
			t.Errorf("%s: connected, want no connection", c.name)
		}
	}
	if err := udpEcho(nsC, gw+":5353"); err == nil {
		t.Error("C -> gateway:5353/udp: answered, want nothing")
	}
	// The same through a peer group: only its members get in, and who joins it does
	// without another entry in B's declaration.
	groupPorts := []string{"tcp:8080:group:workers"}
	withMembers := func(members ...string) {
		t.Helper()
		ports, err := workload.PeerPortsWithGroups("b", nil, groupPorts, members)
		if err != nil {
			t.Fatal(err)
		}
		eps[1].PeerPorts = ports
		if err := d.SetEndpoints(eps); err != nil {
			t.Fatalf("SetEndpoints with members %v: %v", members, err)
		}
	}
	for _, c := range []struct {
		members []string
		a, c    bool // who gets in
	}{
		{nil, false, false},
		{[]string{"workers:a"}, true, false},
		{[]string{"workers:a", "workers:c"}, true, true},
		{[]string{"workers:c"}, false, true},
	} {
		withMembers(c.members...)
		if err := tcpEcho(nsA, gw+":8080"); (err == nil) != c.a {
			t.Errorf("group members %v: A -> gateway:8080: %v, want connected=%v", c.members, err, c.a)
		}
		if err := tcpEcho(nsC, gw+":8080"); (err == nil) != c.c {
			t.Errorf("group members %v: C -> gateway:8080: %v, want connected=%v", c.members, err, c.c)
		}
	}
	if n := counter(t, d, "peer_out"); n == 0 {
		t.Error("peer_out = 0")
	}
	if n := counter(t, d, "peer_reply"); n == 0 {
		t.Error("peer_reply = 0")
	}
}
