package netdp

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/on-keyday/kscale/workload"
	"github.com/on-keyday/kscale/workload/podnet"
)

const wgTestPort = 51820

// wgLab is a LAN (a bridge in a netns of its own, where the capture runs) with
// node A (pod a), node B (pod b, which serves TCP 8080 and UDP 5353) and M, a
// host that is no node. x is a pod M may be declared to run.
type wgLab struct {
	t                    *testing.T
	orig                 netns.NsHandle
	lan, nodeA, nodeB, m netns.NsHandle
	podNsA, podNsB       netns.NsHandle
	dA, dB               *Datapath
	pinB                 string
	epsA, epsB           []workload.Endpoint
	bPorts               []workload.PeerPort

	mu  sync.Mutex
	got map[string]bool // what pod b's UDP port received
}

var (
	labAddrA, labAddrB, labAddrM = netip.MustParseAddr("198.51.100.1"), netip.MustParseAddr("198.51.100.2"), netip.MustParseAddr("198.51.100.3")
	labPodA, labPodB, labPodX    = netip.MustParseAddr("10.200.1.11"), netip.MustParseAddr("10.200.2.12"), netip.MustParseAddr("10.200.3.13")
)

func (l *wgLab) enter(ns netns.NsHandle, f func()) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := netns.Set(ns); err != nil {
		panic(fmt.Sprintf("enter netns: %v", err))
	}
	defer func() {
		if err := netns.Set(l.orig); err != nil {
			panic(fmt.Sprintf("leave netns: %v", err))
		}
	}()
	f()
}

func newWGLab(t *testing.T) *wgLab {
	t.Helper()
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
	l := &wgLab{t: t, got: map[string]bool{}}
	runtime.LockOSThread()
	var err error
	l.orig, err = netns.Get()
	must(err)
	newNS := func() netns.NsHandle {
		t.Helper()
		ns, err := netns.New()
		if err != nil {
			_ = netns.Set(l.orig)
			cannotRun(t, "needs CAP_SYS_ADMIN for a netns: %v", err)
		}
		t.Cleanup(func() { ns.Close() })
		return ns
	}
	oldPin := podnet.GuardPinDir
	podnet.GuardPinDir = filepath.Join(podnet.BPFFSRoot, "kscale-cni-test", t.Name())
	l.pinB = filepath.Join(podnet.BPFFSRoot, "kscale-netdp-test", t.Name())
	t.Cleanup(func() {
		for _, d := range []string{podnet.GuardPinDir, l.pinB} {
			_ = os.RemoveAll(d)
			_ = os.Remove(filepath.Dir(d))
		}
		podnet.GuardPinDir = oldPin
		_ = netns.Set(l.orig)
		l.orig.Close()
		runtime.UnlockOSThread()
	})
	for _, ns := range []*netns.NsHandle{&l.lan, &l.nodeA, &l.nodeB, &l.m, &l.podNsA, &l.podNsB} {
		*ns = newNS()
	}
	must(netns.Set(l.orig))

	l.enter(l.lan, func() {
		br := &netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "br0"}}
		must(netlink.LinkAdd(br))
		must(netlink.LinkSetUp(br))
		for name, ns := range map[string]netns.NsHandle{"lanA": l.nodeA, "lanB": l.nodeB, "lanM": l.m} {
			v := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: name, MTU: 1500, MasterIndex: br.Index}, PeerName: "nic0", PeerNamespace: netlink.NsFd(int(ns))}
			must(netlink.LinkAdd(v))
			must(netlink.LinkSetUp(v))
		}
	})
	// Whatever the host's is: the nodes' guard needs it not to be loose.
	l.enter(l.nodeB, func() { must(os.WriteFile("/proc/sys/net/ipv4/conf/all/rp_filter", []byte("0"), 0)) })
	l.enter(l.nodeA, func() { must(os.WriteFile("/proc/sys/net/ipv4/conf/all/rp_filter", []byte("0"), 0)) })
	for addr, ns := range map[netip.Addr]netns.NsHandle{labAddrA: l.nodeA, labAddrB: l.nodeB, labAddrM: l.m} {
		l.enter(ns, func() {
			n, err := netlink.LinkByName("nic0")
			must(err)
			must(netlink.LinkSetMTU(n, 1500))
			must(netlink.AddrAdd(n, &netlink.Addr{IPNet: &net.IPNet{IP: addr.AsSlice(), Mask: net.CIDRMask(24, 32)}}))
			must(netlink.LinkSetUp(n))
			lo, err := netlink.LinkByName("lo")
			must(err)
			must(netlink.LinkSetUp(lo))
		})
	}
	sbA, sbB := "a2a2a2a2a2a2a2a2", "b2b2b2b2b2b2b2b2"
	pod := func(node, ns netns.NsHandle, sandbox string, ip netip.Addr) {
		l.enter(node, func() {
			_, err := podnet.Setup(sandbox, fmt.Sprintf("/proc/self/fd/%d", int(ns)), "eth0", ip, 1500)
			must(err)
		})
	}
	pod(l.nodeA, l.podNsA, sbA, labPodA)
	pod(l.nodeB, l.podNsB, sbB, labPodB)
	l.bPorts = []workload.PeerPort{{Proto: "tcp", Port: 8080, From: "a"}, {Proto: "udp", Port: 5353, From: "a"}, {Proto: "udp", Port: 5353, From: "x"}}
	l.epsA = []workload.Endpoint{{Name: "a", SandboxID: sbA, PodIP: labPodA}}
	l.epsB = []workload.Endpoint{{Name: "b", SandboxID: sbB, PodIP: labPodB, PeerPorts: l.bPorts}}
	start := func(node netns.NsHandle, d *Datapath, eps []workload.Endpoint) {
		if err := d.LoadObject(objPath); err != nil {
			if ve := new(ebpf.VerifierError); errors.Is(err, os.ErrPermission) && !errors.As(err, &ve) {
				cannotRun(t, "needs CAP_BPF: %v", err)
			}
			t.Fatal(err)
		}
		must(d.BindInterface("nic0"))
		must(d.SetEndpoints(eps))
	}
	l.enter(l.nodeA, func() {
		l.dA = New(nil)
		start(l.nodeA, l.dA, l.epsA)
	})
	l.enter(l.nodeB, func() {
		l.dB, err = NewPinned(nil, l.pinB)
		must(err)
		start(l.nodeB, l.dB, l.epsB)
	})
	t.Cleanup(func() { l.dA.Close(); l.dB.Close() })

	var ln net.Listener
	var pc net.PacketConn
	l.enter(l.podNsB, func() {
		ln, err = net.Listen("tcp4", ":8080")
		must(err)
		pc, err = net.ListenPacket("udp4", ":5353")
		must(err)
	})
	t.Cleanup(func() { ln.Close(); pc.Close() })
	go func() { // echoes a byte stream
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			l.mu.Lock()
			l.got[string(buf[:n])] = true
			l.mu.Unlock()
			_, _ = pc.WriteTo(buf[:n], from)
		}
	}()
	return l
}

func (l *wgLab) received(msg string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.got[msg]
}

func (l *wgLab) arrives(msg string, within time.Duration) bool {
	for end := time.Now().Add(within); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if l.received(msg) {
			return true
		}
	}
	return l.received(msg)
}

func (l *wgLab) setRemote(node netns.NsHandle, d *Datapath, rs ...workload.RemoteEndpoint) (err error) {
	l.enter(node, func() { err = d.SetRemoteEndpoints(rs) })
	return err
}

func (l *wgLab) remoteA(key workload.NodeKey) workload.RemoteEndpoint {
	return workload.RemoteEndpoint{Name: "a", Node: labAddrA, NodeKey: key, PodIP: labPodA}
}

func (l *wgLab) remoteB(key workload.NodeKey) workload.RemoteEndpoint {
	return workload.RemoteEndpoint{Name: "b", Node: labAddrB, NodeKey: key, PodIP: labPodB, PeerPorts: l.bPorts}
}

// randomText is a string that occurs nowhere by chance.
func randomText() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b) // 32 characters
}

// capture watches every port of the LAN until stop, for frames that hold
// marker, and counts IPIP and WireGuard frames.
type capture struct {
	clear, ipip, wg atomic.Int64
	stop            func()
}

func (l *wgLab) capture(t *testing.T, marker string) *capture {
	t.Helper()
	var fd int
	l.enter(l.lan, func() {
		all := binary.NativeEndian.Uint16([]byte{0, unix.ETH_P_ALL})
		var err error
		if fd, err = unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, int(all)); err != nil {
			t.Fatal(err)
		}
	})
	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, 64<<20)
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Usec: 100000})
	c := &capture{}
	var stopping atomic.Bool
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 1<<17)
		for {
			n, _, err := unix.Recvfrom(fd, buf, 0)
			if err != nil {
				if stopping.Load() { // and nothing left for 100 ms
					return
				}
				continue
			}
			f := buf[:n]
			if bytes.Contains(f, []byte(marker)) {
				c.clear.Add(1)
			}
			if n >= 38 && binary.BigEndian.Uint16(f[12:]) == unix.ETH_P_IP {
				switch {
				case f[23] == unix.IPPROTO_IPIP:
					c.ipip.Add(1)
				case f[23] == unix.IPPROTO_UDP && binary.BigEndian.Uint16(f[36:]) == wgTestPort:
					c.wg.Add(1)
				}
			}
		}
	}()
	var once sync.Once
	c.stop = func() {
		once.Do(func() {
			stopping.Store(true)
			<-done
			if st, err := unix.GetsockoptTpacketStats(fd, unix.SOL_PACKET, unix.PACKET_STATISTICS); err != nil || st.Drops != 0 {
				t.Errorf("the capture lost frames: %+v, %v", st, err)
			}
			unix.Close(fd)
		})
	}
	t.Cleanup(c.stop)
	return c
}

// echoUDP sends msg from pod a to b's UDP peer port and reports whether it came
// back.
func (l *wgLab) echoUDP(t *testing.T, msg string, within time.Duration) bool {
	t.Helper()
	var c net.Conn
	var err error
	l.enter(l.podNsA, func() { c, err = net.Dial("udp4", podnet.GatewayIP.String()+":5353") })
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	buf := make([]byte, 2048)
	for end := time.Now().Add(within); time.Now().Before(end); {
		_, _ = c.Write([]byte(msg))
		_ = c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		if n, err := c.Read(buf); err == nil && string(buf[:n]) == msg {
			return true
		}
	}
	return false
}

// echoTCP sends 1 MiB made of marker from pod a to b's TCP peer port and wants
// it back.
func (l *wgLab) echoTCP(t *testing.T, marker string) {
	t.Helper()
	var c net.Conn
	var err error
	l.enter(l.podNsA, func() { c, err = net.DialTimeout("tcp4", podnet.GatewayIP.String()+":8080", 3*time.Second) })
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	want := bytes.Repeat([]byte(marker), (1<<20)/len(marker))
	go func() { _, _ = c.Write(want) }()
	got := make([]byte, len(want))
	if n, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("got %d of %d bytes back, equal %v: %v", n, len(want), bytes.Equal(got, want), err)
	}
}

// spoofIPIP sends, from M, what node A would send in IPIP: from A's address, a
// UDP datagram of pod a to b's peer port.
func (l *wgLab) spoofIPIP(t *testing.T, msg string) {
	t.Helper()
	udp := make([]byte, 8, 8+len(msg)) // checksum 0: none
	binary.BigEndian.PutUint16(udp[0:], 40000)
	binary.BigEndian.PutUint16(udp[2:], 5353)
	binary.BigEndian.PutUint16(udp[4:], uint16(8+len(msg)))
	udp = append(udp, msg...)
	inner := append(ipHeader(labPodA, labPodB, 17, len(udp)), udp...)
	pkt := append(ipHeader(labAddrA, labAddrB, 4, len(inner)), inner...)
	l.enter(l.m, func() {
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_RAW)
		if err != nil {
			t.Fatal(err)
		}
		defer unix.Close(fd)
		if err := unix.Sendto(fd, pkt, 0, &unix.SockaddrInet4{Addr: labAddrB.As4()}); err != nil {
			t.Fatal(err)
		}
	})
}

// TestXPeerRealEncrypted runs real sockets between the pods of two nodes, first
// in IPIP (what encryption is compared with), then with encryption required,
// and looks at the LAN between them. Needs what TestXPeerRealFullSize needs and
// the kernel's WireGuard; e2e/compose/phase18_workload_xpeer_encrypt.sh runs it.
func TestXPeerRealEncrypted(t *testing.T) {
	l := newWGLab(t)

	// The baseline: the checks below can see what they look for.
	if err := errors.Join(l.setRemote(l.nodeA, l.dA, l.remoteB(workload.NodeKey{})), l.setRemote(l.nodeB, l.dB, l.remoteA(workload.NodeKey{}))); err != nil {
		t.Fatal(err)
	}
	t.Run("ipip is readable and can be forged", func(t *testing.T) {
		marker := randomText()
		c := l.capture(t, marker)
		if !l.echoUDP(t, marker, 3*time.Second) {
			t.Fatal("no UDP echo")
		}
		l.echoTCP(t, marker)
		c.stop()
		if c.clear.Load() == 0 || c.ipip.Load() == 0 {
			t.Errorf("frames with the payload %d, IPIP %d: want both", c.clear.Load(), c.ipip.Load())
		}
		forged := randomText()
		l.spoofIPIP(t, forged)
		if !l.arrives(forged, 2*time.Second) {
			t.Error("a packet forged from node A's address did not reach the pod: the test below proves nothing")
		}
	})

	var keyA, keyB workload.NodeKey
	var err error
	l.enter(l.nodeA, func() { keyA, err = l.dA.RequireEncryption(wgTestPort) })
	if err != nil {
		t.Fatal(err)
	}
	l.enter(l.nodeB, func() { keyB, err = l.dB.RequireEncryption(wgTestPort) })
	if err != nil {
		t.Fatal(err)
	}

	t.Run("nothing leaves without a key", func(t *testing.T) {
		marker := randomText()
		c := l.capture(t, marker)
		if err := l.setRemote(l.nodeA, l.dA, l.remoteB(workload.NodeKey{})); err == nil {
			t.Error("a node without a key was not reported")
		}
		if l.echoUDP(t, marker, 600*time.Millisecond) {
			t.Error("an echo from a node without a key")
		}
		// Even with the placement still in the datapath (no key in the device).
		ps, _ := claimAllPeers(l.dA.peerClaims, l.dA.peerIPOf, l.dA.remote)
		if err := errors.Join(syncPeers(l.dA.coll, ps.in, ps.allow), syncXPeers(l.dA.coll, ps.xin, ps.xpods)); err != nil {
			t.Fatal(err)
		}
		out := counter(t, l.dA, "xpeer_out")
		if l.echoUDP(t, marker, 600*time.Millisecond) {
			t.Error("an echo from a node without a key")
		}
		if counter(t, l.dA, "xpeer_out") == out {
			t.Error("the packets did not get as far as the device")
		}
		c.stop()
		if c.clear.Load() != 0 || c.ipip.Load() != 0 {
			t.Errorf("frames with the payload %d, IPIP %d: want none", c.clear.Load(), c.ipip.Load())
		}
	})

	if err := errors.Join(l.setRemote(l.nodeA, l.dA, l.remoteB(keyB)), l.setRemote(l.nodeB, l.dB, l.remoteA(keyA))); err != nil {
		t.Fatal(err)
	}
	encrypted := func(t *testing.T) {
		t.Helper()
		marker := randomText()
		c := l.capture(t, marker)
		if !l.echoUDP(t, marker, 3*time.Second) {
			t.Fatal("no UDP echo")
		}
		l.echoTCP(t, marker)
		c.stop()
		if c.clear.Load() != 0 || c.ipip.Load() != 0 || c.wg.Load() == 0 {
			t.Errorf("frames with the payload %d, IPIP %d, WireGuard %d: want only WireGuard", c.clear.Load(), c.ipip.Load(), c.wg.Load())
		}
	}
	t.Run("tcp and udp", encrypted)
	t.Run("tcp without offload", func(t *testing.T) {
		// Forget what the first transfer learned of the path MTU, and hand the
		// datapath single full-size segments.
		for _, ns := range []netns.NsHandle{l.podNsA, l.podNsB} {
			l.enter(ns, func() {
				offloadOff(t, "eth0")
				if err := os.WriteFile("/proc/sys/net/ipv4/route/flush", []byte("1"), 0); err != nil {
					t.Fatal(err)
				}
			})
		}
		bigA, bigB := counter(t, l.dA, "xpeer_too_big"), counter(t, l.dB, "xpeer_too_big")
		encrypted(t)
		if a, b := counter(t, l.dA, "xpeer_too_big")-bigA, counter(t, l.dB, "xpeer_too_big")-bigB; a == 0 && b == 0 {
			t.Error("no packet was too big: the transfer did not exercise the path MTU")
		}
	})
	t.Run("udp learns the MTU", func(t *testing.T) {
		var c net.Conn
		l.enter(l.podNsA, func() {
			_ = os.WriteFile("/proc/sys/net/ipv4/route/flush", []byte("1"), 0)
			c, err = net.Dial("udp4", podnet.GatewayIP.String()+":5353")
		})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		raw, err := c.(*net.UDPConn).SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		_ = raw.Control(func(fd uintptr) {
			err = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_MTU_DISCOVER, syscall.IP_PMTUDISC_DO)
		})
		if err != nil {
			t.Fatal(err)
		}
		const want = 1500 - wgOverhead
		_, _ = c.Write(make([]byte, 1500-28))
		mtu := 0
		for end := time.Now().Add(2 * time.Second); time.Now().Before(end) && mtu != want; time.Sleep(20 * time.Millisecond) {
			_ = raw.Control(func(fd uintptr) { mtu, _ = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_MTU) })
		}
		if mtu != want {
			t.Fatalf("IP_MTU = %d, want %d", mtu, want)
		}
		_ = c.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		_, _ = c.Read(make([]byte, 1)) // the pending EMSGSIZE
		msg := bytes.Repeat([]byte{'x'}, want-28)
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := c.Write(msg); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 2048)
		if n, err := c.Read(buf); err != nil || !bytes.Equal(buf[:n], msg) {
			t.Fatalf("echo of %d bytes: got %d (%v)", len(msg), n, err)
		}
	})
	t.Run("forged ipip is refused", func(t *testing.T) {
		denied := counter(t, l.dB, "xpeer_in_denied")
		forged := randomText()
		l.spoofIPIP(t, forged)
		if l.arrives(forged, 500*time.Millisecond) {
			t.Error("a packet forged from node A's address reached the pod")
		}
		if counter(t, l.dB, "xpeer_in_denied") == denied {
			t.Error("the forged packet was not seen at node B")
		}
	})
	t.Run("a key speaks only for its node's pods", func(t *testing.T) { testWGKeys(t, l, keyA, keyB) })
	t.Run("object swapped", func(t *testing.T) {
		l.enter(l.nodeB, func() { err = l.dB.LoadObject(objPath) })
		if err != nil {
			t.Fatal(err)
		}
		encrypted(t)
	})
	t.Run("agent restarted", func(t *testing.T) {
		l.enter(l.nodeB, func() {
			l.dB.Close()
			l.dB, err = NewPinned(nil, l.pinB)
		})
		if err != nil {
			t.Fatal(err)
		}
		encrypted(t) // before the agent knows anything
		var k workload.NodeKey
		l.enter(l.nodeB, func() {
			k, err = l.dB.RequireEncryption(wgTestPort)
			err = errors.Join(err, l.dB.SetEndpoints(l.epsB))
		})
		if err != nil || k != keyB {
			t.Fatalf("the restarted agent's key is another one (%v)", err)
		}
		encrypted(t) // held until the control plane's push
		if err := l.setRemote(l.nodeB, l.dB, l.remoteA(keyA)); err != nil {
			t.Fatal(err)
		}
		encrypted(t)
	})
	// What an agent that is never told to encrypt does after the ones before it
	// did: it goes on encrypting, under the same key.
	restarted := func(t *testing.T) {
		t.Helper()
		l.enter(l.nodeB, func() {
			err = errors.Join(l.dB.LoadObject(objPath), l.dB.BindInterface("nic0"), l.dB.SetEndpoints(l.epsB), l.dB.SetRemoteEndpoints([]workload.RemoteEndpoint{l.remoteA(keyA)}))
		})
		if err != nil {
			t.Fatal(err)
		}
		encrypted(t)
	}
	t.Run("agent restarted after an unload", func(t *testing.T) {
		l.enter(l.nodeB, func() {
			err = l.dB.Unload()
			l.dB.Close()
			if err == nil {
				l.dB, err = NewPinned(nil, l.pinB)
			}
		})
		if err != nil {
			t.Fatal(err)
		}
		restarted(t)
	})
	t.Run("agent restarted on pins it cannot read", func(t *testing.T) {
		l.enter(l.nodeB, func() {
			l.dB.Close()
			if err = os.Remove(filepath.Join(l.pinB, pinMapPfx+"netdp_config")); err == nil {
				l.dB, err = NewPinned(nil, l.pinB)
			}
		})
		if err != nil {
			t.Fatal(err)
		}
		if l.dB.frozen == nil || l.dB.xcfg.Required != 1 {
			t.Fatalf("frozen %v, encryption required %d: want both", l.dB.frozen != nil, l.dB.xcfg.Required)
		}
		restarted(t)
	})
	t.Run("agent rolled back and upgraded again", func(t *testing.T) {
		l.enter(l.nodeB, func() {
			l.dB.Close()
			if err = pinAsOldAgent(l.pinB); err == nil {
				l.dB, err = NewPinned(nil, l.pinB)
			}
		})
		if err != nil {
			t.Fatal(err)
		}
		if l.dB.frozen == nil || l.dB.xcfg.Required != 1 {
			t.Fatalf("frozen %v, encryption required %d: want both (the WireGuard program runs on maps this agent does not drive)", l.dB.frozen != nil, l.dB.xcfg.Required)
		}
		restarted(t)
	})
	t.Run("device removed", func(t *testing.T) {
		l.enter(l.nodeB, func() {
			var wg netlink.Link
			if wg, err = netlink.LinkByName(wgDevice); err == nil {
				err = netlink.LinkDel(wg)
			}
		})
		if err != nil {
			t.Fatal(err)
		}
		// The device does not take the peers: no pod of another node is left.
		if err := l.setRemote(l.nodeB, l.dB, l.remoteA(keyA)); err == nil {
			t.Error("no error without the device")
		}
		var ip, node [4]byte
		if l.dB.coll.Maps["netdp_xpeer_pods"].Iterate().Next(&ip, &node) {
			t.Errorf("pod %v is still placed on node %v", ip, node)
		}
		// Nothing else depends on the device.
		l.enter(l.nodeB, func() { err = l.dB.LoadObject(objPath) })
		if err != nil {
			t.Fatalf("LoadObject without the device: %v", err)
		}
		marker := randomText()
		l.spoofIPIP(t, marker)
		if l.arrives(marker, 300*time.Millisecond) {
			t.Error("IPIP is accepted without the device")
		}
		var k workload.NodeKey
		l.enter(l.nodeB, func() { k, err = l.dB.RequireEncryption(wgTestPort) })
		if err != nil {
			t.Fatal(err)
		}
		if err := l.setRemote(l.nodeA, l.dA, l.remoteB(k)); err != nil {
			t.Fatal(err)
		}
		keyB = k
		encrypted(t)
	})
	t.Run("key replaced", func(t *testing.T) {
		var k workload.NodeKey
		l.enter(l.nodeB, func() {
			err = l.dB.DisableEncryption()
			if err == nil {
				k, err = l.dB.RequireEncryption(wgTestPort)
			}
		})
		if err != nil {
			t.Fatal(err)
		}
		if k == keyB {
			t.Fatal("the same key again")
		}
		if l.echoUDP(t, randomText(), 600*time.Millisecond) {
			t.Error("node A still reaches node B under the old key")
		}
		if err := l.setRemote(l.nodeA, l.dA, l.remoteB(k)); err != nil {
			t.Fatal(err)
		}
		encrypted(t)
	})
}

// pinAsOldAgent leaves dir as an agent from before the WireGuard program does
// when it loads an object there: the links it knows run the new object, whose
// maps and programs are pinned, and the WireGuard link and program are left.
func pinAsOldAgent(dir string) error {
	coll, err := ebpf.LoadCollection(objPath)
	if err != nil {
		return err
	}
	defer coll.Close()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		name := e.Name()
		if name == pinWG || !strings.HasPrefix(name, "link_") {
			continue
		}
		lk, err := link.LoadPinnedLink(filepath.Join(dir, name), nil)
		if err != nil {
			return err
		}
		prog := coll.Programs["netdp_egress"]
		if name == pinNIC {
			prog = coll.Programs["netdp_ingress"]
		}
		err = lk.Update(prog)
		lk.Close()
		if err != nil {
			return err
		}
	}
	pins := map[string]pinner{}
	for name, m := range coll.Maps {
		pins[pinMapPfx+name] = m
	}
	for _, name := range []string{"netdp_ingress", "netdp_egress"} {
		pins[pinProgPfx+name] = coll.Programs[name]
	}
	for name, p := range pins {
		path := filepath.Join(dir, name)
		if err := os.Remove(path); err != nil {
			return err
		}
		if err := p.Pin(path); err != nil {
			return err
		}
	}
	return nil
}

// testWGKeys gives M a WireGuard device of its own and lets it claim addresses.
func testWGKeys(t *testing.T, l *wgLab, keyA, keyB workload.NodeKey) {
	// An address of node B itself, which no peer connection reaches.
	own := netip.MustParseAddr("192.0.2.7")
	var keyM wgtypes.Key
	l.enter(l.nodeB, func() {
		lo, err := netlink.LinkByName("lo")
		if err == nil {
			err = netlink.AddrAdd(lo, &netlink.Addr{IPNet: &net.IPNet{IP: own.AsSlice(), Mask: net.CIDRMask(32, 32)}})
		}
		if err != nil {
			t.Fatal(err)
		}
	})
	l.enter(l.m, func() {
		var err error
		if keyM, err = wgtypes.GeneratePrivateKey(); err != nil {
			t.Fatal(err)
		}
		wg := &netlink.Wireguard{LinkAttrs: netlink.LinkAttrs{Name: "wg0", MTU: 1440}}
		if err := netlink.LinkAdd(wg); err != nil {
			t.Fatal(err)
		}
		c, err := wgctrl.New()
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		port := wgTestPort
		n32 := func(a netip.Addr) *net.IPNet { return &net.IPNet{IP: a.AsSlice(), Mask: net.CIDRMask(32, 32)} }
		if err := c.ConfigureDevice("wg0", wgtypes.Config{PrivateKey: &keyM, ListenPort: &port, Peers: []wgtypes.PeerConfig{{
			PublicKey: wgtypes.Key(keyB), Endpoint: &net.UDPAddr{IP: labAddrB.AsSlice(), Port: wgTestPort},
			AllowedIPs: []net.IPNet{*n32(labPodB), *n32(own)},
		}}}); err != nil {
			t.Fatal(err)
		}
		if err := netlink.LinkSetUp(wg); err != nil {
			t.Fatal(err)
		}
		for _, a := range []netip.Addr{labPodA, labPodX} {
			if err := netlink.AddrAdd(wg, &netlink.Addr{IPNet: n32(a)}); err != nil {
				t.Fatal(err)
			}
		}
		for _, a := range []netip.Addr{labPodB, own} {
			if err := netlink.RouteAdd(&netlink.Route{LinkIndex: wg.Index, Dst: n32(a), Scope: netlink.SCOPE_LINK}); err != nil {
				t.Fatal(err)
			}
		}
	})
	send := func(from, to netip.Addr, port uint16, msg string) {
		t.Helper()
		l.enter(l.m, func() {
			c, err := net.DialUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(from, 0)), net.UDPAddrFromAddrPort(netip.AddrPortFrom(to, port)))
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			_, _ = c.Write([]byte(msg))
		})
	}

	stranger := randomText()
	send(labPodA, labPodB, 5353, stranger)
	if l.arrives(stranger, 500*time.Millisecond) {
		t.Error("a key node B does not know reached the pod")
	}

	x := workload.RemoteEndpoint{Name: "x", Node: labAddrM, NodeKey: workload.NodeKey(keyM.PublicKey()), PodIP: labPodX}
	if err := l.setRemote(l.nodeB, l.dB, l.remoteA(keyA), x); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := l.setRemote(l.nodeB, l.dB, l.remoteA(keyA)); err != nil {
			t.Error(err)
		}
	}()
	// M is a node now, and speaks for its own pod.
	podGets := func() bool {
		for i := 0; i < 20; i++ {
			msg := randomText()
			send(labPodX, labPodB, 5353, msg)
			if l.arrives(msg, 300*time.Millisecond) {
				return true
			}
		}
		return false
	}
	if !podGets() {
		t.Fatal("node M's own pod does not reach the pod")
	}
	other := randomText()
	send(labPodA, labPodB, 5353, other)
	if l.arrives(other, 500*time.Millisecond) {
		t.Error("node M reached the pod as a pod of node A")
	}

	// Nor does a node reach the other node itself, with the datapath's program
	// on the device or, as after an agent that died unpinned, without it.
	var pc net.PacketConn
	var err error
	l.enter(l.nodeB, func() { pc, err = net.ListenPacket("udp4", own.String()+":9999") })
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	hostGets := func() bool {
		send(labPodX, own, 9999, "host")
		_ = pc.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
		_, _, err := pc.ReadFrom(make([]byte, 64))
		return err == nil
	}
	if hostGets() {
		t.Error("a packet for node B itself passed the datapath")
	}
	// The device has no Ethernet header; the drop is recorded all the same.
	drops, _, err := l.dB.Drops()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(drops, func(d Drop) bool {
		return d.Reason == "xpeer_in_denied" && d.Src == labPodX && d.Dst == own && d.Proto == ipprotoUDP && d.DstPort == 9999
	}) {
		t.Errorf("no record of the packet for node B itself: %+v", drops)
	}
	l.enter(l.nodeB, func() {
		l.dB.mu.Lock()
		defer l.dB.mu.Unlock()
		l.dB.removePin(filepath.Join(l.pinB, pinWG))
		err = l.dB.wgLink.Close()
		l.dB.wgLink = nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if hostGets() {
		t.Error("a packet for node B itself passed the device without its program")
	}
	// Only the strict filter holds whatever the host's addresses and routes
	// are. With an address on the device and a default route (the way back to
	// x), the loose one lets the packet through.
	rpFilter := func(conf, v string) {
		t.Helper()
		l.enter(l.nodeB, func() { err = os.WriteFile("/proc/sys/net/ipv4/conf/"+conf+"/rp_filter", []byte(v), 0) })
		if err != nil {
			t.Fatal(err)
		}
	}
	effective := func() string {
		t.Helper()
		var b []byte
		l.enter(l.nodeB, func() { b, err = os.ReadFile("/proc/sys/net/ipv4/conf/" + wgDevice + "/rp_filter") })
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(b))
	}
	isUp := func() bool {
		t.Helper()
		var dev netlink.Link
		l.enter(l.nodeB, func() { dev, err = netlink.LinkByName(wgDevice) })
		if err != nil {
			t.Fatal(err)
		}
		return dev.Attrs().Flags&net.FlagUp != 0
	}
	stray := &netlink.Addr{IPNet: &net.IPNet{IP: net.IPv4(192, 0, 2, 99), Mask: net.CIDRMask(32, 32)}}
	var defRoute *netlink.Route
	l.enter(l.nodeB, func() {
		var dev, nic netlink.Link
		if dev, err = netlink.LinkByName(wgDevice); err != nil {
			return
		}
		if nic, err = netlink.LinkByName("nic0"); err != nil {
			return
		}
		_, all, _ := net.ParseCIDR("0.0.0.0/0")
		defRoute = &netlink.Route{LinkIndex: nic.Attrs().Index, Dst: all, Gw: labAddrM.AsSlice()}
		err = errors.Join(netlink.AddrAdd(dev, stray), netlink.RouteAdd(defRoute))
	})
	if err != nil {
		t.Fatal(err)
	}
	if hostGets() {
		t.Error("the guard as the datapath set it does not hold with an address on the device and a default route")
	}
	rpFilter("all", "0")
	rpFilter(wgDevice, "2")
	if !hostGets() {
		t.Error("the packet does not arrive with the loose filter: the check above cannot tell it from the strict one")
	}

	// A guard that cannot be strict is refused, and the device an earlier agent
	// left up goes down.
	require := func() error {
		l.enter(l.nodeB, func() { _, err = l.dB.RequireEncryption(wgTestPort) })
		return err
	}
	if !isUp() {
		t.Fatal("the device is down before the checks that it is taken down")
	}
	rpFilter("all", "2")
	if err := require(); err == nil {
		t.Error("RequireEncryption with conf.all.rp_filter=2: no error")
	}
	if isUp() {
		t.Error("the device is still up after its guard failed")
	}
	if hostGets() {
		t.Error("a packet for node B itself passed after the guard failed")
	}
	rpFilter("all", "0")
	if err := require(); err != nil {
		t.Fatal(err)
	}
	if !isUp() || effective() != "1" {
		t.Fatalf("after a retry: up %v, rp_filter %s; want up and 1", isUp(), effective())
	}
	// The value of a host whose default is loose, where the agent cannot write it.
	rpFilter(wgDevice, "2")
	if err := l.readOnlySysctl(l.nodeB, strictWGSource); err == nil || !strings.Contains(err.Error(), "is 2 ") {
		t.Errorf("rp_filter 2 that cannot be written: %v, want it refused as not strict", err)
	}
	if effective() != "2" {
		t.Fatal("rp_filter was written on a read-only /proc/sys: the check above proves nothing")
	}
	// Set back by the host after the device was made: the next push repairs it.
	if err := l.setRemote(l.nodeB, l.dB, l.remoteA(keyA), x); err != nil {
		t.Fatal(err)
	}
	if v := effective(); v != "1" {
		t.Errorf("rp_filter after a push = %s, want 1", v)
	}
	// The program is back on the device: the session with M works, and with the
	// filter loose only the program can drop this.
	if !podGets() {
		t.Error("node M's pod does not reach the pod after the retry")
	}
	rpFilter(wgDevice, "2")
	if hostGets() {
		t.Error("RequireEncryption did not put the datapath's program back")
	}
	rpFilter(wgDevice, "1")
	l.enter(l.nodeB, func() {
		var dev netlink.Link
		if dev, err = netlink.LinkByName(wgDevice); err == nil {
			err = errors.Join(netlink.AddrDel(dev, stray), netlink.RouteDel(defRoute))
		}
	})
	if err != nil {
		t.Fatal(err)
	}
}

// readOnlySysctl runs f in ns on a thread that sees /proc/sys read-only, as a
// service with ProtectKernelTunables does.
func (l *wgLab) readOnlySysctl(ns netns.NsHandle, f func() error) error {
	l.t.Helper()
	var setup, err error
	done := make(chan struct{})
	go func() {
		defer close(done)
		runtime.LockOSThread() // never unlocked: the thread ends with the goroutine
		if setup = unix.Unshare(unix.CLONE_NEWNS); setup != nil {
			return
		}
		if setup = errors.Join(
			unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""),
			unix.Mount("/proc/sys", "/proc/sys", "", unix.MS_BIND, ""),
			unix.Mount("", "/proc/sys", "", unix.MS_REMOUNT|unix.MS_BIND|unix.MS_RDONLY, ""),
			netns.Set(ns)); setup != nil {
			return
		}
		err = f()
	}()
	<-done
	if setup != nil {
		l.t.Fatalf("read-only /proc/sys: %v", setup)
	}
	return err
}
