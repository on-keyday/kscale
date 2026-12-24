//go:build linux

package l4lbdrv

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func TestLinkPinPath(t *testing.T) {
	seen := map[string]string{}
	for _, iface := range []string{"eth0", "eth0.100", "eth0%2E100", "eth0_100"} {
		p := linkPinPath("/pins", iface)
		name, ok := strings.CutPrefix(p, "/pins/link_xdp_")
		if !ok || strings.ContainsAny(name, "./") {
			t.Errorf("%s: %s cannot be a bpffs name", iface, p)
		}
		if other, dup := seen[p]; dup {
			t.Errorf("%s and %s share %s", iface, other, p)
		}
		seen[p] = iface
	}
}

// unreadableLink is a link whose state cannot be read.
type unreadableLink struct{ link.Link }

func (unreadableLink) Info() (*link.Info, error) { return nil, errors.New("no info") }

// TestDetachedOnlyWhenOff: of what check can find wrong, only a program that is off the
// interface and cannot go back counts as detached (the cases that need a kernel are in
// TestXDPLinkMonitor).
func TestDetachedOnlyWhenOff(t *testing.T) {
	a := &LinkAttacher{logger: slog.New(slog.DiscardHandler), iface: "kslb-none0", pin: t.TempDir() + "/pin"}
	if a.Detached() {
		t.Error("detached before the first look")
	}
	a.check() // no link, and no interface to attach to
	if !a.Detached() || !strings.Contains(a.Problem(), "not attached") {
		t.Errorf("off the interface: detached %v, problem %q", a.Detached(), a.Problem())
	}
	a.link = unreadableLink{}
	a.check()
	if a.Detached() || !strings.Contains(a.Problem(), "cannot read") {
		t.Errorf("link not readable: detached %v, problem %q", a.Detached(), a.Problem())
	}
}

// logLines collects a logger's messages.
type logLines struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *logLines) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logLines) has(s string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Contains(l.b.String(), s)
}

const linkTestIface = "kslblink0"

// linkTest is a veth to attach to, and a driver config for it with a pin dir of its own.
type linkTest struct {
	*testing.T
	log *logLines
	fix *FixedConfig
	cfg *DynamicConfig
}

func newLinkTest(t *testing.T) *linkTest {
	t.Helper()
	if os.Getenv("KSCALE_BPF_TEST") != "1" {
		t.Skip("set KSCALE_BPF_TEST=1 on a BPF/XDP-capable host (needs CAP_BPF, CAP_NET_ADMIN, a bpffs on /sys/fs/bpf + `make -C l4lb/c`)")
	}
	lt := &linkTest{T: t, log: &logLines{}}
	lt.addVeth()
	t.Cleanup(func() {
		if l, err := netlink.LinkByName(linkTestIface); err == nil {
			_ = netlink.LinkDel(l)
		}
	})
	pinDir, err := os.MkdirTemp("/sys/fs/bpf", "kscale-link-test-")
	lt.must(err)
	t.Cleanup(func() { _ = os.RemoveAll(pinDir) })
	lt.fix = &FixedConfig{BinPath: "../c/lb.o", CryptoBin: "../c/init_crypto.o", EBPFPinDir: pinDir}
	lt.cfg = &DynamicConfig{InterfaceName: linkTestIface, VIP: netip.MustParseAddr("192.0.2.10"), MTU: 1500,
		SharedKey: []byte("0123456789abcdef"),
		Dests:     DestinationEntries{{IPAddr: netip.MustParseAddr("198.51.100.1"), HardwareAddr: []byte{0, 0, 0x5e, 0, 0x53, 1}}}}
	return lt
}

func (lt *linkTest) must(err error) {
	lt.Helper()
	if err != nil {
		lt.Fatal(err)
	}
}

func (lt *linkTest) addVeth() {
	lt.Helper()
	la := netlink.NewLinkAttrs()
	la.Name = linkTestIface
	lt.must(netlink.LinkAdd(&netlink.Veth{LinkAttrs: la, PeerName: linkTestIface + "p"}))
}

func (lt *linkTest) iface() netlink.Link {
	lt.Helper()
	l, err := netlink.LinkByName(linkTestIface)
	lt.must(err)
	return l
}

func (lt *linkTest) attached() ebpf.ProgramID {
	lt.Helper()
	return attachedProgID(lt.iface())
}

func (lt *linkTest) balancer() *L4LB {
	lt.Helper()
	lb, err := New(slog.New(slog.NewTextHandler(lt.log, nil)), lt.fix, lt.cfg)
	lt.must(err)
	lt.Cleanup(func() {
		if lb.linkAttacher.owns {
			_ = lb.Close()
		}
	})
	return lb
}

// pinned is the link in the pin dir: its ID and the program it runs on the interface.
func (lt *linkTest) pinned() (link.ID, ebpf.ProgramID) {
	lt.Helper()
	l, ifindex, prog, err := loadPinnedXDP(linkPinPath(lt.fix.EBPFPinDir, linkTestIface))
	lt.must(err)
	defer l.Close()
	info, err := l.Info()
	lt.must(err)
	if info.Type != link.XDPType || ifindex != lt.iface().Attrs().Index {
		lt.Fatalf("pinned link: type %v on ifindex %d", info.Type, ifindex)
	}
	return info.ID, prog
}

// other is an XDP program that is not the balancer's.
func (lt *linkTest) other() (*ebpf.Program, ebpf.ProgramID) {
	lt.Helper()
	p, err := ebpf.NewProgram(&ebpf.ProgramSpec{Name: "other", Type: ebpf.XDP, License: "GPL",
		Instructions: asm.Instructions{asm.Mov.Imm(asm.R0, int32(XDP_PASS)), asm.Return()}})
	lt.must(err)
	lt.Cleanup(func() { p.Close() })
	info, err := p.Info()
	lt.must(err)
	id, _ := info.ID()
	return p, id
}

func (lt *linkTest) eventually(what string, cond func() bool) {
	lt.Helper()
	for end := time.Now().Add(5 * time.Second); !cond(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			lt.log.mu.Lock()
			defer lt.log.mu.Unlock()
			lt.Fatalf("never: %s\n%s", what, lt.log.b.String())
		}
	}
}

// TestXDPLinkOwnsTheInterface: the balancer is attached through a pinned XDP link, and
// neither netlink nor another link can put a program in its place or take it off.
func TestXDPLinkOwnsTheInterface(t *testing.T) {
	lt := newLinkTest(t)
	lb := lt.balancer()
	_, prog := lt.pinned()
	if prog == 0 || prog != lt.attached() {
		t.Fatalf("the pinned link runs %d, the interface %d", prog, lt.attached())
	}
	if on, err := XDPAttached(linkTestIface, lt.fix.EBPFPinDir); err != nil || !on {
		t.Fatalf("XDPAttached = %v, %v", on, err)
	}
	other, _ := lt.other()
	if err := netlink.LinkSetXdpFd(lt.iface(), other.FD()); !errors.Is(err, unix.EBUSY) {
		t.Errorf("attach over netlink: %v, want EBUSY", err)
	}
	if err := netlink.LinkSetXdpFd(lt.iface(), -1); !errors.Is(err, unix.EBUSY) {
		t.Errorf("detach over netlink: %v, want EBUSY", err)
	}
	if l, err := link.AttachXDP(link.XDPOptions{Program: other, Interface: lt.iface().Attrs().Index}); !errors.Is(err, unix.EBUSY) {
		t.Errorf("another link: %v, want EBUSY", err)
		if err == nil {
			l.Close()
		}
	}
	if lt.attached() != prog {
		t.Fatalf("program %d is attached, not the balancer's %d", lt.attached(), prog)
	}
	lt.must(lb.Close())
	if lt.attached() != 0 {
		t.Error("Close left a program attached")
	}
	if _, err := os.Lstat(linkPinPath(lt.fix.EBPFPinDir, linkTestIface)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("Close left the pin: %v", err)
	}
}

// TestXDPAttachedCapabilities: the agent's unit does not have CAP_SYS_ADMIN; XDPAttached
// recognizes the balancer without it, by the pinned link.
func TestXDPAttachedCapabilities(t *testing.T) {
	lt := newLinkTest(t)
	lb := lt.balancer()
	runtime.LockOSThread()
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var had [2]unix.CapUserData
	lt.must(unix.Capget(&hdr, &had[0]))
	less := had
	var keep [2]uint32
	for _, c := range []int{unix.CAP_BPF, unix.CAP_NET_ADMIN, unix.CAP_SYS_RESOURCE, unix.CAP_PERFMON} {
		keep[c/32] |= 1 << (c % 32)
	}
	for i := range less {
		less[i].Effective &= keep[i]
	}
	lt.must(unix.Capset(&hdr, &less[0]))
	_, nameErr := programName(lt.attached())
	on, err := XDPAttached(linkTestIface, lt.fix.EBPFPinDir)
	lt.must(unix.Capset(&hdr, &had[0]))
	runtime.UnlockOSThread()
	if !errors.Is(nameErr, unix.EPERM) {
		t.Errorf("open the program by its ID: %v, want EPERM (or this test shows nothing)", nameErr)
	}
	if err != nil || !on {
		t.Errorf("XDPAttached = %v, %v", on, err)
	}
	lt.must(lb.Close())
	if on, err := XDPAttached(linkTestIface, lt.fix.EBPFPinDir); err != nil || on {
		t.Errorf("after Close: XDPAttached = %v, %v", on, err)
	}
}

// TestXDPLinkStart: what New does with an XDP program that is there already.
func TestXDPLinkStart(t *testing.T) {
	t.Run("attached without a link", func(t *testing.T) {
		lt := newLinkTest(t)
		other, id := lt.other()
		lt.must(netlink.LinkSetXdpFd(lt.iface(), other.FD()))
		lt.balancer()
		if _, prog := lt.pinned(); prog != lt.attached() || prog == id {
			t.Errorf("the link runs %d, attached %d, before %d", prog, lt.attached(), id)
		}
		if !lt.log.has("Took off the XDP program that was attached without a link") {
			t.Error("not logged")
		}
	})
	t.Run("another link", func(t *testing.T) {
		lt := newLinkTest(t)
		other, id := lt.other()
		l, err := link.AttachXDP(link.XDPOptions{Program: other, Interface: lt.iface().Attrs().Index})
		lt.must(err)
		defer l.Close()
		if _, err := New(slog.Default(), lt.fix, lt.cfg); err == nil || !strings.Contains(err.Error(), "another BPF link") {
			t.Errorf("New = %v", err)
		}
		if lt.attached() != id {
			t.Errorf("program %d is attached, want the other tool's %d", lt.attached(), id)
		}
	})
	t.Run("pin of a deleted interface", func(t *testing.T) {
		lt := newLinkTest(t)
		lt.must(lt.balancer().Release()) // the agent goes; its pin stays
		lt.must(netlink.LinkDel(lt.iface()))
		lt.addVeth()
		if lt.attached() != 0 {
			t.Fatal("the new interface has a program")
		}
		lt.balancer()
		if _, prog := lt.pinned(); prog != lt.attached() {
			t.Errorf("the link runs %d, attached %d", prog, lt.attached())
		}
	})
	t.Run("pin of another interface", func(t *testing.T) {
		lt := newLinkTest(t)
		lt.must(lt.balancer().Release())
		_, prog := lt.pinned()
		lt.must(netlink.LinkSetName(lt.iface(), linkTestIface+"x"))
		moved, err := netlink.LinkByName(linkTestIface + "x")
		lt.must(err)
		defer netlink.LinkDel(moved)
		la := netlink.NewLinkAttrs()
		la.Name = linkTestIface
		lt.must(netlink.LinkAdd(&netlink.Dummy{LinkAttrs: la}))
		if _, err := New(slog.Default(), lt.fix, lt.cfg); err == nil || !strings.Contains(err.Error(), "remove the pin") {
			t.Errorf("New = %v", err)
		}
		if moved, err = netlink.LinkByName(linkTestIface + "x"); err != nil || attachedProgID(moved) != prog {
			t.Errorf("the other interface lost its program: %v", err)
		}
	})
}

// TestXDPLinkMonitor: each way the attachment can go wrong is told apart, and put right
// where nobody else's program is in the way.
func TestXDPLinkMonitor(t *testing.T) {
	defer func(d time.Duration) { LinkCheckFrequency = d }(LinkCheckFrequency)
	LinkCheckFrequency = 50 * time.Millisecond
	forceDetach := func(lt *linkTest) {
		lt.Helper()
		l, _, _, err := loadPinnedXDP(linkPinPath(lt.fix.EBPFPinDir, linkTestIface))
		lt.must(err)
		defer l.Close()
		lt.must(l.Detach())
	}
	// back waits until the balancer's program is attached and pinned again.
	back := func(lt *linkTest, lb *L4LB) {
		lt.Helper()
		pin := linkPinPath(lt.fix.EBPFPinDir, linkTestIface)
		lt.eventually("attached and pinned again", func() bool {
			l, ifindex, prog, err := loadPinnedXDP(pin)
			if err != nil {
				return false
			}
			l.Close()
			nl, err := netlink.LinkByName(linkTestIface)
			return err == nil && ifindex == nl.Attrs().Index && prog == attachedProgID(nl) && lb.AttachProblem() == ""
		})
	}
	t.Run("detached by force", func(t *testing.T) {
		lt := newLinkTest(t)
		lb := lt.balancer()
		forceDetach(lt)
		lt.eventually("the cause in the log", func() bool { return lt.log.has("detached by force") })
		back(lt, lb)
		// Every new problem is logged: Detached was never true.
		if lb.Detached() || lt.log.has("is not attached") {
			t.Error("the look that found the program off did not put it back")
		}
	})
	t.Run("interface made again", func(t *testing.T) {
		lt := newLinkTest(t)
		lb := lt.balancer()
		lt.must(netlink.LinkDel(lt.iface()))
		lt.eventually("a problem", func() bool { return strings.Contains(lb.AttachProblem(), "not attached") })
		if !lb.Detached() {
			t.Error("not Detached without an interface")
		}
		if !lt.log.has("the interface was deleted") {
			t.Error("the cause is not in the log")
		}
		lt.addVeth()
		back(lt, lb)
		if lb.Detached() {
			t.Error("Detached after the program is back")
		}
	})
	t.Run("another program took the place", func(t *testing.T) {
		lt := newLinkTest(t)
		lb := lt.balancer()
		other, id := lt.other()
		// The monitor may put its program back between the two calls.
		lt.eventually("the other program attached", func() bool {
			forceDetach(lt)
			return netlink.LinkSetXdpFd(lt.iface(), other.FD()) == nil
		})
		lt.eventually("a problem that names the program", func() bool {
			return strings.Contains(lb.AttachProblem(), fmt.Sprintf("another XDP program is on the interface (program %d", id))
		})
		if !lb.Detached() {
			t.Error("not Detached with another program in the place")
		}
		if lt.attached() != id {
			t.Error("the monitor took the other program off")
		}
		lt.must(netlink.LinkSetXdpFd(lt.iface(), -1))
		back(lt, lb)
	})
	t.Run("another agent took the link over", func(t *testing.T) {
		lt := newLinkTest(t)
		first := lt.balancer()
		second := lt.balancer()
		lt.eventually("a problem at the first", func() bool { return strings.Contains(first.AttachProblem(), "another agent took it over") })
		if first.Detached() {
			t.Error("Detached though the second agent's program runs in the link")
		}
		if p := second.AttachProblem(); p != "" {
			t.Errorf("the second agent has a problem: %s", p)
		}
		_, prog := lt.pinned()
		if _, err := Replace(slog.Default(), lt.fix, lt.cfg, first); err == nil || !strings.Contains(err.Error(), "took the XDP link over") {
			t.Errorf("a reload of the first agent = %v", err)
		}
		lt.must(first.Close())
		if _, now := lt.pinned(); now != prog || lt.attached() != prog {
			t.Errorf("stopping the first agent changed the second's program %d: link %d, attached %d", prog, now, lt.attached())
		}
	})
	t.Run("pin removed", func(t *testing.T) {
		lt := newLinkTest(t)
		lb := lt.balancer()
		before, _ := lt.pinned()
		lt.must(os.Remove(linkPinPath(lt.fix.EBPFPinDir, linkTestIface)))
		back(lt, lb)
		if after, _ := lt.pinned(); after != before {
			t.Errorf("link %d is pinned, was %d", after, before)
		}
	})
}

// TestXDPLinkReplaceMovesThePin: a reload that names another pin dir keeps the link.
func TestXDPLinkReplaceMovesThePin(t *testing.T) {
	lt := newLinkTest(t)
	prev := lt.balancer()
	before, old := lt.pinned()
	oldPin := linkPinPath(lt.fix.EBPFPinDir, linkTestIface)
	dir, err := os.MkdirTemp("/sys/fs/bpf", "kscale-link-test-")
	lt.must(err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	fix := *lt.fix
	fix.EBPFPinDir = dir
	// The crypto object pins its map in the new dir before lb.o can load against it there.
	lt.must(InitCrypto(slog.Default(), mustObject(t, fix.CryptoBin), dir+"/__crypto_ctx_map", dir, lt.cfg.SharedKey))
	next, err := Replace(slog.Default(), &fix, lt.cfg, prev)
	lt.must(err)
	lt.must(prev.Release())
	lt.fix = &fix
	after, prog := lt.pinned()
	if after != before || prog == old || prog != lt.attached() {
		t.Errorf("link %d runs %d (attached %d), was %d with %d", after, prog, lt.attached(), before, old)
	}
	if _, err := os.Lstat(oldPin); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the old pin is still there: %v", err)
	}
	lt.must(next.Close())
	if lt.attached() != 0 {
		t.Error("Close left a program attached")
	}
}

func mustObject(t *testing.T, path string) Object {
	t.Helper()
	o, err := ReadObject(path)
	if err != nil {
		t.Fatal(err)
	}
	return o
}

// TestXDPLinkOutlivesTheAgent: an agent in a process of its own starts the balancer and
// is killed; UDP to the VIP is answered meanwhile, while the next agent starts, and
// after, and the next agent runs its program in the same link.
func TestXDPLinkOutlivesTheAgent(t *testing.T) {
	const port, pinEnv, macEnv = 8443, "KSCALE_LINK_TEST_PIN", "KSCALE_LINK_TEST_MACS"
	vip := netip.AddrPortFrom(dsrVIP, port)
	agent := func(pinDir string, lbMAC, nodeMAC net.HardwareAddr) (*L4LB, error) {
		return New(slog.Default(), &FixedConfig{BinPath: "../c/lb.o", CryptoBin: "../c/init_crypto.o", EBPFPinDir: pinDir},
			&DynamicConfig{VIP: dsrVIP, VIPv6: dsrVIPv6, MTU: 1500, InterfaceName: "fnlb", SharedKey: []byte("0123456789abcdef"),
				Dests:      []DestinationEntry{{IPAddr: dsrLBIP, HardwareAddr: lbMAC}, flowNode(200)},
				PortRoutes: []PortRoute{{Proto: syscall.IPPROTO_UDP, Port: port, Dest: DestinationEntry{IPAddr: dsrNodeIP, HardwareAddr: nodeMAC}}}})
	}
	if pinDir := os.Getenv(pinEnv); pinDir != "" { // the first agent
		macs := strings.Split(os.Getenv(macEnv), ",")
		lbMAC, err := net.ParseMAC(macs[0])
		if err != nil {
			t.Fatal(err)
		}
		nodeMAC, err := net.ParseMAC(macs[1])
		if err != nil {
			t.Fatal(err)
		}
		if _, err := agent(pinDir, lbMAC, nodeMAC); err != nil {
			t.Fatal(err)
		}
		_ = syscall.Kill(os.Getpid(), syscall.SIGKILL)
		select {}
	}

	d := newDSRNet(t, 1500, dsrVIP)
	pinDir, err := os.MkdirTemp("/sys/fs/bpf", "kscale-link-test-")
	d.must(err)
	t.Cleanup(func() { _ = os.RemoveAll(pinDir) })
	var pc, uc net.PacketConn
	d.in(d.node, func() { pc, err = net.ListenPacket("udp", vip.String()) })
	d.must(err)
	defer pc.Close()
	go func() {
		b := make([]byte, 64)
		for {
			n, from, err := pc.ReadFrom(b)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(b[:n], from)
		}
	}()
	d.in(d.client, func() { uc, err = net.ListenPacket("udp", ":0") })
	d.must(err)
	defer uc.Close()
	ping := func() error {
		if _, err := uc.WriteTo([]byte("ping"), net.UDPAddrFromAddrPort(vip)); err != nil {
			return err
		}
		_ = uc.SetReadDeadline(time.Now().Add(time.Second))
		_, _, err := uc.ReadFrom(make([]byte, 64))
		return err
	}

	c := exec.Command(os.Args[0], "-test.run=^TestXDPLinkOutlivesTheAgent$", "-test.v")
	c.Env = append(os.Environ(), pinEnv+"="+pinDir, macEnv+"="+d.lbMAC.String()+","+d.nodeMAC.String())
	out, err := c.CombinedOutput() // on this thread: in the l4lb's netns
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
		t.Fatalf("the first agent was not killed: %v\n%s", err, out)
	}

	first := attachedProgID(d.link("fnlb"))
	l, _, _, err := loadPinnedXDP(linkPinPath(pinDir, "fnlb"))
	d.must(err)
	defer l.Close()
	info, err := l.Info()
	d.must(err)
	if first == 0 || info.Program != first {
		t.Fatalf("after the agent was killed the interface runs %d, the pinned link %d", first, info.Program)
	}
	if on, err := XDPAttached("fnlb", pinDir); err != nil || !on {
		t.Fatalf("XDPAttached = %v, %v", on, err)
	}
	for range 20 { // the first may wait for ARP
		if err = ping(); err == nil {
			break
		}
	}
	if err != nil {
		t.Fatalf("no answer from the VIP without an agent: %v%s", err, d.nodeState())
	}

	// The client goes on asking while the next agent starts.
	stop, result := make(chan struct{}), make(chan error, 1)
	asked := 0
	go func() {
		for {
			select {
			case <-stop:
				result <- nil
				return
			default:
			}
			if err := ping(); err != nil {
				result <- fmt.Errorf("request %d: %w", asked, err)
				return
			}
			asked++
			time.Sleep(time.Millisecond)
		}
	}()
	time.Sleep(200 * time.Millisecond)
	lb, err := agent(pinDir, d.lbMAC, d.nodeMAC)
	d.must(err)
	defer lb.Close()
	time.Sleep(200 * time.Millisecond)
	close(stop)
	if err := <-result; err != nil {
		t.Errorf("the VIP did not answer over the restart: %v", err)
	}
	t.Logf("%d requests answered over the restart", asked)
	after, err := l.Info()
	d.must(err)
	if second := attachedProgID(d.link("fnlb")); second == first || after.Program != second || after.ID != info.ID {
		t.Errorf("link %d runs %d (attached %d), was link %d with %d", after.ID, after.Program, second, info.ID, first)
	}
	counters, err := lb.GetCounters()
	d.must(err)
	if counters.PortRouteForwardTotal == 0 {
		t.Error("the next agent's program forwarded nothing")
	}
}
