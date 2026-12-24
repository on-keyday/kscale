package netdp

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"github.com/on-keyday/kscale/workload"
	"github.com/on-keyday/kscale/workload/localport"
	"github.com/on-keyday/kscale/workload/podnet"
)

// startDial begins to connect from a socket that uid created, on this thread, bound to
// the device dev unless that is "". The caller closes the socket.
func startDial(t *testing.T, uid int, dev string, to netip.AddrPort) (int, error) {
	t.Helper()
	if err := unix.Setfsuid(uid); err != nil {
		t.Fatal(err)
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_NONBLOCK, 0)
	if rerr := unix.Setfsuid(0); err != nil || rerr != nil {
		t.Fatal(err, rerr)
	}
	if dev != "" {
		if err := unix.BindToDevice(fd, dev); err != nil {
			t.Fatal(err)
		}
	}
	err = unix.Connect(fd, &unix.SockaddrInet4{Port: int(to.Port()), Addr: to.Addr().As4()})
	if errors.Is(err, unix.EINPROGRESS) {
		err = nil
	}
	return fd, err
}

// connected waits until the connection of fd is there.
func connected(fd int, wait time.Duration) error {
	fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLOUT}}
	for end := time.Now().Add(wait); ; {
		n, err := unix.Poll(fds, int(max(time.Until(end), 0).Milliseconds()))
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return errors.New("no answer")
		}
		break
	}
	if errno, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_ERROR); err != nil || errno != 0 {
		return errors.Join(err, unix.Errno(errno))
	}
	return nil
}

func dialAs(t *testing.T, uid int, dev string, to netip.AddrPort) error {
	t.Helper()
	fd, err := startDial(t, uid, dev, to)
	defer unix.Close(fd)
	if err != nil {
		return err
	}
	return connected(fd, 1500*time.Millisecond) // a lost SYN is repeated after 1 s
}

// newRealPod replaces e's veth by what the CNI plugin makes for a pod, guard included,
// with a listener on port 8080 in it, which it returns.
func newRealPod(t *testing.T, e *pinEnv) *net.TCPListener {
	t.Helper()
	node, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	defer node.Close()
	pinDir := podnet.GuardPinDir
	podnet.GuardPinDir = e.dir + "-guard"
	t.Cleanup(func() {
		_ = os.RemoveAll(podnet.GuardPinDir)
		podnet.GuardPinDir = pinDir
	})
	old, err := netlink.LinkByName(e.veth) // Setup makes its own
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkDel(old); err != nil {
		t.Fatal(err)
	}
	pod, err := netns.New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pod.Close() })
	ln, err := net.Listen("tcp4", ":8080")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	if err := netns.Set(node); err != nil {
		t.Fatal(err)
	}
	if _, err := podnet.Setup(pinSandbox, fmt.Sprintf("/proc/self/fd/%d", int(pod)), "eth0", podIP, 1500); err != nil {
		t.Fatal(err)
	}
	l, err := netlink.LinkByName(e.veth)
	if err != nil {
		t.Fatal(err)
	}
	e.vethIdx = uint32(l.Attrs().Index)
	return ln.(*net.TCPListener)
}

// noRPFilter lets the node take the pod's packets without a route to it.
func noRPFilter(t *testing.T, e *pinEnv) {
	t.Helper()
	for _, dev := range []string{"all", e.veth} { // the larger one counts
		if err := os.WriteFile("/proc/sys/net/ipv4/conf/"+dev+"/rp_filter", []byte("0"), 0); err != nil {
			t.Fatal(err)
		}
	}
}

// localEndpoint is the pod with a local port, for callers if there are any.
func localEndpoint(callers ...uint32) []workload.Endpoint {
	return []workload.Endpoint{{Name: "web", SandboxID: pinSandbox, PodIP: podIP,
		LocalPorts: []workload.LocalPort{{HostPort: 8090, ContainerPort: 8080, Callers: callers}}}}
}

// Real sockets through the kernel, with the host route of the relay: everybody on the
// node reaches the pod's local port directly until it names callers, then the agent's
// user alone. The guard behind the gate keeps deciding, and its loss is still noticed.
func TestLocalGateRealVeth(t *testing.T) {
	e := newPinEnv(t)
	newRealPod(t, e)
	d := New(nil)
	d.gateUID = 0
	defer d.Close()
	if err := d.LoadObject(objPath); err != nil {
		t.Fatal(err)
	}
	if err := d.SetLocalAddrs([]netip.Addr{nodeIP}); err != nil {
		t.Fatal(err)
	}
	set := func(callers ...uint32) {
		t.Helper()
		var err error
		withAgentCaps(t, func() { err = d.SetEndpoints(localEndpoint(callers...)) })
		if err != nil {
			t.Fatal(err)
		}
	}
	to := netip.AddrPortFrom(podIP, 8080)
	reaches := func(when string, uid int, want bool) {
		t.Helper()
		if err := dialAs(t, uid, "", to); (err == nil) != want {
			t.Errorf("%s: uid %d -> %v: %v, want connected=%v", when, uid, to, err, want)
		}
	}
	set()
	if err := localport.EnsureHostRoute(podIP, pinSandbox); err != nil {
		t.Fatal(err)
	}
	reaches("not gated", 0, true)
	reaches("not gated", 1000, true)
	set(1000)
	set(1000)
	reaches("gated", 0, true)
	reaches("gated", 1000, false) // the declared caller too: it has the relay
	reaches("gated", 1001, false)

	if got, err := d.Unguarded(); err != nil || len(got) != 0 {
		t.Errorf("unguarded %q, %v, want none", got, err)
	}
	if err := podnet.DetachGuard(e.veth); err != nil {
		t.Fatal(err)
	}
	want := []string{e.veth + " ingress", e.veth + " egress"}
	var got []string
	for end := time.Now().Add(5 * time.Second); !slices.Equal(got, want) && time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		var err error
		if got, err = d.Unguarded(); err != nil {
			t.Fatal(err)
		}
	}
	if !slices.Equal(got, want) {
		t.Errorf("unguarded %q, want %q: the gate is not the guard", got, want)
	}

	set()
	for end := time.Now().Add(5 * time.Second); dialAs(t, 1000, "", to) != nil && time.Now().Before(end); {
	}
	reaches("gate removed", 1000, true)
}

// tcxEgress is the programs on ifindex's tcx egress.
func tcxEgress(t *testing.T, ifindex int) []ebpf.ProgramID {
	t.Helper()
	res, err := link.QueryPrograms(link.QueryOptions{Target: ifindex, Attach: ebpf.AttachTCXEgress})
	if err != nil {
		t.Fatal(err)
	}
	var ids []ebpf.ProgramID
	for _, p := range res.Programs {
		ids = append(ids, p.ID)
	}
	return ids
}

// Whenever the datapath lets the pod answer the node, the gate is there: while the agent
// is stopped, when the next one starts, and when the gate cannot be attached. There is no
// host route: where rp_filter is 0, a socket bound to the pod's veth needs none.
func TestLocalAnswersNeedTheGate(t *testing.T) {
	e := newPinEnv(t)
	newRealPod(t, e)
	noRPFilter(t, e)
	reach := func(when string, agent, other bool) {
		t.Helper()
		for uid, want := range map[int]bool{0: agent, 1000: other, 1001: other} {
			if err := dialAs(t, uid, e.veth, netip.AddrPortFrom(podIP, 8080)); (err == nil) != want {
				t.Errorf("%s: uid %d: %v, want connected=%v", when, uid, err, want)
			}
		}
	}
	start := func() *Datapath {
		t.Helper()
		d, err := NewPinned(nil, e.dir)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	set := func(d *Datapath, eps []workload.Endpoint) {
		t.Helper()
		if err := d.SetEndpoints(eps); err != nil {
			t.Fatal(err)
		}
	}
	load := func(d *Datapath) {
		t.Helper()
		if err := errors.Join(d.SetLocalAddrs([]netip.Addr{nodeIP}), d.LoadObject(objPath)); err != nil {
			t.Fatal(err)
		}
	}
	d := start()
	load(d)
	set(d, localEndpoint())
	reach("for everybody", true, true)

	broken := errors.New("no gate today")
	newGateProgram = func(uint32) (*ebpf.Program, error) { return nil, broken }
	defer func() { newGateProgram = podnet.NewLocalGateProgram }()
	if err := d.SetEndpoints(localEndpoint(1000)); !errors.Is(err, broken) || errors.Is(err, ErrNotWithdrawn) {
		t.Fatalf("SetEndpoints = %v, want the gate's error alone", err)
	}
	if err := d.LocalReady(pinSandbox); !errors.Is(err, broken) {
		t.Errorf("LocalReady = %v, want the gate's error", err)
	}
	reach("the gate cannot be attached", false, false)
	newGateProgram = podnet.NewLocalGateProgram

	set(d, localEndpoint(1000))
	if err := d.LocalReady(pinSandbox); err != nil {
		t.Error(err)
	}
	reach("gated", true, false)
	gate := tcxEgress(t, int(e.vethIdx))[0]

	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	reach("agent stopped", true, false)
	d = start()
	reach("next agent, before its first sync", true, false)
	set(d, localEndpoint(1000))
	reach("next agent, synced", true, false)
	if ids := tcxEgress(t, int(e.vethIdx)); len(ids) != 2 || ids[0] == gate {
		t.Errorf("programs %v, the gate was %d: want this agent's in its place, and the guard", ids, gate)
	}

	// An agent that cannot drive the pinned object cannot remove its entries either.
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(e.dir, pinMapPfx+"netdp_config")); err != nil {
		t.Fatal(err)
	}
	d = start()
	defer func() { d.Close() }()
	if d.frozen == nil {
		t.Fatal("the pinned object is not frozen")
	}
	if err := d.SetEndpoints(nil); !errors.Is(err, ErrNotWithdrawn) {
		t.Errorf("frozen: SetEndpoints = %v, want ErrNotWithdrawn", err)
	}
	reach("frozen, no longer declared", true, false)
	load(d)
	set(d, nil)
	reach("no longer declared", false, false)
	if slices.Contains(pins(t, e.dir), pinGatePfx+e.veth) {
		t.Errorf("pins %v, want no gate", pins(t, e.dir))
	}
}

// An agent that does not pin its datapath takes the gate and the entries with it. A SYN
// that another user sends to the pod then does not become a connection once the next agent
// lets the pod answer, although the pod repeats its SYN-ACK; and a connection from when
// everybody could connect carries nothing any more.
func TestLocalGateEarlierConnections(t *testing.T) {
	e := newPinEnv(t)
	ln := newRealPod(t, e)
	noRPFilter(t, e)
	to := netip.AddrPortFrom(podIP, 8080)
	start := func(callers ...uint32) *Datapath {
		t.Helper()
		d := New(nil)
		if err := errors.Join(d.SetLocalAddrs([]netip.Addr{nodeIP}), d.LoadObject(objPath), d.SetEndpoints(localEndpoint(callers...))); err != nil {
			t.Fatal(err)
		}
		return d
	}
	pending := func() int {
		t.Helper()
		fd, err := startDial(t, 1000, e.veth, to)
		if err != nil {
			t.Fatal(err)
		}
		if err := connected(fd, 200*time.Millisecond); err == nil {
			t.Fatal("connected while no agent runs")
		}
		return fd
	}
	start(1000).Close()
	fd := pending()
	d := start(1000)
	// Asked at the pod's end: the caller's has the SYN-ACK and takes it for a connection.
	if err := connected(fd, 4*time.Second); err != nil {
		t.Errorf("the pod did not repeat its SYN-ACK: %v", err)
	}
	_ = ln.SetDeadline(time.Now().Add(time.Second))
	if conn, err := ln.Accept(); err == nil {
		conn.Close()
		t.Error("a SYN from before the gate became a connection")
	}
	// Reset, so that nothing of it reaches the pod after the gate is gone.
	if err := unix.SetsockoptLinger(fd, unix.SOL_SOCKET, unix.SO_LINGER, &unix.Linger{Onoff: 1}); err != nil {
		t.Fatal(err)
	}
	unix.Close(fd)
	d.Close()

	// The control: without callers it does.
	fd = pending()
	defer unix.Close(fd)
	d = start()
	defer d.Close()
	if err := connected(fd, 4*time.Second); err != nil {
		t.Fatalf("for everybody: %v", err)
	}
	_ = ln.SetDeadline(time.Now().Add(2 * time.Second))
	conn, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	got := func() string {
		t.Helper()
		if _, err := unix.Write(fd, []byte("x")); err != nil {
			t.Fatal(err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(time.Second))
		b := make([]byte, 8)
		n, _ := conn.Read(b)
		return string(b[:n])
	}
	if s := got(); s != "x" {
		t.Fatalf("for everybody: the pod read %q", s)
	}
	if err := d.SetEndpoints(localEndpoint(1000)); err != nil {
		t.Fatal(err)
	}
	if s := got(); s != "" {
		t.Errorf("gated: the pod read %q from a connection of another user", s)
	}
}

// The gate of an agent that is not root passes what the kernel sends for the agent's
// connection when the socket is gone: the pod's end closes without repeating its FIN.
func TestLocalGateLetsConnectionsEnd(t *testing.T) {
	e := newPinEnv(t)
	ln := newRealPod(t, e)
	noRPFilter(t, e)
	d := New(nil)
	d.gateUID = 1000
	defer d.Close()
	if err := errors.Join(d.SetLocalAddrs([]netip.Addr{nodeIP}), d.LoadObject(objPath), d.SetEndpoints(localEndpoint(1001))); err != nil {
		t.Fatal(err)
	}
	to := netip.AddrPortFrom(podIP, 8080)
	if err := dialAs(t, 0, e.veth, to); err == nil {
		t.Error("root connected, but it is not the agent's user")
	}
	fd, err := startDial(t, 1000, e.veth, to)
	if err == nil {
		err = connected(fd, time.Second)
	}
	if err != nil {
		t.Fatal(err)
	}
	conn, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Shutdown(fd, unix.SHUT_WR); err != nil {
		t.Fatal(err)
	}
	if n, err := conn.Read(make([]byte, 1)); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("read %d, %v, want EOF", n, err)
	}
	time.Sleep(50 * time.Millisecond) // the FIN's ACK, so that close leaves only a TIME_WAIT entry
	unix.Close(fd)
	if err := conn.(*net.TCPConn).SetLinger(3); err != nil {
		t.Fatal(err)
	}
	began := time.Now()
	conn.Close() // returns when the last ACK is there
	if took := time.Since(began); took > time.Second {
		t.Errorf("the pod's close took %v", took)
	}
}

// runsAs is the Option of an agent that runs as uid.
func runsAs(uid uint32) Option { return func(d *Datapath) { d.gateUID = uid } }

// An agent that runs as another user than the one before it closes the gate to that user
// when it takes the datapath over, not at its first sync.
func TestLocalGateOfAnotherUsersAgent(t *testing.T) {
	e := newPinEnv(t)
	newRealPod(t, e)
	noRPFilter(t, e)
	reach := func(when string, want ...int) {
		t.Helper()
		for _, uid := range []int{0, 1000, 1001} {
			if err := dialAs(t, uid, e.veth, netip.AddrPortFrom(podIP, 8080)); (err == nil) != slices.Contains(want, uid) {
				t.Errorf("%s: uid %d: %v, want only %v connected", when, uid, err, want)
			}
		}
	}
	d, err := NewPinned(nil, e.dir, runsAs(1000))
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(d.SetLocalAddrs([]netip.Addr{nodeIP}), d.LoadObject(objPath), d.SetEndpoints(localEndpoint(1001))); err != nil {
		t.Fatal(err)
	}
	reach("the first agent", 1000)
	d.Close()
	d, err = NewPinned(nil, e.dir, runsAs(0))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { d.Close() }()
	reach("the next one, before its first sync", 0)
	if err := d.SetEndpoints(localEndpoint(1001)); err != nil {
		t.Fatal(err)
	}
	reach("synced", 0)

	// Its program cannot be made: the gate that is there stays.
	d.Close()
	newGateProgram = func(uint32) (*ebpf.Program, error) { return nil, errors.New("no gate today") }
	defer func() { newGateProgram = podnet.NewLocalGateProgram }()
	if d, err = NewPinned(nil, e.dir, runsAs(1000)); err != nil {
		t.Fatal(err)
	}
	reach("no program for the third", 0)
}

// The gate is made while the datapath does not let the pod answer yet, and is there again
// when an object is loaded after an unload.
func TestLocalGateComesFirst(t *testing.T) {
	e := newPinEnv(t)
	newRealPod(t, e)
	noRPFilter(t, e)
	d := New(nil, runsAs(0))
	defer d.Close()
	if err := errors.Join(d.SetLocalAddrs([]netip.Addr{nodeIP}), d.LoadObject(objPath)); err != nil {
		t.Fatal(err)
	}
	before := -1
	newGateProgram = func(uid uint32) (*ebpf.Program, error) {
		before = countEntries(t, d, "netdp_local_out")
		return podnet.NewLocalGateProgram(uid)
	}
	defer func() { newGateProgram = podnet.NewLocalGateProgram }()
	if err := d.SetEndpoints(localEndpoint(1000)); err != nil {
		t.Fatal(err)
	}
	if after := countEntries(t, d, "netdp_local_out"); before != 0 || after != 1 {
		t.Errorf("%d entries when the gate was made, %d after the sync, want 0 and 1", before, after)
	}
	reach := func(when string, agent bool) {
		t.Helper()
		for uid, want := range map[int]bool{0: agent, 1000: false} {
			if err := dialAs(t, uid, e.veth, netip.AddrPortFrom(podIP, 8080)); (err == nil) != want {
				t.Errorf("%s: uid %d: %v, want connected=%v", when, uid, err, want)
			}
		}
	}
	reach("loaded", true)
	if err := d.Unload(); err != nil {
		t.Fatal(err)
	}
	reach("unloaded", false)
	if err := d.LoadObject(objPath); err != nil {
		t.Fatal(err)
	}
	reach("loaded again", true)
}
