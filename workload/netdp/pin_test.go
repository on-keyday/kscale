package netdp

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"github.com/on-keyday/kscale/internal/ebpfobj"
	"github.com/on-keyday/kscale/workload"
	"github.com/on-keyday/kscale/workload/podnet"
)

// The pinned datapath (pin.go): what one agent process loaded keeps running
// after the process is gone, and the next one takes it over. Needs CAP_BPF,
// CAP_NET_ADMIN, CAP_SYS_ADMIN (a netns of its own) and a bpffs at
// podnet.BPFFSRoot: it skips without them.

const pinSandbox = "d0d0d0d0d0d0d0d0"

// pinEnv is a node netns with a NIC (nic0, the node's address nodeIP) and one
// pod's host veth, and an empty pin dir.
type pinEnv struct {
	nsPath  string // the netns, for a child process to enter
	dir     string
	veth    string
	vethIdx uint32
	nicIdx  uint32
}

func newPinEnv(t *testing.T) *pinEnv {
	t.Helper()
	if _, err := os.Stat(objPath); err != nil {
		cannotRun(t, "%s not built", objPath)
	}
	var st unix.Statfs_t
	if err := unix.Statfs(podnet.BPFFSRoot, &st); err != nil || st.Type != unix.BPF_FS_MAGIC {
		cannotRun(t, "no bpffs at %s", podnet.BPFFSRoot)
	}
	runtime.LockOSThread()
	orig, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	node, err := netns.New()
	if err != nil {
		runtime.UnlockOSThread()
		orig.Close()
		cannotRun(t, "needs CAP_SYS_ADMIN for a netns: %v", err)
	}
	dir := filepath.Join(podnet.BPFFSRoot, "kscale-netdp-test", t.Name())
	_ = os.RemoveAll(dir)
	t.Cleanup(func() {
		_ = os.RemoveAll(dir)
		_ = os.Remove(filepath.Dir(dir))
		_ = netns.Set(orig)
		node.Close()
		orig.Close()
		runtime.UnlockOSThread()
	})
	veth, err := podnet.HostVethName(pinSandbox)
	if err != nil {
		t.Fatal(err)
	}
	nic := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "nic0", HardwareAddr: nicMAC}}
	pair := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: veth, HardwareAddr: hostMAC}, PeerName: "pod0"}
	for _, l := range []netlink.Link{nic, pair} {
		if err := netlink.LinkAdd(l); err != nil {
			t.Fatalf("add %s: %v", l.Attrs().Name, err)
		}
		if err := netlink.LinkSetUp(l); err != nil {
			t.Fatal(err)
		}
	}
	if err := netlink.AddrAdd(nic, &netlink.Addr{IPNet: &net.IPNet{IP: nodeIP.AsSlice(), Mask: net.CIDRMask(24, 32)}}); err != nil {
		t.Fatal(err)
	}
	e := &pinEnv{nsPath: fmt.Sprintf("/proc/%d/task/%d/ns/net", os.Getpid(), unix.Gettid()), dir: dir, veth: veth}
	for _, x := range []struct {
		name string
		idx  *uint32
	}{{"nic0", &e.nicIdx}, {veth, &e.vethIdx}} {
		l, err := netlink.LinkByName(x.name)
		if err != nil {
			t.Fatal(err)
		}
		*x.idx = uint32(l.Attrs().Index)
	}
	return e
}

// pinEndpoint is the pod: VIP port tcp 8080, egress to 203.0.113.0/24:443.
func pinEndpoint(t *testing.T) workload.Endpoint {
	return workload.Endpoint{Name: "web", SandboxID: pinSandbox, PodIP: podIP, PodIP6: podIP6,
		Ports:  []workload.Port{{Proto: "tcp", Port: 8080}},
		Egress: egressRules(t, "tcp:203.0.113.0/24:443")}
}

// loadPinned is what an agent does at boot: the state from the control plane,
// then the object.
func loadPinned(t *testing.T, e *pinEnv, spec *ebpf.CollectionSpec, opts ...Option) *Datapath {
	t.Helper()
	d, err := NewPinned(nil, e.dir, opts...)
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(d.SetVIP(vip), d.SetVIP(vip6)); err != nil {
		t.Fatal(err)
	}
	if err := d.SetLBSources([]netip.Addr{lbIP}); err != nil {
		t.Fatal(err)
	}
	if err := d.BindInterface("nic0"); err != nil {
		t.Fatal(err)
	}
	if err := d.SetEndpoints([]workload.Endpoint{pinEndpoint(t)}); err != nil {
		t.Fatal(err)
	}
	if spec == nil {
		err = d.LoadObject(objPath)
	} else {
		err = d.loadSpec(spec, objPath, "")
	}
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			cannotRun(t, "needs CAP_BPF: %v", err)
		}
		t.Fatal(err)
	}
	return d
}

// openSession runs the pod's SYN to 203.0.113.7:443 through d's egress on the
// pod's veth and returns the SNAT port.
func openSession(t *testing.T, d *Datapath, e *pinEnv) uint16 {
	t.Helper()
	in := podSend(podIP, remoteWeb, 6, 40001, 443, 0x02, false)
	out := make([]byte, len(in)+64)
	ret, err := d.coll.Programs["netdp_egress"].Run(&ebpf.RunOptions{Data: in, DataOut: out,
		Context: skbCtx{IngressIfindex: e.vethIdx, Ifindex: e.vethIdx}})
	if err != nil {
		t.Fatal(err)
	}
	if ret != tcActRedirect {
		t.Fatalf("pod SYN: verdict %d, want TC_ACT_REDIRECT (SNAT)", ret)
	}
	return binary.BigEndian.Uint16(out[34:36])
}

// replyReturns reports whether the remote's SYN-ACK to snatPort goes back to
// the pod through prog (an ingress program).
func replyReturns(t *testing.T, prog *ebpf.Program, snatPort uint16) bool {
	t.Helper()
	ret, _ := run(t, prog, remoteSend(remoteWeb, 6, 443, snatPort, 0x12))
	return ret == tcActRedirect
}

// tcxProgs is how many programs run on ifindex's tcx ingress.
func tcxProgs(t *testing.T, ifindex uint32) int {
	t.Helper()
	res, err := link.QueryPrograms(link.QueryOptions{Target: int(ifindex), Attach: ebpf.AttachTCXIngress})
	if err != nil {
		t.Fatalf("query tcx ingress of %d: %v", ifindex, err)
	}
	return len(res.Programs)
}

// attachedProg is the one program on ifindex's tcx ingress.
func attachedProg(t *testing.T, ifindex uint32) ebpf.ProgramID {
	t.Helper()
	res, err := link.QueryPrograms(link.QueryOptions{Target: int(ifindex), Attach: ebpf.AttachTCXIngress})
	if err != nil || len(res.Programs) != 1 {
		t.Fatalf("tcx ingress of %d: %v, %d programs, want 1", ifindex, err, len(res.Programs))
	}
	return res.Programs[0].ID
}

func progID(t *testing.T, p *ebpf.Program) ebpf.ProgramID {
	t.Helper()
	info, err := p.Info()
	if err != nil {
		t.Fatal(err)
	}
	id, _ := info.ID()
	return id
}

func pins(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}

// pinChildEnv makes TestPinChild the first agent: it loads the datapath
// pinned in the netns and dir it names, opens a session, prints its SNAT port
// and exits without closing anything.
const pinChildEnv = "KSCALE_NETDP_PIN_CHILD"

// pinChildMaxAgeEnv, when set, is the EgressMaxAge of that agent's pod; it then confirms
// the declarations once.
const pinChildMaxAgeEnv = "KSCALE_NETDP_PIN_CHILD_MAX_AGE"

func TestPinChild(t *testing.T) {
	arg := os.Getenv(pinChildEnv)
	if arg == "" {
		t.Skip("run by TestPinnedDatapathOutlivesTheAgent")
	}
	nsPath, dir, _ := strings.Cut(arg, ",")
	runtime.LockOSThread()
	ns, err := netns.GetFromPath(nsPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := netns.Set(ns); err != nil {
		t.Fatal(err)
	}
	e := &pinEnv{dir: dir}
	veth, _ := podnet.HostVethName(pinSandbox)
	l, err := netlink.LinkByName(veth)
	if err != nil {
		t.Fatal(err)
	}
	e.vethIdx = uint32(l.Attrs().Index)
	d := loadPinned(t, e, nil)
	if age, err := time.ParseDuration(os.Getenv(pinChildMaxAgeEnv)); err == nil {
		ep := pinEndpoint(t)
		ep.EgressMaxAge = age
		if err := d.SetEndpoints([]workload.Endpoint{ep}); err != nil {
			t.Fatal(err)
		}
		confirmNow(t, d)
	}
	fmt.Printf("snat_port=%d\n", openSession(t, d, e))
	os.Exit(0) // as a killed agent: nothing closed, nothing unpinned
}

// runPinChild runs the first agent in a process of its own and returns the
// SNAT port of the session it opened.
func runPinChild(t *testing.T, e *pinEnv, env ...string) uint16 {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestPinChild$", "-test.v")
	cmd.Env = append(append(os.Environ(), pinChildEnv+"="+e.nsPath+","+e.dir), env...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("first agent: %v\n%s", err, out)
	}
	var port uint16
	for _, line := range strings.Split(string(out), "\n") {
		if _, err := fmt.Sscanf(line, "snat_port=%d", &port); err == nil {
			return port
		}
	}
	t.Fatalf("first agent printed no SNAT port (skipped?):\n%s", out)
	return 0
}

// An agent process exits without closing anything; its links stay attached,
// and the next agent takes over the object: its state, its maps (the SNAT
// session the first one opened) and its links. Loading a new object carries
// the session over; Unload removes every pin and leaves the pod fenced.
func TestPinnedDatapathOutlivesTheAgent(t *testing.T) {
	e := newPinEnv(t)
	snatPort := runPinChild(t, e)

	if n := tcxProgs(t, e.vethIdx); n != 1 {
		t.Fatalf("after the first agent exited: %d programs on the pod veth, want its egress program", n)
	}
	if n := tcxProgs(t, e.nicIdx); n != 1 {
		t.Fatalf("after the first agent exited: %d programs on the NIC, want its ingress program", n)
	}

	d, err := NewPinned(nil, e.dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	if !d.Adopted() {
		t.Fatal("not adopted")
	}
	if d.adoptedRemote == nil {
		t.Fatal("taking the pins over did not start the hold of the entries between nodes")
	}
	if ok, obj := d.Loaded(); !ok || obj != "pinned:"+e.dir {
		t.Fatalf("Loaded = %v %q, want the pinned object", ok, obj)
	}
	if d.cfg.VIP != vip.As4() || d.snat.SNATIP != nodeIP.As4() || d.cfg.NICIfindex != e.nicIdx {
		t.Fatalf("state read back: cfg %+v snat %+v", d.cfg, d.snat)
	}
	if d.vip6 != vip6.As16() || len(d.podIP6) != 1 || d.podIP6[podIP.As4()] != podIP6.As16() {
		t.Fatalf("IPv6 state read back: VIP %v, pods %v", d.vip6, d.podIP6)
	}
	if b := d.snatBlocks[podIP.As4()]; len(d.snatBlocks) != 1 || b != (snatPorts{61000, 1024, 62024, 3512}) {
		t.Fatalf("SNAT ports read back: %+v", d.snatBlocks)
	}
	if got := d.BoundInterface(); got != "nic0" {
		t.Fatalf("BoundInterface = %q, want nic0", got)
	}
	if ports, _ := d.Ports(); len(ports) != 1 || ports[0] != "tcp:8080->"+podIP.String() {
		t.Fatalf("ports read back: %v", ports)
	}
	if err := d.PodReady(pinSandbox, podIP); err != nil {
		t.Fatalf("PodReady on the taken-over datapath: %v", err)
	}
	if n := countEntries(t, d, "netdp_snat"); n != 1 {
		t.Fatalf("netdp_snat taken over with %d sessions, want the first agent's 1", n)
	}
	if !replyReturns(t, d.coll.Programs["netdp_ingress"], snatPort) {
		t.Fatal("reply through the taken-over program not returned to the pod")
	}
	// The setters drive the taken-over object; remote endpoints before any
	// SetEndpoints leave the read-back peer state alone.
	if err := d.SetRemoteEndpoints(nil); err != nil {
		t.Fatal(err)
	}
	if err := d.SetEndpoints([]workload.Endpoint{pinEndpoint(t)}); err != nil {
		t.Fatal(err)
	}
	if !replyReturns(t, d.coll.Programs["netdp_ingress"], snatPort) {
		t.Fatal("reply not returned after SetEndpoints on the taken-over datapath")
	}

	// A new object: swapped in under the same links, the session carried.
	if err := d.LoadObject(objPath); err != nil {
		t.Fatal(err)
	}
	if d.Adopted() {
		t.Fatal("still adopted after LoadObject")
	}
	if !replyReturns(t, d.coll.Programs["netdp_ingress"], snatPort) {
		t.Fatal("reply after the new object loaded not returned to the pod")
	}
	if n := tcxProgs(t, e.vethIdx); n != 1 {
		t.Fatalf("%d programs on the pod veth after the swap, want 1", n)
	}
	m, err := ebpf.LoadPinnedMap(filepath.Join(e.dir, "map_netdp_snat"), nil)
	if err != nil {
		t.Fatal(err)
	}
	var k snatKey
	var v snatVal
	if it := m.Iterate(); !it.Next(&k, &v) {
		t.Fatal("pinned netdp_snat of the new object has no session")
	}
	m.Close()

	if err := d.Unload(); err != nil {
		t.Fatal(err)
	}
	if left := pins(t, e.dir); len(left) != 0 {
		t.Fatalf("pins left after Unload: %v", left)
	}
	if !d.Fenced() || tcxProgs(t, e.vethIdx) != 1 || tcxProgs(t, e.nicIdx) != 0 {
		t.Fatalf("after Unload: fenced %v, %d programs on the veth (want the fence), %d on the NIC (want none)",
			d.Fenced(), tcxProgs(t, e.vethIdx), tcxProgs(t, e.nicIdx))
	}
	// Loaded again after the Unload: the links (the fenced veth's, the NIC's
	// new one) run the new programs and are pinned again.
	if err := d.LoadObject(objPath); err != nil {
		t.Fatal(err)
	}
	for _, x := range []struct {
		pin     string
		ifindex uint32
		prog    string
	}{{pinVethPfx + e.veth, e.vethIdx, "netdp_egress"}, {pinNIC, e.nicIdx, "netdp_ingress"}} {
		if _, err := os.Stat(filepath.Join(e.dir, x.pin)); err != nil {
			t.Fatalf("after Unload and LoadObject: %s not pinned: %v", x.pin, err)
		}
		if got, want := attachedProg(t, x.ifindex), progID(t, d.coll.Programs[x.prog]); got != want {
			t.Fatalf("%s runs program %d, want the loaded %s (%d)", x.pin, got, x.prog, want)
		}
	}
	if err := d.Unload(); err != nil {
		t.Fatal(err)
	}
	d.Close()
	if n := tcxProgs(t, e.vethIdx); n != 0 {
		t.Fatalf("%d programs on the pod veth after the unloaded agent closed, want none (the fence is not pinned)", n)
	}
	d2, err := NewPinned(nil, e.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer d2.Close()
	if d2.Adopted() {
		t.Fatal("a datapath after Unload took something over")
	}
}

// A pinned datapath whose state this agent cannot read back (here a map's pin
// is gone) is not driven: its links keep running what they ran until an
// object loads, which is swapped in under them carrying the flow tables.
func TestPinnedDatapathTakenOverFrozen(t *testing.T) {
	e := newPinEnv(t)
	d1 := loadPinned(t, e, nil)
	snatPort := openSession(t, d1, e)
	d1.Close()
	if err := os.Remove(filepath.Join(e.dir, "map_netdp_ports_in")); err != nil {
		t.Fatal(err)
	}

	d, err := NewPinned(nil, e.dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	if ok, _ := d.Loaded(); ok || !d.Adopted() {
		t.Fatalf("Loaded %v Adopted %v: want adopted, not loaded", ok, d.Adopted())
	}
	if d.PodReady(pinSandbox, podIP) == nil {
		t.Fatal("PodReady on a datapath this agent does not drive")
	}
	if len(d.in) != 0 {
		t.Fatalf("state read back from a datapath that could not be read: %v", d.in)
	}
	if n := tcxProgs(t, e.vethIdx); n != 1 {
		t.Fatalf("%d programs on the pod veth, want the first agent's, still running", n)
	}
	// What the agent learns before the object goes into its desired state.
	if err := d.SetEndpoints([]workload.Endpoint{pinEndpoint(t)}); !errors.Is(err, ErrNotWithdrawn) {
		t.Fatalf("SetEndpoints = %v, want ErrNotWithdrawn: the first agent's entries stay", err)
	}
	if n := tcxProgs(t, e.vethIdx); n != 1 {
		t.Fatalf("%d programs on the pod veth after SetEndpoints, want the first agent's alone", n)
	}
	for _, f := range []func() error{
		func() error { return d.SetVIP(vip) },
		func() error { return d.SetLBSources([]netip.Addr{lbIP}) },
		func() error { return d.BindInterface("nic0") },
		func() error { return d.LoadObject(objPath) },
	} {
		if err := f(); err != nil {
			t.Fatal(err)
		}
	}
	if d.Adopted() || tcxProgs(t, e.vethIdx) != 1 || tcxProgs(t, e.nicIdx) != 1 {
		t.Fatalf("after LoadObject: adopted %v, %d programs on the veth, %d on the NIC (want 1 and 1)", d.Adopted(), tcxProgs(t, e.vethIdx), tcxProgs(t, e.nicIdx))
	}
	if !replyReturns(t, d.coll.Programs["netdp_ingress"], snatPort) {
		t.Fatal("session not carried from the frozen datapath")
	}
	if _, err := os.Stat(filepath.Join(e.dir, "map_netdp_ports_in")); err != nil {
		t.Fatalf("the new object's maps are not pinned: %v", err)
	}
}

// An agent rolled back on a node whose pinned datapath it cannot read, and which refuses
// the selected object too: the embedded object takes the links over, with the sessions,
// and what it cannot know of the replaced one is named.
func TestEmbeddedReplacesAFrozenDatapath(t *testing.T) {
	e := newPinEnv(t)
	d1 := loadPinned(t, e, nil)
	snatPort := openSession(t, d1, e)
	d1.Close()
	if err := os.Remove(filepath.Join(e.dir, "map_netdp_ports_in")); err != nil {
		t.Fatal(err)
	}
	future, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.Array, KeySize: 4, ValueSize: 4, MaxEntries: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer future.Close()
	futurePin := filepath.Join(e.dir, "map_netdp_future")
	if err := future.Pin(futurePin); err != nil {
		t.Fatal(err)
	}
	own, err := os.ReadFile(objPath)
	if err != nil {
		t.Fatal(err)
	}
	before := embedded
	embedded = fstest.MapFS{"objects/netdp.o": {Data: own}}
	t.Cleanup(func() { embedded = before })

	d, err := NewPinned(nil, e.dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	running := attachedProg(t, e.vethIdx)
	bad := filepath.Join(t.TempDir(), "newer.o")
	if err := os.WriteFile(bad, []byte("not an object"), 0o644); err != nil {
		t.Fatal(err)
	}
	var refusal *ebpfobj.Error
	if err := d.LoadObject(bad); !errors.As(err, &refusal) {
		t.Fatalf("LoadObject = %v, want a refusal", err)
	}
	if !d.Undriven() || attachedProg(t, e.vethIdx) != running {
		t.Fatal("the refused object changed what runs")
	}
	if got := d.UnknownMaps(); !slices.Equal(got, []string{"netdp_future"}) {
		t.Fatalf("UnknownMaps = %v, want netdp_future alone", got)
	}
	if d.EndpointsKnown() {
		t.Fatal("EndpointsKnown before SetEndpoints")
	}
	if err := errors.Join(d.SetVIP(vip), d.SetLBSources([]netip.Addr{lbIP}), d.BindInterface("nic0")); err != nil {
		t.Fatal(err)
	}
	if err := d.SetEndpoints([]workload.Endpoint{pinEndpoint(t)}); !errors.Is(err, ErrNotWithdrawn) {
		t.Fatalf("SetEndpoints = %v, want ErrNotWithdrawn", err)
	}
	if !d.EndpointsKnown() {
		t.Fatal("EndpointsKnown is false after SetEndpoints")
	}
	if err := d.LoadEmbedded(); err != nil {
		t.Fatal(err)
	}
	if name, _ := d.LoadedObject(); name != EmbeddedName+":netdp.o" || d.Undriven() || d.Adopted() || d.UnknownMaps() != nil {
		t.Fatalf("loaded %q, undriven %v, adopted %v", name, d.Undriven(), d.Adopted())
	}
	if attachedProg(t, e.vethIdx) != progID(t, d.coll.Programs["netdp_egress"]) || attachedProg(t, e.nicIdx) != progID(t, d.coll.Programs["netdp_ingress"]) {
		t.Fatal("the links do not run the embedded object")
	}
	if err := d.PodReady(pinSandbox, podIP); err != nil {
		t.Fatal(err)
	}
	if !replyReturns(t, d.coll.Programs["netdp_ingress"], snatPort) {
		t.Fatal("the session was not carried over")
	}
	if _, err := os.Stat(futurePin); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the replaced object's map is still pinned: %v", err)
	}
}

// Pins of two objects (an agent cut off while it re-pinned: here the egress
// allows of another collection) are not driven: the agent would write allows
// the running programs never read. The set is taken over frozen.
func TestPinnedMixedSetTakenOverFrozen(t *testing.T) {
	e := newPinEnv(t)
	d1 := loadPinned(t, e, nil)
	d1.Close()
	spec, err := ebpf.LoadCollectionSpec(objPath)
	if err != nil {
		t.Fatal(err)
	}
	other, err := ebpf.NewCollection(spec)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	pin := filepath.Join(e.dir, "map_netdp_egress_allow")
	if err := os.Remove(pin); err != nil {
		t.Fatal(err)
	}
	if err := other.Maps["netdp_egress_allow"].Pin(pin); err != nil {
		t.Fatal(err)
	}
	d, err := NewPinned(nil, e.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if ok, _ := d.Loaded(); ok || !d.Adopted() {
		t.Fatalf("Loaded %v Adopted %v: want a frozen take-over", ok, d.Adopted())
	}
	if n := tcxProgs(t, e.vethIdx); n != 1 {
		t.Fatalf("%d programs on the pod veth, want the first agent's, still running", n)
	}
}

// A flow table the new object declares another way is not carried: it starts
// empty and its pin names the new table. The tables declared alike are carried.
func TestPinnedFlowTableOfAnotherShapeStartsEmpty(t *testing.T) {
	e := newPinEnv(t)
	spec, err := ebpf.LoadCollectionSpec(objPath)
	if err != nil {
		t.Fatal(err)
	}
	spec.Maps["netdp_snat"].MaxEntries = 4096
	d1 := loadPinned(t, e, spec)
	openSession(t, d1, e)
	d1.Close()

	d, err := NewPinned(nil, e.dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	if ok, _ := d.Loaded(); !ok {
		t.Fatal("not taken over (a table's size is not part of what is read back)")
	}
	if err := d.LoadObject(objPath); err != nil {
		t.Fatal(err)
	}
	if n := countEntries(t, d, "netdp_snat"); n != 0 {
		t.Fatalf("netdp_snat of another size carried: %d sessions", n)
	}
	if n := countEntries(t, d, "netdp_snat_rev"); n != 1 {
		t.Fatalf("netdp_snat_rev (declared alike) has %d entries, want the carried 1", n)
	}
	m, err := ebpf.LoadPinnedMap(filepath.Join(e.dir, "map_netdp_snat"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	if m.MaxEntries() != 65536 {
		t.Fatalf("pinned netdp_snat holds %d entries, want the new object's 65536", m.MaxEntries())
	}
}

// A pin for a veth that is gone, or made again under the same name, is not
// taken over: its pin is removed.
func TestPinnedLinkOfGoneVethDropped(t *testing.T) {
	e := newPinEnv(t)
	d1 := loadPinned(t, e, nil)
	d1.Close()
	l, err := netlink.LinkByName(e.veth)
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkDel(l); err != nil {
		t.Fatal(err)
	}
	d, err := NewPinned(nil, e.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if len(d.vethLinks) != 0 {
		t.Fatalf("took over the link of a gone veth: %v", d.vethLinks)
	}
	if _, err := os.Stat(filepath.Join(e.dir, pinVethPfx+e.veth)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("pin of the gone veth: %v, want removed", err)
	}
}

// checkVeth reports errVethGone for what shows a veth is gone, or is not the device
// the pin names: a name that is no pod veth, a pin on no device or on another one, a
// link the kernel does not know. What only says netlink could not answer stays plain,
// so that taking over a local port gate can keep it (localgate.go). Needs no
// capability: the kernel is stood in for.
func TestCheckVethSaysGoneOnlyWhenTheVethIsGone(t *testing.T) {
	name, err := podnet.HostVethName(pinSandbox)
	if err != nil {
		t.Fatal(err)
	}
	there := func(idx int) func(string) (netlink.Link, error) {
		return func(n string) (netlink.Link, error) {
			return &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: n, Index: idx}}, nil
		}
	}
	lookup := linkByName
	t.Cleanup(func() { linkByName = lookup })
	// What the kernel says for a name no link has, from a socket any user may open.
	_, notFound := netlink.LinkByName("kscale-nolink")
	var nf netlink.LinkNotFoundError
	if !errors.As(notFound, &nf) {
		t.Skipf("asking the kernel for a link name: %v, want a link-not-found error", notFound)
	}
	goneLink := func(string) (netlink.Link, error) { return nil, notFound }
	brokenNetlink := func(err error) func(string) (netlink.Link, error) {
		return func(string) (netlink.Link, error) { return nil, err }
	}
	for _, tc := range []struct {
		what string
		name string
		idx  uint32
		look func(string) (netlink.Link, error)
		gone bool
	}{
		{"no pod veth of that name", "eth0", 7, there(7), true},
		{"the pin is attached to no device", name, 0, there(7), true},
		{"the pin is attached to another device", name, 6, there(7), true},
		{"the kernel has no such link", name, 7, goneLink, true},
		{"netlink could not answer", name, 7, brokenNetlink(unix.EINTR), false},
		{"a link dump cut short", name, 7, brokenNetlink(netlink.ErrDumpInterrupted), false},
	} {
		linkByName = tc.look
		err := checkVeth(tc.name, tc.idx)
		if err == nil {
			t.Errorf("%s: checkVeth = nil, want an error", tc.what)
			continue
		}
		if got := errors.Is(err, errVethGone); got != tc.gone {
			t.Errorf("%s: checkVeth = %v, gone=%v, want gone=%v", tc.what, err, got, tc.gone)
		}
	}
	linkByName = there(7)
	if err := checkVeth(name, 7); err != nil {
		t.Errorf("the veth is there: checkVeth = %v, want nil", err)
	}
}

// The pin dir must be this user's and writable by no one else.
func TestPinDirRefusedWhenOthersCanWrite(t *testing.T) {
	var st unix.Statfs_t
	if err := unix.Statfs(podnet.BPFFSRoot, &st); err != nil || st.Type != unix.BPF_FS_MAGIC {
		cannotRun(t, "no bpffs at %s", podnet.BPFFSRoot)
	}
	dir := filepath.Join(podnet.BPFFSRoot, "kscale-netdp-test", t.Name())
	if err := os.MkdirAll(dir, 0o700); err != nil {
		cannotRun(t, "cannot make %s: %v", dir, err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir); _ = os.Remove(filepath.Dir(dir)) })
	if err := os.Chmod(dir, 0o770); err != nil {
		t.Fatal(err)
	}
	if _, err := NewPinned(nil, dir); err == nil || !strings.Contains(err.Error(), "writable by group or others") {
		t.Fatalf("NewPinned on a group-writable dir: %v", err)
	}
	if _, err := NewPinned(nil, t.TempDir()); err == nil || !strings.Contains(err.Error(), "not on a bpffs") {
		t.Fatalf("NewPinned on a plain dir: %v", err)
	}
}

// Links this process attached and pinned, fenced by Unload, are pinned again
// by the next LoadObject (and run its programs).
func TestPinnedReloadAfterUnloadRepins(t *testing.T) {
	e := newPinEnv(t)
	d := loadPinned(t, e, nil)
	defer d.Close()
	if err := d.Unload(); err != nil {
		t.Fatal(err)
	}
	if left := pins(t, e.dir); len(left) != 0 {
		t.Fatalf("pins left after Unload: %v", left)
	}
	if err := d.LoadObject(objPath); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(e.dir, pinVethPfx+e.veth)); err != nil {
		t.Fatalf("veth link not pinned again: %v", err)
	}
	if got, want := attachedProg(t, e.vethIdx), progID(t, d.coll.Programs["netdp_egress"]); got != want {
		t.Fatalf("veth runs program %d, want the loaded egress (%d)", got, want)
	}
}
