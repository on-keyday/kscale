package podnet

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
)

// These tests need CAP_BPF and CAP_NET_ADMIN and a bpffs at BPFFSRoot (run in
// the privileged e2e workload container, phase 12). Without them they skip.

const (
	tcActOK   = 0
	tcActShot = 2
)

// frame is an Ethernet frame of etherType with 64 bytes of payload: room for
// an IPv6 header, which BPF_PROG_TEST_RUN parses before running the program.
func frame(etherType uint16) []byte {
	b := make([]byte, 14+64)
	copy(b[0:6], []byte{0x06, 0, 0, 0, 0, 1})
	copy(b[6:12], []byte{0x02, 0, 0, 0, 0, 1})
	b[12], b[13] = byte(etherType>>8), byte(etherType)
	switch etherType {
	case 0x0800:
		b[14] = 0x45 // version 4, IHL 5
	case 0x86dd:
		b[14] = 0x60 // version 6
	}
	return b
}

func newFenceOrSkip(t *testing.T) *ebpf.Program {
	t.Helper()
	prog, err := NewFenceProgram("test_fence")
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			t.Skipf("needs CAP_BPF: %v", err)
		}
		t.Fatal(err)
	}
	t.Cleanup(func() { prog.Close() })
	return prog
}

// The fence passes ARP (the node resolves the pod's MAC) and drops the rest.
func TestFenceProgramVerdicts(t *testing.T) {
	prog := newFenceOrSkip(t)
	for _, tc := range []struct {
		name string
		et   uint16
		want uint32
	}{
		{"ARP", 0x0806, tcActOK},
		{"IPv4", 0x0800, tcActShot},
		{"IPv6", 0x86dd, tcActShot},
	} {
		ret, _, err := prog.Test(frame(tc.et))
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if ret != tc.want {
			t.Errorf("%s: verdict %d, want %d", tc.name, ret, tc.want)
		}
	}
}

// The no-forward program passes what the node itself sends (no ingress
// ifindex) and drops what it routes from another interface.
func TestNoForwardProgramVerdicts(t *testing.T) {
	newFenceOrSkip(t)
	prog, err := NewNoForwardProgram("test_nofwd")
	if err != nil {
		t.Fatal(err)
	}
	defer prog.Close()
	for _, tc := range []struct {
		name    string
		ingress uint32
		want    uint32
	}{
		{"node-originated", 0, tcActOK},
		{"forwarded", 1, tcActShot},
	} {
		ctx := make([]byte, 192)                            // struct __sk_buff
		binary.NativeEndian.PutUint32(ctx[36:], tc.ingress) // ingress_ifindex
		opts := ebpf.RunOptions{Data: frame(0x0800), Context: ctx}
		ret, err := prog.Run(&opts)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if ret != tc.want {
			t.Errorf("%s: verdict %d, want %d", tc.name, ret, tc.want)
		}
	}
}

// The local port gate stops what opens a TCP connection unless its user's socket sent
// it, and leaves the rest to the next program. BPF_PROG_TEST_RUN's socket is uid 0's.
func TestLocalGateProgramVerdicts(t *testing.T) {
	newFenceOrSkip(t)
	const next = 0xffffffff
	tcp := func(flags byte, options int, frag uint16) []byte {
		b := frame(0x0800)
		b[14] = 0x45 + byte(options/4)
		b[14+6], b[14+7] = byte(frag>>8), byte(frag)
		b[14+9] = 6
		b[14+20+options+13] = flags
		return b
	}
	udp := tcp(0x02, 0, 0)
	udp[14+9] = 17
	for _, uid := range []uint32{0, 1000} {
		prog, err := NewLocalGateProgram(uid)
		if err != nil {
			t.Fatal(err)
		}
		defer prog.Close()
		for _, tc := range []struct {
			name  string
			frame []byte
			drop  bool // but for uid 0
		}{
			{"SYN", tcp(0x02, 0, 0), true},
			{"SYN with ECN bits", tcp(0xc2, 0, 0), true},
			{"SYN behind IPv4 options", tcp(0x02, 12, 0), true},
			{"SYN, don't fragment", tcp(0x02, 0, 0x4000), true},
			{"SYN-ACK", tcp(0x12, 0, 0), false},
			{"ACK", tcp(0x10, 0, 0), false},
			{"RST", tcp(0x04, 0, 0), false},
			{"first fragment", tcp(0x10, 0, 0x2000), true},
			{"later fragment", tcp(0x10, 0, 0x0001), true},
			{"UDP", udp, false},
			{"ARP", frame(0x0806), false},
			{"IPv6", frame(0x86dd), false},
			{"VLAN tag", frame(0x8100), true},
			{"service VLAN tag", frame(0x88a8), true},
		} {
			ret, _, err := prog.Test(tc.frame)
			if err != nil {
				t.Fatalf("%s: %v", tc.name, err)
			}
			want := uint32(next)
			if tc.drop && uid != 0 {
				want = tcActShot
			}
			if ret != want {
				t.Errorf("gate for uid %d, %s: verdict %d, want %d", uid, tc.name, ret, want)
			}
		}
	}
	if prog, err := NewLocalGateProgram(65534); err == nil {
		prog.Close()
		t.Error("a gate for the uid of packets without a socket")
	}
}

// inTestNetns runs the test on a locked thread in a fresh netns with a pin
// directory of its own, and gives back a "ksc"+12-hex veth's host end there.
func inTestNetns(t *testing.T, hostVeth string) netlink.Link {
	t.Helper()
	newFenceOrSkip(t)
	if _, err := os.Stat(BPFFSRoot); err != nil {
		t.Skipf("no %s: %v", BPFFSRoot, err)
	}
	runtime.LockOSThread()
	orig, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	ns, err := netns.New()
	if err != nil {
		runtime.UnlockOSThread()
		orig.Close()
		t.Skipf("needs CAP_SYS_ADMIN for a netns: %v", err)
	}
	pinDir := GuardPinDir
	GuardPinDir = filepath.Join(BPFFSRoot, "kscale-cni-test", filepath.Base(t.Name()))
	t.Cleanup(func() {
		_ = os.RemoveAll(GuardPinDir)
		_ = os.Remove(filepath.Dir(GuardPinDir))
		GuardPinDir = pinDir
		_ = netns.Set(orig)
		ns.Close()
		orig.Close()
		runtime.UnlockOSThread()
	})
	return addVeth(t, hostVeth)
}

func addVeth(t *testing.T, hostVeth string) netlink.Link {
	t.Helper()
	if err := netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: hostVeth}, PeerName: hostVeth[:10] + "-pod"}); err != nil {
		t.Fatalf("add veth: %v", err)
	}
	l, err := netlink.LinkByName(hostVeth)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// tcxOrder lists the program names on ifindex's tcx ingress, in run order.
func tcxOrder(t *testing.T, ifindex int) []string {
	t.Helper()
	return tcxOrderAt(t, ifindex, ebpf.AttachTCXIngress)
}

func tcxOrderAt(t *testing.T, ifindex int, at ebpf.AttachType) []string {
	t.Helper()
	res, err := link.QueryPrograms(link.QueryOptions{Target: ifindex, Attach: at})
	if err != nil {
		t.Fatalf("query tcx: %v", err)
	}
	var names []string
	for _, p := range res.Programs {
		prog, err := ebpf.NewProgramFromID(p.ID)
		if err != nil {
			t.Fatal(err)
		}
		info, err := prog.Info()
		prog.Close()
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, info.Name)
	}
	return names
}

// The guard is pinned, stays at the tail when a program is attached at the head
// (as netdp does), survives the closing of every fd, and DetachGuard removes it.
func TestGuardPinnedAtTail(t *testing.T) {
	const veth = "ksc0123456789ab"
	l := inTestNetns(t, veth)
	idx := l.Attrs().Index
	if err := AttachGuard(veth, idx); err != nil {
		t.Fatalf("AttachGuard: %v", err)
	}
	if err := CheckGuard(veth, idx); err != nil {
		t.Fatalf("CheckGuard after attach: %v", err)
	}
	if got := tcxOrderAt(t, idx, ebpf.AttachTCXEgress); len(got) != 1 || got[0] != NoForwardProgName {
		t.Fatalf("egress chain %v, want [%s]", got, NoForwardProgName)
	}
	// A retried ADD replaces the guard in place: still one link per hook.
	if err := AttachGuard(veth, idx); err != nil {
		t.Fatalf("AttachGuard again: %v", err)
	}
	if got, gotE := tcxOrder(t, idx), tcxOrderAt(t, idx, ebpf.AttachTCXEgress); len(got) != 1 || len(gotE) != 1 {
		t.Fatalf("after a second AttachGuard: ingress %v egress %v, want one each", got, gotE)
	}
	// A program at the head, as workloadagent's netdp attaches.
	head := newFenceOrSkip(t)
	hl, err := link.AttachTCX(link.TCXOptions{Interface: idx, Program: head, Attach: ebpf.AttachTCXIngress, Anchor: link.Head()})
	if err != nil {
		t.Fatalf("attach head: %v", err)
	}
	if got := tcxOrder(t, idx); len(got) != 2 {
		t.Fatalf("tcx chain %v, want 2 programs", got)
	}
	// The guard's link is the one pinned: it must be the last in the chain.
	res, err := link.QueryPrograms(link.QueryOptions{Target: idx, Attach: ebpf.AttachTCXIngress})
	if err != nil {
		t.Fatal(err)
	}
	pinned, err := link.LoadPinnedLink(guardHooks[0].pin(veth), nil)
	if err != nil {
		t.Fatal(err)
	}
	info, _ := pinned.Info()
	pinned.Close()
	last, ok := res.Programs[len(res.Programs)-1].LinkID()
	if !ok || last != info.ID {
		t.Fatalf("guard link %d is not last in the chain (last is link %d, known %v)", info.ID, last, ok)
	}
	hl.Close() // workloadagent exits: its unpinned link goes
	if got := tcxOrder(t, idx); len(got) != 1 {
		t.Fatalf("after the head link closed: chain %v, want the guard alone", got)
	}
	if err := DetachGuard(veth); err != nil {
		t.Fatalf("DetachGuard: %v", err)
	}
	if got := tcxOrder(t, idx); len(got) != 0 {
		t.Fatalf("after DetachGuard: chain %v, want empty", got)
	}
	if got := tcxOrderAt(t, idx, ebpf.AttachTCXEgress); len(got) != 0 {
		t.Fatalf("after DetachGuard: egress chain %v, want empty", got)
	}
	if err := DetachGuard(veth); err != nil {
		t.Fatalf("DetachGuard twice: %v", err)
	}
}

// EnsureGuards puts the guard back on a pod veth that lost it, re-attaches one
// whose pin outlived its veth (same name, new ifindex), leaves other interfaces
// alone, and removes the pins of veths that are gone.
func TestEnsureGuardsHeals(t *testing.T) {
	const veth = "ksc0123456789ab"
	l := inTestNetns(t, veth)
	other := addVeth(t, "notapodveth0")
	if _, err := EnsureGuards(); err != nil {
		t.Fatalf("EnsureGuards: %v", err)
	}
	if err := CheckGuard(veth, l.Attrs().Index); err != nil {
		t.Fatalf("pod veth not guarded: %v", err)
	}
	if got := tcxOrder(t, other.Attrs().Index); len(got) != 0 {
		t.Fatalf("non-pod interface got %v", got)
	}

	// The veth is made again under the same name: the old pin's link went with
	// the old veth, so it is not a guard for the new one.
	if err := netlink.LinkDel(l); err != nil {
		t.Fatal(err)
	}
	l = addVeth(t, veth)
	if err := CheckGuard(veth, l.Attrs().Index); err == nil {
		t.Fatal("CheckGuard accepted a pin from the earlier veth")
	}
	if _, err := EnsureGuards(); err != nil {
		t.Fatalf("EnsureGuards: %v", err)
	}
	if err := CheckGuard(veth, l.Attrs().Index); err != nil {
		t.Fatalf("recreated veth not guarded: %v", err)
	}

	// A veth whose DEL never ran: its pin is removed.
	const gone = "ksc0000000000aa"
	g := addVeth(t, gone)
	if err := AttachGuard(gone, g.Attrs().Index); err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkDel(g); err != nil {
		t.Fatal(err)
	}
	if _, err := EnsureGuards(); err != nil {
		t.Fatalf("EnsureGuards: %v", err)
	}
	for _, h := range guardHooks {
		if _, err := os.Stat(h.pin(gone)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("pin %s of a deleted veth left: %v", h.pin(gone), err)
		}
	}
}

// A guard link that runs other instructions than this build's is not taken for
// the guard; EnsureGuards gives that same link this build's program, so the veth
// is never without one nor has two. A second run finds nothing to do.
func TestEnsureGuardsReplacesOtherProgram(t *testing.T) {
	const veth = "ksc0123456789ab"
	l := inTestNetns(t, veth)
	idx := l.Attrs().Index

	// What an earlier build would have attached: each hook with the other
	// hook's instructions, under the name this build uses.
	hooks := guardHooks
	older := []guardHook{
		{hooks[0].suffix, hooks[0].attach, func() (*ebpf.Program, error) { return NewNoForwardProgram(GuardProgName) }},
		{hooks[1].suffix, hooks[1].attach, func() (*ebpf.Program, error) { return NewFenceProgram(NoForwardProgName) }},
	}
	guardHooks = older
	err := AttachGuard(veth, idx)
	guardHooks = hooks
	if err != nil {
		t.Fatalf("AttachGuard: %v", err)
	}
	// A program ahead of the guard, as netdp's, stays ahead.
	head := newFenceOrSkip(t)
	hl, err := link.AttachTCX(link.TCXOptions{Interface: idx, Program: head, Attach: ebpf.AttachTCXIngress, Anchor: link.Head()})
	if err != nil {
		t.Fatalf("attach head: %v", err)
	}
	defer hl.Close()

	chain := func() (ids [][]link.ID) {
		for _, h := range hooks {
			res, err := link.QueryPrograms(link.QueryOptions{Target: idx, Attach: h.attach})
			if err != nil {
				t.Fatal(err)
			}
			var at []link.ID
			for _, p := range res.Programs {
				id, _ := p.LinkID()
				at = append(at, id)
			}
			ids = append(ids, at)
		}
		return ids
	}
	before := chain()
	if err := CheckGuard(veth, idx); !errors.Is(err, ErrGuardOutdated) {
		t.Fatalf("CheckGuard of another program: %v, want ErrGuardOutdated", err)
	}
	repaired, err := EnsureGuards()
	if err != nil {
		t.Fatalf("EnsureGuards: %v", err)
	}
	if len(repaired) != 2 {
		t.Errorf("repaired %q, want both hooks", repaired)
	}
	if err := CheckGuard(veth, idx); err != nil {
		t.Fatalf("CheckGuard after EnsureGuards: %v", err)
	}
	if after := chain(); !reflect.DeepEqual(after, before) {
		t.Errorf("links %v, were %v: want the same links in the same order", after, before)
	}
	if repaired, err := EnsureGuards(); err != nil || len(repaired) != 0 {
		t.Errorf("second EnsureGuards: repaired %q, err %v; want nothing", repaired, err)
	}
}
