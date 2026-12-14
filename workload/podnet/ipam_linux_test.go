package podnet

import (
	"net/netip"
	"runtime"
	"slices"
	"testing"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
)

// inBareNetns runs the rest of the test on a locked thread in a fresh netns.
// Needs CAP_SYS_ADMIN (the privileged e2e workload container, phase 12);
// without it the test skips.
func inBareNetns(t *testing.T) {
	t.Helper()
	runtime.LockOSThread()
	orig, err := netns.Get()
	if err != nil {
		runtime.UnlockOSThread()
		t.Fatal(err)
	}
	ns, err := netns.New()
	if err != nil {
		runtime.UnlockOSThread()
		orig.Close()
		t.Skipf("needs CAP_SYS_ADMIN for a netns: %v", err)
	}
	t.Cleanup(func() {
		err := netns.Set(orig)
		ns.Close()
		orig.Close()
		if err != nil {
			// Still in the test netns: leave the thread locked, so the
			// runtime discards it instead of running other code there.
			t.Errorf("back to the original netns: %v", err)
			return
		}
		runtime.UnlockOSThread()
	})
}

// With real links: on a subnet used up by leases, what an ADD runs
// (WiredSandboxes, then Reclaim) frees the lease of a sandbox whose veth was
// deleted without a DEL and of one that never got a veth, keeps the leases of
// sandboxes whose veth exists, and the next Allocate succeeds.
func TestReclaimByHostVeth(t *testing.T) {
	inBareNetns(t)
	const (
		alive  = "aaaaaaaaaaaa0000000000000000000000000000000000000000000000000000"
		alive2 = "bbbbbbbbbbbb0000000000000000000000000000000000000000000000000000"
		gone   = "cccccccccccc0000000000000000000000000000000000000000000000000000"
		noVeth = "dddddddddddd0000000000000000000000000000000000000000000000000000"
		other  = "eeeeeeeeeeee0000000000000000000000000000000000000000000000000000"
		next   = "ffffffffffff0000000000000000000000000000000000000000000000000000"
	)
	m := newTestIPAM(t, "198.51.100.0/29") // .2-.6 usable
	ips := map[string]netip.Addr{}
	for _, id := range []string{alive, gone, alive2, noVeth, other} {
		ip, err := m.Allocate(id)
		if err != nil {
			t.Fatal(err)
		}
		ips[id] = ip
	}
	for _, id := range []string{alive, gone, alive2, other} {
		name, _ := HostVethName(id)
		addVeth(t, name)
	}
	// gone's sandbox went without a DEL: its veth pair went with it.
	name, _ := HostVethName(gone)
	l, err := netlink.LinkByName(name)
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkDel(l); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Allocate(next); err == nil {
		t.Fatal("expected exhaustion before Reclaim")
	}

	wired, err := WiredSandboxes()
	if err != nil {
		t.Fatal(err)
	}
	freed, err := m.Reclaim(wired)
	if err != nil {
		t.Fatal(err)
	}
	want := []netip.Addr{ips[gone], ips[noVeth]}
	slices.SortFunc(freed, netip.Addr.Compare)
	if !slices.Equal(freed, want) {
		t.Fatalf("freed %v, want %v (gone's and noVeth's)", freed, want)
	}
	for _, id := range []string{alive, alive2, other} {
		if ip, ok, err := m.Lookup(id); err != nil || !ok || ip != ips[id] {
			t.Fatalf("sandbox %.12s has its veth but lost its lease: %v %v %v, want %v", id, ip, ok, err, ips[id])
		}
	}
	ip, err := m.Allocate(next)
	if err != nil || ip != ips[gone] {
		t.Fatalf("Allocate after Reclaim = %v, %v; want the lowest freed %v", ip, err, ips[gone])
	}
}
