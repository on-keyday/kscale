package netdp

import (
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/on-keyday/kscale/workload"
	"github.com/on-keyday/kscale/workload/podnet"
)

// Unguarded with no more than the agent's capabilities: it finds a pod whose
// guard is gone behind netdp's own program, on either hook, and does not take
// netdp's program for the guard.
func TestUnguarded(t *testing.T) {
	e := newPinEnv(t)
	pinDir := podnet.GuardPinDir
	podnet.GuardPinDir = filepath.Join(e.dir, "guard")
	t.Cleanup(func() { podnet.GuardPinDir = pinDir })
	idx := int(e.vethIdx)
	d := New(nil)
	defer d.Close()
	both := []string{e.veth + " ingress", e.veth + " egress"}
	expect := func(when string, want ...string) {
		t.Helper()
		var got []string
		var err error
		// Removing a pin may detach its link a moment later.
		for end := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
			withAgentCaps(t, func() { got, err = d.Unguarded() })
			if err != nil || slices.Equal(got, want) || time.Now().After(end) {
				break
			}
		}
		if err != nil {
			t.Fatalf("%s: %v", when, err)
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: unguarded %q, want %q", when, got, want)
		}
	}
	guard := func() {
		t.Helper()
		if err := podnet.AttachGuard(e.veth, idx); err != nil {
			t.Fatal(err)
		}
	}

	veth, err := netlink.LinkByIndex(idx)
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(veth); err != nil {
		t.Fatal(err)
	}
	expect("no program at all", both...)
	guard()
	expect("the guard alone")

	// netdp's program ahead of it: the fence, which needs no object.
	if err := d.Unload(); err != nil {
		t.Fatal(err)
	}
	if err := d.SetEndpoints([]workload.Endpoint{pinEndpoint(t)}); err != nil {
		t.Fatal(err)
	}
	if n := tcxProgs(t, e.vethIdx); n != 2 {
		t.Fatalf("%d programs on the veth's ingress, want netdp's and the guard", n)
	}
	expect("netdp and the guard")
	if err := podnet.DetachGuard(e.veth); err != nil {
		t.Fatal(err)
	}
	expect("netdp alone", both...)
	guard()
	expect("the guard back")

	if err := podnet.DetachGuard(e.veth); err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetDown(veth); err != nil {
		t.Fatal(err)
	}
	expect("a veth that is not up")
}

// withAgentCaps runs f with only the capabilities workloadagent has in effect.
// The caller's goroutine is locked to its thread (newPinEnv).
func withAgentCaps(t *testing.T, f func()) {
	t.Helper()
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var was [2]unix.CapUserData
	if err := unix.Capget(&hdr, &was[0]); err != nil {
		t.Fatal(err)
	}
	agent := was
	agent[0].Effective = 1 << unix.CAP_NET_ADMIN
	agent[1].Effective = 1 << (unix.CAP_BPF - 32)
	if err := unix.Capset(&hdr, &agent[0]); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := unix.Capset(&hdr, &was[0]); err != nil {
			panic(err)
		}
	}()
	f()
}

// The kernel refuses some programs only when the loader lacks CAP_PERFMON, as the agent does.
func TestObjectLoadsWithAgentCaps(t *testing.T) {
	runtime.LockOSThread() // for withAgentCaps
	defer runtime.UnlockOSThread()
	d := loadForTest(t)
	var err error
	withAgentCaps(t, func() { err = d.LoadObject(objPath) })
	if err != nil {
		t.Fatal(err)
	}
}
