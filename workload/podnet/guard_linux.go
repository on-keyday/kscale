package podnet

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// BPFFSRoot is the bpffs mount the pod guard pins its links under.
const BPFFSRoot = "/sys/fs/bpf"

// GuardPinDir holds the pod guard's pinned tcx links, two per pod host veth:
// the guard that fences the pod independently of workloadagent. The CNI plugin
// (root) attaches them on ADD before the veth is up, and a pinned link outlives
// the process that made it, so the guard stays while workloadagent is down,
// restarting, not yet attached, or running with no datapath object.
//
//   - <veth>: the fence program (NewFenceProgram) at the tail of the veth's tcx
//     ingress, that is, on what the pod sends. workloadagent attaches its netdp
//     egress program at the head of the same chain (netdp.Datapath), and every
//     verdict netdp returns (pass, drop, redirect) ends the chain, so this one
//     only decides when no netdp program is attached. The same fence program is
//     what netdp itself switches the veths to when its object is unloaded: both
//     paths fence a pod the same way, ARP only.
//   - <veth>_fwd: the no-forward program (NewNoForwardProgram) on the veth's tcx
//     egress, toward the pod: nothing the node routes from another interface
//     reaches the pod (one-way traffic from the LAN where the node forwards),
//     with or without workloadagent. netdp attaches nothing there.
var GuardPinDir = filepath.Join(BPFFSRoot, "kscale-cni", "guard")

// Program names of the pod guard (bpftool net show).
const (
	GuardProgName     = "kscale_guard"
	NoForwardProgName = "kscale_nofwd"
)

// fwdSuffix names a veth's egress (no-forward) pin.
const fwdSuffix = "_fwd" // bpffs refuses "." in names

type guardHook struct {
	suffix string
	attach ebpf.AttachType
	build  func() (*ebpf.Program, error)
}

var guardHooks = []guardHook{
	{"", ebpf.AttachTCXIngress, func() (*ebpf.Program, error) { return NewFenceProgram(GuardProgName) }},
	{fwdSuffix, ebpf.AttachTCXEgress, func() (*ebpf.Program, error) { return NewNoForwardProgram(NoForwardProgName) }},
}

func (h guardHook) pin(hostVeth string) string {
	return filepath.Join(GuardPinDir, hostVeth+h.suffix)
}

// ensurePinDir creates GuardPinDir, after making sure BPFFSRoot is a bpffs: a
// pin can only live there, and a plain directory would fail every attach later
// with a less clear error.
func ensurePinDir() error {
	var st unix.Statfs_t
	if err := unix.Statfs(BPFFSRoot, &st); err != nil {
		return fmt.Errorf("pod guard: %s: %w", BPFFSRoot, err)
	}
	if st.Type != unix.BPF_FS_MAGIC {
		return fmt.Errorf("pod guard: %s is not a bpffs (mount -t bpf bpf %s)", BPFFSRoot, BPFFSRoot)
	}
	return os.MkdirAll(GuardPinDir, 0o700)
}

// AttachGuard fences hostVeth (ifindex) with the guard and pins its links. A
// guard pinned for the name earlier (a retried ADD, or a veth of the same name
// that was deleted and made again) is replaced: the new link is attached before
// the old pin goes, so a live veth is never without one. The caller holds the
// node's CNI lock. Runs as root (the CNI plugin).
func AttachGuard(hostVeth string, ifindex int) error {
	if err := ensurePinDir(); err != nil {
		return err
	}
	for _, h := range guardHooks {
		if err := h.attachOne(hostVeth, ifindex); err != nil {
			return err
		}
	}
	return nil
}

func (h guardHook) attachOne(hostVeth string, ifindex int) error {
	prog, err := h.build()
	if err != nil {
		return fmt.Errorf("pod guard on %s: %w", hostVeth, err)
	}
	defer prog.Close() // the link holds the program
	l, err := link.AttachTCX(link.TCXOptions{
		Interface: ifindex,
		Program:   prog,
		Attach:    h.attach,
		Anchor:    link.Tail(),
	})
	if err != nil {
		return fmt.Errorf("pod guard on %s (%v): attach: %w", hostVeth, h.attach, err)
	}
	defer l.Close() // the pin holds the link
	pin := h.pin(hostVeth)
	if err := removePin(pin); err != nil {
		return fmt.Errorf("pod guard on %s: %w", hostVeth, err)
	}
	if err := l.Pin(pin); err != nil {
		return fmt.Errorf("pod guard on %s (%v): pin: %w", hostVeth, h.attach, err)
	}
	return nil
}

// removePin unpins the link at pin; dropping its last reference detaches it.
// Missing is fine. A pin that does not load as a link is removed all the same,
// so a new guard can take its place.
func removePin(pin string) error {
	l, err := link.LoadPinnedLink(pin, nil)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if rmErr := os.Remove(pin); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			return fmt.Errorf("remove pin %s: %w", pin, errors.Join(err, rmErr))
		}
		return nil
	}
	defer l.Close()
	if err := l.Unpin(); err != nil {
		return fmt.Errorf("unpin %s: %w", pin, err)
	}
	return nil
}

// DetachGuard removes hostVeth's pinned guard. Missing is fine (DEL must be
// idempotent, and the veth may be gone already, which detached the links).
func DetachGuard(hostVeth string) error {
	var errs []error
	for _, h := range guardHooks {
		if err := removePin(h.pin(hostVeth)); err != nil {
			errs = append(errs, fmt.Errorf("pod guard on %s: %w", hostVeth, err))
		}
	}
	return errors.Join(errs...)
}

// CheckGuard reports whether hostVeth (ifindex) has both pinned guard links
// attached to it (CNI CHECK). A pin left from an earlier veth of the same name
// is not one: its link went with that veth.
func CheckGuard(hostVeth string, ifindex int) error {
	for _, h := range guardHooks {
		if err := h.check(hostVeth, ifindex); err != nil {
			return err
		}
	}
	return nil
}

func (h guardHook) check(hostVeth string, ifindex int) error {
	l, err := link.LoadPinnedLink(h.pin(hostVeth), nil)
	if err != nil {
		return fmt.Errorf("pod guard on %s (%v): %w", hostVeth, h.attach, err)
	}
	defer l.Close()
	info, err := l.Info()
	if err != nil {
		return fmt.Errorf("pod guard on %s (%v): link info: %w", hostVeth, h.attach, err)
	}
	if tcx := info.TCX(); tcx == nil || tcx.Ifindex != uint32(ifindex) {
		return fmt.Errorf("pod guard on %s (%v): pinned link is not attached to ifindex %d", hostVeth, h.attach, ifindex)
	}
	return nil
}

// EnsureGuards puts the guard back on every pod host veth on the node that
// lacks it (a pin was removed, or the pod was wired before the guard existed),
// and removes the pins of veths that are gone (a DEL that never ran). The CNI
// plugin runs it on every ADD, under the node's CNI lock, so any pod's ADD heals
// the others. The error lists what could not be healed; the ADD of an unrelated
// pod reports it but does not fail on it.
func EnsureGuards() error {
	if err := ensurePinDir(); err != nil {
		return err
	}
	links, err := netlink.LinkList()
	if err != nil {
		return fmt.Errorf("pod guard: list links: %w", err)
	}
	present := map[string]bool{}
	var errs []error
	for _, l := range links {
		name := l.Attrs().Name
		if !IsHostVethName(name) {
			continue
		}
		present[name] = true
		if CheckGuard(name, l.Attrs().Index) == nil {
			continue
		}
		if err := AttachGuard(name, l.Attrs().Index); err != nil {
			errs = append(errs, err)
		}
	}
	entries, err := os.ReadDir(GuardPinDir)
	if err != nil {
		return errors.Join(append(errs, fmt.Errorf("pod guard: read %s: %w", GuardPinDir, err))...)
	}
	for _, e := range entries {
		if !present[strings.TrimSuffix(e.Name(), fwdSuffix)] {
			if err := removePin(filepath.Join(GuardPinDir, e.Name())); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}
