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
//     with or without workloadagent. netdp attaches its local port gate
//     (NewLocalGateProgram) at the head of that chain for some pods; it passes
//     what it does not drop on to this one.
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
	progs, err := loadGuardProgs()
	if err != nil {
		return err
	}
	defer progs.close() // the links hold the programs
	for _, p := range progs {
		if err := p.attachOne(hostVeth, ifindex); err != nil {
			return err
		}
	}
	return nil
}

// guardProg is a hook with the program this build attaches to it, loaded.
type guardProg struct {
	guardHook
	prog *ebpf.Program
	tag  string
}

type guardProgs []guardProg

// loadGuardProgs loads the guard's programs. A program's tag, the kernel's hash
// of its instructions, is what tells a guard of this build from another one.
// The tag to compare with is the one this kernel gives the loaded program: not
// every kernel hashes alike.
func loadGuardProgs() (guardProgs, error) {
	var ps guardProgs
	for _, h := range guardHooks {
		prog, err := h.build()
		if err != nil {
			ps.close()
			return nil, fmt.Errorf("pod guard: %w", err)
		}
		ps = append(ps, guardProg{guardHook: h, prog: prog})
		info, err := prog.Info()
		if err != nil {
			ps.close()
			return nil, fmt.Errorf("pod guard: program info: %w", err)
		}
		ps[len(ps)-1].tag = info.Tag
	}
	return ps, nil
}

func (ps guardProgs) close() {
	for _, p := range ps {
		p.prog.Close()
	}
}

func (h guardProg) attachOne(hostVeth string, ifindex int) error {
	prog := h.prog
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

// ErrGuardOutdated is CheckGuard's error for a guard link that is in place but
// runs another program than this build's: an earlier kscale-cni attached it.
var ErrGuardOutdated = errors.New("not the program of this build")

// CheckGuard reports whether hostVeth (ifindex) has both pinned guard links
// attached to it, each running this build's program (CNI CHECK). A pin left
// from an earlier veth of the same name is not one: its link went with that
// veth. Runs as root: a program is only read by its ID with CAP_SYS_ADMIN.
func CheckGuard(hostVeth string, ifindex int) error {
	progs, err := loadGuardProgs()
	if err != nil {
		return err
	}
	defer progs.close()
	for _, p := range progs {
		if err := p.check(hostVeth, ifindex); err != nil {
			return err
		}
	}
	return nil
}

func (h guardProg) check(hostVeth string, ifindex int) error {
	l, err := h.attached(hostVeth, ifindex)
	if err != nil {
		return err
	}
	defer l.Close()
	return h.checkProg(hostVeth, l)
}

// attached returns the pinned link of hostVeth if it is attached to ifindex at
// this hook.
func (h guardHook) attached(hostVeth string, ifindex int) (link.Link, error) {
	l, err := link.LoadPinnedLink(h.pin(hostVeth), nil)
	if err != nil {
		return nil, fmt.Errorf("pod guard on %s (%v): %w", hostVeth, h.attach, err)
	}
	info, err := l.Info()
	if err != nil {
		l.Close()
		return nil, fmt.Errorf("pod guard on %s (%v): link info: %w", hostVeth, h.attach, err)
	}
	if tcx := info.TCX(); tcx == nil || tcx.Ifindex != uint32(ifindex) || ebpf.AttachType(tcx.AttachType) != h.attach {
		l.Close()
		return nil, fmt.Errorf("pod guard on %s (%v): pinned link is not attached to ifindex %d", hostVeth, h.attach, ifindex)
	}
	return l, nil
}

// checkProg reports whether l runs this build's program (ErrGuardOutdated if not).
func (h guardProg) checkProg(hostVeth string, l link.Link) error {
	tag, err := linkProgTag(l)
	if err != nil {
		return fmt.Errorf("pod guard on %s (%v): %w", hostVeth, h.attach, err)
	}
	if tag != h.tag {
		return fmt.Errorf("pod guard on %s (%v): program tag %s, want %s: %w", hostVeth, h.attach, tag, h.tag, ErrGuardOutdated)
	}
	return nil
}

func linkProgTag(l link.Link) (string, error) {
	info, err := l.Info()
	if err != nil {
		return "", fmt.Errorf("link info: %w", err)
	}
	prog, err := ebpf.NewProgramFromID(info.Program)
	if err != nil {
		return "", fmt.Errorf("program %d: %w", info.Program, err)
	}
	defer prog.Close()
	pi, err := prog.Info()
	if err != nil {
		return "", fmt.Errorf("program %d: info: %w", info.Program, err)
	}
	return pi.Tag, nil
}

// ensure makes hostVeth's guard at this hook the one of this build. A link that
// is in place keeps its place in the chain and gets the program, atomically;
// anything else is attached anew. It returns what was wrong ("" for nothing).
func (h guardProg) ensure(hostVeth string, ifindex int) (repaired string, err error) {
	l, why := h.attached(hostVeth, ifindex)
	if why != nil {
		if err := h.attachOne(hostVeth, ifindex); err != nil {
			return "", err
		}
		return why.Error(), nil
	}
	defer l.Close()
	why = h.checkProg(hostVeth, l)
	if why == nil {
		return "", nil
	}
	if err := l.Update(h.prog); err != nil {
		return "", errors.Join(why, fmt.Errorf("pod guard on %s (%v): update: %w", hostVeth, h.attach, err))
	}
	return why.Error(), nil
}

// HostVeths lists the pod host veths on the node. A list the kernel could not
// finish, because links came or went meanwhile, is asked for again; if that does
// not help, an error comes with what was listed.
func HostVeths() ([]netlink.Link, error) {
	var links []netlink.Link
	var err error
	for range 5 {
		if links, err = netlink.LinkList(); !errors.Is(err, netlink.ErrDumpInterrupted) {
			break
		}
	}
	if err != nil {
		err = fmt.Errorf("list links: %w", err)
	}
	var veths []netlink.Link
	for _, l := range links {
		if IsHostVethName(l.Attrs().Name) {
			veths = append(veths, l)
		}
	}
	return veths, err
}

// EnsureGuards puts the guard back on every pod host veth on the node that
// lacks it (a pin was removed, or the pod was wired before the guard existed),
// gives a guard that another build attached this build's program, and removes
// the pins of veths that are gone (a DEL that never ran). The CNI plugin runs it
// on every ADD and as "kscale-cni ensure-guards", under the node's CNI lock.
// repaired says what was wrong and no longer is; the error lists what could not
// be healed. The ADD of an unrelated pod reports both but does not fail.
func EnsureGuards() (repaired []string, err error) {
	if err := ensurePinDir(); err != nil {
		return nil, err
	}
	progs, err := loadGuardProgs()
	if err != nil {
		return nil, err
	}
	defer progs.close()
	veths, err := HostVeths()
	if err != nil {
		return nil, fmt.Errorf("pod guard: %w", err)
	}
	present := map[string]bool{}
	var errs []error
	for _, l := range veths {
		name := l.Attrs().Name
		present[name] = true
		for _, p := range progs {
			what, err := p.ensure(name, l.Attrs().Index)
			if errors.Is(err, unix.ENODEV) || errors.Is(err, unix.ENOLINK) {
				// Gone since the list was made: a netns that is deleted takes
				// its veth along without a DEL.
				delete(present, name)
				break
			}
			if err != nil {
				errs = append(errs, err)
			} else if what != "" {
				repaired = append(repaired, what)
			}
		}
	}
	entries, err := os.ReadDir(GuardPinDir)
	if err != nil {
		return repaired, errors.Join(append(errs, fmt.Errorf("pod guard: read %s: %w", GuardPinDir, err))...)
	}
	for _, e := range entries {
		if !present[strings.TrimSuffix(e.Name(), fwdSuffix)] {
			if err := removePin(filepath.Join(GuardPinDir, e.Name())); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return repaired, errors.Join(errs...)
}
