package l4lbdrv

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// LinkCheckFrequency is how often the attachment is looked at.
var LinkCheckFrequency = time.Second

// LinkAttacher keeps the balancer's XDP program on an interface through a BPF link
// that is pinned in the driver's pin dir (linkPinPath).
//
//   - The link owns the interface's XDP hook: the kernel refuses to attach another
//     program over it, through netlink or another link (EBUSY).
//   - The pin outlives the process, so the program goes on forwarding, with the maps it
//     has, while the agent restarts or after it crashed. The next agent finds the pin
//     and swaps its own program in, in one step, once its maps are filled (New). Only
//     Close (StopDataplane) takes the program off. By hand, with no agent running:
//     remove the pin.
//
// A monitor looks at the attachment every LinkCheckFrequency. A link loses its interface
// when that is deleted (and perhaps made again under its name) or when somebody detaches
// it by force (bpftool link detach); the monitor then attaches a new one, unless another
// program has taken the place by then, which it leaves alone. What is wrong for longer
// than one look is in Problem.
//
// The monitor uses the program, so it must be stopped before that is closed or another
// attacher takes the link over (Replace, Release and Close do so).
type LinkAttacher struct {
	logger *slog.Logger
	iface  string
	pin    string
	prog   *ebpf.Program // the driver's: not closed here
	progID ebpf.ProgramID

	// link and ifindex are what the program is attached through and to; link is nil
	// while it is not attached, and once it is handed over. Only the monitor uses them
	// while it runs.
	link    link.Link
	ifindex int
	owns    bool // not closed, released or handed over

	stopMonitor func() // nil while the monitor is not running

	mu       sync.Mutex
	problem  string
	detached bool // see Detached
}

// linkPinPath is where the link of iface is pinned. bpffs refuses a "." in a name, which
// VLAN interfaces have.
func linkPinPath(pinDir, iface string) string {
	return filepath.Join(pinDir, "link_xdp_"+strings.NewReplacer("%", "%25", ".", "%2E").Replace(iface))
}

// AttachToLink puts prog on the interface and pins its link in pinDir. What is there
// already is replaced:
//
//   - the link an earlier agent pinned there runs prog from then on, with no moment
//     without XDP;
//   - a program attached without a link (by an agent from before the links, or by
//     another tool) is taken off first, because the kernel gives no link the place of
//     such a program: the interface has no XDP for the moment between the two calls, and
//     stays without if the second fails. (One attached in generic mode where the driver
//     has native XDP is not taken off, but an error.) The operator gave the balancer this interface, and who attached it cannot be told
//     without CAP_SYS_ADMIN, which the agent does not have.
//
// A program that another link holds cannot be replaced: an error. So is the balancer's own
// if it was pinned in another dir.
func AttachToLink(logger *slog.Logger, iface string, prog *ebpf.Program, pinDir string) (*LinkAttacher, error) {
	a, err := newLinkAttacher(logger, iface, prog, linkPinPath(pinDir, iface))
	if err != nil {
		return nil, err
	}
	if err := a.takeOver(); err != nil {
		return nil, fmt.Errorf("Failed to attach to link %s: %w", iface, err)
	}
	if a.link == nil {
		if err := a.attach(true); err != nil {
			return nil, fmt.Errorf("Failed to attach to link %s: %w", iface, err)
		}
		logger.Info("Attached balancer XDP program", a.attrs()...)
	}
	a.owns = true
	a.startMonitor()
	return a, nil
}

func newLinkAttacher(logger *slog.Logger, iface string, prog *ebpf.Program, pin string) (*LinkAttacher, error) {
	info, err := prog.Info()
	if err != nil {
		return nil, fmt.Errorf("xdp program info: %w", err)
	}
	id, ok := info.ID()
	if !ok {
		return nil, errors.New("the kernel does not report the xdp program's ID")
	}
	return &LinkAttacher{logger: logger, iface: iface, pin: pin, prog: prog, progID: id}, nil
}

func (a *LinkAttacher) attrs() []any {
	return []any{slog.String("interface", a.iface), slog.Uint64("prog_id", uint64(a.progID)), slog.String("pin", a.pin)}
}

// takeOver swaps the program into the link pinned at a.pin. a.link stays nil when there
// is none, or only one whose interface is gone (its pin is then removed).
func (a *LinkAttacher) takeOver() error {
	l, ifindex, old, err := loadPinnedXDP(a.pin)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if ifindex == 0 {
		l.Close()
		a.logger.Info("The pinned XDP link has lost its interface; attaching a new one", a.attrs()...)
		return removePin(a.pin)
	}
	nl, err := netlink.LinkByName(a.iface)
	if err != nil {
		l.Close()
		return err
	}
	// Both: an ifindex alone could be that of an interface in another network namespace
	// whose agent shares the pin dir.
	if on := attachedProgID(nl); ifindex != nl.Attrs().Index || on != old {
		l.Close()
		return fmt.Errorf("the link pinned at %s runs program %d on another interface (ifindex %d there, %d here): if nothing uses it, remove the pin",
			a.pin, old, ifindex, nl.Attrs().Index)
	}
	if err := l.Update(a.prog); err != nil {
		l.Close()
		return fmt.Errorf("swap program %d for %d in the pinned link: %w", old, a.progID, err)
	}
	a.link, a.ifindex = l, ifindex
	a.logger.Info("Took over the pinned XDP link; replaced its balancer XDP program", append(a.attrs(), slog.Uint64("old_prog_id", uint64(old)))...)
	return nil
}

// attach makes a new link on the interface and pins it. With replace a program attached
// without a link is taken off first.
func (a *LinkAttacher) attach(replace bool) error {
	nl, err := netlink.LinkByName(a.iface)
	if err != nil {
		return err
	}
	ifindex := nl.Attrs().Index
	create := func() (link.Link, error) {
		return link.AttachXDP(link.XDPOptions{Program: a.prog, Interface: ifindex})
	}
	l, err := create()
	if on := attachedProgID(nl); on != 0 && errors.Is(err, unix.EBUSY) && replace {
		if derr := netlink.LinkSetXdpFd(nl, -1); derr != nil {
			return fmt.Errorf("another BPF link holds the interface's XDP (%s), and none is pinned at %s (an earlier agent's may be pinned in another pin dir: remove it there): %w", describeProgram(on), a.pin, derr)
		}
		a.logger.Warn("Took off the XDP program that was attached without a link", append(a.attrs(), slog.String("old", describeProgram(on)))...)
		l, err = create()
	}
	if err != nil {
		if on := attachedProgID(nl); on != 0 {
			return fmt.Errorf("another XDP program is on the interface (%s): %w", describeProgram(on), err)
		}
		return err
	}
	if err := pinLink(l, a.pin); err != nil {
		l.Close() // the last reference: detaches
		return err
	}
	a.link, a.ifindex = l, ifindex
	return nil
}

// startMonitor runs check every LinkCheckFrequency.
func (a *LinkAttacher) startMonitor() {
	ticker := time.NewTicker(LinkCheckFrequency)
	done := make(chan struct{})
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				a.check()
			}
		}
	}()
	a.stopMonitor = func() {
		close(done)
		ticker.Stop()
		<-stopped // the loop has exited: the program and the link are not used from here on
	}
}

// pauseMonitor stops the monitor (no-op if it is not running).
func (a *LinkAttacher) pauseMonitor() {
	if a.stopMonitor != nil {
		a.stopMonitor()
		a.stopMonitor = nil
	}
}

// check looks at the attachment once, attaches the program again if it came off, and
// records what is wrong.
func (a *LinkAttacher) check() {
	if a.link != nil {
		ifindex, prog, err := xdpLinkInfo(a.link)
		switch {
		case err != nil:
			a.report("cannot read the XDP link: "+err.Error(), false)
			return
		case ifindex != 0 && prog != a.progID:
			// Through the pin: another agent on the same pin dir. Not fought over.
			a.report(fmt.Sprintf("the XDP link runs another program (%s): another agent took it over", describeProgram(prog)), false)
			return
		case ifindex != 0:
			a.ifindex = ifindex
			if err := a.keepPin(); err != nil {
				a.report("the XDP link is not pinned, so the program would go with this process: "+err.Error(), false)
				return
			}
			a.report("", false)
			return
		}
		a.logger.Warn("The balancer XDP program came off the interface", append(a.attrs(), slog.String("cause", a.lossCause()))...)
		a.link.Close()
		a.link = nil
		if err := removePin(a.pin); err != nil {
			a.logger.Warn("Failed to remove the pin of the lost XDP link", append(a.attrs(), slog.Any("error", err))...)
		}
	}
	if err := a.attach(false); err != nil {
		a.report("the balancer XDP program is not attached: "+err.Error(), true)
		return
	}
	a.logger.Warn("Reattached the balancer XDP program", a.attrs()...)
	a.report("", false)
}

// lossCause says how the link lost its interface.
func (a *LinkAttacher) lossCause() string {
	nl, err := netlink.LinkByName(a.iface)
	var gone netlink.LinkNotFoundError
	switch {
	case errors.As(err, &gone):
		return "the interface was deleted"
	case err != nil:
		return "unknown: " + err.Error()
	case nl.Attrs().Index != a.ifindex:
		return fmt.Sprintf("the interface was made again (ifindex %d, was %d)", nl.Attrs().Index, a.ifindex)
	}
	return "the link was detached by force (the interface is the same)"
}

// keepPin pins the link again if its pin was removed.
func (a *LinkAttacher) keepPin() error {
	if _, err := os.Lstat(a.pin); !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := pinLink(a.link, a.pin); err != nil {
		return err
	}
	a.logger.Warn("The pin of the XDP link was gone; pinned it again", a.attrs()...)
	return nil
}

// report records the state the last look found ("": as it should be; detached: see
// Detached), and logs a change.
func (a *LinkAttacher) report(problem string, detached bool) {
	a.mu.Lock()
	was := a.problem
	a.problem, a.detached = problem, detached
	a.mu.Unlock()
	if problem != "" && problem != was {
		a.logger.Error("l4lb: "+problem, a.attrs()...)
	} else if problem == "" && was != "" {
		a.logger.Info("The balancer XDP program is attached as it should be again", a.attrs()...)
	}
}

// Problem says what is wrong with the attachment as of the last look, "" if nothing is.
func (a *LinkAttacher) Problem() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.problem
}

// Detached reports whether the last look found the program off the interface and could
// not put it back, so that nothing balances there. It is narrower than Problem: with the
// other problems a balancer still runs (another agent's through the same link, or ours
// without a pin), or the link could not be read, which does not take the program off. A
// program that came off and went back on in one look, so within LinkCheckFrequency, never
// shows here.
func (a *LinkAttacher) Detached() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.detached
}

// Replace puts prog on the interface in place of a's program and returns the attacher
// that monitors it from then on, with the link pinned in pinDir. The swap is one update
// of the link, so the interface never runs without XDP. a stops monitoring first. On
// success a no longer owns the link (its Close does not detach); on failure a's program
// stays attached and a monitors it again.
func (a *LinkAttacher) Replace(prog *ebpf.Program, pinDir string) (*LinkAttacher, error) {
	if !a.owns {
		return nil, errors.New("link attacher no longer owns a link")
	}
	n, err := newLinkAttacher(a.logger, a.iface, prog, linkPinPath(pinDir, a.iface))
	if err != nil {
		return nil, err
	}
	a.pauseMonitor()
	if err := a.replace(n); err != nil {
		a.startMonitor()
		return nil, fmt.Errorf("Failed to replace xdp prog (%d -> %d) on link %s: %w", a.progID, n.progID, a.iface, err)
	}
	a.logger.Info("Replaced balancer XDP program", append(n.attrs(), slog.Uint64("old_prog_id", uint64(a.progID)))...)
	a.link, a.owns = nil, false
	n.owns = true
	n.startMonitor()
	return n, nil
}

func (a *LinkAttacher) replace(n *LinkAttacher) error {
	if a.link != nil {
		ifindex, on, err := xdpLinkInfo(a.link)
		switch {
		case err != nil:
			return err
		case ifindex == 0:
			a.check() // it came off since the last look
		case on != a.progID:
			return fmt.Errorf("another agent took the XDP link over (%s)", describeProgram(on))
		}
	}
	if a.link == nil {
		// The place is empty or another program's: as the monitor does.
		return n.attach(false)
	}
	moved := n.pin != a.pin
	if moved { // the driver's pin dir changed
		if err := pinLink(a.link, n.pin); err != nil {
			return err
		}
	}
	if err := a.link.Update(n.prog); err != nil {
		if moved {
			err = errors.Join(err, removePin(n.pin))
		}
		return err
	}
	if moved {
		if err := removePin(a.pin); err != nil {
			a.logger.Warn("Failed to remove the old pin of the XDP link; it keeps the program attached after a stop", append(a.attrs(), slog.Any("error", err))...)
		}
	}
	n.link, n.ifindex = a.link, a.ifindex
	return nil
}

// Release stops monitoring without detaching: the pin keeps what is attached.
func (a *LinkAttacher) Release() {
	a.pauseMonitor()
	if a.link != nil {
		a.link.Close()
	}
	a.link, a.owns = nil, false
}

// Close stops monitoring, takes the program off the interface and removes the pin.
func (a *LinkAttacher) Close() error {
	a.pauseMonitor()
	l := a.link
	a.link, a.owns = nil, false
	if l == nil {
		return nil // handed over, or not attached: whatever is there is not ours
	}
	if ifindex, on, err := xdpLinkInfo(l); err == nil && ifindex != 0 && on != a.progID {
		a.logger.Warn("Another agent took the XDP link over; leaving it attached", append(a.attrs(), slog.String("runs", describeProgram(on)))...)
		return l.Close()
	}
	// Detach, and not only the last reference going: it takes effect at once, and also if
	// something else has the link open.
	err := errors.Join(l.Detach(), removePin(a.pin), l.Close())
	if err != nil {
		return fmt.Errorf("Failed to detach xdp prog %d from link %s: %w", a.progID, a.iface, err)
	}
	return nil
}

// loadPinnedXDP opens the XDP link pinned at path, with the ifindex it is attached to
// (0: its interface is gone) and the program it runs. No pin: os.ErrNotExist.
func loadPinnedXDP(path string) (link.Link, int, ebpf.ProgramID, error) {
	l, err := link.LoadPinnedLink(path, nil)
	if err != nil {
		return nil, 0, 0, fmt.Errorf("pinned XDP link %s: %w", path, err)
	}
	ifindex, prog, err := xdpLinkInfo(l)
	if err != nil {
		l.Close()
		return nil, 0, 0, fmt.Errorf("pinned XDP link %s: %w", path, err)
	}
	return l, ifindex, prog, nil
}

func xdpLinkInfo(l link.Link) (ifindex int, prog ebpf.ProgramID, err error) {
	info, err := l.Info()
	if err != nil {
		return 0, 0, err
	}
	x := info.XDP()
	if x == nil {
		return 0, 0, fmt.Errorf("not an XDP link (type %v)", info.Type)
	}
	return int(x.Ifindex), info.Program, nil
}

// pinLink pins l at path, whatever other pins it has: link.Link's own Pin moves the pin
// it remembers, which fails between two bpffs mounts and does nothing for a pin that was
// removed behind its back.
func pinLink(l link.Link, path string) error {
	raw, ok := l.(interface{ FD() int })
	if !ok {
		return fmt.Errorf("pin link: a %T has no fd", l)
	}
	fd, err := unix.FcntlInt(uintptr(raw.FD()), unix.F_DUPFD_CLOEXEC, 3)
	if err != nil {
		return fmt.Errorf("pin link: %w", err)
	}
	dup, err := link.NewFromFD(fd)
	if err != nil {
		return fmt.Errorf("pin link: %w", err)
	}
	defer dup.Close()
	if err := dup.Pin(path); err != nil {
		return fmt.Errorf("pin link at %s: %w", path, err)
	}
	return nil
}

func removePin(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// attachedProgID is the ID of the XDP program on the interface, 0 if there is none.
func attachedProgID(l netlink.Link) ebpf.ProgramID {
	if x := l.Attrs().Xdp; x != nil && x.Attached {
		return ebpf.ProgramID(x.ProgId)
	}
	return 0
}

// describeProgram names a program for a message. Its name takes CAP_SYS_ADMIN.
func describeProgram(id ebpf.ProgramID) string {
	if name, err := programName(id); err == nil && name != "" {
		return fmt.Sprintf("program %d, %q", id, name)
	}
	return fmt.Sprintf("program %d", id)
}

func programName(id ebpf.ProgramID) (string, error) {
	prog, err := ebpf.NewProgramFromID(id)
	if err != nil {
		return "", err
	}
	defer prog.Close()
	info, err := prog.Info()
	if err != nil {
		return "", err
	}
	return info.Name, nil
}

// balancerProgName is the kernel's name for the balancer's XDP program: its
// function in lb.o (coreBindings.LBMain), within BPF_OBJ_NAME_LEN.
const balancerProgName = "lb_main"

// XDPAttached reports whether the balancer's XDP program is attached to the
// interface named iface, whichever process attached it: the program stays
// attached, with the maps it uses, after that process exits; only Close
// detaches it. It is the balancer's if the link pinned for iface in pinDir runs
// it. Without such a pin (an agent from before the links attached it) it is told
// by its name, which takes CAP_SYS_ADMIN; a program of another name (another
// tool's XDP left on the interface) is not the balancer and gives false.
func XDPAttached(iface, pinDir string) (bool, error) {
	nl, err := netlink.LinkByName(iface)
	if err != nil {
		return false, err
	}
	on := attachedProgID(nl)
	if on == 0 {
		return false, nil
	}
	if pinDir != "" {
		l, ifindex, prog, err := loadPinnedXDP(linkPinPath(pinDir, iface))
		if err == nil {
			l.Close()
			if ifindex == nl.Attrs().Index && prog == on {
				return true, nil
			}
		}
	}
	name, err := programName(on)
	if err != nil {
		return false, fmt.Errorf("xdp program %d on %s: %w", on, iface, err)
	}
	return name == balancerProgName, nil
}
