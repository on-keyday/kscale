package l4lbdrv

import (
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/cilium/ebpf"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

var LinkCheckFrequency = time.Second

// `LinkAttacher` monitors the link and reattaches the XDP program if it is
// detached.  This is a workaround to some buggy Linux environments where XDP
// programs are unattached from the interface spontaneously.
//
// The monitor re-attaches by fd, so it must be stopped before that fd is closed
// or another program takes the link over (Replace and Release do so).
type LinkAttacher struct {
	fd int

	attachedLink netlink.Link // nil once the link is detached or handed over
	stopMonitor  func()       // nil while the monitor is not running
}

func AttachToLink(logger *slog.Logger, link netlink.Link, fd int) (*LinkAttacher, error) {
	if err := netlink.LinkSetXdpFd(link, fd); err != nil {
		return nil, fmt.Errorf("Failed to attach to link %s: %w", link.Attrs().Name, err)
	}
	logger.Info("Attached balancer XDP program", slog.Int("fd", fd), slog.String("interface", link.Attrs().Name))
	a := &LinkAttacher{fd: fd, attachedLink: link}
	a.startMonitor()
	return a, nil
}

// startMonitor runs the re-attach loop for a.fd on a.attachedLink.
func (a *LinkAttacher) startMonitor() {
	link, fd := a.attachedLink, a.fd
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
				err := netlink.LinkSetXdpFdWithFlags(link, fd, unix.XDP_FLAGS_UPDATE_IF_NOEXIST)
				if err == nil {
					slog.Warn("Reattached xdp prog successfully", slog.Int("fd", fd), slog.String("interface", link.Attrs().Name))
				} else if !errors.Is(err, unix.EBUSY) {
					slog.Error("Failed to attach to link", slog.String("interface", link.Attrs().Name), slog.String("error", err.Error()))
				}
			}
		}
	}()
	a.stopMonitor = func() {
		close(done)
		ticker.Stop()
		<-stopped // the loop has exited: no re-attach with fd from here on
	}
}

// pauseMonitor stops the re-attach loop (no-op if it is not running).
func (a *LinkAttacher) pauseMonitor() {
	if a.stopMonitor != nil {
		a.stopMonitor()
		a.stopMonitor = nil
	}
}

// Replace puts the program fd on the link in place of a's program and returns the
// attacher that monitors it from then on. The swap is one netlink request: IFLA_XDP
// without XDP_FLAGS_UPDATE_IF_NOEXIST replaces the attached program, so the link
// never runs without XDP. a stops monitoring first, so its loop cannot put the old
// program back. On success a no longer owns the link (its Close does not detach);
// on failure a's program stays attached and a monitors it again.
func (a *LinkAttacher) Replace(logger *slog.Logger, fd int) (*LinkAttacher, error) {
	if a.attachedLink == nil {
		return nil, errors.New("link attacher no longer owns a link")
	}
	if fd < 0 {
		return nil, fmt.Errorf("invalid program fd %d", fd) // -1 would detach
	}
	link := a.attachedLink
	a.pauseMonitor()
	if err := netlink.LinkSetXdpFd(link, fd); err != nil {
		a.startMonitor()
		return nil, fmt.Errorf("Failed to replace xdp prog (fd %d -> %d) on link %s: %w", a.fd, fd, link.Attrs().Name, err)
	}
	logger.Info("Replaced balancer XDP program", slog.Int("old_fd", a.fd), slog.Int("fd", fd), slog.String("interface", link.Attrs().Name))
	a.attachedLink = nil
	n := &LinkAttacher{fd: fd, attachedLink: link}
	n.startMonitor()
	return n, nil
}

// Release stops monitoring without detaching: whatever is attached stays.
func (a *LinkAttacher) Release() {
	a.pauseMonitor()
	a.attachedLink = nil
}

// Close stops monitoring and detaches the program from the link.
func (a *LinkAttacher) Close() error {
	a.pauseMonitor()
	if a.attachedLink == nil {
		return nil
	}
	if err := netlink.LinkSetXdpFd(a.attachedLink, -1); err != nil {
		return fmt.Errorf("Failed to detach xdp prog (should be fd: %d) from link %s: %w", a.fd, a.attachedLink.Attrs().Name, err)
	}
	a.attachedLink = nil
	return nil
}

// balancerProgName is the kernel's name for the balancer's XDP program: its
// function in lb.o (coreBindings.LBMain), within BPF_OBJ_NAME_LEN.
const balancerProgName = "lb_main"

// XDPAttached reports whether the balancer's XDP program is attached to the
// interface named iface, whichever process attached it. The balancer attaches
// through netlink without a BPF link (AttachToLink), so its program stays
// attached, with the maps it uses, after the process that attached it exits;
// only Close detaches it. A program of another name (another tool's XDP left
// on the interface) is not the balancer and gives false.
func XDPAttached(iface string) (bool, error) {
	link, err := netlink.LinkByName(iface)
	if err != nil {
		return false, err
	}
	x := link.Attrs().Xdp
	if x == nil || !x.Attached || x.ProgId == 0 {
		return false, nil
	}
	prog, err := ebpf.NewProgramFromID(ebpf.ProgramID(x.ProgId))
	if err != nil {
		return false, fmt.Errorf("xdp program %d on %s: %w", x.ProgId, iface, err)
	}
	defer prog.Close()
	info, err := prog.Info()
	if err != nil {
		return false, fmt.Errorf("xdp program %d on %s: %w", x.ProgId, iface, err)
	}
	return info.Name == balancerProgName, nil
}
