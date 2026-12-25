package podnet

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"github.com/on-keyday/kscale/netmgr"
)

// Wired describes a pod interface after Setup, for the CNI result.
type Wired struct {
	HostVeth    string
	HostMAC     net.HardwareAddr
	PodIfName   string
	PodMAC      net.HardwareAddr
	PodIP       netip.Addr
	NetnsPath   string
	GatewayAddr netip.Addr
	// PodIP6 is PodIPv6(PodIP), invalid when the pod could not get it; IPv6Err
	// says why.
	PodIP6  netip.Addr
	IPv6Err error
	// MTUProbingErr says why the pod is without TCP MTU probing
	// (netmgr.EnableTCPMTUProbing), if it is.
	MTUProbingErr error
}

// Setup wires a pod netns: a veth pair whose pod end (ifName, PodMAC) lives in
// the netns at netnsPath with podIP/32, a scope-link route to GatewayIP, a
// default route via it, and a permanent neighbor entry GatewayIP -> host-side
// veth MAC (HostMAC, set at creation so udev does not replace it). Any leftover host veth of the same sandbox (a retried ADD) is
// removed first. The pod gets its IPv6 address too (setupIPv6), unless that fails
// (Wired.IPv6Err): it is then an IPv4 pod. TCP MTU probing is turned on in the netns, if
// possible (Wired.MTUProbingErr). The host veth gets its pod guard (AttachGuard) before it is
// up, so the pod is fenced from its first packet whether or not workloadagent
// runs. Runs as root (the CNI plugin).
func Setup(sandboxID, netnsPath, ifName string, podIP netip.Addr, mtu int) (*Wired, error) {
	hostName, err := HostVethName(sandboxID)
	if err != nil {
		return nil, err
	}
	podMAC, err := PodMAC(sandboxID)
	if err != nil {
		return nil, err
	}
	hostMAC, err := HostMAC(sandboxID)
	if err != nil {
		return nil, err
	}
	ns, err := netns.GetFromPath(netnsPath)
	if err != nil {
		return nil, fmt.Errorf("open netns %s: %w", netnsPath, err)
	}
	defer ns.Close()
	nsh, err := netlink.NewHandleAt(ns)
	if err != nil {
		return nil, fmt.Errorf("netlink handle in %s: %w", netnsPath, err)
	}
	defer nsh.Close()

	if old, err := netlink.LinkByName(hostName); err == nil {
		if err := netlink.LinkDel(old); err != nil {
			return nil, fmt.Errorf("remove stale %s: %w", hostName, err)
		}
	}
	if old, err := nsh.LinkByName(ifName); err == nil {
		_ = nsh.LinkDel(old) // a half-wired pod end from an earlier attempt
	}

	veth := &netlink.Veth{
		// Both ends get a set (not kernel-random) MAC: udev leaves those alone.
		LinkAttrs:        netlink.LinkAttrs{Name: hostName, MTU: mtu, HardwareAddr: hostMAC},
		PeerName:         ifName,
		PeerHardwareAddr: podMAC,
		PeerNamespace:    netlink.NsFd(int(ns)),
	}
	if err := netlink.LinkAdd(veth); err != nil {
		return nil, fmt.Errorf("add veth %s: %w", hostName, err)
	}
	ok := false
	defer func() {
		if !ok {
			// As Teardown: the veth, which takes the pod end with it, then its guard.
			_ = netlink.LinkDel(veth)
			_ = DetachGuard(hostName)
		}
	}()

	host, err := netlink.LinkByName(hostName)
	if err != nil {
		return nil, err
	}
	// No guard, no pod: a guard that cannot be attached fails the ADD.
	if err := AttachGuard(hostName, host.Attrs().Index); err != nil {
		return nil, err
	}
	if err := netlink.LinkSetUp(host); err != nil {
		return nil, fmt.Errorf("up %s: %w", hostName, err)
	}

	pod, err := nsh.LinkByName(ifName)
	if err != nil {
		return nil, fmt.Errorf("pod end %s: %w", ifName, err)
	}
	if lo, err := nsh.LinkByName("lo"); err == nil {
		if err := nsh.LinkSetUp(lo); err != nil {
			return nil, fmt.Errorf("up lo: %w", err)
		}
	}
	addr := &netlink.Addr{IPNet: &net.IPNet{IP: podIP.AsSlice(), Mask: net.CIDRMask(32, 32)}}
	if err := nsh.AddrAdd(pod, addr); err != nil {
		return nil, fmt.Errorf("addr %v: %w", podIP, err)
	}
	if err := nsh.LinkSetUp(pod); err != nil {
		return nil, fmt.Errorf("up %s: %w", ifName, err)
	}
	gw := GatewayIP.AsSlice()
	if err := nsh.RouteAdd(&netlink.Route{
		LinkIndex: pod.Attrs().Index,
		Dst:       &net.IPNet{IP: gw, Mask: net.CIDRMask(32, 32)},
		Scope:     netlink.SCOPE_LINK,
	}); err != nil {
		return nil, fmt.Errorf("gateway route: %w", err)
	}
	if err := nsh.RouteAdd(&netlink.Route{LinkIndex: pod.Attrs().Index, Gw: gw}); err != nil {
		return nil, fmt.Errorf("default route: %w", err)
	}
	if err := nsh.NeighAdd(&netlink.Neigh{
		LinkIndex:    pod.Attrs().Index,
		Family:       netlink.FAMILY_V4,
		State:        netlink.NUD_PERMANENT,
		IP:           gw,
		HardwareAddr: host.Attrs().HardwareAddr,
	}); err != nil {
		return nil, fmt.Errorf("gateway neighbor: %w", err)
	}

	podIP6 := PodIPv6(podIP)
	ipv6Err := setupIPv6(ns, nsh, pod, podIP6, host.Attrs().HardwareAddr)
	if ipv6Err != nil {
		podIP6 = netip.Addr{}
	}

	ok = true
	return &Wired{
		HostVeth:    hostName,
		HostMAC:     host.Attrs().HardwareAddr,
		PodIfName:   ifName,
		PodMAC:      podMAC,
		PodIP:       podIP,
		NetnsPath:   netnsPath,
		GatewayAddr: GatewayIP,
		PodIP6:      podIP6,
		IPv6Err:     ipv6Err,

		MTUProbingErr: InNetns(ns, netmgr.EnableTCPMTUProbing),
	}, nil
}

// setupIPv6 gives the pod end ip/128, a default route via GatewayIP6 and a
// permanent neighbor entry for it. The address is for answers to clients of the
// IPv6 VIP; the datapath drops every other IPv6 packet of the pod, as it does
// egress that is not declared. A name with addresses of both families is still
// dialled over IPv4 first: the unique local source does not match the label of
// a global destination (RFC 6724, rule 5). On an error the address is taken
// away again.
func setupIPv6(ns netns.NsHandle, nsh *netlink.Handle, pod netlink.Link, ip netip.Addr, hostMAC net.HardwareAddr) (err error) {
	// A node with IPv6 off passes that on to new namespaces.
	sysctl := "/proc/sys/net/ipv6/conf/" + pod.Attrs().Name + "/disable_ipv6"
	if err := InNetns(ns, func() error { return os.WriteFile(sysctl, []byte("0"), 0) }); err != nil {
		return fmt.Errorf("turn IPv6 on: %w", err)
	}
	idx := pod.Attrs().Index
	host := &net.IPNet{IP: ip.AsSlice(), Mask: net.CIDRMask(128, 128)}
	// No duplicate address detection: the link has no one else.
	addr := &netlink.Addr{IPNet: host, Flags: unix.IFA_F_NODAD}
	if err := nsh.AddrAdd(pod, addr); err != nil {
		return fmt.Errorf("addr %v: %w", ip, err)
	}
	defer func() {
		if err != nil {
			_ = nsh.AddrDel(pod, addr)
		}
	}()
	gw := GatewayIP6.AsSlice()
	if err := nsh.NeighAdd(&netlink.Neigh{LinkIndex: idx, Family: netlink.FAMILY_V6, State: netlink.NUD_PERMANENT, IP: gw, HardwareAddr: hostMAC}); err != nil {
		return fmt.Errorf("IPv6 gateway neighbor: %w", err)
	}
	all := &net.IPNet{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)}
	if err := nsh.RouteAdd(&netlink.Route{LinkIndex: idx, Dst: all, Gw: gw}); err != nil {
		return fmt.Errorf("IPv6 default route: %w", err)
	}
	return nil
}

// InNetns runs f on a thread that is in ns. What f starts on other goroutines is not
// in ns; a socket it opens stays there.
func InNetns(ns netns.NsHandle, f func() error) error {
	runtime.LockOSThread()
	home, err := netns.Get()
	if err != nil {
		runtime.UnlockOSThread()
		return err
	}
	defer home.Close()
	if err := netns.Set(ns); err != nil {
		runtime.UnlockOSThread()
		return err
	}
	err = f()
	if back := netns.Set(home); back != nil {
		// The thread stays locked, so no other goroutine runs in ns.
		return errors.Join(err, fmt.Errorf("leave netns: %w", back))
	}
	runtime.UnlockOSThread()
	return err
}

// Teardown removes the sandbox's host veth (its pod end goes with it), then the
// veth's pinned pod guard: in that order, so the pod is never up without it.
// Missing is fine: DEL must be idempotent, and the netns may already be gone.
func Teardown(sandboxID string) error {
	hostName, err := HostVethName(sandboxID)
	if err != nil {
		return err
	}
	link, err := netlink.LinkByName(hostName)
	if err == nil {
		if err := netlink.LinkDel(link); err != nil {
			return err
		}
	} else if nf := (netlink.LinkNotFoundError{}); !errors.As(err, &nf) {
		return err
	}
	return DetachGuard(hostName)
}

// Check verifies the host veth exists, is up and has its pod guard (CNI CHECK).
func Check(sandboxID string) error {
	hostName, err := HostVethName(sandboxID)
	if err != nil {
		return err
	}
	link, err := netlink.LinkByName(hostName)
	if err != nil {
		return fmt.Errorf("host veth %s: %w", hostName, err)
	}
	if link.Attrs().Flags&net.FlagUp == 0 {
		return fmt.Errorf("host veth %s is down", hostName)
	}
	return CheckGuard(hostName, link.Attrs().Index)
}

// WiredSandboxes lists the links on the node once and returns a predicate:
// whether a sandbox ID has its host veth among them. It is what the plugin
// gives IPAM.Reclaim as live. The pod's IP is on the pod end of that veth pair,
// and deleting either end deletes both, so a sandbox without its host veth
// holds no pod IP on any interface. An ID that HostVethName rejects is never
// wired (Setup fails on it). Two IDs that share the 12 hex chars the name keeps
// both count as wired while that veth exists: a lease is kept, never wrongly
// freed.
func WiredSandboxes() (func(sandboxID string) bool, error) {
	links, err := netlink.LinkList()
	if err != nil {
		return nil, fmt.Errorf("list links: %w", err)
	}
	present := map[string]bool{}
	for _, l := range links {
		if name := l.Attrs().Name; IsHostVethName(name) {
			present[name] = true
		}
	}
	return func(sandboxID string) bool {
		name, err := HostVethName(sandboxID)
		return err == nil && present[name]
	}, nil
}

// LoopbackUp brings lo up in the netns at netnsPath (the "loopback" CNI plugin
// containerd runs for every pod sandbox).
func LoopbackUp(netnsPath string) error {
	ns, err := netns.GetFromPath(netnsPath)
	if err != nil {
		return fmt.Errorf("open netns %s: %w", netnsPath, err)
	}
	defer ns.Close()
	nsh, err := netlink.NewHandleAt(ns)
	if err != nil {
		return err
	}
	defer nsh.Close()
	lo, err := nsh.LinkByName("lo")
	if err != nil {
		return err
	}
	return nsh.LinkSetUp(lo)
}
