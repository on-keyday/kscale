package localport

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"syscall"

	"github.com/vishvananda/netlink"

	"github.com/on-keyday/kscale/workload/podnet"
)

// EnsureHostRoute makes the pod of sandboxID reachable from the node: a
// /32 route to podIP over the pod's host-side veth and a permanent neighbor
// entry podIP -> the pod's MAC. The kscale CNI only routes inside the pod, so
// without this the relay could not dial the pod. Call it only for a pod whose
// egress the datapath already fences (netdp LocalReady): the route also opens
// the way back from the pod to the node's own addresses, which only the egress
// program closes. Needs CAP_NET_ADMIN in the node netns (workloadagent has it).
func EnsureHostRoute(podIP netip.Addr, sandboxID string) error {
	link, mac, err := podLink(sandboxID)
	if err != nil {
		return err
	}
	ip := net.IP(podIP.AsSlice())
	if err := netlink.RouteReplace(&netlink.Route{
		LinkIndex: link.Attrs().Index,
		Dst:       &net.IPNet{IP: ip, Mask: net.CIDRMask(32, 32)},
		Scope:     netlink.SCOPE_LINK,
	}); err != nil {
		return fmt.Errorf("localport: route %v dev %s: %w", podIP, link.Attrs().Name, err)
	}
	if err := netlink.NeighSet(&netlink.Neigh{
		LinkIndex:    link.Attrs().Index,
		Family:       netlink.FAMILY_V4,
		State:        netlink.NUD_PERMANENT,
		IP:           ip,
		HardwareAddr: mac,
	}); err != nil {
		return fmt.Errorf("localport: neighbor %v dev %s: %w", podIP, link.Attrs().Name, err)
	}
	return nil
}

// RemoveHostRoute undoes EnsureHostRoute. Entries already gone (usually with
// the veth, on CNI DEL) count as removed.
func RemoveHostRoute(podIP netip.Addr, sandboxID string) error {
	link, mac, err := podLink(sandboxID)
	var nf netlink.LinkNotFoundError
	if errors.As(err, &nf) {
		return nil // the veth is gone, and its route and neighbor with it
	}
	if err != nil {
		return err
	}
	ip := net.IP(podIP.AsSlice())
	var errs []error
	if err := netlink.RouteDel(&netlink.Route{
		LinkIndex: link.Attrs().Index,
		Dst:       &net.IPNet{IP: ip, Mask: net.CIDRMask(32, 32)},
		Scope:     netlink.SCOPE_LINK,
	}); err != nil && !errors.Is(err, syscall.ESRCH) {
		errs = append(errs, fmt.Errorf("localport: delete route %v: %w", podIP, err))
	}
	if err := netlink.NeighDel(&netlink.Neigh{
		LinkIndex: link.Attrs().Index, Family: netlink.FAMILY_V4, IP: ip, HardwareAddr: mac,
	}); err != nil && !errors.Is(err, syscall.ENOENT) {
		errs = append(errs, fmt.Errorf("localport: delete neighbor %v: %w", podIP, err))
	}
	return errors.Join(errs...)
}

func podLink(sandboxID string) (netlink.Link, net.HardwareAddr, error) {
	name, err := podnet.HostVethName(sandboxID)
	if err != nil {
		return nil, nil, err
	}
	mac, err := podnet.PodMAC(sandboxID)
	if err != nil {
		return nil, nil, err
	}
	link, err := netlink.LinkByName(name)
	if err != nil {
		return nil, nil, err
	}
	return link, mac, nil
}
