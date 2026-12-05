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

// RouteProtocol tags the host routes this package installs (rtproto 107), so
// they can be found in the kernel and pruned — after a restart the agent's
// memory is empty, but its routes are still there.
const RouteProtocol netlink.RouteProtocol = 107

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
		Protocol:  RouteProtocol,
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

// PruneHostRoutes deletes every route tagged RouteProtocol whose destination
// is not in keep, with its neighbor entry. It works from the kernel's state, so
// it also clears what an earlier run of the agent left. keep == nil removes all.
func PruneHostRoutes(keep map[netip.Addr]bool) error {
	routes, err := netlink.RouteListFiltered(netlink.FAMILY_V4, &netlink.Route{Protocol: RouteProtocol}, netlink.RT_FILTER_PROTOCOL)
	if err != nil {
		return fmt.Errorf("localport: list routes: %w", err)
	}
	var errs []error
	for _, r := range routes {
		if r.Dst == nil {
			continue
		}
		dst, ok := netip.AddrFromSlice(r.Dst.IP.To4())
		if ok && keep[dst] {
			continue
		}
		if err := netlink.RouteDel(&r); err != nil && !errors.Is(err, syscall.ESRCH) {
			errs = append(errs, fmt.Errorf("localport: delete route %v: %w", r.Dst, err))
			continue
		}
		if err := netlink.NeighDel(&netlink.Neigh{LinkIndex: r.LinkIndex, Family: netlink.FAMILY_V4, IP: r.Dst.IP}); err != nil &&
			!errors.Is(err, syscall.ENOENT) && !errors.Is(err, syscall.ENODEV) {
			errs = append(errs, fmt.Errorf("localport: delete neighbor %v: %w", r.Dst.IP, err))
		}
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
