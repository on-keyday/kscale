package l4route

import (
	"fmt"

	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/service/openport"
)

// PortTable is the declarations whose ports share the l4lbs' port table
// (l4lbdrv.ValidatePortTable). An l4lb refuses a set of routes, or a port filter, with
// which it would not fit: it takes of it only what adds no port (nothing, if it has none of
// that kind yet), a port that has just got a source policy may still be open, and node_run
// does not start it.
type PortTable struct {
	// Routes are the l4_routes and the net_services' ports (netservice.Claims), also those
	// that take no room now, without a connected connector or a node that resolves: they do
	// as soon as one comes, which nothing checks or could refuse.
	Routes []*pbaccess.ResourceL4RouteActionGetResponseDTO
	// ACLs are the open_ports, whose ports the port filter lets through.
	ACLs []*pbaccess.ResourceOpenPortActionGetResponseDTO
	// Filtered: a VIP has port_filter on. Without one the ACLs take no room.
	Filtered bool
}

// ports is the (proto, port)s that take room. One limited to a source counts also when
// only an IPv6 VIP is filtered, although it is not let through there.
func (t PortTable) ports() map[string]bool {
	seen := map[string]bool{}
	for _, r := range t.Routes {
		seen[portKey(r.Port)] = true
	}
	if t.Filtered {
		for _, a := range t.ACLs {
			ports, err := openport.ParsePorts(a.Ports)
			if err != nil {
				continue // the filter leaves the ACL out
			}
			for _, p := range ports {
				if p.Protocol == "tcp" || p.Protocol == "udp" {
					seen[fmt.Sprintf("%s:%d", p.Protocol, p.Port)] = true
				}
			}
		}
	}
	return seen
}

// Check refuses the declarations t in place of before when the l4lbs cannot hold their
// ports. A change that adds no port is let through: the declarations of an older control
// plane, which did not check, may be past the limit, and must still be repaired and
// restricted.
func (t PortTable) Check(before PortTable) error {
	ports, had := t.ports(), before.ports()
	if len(ports) <= MaxRoutes {
		return nil
	}
	adds := false
	for p := range ports {
		adds = adds || !had[p]
	}
	if !adds {
		return nil
	}
	if !t.Filtered {
		return fmt.Errorf("%d ports in l4_routes and net_services, connected or not: the l4lb takes at most %d", len(ports), MaxRoutes)
	}
	return fmt.Errorf("%d ports in l4_routes, net_services (connected or not) and, because a vip has port_filter on, open_ports: the l4lb takes at most %d together", len(ports), MaxRoutes)
}
