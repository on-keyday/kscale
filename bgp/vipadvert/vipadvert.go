// Package vipadvert decides which VIP routes one l4lb node announces over BGP
// to the router in front of it, and hands them to its speaker.
//
// Every l4lb node runs its own speaker and announces VIP/32 with its own
// address as the next hop, and only while its balancer can carry that VIP. The
// router learns one path per healthy node: with equal MEDs it spreads flows
// over all of them (ECMP), with distinct MEDs it uses the lowest and keeps the
// others as installed backups (active / standby). A node that stops, or whose
// session drops, loses its paths at the router without anyone else acting;
// a node whose agent restarts while its data plane keeps forwarding keeps
// them over the restart by graceful restart (see the l4lb's bgp.go).
package vipadvert

import (
	"fmt"
	"net/netip"
	"slices"

	"github.com/on-keyday/kscale/bgp/speaker"
)

// Health is what the node observes about its own balancer.
type Health struct {
	// Running: the balancer's XDP program is attached and forwarding.
	Running bool
	// Serving: the VIPs the balancer has programmed.
	Serving []netip.Addr
	// DropsUndeclaredPorts: the balancer drops VIP traffic to every proto:port
	// that is not declared. A VIP/32 route sends every port of the VIP to the
	// node, so without this the route would open ports a router ACL keeps
	// closed today; no route is announced until it holds.
	DropsUndeclaredPorts bool
}

// Input is everything one node's decision depends on.
type Input struct {
	// VIPs is the desired VIP set (the vip resource).
	VIPs []netip.Addr
	// NextHop is the node's IPv4 address on the segment it shares with the
	// router: where the router should send VIP traffic.
	NextHop netip.Addr
	// MED is put on every route. Equal on every node: ECMP. Distinct: the
	// lowest is active, the rest standby.
	MED uint32
	// Drain: the operator asked this node to stop attracting VIP traffic.
	Drain  bool
	Health Health
}

// Decision is the routes to announce, and why each VIP that is not announced
// was left out.
type Decision struct {
	Routes  []speaker.Route
	LeftOut []string
}

// ReasonDrained is the reason in LeftOut of a drained node. The control plane looks
// for it in the node's stats (reconcile.NodeDrains): keep the text.
const ReasonDrained = "node is drained"

// Decide computes the node's routes. It announces VIP/32 for each desired IPv4
// VIP the balancer serves, and nothing at all when the node is drained, the
// balancer is not running or does not drop undeclared ports, or the next hop
// is not IPv4.
func Decide(in Input) Decision {
	var d Decision
	all := func(reason string) Decision {
		if len(in.VIPs) > 0 {
			d.LeftOut = []string{"all VIPs: " + reason}
		}
		return d
	}
	switch {
	case !in.NextHop.Is4():
		return all(fmt.Sprintf("next hop %v is not an IPv4 address", in.NextHop))
	case in.Drain:
		return all(ReasonDrained)
	case !in.Health.Running:
		return all("balancer is not running")
	case !in.Health.DropsUndeclaredPorts:
		return all("balancer does not drop undeclared ports (a VIP/32 route would expose every port)")
	}
	serving := map[netip.Addr]bool{}
	for _, v := range in.Health.Serving {
		serving[v] = true
	}
	vips := slices.Clone(in.VIPs)
	slices.SortFunc(vips, netip.Addr.Compare)
	vips = slices.Compact(vips)
	for _, v := range vips {
		switch {
		case !v.Is4():
			d.LeftOut = append(d.LeftOut, fmt.Sprintf("%v: not IPv4", v))
		case !serving[v]:
			d.LeftOut = append(d.LeftOut, fmt.Sprintf("%v: not programmed in the balancer", v))
		default:
			d.Routes = append(d.Routes, speaker.Route{
				Prefix:  netip.PrefixFrom(v, 32),
				NextHop: in.NextHop,
				MED:     in.MED,
			})
		}
	}
	return d
}

// Apply decides and hands the routes to sp, which announces them and withdraws
// the ones it announced before and are no longer decided.
func Apply(sp *speaker.Speaker, in Input) (Decision, error) {
	d := Decide(in)
	return d, sp.SetRoutes(d.Routes)
}
