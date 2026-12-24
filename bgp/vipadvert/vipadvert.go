// Package vipadvert decides which VIP routes one l4lb node announces over BGP
// to the router in front of it, and hands them to its speaker.
//
// Every l4lb node runs its own speaker and announces VIP/32 (IPv4) or VIP/128
// (IPv6) with its own address of that family as the next hop, and only while its
// balancer can carry that VIP. The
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
	"strings"

	"github.com/on-keyday/kscale/bgp/speaker"
)

// Health is what the node observes about its own balancer.
type Health struct {
	// Running: the balancer's XDP program is attached and forwarding.
	Running bool
	// NotRunning is why Running is false, for LeftOut; "": the balancer was not
	// started, or is being stopped.
	NotRunning string
	// Serving: the VIPs the balancer has programmed, of both families.
	Serving []netip.Addr
	// DropsUndeclaredPorts (IPv4 VIPs) and DropsUndeclaredPorts6 (IPv6 VIPs):
	// the balancer drops VIP traffic to every proto:port that is not declared;
	// it has one switch per family. A VIP route sends every port of the VIP to
	// the node, so without this the route would open ports a router ACL keeps
	// closed today; no route of the family is announced until it holds. It is
	// about TCP and UDP. ICMP and ICMPv6 have rules of their own in lb.c. Any
	// other protocol, and what has its ports behind an IPv6 extension header,
	// the balancer drops for an IPv6 VIP; for an IPv4 VIP, any other protocol
	// and packets with IP options go to the node's kernel, which this does not
	// cover.
	DropsUndeclaredPorts  bool
	DropsUndeclaredPorts6 bool
}

// Input is everything one node's decision depends on.
type Input struct {
	// VIPs is the desired VIP set (the vip resource).
	VIPs []netip.Addr
	// NextHop (IPv4) and NextHop6 (global IPv6) are the node's addresses on the
	// segment it shares with the router: where the router should send the traffic
	// of that family's VIPs. Without one, only that family is left out.
	NextHop  netip.Addr
	NextHop6 netip.Addr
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

// SessionHoldsRoutes, in the node's bgp_session stat, says that the router may still
// have routes of the node from before a restart of its agent, which the node does
// not list as announced: End-of-RIB, which clears them, is not sent yet. The control
// plane looks for it, like ReasonDrained.
const SessionHoldsRoutes = "the router may still hold routes from before a restart"

// FamilyOf is the family a VIP is announced in; false for an IPv4-mapped IPv6
// address, which no route is announced for.
func FamilyOf(vip netip.Addr) (speaker.Family, bool) {
	switch {
	case vip.Is4():
		return speaker.IPv4Unicast, true
	case vip.Is6() && !vip.Is4In6():
		return speaker.IPv6Unicast, true
	}
	return 0, false
}

// allVIPs starts the LeftOut entry about every VIP.
const allVIPs = "all VIPs: "

// familyVIPs starts the one about every VIP of a family.
func familyVIPs(name string) string { return "all " + name + " VIPs: " }

// LeavesOut reports whether the LeftOut entry s says that the node cannot announce
// vip: it is about that VIP, its family or every VIP, and the reason is not that
// the node is drained. The control plane reads the entries in the node's stats,
// those of older agents too: keep the form.
func LeavesOut(s string, vip netip.Addr) bool {
	if strings.HasPrefix(s, allVIPs) {
		return s != allVIPs+ReasonDrained
	}
	if strings.HasPrefix(s, vip.String()+": ") {
		return true
	}
	f, ok := FamilyOf(vip)
	return ok && (f == speaker.IPv4Unicast && strings.HasPrefix(s, familyVIPs("IPv4")) ||
		f == speaker.IPv6Unicast && strings.HasPrefix(s, familyVIPs("IPv6")))
}

// Decide computes the node's routes. It announces VIP/32 or VIP/128 for each
// desired VIP the balancer serves, and nothing at all when the node is drained
// or the balancer is not running. Each family stands on its own: when the
// balancer does not drop the undeclared ports of one, or the node has no next
// hop for it, only the VIPs of that family are left out.
func Decide(in Input) Decision {
	var d Decision
	all := func(reason string) Decision {
		if len(in.VIPs) > 0 {
			d.LeftOut = []string{allVIPs + reason}
		}
		return d
	}
	switch {
	case in.Drain:
		return all(ReasonDrained)
	case !in.Health.Running:
		if in.Health.NotRunning != "" {
			return all(in.Health.NotRunning)
		}
		return all("balancer is not running")
	}
	serving := map[netip.Addr]bool{}
	for _, v := range in.Health.Serving {
		serving[v] = true
	}
	vips := slices.Clone(in.VIPs)
	slices.SortFunc(vips, netip.Addr.Compare)
	vips = slices.Compact(vips)
	for _, f := range []struct {
		family  speaker.Family
		name    string
		nextHop netip.Addr
		drops   bool
	}{
		{speaker.IPv4Unicast, "IPv4", in.NextHop, in.Health.DropsUndeclaredPorts},
		{speaker.IPv6Unicast, "IPv6", in.NextHop6, in.Health.DropsUndeclaredPorts6},
	} {
		var mine []netip.Addr
		for _, v := range vips {
			if vf, ok := FamilyOf(v); ok && vf == f.family {
				mine = append(mine, v)
			}
		}
		if len(mine) == 0 {
			continue
		}
		family := func(reason string) {
			d.LeftOut = append(d.LeftOut, familyVIPs(f.name)+reason)
		}
		if !f.nextHop.IsValid() {
			family("the node has no " + f.name + " next hop (an address on the bound interface)")
			continue
		}
		if err := speaker.CheckNextHop(f.family, f.nextHop); err != nil {
			family(err.Error())
			continue
		}
		if !f.drops {
			family("balancer does not drop undeclared ports (a route to the VIP would expose every port)")
			continue
		}
		for _, v := range mine {
			if !serving[v] {
				d.LeftOut = append(d.LeftOut, fmt.Sprintf("%v: not programmed in the balancer", v))
				continue
			}
			d.Routes = append(d.Routes, speaker.Route{
				Prefix:  netip.PrefixFrom(v, v.BitLen()),
				NextHop: f.nextHop,
				MED:     in.MED,
			})
		}
	}
	for _, v := range vips {
		if _, ok := FamilyOf(v); !ok {
			d.LeftOut = append(d.LeftOut, fmt.Sprintf("%v: neither an IPv4 nor an IPv6 address (IPv4-mapped)", v))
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
