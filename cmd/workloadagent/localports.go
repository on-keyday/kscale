package main

import (
	"fmt"
	"log/slog"
	"net/netip"

	"github.com/vishvananda/netlink"

	"github.com/on-keyday/kscale/workload"
	"github.com/on-keyday/kscale/workload/localport"
)

// localTargets picks the endpoints whose local_ports may be published: only a
// pod the datapath already fences (ready returns nil) gets a host route and a
// relay. The rest are reported, not published (fail closed). Endpoints without
// local_ports are neither.
func localTargets(eps []workload.Endpoint, ready func(sandboxID string) error) (targets []localport.Target, skipped []error) {
	for _, ep := range eps {
		if len(ep.LocalPorts) == 0 {
			continue
		}
		if err := ready(ep.SandboxID); err != nil {
			skipped = append(skipped, fmt.Errorf("%s: local_ports not published: %w", ep.Name, err))
			continue
		}
		targets = append(targets, localport.Target{Name: ep.Name, PodIP: ep.PodIP, Ports: ep.LocalPorts})
	}
	return targets, skipped
}

// skipEndpointSync is true when the engine could not read the runtime at all:
// pushing that as "no endpoints" would unpublish every local port (and, before
// the veth-based fence, unfence every pod) until the next converge.
func skipEndpointSync(eps []workload.Endpoint, err error) bool {
	return err != nil && len(eps) == 0
}

// localSync keeps the host routes and the loopback relay in step with the
// fenced endpoints. Called from endpointSync.run, after the datapath sync.
// Routes are reconciled from the kernel (tagged localport.RouteProtocol), not
// from memory, so a restarted agent prunes what the last run left.
type localSync struct {
	relay  *localport.Manager
	logger *slog.Logger
	last   string
}

func newLocalSync(logger *slog.Logger) *localSync {
	return &localSync{relay: localport.New(logger), logger: logger}
}

func (l *localSync) run(eps []workload.Endpoint, ready func(sandboxID string) error) {
	targets, skipped := localTargets(eps, ready)
	for _, err := range skipped {
		l.logger.Warn("localport: not published", "error", err)
	}
	sandboxOf := map[string]string{} // endpoint name -> sandbox ID
	for _, ep := range eps {
		sandboxOf[ep.Name] = ep.SandboxID
	}
	keep := map[netip.Addr]bool{}
	routed := make([]localport.Target, 0, len(targets))
	for _, t := range targets {
		if err := localport.EnsureHostRoute(t.PodIP, sandboxOf[t.Name]); err != nil {
			l.logger.Warn("localport: host route", "container", t.Name, "error", err)
			continue
		}
		keep[t.PodIP] = true
		routed = append(routed, t)
	}
	if err := localport.PruneHostRoutes(keep); err != nil {
		l.logger.Warn("localport: prune host routes", "error", err)
	}
	if err := l.relay.Set(routed); err != nil {
		l.logger.Warn("localport: relay", "error", err)
	}
	if cur := fmt.Sprint(l.relay.Listening()); cur != l.last {
		l.logger.Info("localport: published ports", "ports", l.relay.Listening())
		l.last = cur
	}
}

// close stops the relay and removes the host routes: the egress fence (tcx
// links, not pinned) goes away with the agent, and a route without the fence
// would let the pod reach the node.
func (l *localSync) close() {
	_ = l.relay.Close()
	if err := localport.PruneHostRoutes(nil); err != nil {
		l.logger.Warn("localport: remove host routes", "error", err)
	}
}

// nodeIPv4Addrs lists the node's own IPv4 addresses (every interface, loopback
// and VIPs included): the only destinations a local_ports reply may have.
func nodeIPv4Addrs() ([]netip.Addr, error) {
	list, err := netlink.AddrList(nil, netlink.FAMILY_V4)
	if err != nil {
		return nil, err
	}
	out := make([]netip.Addr, 0, len(list))
	for _, a := range list {
		if ip, ok := netip.AddrFromSlice(a.IP.To4()); ok {
			out = append(out, ip)
		}
	}
	return out, nil
}
