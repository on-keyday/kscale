package control

import (
	"context"
	"errors"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/on-keyday/kscale/dataplane"
	"github.com/on-keyday/kscale/l4lb/l4lbdrv"
	"github.com/on-keyday/kscale/l4lb/pathprobe"
)

// RunPathProbes measures the paths from this front to its destinations until ctx ends
// (package pathprobe), while the balancer runs. The result is in the l4lb stat; the
// balancer does not depend on it. For a driver that forwards, not the stub.
func (c *Controller) RunPathProbes(ctx context.Context) { c.probes.Run(ctx) }

// MetricsCollectors implements dataplane.MetricsCollector.
func (c *Controller) MetricsCollectors() []prometheus.Collector {
	return []prometheus.Collector{c.probes}
}

var _ dataplane.MetricsCollector = (*Controller)(nil)

// probeTargets is what the running balancer is to encapsulate to: its interface, MTU, VIP
// and destinations, the first of which is this front. (If programming a change failed, the
// kernel still has the ones before; the control plane pushes it again.) nil while it does not run or has no
// destination. The members of an l4_route are not in it.
func (c *Controller) probeTargets() (*pathprobe.Targets, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.drv == nil || len(c.dyn.Dests) < 2 {
		return nil, nil
	}
	if !c.servingV4.IsValid() {
		return nil, errors.New("no IPv4 VIP to probe; the path of the IPv6 VIP is not probed")
	}
	node := func(d l4lbdrv.DestinationEntry) pathprobe.Node {
		return pathprobe.Node{Addr: d.IPAddr, MAC: d.HardwareAddr}
	}
	t := &pathprobe.Targets{Interface: c.dyn.InterfaceName, VIP: c.servingV4, MTU: c.dyn.MTU, Self: node(c.dyn.Dests[0])}
	for _, d := range c.dyn.Dests[1:] {
		t.Dests = append(t.Dests, node(d))
	}
	return t, nil
}
