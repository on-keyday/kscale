package main

import (
	"github.com/on-keyday/kscale/reconcile"
	"github.com/on-keyday/kscale/service/netservice"
)

// publishSources is what the open_port loop (acls) and the l4_route loop (routes) read:
// their own resource with the net_services and connectors merged in. A connector's
// container can be on the workload nodes among known (common_name -> dp_type: declared
// or connected) and on one that ready still remembers, whose agent may only be
// reconnecting. Both read the same nodes, so that a port is open while it has a route.
// It also tells ready which nodes are in a pool only through a container.
func publishSources(stores *desiredStores, known func() map[string]string, ready *reconcile.PortReadiness) (acls *netservice.ACLSource, routes *netservice.RouteSource) {
	workloadNodes := func() []string {
		out := ready.WorkloadNodes()
		seen := map[string]bool{}
		for _, cn := range out {
			seen[cn] = true
		}
		for cn, dpType := range known() {
			if dpType == "workload" && !seen[cn] {
				out = append(out, cn)
			}
		}
		return out
	}
	acls = &netservice.ACLSource{
		OpenPorts: stores.openPort, Services: stores.netService, Connectors: stores.connector,
		Containers: stores.container, Nodes: workloadNodes,
	}
	routes = &netservice.RouteSource{
		Routes: stores.l4Route, Services: stores.netService, Connectors: stores.connector,
		Containers: stores.container, Nodes: workloadNodes,
	}
	ready.Follows = routes.Follows
	return acls, routes
}
