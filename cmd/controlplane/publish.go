package main

import (
	"sync"

	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/reconcile"
	"github.com/on-keyday/kscale/service/connector"
	"github.com/on-keyday/kscale/service/l4route"
	"github.com/on-keyday/kscale/service/netservice"
	"github.com/on-keyday/kscale/service/openport"
	"github.com/on-keyday/kscale/service/vip"
)

// sharePortTable makes the applies of the five resources, which are over stores, check
// what they put together in the l4lbs' port table, under one lock: each checks the
// others' stores before it stores, and two at once could both pass.
func sharePortTable(stores *desiredStores, openPorts *openport.Service, l4Routes *l4route.Service, netServices *netservice.Service, connectors *connector.Service, vips *vip.Handlers) {
	lock := &sync.Mutex{}
	openPorts.Lock, l4Routes.Lock, netServices.Lock, connectors.Lock, vips.Lock = lock, lock, lock, lock, lock
	claimed := func() []*pbaccess.ResourceL4RouteActionGetResponseDTO {
		return netservice.Claims(stores.netService.Desired())
	}
	table := func() l4route.PortTable {
		return l4route.PortTable{
			Routes: append(claimed(), stores.l4Route.Desired()...),
			ACLs:   stores.openPort.Desired(), Filtered: stores.vip.Filtered(),
		}
	}
	l4Routes.Claimed, l4Routes.Table, netServices.Table = claimed, table, table
	openPorts.CheckTable = func(after []*pbaccess.ResourceOpenPortActionGetResponseDTO) error {
		before := table()
		t := before
		t.ACLs = after
		return t.Check(before)
	}
	vips.CheckTable = func() error {
		before := table()
		t := before
		t.Filtered = true
		return t.Check(before)
	}
}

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
