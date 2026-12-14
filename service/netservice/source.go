package netservice

import (
	"sort"
	"sync"
)

// Store is a desired-state store as the reconcile loops read it.
type Store[T any] interface {
	Desired() []T
	OnChange(func())
	Generation() uint64
}

// ACLSource is the open_port reconcile loop's input with the services merged in
// (ACLs): reconcile.OpenPort and the open_port diff read it in place of the
// open_port store, so the router is pushed one set per ACL.
//
// An ACL a service has opened ports in keeps being pushed after the derivation
// stops naming it (with no port, unless open_port lists it again), so deleting
// the connectors and then the service closes its ports even if the push made
// while it was still named failed. This memory is the CP process's own: after a
// restart only the ACLs declared then are pushed (an open_port ACL dropped from
// desired is, as before, left on the router as it was). It is also written when
// a diff reads the set: that only records what the next push sends anyway.
type ACLSource struct {
	OpenPorts  Store[*aclDTO]
	Services   Store[*serviceDTO]
	Connectors Store[*connectorDTO]

	mu    sync.Mutex
	named map[string]bool // ACLs a service has opened ports in, in this process
}

// Desired is the merged ACL set (ACLs), plus an empty entry for each ACL a
// service named before and nothing names now.
func (a *ACLSource) Desired() []*aclDTO {
	services, conns := a.Services.Desired(), a.Connectors.Desired()
	out := ACLs(a.OpenPorts.Desired(), services, conns)
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.named == nil {
		a.named = map[string]bool{}
	}
	have := map[string]bool{}
	for _, x := range out {
		have[x.AclName] = true
	}
	added := false
	for n := range a.named {
		if !have[n] {
			out = append(out, &aclDTO{AclName: n, Ports: []string{}})
			added = true
		}
	}
	connected := connectedNodes(conns)
	for _, s := range services {
		if s.AclName != "" && len(connected[s.Name]) > 0 && len(openPorts(s)) > 0 {
			a.named[s.AclName] = true
		}
	}
	if added {
		sort.Slice(out, func(i, j int) bool { return out[i].AclName < out[j].AclName })
	}
	return out
}

// OnChange fires f on a change to any of the three stores.
func (a *ACLSource) OnChange(f func()) {
	a.OpenPorts.OnChange(f)
	a.Services.OnChange(f)
	a.Connectors.OnChange(f)
}

// Generation is the newest of the three stores' generations (all come from
// desiredstate.NextGeneration, so they compare): an apply to any of them
// confirms against the push it caused.
func (a *ACLSource) Generation() uint64 {
	return max(a.OpenPorts.Generation(), a.Services.Generation(), a.Connectors.Generation())
}

// RouteSource is the l4_route reconcile loop's input with the services' routes
// merged in (Routes).
type RouteSource struct {
	Routes     Store[*routeDTO]
	Services   Store[*serviceDTO]
	Connectors Store[*connectorDTO]
}

// Desired is the merged route set; what Routes leaves out is net_service diff's
// to report.
func (r *RouteSource) Desired() []*routeDTO {
	out, _ := Routes(r.Routes.Desired(), r.Services.Desired(), r.Connectors.Desired())
	return out
}

// OnChange fires f on a change to any of the three stores.
func (r *RouteSource) OnChange(f func()) {
	r.Routes.OnChange(f)
	r.Services.OnChange(f)
	r.Connectors.OnChange(f)
}

// Generation is the newest of the three stores' generations.
func (r *RouteSource) Generation() uint64 {
	return max(r.Routes.Generation(), r.Services.Generation(), r.Connectors.Generation())
}
