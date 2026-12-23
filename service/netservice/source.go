package netservice

import (
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/on-keyday/kscale/dpbroker"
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
	// Containers is what the connectors' containers are looked up in. Optional:
	// without it no container is a backend.
	Containers Store[*containerDTO]

	mu    sync.Mutex
	named map[string]bool // ACLs a service has opened ports in, in this process
}

// Desired is the merged ACL set (ACLs), plus an empty entry for each ACL a
// service named before and nothing names now.
func (a *ACLSource) Desired() []*aclDTO {
	services, conns := a.Services.Desired(), a.Connectors.Desired()
	containers := desired(a.Containers)
	out := ACLs(a.OpenPorts.Desired(), services, conns, containers)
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
	connected := connectedBackends(conns, containers)
	for _, s := range services {
		if s.AclName != "" && len(connected[s.Name].opened(s)) > 0 {
			a.named[s.AclName] = true
		}
	}
	if added {
		sort.Slice(out, func(i, j int) bool { return out[i].AclName < out[j].AclName })
	}
	return out
}

// OnChange fires f on a change to any of the stores; on one to the containers
// only when it changes the ACL set, for f pushes to the routers and most container
// changes (an image) are nothing to them.
func (a *ACLSource) OnChange(f func()) {
	f = onContainerChange(a.Containers, a.fingerprint, f)
	a.OpenPorts.OnChange(f)
	a.Services.OnChange(f)
	a.Connectors.OnChange(f)
}

// onContainerChange calls f on a change to containers after which fingerprint is
// not what it was at the last change to any store. The function it returns is f,
// to register with the other stores.
func onContainerChange(containers Store[*containerDTO], fingerprint func() string, f func()) func() {
	if containers == nil {
		return f
	}
	var mu sync.Mutex
	last := fingerprint()
	changed := func() bool {
		mu.Lock()
		defer mu.Unlock()
		now := fingerprint()
		was := last
		last = now
		return now != was
	}
	containers.OnChange(func() {
		if changed() {
			f()
		}
	})
	return func() { changed(); f() }
}

func (a *ACLSource) fingerprint() string {
	var b strings.Builder
	for _, x := range a.Desired() {
		fmt.Fprintf(&b, "%s%q;", x.AclName, x.Ports)
	}
	return b.String()
}

// Generation is the newest of the stores' generations (all come from
// desiredstate.NextGeneration, so they compare): an apply to any of them
// confirms against the push it caused.
func (a *ACLSource) Generation() uint64 {
	return max(a.OpenPorts.Generation(), a.Services.Generation(), a.Connectors.Generation(), generation(a.Containers))
}

// RouteSource is the l4_route reconcile loop's input with the services' routes
// merged in (Routes).
type RouteSource struct {
	Routes     Store[*routeDTO]
	Services   Store[*serviceDTO]
	Connectors Store[*connectorDTO]
	// Containers and Nodes give the pools of the connectors that name a container
	// (Placement). Optional: without them no container is a backend.
	Containers Store[*containerDTO]
	Nodes      func() []string
}

// Placement is the containers and nodes as they are now.
func (r *RouteSource) Placement() Placement {
	pl := Placement{Containers: desired(r.Containers)}
	if r.Nodes != nil {
		pl.Nodes = r.Nodes()
	}
	return pl
}

// Follows reports whether the workload node cn is a member of the pool of
// (proto, port) only through a connector that names a container: no connected
// connector of the service names its machine.
func (r *RouteSource) Follows(cn, proto string, port uint16) bool {
	p := fmt.Sprintf("%s:%d", proto, port)
	connected := connectedBackends(r.Connectors.Desired(), desired(r.Containers))
	for _, s := range r.Services.Desired() {
		if ports, err := ParsePorts(s.Ports); err != nil || !contains(ports, p) {
			continue
		}
		b := connected[s.Name]
		if b.names(cn) {
			return false
		}
		for _, c := range b.containers {
			if c.check(p) == nil && dpbroker.MatchSelector(c.item.Node, "workload", cn) > 0 {
				return true
			}
		}
	}
	return false
}

// desired and generation read a store that may be absent.
func desired[T any](s Store[T]) []T {
	if s == nil {
		return nil
	}
	return s.Desired()
}

func generation[T any](s Store[T]) uint64 {
	if s == nil {
		return 0
	}
	return s.Generation()
}

// Desired is the merged route set; what Routes leaves out is net_service diff's
// to report.
func (r *RouteSource) Desired() []*routeDTO {
	out, _ := Routes(r.Routes.Desired(), r.Services.Desired(), r.Connectors.Desired(), r.Placement())
	return out
}

// OnChange fires f on a change to any of the stores; on one to the containers
// only when it changes the routes, for an apply waits until f has pushed them to
// the l4lbs. A change of Nodes fires nothing: the l4_route loop reads the set on its tick and on every connect.
func (r *RouteSource) OnChange(f func()) {
	f = onContainerChange(r.Containers, r.fingerprint, f)
	r.Routes.OnChange(f)
	r.Services.OnChange(f)
	r.Connectors.OnChange(f)
}

func (r *RouteSource) fingerprint() string {
	var out []string
	for _, x := range r.Desired() {
		out = append(out, fmt.Sprintf("%s %s %q %q", x.Name, x.Port, x.Node, x.Nodes))
	}
	sort.Strings(out) // the l4_route store lists in no order
	return strings.Join(out, ";")
}

// Generation is the newest of the stores' generations.
func (r *RouteSource) Generation() uint64 {
	return max(r.Routes.Generation(), r.Services.Generation(), r.Connectors.Generation(), generation(r.Containers))
}
