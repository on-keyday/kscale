package netservice

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/on-keyday/kscale/dpbroker"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/service/l4route"
	"github.com/on-keyday/kscale/workload"
)

type containerDTO = pbaccess.ResourceContainerActionGetResponseDTO

// Placement is where the containers that connectors name are declared to run.
type Placement struct {
	Containers []*containerDTO
	// Nodes is the CommonNames of the workload nodes a container's node selector
	// can pick: the declared ones, the connected ones, and those that were
	// connected until a moment ago. A node that is missing here is not in the
	// pool at all, while one that is away is held for a moment by the l4_route
	// loop, so a node must not drop out as soon as its agent disconnects.
	Nodes []string
}

// noWorkloadNode is the member of a derived pool whose container's selector picks
// no known node. It never resolves. With it the route exists, as a route to a
// node that is away does: a control plane that just started then holds its push
// instead of taking the port away from the l4lbs. (It cannot wait for a node that
// is neither declared nor connected while it knows another one.)
const noWorkloadNode = "workload/*"

// backends is a service's connected connectors.
type backends struct {
	nodes      []string // node selectors, in connector-name order
	containers []containerBackend
}

type containerBackend struct {
	name string
	item *containerDTO // nil: not declared
}

func connectedBackends(conns []*connectorDTO, containers []*containerDTO) map[string]backends {
	byName := map[string]*containerDTO{}
	for _, c := range containers {
		byName[c.Name] = c
	}
	sorted := slices.Clone(conns)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })
	out := map[string]backends{}
	for _, c := range sorted {
		if !IsConnected(c.State) {
			continue
		}
		b := out[c.Service]
		if c.Node != "" {
			b.nodes = append(b.nodes, c.Node)
		}
		if c.Container != "" {
			b.containers = append(b.containers, containerBackend{c.Container, byName[c.Container]})
		}
		out[c.Service] = b
	}
	return out
}

func (b backends) empty() bool { return len(b.nodes) == 0 && len(b.containers) == 0 }

// CheckContainer reports why a container cannot be the backend of port
// (canonical "proto:port"): the datapath steers a port of the VIP only to a
// pod-network container that declares it, and by declaring it the container's
// owner agreed to receive it.
func CheckContainer(c *containerDTO, port string) error {
	if c.Network != workload.NetworkPod {
		return fmt.Errorf("container %q is not on the pod network: name its node instead", c.Name)
	}
	proto, num, err := l4route.ParsePort(port)
	if err != nil {
		return err
	}
	own, err := workload.ParsePorts(c.Ports)
	if err != nil {
		return fmt.Errorf("container %q: %w", c.Name, err)
	}
	if !slices.Contains(own, workload.Port{Proto: proto, Port: num}) {
		return fmt.Errorf("container %q does not declare port %s (it declares %v)", c.Name, port, c.Ports)
	}
	return nil
}

func (c containerBackend) check(port string) error {
	if c.item == nil {
		return fmt.Errorf("container %q is not declared", c.name)
	}
	return CheckContainer(c.item, port)
}

// on is the known workload nodes the node selector of c picks, sorted.
func (pl Placement) on(c *containerDTO) []string {
	var out []string
	for _, cn := range pl.Nodes {
		if dpbroker.MatchSelector(c.Node, "workload", cn) > 0 {
			out = append(out, cn)
		}
	}
	sort.Strings(out)
	return out
}

// Contested names, per workload node c is declared on, another pod-network
// container that declares port there ("<container> on <node>"). The datapath gives
// the port to one of them, whichever a connector names.
func (pl Placement) Contested(c *containerDTO, port string) []string {
	var out []string
	for _, o := range pl.Containers {
		if o.Name == c.Name || CheckContainer(o, port) != nil {
			continue
		}
		for _, cn := range pl.on(c) {
			if dpbroker.MatchSelector(o.Node, "workload", cn) > 0 {
				out = append(out, o.Name+" on "+cn)
			}
		}
	}
	sort.Strings(out)
	return out
}

// contest is a port of a service that a connected container shares with another
// container on a node (Contested).
type contest struct{ service, container, port, other string }

func contests(services []*serviceDTO, conns []*connectorDTO, pl Placement) map[contest]bool {
	out := map[contest]bool{}
	connected := connectedBackends(conns, pl.Containers)
	for _, s := range services {
		ports, err := ParsePorts(s.Ports)
		if err != nil {
			continue
		}
		for _, c := range connected[s.Name].containers {
			for _, p := range ports {
				if c.check(p) != nil {
					continue
				}
				for _, other := range pl.Contested(c.item, p) {
					out[contest{s.Name, c.name, p, other}] = true
				}
			}
		}
	}
	return out
}

// CheckContainerApply refuses the declaration next if, with it, a container that a
// connector connects shares a port of its service with another container on a node:
// next is the one connected, or the other one. A node known to neither store yet can
// still bring the two together later; net_service diff reports that. What is contested
// already is no reason to refuse, so that both containers can still be updated.
func CheckContainerApply(services []*serviceDTO, conns []*connectorDTO, pl Placement, next *containerDTO) error {
	after := Placement{Nodes: pl.Nodes, Containers: []*containerDTO{next}}
	for _, c := range pl.Containers {
		if c.Name != next.Name {
			after.Containers = append(after.Containers, c)
		}
	}
	before := contests(services, conns, pl)
	var added []string
	for c := range contests(services, conns, after) {
		if !before[c] {
			added = append(added, fmt.Sprintf("port %s of net_service %q goes to container %q by a connector, and is also declared by %s", c.port, c.service, c.container, c.other))
		}
	}
	if len(added) == 0 {
		return nil
	}
	sort.Strings(added)
	return fmt.Errorf("%s: only one of them gets it there, whichever is connected (cut the connector first, or use another port or node)", strings.Join(added, "; "))
}

// names reports whether a connector names the machine of the workload node cn:
// by that agent, or by its net agent, which has the same address.
func (b backends) names(cn string) bool {
	return slices.ContainsFunc(b.nodes, func(sel string) bool {
		return dpbroker.MatchSelector(sel, "workload", cn) > 0 ||
			dpbroker.MatchSelector(sel, "net", strings.Replace(cn, ".workload.", ".net.", 1)) > 0
	})
}

// opened is the ports of s to open in its router ACL: those with a named node, or
// with a declared container that has the port and is declared on a known workload
// node. unplaced is the ports that only lack such a node.
func (b backends) opened(s *serviceDTO, pl Placement) (open, unplaced []string) {
	if b.empty() {
		return nil, nil
	}
	for _, p := range openPorts(s) {
		served, declared := len(b.nodes) > 0, false
		for _, c := range b.containers {
			if c.check(p) == nil {
				declared = true
				served = served || len(pl.on(c.item)) > 0
			}
		}
		switch {
		case served:
			open = append(open, p)
		case declared:
			unplaced = append(unplaced, p)
		}
	}
	return open, unplaced
}

// members is the pool of port: the named nodes, then the nodes of the containers
// that have it. Whether a container is up there is not judged here, nor is the
// pool cut to l4route.MaxNodes for them: l4route.Resolve does both, so that a node
// where the container is down takes no place.
func (b backends) members(port string, pl Placement) (out, problems []string) {
	out = slices.Clone(b.nodes)
	for _, c := range b.containers {
		if err := c.check(port); err != nil {
			problems = append(problems, fmt.Sprintf("%v: not a backend", err))
			continue
		}
		on := pl.on(c.item)
		if len(on) == 0 {
			problems = append(problems, fmt.Sprintf("container %q: its node selector %q picks no declared or connected workload node", c.name, c.item.Node))
			on = []string{noWorkloadNode}
		}
		if other := pl.Contested(c.item, port); len(other) > 0 {
			problems = append(problems, fmt.Sprintf("container %q: the port is also declared by %s: only one of them gets it there", c.name, strings.Join(other, ", ")))
		}
		for _, cn := range on {
			// One whose net agent is named is added too: that agent may be away.
			// l4route.Resolve takes the two as one member when both resolve.
			named := slices.ContainsFunc(b.nodes, func(sel string) bool { return dpbroker.MatchSelector(sel, "workload", cn) > 0 })
			if !slices.Contains(out, cn) && !named {
				out = append(out, cn)
			}
		}
	}
	return out, problems
}
