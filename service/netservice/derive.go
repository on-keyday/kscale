// Package netservice is the net_service resource and the derivation that turns
// net_services and their connectors into the router ACL (merged into open_port's
// ACLs) and the l4lb port table (merged into the l4_routes). A net_service names
// what is published (router ACL, ports); each connector names one backend, a node
// or a container, and whether it is connected or cut. A service's ports are open,
// and routed to the pool of its connected backends' nodes, while at least one
// connector is connected (backends.go: the nodes of a container).
package netservice

import (
	"context"
	"fmt"
	"io"
	"sort"

	"github.com/on-keyday/kscale/access"
	"github.com/on-keyday/kscale/access/audit"
	"github.com/on-keyday/kscale/access/predefined"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/service/l4route"
	"github.com/on-keyday/kscale/service/openport"
)

// Connector states. An empty state reads as connected.
const (
	StateConnected = "connected"
	StateCut       = "cut"
)

type (
	serviceDTO   = pbaccess.ResourceNetServiceActionGetResponseDTO
	connectorDTO = pbaccess.ResourceConnectorActionGetResponseDTO
	aclDTO       = pbaccess.ResourceOpenPortActionGetResponseDTO
	routeDTO     = pbaccess.ResourceL4RouteActionGetResponseDTO
)

// IsConnected reports whether a connector state puts its backend in the pool.
func IsConnected(state string) bool { return state == "" || state == StateConnected }

// ParsePorts checks a service's ports and returns them as canonical
// "proto:port": tcp or udp only (the l4lb routes nothing else), no "@<ip>"
// source (a service is published to every source), at least one, none twice.
// The spelling rules are open_port's (openport.ParsePorts): the deny policies
// compare these strings.
func ParsePorts(ports []string) ([]string, error) {
	if len(ports) == 0 {
		return nil, fmt.Errorf("ports is required")
	}
	parsed, err := openport.ParsePorts(ports)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(parsed))
	seen := map[string]bool{}
	for i, p := range parsed {
		if p.Protocol != "tcp" && p.Protocol != "udp" {
			return nil, fmt.Errorf("port %q: a net_service publishes tcp or udp ports only", ports[i])
		}
		if p.Source != "" {
			return nil, fmt.Errorf("port %q: a net_service takes no source (limit a source with open_port)", ports[i])
		}
		k := fmt.Sprintf("%s:%d", p.Protocol, p.Port)
		if seen[k] {
			return nil, fmt.Errorf("port %s listed twice", k)
		}
		seen[k] = true
		out = append(out, k)
	}
	return out, nil
}

// Validate checks one declaration on its own.
func Validate(name, aclName string, ports []string) error {
	if name == "" {
		return fmt.Errorf("name is required")
	}
	if aclName == "" {
		return fmt.Errorf("acl_name is required (the router ACL the ports are opened in)")
	}
	// The name goes into router CLI lines ("ip access-list extended <name>"):
	// one word of plain characters, nothing that could end or extend a command.
	if len(aclName) > 64 {
		return fmt.Errorf("acl_name %q: at most 64 characters", aclName)
	}
	for _, c := range aclName {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.') {
			return fmt.Errorf("acl_name %q: letters, digits, '_', '-' and '.' only", aclName)
		}
	}
	_, err := ParsePorts(ports)
	return err
}

// Denied returns the ports (canonical "proto:port") that the deny policies on
// net_service apply refuse — the policies open_port apply is under, too. The
// apply gate already refused them for the request that stored the service; this
// is the same check for the paths that do not pass the gate: a connector that
// connects the service, and the derivation itself (a service restored from the
// desired-state file, or stored before a policy was added). A policy that fails
// to evaluate counts as a denial.
func Denied(ports []string) []string {
	tmpl, ok := predefined.ResourceMap()[predefined.ResourceNetService]
	pl := predefined.PolicyMap[predefined.ResourceNetService]["apply"]
	if !ok || pl == nil {
		return append([]string(nil), ports...) // no policy table: nothing is safe to open
	}
	var out []string
	for _, p := range ports {
		ctx := &access.PolicyContext{
			Context:     context.Background(),
			Resource:    tmpl.CreateInstance(predefined.ResourceNetService, nil),
			Action:      access.NewAction("apply", nil),
			Audit:       audit.NewLoggerAudit(io.Discard),
			Environment: access.NewEnvironment([]access.Attribute{access.NewAttributeManager("args", []access.Attribute{access.NewAttribute("ports", []string{p})})}),
		}
		for _, d := range pl.Deny {
			if r := d.Satisfy(ctx); r.Err != nil || r.Result {
				out = append(out, p)
				break
			}
		}
	}
	return out
}

// hasConnector is the services some connector names, connected or cut.
func hasConnector(conns []*connectorDTO) map[string]bool {
	out := map[string]bool{}
	for _, c := range conns {
		out[c.Service] = true
	}
	return out
}

func sortedServices(services []*serviceDTO) []*serviceDTO {
	out := append([]*serviceDTO(nil), services...)
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// openPorts is a service's ports that may be opened: parsed, minus the denied.
func openPorts(s *serviceDTO) []string {
	ports, err := ParsePorts(s.Ports)
	if err != nil {
		return nil
	}
	denied := map[string]bool{}
	for _, d := range Denied(ports) {
		denied[d] = true
	}
	var out []string
	for _, p := range ports {
		if !denied[p] {
			out = append(out, p)
		}
	}
	return out
}

// ACLs is the router ACL set to push: every open_port ACL as declared, with the
// ports of each service that has a connected connector added to its acl_name
// (an entry open_port already lists is not repeated); a port whose only connected
// backends are containers is added while one of them is declared with it, on a workload
// node in pl.Nodes: with no node to send it to, the l4lb would hand the port to the
// popcache nodes. The ACL of a service with
// connectors that are all cut is present with no port from it, so the router
// closes what it opened. A service no connector names yet adds nothing: the
// router's ACL is left alone until the service is first connected (a typo in
// acl_name, or an ACL kept by hand, is not synced to empty). A port the deny
// policies refuse is left out. Sorted by ACL name.
func ACLs(openPortACLs []*aclDTO, services []*serviceDTO, conns []*connectorDTO, pl Placement) []*aclDTO {
	byName := map[string]*aclDTO{}
	for _, a := range openPortACLs {
		byName[a.AclName] = &aclDTO{AclName: a.AclName, Ports: append([]string(nil), a.Ports...), Revision: a.Revision}
	}
	connected := connectedBackends(conns, pl.Containers)
	named := hasConnector(conns)
	for _, s := range sortedServices(services) {
		if s.AclName == "" || !named[s.Name] {
			continue
		}
		a := byName[s.AclName]
		if a == nil {
			a = &aclDTO{AclName: s.AclName, Ports: []string{}}
			byName[s.AclName] = a
		}
		open, _ := connected[s.Name].opened(s, pl)
		for _, p := range open {
			if !contains(a.Ports, p) {
				a.Ports = append(a.Ports, p)
			}
		}
	}
	out := make([]*aclDTO, 0, len(byName))
	for _, a := range byName {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].AclName < out[j].AclName })
	return out
}

func contains(ss []string, s string) bool {
	for _, x := range ss {
		if x == s {
			return true
		}
	}
	return false
}

// RouteName is the name a derived route carries in the l4_route set (logs,
// diff, conflict errors).
func RouteName(service string) string { return "net_service/" + service }

// Claims is every port the services declare, as routes without nodes: what
// l4route.ValidateSet needs to refuse an l4_route on a port a service has,
// whether or not one of its connectors is connected now.
func Claims(services []*serviceDTO) []*routeDTO {
	var out []*routeDTO
	for _, s := range sortedServices(services) {
		ports, err := ParsePorts(s.Ports)
		if err != nil {
			continue
		}
		for _, p := range ports {
			out = append(out, &routeDTO{Name: RouteName(s.Name), Port: p})
		}
	}
	return out
}

// Routes is the l4lb route set: every l4_route as declared, then one route per
// port of each service that has a connected connector, whose nodes are the
// connected connectors' nodes (in connector-name order), then the nodes pl gives
// for their containers. A derived route is
// left out, and the reason returned, when its port is denied by policy, when
// an l4_route or an earlier service (by name) already routes the port, when the
// set would pass l4route.MaxRoutes, or when none of its containers has the port;
// named nodes past l4route.MaxNodes are cut to it.
// Apply refuses all of these; they can still meet here through a restored
// desired state or a policy added later, and one bad route must not make every
// l4lb refuse the whole set.
func Routes(l4Routes []*routeDTO, services []*serviceDTO, conns []*connectorDTO, pl Placement) (out []*routeDTO, problems []string) {
	owner := map[string]string{}
	for _, r := range l4Routes {
		out = append(out, r)
		if proto, port, err := l4route.ParsePort(r.Port); err == nil {
			owner[fmt.Sprintf("%s:%d", proto, port)] = r.Name
		}
	}
	connected := connectedBackends(conns, pl.Containers)
	for _, s := range sortedServices(services) {
		b := connected[s.Name]
		if b.empty() {
			continue
		}
		name := RouteName(s.Name)
		if len(b.nodes) > l4route.MaxNodes {
			problems = append(problems, fmt.Sprintf("%s: %d connected nodes, the pool takes the first %d", name, len(b.nodes), l4route.MaxNodes))
			b.nodes = b.nodes[:l4route.MaxNodes]
		}
		ports, err := ParsePorts(s.Ports)
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: %v", name, err))
			continue
		}
		denied := map[string]bool{}
		for _, d := range Denied(ports) {
			denied[d] = true
		}
		for _, p := range ports {
			switch {
			case denied[p]:
				problems = append(problems, fmt.Sprintf("%s %s: denied by policy: not opened, not routed", name, p))
			case owner[p] != "":
				problems = append(problems, fmt.Sprintf("%s %s: already routed by %s: not routed", name, p, owner[p]))
			case len(out) >= l4route.MaxRoutes:
				problems = append(problems, fmt.Sprintf("%s %s: the l4lb takes at most %d routes: not routed", name, p, l4route.MaxRoutes))
			default:
				nodes, why := b.members(p, pl)
				for _, w := range why {
					problems = append(problems, fmt.Sprintf("%s %s: %s", name, p, w))
				}
				if len(nodes) == 0 {
					continue
				}
				owner[p] = name
				out = append(out, &routeDTO{Name: name, Port: p, Nodes: nodes})
			}
		}
	}
	return out, problems
}
