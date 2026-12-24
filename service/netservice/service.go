package netservice

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/on-keyday/kscale/dpbroker"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/service/l4route"
	"github.com/on-keyday/kscale/service/openport"
)

// Lister is the Desired surface of a store the Service reads.
type Lister[T any] interface{ Desired() []T }

// Service composes the generated store with apply-time validation, the delete
// guard and the Diff action. The control plane registers it in place of the
// bare store; the inner *Handlers feeds the reconcile sources, persistence and
// ConfirmPush.
type Service struct {
	*Handlers
	Connectors Lister[*connectorDTO]
	L4Routes   Lister[*routeDTO]
	OpenPorts  Lister[*aclDTO]
	// Placement is where the connectors' containers run (RouteSource.Placement).
	// Optional: without it no container is a backend.
	Placement func() Placement
	Broker    *dpbroker.Broker
	Cache     l4route.StatSource
	// Ready judges the nodes' receivers of the ports (l4route.Resolve). Optional.
	Ready l4route.Readiness
	// Withheld is openport.Service's: apply reports an ACL left as it was. Optional.
	Withheld func(acl string) []string
	// PushError reports the last push failures of the loops the services feed
	// (router ACL, l4lb routes). Optional.
	PushError func() error
	// Table is the port table as declared now (l4route.PortTable): apply refuses ports
	// with which the l4lbs could not hold it. Optional.
	Table func() l4route.PortTable
	// Lock, shared with the l4_route, connector, open_port and vip Services, makes each apply's
	// check and store one step against the others' (two concurrent applies
	// could otherwise both pass and store a conflict). Optional.
	Lock *sync.Mutex
}

var _ pb.NetServiceServiceServer = (*Service)(nil)

// Apply refuses a malformed declaration, a port another service or an l4_route
// already has, a port that a connected container of the service does not declare,
// a new port that it shares with another container on a node,
// and a set the l4lb cannot take, before it is stored.
func (s *Service) Apply(ctx context.Context, req *pbaccess.ResourceNetServiceActionApplyArgsDTO) (*pbaccess.ResourceNetServiceActionApplyResponseDTO, error) {
	if err := Validate(req.Name, req.AclName, req.Ports); err != nil {
		return nil, fmt.Errorf("net_service %q: %w", req.Name, err)
	}
	if s.Lock != nil {
		s.Lock.Lock()
		defer s.Lock.Unlock()
	}
	var others []*serviceDTO
	for _, it := range s.Handlers.Desired() {
		if it.Name != req.Name {
			others = append(others, it)
		}
	}
	set := Claims(others)
	if s.L4Routes != nil {
		set = append(set, s.L4Routes.Desired()...)
	}
	owner := map[string]string{}
	for _, r := range set {
		if proto, port, err := l4route.ParsePort(r.Port); err == nil {
			owner[fmt.Sprintf("%s:%d", proto, port)] = r.Name
		}
	}
	mine := Claims([]*serviceDTO{{Name: req.Name, AclName: req.AclName, Ports: req.Ports}})
	for _, r := range mine {
		if o := owner[r.Port]; o != "" {
			return nil, fmt.Errorf("net_service %q: %s is already routed by %q", req.Name, r.Port, o)
		}
	}
	if n := len(set) + len(mine); n > l4route.MaxRoutes {
		return nil, fmt.Errorf("net_service %q: %d routes with it: the l4lb takes at most %d", req.Name, n, l4route.MaxRoutes)
	}
	if s.Table != nil {
		before := s.Table()
		after := before
		after.Routes = append(set, mine...)
		if err := after.Check(before); err != nil {
			return nil, fmt.Errorf("net_service %q: %w", req.Name, err)
		}
	}
	if s.Placement != nil && s.Connectors != nil {
		pl := s.Placement()
		had := map[string]bool{} // what is contested already does not block an update
		for _, it := range s.Handlers.Desired() {
			if it.Name == req.Name {
				for _, r := range Claims([]*serviceDTO{it}) {
					had[r.Port] = true
				}
			}
		}
		for _, c := range connectedBackends(s.Connectors.Desired(), pl.Containers)[req.Name].containers {
			for _, r := range mine {
				// One that is gone does not block the service: diff reports it.
				if c.item == nil {
					continue
				}
				if err := c.check(r.Port); err != nil {
					return nil, fmt.Errorf("net_service %q: a connected backend cannot serve %s: %w (change the container first, or cut its connector)", req.Name, r.Port, err)
				}
				if other := pl.Contested(c.item, r.Port); !had[r.Port] && len(other) > 0 {
					return nil, fmt.Errorf("net_service %q: port %s of the connected container %q is also declared by %s: only one of them gets it there, whichever is connected", req.Name, r.Port, c.name, strings.Join(other, ", "))
				}
			}
		}
	}
	resp, err := s.Handlers.Apply(ctx, req)
	if err != nil {
		return resp, err
	}
	return resp, openport.NotInForce(s.Withheld, req.AclName)
}

// Delete refuses while a connector names the service: cut or delete the
// connectors first, so the router ACL is closed through the service's own
// acl_name before the declaration goes.
func (s *Service) Delete(ctx context.Context, req *pbaccess.ResourceNetServiceActionDeleteArgsDTO) (*pbaccess.ResourceNetServiceActionDeleteResponseDTO, error) {
	if s.Lock != nil {
		s.Lock.Lock()
		defer s.Lock.Unlock()
	}
	if s.Connectors != nil {
		var users []string
		for _, c := range s.Connectors.Desired() {
			if c.Service == req.Name {
				users = append(users, c.Name)
			}
		}
		if len(users) > 0 {
			sort.Strings(users)
			return nil, fmt.Errorf("net_service %q: still named by connector(s) %v: delete them first", req.Name, users)
		}
	}
	return s.Handlers.Delete(ctx, req)
}

// Diff reports what keeps a declared service from working, one line per problem:
//
//	<service>: no connected connector: ports closed
//	net_service/<service> <proto:port>: denied by policy | already routed by <x> | ...: not routed
//	net_service/<service> <proto:port>: container <name> is not declared | does not declare port <port> | ...: not a backend
//	net_service/<service> <proto:port>: container <name>: its node selector <selector> picks no declared or connected workload node (the port is closed unless another backend has it)
//	net_service/<service> <proto:port>: container <name>: the port is also declared by <container> on <node>, ...: only one of them gets it there
//	net_service/<service> <proto:port>: node unresolved: <selector>: <why>
//	net_service/<service> <proto:port>: node unresolved, sent to for a moment more: <selector>: <why>
//	net_service/<service> <proto:port>: node not ready: <selector>: <why>
//	net_service/<service> <proto:port>: node readiness unknown, sent to: <selector>: <why>
//	net_service/<service> <proto:port>: no node is ready: still sent to <node>, ...
//	net_service/<service> <proto:port>: node in maintenance, left out: <node>
//	net_service/<service> <proto:port>: node in maintenance, unresolved: <selector>: <why>
//	net_service/<service> <proto:port>: node in maintenance, still sent to (no other node is ready): <node>
//	net_service/<service> <proto:port>: the pool is full (16 nodes), left out: <node>
//	net_service/<service> <proto:port>: no node resolves (the port falls back to the popcache hash)
//	<service> <proto:port>: also opened by open_port <acl>: cutting the connectors does not close it
//	push: <error>
//
// Empty means every service has a connected connector whose node resolves
// and is ready and not in maintenance, and
// its ports are opened and routed by it alone. Read-only.
func (s *Service) Diff(ctx context.Context, _ *pbaccess.ResourceNetServiceActionDiffArgsDTO) (*pbaccess.ResourceNetServiceActionDiffResponseDTO, error) {
	services := s.Handlers.Desired()
	var conns []*connectorDTO
	if s.Connectors != nil {
		conns = s.Connectors.Desired()
	}
	var l4 []*routeDTO
	if s.L4Routes != nil {
		l4 = s.L4Routes.Desired()
	}
	var entries []string
	var pl Placement
	if s.Placement != nil {
		pl = s.Placement()
	}
	connected := connectedBackends(conns, pl.Containers)
	for _, svc := range services {
		if connected[svc.Name].empty() {
			entries = append(entries, fmt.Sprintf("%s: no connected connector: ports closed", svc.Name))
		}
	}
	routes, problems := Routes(l4, services, conns, pl)
	entries = append(entries, problems...)
	for _, r := range routes[len(l4):] {
		if s.Broker == nil || s.Cache == nil {
			break
		}
		t, err := l4route.Resolve(r, s.Broker, s.Cache, s.Ready)
		for _, u := range t.Unresolved {
			entries = append(entries, fmt.Sprintf("%s %s: node unresolved: %s", r.Name, r.Port, u))
		}
		entries = append(entries, t.NotReadyNotes(r.Name+" "+r.Port)...)
		if err != nil {
			entries = append(entries, fmt.Sprintf("%s %s: no node resolves (the port falls back to the popcache hash)", r.Name, r.Port))
		}
	}
	if s.OpenPorts != nil {
		opened := map[string][]string{} // acl -> canonical ports open_port lists there
		for _, a := range s.OpenPorts.Desired() {
			ports, err := openport.ParsePorts(a.Ports)
			if err != nil {
				continue
			}
			for _, p := range ports {
				if p.Source == "" {
					opened[a.AclName] = append(opened[a.AclName], fmt.Sprintf("%s:%d", p.Protocol, p.Port))
				}
			}
		}
		for _, svc := range services {
			ports, _ := ParsePorts(svc.Ports)
			for _, p := range ports {
				if contains(opened[svc.AclName], p) {
					entries = append(entries, fmt.Sprintf("%s %s: also opened by open_port %s: cutting the connectors does not close it", svc.Name, p, svc.AclName))
				}
			}
		}
	}
	sort.Strings(entries)
	if s.PushError != nil {
		if err := s.PushError(); err != nil {
			entries = append(entries, fmt.Sprintf("push: %v", err))
		}
	}
	return &pbaccess.ResourceNetServiceActionDiffResponseDTO{Entries: entries}, nil
}
