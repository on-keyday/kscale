// Package connector is the connector resource: one backend of a
// net_service, a node or a container, connected or cut. The derivation from connectors to the router
// ACL and the l4lb pool is service/netservice's; this package guards apply.
package connector

import (
	"context"
	"fmt"
	"strings"
	"sync"

	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/service/l4route"
	"github.com/on-keyday/kscale/service/netservice"
	"github.com/on-keyday/kscale/service/openport"
)

// Services is the net_service desired state.
type Services interface {
	Desired() []*pbaccess.ResourceNetServiceActionGetResponseDTO
}

// Service composes the generated store with apply-time validation. The control
// plane registers it in place of the bare store; the inner *Handlers feeds the
// reconcile sources, persistence and ConfirmPush.
type Service struct {
	*Handlers
	Services Services
	// Placement is the declared containers and where they run
	// (netservice.RouteSource.Placement). Optional: without it a connector cannot
	// connect a container.
	Placement func() netservice.Placement
	// Withheld is openport.Service's: apply reports that the service's ACL was left as it
	// was. Optional.
	Withheld func(acl string) []string
	// Lock, shared with the net_service and l4_route Services, makes the checks
	// and the store one step against their applies and deletes. Optional.
	Lock *sync.Mutex
}

var _ pb.ConnectorServiceServer = (*Service)(nil)

// Apply refuses, before it is stored: a connector without a name or
// service, or with neither or both of node and container; a node selector with a
// wildcard; a state other than connected / cut
// (empty is stored as connected); a service that is not declared; a second
// connector for the same (service, node) or (service, container); a connected
// node past the pool size; connecting a container that is not declared or does not
// declare every port of the service, or shares one with another container on a node
// (cutting it is always possible); and connecting a service whose ports the deny policies refuse — the
// connector is what opens them, so it is checked as open_port apply would be
// (the service was checked at its own apply, but may predate a policy).
func (s *Service) Apply(ctx context.Context, req *pbaccess.ResourceConnectorActionApplyArgsDTO) (*pbaccess.ResourceConnectorActionApplyResponseDTO, error) {
	if s.Lock != nil {
		s.Lock.Lock()
		defer s.Lock.Unlock()
	}
	if err := s.validate(req); err != nil {
		return nil, fmt.Errorf("connector %q: %w", req.Name, err)
	}
	resp, err := s.Handlers.Apply(ctx, req)
	if err != nil {
		return resp, err
	}
	for _, svc := range s.Services.Desired() {
		if svc.Name == req.Service {
			return resp, openport.NotInForce(s.Withheld, svc.AclName)
		}
	}
	return resp, nil
}

func (s *Service) validate(req *pbaccess.ResourceConnectorActionApplyArgsDTO) error {
	if req.Name == "" {
		return fmt.Errorf("name is required")
	}
	if req.Service == "" {
		return fmt.Errorf("service is required")
	}
	if (req.Node == "") == (req.Container == "") {
		return fmt.Errorf("one of node and container is required, not both")
	}
	if req.Node == "*" || strings.HasSuffix(req.Node, "/*") {
		return fmt.Errorf("node %q: a connector names exactly one node (no wildcards); to follow a container over its nodes, name the container", req.Node)
	}
	switch req.State {
	case "":
		req.State = netservice.StateConnected
	case netservice.StateConnected, netservice.StateCut:
	default:
		return fmt.Errorf("state %q: want %q or %q", req.State, netservice.StateConnected, netservice.StateCut)
	}
	var svc *pbaccess.ResourceNetServiceActionGetResponseDTO
	for _, it := range s.Services.Desired() {
		if it.Name == req.Service {
			svc = it
		}
	}
	if svc == nil {
		return fmt.Errorf("net_service %q is not declared", req.Service)
	}
	connected := 0
	for _, c := range s.Handlers.Desired() {
		if c.Name == req.Name || c.Service != req.Service {
			continue
		}
		if req.Container != "" && c.Container == req.Container {
			return fmt.Errorf("net_service %q already has container %q (connector %q)", req.Service, req.Container, c.Name)
		}
		if req.Node != "" && c.Node == req.Node {
			return fmt.Errorf("net_service %q already has node %q (connector %q)", req.Service, req.Node, c.Name)
		}
		if c.Node != "" && netservice.IsConnected(c.State) {
			connected++
		}
	}
	if !netservice.IsConnected(req.State) {
		return nil // a cut connector opens and routes nothing
	}
	if req.Node != "" && connected+1 > l4route.MaxNodes {
		return fmt.Errorf("net_service %q has %d connected nodes: a pool takes at most %d", req.Service, connected, l4route.MaxNodes)
	}
	ports, err := netservice.ParsePorts(svc.Ports)
	if err != nil {
		return fmt.Errorf("net_service %q: %w", req.Service, err)
	}
	if denied := netservice.Denied(ports); len(denied) > 0 {
		return fmt.Errorf("permission denied: net_service %q opens %v, which policy denies", req.Service, denied)
	}
	if req.Container != "" {
		return s.checkContainer(req.Container, ports)
	}
	return nil
}

// checkContainer refuses a container that cannot be the backend of every port.
func (s *Service) checkContainer(name string, ports []string) error {
	if s.Placement != nil {
		pl := s.Placement()
		for _, c := range pl.Containers {
			if c.Name != name {
				continue
			}
			for _, p := range ports {
				if err := netservice.CheckContainer(c, p); err != nil {
					return err
				}
				if other := pl.Contested(c, p); len(other) > 0 {
					return fmt.Errorf("container %q: port %s is also declared by %s: only one of them gets it there, whichever is connected", name, p, strings.Join(other, ", "))
				}
			}
			return nil
		}
	}
	return fmt.Errorf("container %q is not declared", name)
}
