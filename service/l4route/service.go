package l4route

import (
	"context"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"

	"github.com/on-keyday/kscale/dpbroker"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/service/openport"
)

// OpenPorts is the open_port desired state (the router ACL), read by Diff.
type OpenPorts interface {
	Desired() []*pbaccess.ResourceOpenPortActionGetResponseDTO
}

// Service composes the generated store with apply-time validation and the Diff
// action. The control plane registers it in place of the bare store; the inner
// *Handlers is still used directly by the reconcile loop, persistence and
// ConfirmPush.
type Service struct {
	*Handlers
	Broker    *dpbroker.Broker
	Cache     StatSource
	OpenPorts OpenPorts
	// Ready judges the members' receivers (Resolve). Optional.
	Ready Readiness
	// Claimed is the ports other declarations route (the net_services',
	// netservice.Claims): apply refuses a route on one of them. Optional.
	Claimed func() []*pbaccess.ResourceL4RouteActionGetResponseDTO
	// Table is the port table as declared now (PortTable): apply refuses a route with
	// which the l4lbs could not hold it. Optional.
	Table func() PortTable
	// Lock, shared with the net_service, connector, open_port and vip Services, makes
	// apply's check and store one step against theirs. Optional.
	Lock *sync.Mutex
	// PushError reports the last SetPortRoutes push failures (reconcile status).
	PushError func() error
	// Withheld returns "<l4lb>: <reason>" for each l4lb whose last push closed a
	// port ("tcp:8443") instead of routing it, since its agent or its balancer object cannot
	// apply the source policy (reconcile.Status.Withheld). Optional.
	Withheld func(port string) []string
	Logger   *slog.Logger
}

var _ pb.L4RouteServiceServer = (*Service)(nil)

// Apply refuses a malformed declaration, or one whose proto:port another route
// already owns, before it is stored.
//
// A stored route with nodes that do not resolve yet is a success with
// apply_warnings: the reconcile loop programs them once they do, and an error would
// stop a document whose other entries (the node's interface) are what they wait for.
// A mistyped node looks the same as one that has yet to join, so it is a warning too.
// One that an l4lb withholds is an error: no other entry and no waiting changes that,
// only an update of the l4lb.
func (s *Service) Apply(ctx context.Context, req *pbaccess.ResourceL4RouteActionApplyArgsDTO) (*pbaccess.ResourceL4RouteActionApplyResponseDTO, error) {
	if err := Validate(req.Name, req.Port, req.Node, req.Nodes); err != nil {
		return nil, fmt.Errorf("l4_route %q: %w", req.Name, err)
	}
	if _, err := ParsePolicy(req.AllowSources, req.DenySources); err != nil {
		return nil, fmt.Errorf("l4_route %q: %w", req.Name, err)
	}
	if s.Lock != nil {
		s.Lock.Lock()
		defer s.Lock.Unlock()
	}
	next := []*pbaccess.ResourceL4RouteActionGetResponseDTO{{Name: req.Name, Port: req.Port, Node: req.Node, Nodes: req.Nodes,
		AllowSources: req.AllowSources, DenySources: req.DenySources}}
	for _, it := range s.Handlers.Desired() {
		if it.Name != req.Name {
			next = append(next, it)
		}
	}
	var claimed []*pbaccess.ResourceL4RouteActionGetResponseDTO
	if s.Claimed != nil {
		claimed = s.Claimed()
	}
	// The claims first: a conflict names the net_service that has the port.
	all := append(claimed, next...)
	if err := ValidateSet(all); err != nil {
		return nil, err
	}
	if s.Table != nil {
		before := s.Table()
		after := before
		after.Routes = all
		if err := after.Check(before); err != nil {
			return nil, fmt.Errorf("l4_route %q: %w", req.Name, err)
		}
	}
	resp, err := s.Handlers.Apply(ctx, req)
	if err != nil {
		return resp, err
	}
	// A member whose container is not up is diff's to report, not a warning here: a
	// container applied together with its route is always still starting.
	t, rerr := Resolve(next[0], s.Broker, s.Cache, s.Ready)
	if rerr != nil {
		resp.ApplyWarnings = []string{fmt.Sprintf("not programmed yet: %v (see l4-route diff)", rerr)}
	} else if len(t.Unresolved) > 0 {
		resp.ApplyWarnings = []string{fmt.Sprintf("programmed to %d node(s) only; left out: %s (see l4-route diff)",
			len(t.Members), strings.Join(t.Unresolved, "; "))}
	}
	if s.Withheld != nil {
		if w := s.Withheld(portKey(req.Port)); len(w) > 0 {
			err := fmt.Errorf("l4_route %q stored, but not in force on %d l4lb(s): %s", req.Name, len(w), strings.Join(w, "; "))
			// A client drops the response of a failed apply, and with it the warnings.
			for _, n := range resp.ApplyWarnings {
				err = fmt.Errorf("%w; %s", err, n)
			}
			return resp, err
		}
	}
	return resp, nil
}

// Diff reports what keeps a declared route from working, one line per problem:
//
//	<name> <proto:port>: node unresolved: <selector>: <why>  (no connected node / no address: that node gets no traffic)
//	<name> <proto:port>: node unresolved, sent to for a moment more: <selector>: <why>  (its agent may only be reconnecting)
//	<name> <proto:port>: node not ready: <selector>: <why>  (the container that declares the port there is not up: that node gets no traffic, unless a "no node is ready" line names it)
//	<name> <proto:port>: node readiness unknown, sent to: <selector>: <why>  (its agent does not report its containers)
//	<name> <proto:port>: no node is ready: still sent to <node>, ...  (the last pool, or every node)
//	<name> <proto:port>: node in maintenance, left out: <node>  (node drain: another node has the port)
//	<name> <proto:port>: node in maintenance, unresolved: <selector>: <why>
//	<name> <proto:port>: node in maintenance, still sent to (no other node is ready): <node>
//	<name> <proto:port>: no node resolves                 (not programmed: the port falls back to the popcache hash)
//	<name> <proto:port>: not opened by open_port          (the router ACL drops it before the l4lb; OpenPorts may include the net_services' ports)
//	<name> <proto:port>: allowed source <cidr> is denied by <cidr>  (deny_sources goes first: it never gets in)
//	<name> <proto:port>: withheld from <l4lb>: <why>        (it cannot apply allow_sources and deny_sources; there the port is closed)
//	l4lb push: <error>                                    (the last push of the routes failed)
//
// Empty means every route's every node resolves, is ready and not in maintenance, its port is open, and the l4lbs
// took the set.
// Read-only.
func (s *Service) Diff(ctx context.Context, _ *pbaccess.ResourceL4RouteActionDiffArgsDTO) (*pbaccess.ResourceL4RouteActionDiffResponseDTO, error) {
	open := map[string]bool{}
	if s.OpenPorts != nil {
		for _, acl := range s.OpenPorts.Desired() {
			ports, err := openport.ParsePorts(acl.Ports)
			if err != nil {
				continue
			}
			for _, p := range ports {
				open[fmt.Sprintf("%s:%d", p.Protocol, p.Port)] = true
			}
		}
	}
	var entries []string
	for _, it := range s.Handlers.Desired() {
		proto, port, err := ParsePort(it.Port)
		if err != nil {
			entries = append(entries, fmt.Sprintf("%s %s: %v", it.Name, it.Port, err))
			continue
		}
		key := fmt.Sprintf("%s:%d", proto, port)
		t, err := Resolve(it, s.Broker, s.Cache, s.Ready)
		for _, u := range t.Unresolved {
			entries = append(entries, fmt.Sprintf("%s %s: node unresolved: %s", it.Name, key, u))
		}
		entries = append(entries, t.NotReadyNotes(it.Name+" "+key)...)
		if err != nil {
			entries = append(entries, fmt.Sprintf("%s %s: no node resolves", it.Name, key))
		}
		pol, err := ParsePolicy(it.AllowSources, it.DenySources)
		if err != nil {
			entries = append(entries, fmt.Sprintf("%s %s: %v: closed to every source", it.Name, key, err))
		}
		entries = append(entries, pol.CoveredNotes(it.Name+" "+key)...)
		if s.Withheld != nil {
			for _, w := range s.Withheld(key) {
				entries = append(entries, fmt.Sprintf("%s %s: withheld from %s", it.Name, key, w))
			}
		}
		if !open[key] {
			entries = append(entries, fmt.Sprintf("%s %s: not opened by open_port", it.Name, key))
		}
	}
	sort.Strings(entries)
	if s.PushError != nil {
		if err := s.PushError(); err != nil {
			entries = append(entries, fmt.Sprintf("l4lb push: %v", err))
		}
	}
	return &pbaccess.ResourceL4RouteActionDiffResponseDTO{Entries: entries}, nil
}
