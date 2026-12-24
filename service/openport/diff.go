package openport

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"sync"

	"github.com/on-keyday/kscale/dpbroker"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/rpc"
)

// Service composes the generated open_port store (Handlers: CRUD + reconcile surface +
// persistence) with the hand-written Diff action, which needs broker access to query the
// southbound router service. The control plane registers this in place of the bare store
// so OpenPortService exposes diff; the inner *Handlers is still used directly for the
// reconcile loop, desired-state persistence, and ConfirmPush.
type Service struct {
	*Handlers
	Broker *dpbroker.Broker
	Logger *slog.Logger
	// ACLs, when set, is the ACL set the reconcile loop pushes (open_port merged
	// with the net_services, netservice.ACLSource); Diff dry-runs that set, so a
	// port a service opens is not reported as one the router would remove.
	ACLs func() []*pbaccess.ResourceOpenPortActionGetResponseDTO
	// CheckTable refuses a set of open_ports whose ports the l4lbs' port filter could not
	// hold (l4route.PortTable). Optional.
	CheckTable func(after []*pbaccess.ResourceOpenPortActionGetResponseDTO) error
	// Withheld returns "<router>: <reason>" for each router whose ACL the last push left as
	// it was (reconcile.Status.Withheld): apply reports it. Optional.
	Withheld func(acl string) []string
	// Lock, shared with the Services whose ports go into the same table, makes apply's
	// check and store one step against theirs. Optional.
	Lock *sync.Mutex
}

var _ pb.OpenPortServiceServer = (*Service)(nil)

// Apply refuses, before it is stored, a declaration that CheckTable refuses.
func (s *Service) Apply(ctx context.Context, req *pbaccess.ResourceOpenPortActionApplyArgsDTO) (*pbaccess.ResourceOpenPortActionApplyResponseDTO, error) {
	if s.Lock != nil {
		s.Lock.Lock()
		defer s.Lock.Unlock()
	}
	if s.CheckTable != nil {
		after := []*pbaccess.ResourceOpenPortActionGetResponseDTO{{AclName: req.AclName, Ports: req.Ports}}
		for _, a := range s.Handlers.Desired() {
			if a.AclName != req.AclName {
				after = append(after, a)
			}
		}
		if err := s.CheckTable(after); err != nil {
			return nil, fmt.Errorf("open_port %q: %w", req.AclName, err)
		}
	}
	resp, err := s.Handlers.Apply(ctx, req)
	if err != nil {
		return resp, err
	}
	return resp, NotInForce(s.Withheld, req.AclName)
}

// NotInForce is the error of an apply that is stored, but whose ACL the last push left as
// it was on some router (withheld, see Service.Withheld; nil: on none).
func NotInForce(withheld func(acl string) []string, acl string) error {
	if withheld == nil {
		return nil
	}
	w := withheld(acl)
	if len(w) == 0 {
		return nil
	}
	return fmt.Errorf("stored, but ACL %q is not in force yet on %d router(s): %s", acl, len(w), strings.Join(w, "; "))
}

// Diff reports, per router node and desired ACL, what the device would change to converge
// (DesireOpenPort dry run -> ACLDiff add/remove lines). An empty result means every router
// is already in sync with the desired open_port state. Read-only: dry run makes no change.
func (s *Service) Diff(ctx context.Context, _ *pbaccess.ResourceOpenPortActionDiffArgsDTO) (*pbaccess.ResourceOpenPortActionDiffResponseDTO, error) {
	desired := s.Handlers.Desired()
	if s.ACLs != nil {
		desired = s.ACLs()
	}
	var entries []string
	for _, p := range s.Broker.List("router") {
		node := p.CommonName()
		c := pb.NewRouterServiceClient(rpc.NewTrsfStreamSource(p.Streams(), s.Logger))
		for _, item := range desired {
			ports, err := ParsePorts(item.Ports)
			if err != nil {
				entries = append(entries, fmt.Sprintf("%s %s: ERROR %v", node, item.AclName, err))
				continue
			}
			resp, err := c.DesireOpenPort(ctx, &pb.RouterServiceDesireOpenPortRequest{AclName: item.AclName, Ports: ports, DryRun: true})
			if err != nil {
				entries = append(entries, fmt.Sprintf("%s %s: ERROR %v", node, item.AclName, err))
				continue
			}
			d := resp.Diff
			if d == nil || (len(d.Add) == 0 && len(d.Remove) == 0) {
				continue // this ACL is in sync on this node
			}
			parts := make([]string, 0, len(d.Add)+len(d.Remove))
			for _, a := range d.Add {
				parts = append(parts, "+"+a)
			}
			for _, r := range d.Remove {
				parts = append(parts, "-"+r)
			}
			entries = append(entries, fmt.Sprintf("%s %s: %s", node, item.AclName, strings.Join(parts, " ")))
		}
	}
	return &pbaccess.ResourceOpenPortActionDiffResponseDTO{Entries: entries}, nil
}
