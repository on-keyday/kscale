// Package podsubnet is the pod_subnet resource: the IPv4 subnet one workload
// node's pod IPs come from. Pod IPs are unique in the cluster only if no two
// nodes' subnets overlap, which this package refuses at apply; the delivery to
// the node is reconcile/pod_subnet.go's, the use on the node
// workload/podnet/nodesubnet.go's.
package podsubnet

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"sync"

	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/workload/podnet"
)

// Service composes the generated store with apply-time validation. The control
// plane registers it in place of the bare store; the inner *Handlers feeds the
// reconcile loop, persistence and ConfirmPush.
type Service struct {
	*Handlers
	// mu makes the overlap check and the store one step: two applies at once
	// could otherwise both pass and store overlapping subnets. As with
	// connector's Lock, it is held through the store's synchronous push, so a
	// slow node delays the next pod_subnet apply.
	mu sync.Mutex
}

var _ pb.PodSubnetServiceServer = (*Service)(nil)

// NodeName is the name a pod_subnet is stored under: the node's label, as the
// broker matches a node (dpbroker.MatchSelector), with an optional "workload/"
// in front dropped. One node is one key, so it cannot hold two subnets under
// two spellings. Selectors ("*", "workload/*") and another dp_type's
// "<type>/<node>" are refused: a subnet is one node's.
func NodeName(node string) (string, error) {
	n := strings.TrimPrefix(node, "workload/")
	if i := strings.IndexByte(n, '.'); i >= 0 {
		n = n[:i]
	}
	if n == "" || n == "*" || strings.ContainsAny(n, "/*") {
		return "", fmt.Errorf("node %q: a pod_subnet names exactly one workload node (no selectors)", node)
	}
	return n, nil
}

// Apply refuses, before it is stored: a node that is not exactly one workload
// node, a subnet podnet.ParseNodeSubnet refuses (it must be an IPv4 CIDR of /16
// to /30 inside a private range), and a subnet that overlaps another node's.
// The node is stored as NodeName gives it and the subnet in canonical form.
func (s *Service) Apply(ctx context.Context, req *pbaccess.ResourcePodSubnetActionApplyArgsDTO) (*pbaccess.ResourcePodSubnetActionApplyResponseDTO, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.validate(req); err != nil {
		return nil, fmt.Errorf("pod_subnet %q: %w", req.Node, err)
	}
	return s.Handlers.Apply(ctx, req)
}

// Get looks the node up by NodeName, so every spelling Apply accepts finds it.
func (s *Service) Get(ctx context.Context, req *pbaccess.ResourcePodSubnetActionGetArgsDTO) (*pbaccess.ResourcePodSubnetActionGetResponseDTO, error) {
	node, err := NodeName(req.Node)
	if err != nil {
		return nil, err
	}
	return s.Handlers.Get(ctx, &pbaccess.ResourcePodSubnetActionGetArgsDTO{Node: node})
}

// Delete removes the node's declaration by NodeName: the generated Delete of a
// key that is not there succeeds, so "workload/w1" would otherwise report
// success and leave w1's subnet in place. The node then gets "" and allocates
// from its CNI config's subnet again.
func (s *Service) Delete(ctx context.Context, req *pbaccess.ResourcePodSubnetActionDeleteArgsDTO) (*pbaccess.ResourcePodSubnetActionDeleteResponseDTO, error) {
	node, err := NodeName(req.Node)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.Handlers.Delete(ctx, &pbaccess.ResourcePodSubnetActionDeleteArgsDTO{Node: node, ExpectRevision: req.ExpectRevision})
}

func (s *Service) validate(req *pbaccess.ResourcePodSubnetActionApplyArgsDTO) error {
	node, err := NodeName(req.Node)
	if err != nil {
		return err
	}
	p, err := podnet.ParseNodeSubnet(req.Subnet)
	if err != nil {
		return err
	}
	if c := Overlapping(s.Handlers.Desired(), node, p); c != nil {
		return fmt.Errorf("subnet %v overlaps node %q's %s", p, c.Node, c.Subnet)
	}
	req.Node, req.Subnet = node, p.String()
	return nil
}

// Overlapping returns a declaration of a node other than node whose subnet
// overlaps p, or nil. A stored subnet that does not parse (state restored from
// before a check) is taken as overlapping nothing; the reconcile does not push
// it either.
func Overlapping(items []*pbaccess.ResourcePodSubnetActionGetResponseDTO, node string, p netip.Prefix) *pbaccess.ResourcePodSubnetActionGetResponseDTO {
	for _, it := range items {
		if it.Node == node {
			continue
		}
		q, err := podnet.ParseNodeSubnet(it.Subnet)
		if err != nil {
			continue
		}
		if p.Overlaps(q) {
			return it
		}
	}
	return nil
}
