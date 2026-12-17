package reconcile

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/on-keyday/kscale/dpbroker"
	"github.com/on-keyday/kscale/peer"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/rpc"
	"github.com/on-keyday/kscale/service/podsubnet"
	"github.com/on-keyday/kscale/workload/podnet"
)

// PodSubnetDesired is the desired-state source the PodSubnet controller reconciles.
type PodSubnetDesired interface {
	Desired() []*pbaccess.ResourcePodSubnetActionGetResponseDTO
	OnChange(func())
	Generation() uint64
}

// PodSubnet pushes each workload node its pod subnet via
// WorkloadService.SetPodSubnet, on desired change and on node connect. Unlike the
// generated per-node loops it also pushes "" to a node with no declaration, so
// a deleted pod_subnet stops being used: otherwise the node would keep
// allocating from a subnet the control plane may give another node. A node
// with no declaration allocates from its CNI config's subnet, which the control
// plane does not see: pod IPs are unique only among declared nodes.
func PodSubnet(ctx context.Context, store PodSubnetDesired, broker *dpbroker.Broker, status *Status, logger *slog.Logger) {
	q := newPushQueue("pod_subnet", status, store.Generation, func(dpType string, p *peer.Peer) {
		if !dpbroker.Matches("workload", dpType) {
			return
		}
		gen := store.Generation() // read before Desired(): the value sent includes every change up to gen
		subnet, err := PodSubnetForNode(store.Desired(), p.CommonName())
		if err == nil {
			c := pb.NewWorkloadServiceClient(rpc.NewTrsfStreamSource(p.Streams(), logger))
			_, err = c.SetPodSubnet(ctx, &pb.WorkloadServiceSetPodSubnetRequest{Subnet: subnet})
			// An agent that predates SetPodSubnet allocates from its CNI
			// config's subnet, which is what "" asks for.
			if err != nil && subnet == "" && isUnimplemented(err) {
				err = nil
			}
		}
		status.Record("pod_subnet", p.CommonName(), gen, time.Now(), err)
		if err != nil {
			logger.Error("reconcile pod_subnet: push failed", "node", p.CommonName(), "error", err)
		}
	})
	store.OnChange(func() { broker.ForEachNode(q.Push) })
	broker.OnConnect(q.Push)
}

// PodSubnetForNode is the subnet the node with commonName gets: its
// declaration's, or "" with none. A declaration that apply would refuse now
// (invalid, or overlapping another node's: state restored from before the
// check) is an error, and nothing is pushed: the node keeps what it has rather
// than take a subnet another node may use.
func PodSubnetForNode(items []*pbaccess.ResourcePodSubnetActionGetResponseDTO, commonName string) (string, error) {
	node, err := podsubnet.NodeName(commonName)
	if err != nil {
		return "", err
	}
	for _, it := range items {
		if it.Node != node {
			continue
		}
		p, err := podnet.ParseNodeSubnet(it.Subnet)
		if err != nil {
			return "", fmt.Errorf("pod_subnet %q: %w", it.Node, err)
		}
		if c := podsubnet.Overlapping(items, it.Node, p); c != nil {
			return "", fmt.Errorf("pod_subnet %q: %v overlaps node %q's %s", it.Node, p, c.Node, c.Subnet)
		}
		return p.String(), nil
	}
	return "", nil
}
