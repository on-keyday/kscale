package reconcile

import (
	"context"
	"log/slog"
	"time"

	"github.com/on-keyday/kscale/dpbroker"
	"github.com/on-keyday/kscale/peer"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/rpc"
)

// ContainerDesired is the desired-state source the Container controller reconciles
// (satisfied by the generated container store).
type ContainerDesired interface {
	Desired() []*pbaccess.ResourceContainerActionGetResponseDTO
	OnChange(func())
	Generation() uint64
}

// containerNodes is the part of *dpbroker.Broker the Container loop uses.
type containerNodes interface {
	ForEachNode(func(dpType string, p *peer.Peer))
	OnConnect(func(dpType string, p *peer.Peer))
	MatchSpecificity(selector, dpType string, p *peer.Peer) int
}

// Container wires the container reconcile loop. Unlike the per-item file plane,
// the workload agent's WorkloadService.ApplyContainers takes the FULL desired set
// for a node in one call, so this pushes each connected workload node its complete
// matching set — on desired change and on (re)connect. An empty set is a valid
// push: it removes every managed container on that node. Only workload dp_type
// nodes serve WorkloadService, so other node types are skipped. Custom (not
// generated) because of the per-node aggregation + the workload-only targeting.
//
// ApplyContainers REPLACES the node's set, so a push that read an older set and landed
// after a newer one would remove the newer containers until the next change; the pushes
// to one node therefore go through a pushQueue.
func Container(ctx context.Context, store ContainerDesired, broker *dpbroker.Broker, status *Status, logger *slog.Logger) {
	containerLoop(ctx, store, broker, status, logger, func(ctx context.Context, p *peer.Peer, req *pb.WorkloadServiceApplyContainersRequest) error {
		c := pb.NewWorkloadServiceClient(rpc.NewTrsfStreamSource(p.Streams(), logger))
		_, err := c.ApplyContainers(ctx, req)
		return err
	})
}

// containerLoop is Container with the RPC passed in (send), so a test can stand in for
// the node.
func containerLoop(ctx context.Context, store ContainerDesired, broker containerNodes, status *Status, logger *slog.Logger, send func(context.Context, *peer.Peer, *pb.WorkloadServiceApplyContainersRequest) error) {
	// The push sends peer p its complete desired container set (every desired
	// container whose Node selector matches p). Always called for workload peers,
	// even with an empty set.
	q := newPushQueue("container", status, store.Generation, func(_ string, p *peer.Peer) {
		gen := store.Generation() // read before Desired(): the set sent includes every change up to gen
		req := &pb.WorkloadServiceApplyContainersRequest{}
		for _, item := range store.Desired() {
			if broker.MatchSpecificity(item.Node, "workload", p) > 0 {
				req.Containers = append(req.Containers, &pb.WorkloadServiceContainerSpec{
					Name:         item.Name,
					Image:        item.Image,
					Command:      item.Command,
					Args:         item.Args,
					Env:          item.Env,
					Mounts:       item.Mounts,
					Restart:      item.Restart,
					Network:      item.Network,
					Ports:        item.Ports,
					Volumes:      item.Volumes,
					Devices:      item.Devices,
					Capabilities: item.Capabilities,
					EnvFiles:     item.EnvFiles,
					StopTimeout:  item.StopTimeout,
					LocalPorts:   item.LocalPorts,

					CpuLimitMillicores: item.CpuLimitMillicores,
					MemoryLimitBytes:   item.MemoryLimitBytes,
				})
			}
		}
		err := send(ctx, p, req)
		status.Record("container", p.CommonName(), gen, time.Now(), err)
		if err != nil {
			logger.Error("reconcile container: ApplyContainers failed", "node", p.CommonName(), "count", len(req.Containers), "error", err)
		}
	})

	pushAllWorkloadNodes := func() {
		broker.ForEachNode(func(dpType string, p *peer.Peer) {
			if dpType == "workload" {
				q.Push(dpType, p)
			}
		})
	}

	store.OnChange(pushAllWorkloadNodes)
	broker.OnConnect(func(dpType string, p *peer.Peer) {
		if dpType == "workload" {
			q.Push(dpType, p) // converge the (re)connected workload node to its desired set
		}
	})
}
