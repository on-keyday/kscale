package reconcile

import (
	"context"
	"log/slog"
	"slices"
	"sort"
	"time"

	"github.com/on-keyday/kscale/dpbroker"
	"github.com/on-keyday/kscale/peer"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/rpc"
	"github.com/on-keyday/kscale/workload"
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

// ContainerSecrets is where the container reconcile resolves secret_env names
// (satisfied by the workload_secret store). tag is the keyed digest of the value
// that enters the spec hash on the node.
type ContainerSecrets interface {
	Lookup(name string) (value, tag string, ok bool)
	OnChange(func())
	Generation() uint64
}

// containerRequest builds one node's ApplyContainers request: every desired
// container onNode accepts, plus the values of the workload_secrets THOSE
// containers reference and no others — the scope of the Kubernetes node
// authorizer (a kubelet reads only the secrets of pods bound to its node). A
// referenced secret that does not exist is left out; the agent then refuses to
// create that container and keeps a running one.
func containerRequest(desired []*pbaccess.ResourceContainerActionGetResponseDTO, onNode func(*pbaccess.ResourceContainerActionGetResponseDTO) bool, secrets ContainerSecrets) *pb.WorkloadServiceApplyContainersRequest {
	req := &pb.WorkloadServiceApplyContainersRequest{}
	sent := map[string]bool{}
	for _, item := range desired {
		if !onNode(item) {
			continue
		}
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
			Egress:       item.Egress,
			PeerPorts:    item.PeerPorts,

			CpuLimitMillicores: item.CpuLimitMillicores,
			MemoryLimitBytes:   item.MemoryLimitBytes,
			SecretEnv:          item.SecretEnv,
		})
		if secrets == nil {
			continue
		}
		for _, name := range workload.SecretNames(item.SecretEnv) {
			if sent[name] {
				continue
			}
			if value, tag, ok := secrets.Lookup(name); ok {
				sent[name] = true
				req.Secrets = append(req.Secrets, &pb.WorkloadServiceSecret{Name: name, Value: value, Tag: tag})
			}
		}
	}
	return req
}

// ContainersUsingSecret names the desired containers whose secret_env references
// the workload_secret name, sorted.
func ContainersUsingSecret(desired []*pbaccess.ResourceContainerActionGetResponseDTO, name string) []string {
	var out []string
	for _, item := range desired {
		if slices.Contains(workload.SecretNames(item.SecretEnv), name) {
			out = append(out, item.Name)
		}
	}
	sort.Strings(out)
	return out
}

// Container wires the container reconcile loop. Unlike the per-item file plane,
// the workload agent's WorkloadService.ApplyContainers takes the FULL desired set
// for a node in one call, so this pushes each connected workload node its complete
// matching set — on desired change, on a workload_secret change and on
// (re)connect. An empty set is a valid push: it removes every managed container on
// that node. Only workload dp_type nodes serve WorkloadService, so other node
// types are skipped. Custom (not generated) because of the per-node aggregation +
// the workload-only targeting + the secret resolution.
//
// ApplyContainers REPLACES the node's set, so a push that read an older set and landed
// after a newer one would remove the newer containers until the next change; the pushes
// to one node therefore go through a pushQueue.
func Container(ctx context.Context, store ContainerDesired, secrets ContainerSecrets, broker *dpbroker.Broker, status *Status, logger *slog.Logger) {
	containerLoop(ctx, store, secrets, broker, status, logger, func(ctx context.Context, p *peer.Peer, req *pb.WorkloadServiceApplyContainersRequest) error {
		c := pb.NewWorkloadServiceClient(rpc.NewTrsfStreamSource(p.Streams(), logger))
		_, err := c.ApplyContainers(ctx, req)
		return err
	})
}

// containerLoop is Container with the RPC passed in (send), so a test can stand in for
// the node.
func containerLoop(ctx context.Context, store ContainerDesired, secrets ContainerSecrets, broker containerNodes, status *Status, logger *slog.Logger, send func(context.Context, *peer.Peer, *pb.WorkloadServiceApplyContainersRequest) error) {
	// The push sends peer p its complete desired container set (every desired
	// container whose Node selector matches p, with the secrets those containers
	// reference). Always called for workload peers, even with an empty set. A secret
	// change re-pushes through the same queue, so a rotation racing a container apply
	// or a reconnect cannot deliver the older snapshot last.
	// A push is stamped with the larger of the two stores' generations (both come from
	// desiredstate.NextGeneration, so they are comparable): a secret change moves it
	// too, so a secret apply can confirm its own push, and a push it gave up waiting for
	// is marked not confirmed instead of hiding behind the last outcome.
	gen := store.Generation
	if secrets != nil {
		gen = func() uint64 { return max(store.Generation(), secrets.Generation()) }
	}
	q := newPushQueue("container", status, gen, func(_ string, p *peer.Peer) {
		gen := gen() // read before Desired() and the secrets: the request includes every change up to gen
		req := containerRequest(store.Desired(), func(item *pbaccess.ResourceContainerActionGetResponseDTO) bool {
			return broker.MatchSpecificity(item.Node, "workload", p) > 0
		}, secrets)
		err := send(ctx, p, req)
		status.Record("container", p.CommonName(), gen, time.Now(), err)
		if err != nil {
			// The count only: the request carries secret values.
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
	if secrets != nil {
		secrets.OnChange(pushAllWorkloadNodes)
	}
	broker.OnConnect(func(dpType string, p *peer.Peer) {
		if dpType == "workload" {
			q.Push(dpType, p) // converge the (re)connected workload node to its desired set
		}
	})
}
