package reconcile

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/on-keyday/kscale/dpbroker"
	"github.com/on-keyday/kscale/internal/safe"
	"github.com/on-keyday/kscale/peer"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	wkt "github.com/on-keyday/kscale/protobuf/wkt"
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

// ContainerSecrets is where the container reconcile resolves the names in
// secret_env, secret_files and image_pull_secret (satisfied by the workload_secret store). tag is the keyed digest of the value
// that enters the spec hash on the node.
type ContainerSecrets interface {
	Lookup(name string) (value, tag string, ok bool)
	OnChange(func())
	Generation() uint64
}

// legacyContainerSpecFields is the highest WorkloadServiceContainerSpec field
// number an agent that predates Features is taken to know: every field that
// existed when Features was added. The agents running then apply all of them,
// and a control plane updated before its agents must not stop what those
// agents run. An agent built before some of fields 15-20 is therefore not
// detected; it drops them as it did before Features existed. The check covers
// the fields added after Features.
const legacyContainerSpecFields = 20

// seccompSpecField is WorkloadServiceContainerSpec.seccomp's field number.
const seccompSpecField = 23

// ContainerSpecFields is the set of WorkloadServiceContainerSpec field numbers
// one node's agent knows (decodes and applies).
type ContainerSpecFields map[uint64]bool

// LegacyContainerSpecFields is what an agent that predates Features knows.
func LegacyContainerSpecFields() ContainerSpecFields {
	k := ContainerSpecFields{}
	for n := uint64(1); n <= legacyContainerSpecFields; n++ {
		k[n] = true
	}
	return k
}

// AllContainerSpecFields is every field this binary knows: what an agent built
// from the same tree reports.
func AllContainerSpecFields() ContainerSpecFields {
	k := ContainerSpecFields{}
	for n := range containerSpecFieldNames() {
		k[n] = true
	}
	return k
}

// featuresClient is the part of the WorkloadService client NodeContainerSpecFields uses.
type featuresClient interface {
	Features(context.Context, *wkt.Empty) (*pb.WorkloadServiceFeaturesResponse, error)
}

// NodeContainerSpecFields asks a node's agent which ContainerSpec fields it
// knows. An agent without the Features method (Unimplemented) predates it and
// gets the legacy set; any other error is returned (the caller does not push
// on a guess).
func NodeContainerSpecFields(ctx context.Context, c featuresClient) (ContainerSpecFields, error) {
	resp, err := c.Features(ctx, &wkt.Empty{})
	if isUnimplemented(err) {
		return LegacyContainerSpecFields(), nil
	}
	if err != nil {
		return nil, fmt.Errorf("Features: %w", err)
	}
	k := ContainerSpecFields{}
	for _, n := range resp.ContainerSpecFields {
		k[uint64(n)] = true
	}
	return k, nil
}

// containerSpecFieldNames maps each ContainerSpec field number this binary
// knows to its proto name, for the reason a container is withheld.
var containerSpecFieldNames = sync.OnceValue(func() map[uint64]string {
	fields, err := pb.KnownFields[pb.WorkloadServiceContainerSpec]()
	if err != nil {
		panic(err) // a generated type the helper cannot read: caught by the tests
	}
	m := make(map[uint64]string, len(fields))
	for _, f := range fields {
		m[f.Number] = f.Name
	}
	return m
})

// Unsupported names the fields spec sets that the agent does not know, in
// field-number order; empty when the agent can run spec as declared. A field
// is "set" when the encoder writes it (non-zero / non-empty), so a container
// that does not use a newer field is not affected by an agent lacking it.
func (k ContainerSpecFields) Unsupported(spec *pb.WorkloadServiceContainerSpec) ([]string, error) {
	b, err := spec.Append(nil)
	if err != nil {
		return nil, err
	}
	used, err := pb.PresentFields(b)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, n := range used {
		if k[n] {
			continue
		}
		name, ok := containerSpecFieldNames()[n]
		if !ok {
			name = fmt.Sprintf("field %d", n)
		}
		out = append(out, name)
	}
	return out, nil
}

// withheldReason is why a container is not sent to a node whose agent does not
// know a field it uses.
func withheldReason(missing []string) string {
	return "the node's workload agent does not support " + strings.Join(missing, ", ") + "; update the agent"
}

// ContainerWithheld reports whether a desired container must not be sent to a
// node whose agent knows the fields k, and why. The agent's decoder would drop
// the fields it does not know and run a container other than the declared one
// (no limits, no secret env, no egress) as if it were the declared one.
//
// One value is safe to drop: seccomp "unconfined". An agent without the field
// runs every container unconfined, which is what it asks for. So a container
// that needs it can be declared before the agents that filter are deployed.
func ContainerWithheld(spec *pb.WorkloadServiceContainerSpec, k ContainerSpecFields) (string, bool) {
	if !k[seccompSpecField] && spec.Seccomp == workload.SeccompUnconfined {
		s := *spec
		s.Seccomp = ""
		spec = &s
	}
	missing, err := k.Unsupported(spec)
	if err != nil {
		return "cannot check the spec against the node's agent: " + err.Error(), true
	}
	if len(missing) == 0 {
		return "", false
	}
	return withheldReason(missing), true
}

// ContainerSpecOf is the wire spec of a desired container.
func ContainerSpecOf(item *pbaccess.ResourceContainerActionGetResponseDTO) *pb.WorkloadServiceContainerSpec {
	spec := &pb.WorkloadServiceContainerSpec{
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
		SecretFiles:        item.SecretFiles,
		UpdateDeadline:     item.UpdateDeadline,
		Seccomp:            item.Seccomp,
		UserNamespace:      item.UserNamespace,
		RunAs:              item.RunAs,
		NoNewPrivs:         item.NoNewPrivs,
		ReadonlyRootfs:     item.ReadonlyRootfs,
		IdentityDir:        item.IdentityDir,
		Dns:                item.Dns,
		ImagePullSecret:    item.ImagePullSecret,
	}
	// Only with update_deadline: on every container, the field would withhold
	// all of them from an agent that does not know it.
	if item.UpdateDeadline != 0 {
		spec.Revision = item.Revision
	}
	return spec
}

// containerRequest builds one node's ApplyContainers request: every desired
// container onNode accepts, plus the values of the workload_secrets THOSE
// containers reference and no others — the scope of the Kubernetes node
// authorizer (a kubelet reads only the secrets of pods bound to its node). A
// referenced secret that does not exist is left out; the agent then refuses to
// create that container (for image_pull_secret: to pull its image) and keeps a running one.
//
// A container that sets a field the node's agent does not know (known) is left
// out too, with its secrets, and named in withheld (name -> reason): the agent
// removes it (or never creates it) rather than run it without that field.
func containerRequest(desired []*pbaccess.ResourceContainerActionGetResponseDTO, onNode func(*pbaccess.ResourceContainerActionGetResponseDTO) bool, secrets ContainerSecrets, known ContainerSpecFields) (req *pb.WorkloadServiceApplyContainersRequest, withheld map[string]string) {
	req = &pb.WorkloadServiceApplyContainersRequest{}
	withheld = map[string]string{}
	sent := map[string]bool{}
	for _, item := range desired {
		if !onNode(item) {
			continue
		}
		spec := ContainerSpecOf(item)
		if reason, skip := ContainerWithheld(spec, known); skip {
			withheld[item.Name] = reason
			continue
		}
		req.Containers = append(req.Containers, spec)
		if secrets == nil {
			continue
		}
		for _, name := range workload.SecretNames(item.SecretEnv, item.SecretFiles, item.ImagePullSecret) {
			if sent[name] {
				continue
			}
			if value, tag, ok := secrets.Lookup(name); ok {
				sent[name] = true
				req.Secrets = append(req.Secrets, &pb.WorkloadServiceSecret{Name: name, Value: value, Tag: tag})
			}
		}
	}
	return req, withheld
}

// ContainersUsingSecret names the desired containers whose secret_env,
// secret_files or image_pull_secret reference the workload_secret name, sorted.
func ContainersUsingSecret(desired []*pbaccess.ResourceContainerActionGetResponseDTO, name string) []string {
	var out []string
	for _, item := range desired {
		if slices.Contains(workload.SecretNames(item.SecretEnv, item.SecretFiles, item.ImagePullSecret), name) {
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
//
// identities, when not nil, issues and revokes the certificates of the containers that
// declare identity_dir (container_identity.go).
func Container(ctx context.Context, store ContainerDesired, secrets ContainerSecrets, broker *dpbroker.Broker, status *Status, logger *slog.Logger, identities *ContainerIdentities) {
	rpc := workloadRPC{logger}
	if identities == nil {
		containerLoop(ctx, store, secrets, broker, status, logger, rpc)
		return
	}
	// Before the loop registers its own: a deleted container's certificate is revoked first,
	// not after the pushes, which may wait for a node that does not answer.
	store.OnChange(identities.Reap)
	push := containerLoop(ctx, store, secrets, broker, status, logger, identityNode{containerNode: rpc, agent: rpc, ids: identities, status: status})
	safe.Go(logger, "container-identities", func() { identities.run(ctx, broker, push) })
}

// containerNode is the agent side of a container push: which spec fields the
// node's agent knows, and the push itself.
type containerNode interface {
	fields(context.Context, *peer.Peer) (ContainerSpecFields, error)
	apply(context.Context, *peer.Peer, *pb.WorkloadServiceApplyContainersRequest) error
}

// workloadRPC is containerNode over the node's WorkloadService.
type workloadRPC struct{ logger *slog.Logger }

func (w workloadRPC) client(p *peer.Peer) pb.WorkloadServiceClient {
	return pb.NewWorkloadServiceClient(rpc.NewTrsfStreamSource(p.Streams(), w.logger))
}

func (w workloadRPC) fields(ctx context.Context, p *peer.Peer) (ContainerSpecFields, error) {
	return NodeContainerSpecFields(ctx, w.client(p))
}

func (w workloadRPC) apply(ctx context.Context, p *peer.Peer, req *pb.WorkloadServiceApplyContainersRequest) error {
	_, err := w.client(p).ApplyContainers(ctx, req)
	return err
}

// containerLoop is Container with the node's RPCs passed in, so a test can stand in for
// the node. push sends one connected workload node its set again.
func containerLoop(ctx context.Context, store ContainerDesired, secrets ContainerSecrets, broker containerNodes, status *Status, logger *slog.Logger, node containerNode) (push func(*peer.Peer)) {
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
		// Asked on every push, not once per connection: one small round trip, and
		// nothing to keep in step with reconnects.
		known, err := node.fields(ctx, p)
		if err != nil {
			// No push on a guess: the node keeps what it runs until the next push.
			status.Record("container", p.CommonName(), gen, time.Now(), err)
			logger.Error("reconcile container: cannot read the agent's spec fields", "node", p.CommonName(), "error", err)
			return
		}
		req, withheld := containerRequest(store.Desired(), func(item *pbaccess.ResourceContainerActionGetResponseDTO) bool {
			return broker.MatchSpecificity(item.Node, "workload", p) > 0
		}, secrets, known)
		// The agent refuses a push older than one it applied (a handler that waited
		// while a newer push went through), by this generation.
		req.Generation = gen
		err = node.apply(ctx, p, req)
		if err != nil {
			// The count only: the request carries secret values.
			logger.Error("reconcile container: ApplyContainers failed", "node", p.CommonName(), "count", len(req.Containers), "error", err)
		}
		for name, reason := range withheld {
			logger.Warn("reconcile container: withheld from node", "node", p.CommonName(), "container", name, "reason", reason)
		}
		// A withheld container is not a failed push: the node's container status
		// stays OK, so an apply of another container (or a secret) is not answered
		// with it. The apply of the withheld container itself, and container diff,
		// report it (Status.Withheld). Only after a push that went through: a failed
		// one (the node gone, its record already cleared) must not write a record back.
		if err == nil {
			status.SetWithheld("container", p.CommonName(), gen, withheld)
		}
		status.Record("container", p.CommonName(), gen, time.Now(), err)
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
	return func(p *peer.Peer) { q.Push("workload", p) }
}
