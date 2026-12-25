package reconcile

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"reflect"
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
	framewire "github.com/on-keyday/kscale/rpc/wire"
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

// diskLimitSpecField is WorkloadServiceContainerSpec.disk_limit_bytes' field number.
const diskLimitSpecField = 38

// diskActionSpecField is WorkloadServiceContainerSpec.disk_limit_action's field number.
const diskActionSpecField = 39

// identityDirSpecField is WorkloadServiceContainerSpec.identity_dir's field number.
const identityDirSpecField = 29

// egress6SpecField is WorkloadServiceContainerSpec.egress6's field number.
const egress6SpecField = 40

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

// ChecksDiskLimit reports whether the agent measures the disk that containers use and
// compares it with disk_limit_bytes.
func (k ContainerSpecFields) ChecksDiskLimit() bool { return k[diskLimitSpecField] }

// StopsAtDiskLimit reports whether the agent stops a container for disk_limit_action "stop".
func (k ContainerSpecFields) StopsAtDiskLimit() bool { return k[diskActionSpecField] }

// ReadsEgressNames reports whether the agent takes DNS names and "dns:" servers in
// egress. They are values of a field that is older than they are, so no field number
// says so; the change right after the one that brought them added identity_dir.
func (k ContainerSpecFields) ReadsEgressNames() bool { return k[identityDirSpecField] }

// ReadsEgressIPv6 reports whether the agent takes IPv6 destinations in egress.
func (k ContainerSpecFields) ReadsEgressIPv6() bool { return k[egress6SpecField] }

// leaveOutEgress takes out of spec's egress what an agent with the fields k does not
// know: the DNS names, the IPv6 destinations.
func leaveOutEgress(spec *pb.WorkloadServiceContainerSpec, k ContainerSpecFields) {
	if !k.ReadsEgressNames() {
		spec.Egress, _ = workload.EgressWithoutNames(spec.Egress)
	}
	if !k.ReadsEgressIPv6() {
		spec.Egress6 = nil
	}
}

// EgressLeftOut is why an agent with the fields k is sent the container without part of
// its declared egress, a reason for each part; none if it is sent all.
func EgressLeftOut(egress []string, k ContainerSpecFields) []string {
	var why []string
	if _, names := workload.EgressWithoutNames(egress); names && !k.ReadsEgressNames() {
		why = append(why, NoEgressNames)
	}
	if _, ipv6 := workload.SplitEgressIPv6(egress); len(ipv6) > 0 && !k.ReadsEgressIPv6() {
		why = append(why, NoEgressIPv6)
	}
	return why
}

// NoEgressNames is why the DNS names of a container's egress are left out.
const NoEgressNames = "the node's workload agent does not support names in egress; update the agent"

// NoEgressIPv6 is why the IPv6 destinations of a container's egress are left out.
const NoEgressIPv6 = "the node's workload agent does not support IPv6 destinations in egress; update the agent"

// ContainerEgressResource is the Status.Withheld resource of the containers that were sent
// to a node without part of their egress.
const ContainerEgressResource = "container egress"

// egressLeftOut are the containers of req that leaveOutEgress changed for an agent with the
// fields k (name -> why), by their declarations.
func egressLeftOut(req *pb.WorkloadServiceApplyContainersRequest, desired []*pbaccess.ResourceContainerActionGetResponseDTO, k ContainerSpecFields) map[string]string {
	out := map[string]string{}
	sent := map[string]bool{}
	for _, c := range req.Containers {
		sent[c.Name] = true
	}
	for _, item := range desired {
		if why := EgressLeftOut(item.Egress, k); len(why) > 0 && sent[item.Name] {
			out[item.Name] = strings.Join(why, "; ")
		}
	}
	return out
}

// leaveOutDisk clears the disk fields of spec that an agent with the fields k does not
// know, and the revision if it is there for them alone.
func leaveOutDisk(spec *pb.WorkloadServiceContainerSpec, k ContainerSpecFields) {
	if !k.ChecksDiskLimit() {
		spec.DiskLimitBytes = 0
	}
	if !k.StopsAtDiskLimit() {
		spec.DiskLimitAction = ""
		if spec.UpdateDeadline == 0 {
			spec.Revision = 0
		}
	}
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
//
// disk_limit_bytes and disk_limit_action are safe to leave out at any value: without them
// the container runs as declared, but nobody looks at what it uses. To remove it for that
// would do what the limit is there to prevent others from suffering. containerRequest
// leaves them out, and container diff says so (ChecksDiskLimit, StopsAtDiskLimit).
//
// DNS names and IPv6 destinations in egress are left out likewise (leaveOutEgress): the
// container then reaches less than declared, never more. An agent that is sent such names
// leaves the whole container out of the datapath, its VIP ports too, and to withhold it
// would end it.
func ContainerWithheld(spec *pb.WorkloadServiceContainerSpec, k ContainerSpecFields) (string, bool) {
	if !k[seccompSpecField] && spec.Seccomp == workload.SeccompUnconfined {
		s := *spec
		s.Seccomp = ""
		spec = &s
	}
	if spec.DiskLimitBytes != 0 || spec.DiskLimitAction != "" || len(spec.Egress6) > 0 {
		s := *spec
		leaveOutDisk(&s, k)
		leaveOutEgress(&s, k)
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

// PeerGroupMembers is who is in each peer group (peer_groups of the pod-network
// containers): group -> container names, sorted.
func PeerGroupMembers(desired []*pbaccess.ResourceContainerActionGetResponseDTO) map[string][]string {
	m := map[string][]string{}
	for _, item := range desired {
		if item.Network != workload.NetworkPod {
			continue
		}
		for _, g := range item.PeerGroups {
			m[g] = append(m[g], item.Name)
		}
	}
	for _, names := range m {
		slices.Sort(names)
	}
	return m
}

// splitPeerPorts is a declaration's peer_ports as they go to the node: those that name
// containers, those that name groups, and the members of these ("<group>:<container>",
// in the order of the entries, so that the same declarations give the same push).
func splitPeerPorts(self string, entries []string, groups map[string][]string) (ports, groupPorts, members []string) {
	parsed, err := workload.ParsePeerPorts(self, entries)
	if err != nil {
		return entries, nil, nil // apply refuses it; the agent does too, and says why
	}
	seen := map[string]bool{}
	for i, p := range parsed {
		g, ok := p.Group()
		if !ok {
			ports = append(ports, entries[i])
			continue
		}
		groupPorts = append(groupPorts, entries[i])
		if seen[g] {
			continue
		}
		seen[g] = true
		for _, name := range groups[g] {
			if name != self {
				members = append(members, g+":"+name)
			}
		}
	}
	return ports, groupPorts, members
}

// ContainerSpecOf is the wire spec of a desired container. groups is who is in each peer
// group (PeerGroupMembers). The container's own peer_groups are not in the spec: they
// change what the nodes of others let in, not what its own node does with it.
func ContainerSpecOf(item *pbaccess.ResourceContainerActionGetResponseDTO, groups map[string][]string) *pb.WorkloadServiceContainerSpec {
	peerPorts, peerGroupPorts, peerGroupMembers := splitPeerPorts(item.Name, item.PeerPorts, groups)
	egress, egress6 := workload.SplitEgressIPv6(item.Egress)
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
		Egress:       egress,
		Egress6:      egress6,
		PeerPorts:    peerPorts,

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
		EgressMaxAge:       item.EgressMaxAge,
		PeerGroupPorts:     peerGroupPorts,
		PeerGroupMembers:   peerGroupMembers,
		PidsLimit:          item.PidsLimit,
		DiskLimitBytes:     item.DiskLimitBytes,
		DiskLimitAction:    item.DiskLimitAction,
		RuntimeHandler:     item.RuntimeHandler,
		ApparmorProfile:    item.ApparmorProfile,
	}
	// Only with what needs it: on every container, the field would withhold
	// all of them from an agent that does not know it.
	if item.UpdateDeadline != 0 || item.DiskLimitAction == workload.DiskActionStop {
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
// removes it (or never creates it) rather than run it without that field. Only
// the disk limit and what the agent does not know of egress are left out of the container instead
// (ContainerWithheld).
func containerRequest(desired []*pbaccess.ResourceContainerActionGetResponseDTO, onNode func(*pbaccess.ResourceContainerActionGetResponseDTO) bool, secrets ContainerSecrets, known ContainerSpecFields) (req *pb.WorkloadServiceApplyContainersRequest, withheld map[string]string) {
	req = &pb.WorkloadServiceApplyContainersRequest{}
	withheld = map[string]string{}
	sent := map[string]bool{}
	groups := PeerGroupMembers(desired) // of all nodes: a caller may run on another
	for _, item := range desired {
		if !onNode(item) {
			continue
		}
		spec := ContainerSpecOf(item, groups)
		if reason, skip := ContainerWithheld(spec, known); skip {
			withheld[item.Name] = reason
			continue
		}
		leaveOutDisk(spec, known)
		leaveOutEgress(spec, known)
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
	// The store's order is not a property of the set (sameSet).
	slices.SortFunc(req.Containers, func(a, b *pb.WorkloadServiceContainerSpec) int { return strings.Compare(a.Name, b.Name) })
	slices.SortFunc(req.Secrets, func(a, b *pb.WorkloadServiceSecret) int { return strings.Compare(a.Name, b.Name) })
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
//
// The result tells which nodes hold what is declared for them.
func Container(ctx context.Context, store ContainerDesired, secrets ContainerSecrets, broker *dpbroker.Broker, status *Status, logger *slog.Logger, identities *ContainerIdentities) *ContainerDeliveries {
	rpc := workloadRPC{logger}
	if identities == nil {
		_, _, deliveries := containerLoop(ctx, store, secrets, broker, status, logger, rpc)
		return deliveries
	}
	// Before the loop registers its own: a deleted container's certificate is revoked first,
	// not after the pushes, which may wait for a node that does not answer.
	store.OnChange(identities.Reap)
	_, redeliver, deliveries := containerLoop(ctx, store, secrets, broker, status, logger, identityNode{containerNode: rpc, agent: rpc, ids: identities, status: status})
	safe.Go(logger, "container-identities", func() { identities.run(ctx, broker, redeliver) })
	return deliveries
}

// containerNode is the agent side of a container push: which spec fields the
// node's agent knows, what the node needs before the push (prepare reports whether it
// brought the node something), the push itself, and the word that the set pushed at a
// generation is still current.
type containerNode interface {
	fields(context.Context, *peer.Peer) (ContainerSpecFields, error)
	prepare(context.Context, *peer.Peer, *pb.WorkloadServiceApplyContainersRequest) bool
	apply(context.Context, *peer.Peer, *pb.WorkloadServiceApplyContainersRequest) error
	confirm(ctx context.Context, p *peer.Peer, gen uint64) error
}

// workloadRPC is containerNode over the node's WorkloadService.
type workloadRPC struct{ logger *slog.Logger }

func (w workloadRPC) client(p *peer.Peer) pb.WorkloadServiceClient {
	return pb.NewWorkloadServiceClient(rpc.NewTrsfStreamSource(p.Streams(), w.logger))
}

func (w workloadRPC) fields(ctx context.Context, p *peer.Peer) (ContainerSpecFields, error) {
	return NodeContainerSpecFields(ctx, w.client(p))
}

func (workloadRPC) prepare(context.Context, *peer.Peer, *pb.WorkloadServiceApplyContainersRequest) bool {
	return false
}

func (w workloadRPC) apply(ctx context.Context, p *peer.Peer, req *pb.WorkloadServiceApplyContainersRequest) error {
	_, err := w.client(p).ApplyContainers(ctx, req)
	return err
}

func (w workloadRPC) confirm(ctx context.Context, p *peer.Peer, gen uint64) error {
	_, err := w.client(p).ConfirmContainers(ctx, &pb.WorkloadServiceConfirmContainersRequest{Generation: gen})
	return err
}

// prepareLimit bounds how long a push waits for containerNode.prepare. Until the agent has
// a push, a node that has connected again is confirmed for nothing, and prepare may wait
// for the node's runtime: with confirmEvery, less than workload.MinEgressMaxAge.
const prepareLimit = 15 * time.Second

// confirmEvery is how often each workload node hears that its set is still current.
// workload.MinEgressMaxAge leaves room for a few that get lost.
const confirmEvery = 15 * time.Second

// nodePushes is what the control plane knows of the last push on each connection: the
// request, whether it was lost on the way, and whether the node applied it.
type nodePushes struct {
	mu      sync.Mutex
	lost    map[*peer.Peer]bool
	sent    map[*peer.Peer]sentPush
	applied map[*peer.Peer]bool
}

// sentPush is a request as sent, and the spec fields it was made for.
type sentPush struct {
	req   *pb.WorkloadServiceApplyContainersRequest
	known ContainerSpecFields
}

func newNodePushes() *nodePushes {
	return &nodePushes{lost: map[*peer.Peer]bool{}, sent: map[*peer.Peer]sentPush{}, applied: map[*peer.Peer]bool{}}
}

func (n *nodePushes) markSent(p *peer.Peer, s sentPush) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.sent[p] = s
	delete(n.applied, p)
}

// markApplied notes that the node applied the request markSent noted last.
func (n *nodePushes) markApplied(p *peer.Peer) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.applied[p] = true
}

func (n *nodePushes) isApplied(p *peer.Peer) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.applied[p]
}

func (n *nodePushes) lastSent(p *peer.Peer) (sentPush, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	s, ok := n.sent[p]
	return s, ok
}

func (n *nodePushes) markLost(p *peer.Peer) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.lost[p] = true
}

// takeLost reports whether p's push was lost, and forgets it.
func (n *nodePushes) takeLost(p *peer.Peer) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	was := n.lost[p]
	delete(n.lost, p)
	return was
}

// peers returns the connections that something is known of.
func (n *nodePushes) peers() map[*peer.Peer]bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	all := maps.Clone(n.lost)
	for p := range n.sent {
		all[p] = true
	}
	return all
}

func (n *nodePushes) forget(p *peer.Peer) {
	n.mu.Lock()
	defer n.mu.Unlock()
	delete(n.lost, p)
	delete(n.sent, p)
	delete(n.applied, p)
}

// sameSet reports whether two requests bring a node the same, whatever their generation.
func sameSet(a, b *pb.WorkloadServiceApplyContainersRequest) bool {
	return reflect.DeepEqual(a.Containers, b.Containers) && reflect.DeepEqual(a.Secrets, b.Secrets)
}

// answered reports whether err is an answer that repeating the RPC would only bring
// again: the agent has the request (Unknown: its handler failed), or refuses its size
// (ResourceExhausted). It also covers a request the frame limit refused before it left
// (BodyTooLargeError, from the client's own size check): nothing reached the agent, but
// a repeat would send the same refused bytes, and only another set fits, which the next
// change of a declaration pushes by itself.
func answered(err error) bool {
	var rpcErr *rpc.RPCError
	if errors.As(err, &rpcErr) {
		return rpcErr.Status == framewire.RPCStatus_Unknown || rpcErr.Status == framewire.RPCStatus_ResourceExhausted
	}
	var tooLarge *rpc.BodyTooLargeError
	return errors.As(err, &tooLarge)
}

// confirmLoop tells every connected workload node, on each tick, that the set of its last
// push is still current. current returns that push's generation; false: the node was sent
// none, or its set has changed since. The agent matches the generation with what its
// datapath runs: a live connection alone would not show that a push is in force. A node
// that has not answered the last confirmation gets no second one meanwhile.
//
// A node whose last push was lost on the way gets it again. Without that, a connected
// node would stay unconfirmed until the next change of a declaration. The confirmations
// do not wait for that push, nor for any other: it may take as long as the node's runtime.
func confirmLoop(ctx context.Context, tick <-chan time.Time, broker containerNodes, current func(*peer.Peer) (uint64, bool), node containerNode,
	pushes *nodePushes, push func(*peer.Peer), logger *slog.Logger) {
	var mu sync.Mutex
	busy := map[*peer.Peer]bool{}
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick:
		}
		// Taken before the connected ones: a node that connects in between is not gone.
		gone := pushes.peers()
		broker.ForEachNode(func(dpType string, p *peer.Peer) {
			if dpType != "workload" {
				return
			}
			delete(gone, p)
			if pushes.takeLost(p) {
				safe.Go(logger, "container-push-again", func() { push(p) })
			}
			mu.Lock()
			defer mu.Unlock()
			if busy[p] {
				return
			}
			busy[p] = true
			safe.Go(logger, "container-confirm", func() {
				defer func() {
					mu.Lock()
					delete(busy, p)
					mu.Unlock()
				}()
				gen, ok := current(p)
				if !ok {
					return
				}
				ctx, cancel := context.WithTimeout(ctx, confirmEvery)
				defer cancel()
				// An older agent has no container that depends on this.
				if err := node.confirm(ctx, p, gen); err != nil && !isUnimplemented(err) {
					logger.Warn("reconcile container: declarations not confirmed to the node", "node", p.CommonName(), "error", err)
				}
			})
		})
		for p := range gone {
			pushes.forget(p)
		}
	}
}

// containerLoop is Container with the node's RPCs passed in, so a test can stand in for
// the node. push sends one connected workload node its set again. redeliver only does what
// comes before a push (containerNode.prepare), and pushes if that brought something to a
// node that is not known to have applied its set: perhaps for want of it.
func containerLoop(ctx context.Context, store ContainerDesired, secrets ContainerSecrets, broker containerNodes, status *Status, logger *slog.Logger, node containerNode) (push, redeliver func(*peer.Peer), deliveries *ContainerDeliveries) {
	return containerLoopTicked(ctx, store, secrets, broker, status, logger, node, containerTiming{time.Tick(confirmEvery), pushWaitLimit, prepareLimit})
}

// containerTiming is what a test sets otherwise than containerLoop does.
type containerTiming struct {
	confirm <-chan time.Time
	wait    time.Duration // pushQueue.limit
	prepare time.Duration
}

func containerLoopTicked(ctx context.Context, store ContainerDesired, secrets ContainerSecrets, broker containerNodes, status *Status, logger *slog.Logger, node containerNode, timing containerTiming) (push, redeliver func(*peer.Peer), deliveries *ContainerDeliveries) {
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
	pushes := newNodePushes()
	deliveries = &ContainerDeliveries{status: status, taken: map[string]takenSet{},
		request: func(cn string, known ContainerSpecFields) (*pb.WorkloadServiceApplyContainersRequest, map[string]string) {
			return containerRequest(store.Desired(), func(item *pbaccess.ResourceContainerActionGetResponseDTO) bool {
				return dpbroker.MatchSelector(item.Node, "workload", cn) > 0
			}, secrets, known)
		}}
	// The set of p as it is now, stamped with its generation. The same generation before
	// and after: one generation never names two sets, or the agent could take the word
	// that one is current for the other. names is egressLeftOut of the same set.
	request := func(p *peer.Peer, known ContainerSpecFields) (req *pb.WorkloadServiceApplyContainersRequest, withheld, names map[string]string) {
		for {
			g := gen()
			desired := store.Desired()
			req, withheld = containerRequest(desired, func(item *pbaccess.ResourceContainerActionGetResponseDTO) bool {
				return broker.MatchSpecificity(item.Node, "workload", p) > 0
			}, secrets, known)
			if gen() == g {
				req.Generation = g
				return req, withheld, egressLeftOut(req, desired, known)
			}
		}
	}
	prepare := func(p *peer.Peer, req *pb.WorkloadServiceApplyContainersRequest) bool {
		ctx, cancel := context.WithTimeout(ctx, timing.prepare)
		defer cancel()
		return node.prepare(ctx, p, req)
	}
	q := newPushQueue("container", status, gen, func(_ string, p *peer.Peer) {
		gen := gen()
		// Asked on every push, not once per connection: one small round trip, and
		// nothing to keep in step with reconnects.
		known, err := node.fields(ctx, p)
		if err != nil {
			// No push on a guess: the node keeps what it runs until the next push.
			pushes.markLost(p)
			status.Record("container", p.CommonName(), gen, time.Now(), err)
			logger.Error("reconcile container: cannot read the agent's spec fields", "node", p.CommonName(), "error", err)
			return
		}
		req, _, _ := request(p, known)
		prepare(p, req)
		// Again: the agent takes a push as current when it arrives, and the set may have
		// changed while prepare waited. A container that is new since then has its own push.
		// The agent refuses a push older than one it applied (a handler that waited while a
		// newer push went through), by the request's generation.
		req, withheld, names := request(p, known)
		gen = req.Generation
		// Not before prepare: until the agent has this push, it can match a confirmation
		// only with the one before.
		pushes.markSent(p, sentPush{req, known})
		deliveries.sending(p.CommonName(), req, known)
		err = node.apply(ctx, p, req)
		if err != nil {
			if !answered(err) {
				pushes.markLost(p)
			}
			// The count only: the request carries secret values.
			logger.Error("reconcile container: ApplyContainers failed", "node", p.CommonName(), "count", len(req.Containers), "error", err)
		} else {
			pushes.markApplied(p)
			deliveries.took(p.CommonName(), req, known)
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
			status.SetWithheld(ContainerEgressResource, p.CommonName(), gen, names)
		}
		status.Record("container", p.CommonName(), gen, time.Now(), err)
	})

	q.limit = timing.wait

	pushAllWorkloadNodes := func() {
		var wg sync.WaitGroup
		broker.ForEachNode(func(dpType string, p *peer.Peer) {
			if dpType == "workload" {
				// Side by side: a node that hangs must not keep the others at an older
				// set, which nobody confirms (confirmLoop).
				wg.Add(1)
				safe.Go(logger, "container-push", func() {
					defer wg.Done()
					q.Push(dpType, p)
				})
			}
		})
		wg.Wait()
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
	safe.Go(logger, "container-confirm-loop", func() {
		// By the set, not by the store's generation: that moves with every change for any
		// node, and the push that would bring a node the new one waits behind an earlier
		// push while the node's runtime does not answer.
		current := func(p *peer.Peer) (uint64, bool) {
			last, ok := pushes.lastSent(p)
			if !ok {
				return 0, false
			}
			now, _, _ := request(p, last.known)
			return last.req.Generation, sameSet(last.req, now)
		}
		confirmLoop(ctx, timing.confirm, broker, current, node, pushes, func(p *peer.Peer) { q.Push("workload", p) }, logger)
	})
	push = func(p *peer.Peer) { q.Push("workload", p) }
	redeliver = func(p *peer.Peer) {
		if last, ok := pushes.lastSent(p); ok {
			req, _, _ := request(p, last.known)
			// Not for a container whose first push is still to come: the agent may be busy
			// with the push before that, at whose end it removes the identities of all that
			// is not in it (workload.Engine.sweepIdentities).
			had := map[string]bool{}
			for _, spec := range last.req.Containers {
				had[spec.Name] = spec.IdentityDir != ""
			}
			req.Containers = slices.DeleteFunc(req.Containers, func(spec *pb.WorkloadServiceContainerSpec) bool { return !had[spec.Name] })
			if !prepare(p, req) || pushes.isApplied(p) {
				return
			}
		}
		push(p)
	}
	return push, redeliver, deliveries
}
