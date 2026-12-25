package reconcile

import (
	"context"
	"errors"
	"log/slog"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/on-keyday/kscale/peer"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	wkt "github.com/on-keyday/kscale/protobuf/wkt"
	"github.com/on-keyday/kscale/rpc"
	framewire "github.com/on-keyday/kscale/rpc/wire"
	"github.com/on-keyday/kscale/workload"
)

// fakeAgent stands in for a node's workload agent. Its spec fields come from
// features through the real NodeContainerSpecFields when set, else known (nil:
// every field this build has). It takes a push with send.
type fakeAgent struct {
	features featuresClient
	known    ContainerSpecFields
	send     func(context.Context, *peer.Peer, *pb.WorkloadServiceApplyContainersRequest) error
}

func (f fakeAgent) fields(ctx context.Context, _ *peer.Peer) (ContainerSpecFields, error) {
	if f.features != nil {
		return NodeContainerSpecFields(ctx, f.features)
	}
	if f.known == nil {
		return AllContainerSpecFields(), nil
	}
	return f.known, nil
}

func (fakeAgent) confirm(context.Context, *peer.Peer, uint64) error { return nil }

func (fakeAgent) prepare(context.Context, *peer.Peer, *pb.WorkloadServiceApplyContainersRequest) bool {
	return false
}

func (f fakeAgent) apply(ctx context.Context, p *peer.Peer, req *pb.WorkloadServiceApplyContainersRequest) error {
	return f.send(ctx, p, req)
}

type fakeSecrets map[string]string

func (f fakeSecrets) Lookup(name string) (string, string, bool) {
	v, ok := f[name]
	return v, "tag-" + name, ok
}
func (fakeSecrets) OnChange(func())    {}
func (fakeSecrets) Generation() uint64 { return 0 }

// A node's request carries the secrets its own containers reference, once each,
// and no other: a secret only a container on another node references stays off
// this node's wire. A reference to a missing secret is sent without a value.
func TestContainerRequestSendsOnlyThisNodesSecrets(t *testing.T) {
	desired := []*pbaccess.ResourceContainerActionGetResponseDTO{
		{Name: "a1", Node: "workload/a", SecretEnv: []string{"K=shared", "L=only-a"}},
		{Name: "a2", Node: "workload/a", SecretEnv: []string{"K=shared", "M=missing"}, SecretFiles: []string{"/run/k=file-a", "/run/s=shared"}},
		{Name: "a3", Node: "workload/a", ImagePullSecret: "pull-a"},
		{Name: "b1", Node: "workload/b", SecretEnv: []string{"K=only-b"}, ImagePullSecret: "pull-b"},
	}
	secrets := fakeSecrets{"shared": "v-shared", "only-a": "v-a", "only-b": "v-b", "file-a": "v-file", "pull-a": "v-pull-a", "pull-b": "v-pull-b", "unused": "v-unused"}
	onA := func(i *pbaccess.ResourceContainerActionGetResponseDTO) bool { return i.Node == "workload/a" }

	req, withheld := containerRequest(desired, onA, secrets, AllContainerSpecFields())
	if len(req.Containers) != 3 || len(withheld) != 0 {
		t.Fatalf("containers = %d (withheld %v), want 3", len(req.Containers), withheld)
	}
	if got := req.Containers[1].SecretEnv; len(got) != 2 || got[1] != "M=missing" {
		t.Fatalf("secret_env not passed through: %v", got)
	}
	got := map[string]string{}
	for _, s := range req.Secrets {
		if _, dup := got[s.Name]; dup {
			t.Fatalf("secret %q sent twice", s.Name)
		}
		got[s.Name] = s.Value
		if s.Tag != "tag-"+s.Name {
			t.Fatalf("secret %q tag = %q", s.Name, s.Tag)
		}
	}
	if req.Containers[2].ImagePullSecret != "pull-a" {
		t.Fatalf("image_pull_secret not passed through: %q", req.Containers[2].ImagePullSecret)
	}
	if len(got) != 4 || got["pull-a"] != "v-pull-a" || got["shared"] != "v-shared" || got["only-a"] != "v-a" || got["file-a"] != "v-file" {
		t.Fatalf("node a got secrets %v, want shared, only-a, file-a and pull-a", got)
	}

	none, _ := containerRequest(desired, func(*pbaccess.ResourceContainerActionGetResponseDTO) bool { return false }, secrets, AllContainerSpecFields())
	if len(none.Containers) != 0 || len(none.Secrets) != 0 {
		t.Fatalf("node with no containers got %v", none)
	}
}

func TestContainersUsingSecret(t *testing.T) {
	desired := []*pbaccess.ResourceContainerActionGetResponseDTO{
		{Name: "b", SecretEnv: []string{"K=api"}},
		{Name: "a", SecretEnv: []string{"X=db", "Y=api"}},
		{Name: "c", SecretEnv: []string{"K=apix"}, SecretFiles: []string{"/run/k=file"}},
		{Name: "d", ImagePullSecret: "login"},
	}
	if got := ContainersUsingSecret(desired, "login"); len(got) != 1 || got[0] != "d" {
		t.Fatalf("users of login = %v", got)
	}
	if got := ContainersUsingSecret(desired, "api"); len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Fatalf("users of api = %v", got)
	}
	if got := ContainersUsingSecret(desired, "file"); len(got) != 1 || got[0] != "c" {
		t.Fatalf("ContainersUsingSecret(file) = %v", got)
	}
	if got := ContainersUsingSecret(desired, "none"); len(got) != 0 {
		t.Fatalf("users of none = %v", got)
	}
}

// fieldsUpTo is the field set of an agent that knows ContainerSpec fields 1..n.
func fieldsUpTo(n uint64) ContainerSpecFields {
	k := ContainerSpecFields{}
	for i := uint64(1); i <= n; i++ {
		k[i] = true
	}
	return k
}

// mixedVersionDesired: "limited" uses memory_limit_bytes (17), "with-secret"
// secret_env (18), "plain" neither.
var mixedVersionDesired = []*pbaccess.ResourceContainerActionGetResponseDTO{
	{Name: "limited", Node: "*", Image: "img", MemoryLimitBytes: 64 << 20},
	{Name: "plain", Node: "*", Image: "img", Env: []string{"A=1"}, StopTimeout: 5},
	{Name: "with-secret", Node: "*", Image: "img", SecretEnv: []string{"TOKEN=api"}},
}

// An agent that reports (Features) it does not know a field a container uses
// does not get that container (nor the secrets only it references), and the
// reason names the fields; a container that uses none of them goes out as
// before. An agent that knows every field gets all of them, as before.
func TestContainerWithheldFromAgentLackingItsFields(t *testing.T) {
	all := func(*pbaccess.ResourceContainerActionGetResponseDTO) bool { return true }
	secrets := fakeSecrets{"api": "v-api"}

	req, withheld := containerRequest(mixedVersionDesired, all, secrets, fieldsUpTo(16))
	if len(req.Containers) != 1 || req.Containers[0].Name != "plain" {
		t.Fatalf("agent knowing 1-16 got %v, want only plain", req.Containers)
	}
	if len(req.Secrets) != 0 {
		t.Fatalf("agent got the secrets of a withheld container: %v", req.Secrets)
	}
	if len(withheld) != 2 || !strings.Contains(withheld["limited"], "memory_limit_bytes") || !strings.Contains(withheld["with-secret"], "secret_env") {
		t.Fatalf("withheld = %q", withheld)
	}

	req, withheld = containerRequest(mixedVersionDesired, all, secrets, fieldsUpTo(17))
	if len(req.Containers) != 2 || len(withheld) != 1 || withheld["with-secret"] == "" {
		t.Fatalf("agent knowing 1-17 got %d containers, withheld %q", len(req.Containers), withheld)
	}

	req, withheld = containerRequest(mixedVersionDesired, all, secrets, AllContainerSpecFields())
	if len(req.Containers) != 3 || len(withheld) != 0 || len(req.Secrets) != 1 {
		t.Fatalf("current agent got %d containers, %d secrets, withheld %q", len(req.Containers), len(req.Secrets), withheld)
	}
}

// A control plane upgraded before its agents: today's agents have no Features
// (the RPC layer answers Unimplemented) and already apply fields 15-20. Every
// container they run, whatever of 15-20 it uses, is still pushed to them with
// its secrets, and the push is OK: nothing they run stops. The same holds for
// an agent rolled back to a build without Features.
func TestCPUpgradedBeforeAgentsKeepsWhatTheyRun(t *testing.T) {
	store := &fakeContainerStore{items: map[string]*pbaccess.ResourceContainerActionGetResponseDTO{}}
	for _, it := range []*pbaccess.ResourceContainerActionGetResponseDTO{
		{Name: "local", Node: "*", Network: "pod", LocalPorts: []string{"tcp:8080:80"}},
		{Name: "limits", Node: "*", CpuLimitMillicores: 500, MemoryLimitBytes: 64 << 20},
		{Name: "secret", Node: "*", SecretEnv: []string{"TOKEN=api"}},
		{Name: "egress", Node: "*", Network: "pod", Egress: []string{"tcp:198.51.100.0/24:443"}},
		{Name: "peer", Node: "*", Network: "pod", PeerPorts: []string{"tcp:80:local"}},
	} {
		store.items[it.Name] = it
	}
	nodes := &fakeWorkloadNodes{p: peer.NewPeer(nil, nil)}
	status := NewStatus()
	var got *pb.WorkloadServiceApplyContainersRequest
	send := func(_ context.Context, _ *peer.Peer, req *pb.WorkloadServiceApplyContainersRequest) error {
		got = req
		return nil
	}
	preFeatures := fakeFeatures{err: &rpc.RPCError{Status: framewire.RPCStatus_Unimplemented}}
	containerLoop(context.Background(), store, fakeSecrets{"api": "v"}, nodes, status, slog.Default(), fakeAgent{features: preFeatures, send: send})
	store.apply("plain")

	if got == nil || len(got.Containers) != 6 || len(got.Secrets) != 1 {
		t.Fatalf("pre-Features agent got %+v, want all 6 containers and the secret", got)
	}
	if e, _ := status.Get("container", ""); !e.OK {
		t.Fatalf("status = %+v", e)
	}
	for name := range store.items {
		if w := status.Withheld("container", name); len(w) != 0 {
			t.Fatalf("%s withheld from a pre-Features agent: %v", name, w)
		}
	}
}

// A withheld container is reported against that container only: the node's
// container status stays OK (an apply of another container or of a secret is
// not answered with it), Withheld names the node and the fields, and the record
// goes away once the agent knows the fields.
func TestWithheldDoesNotPutTheNodeInError(t *testing.T) {
	store := &fakeContainerStore{items: map[string]*pbaccess.ResourceContainerActionGetResponseDTO{}}
	for _, it := range mixedVersionDesired {
		store.items[it.Name] = it
	}
	nodes := &fakeWorkloadNodes{p: peer.NewPeer(nil, nil)}
	status := NewStatus()
	var sent int
	send := func(_ context.Context, _ *peer.Peer, req *pb.WorkloadServiceApplyContainersRequest) error {
		sent = len(req.Containers)
		return nil
	}
	known := fieldsUpTo(16)
	containerLoop(context.Background(), store, fakeSecrets{"api": "v"}, nodes, status, slog.Default(), fakeAgent{known: known, send: send})
	gen := store.apply("other") // a container using no newer field

	if sent != 2 {
		t.Fatalf("sent %d containers, want plain and other", sent)
	}
	if err := status.ResourceErrorSince("container", gen); err != nil {
		t.Fatalf("an unrelated apply is answered with the withheld container: %v", err)
	}
	if w := status.Withheld("container", "limited"); len(w) != 1 || !strings.Contains(w[0], "memory_limit_bytes") {
		t.Fatalf("limited withheld = %q", w)
	}
	if w := status.Withheld("container", "other"); len(w) != 0 {
		t.Fatalf("other withheld = %q", w)
	}

	for n := uint64(17); n <= 20; n++ { // the agent is updated
		known[n] = true
	}
	store.apply("another")
	if sent != 5 || len(status.Withheld("container", "limited")) != 0 || len(status.Withheld("container", "with-secret")) != 0 {
		t.Fatalf("after the update: sent %d, withheld %v %v", sent, status.Withheld("container", "limited"), status.Withheld("container", "with-secret"))
	}
}

// A push that fails does not write a withheld record: the node may be gone,
// its records cleared on disconnect, and a written-back record would answer
// later applies of that container until the control plane restarts.
func TestFailedPushLeavesNoWithheldRecord(t *testing.T) {
	store := &fakeContainerStore{items: map[string]*pbaccess.ResourceContainerActionGetResponseDTO{}}
	for _, it := range mixedVersionDesired {
		store.items[it.Name] = it
	}
	nodes := &fakeWorkloadNodes{p: peer.NewPeer(nil, nil)}
	status := NewStatus()
	send := func(context.Context, *peer.Peer, *pb.WorkloadServiceApplyContainersRequest) error {
		return errors.New("connection closed")
	}
	containerLoop(context.Background(), store, nil, nodes, status, slog.Default(), fakeAgent{known: fieldsUpTo(16), send: send})
	store.apply("other")
	if w := status.Withheld("container", "limited"); len(w) != 0 {
		t.Fatalf("failed push recorded withheld: %q", w)
	}
	if e, _ := status.Get("container", ""); e.OK {
		t.Fatalf("failed push recorded OK: %+v", e)
	}
}

// A node whose agent cannot say what it knows gets no push at all (it keeps
// what it runs), and the status says why.
func TestContainerNoPushWhenFieldsUnknown(t *testing.T) {
	store := &fakeContainerStore{items: map[string]*pbaccess.ResourceContainerActionGetResponseDTO{}}
	nodes := &fakeWorkloadNodes{p: peer.NewPeer(nil, nil)}
	status := NewStatus()
	pushed := false
	containerLoop(context.Background(), store, nil, nodes, status, slog.Default(), erroringAgent{func() { pushed = true }})
	store.apply("a")
	if pushed {
		t.Fatal("pushed without knowing the agent's fields")
	}
	if e, _ := status.Get("container", ""); e.OK || !strings.Contains(e.Message, "stream reset") {
		t.Fatalf("status = %+v", e)
	}
}

type erroringAgent struct{ pushed func() }

func (erroringAgent) fields(context.Context, *peer.Peer) (ContainerSpecFields, error) {
	return nil, errors.New("stream reset")
}

func (erroringAgent) confirm(context.Context, *peer.Peer, uint64) error { return nil }

func (erroringAgent) prepare(context.Context, *peer.Peer, *pb.WorkloadServiceApplyContainersRequest) bool {
	return false
}

func (e erroringAgent) apply(context.Context, *peer.Peer, *pb.WorkloadServiceApplyContainersRequest) error {
	e.pushed()
	return nil
}

type fakeFeatures struct {
	resp *pb.WorkloadServiceFeaturesResponse
	err  error
}

func (f fakeFeatures) Features(context.Context, *wkt.Empty) (*pb.WorkloadServiceFeaturesResponse, error) {
	return f.resp, f.err
}

// An agent without Features is taken to know every field that existed when
// Features was added (1-20); one with it, what it reports; any other failure
// is an error, not a guess.
func TestNodeContainerSpecFields(t *testing.T) {
	ctx := context.Background()
	got, err := NodeContainerSpecFields(ctx, fakeFeatures{err: &rpc.RPCError{Status: framewire.RPCStatus_Unimplemented}})
	if err != nil || len(got) != 20 || !got[1] || !got[20] || got[21] {
		t.Fatalf("pre-Features agent: %v, %v", got, err)
	}
	got, err = NodeContainerSpecFields(ctx, fakeFeatures{resp: &pb.WorkloadServiceFeaturesResponse{ContainerSpecFields: []uint32{1, 2, 17}}})
	if err != nil || len(got) != 3 || !got[17] || got[18] {
		t.Fatalf("reporting agent: %v, %v", got, err)
	}
	if _, err := NodeContainerSpecFields(ctx, fakeFeatures{err: errors.New("timeout")}); err == nil {
		t.Fatal("transport error read as a field set")
	}
}

// AllContainerSpecFields is what an agent of this build reports: every field
// the generated ContainerSpec has, and the legacy set is part of it.
func TestAllContainerSpecFieldsCoversTheSpec(t *testing.T) {
	all := AllContainerSpecFields()
	if len(all) != 40 {
		t.Fatalf("all = %v", all)
	}
	for n := range LegacyContainerSpecFields() {
		if !all[n] {
			t.Fatalf("legacy field %d not known to this build", n)
		}
	}
}

// SetWithheld keeps the newest push's record per node, and a node's records go
// when it disconnects.
func TestStatusWithheld(t *testing.T) {
	s := NewStatus()
	s.SetWithheld("container", "b", 5, map[string]string{"x": "r-b"})
	s.SetWithheld("container", "a", 5, map[string]string{"x": "r-a", "y": "r-y"})
	if got := s.Withheld("container", "x"); strings.Join(got, ",") != "a: r-a,b: r-b" {
		t.Fatalf("x = %q", got)
	}
	s.SetWithheld("container", "a", 4, map[string]string{}) // an older push finishing late
	if got := s.Withheld("container", "y"); len(got) != 1 {
		t.Fatalf("older push overwrote the newer record: %q", got)
	}
	s.SetWithheld("container", "a", 6, map[string]string{})
	if got := s.Withheld("container", "x"); strings.Join(got, ",") != "b: r-b" {
		t.Fatalf("x after a's newer push = %q", got)
	}
	s.ClearNode("b")
	if got := s.Withheld("container", "x"); len(got) != 0 {
		t.Fatalf("x after b left = %q", got)
	}
	if got := s.Withheld("other", "x"); len(got) != 0 {
		t.Fatalf("another resource = %q", got)
	}
}

// Each push carries the generation it read the desired state at, the one its
// status records: the agent refuses a push older than one it applied by it. A
// workload_secret change moves it too (the push is stamped with the larger of
// the two stores' generations).
func TestContainerPushCarriesItsGeneration(t *testing.T) {
	store := &fakeContainerStore{items: map[string]*pbaccess.ResourceContainerActionGetResponseDTO{}}
	secrets := &fakeSecretStore{}
	nodes := &fakeWorkloadNodes{p: peer.NewPeer(nil, nil)}
	status := NewStatus()
	var sent []uint64
	send := func(_ context.Context, _ *peer.Peer, req *pb.WorkloadServiceApplyContainersRequest) error {
		sent = append(sent, req.Generation)
		return nil
	}
	containerLoop(context.Background(), store, secrets, nodes, status, slog.Default(), fakeAgent{send: send})
	genA := store.apply("a")
	genS := secrets.apply()
	if len(sent) != 2 || sent[0] != genA || sent[1] != genS || genS <= genA {
		t.Fatalf("pushes carried generations %v, want [%d %d]", sent, genA, genS)
	}
	if e, _ := status.Get("container", ""); !e.OK || e.Generation != genS {
		t.Fatalf("status = %+v, want OK at %d", e, genS)
	}
}

// The revision goes out only with update_deadline, so a container without one is
// still sent to an agent that knows neither field.
func TestRevisionIsSentOnlyWithUpdateDeadline(t *testing.T) {
	item := &pbaccess.ResourceContainerActionGetResponseDTO{Name: "a", Image: "img", Revision: 7}
	if _, withheld := ContainerWithheld(ContainerSpecOf(item, nil), LegacyContainerSpecFields()); withheld {
		t.Fatal("a container without update_deadline is withheld")
	}
	item.UpdateDeadline = 60
	spec := ContainerSpecOf(item, nil)
	if spec.UpdateDeadline != 60 || spec.Revision != 7 {
		t.Fatalf("spec = %+v", spec)
	}
	if reason, withheld := ContainerWithheld(spec, LegacyContainerSpecFields()); !withheld || !strings.Contains(reason, "update_deadline") {
		t.Fatalf("withheld %v: %q", withheld, reason)
	}
}

// An agent that does not know runtime_handler would run the container under the node's
// default runtime: it does not get it.
func TestRuntimeHandlerIsNotSentToAnOlderAgent(t *testing.T) {
	item := &pbaccess.ResourceContainerActionGetResponseDTO{Name: "a", Image: "img", RuntimeHandler: "runsc"}
	spec := ContainerSpecOf(item, nil)
	if spec.RuntimeHandler != "runsc" {
		t.Fatalf("spec = %+v", spec)
	}
	if reason, withheld := ContainerWithheld(spec, LegacyContainerSpecFields()); !withheld || !strings.Contains(reason, "runtime_handler") {
		t.Fatalf("withheld %v: %q", withheld, reason)
	}
}

// Nor does a container go without its AppArmor profile to an agent that would run it
// under the runtime's default one.
func TestApparmorProfileIsNotSentToAnOlderAgent(t *testing.T) {
	item := &pbaccess.ResourceContainerActionGetResponseDTO{Name: "a", Image: "img", ApparmorProfile: "kscale-nested"}
	spec := ContainerSpecOf(item, nil)
	if spec.ApparmorProfile != "kscale-nested" {
		t.Fatalf("spec = %+v", spec)
	}
	if reason, withheld := ContainerWithheld(spec, LegacyContainerSpecFields()); !withheld || !strings.Contains(reason, "apparmor_profile") {
		t.Fatalf("withheld %v: %q", withheld, reason)
	}
}

// An agent without the seccomp field runs every container unconfined: a
// container that declares just that is sent to it, one that declares the filter
// is not.
func TestSeccompUnconfinedIsSentToAnOlderAgent(t *testing.T) {
	old := AllContainerSpecFields()
	delete(old, seccompSpecField)
	if name := containerSpecFieldNames()[seccompSpecField]; name != "seccomp" {
		t.Fatalf("field %d is %q", seccompSpecField, name)
	}
	item := &pbaccess.ResourceContainerActionGetResponseDTO{Name: "a", Image: "img", Seccomp: workload.SeccompUnconfined}
	spec := ContainerSpecOf(item, nil)
	if reason, withheld := ContainerWithheld(spec, old); withheld || spec.Seccomp != workload.SeccompUnconfined {
		t.Fatalf("unconfined withheld: %q (spec %+v)", reason, spec)
	}
	item.UpdateDeadline = 60
	if reason, withheld := ContainerWithheld(ContainerSpecOf(item, nil), LegacyContainerSpecFields()); !withheld || strings.Contains(reason, "seccomp") {
		t.Fatalf("another unknown field: withheld %v, %q", withheld, reason)
	}
	item.Seccomp, item.UpdateDeadline = workload.SeccompRuntimeDefault, 0
	if reason, withheld := ContainerWithheld(ContainerSpecOf(item, nil), old); !withheld || !strings.Contains(reason, "seccomp") {
		t.Fatalf("runtime-default: withheld %v, %q", withheld, reason)
	}
}

func peerGroupDesired(members ...string) []*pbaccess.ResourceContainerActionGetResponseDTO {
	out := []*pbaccess.ResourceContainerActionGetResponseDTO{
		{Name: "api", Node: "a", Image: "img", Network: "pod", PeerPorts: []string{"tcp:80:db", "tcp:8080:group:workers", "udp:53:group:workers"}, PeerGroups: []string{"workers"}},
		{Name: "db", Node: "a", Image: "img", Network: "pod"},
	}
	for _, m := range members {
		out = append(out, &pbaccess.ResourceContainerActionGetResponseDTO{Name: m, Node: "b", Image: "img", Network: "pod", PeerGroups: []string{"workers", "unused"}})
	}
	return out
}

// Who joins a group changes what the node of the container that lets the group in is
// sent, wherever the caller runs, and not that container's declaration.
func TestContainerRequestPeerGroups(t *testing.T) {
	onA := func(item *pbaccess.ResourceContainerActionGetResponseDTO) bool { return item.Node == "a" }
	for _, c := range []struct{ joined, want []string }{
		{nil, nil},
		{[]string{"w2", "w1"}, []string{"workers:w1", "workers:w2"}},
	} {
		req, withheld := containerRequest(peerGroupDesired(c.joined...), onA, nil, AllContainerSpecFields())
		if len(req.Containers) != 2 || len(withheld) != 0 {
			t.Fatalf("containers = %v, withheld = %v", req.Containers, withheld)
		}
		api := req.Containers[0]
		if !reflect.DeepEqual(api.PeerPorts, []string{"tcp:80:db"}) ||
			!reflect.DeepEqual(api.PeerGroupPorts, []string{"tcp:8080:group:workers", "udp:53:group:workers"}) ||
			!reflect.DeepEqual(api.PeerGroupMembers, c.want) {
			t.Errorf("joined %v: sent %v, %v, %v", c.joined, api.PeerPorts, api.PeerGroupPorts, api.PeerGroupMembers)
		}
	}
}

// An agent that does not know groups is not sent the container that lets one in, from its
// declaration on: were it only once somebody joins, a caller's apply would stop it. The
// callers themselves need nothing of their agent.
func TestPeerGroupsWithheldFromOldAgent(t *testing.T) {
	all := func(*pbaccess.ResourceContainerActionGetResponseDTO) bool { return true }
	for _, joined := range [][]string{nil, {"w1"}} {
		req, withheld := containerRequest(peerGroupDesired(joined...), all, nil, fieldsUpTo(32))
		if len(withheld) != 1 || !strings.Contains(withheld["api"], "peer_group_ports") || len(req.Containers) != 1+len(joined) {
			t.Errorf("joined %v: withheld = %v, sent %d", joined, withheld, len(req.Containers))
		}
	}
}

// disk_limit_bytes is only compared: an agent that does not know it gets the container,
// without the limit, and keeps the one that runs. Another unknown field still counts.
func TestDiskLimitIsLeftOutForAnOlderAgent(t *testing.T) {
	if name := containerSpecFieldNames()[diskLimitSpecField]; name != "disk_limit_bytes" {
		t.Fatalf("field %d is %q", diskLimitSpecField, name)
	}
	all := func(*pbaccess.ResourceContainerActionGetResponseDTO) bool { return true }
	desired := func(limit uint64) []*pbaccess.ResourceContainerActionGetResponseDTO {
		return []*pbaccess.ResourceContainerActionGetResponseDTO{{Name: "a", Node: "*", Image: "img", DiskLimitBytes: limit}}
	}
	old := fieldsUpTo(diskLimitSpecField - 1)
	without, _ := containerRequest(desired(0), all, nil, old)
	with, withheld := containerRequest(desired(1<<30), all, nil, old)
	if len(withheld) != 0 || len(with.Containers) != 1 || !sameSet(with, without) {
		t.Fatalf("older agent got %+v, withheld %q; want the container without the limit", with.Containers, withheld)
	}
	if now, _ := containerRequest(desired(1<<30), all, nil, AllContainerSpecFields()); now.Containers[0].DiskLimitBytes != 1<<30 {
		t.Fatalf("current agent got %+v", now.Containers[0])
	}
	spec := ContainerSpecOf(desired(1 << 30)[0], nil)
	spec.RuntimeHandler = "h"
	if reason, withheld := ContainerWithheld(spec, LegacyContainerSpecFields()); !withheld || !strings.Contains(reason, "runtime_handler") || strings.Contains(reason, "disk") {
		t.Fatalf("another unknown field: withheld %v, %q", withheld, reason)
	}
	if spec.DiskLimitBytes != 1<<30 {
		t.Fatal("ContainerWithheld changed the spec")
	}
}

// Likewise disk_limit_action, with the revision that is sent for it alone.
func TestDiskLimitActionIsLeftOutForAnOlderAgent(t *testing.T) {
	if name := containerSpecFieldNames()[diskActionSpecField]; name != "disk_limit_action" {
		t.Fatalf("field %d is %q", diskActionSpecField, name)
	}
	all := func(*pbaccess.ResourceContainerActionGetResponseDTO) bool { return true }
	item := &pbaccess.ResourceContainerActionGetResponseDTO{Name: "a", Node: "*", Image: "img", DiskLimitBytes: 1 << 30, DiskLimitAction: workload.DiskActionStop, Revision: 7}
	desired := []*pbaccess.ResourceContainerActionGetResponseDTO{item}
	for _, last := range []uint64{legacyContainerSpecFields, diskLimitSpecField - 1, diskLimitSpecField, diskActionSpecField} {
		req, withheld := containerRequest(desired, all, nil, fieldsUpTo(last))
		if len(withheld) != 0 || len(req.Containers) != 1 {
			t.Fatalf("fields up to %d: withheld %q", last, withheld)
		}
		c := req.Containers[0]
		if knows := last >= diskLimitSpecField; (c.DiskLimitBytes != 0) != knows {
			t.Errorf("fields up to %d: disk_limit_bytes %d", last, c.DiskLimitBytes)
		}
		if knows := last >= diskActionSpecField; (c.DiskLimitAction != "") != knows || (c.Revision != 0) != knows {
			t.Errorf("fields up to %d: disk_limit_action %q, revision %d", last, c.DiskLimitAction, c.Revision)
		}
	}
	item.UpdateDeadline = 60 // needs the revision itself
	if req, _ := containerRequest(desired, all, nil, fieldsUpTo(diskLimitSpecField)); req.Containers[0].Revision != 7 {
		t.Error("the revision of update_deadline was left out")
	}
}

// DNS names in egress are values that an agent from before them refuses, with the whole
// container: it gets the container without them.
func TestEgressNamesAreLeftOutForAnOlderAgent(t *testing.T) {
	if name := containerSpecFieldNames()[identityDirSpecField]; name != "identity_dir" {
		t.Fatalf("field %d is %q", identityDirSpecField, name)
	}
	all := func(*pbaccess.ResourceContainerActionGetResponseDTO) bool { return true }
	egress := []string{"dns:198.51.100.53", "tcp:api.example.com:443", "tcp:203.0.113.0/24:443"}
	item := &pbaccess.ResourceContainerActionGetResponseDTO{Name: "a", Node: "*", Image: "img", Network: workload.NetworkPod,
		Ports: []string{"tcp:8080"}, Egress: slices.Clone(egress)}
	desired := []*pbaccess.ResourceContainerActionGetResponseDTO{item}
	for _, known := range []ContainerSpecFields{LegacyContainerSpecFields(), fieldsUpTo(identityDirSpecField - 1)} {
		req, withheld := containerRequest(desired, all, nil, known)
		if len(withheld) != 0 || len(req.Containers) != 1 {
			t.Fatalf("withheld %q", withheld)
		}
		want := []string{"tcp:203.0.113.0/24:443", "udp:198.51.100.53:53", "tcp:198.51.100.53:53"}
		if got := req.Containers[0]; !slices.Equal(got.Egress, want) || len(got.Ports) != 1 {
			t.Errorf("older agent got egress %q, ports %q; want %q", got.Egress, got.Ports, want)
		}
		plain := &pbaccess.ResourceContainerActionGetResponseDTO{Name: "plain", Egress: want}
		elsewhere := &pbaccess.ResourceContainerActionGetResponseDTO{Name: "elsewhere", Egress: egress}
		if got := egressLeftOut(req, append(desired, plain, elsewhere), known); len(got) != 1 || got["a"] != NoEgressNames {
			t.Errorf("names left out: %q, want those of a", got)
		}
	}
	for _, known := range []ContainerSpecFields{fieldsUpTo(identityDirSpecField), AllContainerSpecFields()} {
		if req, _ := containerRequest(desired, all, nil, known); !slices.Equal(req.Containers[0].Egress, egress) {
			t.Errorf("an agent that knows names got egress %q", req.Containers[0].Egress)
		} else if got := egressLeftOut(req, desired, known); len(got) != 0 {
			t.Errorf("an agent that knows names: left out %q", got)
		}
	}
	if !slices.Equal(item.Egress, egress) {
		t.Errorf("the declaration was changed: %q", item.Egress)
	}
}

// IPv6 destinations travel in a field of their own, which an agent from before them is
// not sent; it gets the rest of the container.
func TestEgressIPv6IsLeftOutForAnOlderAgent(t *testing.T) {
	if name := containerSpecFieldNames()[egress6SpecField]; name != "egress6" {
		t.Fatalf("field %d is %q", egress6SpecField, name)
	}
	all := func(*pbaccess.ResourceContainerActionGetResponseDTO) bool { return true }
	declared := []string{"tcp:[2001:db8::/32]:443", "dns:198.51.100.53", "tcp:api.example.com:443"}
	item := &pbaccess.ResourceContainerActionGetResponseDTO{Name: "a", Node: "*", Image: "img", Network: workload.NetworkPod, Egress: slices.Clone(declared)}
	desired := []*pbaccess.ResourceContainerActionGetResponseDTO{item}
	for _, c := range []struct {
		known           ContainerSpecFields
		egress, egress6 []string
		why             string
	}{
		{AllContainerSpecFields(), declared[1:], declared[:1], ""},
		{fieldsUpTo(egress6SpecField - 1), declared[1:], nil, NoEgressIPv6},
		{LegacyContainerSpecFields(), []string{"udp:198.51.100.53:53", "tcp:198.51.100.53:53"}, nil, NoEgressNames + "; " + NoEgressIPv6},
	} {
		req, withheld := containerRequest(desired, all, nil, c.known)
		if len(withheld) != 0 || len(req.Containers) != 1 {
			t.Fatalf("%d fields: withheld %q", len(c.known), withheld)
		}
		if got := req.Containers[0]; !slices.Equal(got.Egress, c.egress) || !slices.Equal(got.Egress6, c.egress6) {
			t.Errorf("%d fields: sent %q and %q, want %q and %q", len(c.known), got.Egress, got.Egress6, c.egress, c.egress6)
		}
		if got := egressLeftOut(req, desired, c.known); got["a"] != c.why {
			t.Errorf("%d fields: left out %q, want %q", len(c.known), got["a"], c.why)
		}
	}
	if !slices.Equal(item.Egress, declared) {
		t.Errorf("the declaration was changed: %q", item.Egress)
	}
}

// The push records which containers it sent without their names, by the set it sent: a
// declaration that changes while the push is under way does not change the record. The
// record goes once the agent knows names.
func TestPushRecordsNamesLeftOut(t *testing.T) {
	named := func(egress ...string) *pbaccess.ResourceContainerActionGetResponseDTO {
		return &pbaccess.ResourceContainerActionGetResponseDTO{Name: "named", Node: "*", Network: workload.NetworkPod, Egress: egress}
	}
	withNames := named("dns:198.51.100.53", "tcp:api.example.com:443")
	store := &fakeContainerStore{items: map[string]*pbaccess.ResourceContainerActionGetResponseDTO{"named": withNames}}
	status := NewStatus()
	during := named("tcp:203.0.113.0/24:443")
	send := func(context.Context, *peer.Peer, *pb.WorkloadServiceApplyContainersRequest) error {
		store.mu.Lock()
		defer store.mu.Unlock()
		store.items["named"] = during
		return nil
	}
	known := fieldsUpTo(identityDirSpecField - 1)
	containerLoop(context.Background(), store, nil, &fakeWorkloadNodes{p: peer.NewPeer(nil, nil)}, status, slog.Default(), fakeAgent{known: known, send: send})
	record := func() []string { return status.Withheld(ContainerEgressResource, "named") }

	store.apply("other")
	if w := record(); len(w) != 1 || !strings.Contains(w[0], NoEgressNames) {
		t.Fatalf("sent without its names, which were taken out during the push: %q", w)
	}
	if w := status.Withheld(ContainerEgressResource, "other"); len(w) != 0 {
		t.Fatalf("other: %q", w)
	}
	during = withNames
	store.apply("other")
	if w := record(); len(w) != 0 {
		t.Fatalf("sent as declared, names were added during the push: %q", w)
	}
	store.apply("other")
	if w := record(); len(w) != 1 {
		t.Fatalf("the next push, without the names: %q", w)
	}
	known[identityDirSpecField] = true // the agent is updated
	store.apply("other")
	if w := record(); len(w) != 0 {
		t.Fatalf("after the update: %q", w)
	}
}
