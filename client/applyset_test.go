package client

import (
	"context"
	"io"
	"log/slog"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/on-keyday/kscale/access"
	"github.com/on-keyday/kscale/access/audit"
	"github.com/on-keyday/kscale/access/predefined"
	"github.com/on-keyday/kscale/dpbroker"
	"github.com/on-keyday/kscale/peer"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	pbstat "github.com/on-keyday/kscale/protobuf/proto/stat"
	"github.com/on-keyday/kscale/protobuf/wire"
	"github.com/on-keyday/kscale/rpc"
	"github.com/on-keyday/kscale/service"
	"github.com/on-keyday/kscale/service/agentmemory"
	"github.com/on-keyday/kscale/service/applyset"
	"github.com/on-keyday/kscale/service/expectednode"
	"github.com/on-keyday/kscale/service/imagepolicy"
	"github.com/on-keyday/kscale/service/l4route"
	"github.com/on-keyday/kscale/service/mtu"
	"github.com/on-keyday/kscale/service/podsubnet"
	"github.com/on-keyday/kscale/service/popcacheconfig"
	"github.com/on-keyday/kscale/service/routerconfig"
	"github.com/on-keyday/objtrsf/trsf/mock"
)

type setStores struct {
	mtu     *mtu.Handlers
	memory  *agentmemory.Handlers
	routers *routerconfig.Handlers
	caches  *popcacheconfig.Handlers
	sets    *applyset.Handlers
	subnets *podsubnet.Service
	nodes   *expectednode.Service
	images  *imagepolicy.Service
	routes  *l4route.Handlers
	revoked *atomic.Int32 // certificates revoked through nodes
}

// noStats is the stat cache of a control plane no node has reported to.
type noStats struct{}

func (noStats) Get(string) *pbstat.StatBatch { return nil }

// startSetCP serves the generated stores a set apply touches over the mock
// transport behind the generated gates, as the CP does, to an admin.
func startSetCP(t *testing.T) (context.Context, *wire.StreamSource, setStores) {
	return startSetCPWith(t, false)
}

// olderCP registers what a control plane from before write preconditions has: no
// conditional RPC, and handlers that never see an expect_* field.
type olderCP struct{ *rpc.RPCManager }

func (o olderCP) RegisterMethod(service, method string, h rpc.MethodHandler) {
	if !strings.HasSuffix(method, "If") {
		o.RPCManager.RegisterMethod(service, method, h)
	}
}

type olderMemory struct{ *agentmemory.Handlers }

func (o olderMemory) Apply(ctx context.Context, r *pbaccess.ResourceAgentMemoryActionApplyArgsDTO) (*pbaccess.ResourceAgentMemoryActionApplyResponseDTO, error) {
	r.ExpectRevision, r.ExpectAbsent = 0, false
	return o.Handlers.Apply(ctx, r)
}

func (o olderMemory) Delete(ctx context.Context, r *pbaccess.ResourceAgentMemoryActionDeleteArgsDTO) (*pbaccess.ResourceAgentMemoryActionDeleteResponseDTO, error) {
	r.ExpectRevision = 0
	return o.Handlers.Delete(ctx, r)
}

type olderSets struct{ *applyset.Handlers }

func (o olderSets) Apply(ctx context.Context, r *pbaccess.ResourceApplySetActionApplyArgsDTO) (*pbaccess.ResourceApplySetActionApplyResponseDTO, error) {
	r.ExpectRevision, r.ExpectAbsent = 0, false
	return o.Handlers.Apply(ctx, r)
}

func startSetCPWith(t *testing.T, older bool) (context.Context, *wire.StreamSource, setStores) {
	t.Helper()
	logger := slog.New(slog.DiscardHandler)
	clientT, serverT := mock.SetupClientServerEx(t, slog.LevelWarn)
	mock.BackgroundIO(t, clientT, serverT)
	st := setStores{mtu: mtu.New(), memory: agentmemory.New(), routers: routerconfig.New(), caches: popcacheconfig.New(), sets: applyset.New(), subnets: &podsubnet.Service{Handlers: podsubnet.New()}, images: &imagepolicy.Service{Handlers: imagepolicy.New()}, revoked: new(atomic.Int32), routes: l4route.New()}
	st.nodes = &expectednode.Service{Handlers: expectednode.New(), Domain: "kscale.local", Logger: logger,
		RevokeCertificate: func(string) error { st.revoked.Add(1); return nil },
		Connected:         func(string) bool { return false }}
	mgr := rpc.NewRPCManager()
	root := access.NewRootAuthority("kscale.local")
	if older {
		reg := olderCP{mgr}
		pb.RegisterMtuServiceServer(reg, st.mtu)
		pb.RegisterAgentMemoryServiceServer(reg, olderMemory{st.memory})
		pb.RegisterApplySetServiceServer(reg, olderSets{st.sets})
	} else {
		gd := service.GateDeps{Controller: access.NewAccessController(predefined.PolicyMap), Root: root,
			Audit: audit.NewLoggerAudit(io.Discard), Resources: predefined.ResourceMap()}
		service.RegisterMtu(mgr, gd, st.mtu)
		service.RegisterL4Route(mgr, gd, &l4route.Service{Handlers: st.routes, Broker: dpbroker.New(), Cache: noStats{}, Logger: logger})
		service.RegisterAgentMemory(mgr, gd, st.memory)
		service.RegisterRouterConfig(mgr, gd, st.routers)
		service.RegisterPopcacheConfig(mgr, gd, st.caches)
		service.RegisterApplySet(mgr, gd, st.sets)
		service.RegisterPodSubnet(mgr, gd, st.subnets)
		service.RegisterExpectedNode(mgr, gd, st.nodes)
		service.RegisterImagePolicy(mgr, gd, st.images)
		service.RegisterContainer(mgr, gd, &listedContainers{})
	}
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	t.Cleanup(cancel)
	fn, err := access.ParseCommonNameToFullNameStrict("admin.manager.ca.admin.kscale.local", "kscale.local")
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := root.CreateLeafDescendant(fn, true)
	if err != nil {
		t.Fatal(err)
	}
	admin := peer.NewPeer(nil, access.NewContextCollector().CollectUser(access.NewUserContext(leaf, []access.Attribute{
		access.NewAttribute("application", "admin"), access.NewAttribute("roles", []string{"admin"}),
	})))
	go func() {
		for {
			conn, err := serverT.AcceptBidirectionalStream(ctx)
			if err != nil {
				return
			}
			go func() {
				magic, err := rpc.DecodeMagic(ctx, conn)
				if err != nil || magic != rpc.StreamMagicRPCS {
					conn.CloseBoth()
					return
				}
				mgr.HandleService(peer.WithPeer(ctx, admin), logger, conn)
			}()
		}
	}()
	return ctx, rpc.NewTrsfStreamSource(clientT, logger), st
}

func mtuDoc(pairs ...string) string {
	var b strings.Builder
	for i := 0; i+1 < len(pairs); i += 2 {
		b.WriteString(ApplyEntryYAML("mtu", map[string]string{"node": pairs[i], "mtu": pairs[i+1]}))
	}
	return b.String()
}

func mtuNodes(st setStores) map[string]string {
	out := map[string]string{}
	for _, m := range st.mtu.Desired() {
		out[m.Node] = m.Mtu
	}
	return out
}

func setList(st setStores) []*pbaccess.ResourceApplySetActionGetResponseDTO {
	r, _ := st.sets.List(context.Background(), &pbaccess.ResourceApplySetActionListArgsDTO{})
	return r.Items
}

func memoryList(st setStores) []*pbaccess.ResourceAgentMemoryActionGetResponseDTO {
	r, _ := st.memory.List(context.Background(), &pbaccess.ResourceAgentMemoryActionListArgsDTO{})
	return r.Items
}

func cacheList(st setStores) []*pbaccess.ResourcePopcacheConfigActionGetResponseDTO {
	r, _ := st.caches.List(context.Background(), &pbaccess.ResourcePopcacheConfigActionListArgsDTO{})
	return r.Items
}

func setMembers(t *testing.T, st setStores, name string) []string {
	t.Helper()
	for _, s := range setList(st) {
		if s.Name == name {
			return s.Members
		}
	}
	t.Fatalf("set %q has no inventory", name)
	return nil
}

func planOps(p *Plan) map[string]string {
	out := map[string]string{}
	for _, it := range p.Items {
		out[it.Member()] = it.Op
	}
	return out
}

// A set applies 2 entries; dropping 1 from its document and applying again
// deletes that one only: a same-kind resource made by hand and another set's
// member stay. The plan before it shows the change and changes nothing.
func TestApplySetPrunesOnlyItsOwnMembers(t *testing.T) {
	ctx, src, st := startSetCP(t)

	if _, err := ApplySetConfig(ctx, src, "a", []byte(mtuDoc("l4lb-1", "1500", "l4lb-2", "1500"))); err != nil {
		t.Fatalf("first apply of set a: %v", err)
	}
	if got := setMembers(t, st, "a"); !slices.Equal(got, []string{"mtu/l4lb-1", "mtu/l4lb-2"}) {
		t.Fatalf("set a members = %v", got)
	}
	// Made by hand (the plain upsert apply), and by another set.
	if _, err := ApplyConfig(ctx, src, []byte(mtuDoc("l4lb-9", "1400"))); err != nil {
		t.Fatalf("hand apply: %v", err)
	}
	if _, err := ApplySetConfig(ctx, src, "b", []byte(mtuDoc("l4lb-5", "1450"))); err != nil {
		t.Fatalf("apply of set b: %v", err)
	}

	next := []byte(mtuDoc("l4lb-1", "9000"))
	plan, err := PlanConfig(ctx, src, "a", next)
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	want := map[string]string{"mtu/l4lb-1": PlanUpdate, "mtu/l4lb-2": PlanDelete}
	if got := planOps(plan); !mapsEqual(got, want) {
		t.Fatalf("plan ops = %v, want %v\n%s", got, want, plan)
	}
	if it := plan.Items[0]; !slices.Equal(it.Fields, []string{"mtu"}) {
		t.Fatalf("update fields = %v", it.Fields)
	}
	if got := mtuNodes(st); len(got) != 4 || got["l4lb-1"] != "1500" {
		t.Fatalf("the plan changed the CP: %v", got)
	}

	res, err := ApplySetConfig(ctx, src, "a", next)
	if err != nil {
		t.Fatalf("second apply of set a: %v", err)
	}
	if len(res.Deleted) != 1 || res.Deleted[0].Resource != "mtu/l4lb-2" {
		t.Fatalf("deleted = %+v", res.Deleted)
	}
	want = map[string]string{"l4lb-1": "9000", "l4lb-9": "1400", "l4lb-5": "1450"}
	if got := mtuNodes(st); !mapsEqual(got, want) {
		t.Fatalf("mtu after the prune = %v, want %v", got, want)
	}
	if got := setMembers(t, st, "a"); !slices.Equal(got, []string{"mtu/l4lb-1"}) {
		t.Fatalf("set a members after the prune = %v", got)
	}
	if got := setMembers(t, st, "b"); !slices.Equal(got, []string{"mtu/l4lb-5"}) {
		t.Fatalf("set b members = %v", got)
	}

	// The dump is a document, not set bookkeeping: it carries no inventory.
	dump, err := DumpDesired(ctx, src)
	if err != nil {
		t.Fatalf("dump: %v", err)
	}
	if strings.Contains(dump, "resource: "+applySetResource) || !strings.Contains(dump, "l4lb-9") {
		t.Fatalf("dump:\n%s", dump)
	}

	// Re-applying the same document changes nothing.
	plan, err = PlanConfig(ctx, src, "a", next)
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	if got := planOps(plan); !mapsEqual(got, map[string]string{"mtu/l4lb-1": PlanUnchanged}) {
		t.Fatalf("plan of the applied document = %v\n%s", got, plan)
	}
}

// An entry another set holds is refused before anything is written; one made
// by hand joins the set, and the set prunes it later like its own.
func TestApplySetMembership(t *testing.T) {
	ctx, src, st := startSetCP(t)
	if _, err := ApplySetConfig(ctx, src, "b", []byte(mtuDoc("l4lb-5", "1450"))); err != nil {
		t.Fatalf("apply of set b: %v", err)
	}
	_, err := ApplySetConfig(ctx, src, "a", []byte(mtuDoc("l4lb-1", "1500", "l4lb-5", "9000")))
	if err == nil || !strings.Contains(err.Error(), `member of set "b"`) {
		t.Fatalf("apply of another set's member: err = %v", err)
	}
	if got := mtuNodes(st); !mapsEqual(got, map[string]string{"l4lb-5": "1450"}) {
		t.Fatalf("a refused apply changed the CP: %v", got)
	}
	if len(setList(st)) != 1 {
		t.Fatalf("a refused apply wrote an inventory: %+v", setList(st))
	}

	if _, err := ApplyConfig(ctx, src, []byte(mtuDoc("l4lb-9", "1400"))); err != nil {
		t.Fatalf("hand apply: %v", err)
	}
	plan, err := PlanConfig(ctx, src, "a", []byte(mtuDoc("l4lb-9", "1400")))
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	if len(plan.Items) != 1 || plan.Items[0].Op != PlanUnchanged || !plan.Items[0].Joins {
		t.Fatalf("plan of a hand-made entry = %+v", plan.Items)
	}
	if _, err := ApplySetConfig(ctx, src, "a", []byte(mtuDoc("l4lb-9", "1400", "l4lb-1", "1500"))); err != nil {
		t.Fatalf("adopting apply: %v", err)
	}
	if _, err := ApplySetConfig(ctx, src, "a", []byte(mtuDoc("l4lb-1", "1500"))); err != nil {
		t.Fatalf("pruning apply: %v", err)
	}
	if got := mtuNodes(st); !mapsEqual(got, map[string]string{"l4lb-5": "1450", "l4lb-1": "1500"}) {
		t.Fatalf("the adopted entry was not pruned: %v", got)
	}

	// An empty document would prune everything: refused.
	if _, err := ApplySetConfig(ctx, src, "a", []byte("")); err == nil {
		t.Fatalf("an empty document was applied as set a")
	}
}

// Dropped members are deleted in the reverse of the resources' declaration
// order; one without a delete only leaves the set, keeping its value.
func TestApplySetDeleteOrderAndUndeletable(t *testing.T) {
	ctx, src, st := startSetCP(t)
	doc := mtuDoc("l4lb-1", "1500") +
		ApplyEntryYAML("agent-memory", map[string]string{"name": "op/note", "text": "x"}) +
		ApplyEntryYAML("popcache-config", map[string]string{"name": "default", "origin": "http://198.51.100.1"}) +
		ApplyEntryYAML("agent-memory", map[string]string{"name": "op/keep", "text": "y"})
	if _, err := ApplySetConfig(ctx, src, "a", []byte(doc)); err != nil {
		t.Fatalf("first apply: %v", err)
	}
	next := []byte(ApplyEntryYAML("agent-memory", map[string]string{"name": "op/keep", "text": "y"}))
	plan, err := PlanConfig(ctx, src, "a", next)
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	var order []string
	for _, it := range plan.Items[1:] {
		order = append(order, it.Op+" "+it.Member())
	}
	// ResourceSpecs declares popcache-config, then agent-memory, then mtu.
	wantOrder := []string{"delete mtu/l4lb-1", "delete agent-memory/op/note", "forget popcache-config/default"}
	if !slices.Equal(order, wantOrder) {
		t.Fatalf("prune order = %v, want %v\n%s", order, wantOrder, plan)
	}
	if _, err := ApplySetConfig(ctx, src, "a", next); err != nil {
		t.Fatalf("pruning apply: %v", err)
	}
	if len(st.mtu.Desired()) != 0 || len(memoryList(st)) != 1 || len(cacheList(st)) != 1 {
		t.Fatalf("after the prune: mtu %d, memory %d, caches %d", len(st.mtu.Desired()), len(memoryList(st)), len(cacheList(st)))
	}
	if got := setMembers(t, st, "a"); !slices.Equal(got, []string{"agent-memory/op/keep"}) {
		t.Fatalf("members = %v", got)
	}

	// A sensitive field set in the document is reported as not compared; left
	// empty (as a --dump has it) it is no change.
	if _, err := ApplySetConfig(ctx, src, "r", []byte(ApplyEntryYAML("router-config", map[string]string{"node": "r1", "hostname": "198.51.100.1", "username": "admin", "password": "pw"}))); err != nil {
		t.Fatalf("router set apply: %v", err)
	}
	plan, err = PlanConfig(ctx, src, "r", []byte(ApplyEntryYAML("router-config", map[string]string{"node": "r1", "hostname": "198.51.100.1", "username": "admin", "password": "pw"})))
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	if it := plan.Items[0]; it.Op != PlanUnchanged || !slices.Equal(it.Unknown, []string{"password"}) {
		t.Fatalf("plan of a router with its password = %+v", it)
	}
	plan, err = PlanConfig(ctx, src, "r", []byte(ApplyEntryYAML("router-config", map[string]string{"node": "r1", "hostname": "198.51.100.1", "username": "admin"})))
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	if it := plan.Items[0]; it.Op != PlanUnchanged || len(it.Unknown) != 0 {
		t.Fatalf("plan of a router without its password = %+v", it)
	}

	// Dropping the entry deletes it, and the plan says that the password goes with it.
	plan, err = PlanConfig(ctx, src, "r", []byte(mtuDoc("l4lb-1", "1500")))
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	if it := plan.Items[len(plan.Items)-1]; it.Op != PlanDelete || it.Member() != "router-config/r1" || !strings.Contains(it.Note, "password") {
		t.Fatalf("plan of a dropped router = %+v", it)
	}
}

// Two applies of one set planned from the same inventory: the later one's
// inventory write fails and it changes nothing.
func TestApplySetConcurrentApplyConflicts(t *testing.T) {
	ctx, src, st := startSetCP(t)
	if _, err := ApplySetConfig(ctx, src, "a", []byte(mtuDoc("l4lb-1", "1500"))); err != nil {
		t.Fatalf("first apply: %v", err)
	}
	stale := setMembers(t, st, "a")
	plan, err := PlanConfig(ctx, src, "a", []byte(mtuDoc("l4lb-2", "1500")))
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	if _, err := ApplySetConfig(ctx, src, "a", []byte(mtuDoc("l4lb-1", "1500", "l4lb-3", "1500"))); err != nil {
		t.Fatalf("other apply: %v", err)
	}
	if _, err := writeInventory(ctx, src, "a", stale, plan.SetRevision); err == nil {
		t.Fatalf("an inventory write at a stale revision succeeded")
	}
	if got := setMembers(t, st, "a"); !slices.Equal(got, []string{"mtu/l4lb-1", "mtu/l4lb-3"}) {
		t.Fatalf("members = %v", got)
	}
}

func mapsEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if bv, ok := b[k]; !ok || bv != v {
			return false
		}
	}
	return true
}

// A key the CP stores in another spelling (pod_subnet keeps "workload/w1" as
// "w1") is recorded and planned by the stored one: the re-plan finds it
// unchanged, and dropping it deletes it.
func TestApplySetStoredKeySpelling(t *testing.T) {
	ctx, src, st := startSetCP(t)
	doc := []byte(ApplyEntryYAML("pod-subnet", map[string]string{"node": "workload/w1", "subnet": "172.16.1.0/24"}))
	if _, err := ApplySetConfig(ctx, src, "p", doc); err != nil {
		t.Fatalf("apply: %v", err)
	}
	if got := setMembers(t, st, "p"); !slices.Equal(got, []string{"pod-subnet/w1"}) {
		t.Fatalf("members = %v", got)
	}
	plan, err := PlanConfig(ctx, src, "p", doc)
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	if got := planOps(plan); !mapsEqual(got, map[string]string{"pod-subnet/w1": PlanUnchanged}) {
		t.Fatalf("re-plan = %v\n%s", got, plan)
	}
	if _, err := ApplySetConfig(ctx, src, "p", []byte(mtuDoc("l4lb-1", "1500"))); err != nil {
		t.Fatalf("pruning apply: %v", err)
	}
	if n := len(st.subnets.Desired()); n != 0 {
		t.Fatalf("pod_subnet not pruned: %d left", n)
	}
}

// A set document that carries an apply-set entry is refused: the apply writes
// the inventories itself, and the entry would otherwise plan (and re-apply) an
// inventory as if it were an ordinary member of the set.
func TestApplySetRefusesApplySetEntry(t *testing.T) {
	ctx, src, st := startSetCP(t)
	doc := []byte(mtuDoc("l4lb-1", "1500") + ApplyEntryYAML("apply-set", map[string]string{"name": "a"}))
	if _, err := PlanConfig(ctx, src, "a", doc); err == nil || !strings.Contains(err.Error(), "cannot be a member of a set") {
		t.Fatalf("plan of a document carrying an apply-set entry: err = %v", err)
	}
	if _, err := ApplySetConfig(ctx, src, "a", doc); err == nil || !strings.Contains(err.Error(), "cannot be a member of a set") {
		t.Fatalf("apply of a document carrying an apply-set entry: err = %v", err)
	}
	if n := len(st.mtu.Desired()); n != 0 {
		t.Fatalf("the refused apply applied the document's entries: %d mtu", n)
	}
	if n := len(setList(st)); n != 0 {
		t.Fatalf("the refused apply wrote an inventory: %d", n)
	}
}

// Two document entries naming the same object: refused. Applying one twice
// would hide the duplicate and leave the document with two entries for one
// member.
func TestApplySetRefusesDuplicateEntry(t *testing.T) {
	ctx, src, st := startSetCP(t)
	doc := []byte(mtuDoc("l4lb-1", "1500", "l4lb-1", "1400"))
	if _, err := PlanConfig(ctx, src, "a", doc); err == nil || !strings.Contains(err.Error(), "is also entry 0") {
		t.Fatalf("plan of a document with a duplicate entry: err = %v", err)
	}
	if _, err := ApplySetConfig(ctx, src, "a", doc); err == nil || !strings.Contains(err.Error(), "is also entry 0") {
		t.Fatalf("apply of a document with a duplicate entry: err = %v", err)
	}
	if n := len(st.mtu.Desired()); n != 0 {
		t.Fatalf("the refused apply applied the document: %d mtu", n)
	}
	if n := len(setList(st)); n != 0 {
		t.Fatalf("the refused apply wrote an inventory: %d", n)
	}
}

// A member whose resource this client does not know (recorded by a newer
// client) is kept in the set: the plan keeps it unjudged, and the apply
// neither forgets it nor deletes it.
func TestApplySetKeepsUnknownResourceMember(t *testing.T) {
	ctx, src, st := startSetCP(t)
	if _, err := ApplySetConfig(ctx, src, "a", []byte(mtuDoc("l4lb-1", "1500"))); err != nil {
		t.Fatalf("first apply: %v", err)
	}
	// Record a member of a resource this test's client build does not know.
	plan, err := PlanConfig(ctx, src, "a", []byte(mtuDoc("l4lb-1", "1500")))
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	if _, err := writeInventory(ctx, src, "a", []string{"mtu/l4lb-1", "nosuch/x"}, plan.SetRevision); err != nil {
		t.Fatalf("record the unknown member: %v", err)
	}

	doc := []byte(mtuDoc("l4lb-1", "1500"))
	plan, err = PlanConfig(ctx, src, "a", doc)
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	want := map[string]string{"mtu/l4lb-1": PlanUnchanged, "nosuch/x": PlanKeep}
	if got := planOps(plan); !mapsEqual(got, want) {
		t.Fatalf("plan ops = %v, want %v\n%s", got, want, plan)
	}
	res, err := ApplySetConfig(ctx, src, "a", doc)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if len(res.Deleted) != 0 {
		t.Fatalf("the apply deleted the unknown member: %+v", res.Deleted)
	}
	if got := setMembers(t, st, "a"); !slices.Equal(got, []string{"mtu/l4lb-1", "nosuch/x"}) {
		t.Fatalf("members after the apply = %v", got)
	}
}

// An inventory's own key as a member of a set ("apply-set/<name>", another
// set's inventory recorded as this set's member): the prune only forgets it.
// The inventory of that set stays on the CP and keeps its members.
func TestApplySetNeverPrunesInventoryMember(t *testing.T) {
	ctx, src, st := startSetCP(t)
	if _, err := ApplySetConfig(ctx, src, "b", []byte(mtuDoc("l4lb-5", "1450"))); err != nil {
		t.Fatalf("apply of set b: %v", err)
	}
	if _, err := ApplySetConfig(ctx, src, "a", []byte(mtuDoc("l4lb-1", "1500"))); err != nil {
		t.Fatalf("apply of set a: %v", err)
	}
	// Set a's inventory holds, as a member, the key of set b's inventory.
	plan, err := PlanConfig(ctx, src, "a", []byte(mtuDoc("l4lb-1", "1500")))
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	if _, err := writeInventory(ctx, src, "a", []string{"mtu/l4lb-1", "apply-set/b"}, plan.SetRevision); err != nil {
		t.Fatalf("record an inventory as a member: %v", err)
	}

	doc := []byte(mtuDoc("l4lb-1", "1500"))
	plan, err = PlanConfig(ctx, src, "a", doc)
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	want := map[string]string{"mtu/l4lb-1": PlanUnchanged, "apply-set/b": PlanForget}
	if got := planOps(plan); !mapsEqual(got, want) {
		t.Fatalf("plan ops = %v, want %v\n%s", got, want, plan)
	}
	res, err := ApplySetConfig(ctx, src, "a", doc)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if len(res.Deleted) != 0 {
		t.Fatalf("the apply deleted an inventory: %+v", res.Deleted)
	}
	if got := setMembers(t, st, "a"); !slices.Equal(got, []string{"mtu/l4lb-1"}) {
		t.Fatalf("members of a after the apply = %v", got)
	}
	if got := setMembers(t, st, "b"); !slices.Equal(got, []string{"mtu/l4lb-5"}) {
		t.Fatalf("members of b = %v", got)
	}
}

// Applying the same document as the same set twice: the second apply finds
// every entry unchanged and applies nothing, leaving the members and the CP
// as the first apply left them.
func TestApplySetSecondApplyAppliesNothing(t *testing.T) {
	ctx, src, st := startSetCP(t)
	doc := []byte(mtuDoc("l4lb-1", "1500", "l4lb-2", "1500"))
	res, err := ApplySetConfig(ctx, src, "a", doc)
	if err != nil {
		t.Fatalf("first apply: %v", err)
	}
	if len(res.Applied) != 2 {
		t.Fatalf("first apply applied %d entries, want 2", len(res.Applied))
	}
	res, err = ApplySetConfig(ctx, src, "a", doc)
	if err != nil {
		t.Fatalf("second apply: %v", err)
	}
	if len(res.Applied) != 0 {
		t.Fatalf("second apply Applied = %+v, want none", res.Applied)
	}
	if len(res.Deleted) != 0 {
		t.Fatalf("second apply deleted: %+v", res.Deleted)
	}
	if got := setMembers(t, st, "a"); !slices.Equal(got, []string{"mtu/l4lb-1", "mtu/l4lb-2"}) {
		t.Fatalf("members = %v", got)
	}
	if got := mtuNodes(st); !mapsEqual(got, map[string]string{"l4lb-1": "1500", "l4lb-2": "1500"}) {
		t.Fatalf("mtu after the second apply = %v", got)
	}
}

// A failed apply keeps the old members and the entries applied before it, and
// not the entries never applied.
func TestApplySetFailedApplyInventory(t *testing.T) {
	ctx, src, st := startSetCP(t)
	if _, err := ApplySetConfig(ctx, src, "a", []byte(mtuDoc("l4lb-1", "1500"))); err != nil {
		t.Fatalf("first apply: %v", err)
	}
	doc := mtuDoc("l4lb-2", "1500") +
		ApplyEntryYAML("pod-subnet", map[string]string{"node": "*", "subnet": "172.16.1.0/24"}) +
		mtuDoc("l4lb-3", "1500")
	if _, err := ApplySetConfig(ctx, src, "a", []byte(doc)); err == nil {
		t.Fatalf("an apply with a refused entry succeeded")
	}
	if got := setMembers(t, st, "a"); !slices.Equal(got, []string{"mtu/l4lb-1", "mtu/l4lb-2"}) {
		t.Fatalf("members after a failed apply = %v", got)
	}
	if got := mtuNodes(st); !mapsEqual(got, map[string]string{"l4lb-1": "1500", "l4lb-2": "1500"}) {
		t.Fatalf("mtu after a failed apply = %v", got)
	}
}

// A node missing from the document loses its declaration, not its certificate, and the
// plan says so. Revoking takes the retire op.
func TestApplySetNeverRevokesANode(t *testing.T) {
	ctx, src, st := startSetCP(t)
	node := func(n string) string {
		return ApplyEntryYAML("expected-node", map[string]string{"common_name": n + ".l4lb.dp.system.kscale.local", "dp_type": "l4lb"})
	}
	if _, err := ApplySetConfig(ctx, src, "a", []byte(node("s1")+node("s2")+node("s3"))); err != nil {
		t.Fatalf("first apply: %v", err)
	}
	next := []byte(node("s1"))
	plan, err := PlanConfig(ctx, src, "a", next)
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	if n := strings.Count(plan.String(), "certificate stays valid"); n != 2 {
		t.Errorf("%d of 2 deletes say what becomes of the certificate:\n%s", n, plan)
	}
	if _, err := ApplySetConfig(ctx, src, "a", next); err != nil {
		t.Fatalf("pruning apply: %v", err)
	}
	if left, revoked := len(st.nodes.Desired()), st.revoked.Load(); left != 1 || revoked != 0 {
		t.Fatalf("after the prune: %d declared, %d certificates revoked; want 1 and 0", left, revoked)
	}
	out, err := DispatchResource(ctx, src, "expected-node", "retire", map[string]string{"common_name": "s2.l4lb.dp.system.kscale.local"})
	if err != nil || st.revoked.Load() != 1 || !strings.Contains(out, "certificate_revoked") {
		t.Fatalf("retire: %q, %v, %d revoked", out, err, st.revoked.Load())
	}
}

// A document without any node entry (a --dump whose list failed) does not empty the
// inventory. An entry that node start or drain made is applied, not passed over as
// unchanged: it is no declaration until then.
func TestApplySetKeepsTheNodeInventory(t *testing.T) {
	ctx, src, st := startSetCP(t)
	const s1, s2 = "s1.l4lb.dp.system.kscale.local", "s2.l4lb.dp.system.kscale.local"
	node := func(cn string) string {
		return ApplyEntryYAML("expected-node", map[string]string{"common_name": cn, "dp_type": "l4lb"})
	}
	st.nodes.SetDesiredRun(map[string]string{s1: "l4lb"}, "running")
	st.nodes.SetDrained(map[string]string{s2: "l4lb"}, "2026-01-02T03:04:05Z")
	doc := []byte(node(s1) + node(s2) + mtuDoc("l4lb-1", "1500"))
	if _, err := ApplySetConfig(ctx, src, "a", doc); err != nil {
		t.Fatal(err)
	}
	for _, n := range st.nodes.Desired() {
		if !n.Declared || n.DrainEntryRevision == n.Revision {
			t.Errorf("not declared by the apply: %+v", n)
		}
	}
	plan, err := PlanConfig(ctx, src, "a", doc)
	if err != nil || planOps(plan)["expected-node/"+s1] != PlanUnchanged || planOps(plan)["expected-node/"+s2] != PlanUnchanged {
		t.Errorf("second plan: %v\n%v", err, plan)
	}
	if _, err := ApplySetConfig(ctx, src, "a", []byte(mtuDoc("l4lb-1", "1400"))); err == nil || !strings.Contains(err.Error(), "refusing") {
		t.Errorf("a document without nodes: %v", err)
	}
	if n, mtu := len(st.nodes.Desired()), mtuNodes(st)["l4lb-1"]; n != 2 || mtu != "1500" {
		t.Errorf("after the refusal: %d nodes, mtu %s", n, mtu)
	}
}

// A document without any image policy does not lift the limit on images: neither the plan
// nor the apply goes on, and nothing changes. One that keeps a policy deletes the others.
func TestApplySetKeepsAnImagePolicy(t *testing.T) {
	ctx, src, st := startSetCP(t)
	policy := func(name string) string {
		return ApplyEntryYAML("image-policy", map[string]string{"name": name, "allow": `["registry.example/` + name + `"]`})
	}
	if _, err := ApplySetConfig(ctx, src, "a", []byte(policy("p")+policy("q")+mtuDoc("l4lb-1", "1500"))); err != nil {
		t.Fatal(err)
	}
	refused := func() {
		t.Helper()
		without := []byte(mtuDoc("l4lb-1", "1400"))
		_, planErr := PlanConfig(ctx, src, "a", without)
		_, applyErr := ApplySetConfig(ctx, src, "a", without)
		for _, err := range []error{planErr, applyErr} {
			if err == nil || !strings.Contains(err.Error(), "refusing to delete every image policy") || !strings.Contains(err.Error(), "every image once") {
				t.Errorf("a document without image policies: %v", err)
			}
		}
		if st.images.Check("someone/app") == nil || mtuNodes(st)["l4lb-1"] != "1500" {
			t.Error("the refused document changed something")
		}
	}
	refused()

	next := []byte(policy("p") + mtuDoc("l4lb-1", "1500"))
	plan, err := PlanConfig(ctx, src, "a", next)
	if err != nil || planOps(plan)["image-policy/q"] != PlanDelete || strings.Count(plan.String(), "images that only it allows") != 1 {
		t.Fatalf("plan: %v\n%v", err, plan)
	}
	res, err := ApplySetConfig(ctx, src, "a", next)
	if err != nil || len(res.Deleted) != 1 || res.Deleted[0].DeleteNote() != "" {
		t.Fatalf("pruning apply: %+v, %v", res, err)
	}
	if st.images.Check("registry.example/p") != nil || st.images.Check("registry.example/q") == nil {
		t.Error("the wrong policy was deleted")
	}
	refused() // with one policy left too

	// On purpose: by itself, which says what it does. The document is accepted then.
	out, err := DispatchResource(ctx, src, "image-policy", "delete", map[string]string{"name": "p"})
	if r := (ApplyResult{Resource: "image-policy/p", Output: out, Err: err}); err != nil || !strings.Contains(r.DeleteNote(), "every image") {
		t.Fatalf("delete of the last policy: %q, %v", out, err)
	}
	if _, err := ApplySetConfig(ctx, src, "a", []byte(mtuDoc("l4lb-1", "1400"))); err != nil || mtuNodes(st)["l4lb-1"] != "1400" {
		t.Fatalf("after the policies were deleted: %v", err)
	}
}
