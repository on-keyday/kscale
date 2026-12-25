package reconcile_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/on-keyday/kscale/access"
	"github.com/on-keyday/kscale/dpbroker"
	"github.com/on-keyday/kscale/peer"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/reconcile"
	"github.com/on-keyday/kscale/service/container"
	"github.com/on-keyday/kscale/service/dataplanenode"
)

const (
	w1 = "w1.workload.dp.system.example"
	w2 = "w2.workload.dp.system.example"
	p1 = "p1.popcache.dp.system.example"
)

func namedPeer(cn string) *peer.Peer {
	return peer.NewPeer(nil, access.NewContextCollector().CollectUser(access.NewUserContext(access.NewRootAuthority(cn), nil)))
}

// workloadNodes is the broker side of the container reconcile: the connected
// workload peers, and connect, which runs the reconcile's connect handler.
type workloadNodes struct {
	mu        sync.Mutex
	peers     map[string]*peer.Peer
	onConnect []func(string, *peer.Peer)
}

func (n *workloadNodes) ForEachNode(fn func(string, *peer.Peer)) {
	n.mu.Lock()
	ps := make([]*peer.Peer, 0, len(n.peers))
	for _, p := range n.peers {
		ps = append(ps, p)
	}
	n.mu.Unlock()
	for _, p := range ps {
		fn("workload", p)
	}
}
func (n *workloadNodes) OnConnect(fn func(string, *peer.Peer)) { n.onConnect = append(n.onConnect, fn) }
func (n *workloadNodes) MatchSpecificity(selector, dpType string, p *peer.Peer) int {
	return dpbroker.MatchSelector(selector, dpType, p.CommonName())
}
func (n *workloadNodes) disconnect(cn string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	delete(n.peers, cn)
}
func (n *workloadNodes) connect(cn string) {
	p := namedPeer(cn)
	n.mu.Lock()
	n.peers[cn] = p
	n.mu.Unlock()
	for _, fn := range n.onConnect {
		fn("workload", p)
	}
}

// An apply of a container answers which targeted nodes its push reached
// (pushed_to) and which get it when they connect (pending_on, a declared node
// that is not connected); node get shows it on that node until the node has taken it, also
// for a delete. A selector that picks no declared or connected workload node is stored with
// a warning, and one that never can is refused.
func TestContainerApplyReportsPendingNodes(t *testing.T) {
	ctx := context.Background()
	declared := map[string]string{w1: "workload", w2: "workload", p1: "popcache"}
	nodes := &workloadNodes{peers: map[string]*peer.Peer{}}
	status := reconcile.NewStatus()

	var mu sync.Mutex
	got := map[string][]string{} // node -> container names its last push held
	failOn := ""
	send := func(_ context.Context, p *peer.Peer, req *pb.WorkloadServiceApplyContainersRequest) error {
		mu.Lock()
		defer mu.Unlock()
		if p.CommonName() == failOn {
			return errors.New("refused")
		}
		var names []string
		for _, c := range req.Containers {
			names = append(names, c.Name)
		}
		slices.Sort(names)
		got[p.CommonName()] = names
		return nil
	}

	store := container.New()
	svc := &container.Service{Handlers: store,
		Nodes: func() map[string]string {
			m := map[string]string{}
			for cn, t := range declared {
				m[cn] = t
			}
			return m
		},
	}
	store.ConfirmPush = func(gen uint64) error { return status.ResourceErrorSince("container", gen) }
	store.Delivery = svc.Delivery
	deliveries := reconcile.ContainerLoopForTest(ctx, store, nodes, status, send)
	svc.Reached = deliveries.Split
	nodeGet := &dataplanenode.Handlers{Broker: dpbroker.New(),
		ExpectedNodes: func() map[string]string { return declared }, ReconcilePending: func(cn, dpType string) []string {
			if dpType == "workload" && deliveries.Pending(cn) {
				return []string{"container"}
			}
			return nil
		}}
	pendingOnNode := func(cn string) []string {
		t.Helper()
		row, err := nodeGet.Get(ctx, &pbaccess.ResourceDataplaneNodeActionGetArgsDTO{CommonName: cn})
		if err != nil {
			t.Fatalf("node get %s: %v", cn, err)
		}
		return row.ReconcilePending
	}
	apply := func(name, node string) (*pbaccess.ResourceContainerActionApplyResponseDTO, error) {
		return svc.Apply(ctx, &pbaccess.ResourceContainerActionApplyArgsDTO{Name: name, Node: node, Image: "busybox:1.37"})
	}

	nodes.connect(w1)

	// Only connected targets: no error, as before; the node is in pushed_to.
	resp, err := apply("a", "w1")
	if err != nil || !slices.Equal(resp.PushedTo, []string{w1}) || len(resp.PendingOn) != 0 {
		t.Fatalf("apply to a connected node: %+v, %v", resp, err)
	}

	// A group selector over a connected and a declared, unconnected node.
	resp, err = apply("b", "*")
	if err != nil {
		t.Fatalf("apply with an unconnected target: %v", err)
	}
	if !slices.Equal(resp.PushedTo, []string{w1}) || !slices.Equal(resp.PendingOn, []string{w2}) {
		t.Fatalf("pushed_to %v pending_on %v, want [%s] [%s]", resp.PushedTo, resp.PendingOn, w1, w2)
	}
	if p := pendingOnNode(w2); !slices.Equal(p, []string{"container"}) {
		t.Fatalf("node get %s: reconcile_pending %v", w2, p)
	}
	if p := pendingOnNode(w1); len(p) != 0 {
		t.Fatalf("node get %s: reconcile_pending %v", w1, p)
	}

	// The node connects and takes its set: nothing pending any more.
	nodes.connect(w2)
	mu.Lock()
	onW2 := got[w2]
	mu.Unlock()
	if !slices.Equal(onW2, []string{"b"}) {
		t.Fatalf("%s holds %v, want [b]", w2, onW2)
	}
	if p := pendingOnNode(w2); len(p) != 0 {
		t.Fatalf("node get %s after its push: reconcile_pending %v", w2, p)
	}

	// A deleted container is pending on a node that is away, and no longer once the node is
	// out of the inventory.
	nodes.disconnect(w2)
	if p := pendingOnNode(w2); len(p) != 0 {
		t.Fatalf("%s disconnected with its set: reconcile_pending %v", w2, p)
	}
	// Applied again unchanged: the node has it, as node get says too.
	if resp, err = apply("b", "*"); err != nil || !slices.Equal(resp.PushedTo, []string{w1, w2}) || len(resp.PendingOn) != 0 {
		t.Fatalf("unchanged apply while %s is away: %+v, %v", w2, resp, err)
	}
	if _, err := store.Delete(ctx, &pbaccess.ResourceContainerActionDeleteArgsDTO{Name: "b"}); err != nil {
		t.Fatal(err)
	}
	if p := pendingOnNode(w2); !slices.Equal(p, []string{"container"}) {
		t.Fatalf("delete while %s is away: reconcile_pending %v", w2, p)
	}
	if p := pendingOnNode(w1); len(p) != 0 {
		t.Fatalf("delete: %s took it, reconcile_pending %v", w1, p)
	}
	delete(declared, w2)
	resp, err = apply("b", "*")
	if err != nil || !slices.Equal(resp.PushedTo, []string{w1}) || len(resp.PendingOn) != 0 || len(resp.ApplyWarnings) != 0 {
		t.Fatalf("after the node left the inventory: %+v, %v", resp, err)
	}

	// Stored with a warning: a name no node has (yet), and one of another node.
	for _, tc := range []struct{ node, want string }{
		{"w9", `no declared (expected-node) or connected workload node matches "w9" now`},
		{"p1", "only " + p1 + " (popcache)"},
	} {
		resp, err := apply("c", tc.node)
		if err != nil || len(resp.ApplyWarnings) != 1 || !strings.Contains(resp.ApplyWarnings[0], tc.want) || len(resp.PushedTo)+len(resp.PendingOn) != 0 {
			t.Errorf("node %q: %+v, %v, want a warning with %q", tc.node, resp, err, tc.want)
		}
	}
	// A failed removal from the former node is the error, which then has the warning.
	if _, err := apply("c", "w1"); err != nil {
		t.Fatal(err)
	}
	failOn = w1
	if _, err := apply("c", "w9"); err == nil || !strings.Contains(err.Error(), w1+": refused") || !strings.Contains(err.Error(), `matches "w9" now`) {
		t.Fatalf("failed removal: %v", err)
	}
	failOn = ""
	// It goes to the node once that connects.
	const w9 = "w9.workload.dp.system.example"
	if _, err := apply("c", "w9"); err != nil {
		t.Fatal(err)
	}
	nodes.connect(w9)
	mu.Lock()
	onW9 := got[w9]
	mu.Unlock()
	if !slices.Equal(onW9, []string{"b", "c"}) {
		t.Fatalf("%s holds %v, want [b c]", w9, onW9)
	}
	nodes.disconnect(w9)
	// Refused: what no workload node ever matches.
	for _, node := range []string{"", "popcache/*", "popcache/w1", "*/*", "workload/", "workload/a/b"} {
		if _, err := apply("d", node); err == nil {
			t.Errorf("node %q: accepted", node)
		}
	}
	if _, err := store.Get(ctx, &pbaccess.ResourceContainerActionGetArgsDTO{Name: "d"}); err == nil {
		t.Fatal("a refused container was stored")
	}

	// A failed push is still the apply's error; the error also names the
	// pending nodes, since a client drops a failed apply's response.
	const w4 = "w4.workload.dp.system.example"
	declared[w4] = "workload"
	failOn = w1
	_, err = apply("d", "workload/*")
	if err == nil || !strings.Contains(err.Error(), w1+": refused") || !strings.Contains(err.Error(), "also pending on 1 node(s) that do not have it yet: "+w4) {
		t.Fatalf("failed push: err %v", err)
	}
	failOn = ""
	delete(declared, w4)

	// Moving a container off a node that is not connected: that node has the
	// removal pending.
	declared["w3.workload.dp.system.example"] = "workload"
	if _, err := apply("e", "w3"); err != nil {
		t.Fatal(err)
	}
	resp, err = apply("e", "w1")
	if err != nil || !slices.Equal(resp.PushedTo, []string{w1}) || !slices.Equal(resp.PendingOn, []string{"w3.workload.dp.system.example"}) {
		t.Fatalf("move off an unconnected node: %+v, %v", resp, err)
	}
}

// A group with no workload node in it is stored with a warning, whatever other nodes there are.
func TestContainerApplyToAnEmptyGroup(t *testing.T) {
	svc := &container.Service{Handlers: container.New(), Nodes: func() map[string]string { return map[string]string{p1: "popcache"} }}
	for _, node := range []string{"*", "workload/*"} {
		resp, err := svc.Apply(t.Context(), &pbaccess.ResourceContainerActionApplyArgsDTO{Name: "a", Node: node, Image: "busybox:1.37"})
		if err != nil || len(resp.ApplyWarnings) != 1 || !strings.Contains(resp.ApplyWarnings[0], `workload node matches "`+node+`" now`) || strings.Contains(resp.ApplyWarnings[0], p1) {
			t.Errorf("node %q: %+v, %v", node, resp, err)
		}
	}
}
