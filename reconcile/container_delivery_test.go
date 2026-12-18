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
func (n *workloadNodes) connected(cn string) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.peers[cn] != nil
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
// that is not connected); node get shows the pending change on that node until
// a push to it records an outcome. A selector that picks no declared or
// connected workload node is refused; one that picks only connected nodes is
// answered as before (no error), with those nodes in pushed_to.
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
		Reached: func(gen uint64, targets []string) ([]string, []string) {
			return status.Delivery("container", gen, targets)
		},
	}
	store.ConfirmPush = func(gen uint64) error { return status.ResourceErrorSince("container", gen) }
	store.Delivery = svc.Delivery
	reconcile.ContainerLoopForTest(ctx, store, nodes, status, send)
	nodeGet := &dataplanenode.Handlers{Broker: dpbroker.New(),
		ExpectedNodes: func() map[string]string { return declared }, ReconcilePending: status.PendingForNode}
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

	// Refused: a name no node has, and a node that is not a workload node.
	for _, tc := range []struct{ node, want string }{
		{"w9", "matches no declared (expected-node) or connected workload node"},
		{"p1", "only " + p1 + " (popcache)"},
		{"popcache/*", "only " + p1 + " (popcache)"},
	} {
		if _, err := apply("c", tc.node); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("node %q: err %v, want %q", tc.node, err, tc.want)
		}
	}
	if _, err := store.Get(ctx, &pbaccess.ResourceContainerActionGetArgsDTO{Name: "c"}); err == nil {
		t.Fatal("a refused container was stored")
	}

	// A failed push is still the apply's error; the error also names the
	// pending nodes, since a client drops a failed apply's response.
	const w4 = "w4.workload.dp.system.example"
	declared[w4] = "workload"
	failOn = w1
	_, err = apply("d", "workload/*")
	if err == nil || !strings.Contains(err.Error(), w1+": refused") || !strings.Contains(err.Error(), "also pending on 1 node(s) not connected: "+w4) {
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
	if nodes.connected("w3.workload.dp.system.example") {
		t.Fatal("w3 connected")
	}
}
