package reconcile

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/on-keyday/kscale/dpbroker"
	"github.com/on-keyday/kscale/peer"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/rpc"
	framewire "github.com/on-keyday/kscale/rpc/wire"
	"github.com/on-keyday/kscale/workload"
)

const (
	peA = "a.workload.dp.system.example"
	peB = "b.workload.dp.system.example"
	peC = "c.workload.dp.system.example"
)

type peContainers struct {
	items    []*pbaccess.ResourceContainerActionGetResponseDTO
	onChange []func()
}

func (s *peContainers) Desired() []*pbaccess.ResourceContainerActionGetResponseDTO { return s.items }
func (s *peContainers) OnChange(f func())                                          { s.onChange = append(s.onChange, f) }
func (s *peContainers) Generation() uint64                                         { return 1 }

type peSubnets struct {
	items []*pbaccess.ResourcePodSubnetActionGetResponseDTO
}

func (s *peSubnets) Desired() []*pbaccess.ResourcePodSubnetActionGetResponseDTO { return s.items }
func (s *peSubnets) OnChange(func())                                            {}
func (s *peSubnets) Generation() uint64                                         { return 1 }

// peAgents stands in for the workload agents: the pods each reports, and the
// sets each was pushed, in order.
type peAgents struct {
	ips     map[string]map[string]string // node -> container -> pod IP
	podsErr map[string]error
	old     map[string]bool // nodes whose agent does not read peer groups
	setErr  map[string]error
	asked   []string
	sets    map[string][][]string
}

func (a *peAgents) podsOf(cn string) (NodePods, error) {
	a.asked = append(a.asked, cn)
	if err := a.podsErr[cn]; err != nil {
		return NodePods{}, err
	}
	out := map[string]netip.Addr{}
	for name, ip := range a.ips[cn] {
		out[name] = netip.MustParseAddr(ip)
	}
	return NodePods{IPs: out, Groups: !a.old[cn]}, nil
}

func (a *peAgents) pods(_ context.Context, p *peer.Peer) (NodePods, error) {
	return a.podsOf(p.CommonName())
}

func (a *peAgents) set(_ context.Context, p *peer.Peer, req *pb.WorkloadServiceSetRemoteEndpointsRequest) error {
	cn := p.CommonName()
	if err := a.setErr[cn]; err != nil {
		return err
	}
	a.sets[cn] = append(a.sets[cn], peStrings(req.Endpoints))
	return nil
}

// peStrings renders endpoints as "name@node/podIP[peer ports]".
func peStrings(eps []*pb.WorkloadServiceRemoteEndpoint) []string {
	out := []string{}
	for _, e := range eps {
		out = append(out, fmt.Sprintf("%s@%s/%s[%s]", e.Name, e.NodeAddr, e.PodIp, strings.Join(slices.Concat(e.PeerPorts, e.PeerGroupPorts, e.PeerGroupMembers), ",")))
	}
	return out
}

func pePod(name, node string, peerPorts ...string) *pbaccess.ResourceContainerActionGetResponseDTO {
	return &pbaccess.ResourceContainerActionGetResponseDTO{Name: name, Node: node, Network: workload.NetworkPod, PeerPorts: peerPorts}
}

// peNodes is nodes a, b, c at 198.51.100.1-3 with the pod subnets
// 172.16.1-3.0/24.
func peNodes() []PeerNode {
	var out []PeerNode
	for i, cn := range []string{peA, peB, peC} {
		out = append(out, PeerNode{Name: cn,
			Addr:   netip.MustParseAddr(fmt.Sprintf("198.51.100.%d", i+1)),
			Subnet: netip.MustParsePrefix(fmt.Sprintf("172.16.%d.0/24", i+1))})
	}
	return out
}

func peMatch(selector, cn string) bool { return dpbroker.MatchSelector(selector, "workload", cn) > 0 }

// TestPlanPeerEndpoints: a container on node a whose peer_ports name a
// container on node b puts each on the other's node, with its node's address,
// its pod IP and the peer_ports entries that name a container there. A
// container with no such connection is told to no one, and only the nodes
// with a container in a connection across nodes are asked for their pods,
// once each.
func TestPlanPeerEndpoints(t *testing.T) {
	desired := []*pbaccess.ResourceContainerActionGetResponseDTO{
		// llm also lets "local" (its own node) and "far" (node c, no pod yet) in.
		pePod("llm", "workload/a", "tcp:8000:app", "tcp:8000:local", "udp:9000:far"),
		pePod("local", "workload/a"),
		pePod("app", "workload/b"),
		pePod("alone", "workload/b", "tcp:7000:other"),
		pePod("other", "workload/b"),
		pePod("far", "workload/c"),
		{Name: "host", Node: "workload/b", PeerPorts: nil},
		pePod("old", "workload/b"), // its pod predates node b's pod_subnet
	}
	desired[0].PeerPorts = append(desired[0].PeerPorts, "tcp:8001:old")
	agents := &peAgents{ips: map[string]map[string]string{
		peA: {"llm": "172.16.1.2", "local": "172.16.1.3"},
		peB: {"app": "172.16.2.2", "alone": "172.16.2.3", "other": "172.16.2.4", "old": "172.16.9.5"},
		peC: {},
	}}
	plan := PlanPeerEndpoints(desired, peNodes(), peMatch, agents.podsOf)
	got := map[string][]string{}
	for cn, eps := range plan.ByNode {
		got[cn] = peStrings(eps)
	}
	want := map[string][]string{
		peA: {"app@198.51.100.2/172.16.2.2[]"},
		peB: {"llm@198.51.100.1/172.16.1.2[tcp:8000:app]"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("plan = %v, want %v", got, want)
	}
	// Node b is told llm's entry for app, not the one for old: that connection
	// is left out on both nodes.
	if len(plan.Unresolved) != 2 || plan.Unresolved[0] != "llm <- far: far: no pod on node "+peC+" yet" || !strings.Contains(plan.Unresolved[1], "llm <- old: old: pod IP 172.16.9.5 is outside") {
		t.Errorf("unresolved = %q", plan.Unresolved)
	}
	if want := []string{peA, peB, peC}; !reflect.DeepEqual(agents.asked, want) {
		t.Errorf("asked %v for pods, want each of %v once", agents.asked, want)
	}
	if len(plan.Waiting) != 0 {
		t.Errorf("waiting = %q, want none: node c answered", plan.Waiting)
	}
}

// TestPlanPeerEndpointsNeedsPodSubnet: pod IPs are unique only among nodes
// with a declared pod_subnet, so a connection with a container on a node
// without one, or with a pod whose address is outside its node's subnet, is
// told to neither node.
func TestPlanPeerEndpointsNeedsPodSubnet(t *testing.T) {
	desired := []*pbaccess.ResourceContainerActionGetResponseDTO{
		pePod("llm", "workload/a", "tcp:8000:app"),
		pePod("app", "workload/b"),
	}
	agents := &peAgents{ips: map[string]map[string]string{peA: {"llm": "172.16.1.2"}, peB: {"app": "172.16.2.2"}}}

	nodes := peNodes()
	nodes[1].Subnet = netip.Prefix{}
	plan := PlanPeerEndpoints(desired, nodes, peMatch, agents.podsOf)
	if len(plan.ByNode) != 0 {
		t.Fatalf("node b has no pod_subnet: plan = %v, want nothing", plan.ByNode)
	}
	if len(plan.Unresolved) != 1 || !strings.Contains(plan.Unresolved[0], "has no pod_subnet") || len(plan.Waiting) != 0 {
		t.Errorf("unresolved = %q, waiting = %q", plan.Unresolved, plan.Waiting)
	}

	nodes = peNodes()
	nodes[1].SubnetErr = errors.New("overlaps")
	if plan := PlanPeerEndpoints(desired, nodes, peMatch, agents.podsOf); len(plan.ByNode) != 0 || len(plan.Waiting) != 0 {
		t.Fatalf("node b's pod_subnet is refused: plan = %v, waiting = %q", plan.ByNode, plan.Waiting)
	}

	// A pod created before the declaration keeps an address of the CNI
	// config's subnet, which another node may use as well.
	agents.ips[peB]["app"] = "172.16.9.2"
	plan = PlanPeerEndpoints(desired, peNodes(), peMatch, agents.podsOf)
	if len(plan.ByNode) != 0 || len(plan.Unresolved) != 1 || !strings.Contains(plan.Unresolved[0], "outside node") {
		t.Fatalf("pod IP outside the subnet: plan = %v, unresolved = %q", plan.ByNode, plan.Unresolved)
	}
}

// TestPlanPeerEndpointsPlacement: a container on several nodes has no single
// address and is told to no node; one on no connected node, a node without an
// address and a node that does not answer are waited for; an agent that
// predates the RPC is not.
func TestPlanPeerEndpointsPlacement(t *testing.T) {
	agents := &peAgents{ips: map[string]map[string]string{peA: {"llm": "172.16.1.2", "app": "172.16.1.3"}, peB: {"app": "172.16.2.2"}}}
	group := []*pbaccess.ResourceContainerActionGetResponseDTO{
		pePod("llm", "workload/a", "tcp:8000:app"),
		pePod("app", "workload/*"),
	}
	if plan := PlanPeerEndpoints(group, peNodes(), peMatch, agents.podsOf); len(plan.ByNode) != 0 || len(plan.Unresolved) != 0 {
		t.Fatalf("app runs on every node: plan = %v, unresolved = %q", plan.ByNode, plan.Unresolved)
	}
	if len(agents.asked) != 0 {
		t.Errorf("asked %v for pods with no connection across nodes", agents.asked)
	}

	desired := []*pbaccess.ResourceContainerActionGetResponseDTO{
		pePod("llm", "workload/a", "tcp:8000:app"),
		pePod("app", "workload/b"),
	}
	waits := func(name string, nodes []PeerNode, wantWaiting bool) {
		t.Helper()
		plan := PlanPeerEndpoints(desired, nodes, peMatch, agents.podsOf)
		if len(plan.ByNode) != 0 || len(plan.Unresolved) != 1 || (len(plan.Waiting) == 1) != wantWaiting {
			t.Errorf("%s: plan = %v, unresolved = %q, waiting = %q", name, plan.ByNode, plan.Unresolved, plan.Waiting)
		}
	}
	waits("node b not connected", peNodes()[:1], true)
	nodes := peNodes()
	nodes[1].AddrErr = errors.New("no stats reported yet")
	waits("node b without stats", nodes, true)
	agents.podsErr = map[string]error{peB: errors.New("timeout")}
	waits("node b does not answer", peNodes(), true)
	agents.podsErr = map[string]error{peB: ErrNoPodEndpoints}
	waits("node b's agent predates the RPC", peNodes(), false)
}

// peLoop builds the loop's pass over a real broker with nodes a and b connected,
// reporting stats and declaring pod subnets; step is one reconcile pass.
func peLoop(t *testing.T, grace time.Duration, now func() time.Time, desired ...*pbaccess.ResourceContainerActionGetResponseDTO) (b *dpbroker.Broker, cache l4Stats, store *peContainers, subnets *peSubnets, agents *peAgents, status *Status, step func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	b, cache = dpbroker.New(), l4Stats{peA: l4Batch(1), peB: l4Batch(2)}
	store = &peContainers{items: desired}
	subnets = &peSubnets{items: []*pbaccess.ResourcePodSubnetActionGetResponseDTO{
		{Node: "a", Subnet: "172.16.1.0/24"}, {Node: "b", Subnet: "172.16.2.0/24"},
	}}
	agents = &peAgents{ips: map[string]map[string]string{}, sets: map[string][][]string{}}
	status = NewStatus()
	hold := newStartupHold(now(), grace, now)
	step = peerEndpointPass(ctx, store, subnets, cache, b, status, hold, agents, slog.New(slog.DiscardHandler))
	return
}

// TestPeerEndpointLoop: both nodes get the other's container; a pass with
// nothing changed pushes nothing; a recreated pod (new pod IP) is pushed to
// the other node only; a pod_subnet deleted from a node takes the connection
// from both nodes; a reconnected node gets its set again.
func TestPeerEndpointLoop(t *testing.T) {
	now := func() time.Time { return time.Unix(1000, 0) }
	b, _, _, subnets, agents, status, step := peLoop(t, 0, now,
		pePod("llm", "workload/a", "tcp:8000:app"), pePod("app", "workload/b"), pePod("alone", "workload/b"))
	pa, pb2 := l4Peer(t, peA), l4Peer(t, peB)
	b.Add("workload", pa)
	b.Add("workload", pb2)
	agents.ips[peA] = map[string]string{"llm": "172.16.1.2"}
	agents.ips[peB] = map[string]string{"app": "172.16.2.2", "alone": "172.16.2.3"}

	check := func(what string, wantA, wantB [][]string) {
		t.Helper()
		if !reflect.DeepEqual(agents.sets[peA], wantA) {
			t.Fatalf("%s: node a got %v, want %v", what, agents.sets[peA], wantA)
		}
		if !reflect.DeepEqual(agents.sets[peB], wantB) {
			t.Fatalf("%s: node b got %v, want %v", what, agents.sets[peB], wantB)
		}
	}
	step()
	setsA := [][]string{{"app@198.51.100.2/172.16.2.2[]"}}
	setsB := [][]string{{"llm@198.51.100.1/172.16.1.2[tcp:8000:app]"}}
	check("first pass", setsA, setsB)
	if e, ok := status.Get(peerEndpointResource, peA); !ok || !e.OK {
		t.Errorf("status of node a = %+v, %v", e, ok)
	}
	step()
	check("nothing changed", setsA, setsB)

	agents.ips[peB]["app"] = "172.16.2.9" // recreated
	step()
	setsA = append(setsA, []string{"app@198.51.100.2/172.16.2.9[]"})
	check("app recreated", setsA, setsB)

	// A few missed answers do not take the connection away; a node that
	// keeps missing them is taken as not known, and comes back with its next
	// answer.
	agents.podsErr = map[string]error{peB: errors.New("timeout")}
	for i := 0; i < peerEndpointMisses; i++ {
		step()
		check("node b missed an answer", setsA, setsB)
	}
	step()
	lastA, lastB := setsA[len(setsA)-1], setsB[len(setsB)-1]
	setsA, setsB = append(setsA, []string{}), append(setsB, []string{})
	check("node b keeps missing answers", setsA, setsB)
	agents.podsErr = nil
	step()
	setsA, setsB = append(setsA, lastA), append(setsB, lastB)
	check("node b answers again", setsA, setsB)

	// A failed push is sent again on the next pass.
	agents.ips[peB]["app"] = "172.16.2.10"
	agents.setErr = map[string]error{peA: errors.New("stream reset")}
	step()
	check("push to node a failed", setsA, setsB)
	if err := status.NodeError(peerEndpointResource, peA); err == nil {
		t.Errorf("the failed push is not in node a's status")
	}
	agents.setErr = nil
	step()
	setsA = append(setsA, []string{"app@198.51.100.2/172.16.2.10[]"})
	check("push to node a retried", setsA, setsB)

	// A failed push may have been applied: the next pass sends the node its
	// set even when that is the one of the last successful push again.
	agents.ips[peB]["app"] = "172.16.2.11"
	agents.setErr = map[string]error{peA: errors.New("timeout")}
	step()
	agents.ips[peB]["app"] = "172.16.2.10"
	agents.setErr = nil
	step()
	setsA = append(setsA, []string{"app@198.51.100.2/172.16.2.10[]"})
	check("set back to the last one after a failed push", setsA, setsB)

	b.Remove("workload", pa)
	b.Add("workload", l4Peer(t, peA)) // reconnected: a restarted agent has no set
	step()
	setsA = append(setsA, []string{"app@198.51.100.2/172.16.2.10[]"})
	check("node a reconnected", setsA, setsB)

	subnets.items = subnets.items[:1] // node b's pod_subnet deleted
	step()
	setsA, setsB = append(setsA, []string{}), append(setsB, []string{})
	check("node b without pod_subnet", setsA, setsB)
}

// TestPeerEndpointLoopStartupHold: right after the control plane starts, a
// node whose peer has not connected yet keeps the set it has (no push); the
// first complete plan is pushed, and from then on a node that goes away takes
// its containers from the other's set at once.
func TestPeerEndpointLoopStartupHold(t *testing.T) {
	now := time.Unix(1000, 0)
	b, _, _, _, agents, _, step := peLoop(t, time.Minute, func() time.Time { return now },
		pePod("llm", "workload/a", "tcp:8000:app"), pePod("app", "workload/b"))
	b.Add("workload", l4Peer(t, peA))
	agents.ips[peA] = map[string]string{"llm": "172.16.1.2"}
	agents.ips[peB] = map[string]string{"app": "172.16.2.2"}
	step()
	if len(agents.sets[peA]) != 0 {
		t.Fatalf("pushed %v to node a during the startup hold, node b not connected", agents.sets[peA])
	}
	pb2 := l4Peer(t, peB)
	b.Add("workload", pb2)
	step()
	if want := [][]string{{"app@198.51.100.2/172.16.2.2[]"}}; !reflect.DeepEqual(agents.sets[peA], want) {
		t.Fatalf("node a got %v, want %v", agents.sets[peA], want)
	}
	b.Remove("workload", pb2)
	step()
	if want := [][]string{{"app@198.51.100.2/172.16.2.2[]"}, {}}; !reflect.DeepEqual(agents.sets[peA], want) {
		t.Fatalf("after node b went away: node a got %v, want %v", agents.sets[peA], want)
	}
}

// TestPeerEndpointLoopOldAgent: an agent without the RPCs gets the empty set
// without an error in its status, and its containers are told to no one.
func TestPeerEndpointLoopOldAgent(t *testing.T) {
	now := func() time.Time { return time.Unix(1000, 0) }
	b, _, _, _, agents, status, step := peLoop(t, 0, now,
		pePod("llm", "workload/a", "tcp:8000:app"), pePod("app", "workload/b"))
	b.Add("workload", l4Peer(t, peA))
	b.Add("workload", l4Peer(t, peB))
	agents.ips[peA] = map[string]string{"llm": "172.16.1.2"}
	agents.podsErr = map[string]error{peB: ErrNoPodEndpoints}
	agents.setErr = map[string]error{peB: &rpc.RPCError{Status: framewire.RPCStatus_Unimplemented}}
	step()
	if want := [][]string{{}}; !reflect.DeepEqual(agents.sets[peA], want) {
		t.Fatalf("node a got %v, want %v", agents.sets[peA], want)
	}
	if err := status.NodeError(peerEndpointResource, peB); err != nil {
		t.Errorf("node b (old agent, empty set): status error %v", err)
	}
	if e, ok := status.Get(peerEndpointResource, peB); !ok || !e.OK {
		t.Errorf("node b (old agent): the empty set was not sent: %+v, %v", e, ok)
	}
}

// TestPlanPeerEndpointsGroups: the node of a caller in a group is told the group's entry
// and which of its own containers are in it. A node whose agent does not read that is told
// nothing of it, with the reason, and keeps the connections declared by name.
func TestPlanPeerEndpointsGroups(t *testing.T) {
	in := func(c *pbaccess.ResourceContainerActionGetResponseDTO) *pbaccess.ResourceContainerActionGetResponseDTO {
		c.PeerGroups = []string{"workers"}
		return c
	}
	desired := []*pbaccess.ResourceContainerActionGetResponseDTO{
		in(pePod("api", "workload/a", "tcp:80:group:workers", "tcp:81:group:workers", "tcp:90:w3")),
		in(pePod("w1", "workload/b")), in(pePod("w2", "workload/b")), in(pePod("w3", "workload/c")),
		in(pePod("near", "workload/a")), pePod("out", "workload/b"),
		{Name: "host", Node: "workload/b", PeerGroups: []string{"workers"}},
	}
	agents := &peAgents{old: map[string]bool{}, ips: map[string]map[string]string{
		peA: {"api": "172.16.1.2", "near": "172.16.1.3"},
		peB: {"w1": "172.16.2.2", "w2": "172.16.2.3", "out": "172.16.2.4"},
		peC: {"w3": "172.16.3.2"},
	}}
	check := func(want map[string][]string) PeerEndpointPlan {
		t.Helper()
		plan := PlanPeerEndpoints(desired, peNodes(), peMatch, agents.podsOf)
		got := map[string][]string{}
		for cn, eps := range plan.ByNode {
			got[cn] = peStrings(eps)
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("plan = %v, want %v", got, want)
		}
		return plan
	}
	want := map[string][]string{
		peA: {"w1@198.51.100.2/172.16.2.2[]", "w2@198.51.100.2/172.16.2.3[]", "w3@198.51.100.3/172.16.3.2[]"},
		peB: {"api@198.51.100.1/172.16.1.2[tcp:80:group:workers,tcp:81:group:workers,workers:w1,workers:w2]"},
		peC: {"api@198.51.100.1/172.16.1.2[tcp:90:w3,tcp:80:group:workers,tcp:81:group:workers,workers:w3]"},
	}
	if plan := check(want); len(plan.Unresolved) != 0 {
		t.Errorf("unresolved = %q", plan.Unresolved)
	}
	agents.old[peC] = true
	want[peC] = []string{"api@198.51.100.1/172.16.1.2[tcp:90:w3]"}
	plan := check(want)
	if len(plan.Unresolved) != 1 || !strings.HasPrefix(plan.Unresolved[0], "api <- w3: ") || !strings.Contains(plan.Unresolved[0], "update the agent") || len(plan.Waiting) != 0 {
		t.Errorf("unresolved = %q, waiting = %q", plan.Unresolved, plan.Waiting)
	}
	// Another member of the group is another set to push.
	a := &pb.WorkloadServiceSetRemoteEndpointsRequest{Endpoints: []*pb.WorkloadServiceRemoteEndpoint{{Name: "api", PeerGroupMembers: []string{"workers:w1"}}}}
	b := &pb.WorkloadServiceSetRemoteEndpointsRequest{Endpoints: []*pb.WorkloadServiceRemoteEndpoint{{Name: "api", PeerGroupMembers: []string{"workers:w2"}}}}
	if peerEndpointFingerprint(a) == peerEndpointFingerprint(b) {
		t.Error("the fingerprint does not cover the members")
	}
}
