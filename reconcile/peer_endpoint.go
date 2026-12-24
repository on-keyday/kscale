package reconcile

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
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
	"github.com/on-keyday/kscale/service/l4route"
	"github.com/on-keyday/kscale/workload"
)

// peerEndpointResource is the reconcile status key of the remote endpoint push.
const peerEndpointResource = "peer_endpoint"

// peerEndpointRPCTimeout bounds one ListPodEndpoints or SetRemoteEndpoints: the
// loop runs its calls one after another, so a node that does not answer must
// not hold up the others for longer.
const peerEndpointRPCTimeout = 5 * time.Second

// peerEndpointMisses is how many passes in a row a connected node may fail to
// answer ListPodEndpoints while its last answer is still used. Past that its
// pods are unknown, as a disconnected node's are: the control plane can no
// longer tell the other nodes of a change there.
const peerEndpointMisses = 3

// ErrNoPodEndpoints is why a node's pods are unknown for good, not just for
// now: its agent predates ListPodEndpoints.
var ErrNoPodEndpoints = errors.New("the node's workload agent does not support peer ports across nodes; update the agent")

// errNoRemoteGroups is why a caller is not let in through a group: its node's agent
// would skip that part of the remote endpoint, and nothing would show it.
var errNoRemoteGroups = errors.New("the node's workload agent does not support peer groups across nodes; update the agent")

// NodePods is a node's answer to ListPodEndpoints.
type NodePods struct {
	IPs    map[string]netip.Addr // container name -> pod IP
	Groups bool                  // its agent reads the peer groups of a remote endpoint
}

// peerConn is one port a container opens to another. group is the group the caller is in
// if the declaration names that and not the caller.
type peerConn struct {
	port  workload.PeerPort // From is the caller
	group string
}

// peerConns is what the peer_ports of container owner come to with the members of groups.
// A declaration apply would refuse now is left out whole.
func peerConns(owner string, entries []string, groups map[string][]string) []peerConn {
	var out []peerConn
	ports, _ := workload.ParsePeerPorts(owner, entries)
	for _, p := range ports {
		g, ok := p.Group()
		if !ok {
			out = append(out, peerConn{port: p})
			continue
		}
		for _, m := range groups[g] {
			if m != owner {
				out = append(out, peerConn{workload.PeerPort{Proto: p.Proto, Port: p.Port, From: m}, g})
			}
		}
	}
	return out
}

// PeerNode is what the control plane knows of one connected workload node for
// peer ports across nodes.
type PeerNode struct {
	Name string // CommonName
	// Addr is the address the node's datapath sends its IPIP from and receives
	// it on (l4route.NodeAddr); AddrErr is why it is not known.
	Addr    netip.Addr
	AddrErr error
	// Subnet is the node's declared pod_subnet (the zero Prefix: none);
	// SubnetErr is why the declaration cannot be used (PodSubnetForNode).
	Subnet    netip.Prefix
	SubnetErr error
}

// PeerEndpointPlan is the remote endpoints each node gets.
type PeerEndpointPlan struct {
	// ByNode is the full set of each node that gets any, sorted by name; a node
	// without an entry gets the empty set.
	ByNode map[string][]*pb.WorkloadServiceRemoteEndpoint
	// Unresolved names every declared connection across nodes that is left
	// out, with the reason. Waiting are those among them whose reason may be
	// that the control plane has not heard from a node yet (not connected, no
	// stats, no answer), as right after it started.
	Unresolved []string
	Waiting    []string
}

// PlanPeerEndpoints works out which containers peer_ports connect across nodes
// and what each node is told of the other side.
//
// A container counts when it is on the pod network and its node selector picks
// exactly one of nodes (match): the datapath tells remote containers apart by
// name, so one that runs on several nodes has no single address, and its
// peer_ports keep their meaning inside each node only. A declaration
// "proto:port:F" of a container O connects O and F across nodes when the two
// are on different nodes. Both nodes then get the other container, with the
// peer_ports entry of that connection, or neither gets it:
//   - the node of each must have a declared pod_subnet, and the pod IP its
//     agent reports must lie inside it. Pod IPs are unique only among those
//     (a node without a declaration allocates from its CNI config's subnet,
//     and a pod created before the declaration keeps its old address);
//   - the node's address and the container's pod IP must be known.
//
// What a node is told of a remote container is its name, its node's address,
// its pod IP and those of its peer_ports entries that belong to such a
// connection with a container of the receiving node: nothing about containers
// the node has no connection with.
//
// An entry "proto:port:group:G" stands for one entry for each container in G. The node of
// such a caller is told the entry and which containers of its own are in G, if its agent
// reads that; otherwise the caller is not told, and does not get through.
//
// pods is asked, at most once per node, only for nodes with a container in
// such a connection.
func PlanPeerEndpoints(desired []*pbaccess.ResourceContainerActionGetResponseDTO, nodes []PeerNode, match func(selector, node string) bool, pods func(node string) (NodePods, error)) PeerEndpointPlan {
	plan := PeerEndpointPlan{ByNode: map[string][]*pb.WorkloadServiceRemoteEndpoint{}}
	byName := map[string]PeerNode{}
	for _, n := range nodes {
		byName[n.Name] = n
	}
	// The pod-network containers: how many nodes each is on, and which one
	// when it is exactly one.
	count := map[string]int{}
	placed := map[string]string{}
	conns := map[string][]peerConn{}
	groups := PeerGroupMembers(desired)
	var names []string
	for _, item := range desired {
		if item.Network != workload.NetworkPod {
			continue
		}
		if _, dup := count[item.Name]; dup {
			continue // the store keys by name
		}
		names = append(names, item.Name)
		count[item.Name] = 0
		for _, n := range nodes {
			if match(item.Node, n.Name) {
				count[item.Name]++
				placed[item.Name] = n.Name
			}
		}
		if count[item.Name] != 1 {
			delete(placed, item.Name)
		}
		conns[item.Name] = peerConns(item.Name, item.PeerPorts, groups)
	}
	sort.Strings(names)

	type polled struct {
		pods NodePods
		err  error
	}
	asked := map[string]polled{}
	// resolve is the pod IP of a placed container, or why it cannot be told to
	// another node (waiting: the reason may pass without a declaration change).
	resolve := func(name string) (ip netip.Addr, reason string, waiting bool) {
		n := byName[placed[name]]
		if n.SubnetErr != nil {
			return ip, fmt.Sprintf("%s: node %s: %v", name, n.Name, n.SubnetErr), false
		}
		if !n.Subnet.IsValid() {
			return ip, fmt.Sprintf("%s: node %s has no pod_subnet (pod IPs are unique only among nodes that declare one)", name, n.Name), false
		}
		if n.AddrErr != nil {
			return ip, fmt.Sprintf("%s: node %s: %v", name, n.Name, n.AddrErr), true
		}
		a, ok := asked[n.Name]
		if !ok {
			a.pods, a.err = pods(n.Name)
			asked[n.Name] = a
		}
		if a.err != nil {
			return ip, fmt.Sprintf("%s: node %s: %v", name, n.Name, a.err), !errors.Is(a.err, ErrNoPodEndpoints)
		}
		ip, ok = a.pods.IPs[name]
		if !ok {
			return ip, fmt.Sprintf("%s: no pod on node %s yet", name, n.Name), false
		}
		if !ip.Is4() || !n.Subnet.Contains(ip) {
			return ip, fmt.Sprintf("%s: pod IP %v is outside node %s's pod_subnet %v (allocated before the declaration; recreate the container)", name, ip, n.Name, n.Subnet), false
		}
		return ip, "", false
	}

	// up is the connections (owner, from) that resolve, those through a group
	// apart, since the caller's agent may not know groups; endpoint is container
	// name as node `to` is told of it: of its peer_ports, the entries of the
	// connections that resolve with a container there.
	type connKey struct {
		owner, from string
		group       bool
	}
	up := map[connKey]bool{}
	ips := map[string]netip.Addr{}
	sent := map[[2]string]bool{}
	endpoint := func(to, name string) {
		if sent[[2]string{to, name}] {
			return
		}
		sent[[2]string{to, name}] = true
		ep := &pb.WorkloadServiceRemoteEndpoint{Name: name, NodeAddr: byName[placed[name]].Addr.String(), PodIp: ips[name].String()}
		for _, c := range conns[name] {
			if placed[c.port.From] != to || !up[connKey{name, c.port.From, c.group != ""}] {
				continue
			}
			if c.group == "" {
				ep.PeerPorts = append(ep.PeerPorts, c.port.String())
				continue
			}
			entry := workload.GroupPeerPort(c.port.Proto, c.port.Port, c.group).String()
			if !slices.Contains(ep.PeerGroupPorts, entry) {
				ep.PeerGroupPorts = append(ep.PeerGroupPorts, entry)
			}
			if m := c.group + ":" + c.port.From; !slices.Contains(ep.PeerGroupMembers, m) {
				ep.PeerGroupMembers = append(ep.PeerGroupMembers, m)
			}
		}
		plan.ByNode[to] = append(plan.ByNode[to], ep)
	}
	leftOut := map[string]bool{}
	leave := func(owner, from, reason string, waiting bool) {
		m := fmt.Sprintf("%s <- %s: %s", owner, from, reason)
		if leftOut[m] {
			return
		}
		leftOut[m] = true
		plan.Unresolved = append(plan.Unresolved, m)
		if waiting {
			plan.Waiting = append(plan.Waiting, m)
		}
	}
	for _, owner := range names {
		for _, c := range conns[owner] {
			from := c.port.From
			if _, pod := count[from]; !pod || count[owner] > 1 || count[from] > 1 {
				continue // not a pod-network container, or on several nodes: nothing across nodes
			}
			if count[owner] == 0 || count[from] == 0 {
				for _, name := range []string{owner, from} {
					if count[name] == 0 {
						leave(owner, from, name+": on no connected workload node", true)
					}
				}
				continue
			}
			if placed[owner] == placed[from] {
				continue // the same node: its datapath connects them
			}
			ownerIP, reason, waiting := resolve(owner)
			if reason != "" {
				leave(owner, from, reason, waiting)
				continue
			}
			fromIP, reason, waiting := resolve(from)
			if reason != "" {
				leave(owner, from, reason, waiting)
				continue
			}
			if c.group != "" && !asked[placed[from]].pods.Groups {
				leave(owner, from, fmt.Sprintf("%s (group %s): node %s: %v", from, c.group, placed[from], errNoRemoteGroups), false)
				continue
			}
			ips[owner], ips[from] = ownerIP, fromIP
			up[connKey{owner, from, c.group != ""}] = true
		}
	}
	for _, owner := range names {
		for _, c := range conns[owner] {
			if from := c.port.From; up[connKey{owner, from, c.group != ""}] {
				endpoint(placed[from], owner)
				endpoint(placed[owner], from)
			}
		}
	}
	for _, eps := range plan.ByNode {
		sort.Slice(eps, func(i, j int) bool { return eps[i].Name < eps[j].Name })
	}
	return plan
}

// peerEndpointNode is the agent side of the loop.
type peerEndpointNode interface {
	// pods is the node's pod-network containers and their pod IPs
	// (ErrNoPodEndpoints: its agent cannot tell).
	pods(context.Context, *peer.Peer) (NodePods, error)
	set(context.Context, *peer.Peer, *pb.WorkloadServiceSetRemoteEndpointsRequest) error
}

// peerEndpointRPC is peerEndpointNode over the node's WorkloadService.
type peerEndpointRPC struct{ logger *slog.Logger }

func (w peerEndpointRPC) client(p *peer.Peer) pb.WorkloadServiceClient {
	return pb.NewWorkloadServiceClient(rpc.NewTrsfStreamSource(p.Streams(), w.logger))
}

func (w peerEndpointRPC) pods(ctx context.Context, p *peer.Peer) (NodePods, error) {
	resp, err := w.client(p).ListPodEndpoints(ctx, &wkt.Empty{})
	if isUnimplemented(err) {
		return NodePods{}, ErrNoPodEndpoints
	}
	if err != nil {
		return NodePods{}, fmt.Errorf("ListPodEndpoints: %w", err)
	}
	out := make(map[string]netip.Addr, len(resp.Endpoints))
	for _, e := range resp.Endpoints {
		ip, err := netip.ParseAddr(e.PodIp)
		if err != nil {
			return NodePods{}, fmt.Errorf("ListPodEndpoints: %s: pod IP %q: %w", e.Name, e.PodIp, err)
		}
		out[e.Name] = ip
	}
	return NodePods{IPs: out, Groups: resp.RemotePeerGroups}, nil
}

func (w peerEndpointRPC) set(ctx context.Context, p *peer.Peer, req *pb.WorkloadServiceSetRemoteEndpointsRequest) error {
	_, err := w.client(p).SetRemoteEndpoints(ctx, req)
	return err
}

// PeerEndpoints tells every workload node the containers of other nodes that
// peer_ports connect with its own (WorkloadService.SetRemoteEndpoints; see
// PlanPeerEndpoints for which, and what of them). The pod IPs are what each
// node's agent reports (WorkloadService.ListPodEndpoints: the pods its own
// datapath has in place), so the sets are recomputed on a tick as well as on a
// declaration change and on a node's connect; a node gets a push only when its
// set changed, and on its first reconcile after it connected (an empty set
// then removes what an earlier control plane left). A recreated pod has a new
// address: until the next pass the other node still has the old one, and the
// connection is closed for that long (docs/peer-ports-across-nodes.md). A node
// that stays connected but does not answer keeps its last answer for
// peerEndpointMisses passes.
//
// A node that is not connected is taken as down, and its containers leave the
// other nodes' sets: the control plane could not tell them of a change there.
// The node itself keeps the set it last received.
//
// Startup hold, as for l4_route: right after the control plane starts it knows
// no node, while the nodes still carry the sets of before. For startupGrace
// after the loop starts, nothing is pushed while a connection is left out for
// a reason that may pass (PeerEndpointPlan.Waiting); the hold ends for good at
// the first plan without one, or when startupGrace has passed.
//
// The whole loop runs under one lock, so its pushes to a node never overlap.
func PeerEndpoints(ctx context.Context, containers ContainerDesired, subnets PodSubnetDesired, cache l4route.StatSource, broker *dpbroker.Broker, status *Status, startupGrace time.Duration, logger *slog.Logger) {
	hold := newStartupHold(time.Now(), startupGrace, time.Now)
	hold.resource = peerEndpointResource
	reconcile := peerEndpointPass(ctx, containers, subnets, cache, broker, status, hold, peerEndpointRPC{logger}, logger)

	// A declaration change and a connect only wake the loop: the pass asks
	// nodes over the network, and an apply must not wait for that.
	wake := make(chan struct{}, 1)
	kick := func() {
		select {
		case wake <- struct{}{}:
		default:
		}
	}
	containers.OnChange(kick)
	subnets.OnChange(kick)
	broker.OnConnect(func(dpType string, _ *peer.Peer) {
		if dpType == "workload" {
			kick()
		}
	})
	go func() {
		defer safe.Recover(logger, peerEndpointResource)
		t := time.NewTicker(3 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			case <-wake:
			}
			reconcile()
		}
	}()
}

// peerEndpointPass returns one pass of PeerEndpoints' loop, with the node's
// RPCs and the hold passed in. The passes share their state (what each
// connection was last pushed and last answered) and may be called from
// several goroutines.
func peerEndpointPass(ctx context.Context, containers ContainerDesired, subnets PodSubnetDesired, cache l4route.StatSource, broker *dpbroker.Broker, status *Status, startup *startupHold, node peerEndpointNode, logger *slog.Logger) (reconcile func()) {
	var mu sync.Mutex
	pushed := map[*peer.Peer]string{} // connection -> fingerprint of its last successful push
	type answer struct {
		pods   NodePods
		misses int // passes in a row without an answer since
	}
	lastPods := map[*peer.Peer]*answer{} // connection -> its last answer
	lastUnresolved := ""

	reconcile = func() {
		mu.Lock()
		defer mu.Unlock()
		// Read before Desired(): the sets sent include every change up to gen.
		gen := max(containers.Generation(), subnets.Generation())
		desired := containers.Desired()
		subnetItems := subnets.Desired()
		peers := map[string]*peer.Peer{}
		var nodes []PeerNode
		for _, p := range broker.List("workload") {
			cn := p.CommonName()
			if _, dup := peers[cn]; dup {
				continue
			}
			peers[cn] = p
			n := PeerNode{Name: cn}
			if d, err := l4route.NodeAddr(cache.Get(cn)); err != nil {
				n.AddrErr = err
			} else {
				n.Addr = d.IPAddr
			}
			if s, err := PodSubnetForNode(subnetItems, cn); err != nil {
				n.SubnetErr = err
			} else if s != "" {
				n.Subnet, n.SubnetErr = netip.ParsePrefix(s)
			}
			nodes = append(nodes, n)
		}
		sort.Slice(nodes, func(i, j int) bool { return nodes[i].Name < nodes[j].Name })
		for p := range pushed {
			if peers[p.CommonName()] != p {
				delete(pushed, p)
			}
		}
		for p := range lastPods {
			if peers[p.CommonName()] != p {
				delete(lastPods, p)
			}
		}

		plan := PlanPeerEndpoints(desired, nodes,
			func(selector, cn string) bool { return dpbroker.MatchSelector(selector, "workload", cn) > 0 },
			func(cn string) (NodePods, error) {
				p := peers[cn]
				rctx, cancel := context.WithTimeout(ctx, peerEndpointRPCTimeout)
				defer cancel()
				pods, err := node.pods(rctx, p)
				if err == nil {
					lastPods[p] = &answer{pods: pods}
					return pods, nil
				}
				if last, ok := lastPods[p]; ok && !errors.Is(err, ErrNoPodEndpoints) {
					// A few missed answers on a connection that answered
					// before: the other nodes keep what they were told.
					if last.misses++; last.misses <= peerEndpointMisses {
						logger.Warn("reconcile peer_endpoint: node did not answer; using its last answer", "node", cn, "misses", last.misses, "error", err)
						return last.pods, nil
					}
				}
				return NodePods{}, err
			})
		if u := strings.Join(plan.Unresolved, "; "); u != lastUnresolved {
			lastUnresolved = u
			if u != "" {
				logger.Warn("reconcile peer_endpoint: peer_ports across nodes left out", "unresolved", plan.Unresolved)
			} else {
				logger.Info("reconcile peer_endpoint: every peer_ports connection across nodes resolves")
			}
		}
		if startup.hold(plan.Waiting, logger) {
			return // evaluated again on the next tick, change or connect
		}
		for _, n := range nodes {
			p := peers[n.Name]
			req := &pb.WorkloadServiceSetRemoteEndpointsRequest{Endpoints: plan.ByNode[n.Name]}
			fp := peerEndpointFingerprint(req)
			if last, ok := pushed[p]; ok && last == fp {
				continue
			}
			rctx, cancel := context.WithTimeout(ctx, peerEndpointRPCTimeout)
			err := node.set(rctx, p, req)
			cancel()
			// An agent that predates the RPC has no remote endpoint, which is
			// what the empty set asks for.
			old := err != nil && len(req.Endpoints) == 0 && isUnimplemented(err)
			if old {
				err = nil
			}
			status.Record(peerEndpointResource, n.Name, gen, time.Now(), err)
			if err != nil {
				// Sent again on the next pass, whatever the set is then: the
				// node may have applied this one all the same.
				delete(pushed, p)
				logger.Error("reconcile peer_endpoint: SetRemoteEndpoints failed", "node", n.Name, "endpoints", len(req.Endpoints), "error", err)
				continue
			}
			pushed[p] = fp
			if old {
				continue
			}
			logger.Info("reconcile peer_endpoint: pushed remote endpoints", "node", n.Name, "endpoints", len(req.Endpoints))
		}
	}

	return reconcile
}

func peerEndpointFingerprint(req *pb.WorkloadServiceSetRemoteEndpointsRequest) string {
	var b strings.Builder
	for _, e := range req.Endpoints {
		fmt.Fprintf(&b, "%s@%s/%s[%s][%s][%s];", e.Name, e.NodeAddr, e.PodIp,
			strings.Join(e.PeerPorts, ","), strings.Join(e.PeerGroupPorts, ","), strings.Join(e.PeerGroupMembers, ","))
	}
	return b.String()
}
