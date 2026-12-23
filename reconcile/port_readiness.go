package reconcile

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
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

const (
	portReadinessTick = 3 * time.Second
	// portReadinessRPCTimeout bounds one ListContainers.
	portReadinessRPCTimeout = 5 * time.Second
	// portReadinessSettle is how long a container that came up must stay up
	// before its node is ready again. Leaving a pool moves only the flows of the
	// node that left; joining moves no established TCP flow the l4lb remembers
	// (lb.c pool_flow_map), but takes about 1/N of the UDP flows and of the new
	// connections. So a container in a crash loop must not rejoin a pool with a
	// ready node for the moments it runs (l4route.Resolve).
	portReadinessSettle = 10 * time.Second
	// portReadinessTrust is how long a node's last answer is believed without a
	// newer one. The agent restarts an exited container (restart=always) by
	// itself, also while the control plane cannot reach it, after at most 5
	// minutes (workload's restartBackoffMax): past that, "down" says nothing
	// about now. (A restart=never container does stay down; it is not told apart,
	// for the machine may run the service in another way by then.) A shorter
	// time would put a node that is down back into the pool whenever its agent
	// is restarted or busy; without a limit, a node whose container recovered,
	// or that runs the service as a host process now, would stay out until the
	// control plane restarts.
	portReadinessTrust = 5 * time.Minute
)

// PortReadiness tells which workload nodes have the container of a port up
// (l4route.Readiness), from the declared containers and the container states the
// nodes report (WorkloadService.ListContainers).
//
// The container of (address, proto, port) is a declared pod-network container
// with that port in its ports, on the workload node whose bound interface has
// that address: the node's datapath steers the port to it. The address decides,
// not the route's node selector, because the datapath sits on the NIC: it takes
// the port of a route to net/<node> of the same machine too. Without such a
// container the port is a host process's (or nobody's), of which nothing is
// known, and is not judged: so a node rejoins when the declaration of its
// container is deleted while the route still names it. Nor is a route to
// net/<node> judged before the machine's workload agent has once connected and
// sent stats. With several (the datapath gives the port to one), one that is up
// is enough.
//
// Up means RUNNING: a container that runs but does not listen yet counts as up.
// It is down at the first answer that says so, and up again after
// portReadinessSettle of running; a container found running in a node's first
// answer is up at once. A replacement no answer caught in between counts as the
// same run. A node that does not answer, or whose workload agent is gone, keeps
// its last answer for portReadinessTrust. After that a connected node is unknown
// (it stays in the pool, and its next answer counts as the first), and one whose
// agent is gone is not judged, as before its agent first connected. In particular the agent answers nothing while it stops a
// container (the engine lists and converges under one lock), so a planned stop
// that takes longer than portReadinessRPCTimeout is seen only once it is over.
type PortReadiness struct {
	containers ContainerDesired
	cache      l4route.StatSource
	broker     *dpbroker.Broker
	logger     *slog.Logger
	list       func(context.Context, *peer.Peer) ([]*pb.WorkloadServiceContainerStatus, error)
	now        func() time.Time
	// Drains is the nodes in maintenance; set before the loops start (nil: none).
	Drains *NodeDrains
	// Follows reports whether the workload node cn is in the pool of the port
	// because a container is declared there (netservice.RouteSource.Follows), and
	// not because a declaration names the node. Set before the loops start (nil:
	// every member is named).
	Follows func(cn, proto string, port uint16) bool

	mu       sync.Mutex
	nodes    map[string]nodeSeen            // node CN -> its last answer (no entry: none yet)
	addrs    map[string]netip.Addr          // node CN -> its last known address
	asking   map[string]bool                // nodes with a ListContainers under way
	failing  map[string]bool                // nodes whose last ListContainers failed (logged once)
	pools    map[workload.Port][]netip.Addr // each port's pool in the set the l4_route loop last computed to push
	members  map[string]memberSeen          // node selector of a route -> what it resolved to (member_flap.go)
	onChange []func()
}

var _ l4route.Readiness = (*PortReadiness)(nil)

// nodeSeen is a node's last answer.
type nodeSeen struct {
	at         time.Time
	containers map[string]containerSeen // by name
}

// trusted reports whether an answer is recent enough to say anything.
func (r *PortReadiness) trusted(n nodeSeen) bool {
	return r.now().Before(n.at.Add(portReadinessTrust))
}

// containerSeen is one container in a node's last answer.
type containerSeen struct {
	state string
	up    bool
	upAt  time.Time // when an up container counts as ready (zero: at once)
}

// NewPortReadiness returns a PortReadiness that knows no node yet; Run feeds it.
func NewPortReadiness(containers ContainerDesired, cache l4route.StatSource, broker *dpbroker.Broker, logger *slog.Logger) *PortReadiness {
	return &PortReadiness{
		containers: containers, cache: cache, broker: broker, logger: logger, now: time.Now,
		list: func(ctx context.Context, p *peer.Peer) ([]*pb.WorkloadServiceContainerStatus, error) {
			resp, err := pb.NewWorkloadServiceClient(rpc.NewTrsfStreamSource(p.Streams(), logger)).ListContainers(ctx, &wkt.Empty{})
			if err != nil {
				return nil, err
			}
			return resp.Containers, nil
		},
		nodes: map[string]nodeSeen{}, addrs: map[string]netip.Addr{}, asking: map[string]bool{}, failing: map[string]bool{},
		members: map[string]memberSeen{},
	}
}

// OnChange registers f, called after an answer that changed which containers of
// a node are up. A nil PortReadiness never changes.
func (r *PortReadiness) OnChange(f func()) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.onChange = append(r.onChange, f)
}

// LastPool implements l4route.Readiness.
func (r *PortReadiness) LastPool(proto string, port uint16) []netip.Addr {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.pools[workload.Port{Proto: proto, Port: port}]
}

// Drained implements l4route.Readiness.
func (r *PortReadiness) Drained(sel string) bool { return r.drains().Drained(sel) }

func (r *PortReadiness) drains() *NodeDrains {
	if r == nil {
		return nil
	}
	return r.Drains
}

// setPools records the set the l4_route loop is about to push, for LastPool. The slices are
// not changed afterwards.
func (r *PortReadiness) setPools(req *pb.DataplaneServiceSetPortRoutesRequest) {
	if r == nil {
		return
	}
	pools := map[workload.Port][]netip.Addr{}
	for _, rt := range req.Routes {
		if a, err := netip.ParseAddr(rt.Dest.IpAddr); err == nil {
			k := workload.Port{Proto: rt.Proto, Port: uint16(rt.Port)}
			pools[k] = append(pools[k], a)
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pools = pools
}

// declares reports whether a container is on the pod network with one of ports
// among its ports.
func declares(item *pbaccess.ResourceContainerActionGetResponseDTO, ports map[workload.Port]bool) bool {
	if item.Network != workload.NetworkPod {
		return false
	}
	own, err := workload.ParsePorts(item.Ports)
	if err != nil {
		return false
	}
	for _, p := range own {
		if ports[p] {
			return true
		}
	}
	return false
}

// PortState implements l4route.Readiness.
func (r *PortReadiness) PortState(addr netip.Addr, proto string, port uint16) (l4route.PortState, string) {
	if r == nil {
		return l4route.PortReady, ""
	}
	var owners []*pbaccess.ResourceContainerActionGetResponseDTO
	for _, item := range r.containers.Desired() {
		if declares(item, map[workload.Port]bool{{Proto: proto, Port: port}: true}) {
			owners = append(owners, item)
		}
	}
	if len(owners) == 0 {
		return l4route.PortReady, ""
	}
	state, reason := l4route.PortReady, ""
	for _, cn := range r.known() {
		var here []string
		for _, item := range owners {
			if dpbroker.MatchSelector(item.Node, "workload", cn) > 0 {
				here = append(here, item.Name)
			}
		}
		if len(here) == 0 {
			continue
		}
		if a, ok := r.nodeAddr(cn); !ok || a != addr {
			continue
		}
		for _, name := range here {
			s, why := r.containerState(cn, name)
			if s == l4route.PortUnreported && (r.Follows == nil || !r.Follows(cn, proto, port)) {
				s = l4route.PortUnknown
			}
			if s == l4route.PortReady {
				return s, ""
			}
			// The best of them: unknown, then unreported, then settling, then down.
			if reason == "" || s < state {
				state, reason = s, why
			}
		}
	}
	return state, reason
}

// WorkloadNodes is the workload nodes that are connected, or were a moment ago:
// one whose agent reconnects is not gone from a pool that is derived from its
// container's node selector (netservice.Placement).
func (r *PortReadiness) WorkloadNodes() []string { return r.known() }

// known is the connected workload nodes and those whose last answer still counts.
func (r *PortReadiness) known() []string {
	set := map[string]bool{}
	for _, p := range r.broker.List("workload") {
		set[p.CommonName()] = true
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for cn, n := range r.nodes {
		if r.trusted(n) {
			set[cn] = true
		}
	}
	return slices.Sorted(maps.Keys(set))
}

// nodeAddr is the address in a node's stats, or the last one known when they
// have none (its agent is reconnecting).
func (r *PortReadiness) nodeAddr(cn string) (netip.Addr, bool) {
	d, err := l4route.NodeAddr(r.cache.Get(cn))
	r.mu.Lock()
	defer r.mu.Unlock()
	if err == nil {
		r.addrs[cn] = d.IPAddr
	}
	a, ok := r.addrs[cn]
	return a, ok
}

func (r *PortReadiness) containerState(cn, name string) (l4route.PortState, string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	node, answered := r.nodes[cn]
	if !answered {
		return l4route.PortUnreported, fmt.Sprintf("node %s has not reported its containers yet", cn)
	}
	if !r.trusted(node) {
		return l4route.PortUnknown, fmt.Sprintf("node %s has not reported its containers for %v", cn, portReadinessTrust)
	}
	c, ok := node.containers[name]
	switch {
	case !ok:
		return l4route.PortNotReady, fmt.Sprintf("node %s: container %s is not there", cn, name)
	case !c.up:
		return l4route.PortNotReady, fmt.Sprintf("node %s: container %s is %s", cn, name, c.state)
	case r.now().Before(c.upAt):
		return l4route.PortSettling, fmt.Sprintf("node %s: container %s came up less than %v ago", cn, name, portReadinessSettle)
	}
	return l4route.PortReady, ""
}

// Run asks, every portReadinessTick and on a declaration change or a workload
// node's connect, each connected workload node that has a container for a port
// of routes.
func (r *PortReadiness) Run(ctx context.Context, routes L4RouteDesired) {
	wake := make(chan struct{}, 1)
	kick := func() {
		select {
		case wake <- struct{}{}:
		default:
		}
	}
	routes.OnChange(kick)
	r.containers.OnChange(kick)
	r.broker.OnConnect(func(dpType string, _ *peer.Peer) {
		if dpType == "workload" {
			kick()
		}
	})
	go func() {
		defer safe.Recover(r.logger, "port_readiness")
		t := time.NewTicker(portReadinessTick)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			case <-wake:
			}
			r.ask(ctx, routes)
		}
	}()
}

// ask starts one ListContainers per node concerned, except where one is still
// under way (a slow node holds up only itself). The returned group ends with them.
func (r *PortReadiness) ask(ctx context.Context, routes L4RouteDesired) *sync.WaitGroup {
	ports := map[workload.Port]bool{}
	for _, it := range routes.Desired() {
		if proto, port, err := l4route.ParsePort(it.Port); err == nil {
			ports[workload.Port{Proto: proto, Port: port}] = true
		}
	}
	var selectors []string
	for _, item := range r.containers.Desired() {
		if declares(item, ports) {
			selectors = append(selectors, item.Node)
		}
	}
	var wg sync.WaitGroup
	peers := r.broker.List("workload")
	r.forget(peers)
	for _, p := range peers {
		cn := p.CommonName()
		concerned := false
		for _, sel := range selectors {
			concerned = concerned || dpbroker.MatchSelector(sel, "workload", cn) > 0
		}
		r.mu.Lock()
		if !concerned {
			// Not followed any more: what was seen says nothing by the time a
			// route needs the node again. (A disconnected node keeps its entry.)
			delete(r.nodes, cn)
			delete(r.failing, cn)
		}
		start := concerned && !r.asking[cn]
		if start {
			r.asking[cn] = true
		}
		r.mu.Unlock()
		if !start {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer safe.Recover(r.logger, "port_readiness")
			defer func() {
				r.mu.Lock()
				delete(r.asking, cn)
				r.mu.Unlock()
			}()
			rctx, cancel := context.WithTimeout(ctx, portReadinessRPCTimeout)
			defer cancel()
			got, err := r.list(rctx, p)
			r.answer(cn, got, err)
		}()
	}
	return &wg
}

// forget drops the nodes that are not connected and whose last answer no longer
// counts.
func (r *PortReadiness) forget(connected []*peer.Peer) {
	live := map[string]bool{}
	for _, p := range connected {
		live[p.CommonName()] = true
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	maps.DeleteFunc(r.nodes, func(cn string, n nodeSeen) bool { return !live[cn] && !r.trusted(n) })
	maps.DeleteFunc(r.addrs, func(cn string, _ netip.Addr) bool {
		_, seen := r.nodes[cn]
		return !live[cn] && !seen
	})
}

// answer takes one node's ListContainers result.
func (r *PortReadiness) answer(cn string, got []*pb.WorkloadServiceContainerStatus, err error) {
	r.mu.Lock()
	if err != nil {
		first := !r.failing[cn]
		r.failing[cn] = true
		r.mu.Unlock()
		if first {
			r.logger.Warn("port readiness: node did not report its containers; keeping its last answer", "node", cn, "error", err)
		}
		return
	}
	delete(r.failing, cn)
	before, answered := r.nodes[cn]
	if answered && !r.trusted(before) {
		before, answered = nodeSeen{}, false
	}
	last := before.containers
	next := make(map[string]containerSeen, len(got))
	changed := !answered
	for _, c := range got {
		s := containerSeen{state: c.State, up: c.State == "RUNNING"}
		if c.ContainerId == "" {
			s.state = "not created yet"
		}
		before := last[c.Name]
		switch {
		case s.up && before.up:
			s.upAt = before.upAt
		case s.up && answered:
			s.upAt = r.now().Add(portReadinessSettle)
		}
		changed = changed || s.up != before.up
		next[c.Name] = s
	}
	for name, before := range last {
		if _, ok := next[name]; !ok && before.up {
			changed = true
		}
	}
	r.nodes[cn] = nodeSeen{at: r.now(), containers: next}
	var fire []func()
	if changed {
		fire = append(fire, r.onChange...)
	}
	r.mu.Unlock()
	for _, f := range fire {
		f()
	}
}
