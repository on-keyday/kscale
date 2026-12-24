package reconcile

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"reflect"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/on-keyday/kscale/access"
	"github.com/on-keyday/kscale/dpbroker"
	"github.com/on-keyday/kscale/peer"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/service/connector"
	"github.com/on-keyday/kscale/service/expectednode"
	"github.com/on-keyday/kscale/service/l4route"
	"github.com/on-keyday/kscale/service/netservice"
)

const (
	prLB = "lb1.l4lb.dp.system.kscale.local"
	prW1 = "g1.workload.dp.system.kscale.local"
	prW2 = "g2.workload.dp.system.kscale.local"
)

// prFixture is the l4_route loop over a pool of g1 and g2 on tcp:8081, with a
// container "web" declared for that port on every workload node.
type prFixture struct {
	t      *testing.T
	now    time.Time
	b      *dpbroker.Broker
	cache  l4Stats
	ctrs   *peContainers
	routes *l4Store
	ready  *PortReadiness
	change func() // runs the l4_route loop
	pushes [][]string
	nodes  *expectednode.Handlers
	leave2 func() // disconnects g2's workload agent

	mu     sync.Mutex
	states map[string]string // node -> state of web ("" = absent)
	errs   map[string]error
	asked  map[string]int
	hang   map[string]bool // nodes that answer only when the question is given up
	gaveUp []time.Duration // how long each of those questions was waited for
}

func newPRFixture(t *testing.T, selectors ...string) *prFixture {
	return newPRFixtureDrains(t, nil, selectors...)
}

// newPRFixtureDrains starts with nodes (CommonName -> dp type) in maintenance.
func newPRFixtureDrains(t *testing.T, drained map[string]string, selectors ...string) *prFixture {
	f := &prFixture{t: t, now: time.Unix(1000, 0), b: dpbroker.New(), cache: l4Stats{},
		states: map[string]string{prW1: "RUNNING", prW2: "RUNNING"}, errs: map[string]error{}, asked: map[string]int{}, hang: map[string]bool{}}
	f.ctrs = &peContainers{items: []*pbaccess.ResourceContainerActionGetResponseDTO{
		{Name: "web", Node: "workload/*", Network: "pod", Ports: []string{"tcp:8081"}},
	}}
	f.routes = &l4Store{items: []*pbaccess.ResourceL4RouteActionGetResponseDTO{{Name: "web", Port: "tcp:8081", Nodes: selectors}}}
	f.ready = NewPortReadiness(f.ctrs, f.cache, f.b, slog.New(slog.DiscardHandler))
	f.ready.now = func() time.Time { return f.now }
	f.ready.list = func(ctx context.Context, p *peer.Peer) ([]*pb.WorkloadServiceContainerStatus, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		cn := p.CommonName()
		f.asked[cn]++
		if f.hang[cn] {
			f.mu.Unlock()
			start := time.Now()
			<-ctx.Done()
			f.mu.Lock()
			f.gaveUp = append(f.gaveUp, time.Since(start))
			return nil, ctx.Err()
		}
		if err := f.errs[cn]; err != nil {
			return nil, err
		}
		if f.states[cn] == "" {
			return nil, nil
		}
		return []*pb.WorkloadServiceContainerStatus{{Name: "web", ContainerId: "id", State: f.states[cn]}}, nil
	}
	f.nodes = expectednode.New()
	f.nodes.SetDrained(drained, "2026-01-02T03:04:05Z")
	f.ready.Drains = NewNodeDrains(f.nodes, f.cache)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	push := func(_ context.Context, _ *peer.Peer, req *pb.DataplaneServiceSetFilteredPortRoutesRequest) error {
		dests := []string{}
		for _, r := range req.Routes {
			dests = append(dests, r.Dest.IpAddr)
		}
		f.pushes = append(f.pushes, dests)
		return nil
	}
	now := func() time.Time { return f.now }
	l4routeLoop(ctx, f.routes, f.cache, f.ready, f.b, NewStatus(), newStartupHold(f.now, time.Minute, now), push, time.Hour, slog.New(slog.DiscardHandler))
	f.change = f.routes.onChange
	return f
}

func (f *prFixture) join() {
	f.cache[prW1], f.cache[prW2] = l4Batch(1), l4Batch(2)
	f.b.Add("l4lb", l4Peer(f.t, prLB))
	f.b.Add("workload", l4Peer(f.t, prW1))
	w2 := &l4Conn{done: make(chan struct{})}
	f.leave2 = sync.OnceFunc(func() { close(w2.done) })
	f.t.Cleanup(f.leave2)
	f.b.Add("workload", peer.NewPeer(l4Client{w2}, access.NewContextCollector().CollectUser(access.NewUserContext(access.NewRootAuthority(prW2), nil))))
}

// pass is one round of questions; the l4_route loop runs only if it changed something.
func (f *prFixture) pass() { f.ready.ask(context.Background(), f.routes).Wait() }

func (f *prFixture) want(what string, pushes ...[]string) {
	f.t.Helper()
	if !reflect.DeepEqual(f.pushes, pushes) {
		f.t.Fatalf("%s: pushes = %v, want %v", what, f.pushes, pushes)
	}
}

var (
	prBoth = []string{"198.51.100.1", "198.51.100.2"}
	prOne  = []string{"198.51.100.1"}
	prTwo  = []string{"198.51.100.2"}
)

// TestPortReadinessPool: a node whose container stops running leaves the pool
// at the next answer, and rejoins only after the container ran for
// portReadinessSettle; one that comes up and exits again in between stays out.
// With no container up on any node, the pool stays as it was.
func TestPortReadinessPool(t *testing.T) {
	f := newPRFixture(t, "workload/g1", "workload/g2")
	f.join()
	f.want("before the first answers (startup hold)")
	f.pass()
	f.want("both running", prBoth)

	f.states[prW2] = "EXITED"
	f.pass()
	f.want("g2 exited", prBoth, prOne)
	tg, err := l4route.Resolve(f.routes.items[0], f.b, f.cache, f.ready)
	if err != nil || len(tg.NotReady) != 1 || !strings.Contains(tg.NotReady[0], "workload/g2: node "+prW2+": container web is EXITED") {
		t.Fatalf("target = %+v, %v", tg, err)
	}

	f.states[prW2] = "RUNNING" // a crash loop's short run
	f.pass()
	f.now = f.now.Add(portReadinessSettle - time.Second)
	f.pass()
	f.states[prW2] = "EXITED"
	f.pass()
	f.states[prW2] = "RUNNING"
	f.pass()
	f.now = f.now.Add(portReadinessSettle - time.Second)
	f.pass()
	f.change()
	f.want("g2 not up for long enough", prBoth, prOne)
	f.now = f.now.Add(time.Second)
	f.change()
	f.want("g2 settled", prBoth, prOne, prBoth)

	f.states[prW1] = "" // gone from the node
	f.pass()
	f.want("g1 gone", prBoth, prOne, prBoth, prTwo)
	f.states[prW2] = "EXITED"
	f.pass()
	f.want("none up", prBoth, prOne, prBoth, prTwo)
	f.states[prW1] = "RUNNING"
	f.pass()
	f.want("g1 is the first back", prBoth, prOne, prBoth, prTwo, prOne)
}

// TestPortReadinessStartup: a container that is down when the control plane
// starts does not hold the first push once every node has answered, and the
// push leaves its node out.
func TestPortReadinessStartup(t *testing.T) {
	f := newPRFixture(t, "workload/g1", "workload/g2")
	f.states[prW2] = "EXITED"
	f.errs[prW2] = errors.New("busy")
	f.join()
	f.pass()
	f.change()
	f.want("g2 has not answered")
	f.errs[prW2] = nil
	f.pass()
	f.want("g2 answered", prOne)
}

// TestPortReadinessRecovery: when every container was down and they come back one
// after another, each node joins when its container comes up and stays: the
// first to settle does not push out one that is settling. One that exits is out,
// and then waits until it has settled, since another node is ready by now.
func TestPortReadinessRecovery(t *testing.T) {
	f := newPRFixture(t, "workload/g1", "workload/g2")
	f.states[prW1], f.states[prW2] = "EXITED", "EXITED"
	f.join()
	f.pass()
	f.want("none up, nothing sent before", prBoth)
	f.states[prW1] = "RUNNING"
	f.pass()
	f.want("g1 back", prBoth, prOne)
	f.now = f.now.Add(3 * time.Second)
	f.states[prW2] = "RUNNING"
	f.pass()
	for range 12 { // through g1's settling (t=10 s) and g2's (t=13 s)
		f.now = f.now.Add(time.Second)
		f.pass()
		f.change()
		f.want("g2 back", prBoth, prOne, prBoth)
	}

	f.states[prW2] = "EXITED"
	f.pass()
	f.states[prW2] = "RUNNING"
	f.pass()
	f.now = f.now.Add(portReadinessSettle - time.Second)
	f.change()
	f.want("g2 restarted", prBoth, prOne, prBoth, prOne)
	f.now = f.now.Add(time.Second)
	f.change()
	f.want("g2 settled", prBoth, prOne, prBoth, prOne, prBoth)
}

// TestPortReadinessCrashLoopAlone: while every other container is down, one in a
// crash loop does not switch the pool at its exits and starts; another one that
// comes up takes over, and once it is ready the loop's runs do not join.
func TestPortReadinessCrashLoopAlone(t *testing.T) {
	for _, run := range []time.Duration{3 * time.Second, 2 * portReadinessSettle} { // exits before / after settling
		f := newPRFixture(t, "workload/g1", "workload/g2")
		f.states[prW1], f.states[prW2] = "EXITED", "EXITED"
		f.join()
		f.pass()
		for range 3 {
			f.states[prW1] = "RUNNING"
			f.pass()
			f.now = f.now.Add(run)
			f.pass()
			f.change()
			f.states[prW1] = "EXITED"
			f.pass()
			f.now = f.now.Add(portReadinessSettle)
			f.pass()
			f.change()
			f.want("g1 in a crash loop", prBoth, prOne)
		}
		f.states[prW2] = "RUNNING"
		f.pass()
		f.want("g2 up", prBoth, prOne, prTwo)

		// g1 runs again while nothing is ready yet: it joins, and leaves.
		f.states[prW1] = "RUNNING"
		f.pass()
		f.states[prW1] = "EXITED"
		f.pass()
		f.want("g2 settling", prBoth, prOne, prTwo, prBoth, prTwo)
		// Once g2 is ready, g1's runs do not matter.
		f.now = f.now.Add(portReadinessSettle)
		f.states[prW1] = "RUNNING"
		f.pass()
		f.states[prW1] = "EXITED"
		f.pass()
		f.change()
		f.want("g2 ready", prBoth, prOne, prTwo, prBoth, prTwo)
	}
}

// TestPortReadinessNoAnswer: a connected node that stops answering keeps its last
// answer for portReadinessTrust. Then it is in the pool again, and its next
// answer counts as a first one: running is up at once, down is out.
func TestPortReadinessNoAnswer(t *testing.T) {
	f := newPRFixture(t, "workload/g1", "workload/g2")
	f.join()
	f.states[prW2] = "EXITED"
	f.pass()
	f.want("g2 down", prOne)
	f.errs[prW1], f.errs[prW2] = errors.New("busy"), errors.New("busy")
	f.pass()
	f.now = f.now.Add(portReadinessTrust - time.Second)
	f.pass()
	f.change()
	f.want("no answers", prOne)
	f.now = f.now.Add(time.Second)
	f.change()
	f.want("no answers for too long", prOne, prBoth)
	f.pass()
	f.change()
	f.want("still none", prOne, prBoth)
	tg, err := l4route.Resolve(f.routes.items[0], f.b, f.cache, f.ready)
	if notes := strings.Join(tg.NotReadyNotes("web"), "\n"); err != nil || len(tg.Unknown) != 2 ||
		!strings.Contains(notes, "web: node readiness unknown, sent to: workload/g2: node "+prW2+" has not reported its containers for 5m0s") {
		t.Fatalf("target = %+v, %v; notes:\n%s", tg, err, notes)
	}

	delete(f.errs, prW1)
	delete(f.errs, prW2)
	f.states[prW2] = "RUNNING"
	f.pass()
	f.change()
	f.want("both answer: running", prOne, prBoth)
	if s, why := f.ready.PortState(netip.MustParseAddr("198.51.100.2"), "tcp", 8081); s != l4route.PortReady {
		t.Fatalf("g2 is not ready at once: %v %s", s, why)
	}

	f.errs[prW2] = errors.New("busy")
	for range 2 {
		f.now = f.now.Add(portReadinessTrust / 2)
		f.pass()
	}
	delete(f.errs, prW2)
	f.states[prW2] = "EXITED"
	f.pass()
	f.want("g2 answers: down", prOne, prBoth, prOne)
}

// TestPortReadinessNetSelector: the net agent of the same machine (the same
// address) is judged by the workload node's container; a port no container
// declares, a host-network container, and another protocol are not judged.
func TestPortReadinessNetSelector(t *testing.T) {
	f := newPRFixture(t, "net/g1", "net/g2")
	f.join()
	for i, cn := range []string{"g1.net.dp.system.kscale.local", "g2.net.dp.system.kscale.local"} {
		f.cache[cn] = l4Batch(i + 1)
		f.b.Add("net", l4Peer(t, cn))
	}
	f.states[prW2] = "EXITED"
	f.pass()
	f.want("g2 down", prOne)

	// The workload agent of g2 is gone, its net agent is not: still judged, for
	// portReadinessTrust; then the port may be anything's (a host process), and
	// is not judged until the agent is back.
	delete(f.cache, prW2)
	f.left2()
	f.pass()
	f.change()
	f.want("g2's workload agent gone", prOne)
	f.now = f.now.Add(portReadinessTrust - time.Second)
	f.pass()
	f.change()
	f.want("g2's workload agent gone for long", prOne)
	f.now = f.now.Add(time.Second)
	f.change()
	f.want("g2's workload agent gone for too long", prOne, prBoth)
	f.pass()
	f.change()
	f.want("still gone", prOne, prBoth)
	if len(f.ready.nodes) != 1 || len(f.ready.addrs) != 1 {
		t.Errorf("g2 is still remembered: %v %v", f.ready.nodes, f.ready.addrs)
	}
	f.cache[prW2] = l4Batch(2)
	f.b.Add("workload", l4Peer(t, prW2))
	f.pass()
	f.want("g2's workload agent back, container down", prOne, prBoth, prOne)

	g2 := netip.MustParseAddr("198.51.100.2")
	if s, _ := f.ready.PortState(g2, "udp", 8081); s != l4route.PortReady {
		t.Errorf("udp:8081 judged by a tcp:8081 container: %v", s)
	}
	if s, _ := f.ready.PortState(netip.MustParseAddr("198.51.100.9"), "tcp", 8081); s != l4route.PortReady {
		t.Errorf("an address of no workload node judged: %v", s)
	}
	f.ctrs.items = []*pbaccess.ResourceContainerActionGetResponseDTO{{Name: "web", Node: "workload/*", Network: "host", Ports: []string{"tcp:8081"}}}
	if s, _ := f.ready.PortState(g2, "tcp", 8081); s != l4route.PortReady {
		t.Errorf("a host-network container judged: %v", s)
	}
	before := f.asked[prW1]
	f.pass()
	if f.asked[prW1] != before {
		t.Error("a node without a container for a route was asked")
	}
}

// TestPortReadinessNetService: the pool of a net_service follows the containers
// in the same way, through the derived route.
func TestPortReadinessNetService(t *testing.T) {
	f := newPRFixture(t)
	routes, problems := netservice.Routes(nil,
		[]*pbaccess.ResourceNetServiceActionGetResponseDTO{{Name: "web", AclName: "edge", Ports: []string{"tcp:8081"}}},
		[]*pbaccess.ResourceConnectorActionGetResponseDTO{{Name: "a", Service: "web", Node: "workload/g1"}, {Name: "b", Service: "web", Node: "workload/g2"}}, netservice.Placement{})
	if len(problems) != 0 {
		t.Fatal(problems)
	}
	f.routes.items = routes
	f.states[prW1] = "EXITED"
	f.join()
	f.pass()
	f.want("g1 down", prTwo)
}

// TestPortReadinessContainerBackend: the pool of a net_service whose connector
// names the container is the nodes that report it up. A node the container is
// newly declared on, or that just connected, is not sent to before it said that
// the container is there, and one that leaves is out after the usual hold.
func TestPortReadinessContainerBackend(t *testing.T) {
	f := newPRFixture(t)
	f.ctrs.items[0].Node = "workload/g1"
	services, conns := netservice.New(), connector.New()
	ctx := context.Background()
	if _, err := services.Apply(ctx, &pbaccess.ResourceNetServiceActionApplyArgsDTO{Name: "web", AclName: "edge", Ports: []string{"tcp:8081"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := conns.Apply(ctx, &pbaccess.ResourceConnectorActionApplyArgsDTO{Name: "web", Service: "web", Container: "web"}); err != nil {
		t.Fatal(err)
	}
	src := &netservice.RouteSource{Routes: l4route.New(), Services: services, Connectors: conns, Containers: f.ctrs, Nodes: f.ready.WorkloadNodes}
	f.ready.Follows = src.Follows
	update := func() { f.routes.items = src.Desired(); f.change() }
	pass := func() { f.pass(); update() }

	update()
	f.states[prW2] = ""
	f.join()
	update()
	f.want("nothing answered yet (startup hold)")
	pass()
	f.want("on g1", prOne)

	f.ctrs.items[0].Node = "workload/*"
	update()
	f.want("declared on g2, which has not answered", prOne)
	pass()
	f.want("g2 has not created it", prOne)
	f.states[prW2] = "RUNNING"
	pass()
	f.want("g2 settling", prOne)
	f.now = f.now.Add(portReadinessSettle)
	pass()
	f.want("g2 up", prOne, prBoth)

	delete(f.cache, prW2)
	f.left2()
	pass()
	f.want("g2 away, held", prOne, prBoth)
	f.now = f.now.Add(memberHold)
	pass()
	f.want("g2 gone", prOne, prBoth, prOne)

	f.ctrs.items = nil
	pass()
	f.want("container deleted", prOne, prBoth, prOne, []string{})
}

// TestPortReadinessNamedNodeDoesNotWait: of two nodes that have not reported their
// containers, the one a connector names is sent to beside a pool that is up, the one
// that is a member only through the container waits.
func TestPortReadinessNamedNodeDoesNotWait(t *testing.T) {
	f := newPRFixture(t)
	services, conns := netservice.New(), connector.New()
	ctx := context.Background()
	if _, err := services.Apply(ctx, &pbaccess.ResourceNetServiceActionApplyArgsDTO{Name: "web", AclName: "edge", Ports: []string{"tcp:8081"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := conns.Apply(ctx, &pbaccess.ResourceConnectorActionApplyArgsDTO{Name: "web", Service: "web", Container: "web"}); err != nil {
		t.Fatal(err)
	}
	src := &netservice.RouteSource{Routes: l4route.New(), Services: services, Connectors: conns, Containers: f.ctrs, Nodes: f.ready.WorkloadNodes}
	f.ready.Follows = src.Follows
	f.errs[prW2] = errors.New("busy")
	f.join()
	f.pass()
	g2 := netip.MustParseAddr("198.51.100.2")
	if s, _ := f.ready.PortState(g2, "tcp", 8081); s != l4route.PortUnreported {
		t.Errorf("through the container only: %v, want PortUnreported", s)
	}
	for _, node := range []string{"workload/g2", "net/g2"} {
		if _, err := conns.Apply(ctx, &pbaccess.ResourceConnectorActionApplyArgsDTO{Name: "g2", Service: "web", Node: node}); err != nil {
			t.Fatal(err)
		}
		if s, _ := f.ready.PortState(g2, "tcp", 8081); s != l4route.PortUnknown {
			t.Errorf("named as %s: %v, want PortUnknown", node, s)
		}
	}
}

// TestPortReadinessNetAgentAway: a node named by its net agent, which is not
// connected, is in the pool through its container; with both agents there it is one
// member. Neither is reported, nor holds the first push.
func TestPortReadinessNetAgentAway(t *testing.T) {
	f := newPRFixture(t, "net/g1", "workload/g1", "workload/g2")
	const n1 = "g1.net.dp.system.kscale.local"
	f.join()
	f.pass()
	f.want("net agent away", prBoth)
	tg, err := l4route.Resolve(f.routes.items[0], f.b, f.cache, f.ready)
	if err != nil || len(tg.Members) != 2 || len(tg.Unresolved) != 0 {
		t.Errorf("net agent away: %+v, %v", tg, err)
	}
	f.cache[n1] = l4Batch(1)
	f.b.Add("net", l4Peer(t, n1))
	tg, err = l4route.Resolve(f.routes.items[0], f.b, f.cache, f.ready)
	if err != nil || len(tg.Members) != 2 || len(tg.Unresolved) != 0 {
		t.Errorf("both agents: %+v, %v", tg, err)
	}
	f.want("both agents", prBoth)
}

// run starts Run in a synctest bubble (its clock is the fixture's) and returns
// its cancel.
func (f *prFixture) run() context.CancelFunc {
	f.ready.now = time.Now
	ctx, cancel := context.WithCancel(context.Background())
	f.t.Cleanup(cancel)
	f.ready.Run(ctx, f.routes)
	return cancel
}

// wantAsked waits until the loop is idle and checks how often g1 and g2 were asked.
func (f *prFixture) wantAsked(what string, g1, g2 int) {
	f.t.Helper()
	synctest.Wait()
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.asked[prW1] != g1 || f.asked[prW2] != g2 {
		f.t.Fatalf("%s: asked g1 %d, g2 %d times, want %d, %d", what, f.asked[prW1], f.asked[prW2], g1, g2)
	}
}

// TestPortReadinessRunTick: Run asks every portReadinessTick until its context
// ends, and what it hears reaches the l4_route loop.
func TestPortReadinessRunTick(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newPRFixture(t, "workload/g1", "workload/g2")
		f.join()
		cancel := f.run()
		time.Sleep(portReadinessTick - time.Millisecond)
		f.wantAsked("before the first tick", 0, 0)
		time.Sleep(time.Millisecond)
		f.wantAsked("first tick", 1, 1)
		f.want("first tick", prBoth)
		f.mu.Lock()
		f.states[prW2] = "EXITED"
		f.mu.Unlock()
		time.Sleep(portReadinessTick)
		f.wantAsked("second tick", 2, 2)
		f.want("second tick", prBoth, prOne)
		cancel()
		time.Sleep(10 * portReadinessTick)
		f.wantAsked("after the end", 2, 2)
	})
}

// TestPortReadinessRunWake: a change of the routes or the containers, and a
// workload node's connect, are asked about at once; another node's connect is not.
func TestPortReadinessRunWake(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newPRFixture(t, "workload/g1", "workload/g2")
		f.join()
		f.run()
		f.wantAsked("nothing happened", 0, 0)
		f.routes.onChange()
		f.wantAsked("route change", 1, 1)
		for _, fn := range f.ctrs.onChange {
			fn()
		}
		f.wantAsked("container change", 2, 2)
		f.b.Add("workload", l4Peer(t, "g3.workload.dp.system.kscale.local"))
		f.wantAsked("workload node connected", 3, 3)
		f.b.Add("net", l4Peer(t, "g3.net.dp.system.kscale.local"))
		f.wantAsked("net agent connected", 3, 3)
	})
}

// TestPortReadinessRunHang: a node that does not answer is not asked again while
// the question is open, does not hold up the others, and is given up on after
// portReadinessRPCTimeout.
func TestPortReadinessRunHang(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newPRFixture(t, "workload/g1", "workload/g2")
		f.hang[prW2] = true
		f.join()
		f.run()
		f.routes.onChange()
		f.wantAsked("t=0", 1, 1)
		time.Sleep(portReadinessTick) // t=3 s
		f.wantAsked("a tick while g2 is asked", 2, 1)
		time.Sleep(time.Second) // t=4 s
		f.routes.onChange()
		f.wantAsked("a wake while g2 is asked", 3, 1)
		time.Sleep(portReadinessRPCTimeout - portReadinessTick - time.Second) // t=5 s
		f.wantAsked("g2 given up", 3, 1)
		f.mu.Lock()
		if !reflect.DeepEqual(f.gaveUp, []time.Duration{portReadinessRPCTimeout}) {
			t.Errorf("gave up after %v", f.gaveUp)
		}
		f.hang[prW2] = false
		f.mu.Unlock()
		time.Sleep(2*portReadinessTick - portReadinessRPCTimeout) // t=6 s
		f.wantAsked("the next tick", 4, 2)
		f.want("g2 answered", prBoth)
	})
}

// left2 disconnects g2's workload agent and waits until the broker has dropped it,
// however long a busy machine takes for that (the test's own timeout is the limit).
func (f *prFixture) left2() {
	gone := make(chan struct{})
	once := sync.OnceFunc(func() { close(gone) })
	f.b.OnDisconnect(func(_ string, p *peer.Peer) {
		if p.CommonName() == prW2 {
			once()
		}
	})
	f.leave2()
	<-gone
}

// gone2 disconnects g2's workload agent as the control plane sees it: out of the
// broker, its stats dropped.
func (f *prFixture) gone2() {
	f.t.Helper()
	f.left2()
	delete(f.cache, prW2)
}

func (f *prFixture) back2() {
	c := &l4Conn{done: make(chan struct{})}
	f.leave2 = sync.OnceFunc(func() { close(c.done) })
	f.t.Cleanup(f.leave2)
	f.cache[prW2] = l4Batch(2)
	f.b.Add("workload", peer.NewPeer(l4Client{c}, access.NewContextCollector().CollectUser(access.NewUserContext(access.NewRootAuthority(prW2), nil))))
}

// TestMemberFlap: a member whose agent is away for less than memberHold stays in
// the pool; one away for longer is left out, and is back only after it has
// resolved for memberSettle, counted anew when it goes away in between.
func TestMemberFlap(t *testing.T) {
	f := newPRFixture(t, "workload/g1", "workload/g2")
	f.join()
	f.pass()
	f.want("both", prBoth)

	f.gone2()
	f.change()
	f.now = f.now.Add(memberHold - time.Second)
	f.change()
	f.want("g2 away for a moment", prBoth)
	tg, err := l4route.Resolve(f.routes.items[0], f.b, f.cache, f.ready)
	if notes := strings.Join(tg.NotReadyNotes("web"), "\n"); err != nil || len(tg.Unresolved) != 0 || !strings.Contains(notes, "web: node unresolved, sent to for a moment more: workload/g2: no connected node") {
		t.Fatalf("target = %+v, %v; notes:\n%s", tg, err, notes)
	}
	f.back2()
	f.want("g2 reconnected in time", prBoth)

	f.gone2()
	f.change()
	f.now = f.now.Add(memberHold)
	f.change()
	f.want("g2 away for long", prBoth, prOne)

	f.back2()
	f.now = f.now.Add(memberSettle - time.Second)
	f.change()
	f.want("g2 back, not settled", prBoth, prOne)
	f.gone2()
	f.change()
	f.want("g2 away again while settling", prBoth, prOne)
	f.back2()
	f.now = f.now.Add(memberSettle - time.Second)
	f.change()
	f.want("g2 settles anew", prBoth, prOne)
	f.now = f.now.Add(time.Second)
	f.change()
	f.want("g2 settled", prBoth, prOne, prBoth)
}

// TestMemberFlapContainerDown: a member that is held is still judged by its
// container, and one that settles joins at once when no other member is ready.
func TestMemberFlapContainerDown(t *testing.T) {
	f := newPRFixture(t, "workload/g1", "workload/g2")
	f.join()
	f.states[prW2] = "EXITED"
	f.pass()
	f.gone2()
	f.change()
	f.want("g2 down, then away", prOne)

	f.now = f.now.Add(memberHold)
	f.change()
	f.states[prW2] = "RUNNING"
	f.back2()
	f.pass()
	f.states[prW1] = "EXITED"
	f.pass()
	f.want("g1 exits while g2 settles", prOne, prTwo)
}

// TestMemberFlapAlone: the only node of a route joins at once when it is back, and
// a short absence right after does not take the route away.
func TestMemberFlapAlone(t *testing.T) {
	f := newPRFixture(t, "workload/g2")
	f.join()
	f.pass()
	f.want("g2", prTwo)
	f.gone2()
	f.change()
	f.now = f.now.Add(memberHold)
	f.change()
	f.want("g2 gone", prTwo, []string{})
	f.back2()
	f.want("g2 back", prTwo, []string{}, prTwo)
	f.gone2()
	f.change()
	f.want("g2 away for a moment", prTwo, []string{}, prTwo)
}

// TestMemberFlapAgentIsTheService: a popcache node is left out as soon as its
// agent is gone, since the agent is what serves.
func TestMemberFlapAgentIsTheService(t *testing.T) {
	f := newPRFixture(t, "workload/g1", "popcache/p1")
	const p1 = "p1.popcache.dp.system.kscale.local"
	f.join()
	f.cache[p1] = l4Batch(3)
	f.b.Add("popcache", l4Peer(t, p1))
	f.pass()
	both := []string{"198.51.100.1", "198.51.100.3"}
	f.want("both", both)
	delete(f.cache, p1)
	f.change()
	f.want("p1 gone", both, prOne)
	f.cache[p1] = l4Batch(3)
	f.change()
	f.want("p1 back, not settled", both, prOne)
	f.now = f.now.Add(memberSettle)
	f.change()
	f.want("p1 settled", both, prOne, both)
	f.routes.items = nil
	f.change()
	if len(f.ready.members) != 0 {
		t.Errorf("members no route names are remembered: %v", f.ready.members)
	}
}
