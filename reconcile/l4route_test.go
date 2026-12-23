package reconcile

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/on-keyday/kscale/access"
	"github.com/on-keyday/kscale/dpbroker"
	"github.com/on-keyday/kscale/peer"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	pbstat "github.com/on-keyday/kscale/protobuf/proto/stat"
	wkt "github.com/on-keyday/kscale/protobuf/wkt"
	"github.com/on-keyday/kscale/rpc"
	framewire "github.com/on-keyday/kscale/rpc/wire"
	"github.com/on-keyday/kscale/service/connector"
	"github.com/on-keyday/kscale/service/l4route"
	"github.com/on-keyday/kscale/service/netservice"
	"github.com/on-keyday/objtrsf/objproto"
	"github.com/on-keyday/objtrsf/trsf"
)

type l4Conn struct {
	objproto.Connection
	done chan struct{}
}

func (c *l4Conn) ConnectionID() objproto.ConnectionID {
	return objproto.NewConnectionID("test", netip.AddrPort{}, 0)
}
func (c *l4Conn) Done() <-chan struct{} { return c.done }

// Close is what the broker calls on the connection a reconnected node replaced.
func (c *l4Conn) Close() error { return nil }

type l4Client struct{ conn *l4Conn }

func (c l4Client) Connection() objproto.Connection { return c.conn }
func (c l4Client) Streams() trsf.Multiplexer       { return nil }

type l4Stats map[string]*pbstat.StatBatch

func (m l4Stats) Get(cn string) *pbstat.StatBatch { return m[cn] }

// TestL4RouteRequestPool: a route with several nodes becomes one PortRoute per
// node that resolves, all with the route's (proto, port) — the pool the l4lb
// spreads per flow; a node that does not resolve is left out and reported, and
// a route with no node left contributes nothing (its port falls back to the
// consistent hash). The fingerprint changes when a member leaves, so the
// smaller set is pushed.
func TestL4RouteRequestPool(t *testing.T) {
	b := dpbroker.New()
	cache := l4Stats{}
	for i := 1; i <= 3; i++ {
		cn := fmt.Sprintf("g%d.net.dp.system.kscale.local", i)
		fc := &l4Conn{done: make(chan struct{})}
		t.Cleanup(func() { close(fc.done) })
		b.Add("net", peer.NewPeer(l4Client{fc}, access.NewContextCollector().CollectUser(access.NewUserContext(access.NewRootAuthority(cn), nil))))
		cache[cn] = &pbstat.StatBatch{Stats: []*pbstat.Stats{
			{NetworkSpec: &pbstat.NetworkSpecStat{Interfaces: []*pbstat.InterfaceSpecStat{{Name: "eth0", Mac: fmt.Sprintf("02:00:00:00:00:0%d", i), Ips: []string{fmt.Sprintf("198.51.100.%d/24", i)}}}}},
			{CdnAppRealtime: &pbstat.CdnAppRealtimeStat{BoundIfaces: &pbstat.StringList{Items: []string{"eth0"}}}},
		}}
	}
	pool := &pbaccess.ResourceL4RouteActionGetResponseDTO{Name: "svc", Port: "tcp:8443", Node: "net/g1", Nodes: []string{"net/g2", "net/g3", "net/g9"}}
	var unresolved []string
	routes := l4routeRequest(pool, b, cache, nil, &unresolved, nil, nil, nil)
	if len(routes) != 3 {
		t.Fatalf("routes = %v", routes)
	}
	for i, r := range routes {
		if r.Proto != "tcp" || r.Port != 8443 || r.Dest.IpAddr != fmt.Sprintf("198.51.100.%d", i+1) || len(r.Dest.HardwareAddr) != 6 {
			t.Fatalf("route %d = %v", i, r)
		}
	}
	if len(unresolved) != 1 || !strings.Contains(unresolved[0], "net/g9") {
		t.Fatalf("unresolved = %q", unresolved)
	}
	full := fingerprint(&pb.DataplaneServiceSetFilteredPortRoutesRequest{Routes: routes})

	delete(cache, "g2.net.dp.system.kscale.local") // g2 stops reporting an address
	unresolved = nil
	routes = l4routeRequest(pool, b, cache, nil, &unresolved, nil, nil, nil)
	if len(routes) != 2 || routes[0].Dest.IpAddr != "198.51.100.1" || routes[1].Dest.IpAddr != "198.51.100.3" {
		t.Fatalf("routes without g2 = %v", routes)
	}
	if fingerprint(&pb.DataplaneServiceSetFilteredPortRoutesRequest{Routes: routes}) == full {
		t.Fatal("the fingerprint did not change when a member left")
	}

	unresolved = nil
	if routes := l4routeRequest(&pbaccess.ResourceL4RouteActionGetResponseDTO{Name: "down", Port: "udp:9443", Nodes: []string{"net/g9"}}, b, cache, nil, &unresolved, nil, nil, nil); len(routes) != 0 {
		t.Fatalf("a route with no node resolving pushed %v", routes)
	}
	if len(unresolved) != 1 || !strings.Contains(unresolved[0], "down (udp:9443): net/g9") {
		t.Fatalf("unresolved = %q", unresolved)
	}
	unresolved = nil
	if routes := l4routeRequest(&pbaccess.ResourceL4RouteActionGetResponseDTO{Name: "bad", Port: "tcp", Node: "net/g1"}, b, cache, nil, &unresolved, nil, nil, nil); len(routes) != 0 || len(unresolved) != 1 {
		t.Fatalf("bad port: routes %v, unresolved %q", routes, unresolved)
	}
}

// TestL4RouteFromNetService: a net_service with two connected connectors reaches
// the l4lb as one PortRoute per node for its port (a pool of two), through the
// route set the l4_route loop reads (netservice.RouteSource); cutting one leaves
// one, and the l4_route declared beside it is pushed as before.
func TestL4RouteFromNetService(t *testing.T) {
	b := dpbroker.New()
	cache := l4Stats{}
	for i := 1; i <= 2; i++ {
		cn := fmt.Sprintf("g%d.net.dp.system.kscale.local", i)
		fc := &l4Conn{done: make(chan struct{})}
		t.Cleanup(func() { close(fc.done) })
		b.Add("net", peer.NewPeer(l4Client{fc}, access.NewContextCollector().CollectUser(access.NewUserContext(access.NewRootAuthority(cn), nil))))
		cache[cn] = &pbstat.StatBatch{Stats: []*pbstat.Stats{
			{NetworkSpec: &pbstat.NetworkSpecStat{Interfaces: []*pbstat.InterfaceSpecStat{{Name: "eth0", Mac: fmt.Sprintf("02:00:00:00:00:0%d", i), Ips: []string{fmt.Sprintf("198.51.100.%d/24", i)}}}}},
			{CdnAppRealtime: &pbstat.CdnAppRealtimeStat{BoundIfaces: &pbstat.StringList{Items: []string{"eth0"}}}},
		}}
	}
	ctx := context.Background()
	routes, services, conns := l4route.New(), netservice.New(), connector.New()
	must := func(_ any, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(routes.Apply(ctx, &pbaccess.ResourceL4RouteActionApplyArgsDTO{Name: "gpu", Port: "udp:7443", Node: "net/g2"}))
	must(services.Apply(ctx, &pbaccess.ResourceNetServiceActionApplyArgsDTO{Name: "web", AclName: "edge", Ports: []string{"tcp:8443"}}))
	must(conns.Apply(ctx, &pbaccess.ResourceConnectorActionApplyArgsDTO{Name: "web-g1", Service: "web", Node: "net/g1", State: "connected"}))
	must(conns.Apply(ctx, &pbaccess.ResourceConnectorActionApplyArgsDTO{Name: "web-g2", Service: "web", Node: "net/g2", State: "connected"}))
	src := &netservice.RouteSource{Routes: routes, Services: services, Connectors: conns}

	push := func() map[string][]string {
		out := map[string][]string{}
		var unresolved []string
		for _, it := range src.Desired() {
			for _, r := range l4routeRequest(it, b, cache, nil, &unresolved, nil, nil, nil) {
				k := fmt.Sprintf("%s:%d", r.Proto, r.Port)
				out[k] = append(out[k], r.Dest.IpAddr)
			}
		}
		if len(unresolved) != 0 {
			t.Fatalf("unresolved = %q", unresolved)
		}
		return out
	}
	if got, want := push(), map[string][]string{"tcp:8443": {"198.51.100.1", "198.51.100.2"}, "udp:7443": {"198.51.100.2"}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("connected: pushed %v, want %v", got, want)
	}
	gen := src.Generation()
	must(conns.Apply(ctx, &pbaccess.ResourceConnectorActionApplyArgsDTO{Name: "web-g1", Service: "web", Node: "net/g1", State: "cut"}))
	if src.Generation() <= gen {
		t.Error("a connector change did not move the merged generation")
	}
	if got, want := push(), map[string][]string{"tcp:8443": {"198.51.100.2"}, "udp:7443": {"198.51.100.2"}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("one cut: pushed %v, want %v", got, want)
	}
}

type l4Store struct {
	items    []*pbaccess.ResourceL4RouteActionGetResponseDTO
	onChange func()
}

func (s *l4Store) Desired() []*pbaccess.ResourceL4RouteActionGetResponseDTO { return s.items }
func (s *l4Store) OnChange(f func()) {
	prev := s.onChange
	s.onChange = func() {
		if prev != nil {
			prev()
		}
		f()
	}
}
func (s *l4Store) Generation() uint64 { return 1 }

func l4Peer(t *testing.T, cn string) *peer.Peer {
	fc := &l4Conn{done: make(chan struct{})}
	t.Cleanup(func() { close(fc.done) })
	return peer.NewPeer(l4Client{fc}, access.NewContextCollector().CollectUser(access.NewUserContext(access.NewRootAuthority(cn), nil)))
}

func l4Batch(i int) *pbstat.StatBatch {
	return &pbstat.StatBatch{Stats: []*pbstat.Stats{
		{NetworkSpec: &pbstat.NetworkSpecStat{Interfaces: []*pbstat.InterfaceSpecStat{{Name: "eth0", Mac: fmt.Sprintf("02:00:00:00:00:0%d", i), Ips: []string{fmt.Sprintf("198.51.100.%d/24", i)}}}}},
		{CdnAppRealtime: &pbstat.CdnAppRealtimeStat{BoundIfaces: &pbstat.StringList{Items: []string{"eth0"}}}},
	}}
}

// l4Pushes runs the l4_route loop with its pushes recorded (l4lb CN -> the
// destinations of each push, in order). The tick is an hour, so the loop runs only
// on a connect or on change(), synchronously.
func l4Pushes(t *testing.T, grace time.Duration, now func() time.Time) (b *dpbroker.Broker, cache l4Stats, change func(), pushes map[string][][]string) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	b, cache, pushes = dpbroker.New(), l4Stats{}, map[string][][]string{}
	store := &l4Store{items: []*pbaccess.ResourceL4RouteActionGetResponseDTO{
		{Name: "web", Port: "tcp:8081", Nodes: []string{"net/g1", "net/g2"}},
	}}
	push := func(_ context.Context, p *peer.Peer, req *pb.DataplaneServiceSetFilteredPortRoutesRequest) error {
		var dests []string
		for _, r := range req.Routes {
			dests = append(dests, r.Dest.IpAddr)
		}
		pushes[p.CommonName()] = append(pushes[p.CommonName()], dests)
		return nil
	}
	start := now()
	l4routeLoop(ctx, store, cache, nil, b, NewStatus(), newStartupHold(start, grace, now), push, time.Hour, slog.New(slog.DiscardHandler))
	return b, cache, store.onChange, pushes
}

// TestL4RouteStartupHold: right after the control plane starts, an l4lb that
// connects before the route's members (or before their first stats) gets no push,
// so it keeps routing from its checkpoint; the first complete set is pushed and
// ends the hold, after which a member that goes away is left out at once, as
// before.
func TestL4RouteStartupHold(t *testing.T) {
	now := time.Unix(1000, 0)
	b, cache, change, pushes := l4Pushes(t, time.Minute, func() time.Time { return now })
	const lb = "lb1.l4lb.dp.system.kscale.local"
	g1, g2 := "g1.net.dp.system.kscale.local", "g2.net.dp.system.kscale.local"

	b.Add("l4lb", l4Peer(t, lb))
	b.Add("net", l4Peer(t, g1))
	cache[g1] = l4Batch(1)
	change()
	b.Add("net", l4Peer(t, g2)) // connected, no stats yet
	now = now.Add(30 * time.Second)
	change()
	if len(pushes[lb]) != 0 {
		t.Fatalf("pushed %v during the startup hold with a member unresolved", pushes[lb])
	}

	cache[g2] = l4Batch(2)
	change()
	if want := [][]string{{"198.51.100.1", "198.51.100.2"}}; !reflect.DeepEqual(pushes[lb], want) {
		t.Fatalf("pushes = %v, want %v", pushes[lb], want)
	}

	delete(cache, g2) // after the hold: a member that stops resolving is left out
	change()
	if want := [][]string{{"198.51.100.1", "198.51.100.2"}, {"198.51.100.1"}}; !reflect.DeepEqual(pushes[lb], want) {
		t.Fatalf("pushes = %v, want %v", pushes[lb], want)
	}
}

// TestL4RouteStartupHoldEnds: a member still missing when the grace period ends is
// taken as down and the rest is pushed; with no grace the partial set goes out at
// once (the behaviour before the hold).
func TestL4RouteStartupHoldEnds(t *testing.T) {
	const lb = "lb1.l4lb.dp.system.kscale.local"
	g1 := "g1.net.dp.system.kscale.local"

	now := time.Unix(1000, 0)
	b, cache, change, pushes := l4Pushes(t, time.Minute, func() time.Time { return now })
	b.Add("l4lb", l4Peer(t, lb))
	b.Add("net", l4Peer(t, g1))
	cache[g1] = l4Batch(1)
	change()
	if len(pushes[lb]) != 0 {
		t.Fatalf("pushed %v during the startup hold", pushes[lb])
	}
	now = now.Add(time.Minute)
	change()
	if want := [][]string{{"198.51.100.1"}}; !reflect.DeepEqual(pushes[lb], want) {
		t.Fatalf("after the grace period: pushes = %v, want %v", pushes[lb], want)
	}

	b, cache, change, pushes = l4Pushes(t, 0, time.Now)
	b.Add("l4lb", l4Peer(t, lb))
	b.Add("net", l4Peer(t, g1))
	cache[g1] = l4Batch(1)
	change()
	if want := [][]string{nil, {"198.51.100.1"}}; !reflect.DeepEqual(pushes[lb], want) {
		t.Fatalf("no grace: pushes = %v, want %v", pushes[lb], want)
	}
}

// An l4lb agent that predates SetPortRoutes routes nothing by port: right while there is
// no route to send, an error once there is one.
func TestL4RouteOldAgent(t *testing.T) {
	const lb = "old.l4lb.dp.system.kscale.local"
	b, cache, status := dpbroker.New(), l4Stats{}, NewStatus()
	store := &l4Store{}
	push := func(context.Context, *peer.Peer, *pb.DataplaneServiceSetFilteredPortRoutesRequest) error {
		return &rpc.RPCError{Status: framewire.RPCStatus_Unimplemented}
	}
	l4routeLoop(t.Context(), store, cache, nil, b, status, newStartupHold(time.Now(), 0, time.Now), push, time.Hour, slog.New(slog.DiscardHandler))
	b.Add("l4lb", l4Peer(t, lb))
	if e, ok := status.m[statusKey{"l4_route", lb}]; !ok || !e.OK {
		t.Fatalf("no route, old agent: status %+v (recorded %v)", e, ok)
	}
	const g1 = "g1.net.dp.system.kscale.local"
	b.Add("net", l4Peer(t, g1))
	cache[g1] = l4Batch(1)
	store.items = []*pbaccess.ResourceL4RouteActionGetResponseDTO{{Name: "web", Port: "tcp:8081", Nodes: []string{"net/g1"}}}
	store.onChange()
	if err := status.ResourceError("l4_route"); err == nil {
		t.Fatal("a route the old agent cannot apply was recorded as applied")
	}
}

// routesClient answers as an l4lb agent does, with or without source policies.
type routesClient struct {
	old       bool
	oldObject bool // the agent has source policies, its lb.o does not
	pushes    int
	got       []*pb.PortRoute        // by SetPortRoutes
	full      []*pb.PortSourcePolicy // by SetFilteredPortRoutes
}

func (c *routesClient) SetPortRoutes(_ context.Context, req *pb.DataplaneServiceSetPortRoutesRequest) (*wkt.Empty, error) {
	c.got = append([]*pb.PortRoute{}, req.Routes...)
	return &wkt.Empty{}, nil
}

func (c *routesClient) SetFilteredPortRoutes(_ context.Context, req *pb.DataplaneServiceSetFilteredPortRoutesRequest) (*pb.DataplaneServiceSetFilteredPortRoutesResponse, error) {
	c.pushes++
	if c.old {
		return nil, &rpc.RPCError{Status: framewire.RPCStatus_Unimplemented}
	}
	c.full = req.Policies
	resp := &pb.DataplaneServiceSetFilteredPortRoutesResponse{}
	if c.oldObject {
		resp.Withheld = "old lb.o"
	}
	return resp, nil
}

// TestPushPortRoutesSourcePolicy: an agent that does not know source policies is never
// sent a route that has one, and the result names it; without a policy the set goes by the
// RPC every agent has.
func TestPushPortRoutesSourcePolicy(t *testing.T) {
	route := func(port uint32) *pb.PortRoute {
		return &pb.PortRoute{Proto: "tcp", Port: port, Dest: &pb.Destination{IpAddr: "198.51.100.1"}}
	}
	req := &pb.DataplaneServiceSetFilteredPortRoutesRequest{
		Routes:   []*pb.PortRoute{route(22), route(8443), route(8443)},
		Policies: []*pb.PortSourcePolicy{{Proto: "tcp", Port: 8443, Allow: []string{"203.0.113.0/24"}}},
	}
	c := &routesClient{}
	if err := pushPortRoutes(t.Context(), c, req); err != nil || len(c.full) != 1 || c.got != nil {
		t.Fatalf("new agent: %v, policies %v, SetPortRoutes %v", err, c.full, c.got)
	}
	c = &routesClient{old: true}
	err := pushPortRoutes(t.Context(), c, req)
	if w, ok := err.(*withheldRoutes); !ok || len(w.ports) != 1 || w.ports["tcp:8443"] == "" {
		t.Fatalf("old agent: %v", err)
	}
	if len(c.got) != 1 || c.got[0].Port != 22 {
		t.Fatalf("old agent was sent %v, want only the route without a policy", c.got)
	}
	c = &routesClient{old: true}
	if err := pushPortRoutes(t.Context(), c, &pb.DataplaneServiceSetFilteredPortRoutesRequest{Routes: req.Routes}); err != nil || len(c.got) != 3 {
		t.Fatalf("no policy, old agent: %v, sent %v", err, c.got)
	}
}

// TestL4RouteSourcePolicyPushed: a policy is pushed with its route, also when no node of
// the route resolves; changing only the policy pushes again; a policy that does not parse
// takes its route out of the set instead of opening it.
func TestL4RouteSourcePolicyPushed(t *testing.T) {
	const lb, g1 = "lb1.l4lb.dp.system.kscale.local", "g1.net.dp.system.kscale.local"
	b, cache := dpbroker.New(), l4Stats{g1: l4Batch(1)}
	web := &pbaccess.ResourceL4RouteActionGetResponseDTO{Name: "web", Port: "tcp:8081", Node: "net/g1", AllowSources: []string{"203.0.113.0/24"}}
	store := &l4Store{items: []*pbaccess.ResourceL4RouteActionGetResponseDTO{web}}
	var last *pb.DataplaneServiceSetFilteredPortRoutesRequest
	pushes, withhold, status := 0, false, NewStatus()
	push := func(_ context.Context, _ *peer.Peer, req *pb.DataplaneServiceSetFilteredPortRoutesRequest) error {
		last, pushes = req, pushes+1
		if withhold {
			return &withheldRoutes{ports: map[string]string{"tcp:8081": "old"}}
		}
		return nil
	}
	l4routeLoop(t.Context(), store, cache, nil, b, status, newStartupHold(time.Now(), 0, time.Now), push, time.Hour, slog.New(slog.DiscardHandler))
	b.Add("l4lb", l4Peer(t, lb))
	if pushes != 1 || len(last.Routes) != 0 || len(last.Policies) != 1 || last.Policies[0].Port != 8081 {
		t.Fatalf("no node: %d pushes, last %v", pushes, last)
	}
	b.Add("net", l4Peer(t, g1))
	if pushes != 2 || len(last.Routes) != 1 || len(last.Policies) != 1 {
		t.Fatalf("node joined: %d pushes, last %v", pushes, last)
	}
	store.onChange()
	if pushes != 2 {
		t.Fatal("an unchanged set was pushed again")
	}
	web.DenySources = []string{"203.0.113.9/32"}
	store.onChange()
	if pushes != 3 || len(last.Policies[0].Deny) != 1 {
		t.Fatalf("policy changed: %d pushes, last %v", pushes, last)
	}
	// Withheld by an older agent: not an error of the node, and not pushed over and over.
	withhold = true
	web.DenySources = nil
	store.onChange()
	store.onChange()
	if w := status.Withheld("l4_route", "tcp:8081"); pushes != 4 || len(w) != 1 || !strings.HasPrefix(w[0], lb) || status.ResourceError("l4_route") != nil {
		t.Fatalf("withheld: %d pushes, %q, error %v", pushes, w, status.ResourceError("l4_route"))
	}
	withhold = false
	web.DenySources = []string{"nonsense"}
	store.onChange()
	if pushes != 5 || len(last.Routes)+len(last.Policies) != 0 || len(status.Withheld("l4_route", "tcp:8081")) != 0 {
		t.Fatalf("bad policy: %d pushes, last %v", pushes, last)
	}
}

// TestL4RouteBalancerObjectWithoutPolicies: an l4lb whose agent has source policies and
// whose balancer object does not is treated as an older agent is: the routes with a
// policy are reported as withheld, the push is no error, and it is not repeated until
// the l4lb reports another object.
func TestL4RouteBalancerObjectWithoutPolicies(t *testing.T) {
	const lb, g1 = "lb1.l4lb.dp.system.kscale.local", "g1.net.dp.system.kscale.local"
	objects := func(sum string) *pbstat.StatBatch {
		return &pbstat.StatBatch{Stats: []*pbstat.Stats{{DpObject: &pbstat.DpObjectStat{LoadedObjects: &pbstat.StringList{Items: []string{"balancer/lb=lb.o@sha256:" + sum}}}}}}
	}
	b, cache, status := dpbroker.New(), l4Stats{g1: l4Batch(1), lb: objects("old")}, NewStatus()
	store := &l4Store{items: []*pbaccess.ResourceL4RouteActionGetResponseDTO{
		{Name: "web", Port: "tcp:8081", Node: "net/g1", AllowSources: []string{"203.0.113.0/24"}},
	}}
	c := &routesClient{oldObject: true}
	push := func(ctx context.Context, _ *peer.Peer, req *pb.DataplaneServiceSetFilteredPortRoutesRequest) error {
		return pushPortRoutes(ctx, c, req)
	}
	b.Add("net", l4Peer(t, g1))
	l4routeLoop(t.Context(), store, cache, nil, b, status, newStartupHold(time.Now(), 0, time.Now), push, time.Hour, slog.New(slog.DiscardHandler))
	b.Add("l4lb", l4Peer(t, lb))
	store.onChange()
	store.onChange()
	if c.pushes != 1 {
		t.Fatalf("the unchanged set was pushed %d times", c.pushes)
	}
	if err := status.ResourceError("l4_route"); err != nil {
		t.Fatalf("recorded as an error: %v", err)
	}
	if w := status.Withheld("l4_route", "tcp:8081"); len(w) != 1 || w[0] != lb+": old lb.o" {
		t.Fatalf("withheld = %q", w)
	}
	// An object with source policies is loaded, without a reconnect: the agent programs
	// the set by itself, and the push only learns that nothing is withheld any more.
	c.oldObject = false
	cache[lb] = objects("new")
	store.onChange()
	store.onChange()
	if w := status.Withheld("l4_route", "tcp:8081"); c.pushes != 2 || len(w) != 0 {
		t.Fatalf("after the object changed: %d pushes, withheld %q", c.pushes, w)
	}
}
