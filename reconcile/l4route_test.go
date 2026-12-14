package reconcile

import (
	"context"
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"github.com/on-keyday/kscale/access"
	"github.com/on-keyday/kscale/dpbroker"
	"github.com/on-keyday/kscale/peer"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	pbstat "github.com/on-keyday/kscale/protobuf/proto/stat"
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
	routes := l4routeRequest(pool, b, cache, &unresolved)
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
	full := fingerprint(&pb.DataplaneServiceSetPortRoutesRequest{Routes: routes})

	delete(cache, "g2.net.dp.system.kscale.local") // g2 stops reporting an address
	unresolved = nil
	routes = l4routeRequest(pool, b, cache, &unresolved)
	if len(routes) != 2 || routes[0].Dest.IpAddr != "198.51.100.1" || routes[1].Dest.IpAddr != "198.51.100.3" {
		t.Fatalf("routes without g2 = %v", routes)
	}
	if fingerprint(&pb.DataplaneServiceSetPortRoutesRequest{Routes: routes}) == full {
		t.Fatal("the fingerprint did not change when a member left")
	}

	unresolved = nil
	if routes := l4routeRequest(&pbaccess.ResourceL4RouteActionGetResponseDTO{Name: "down", Port: "udp:9443", Nodes: []string{"net/g9"}}, b, cache, &unresolved); len(routes) != 0 {
		t.Fatalf("a route with no node resolving pushed %v", routes)
	}
	if len(unresolved) != 1 || !strings.Contains(unresolved[0], "down (udp:9443): net/g9") {
		t.Fatalf("unresolved = %q", unresolved)
	}
	unresolved = nil
	if routes := l4routeRequest(&pbaccess.ResourceL4RouteActionGetResponseDTO{Name: "bad", Port: "tcp", Node: "net/g1"}, b, cache, &unresolved); len(routes) != 0 || len(unresolved) != 1 {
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
			for _, r := range l4routeRequest(it, b, cache, &unresolved) {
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
