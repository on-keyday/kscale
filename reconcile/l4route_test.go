package reconcile

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/on-keyday/kscale/access"
	"github.com/on-keyday/kscale/dpbroker"
	"github.com/on-keyday/kscale/peer"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	pbstat "github.com/on-keyday/kscale/protobuf/proto/stat"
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
