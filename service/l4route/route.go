// Package l4route is the l4_route resource: a VIP (proto, port) sent to one node,
// or spread per flow over a pool of nodes (B6). The generated store holds the
// declarations; this file resolves a declaration to the destinations the l4lb
// encapsulates to, shared by the reconcile loop (reconcile/l4route.go) and the
// Diff action.
package l4route

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"github.com/on-keyday/kscale/dpbroker"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	pbstat "github.com/on-keyday/kscale/protobuf/proto/stat"
	"github.com/on-keyday/kscale/stat"
)

// ParsePort parses "tcp:8443" / "udp:9443" (the open_port syntax, tcp/udp only).
func ParsePort(s string) (proto string, port uint16, err error) {
	proto, num, ok := strings.Cut(s, ":")
	if !ok {
		return "", 0, fmt.Errorf("port %q: want proto:port (e.g. tcp:8443)", s)
	}
	if proto != "tcp" && proto != "udp" {
		return "", 0, fmt.Errorf("port %q: protocol must be tcp or udp", s)
	}
	n, err := strconv.ParseUint(num, 10, 16)
	if err != nil || n == 0 {
		return "", 0, fmt.Errorf("port %q: bad port number", s)
	}
	return proto, uint16(n), nil
}

// MaxNodes is the most members one route can have: the l4lb's
// PORT_ROUTE_POOL_MAX (l4lb/c/lb.c), which bounds the XDP program's per-packet
// work (route_test.go checks the two agree).
const MaxNodes = 16

// Members is a declaration's node selectors: node, then nodes, empty ones
// skipped.
func Members(node string, nodes []string) []string {
	var out []string
	if node != "" {
		out = append(out, node)
	}
	for _, n := range nodes {
		if n != "" {
			out = append(out, n)
		}
	}
	return out
}

// Validate checks one declaration on its own (the CP refuses a bad one at apply):
// at least one and at most MaxNodes node selectors, none a wildcard, none twice.
func Validate(name, port, node string, nodes []string) error {
	if name == "" {
		return fmt.Errorf("name is required")
	}
	if _, _, err := ParsePort(port); err != nil {
		return err
	}
	members := Members(node, nodes)
	if len(members) == 0 {
		return fmt.Errorf("node or nodes is required")
	}
	if len(members) > MaxNodes {
		return fmt.Errorf("%d nodes: a route spreads over at most %d", len(members), MaxNodes)
	}
	seen := map[string]bool{}
	for _, n := range members {
		if n == "*" || strings.HasSuffix(n, "/*") {
			return fmt.Errorf("node %q: each node selector names exactly one node (no wildcards)", n)
		}
		if seen[n] {
			return fmt.Errorf("node %q listed twice", n)
		}
		seen[n] = true
	}
	return nil
}

// MaxRoutes is the most routes (proto:ports) the l4lb takes: its port table
// (PORT_ROUTE_MAP_SIZE, l4lb/c/lb.c) holds one entry per route and VIP, for an
// IPv4 and an IPv6 VIP. Past it every l4lb refuses the whole set.
const MaxRoutes = 128

// ValidateSet rejects two declarations claiming the same proto:port — the XDP
// table has one entry (one pool) per (VIP, proto, port), so a pool is declared
// in one route, not assembled from several — and more than MaxRoutes routes.
func ValidateSet(items []*pbaccess.ResourceL4RouteActionGetResponseDTO) error {
	if len(items) > MaxRoutes {
		return fmt.Errorf("%d l4_routes: the l4lb takes at most %d", len(items), MaxRoutes)
	}
	owner := map[string]string{}
	for _, it := range items {
		proto, port, err := ParsePort(it.Port)
		if err != nil {
			return fmt.Errorf("l4_route %q: %w", it.Name, err)
		}
		k := fmt.Sprintf("%s:%d", proto, port)
		if other, dup := owner[k]; dup {
			return fmt.Errorf("l4_route %q: %s is already routed by %q", it.Name, k, other)
		}
		owner[k] = it.Name
	}
	return nil
}

// StatSource is the CP's per-node stat cache (stats.Cache).
type StatSource interface {
	Get(commonName string) *pbstat.StatBatch
}

// Member is one node of a route, resolved to the address the l4lb sends to.
type Member struct {
	Node string // the resolved node's CommonName
	Dest stat.DestEntry
}

// Target is a declaration resolved to the nodes and addresses the l4lb sends to.
type Target struct {
	Name    string
	Proto   string
	Port    uint16
	Members []Member // the members that resolved, in declaration order (empty only when Resolve fails)
	// Unresolved says, per member left out, why ("<selector>: <reason>").
	Unresolved []string
}

// Resolve resolves one declaration: each node selector must name exactly one
// connected node, and that node must report a bound interface with an address
// (the interface resource; for host processes, name the node's net agent, e.g.
// "net/<node>", which owns the decap). Unlike an l4lb backend a member needs no
// ServerID: the route bypasses the consistent hash. A member that does not
// resolve, or whose node reports the address of an earlier member, is left out
// (listed in Unresolved) and the rest carry the port; a second selector for a
// node already a member adds nothing (and is not listed). Resolve fails only
// when no member resolves.
func Resolve(it *pbaccess.ResourceL4RouteActionGetResponseDTO, broker *dpbroker.Broker, cache StatSource) (Target, error) {
	proto, port, err := ParsePort(it.Port)
	if err != nil {
		return Target{}, err
	}
	t := Target{Name: it.Name, Proto: proto, Port: port}
	nodes := map[string]bool{}
	addrs := map[netip.Addr]string{}
	for _, sel := range Members(it.Node, it.Nodes) {
		p, err := broker.Resolve(sel)
		if err != nil {
			t.Unresolved = append(t.Unresolved, fmt.Sprintf("%s: %v", sel, err))
			continue
		}
		cn := p.CommonName()
		dest, err := NodeAddr(cache.Get(cn))
		if err != nil {
			t.Unresolved = append(t.Unresolved, fmt.Sprintf("%s: node %s: %v", sel, cn, err))
			continue
		}
		if nodes[cn] {
			continue // two selectors for one node: one member
		}
		if other, dup := addrs[dest.IPAddr]; dup {
			t.Unresolved = append(t.Unresolved, fmt.Sprintf("%s: node %s has the address %v of %s", sel, cn, dest.IPAddr, other))
			continue
		}
		nodes[cn] = true
		addrs[dest.IPAddr] = cn
		t.Members = append(t.Members, Member{Node: cn, Dest: dest})
	}
	if len(t.Members) == 0 {
		return t, fmt.Errorf("no node resolves: %s", strings.Join(t.Unresolved, "; "))
	}
	return t, nil
}

// NodeAddr reads a node's bound interface MAC/IP out of its reported stats: the
// NetworkSpec (base entry) and the first bound interface any entry reports.
func NodeAddr(batch *pbstat.StatBatch) (stat.DestEntry, error) {
	if batch == nil {
		return stat.DestEntry{}, fmt.Errorf("no stats reported yet")
	}
	var spec *pbstat.NetworkSpecStat
	iface := ""
	for _, s := range batch.Stats {
		if s.NetworkSpec != nil {
			spec = s.NetworkSpec
		}
		if iface == "" && s.CdnAppRealtime != nil && s.CdnAppRealtime.BoundIfaces != nil && len(s.CdnAppRealtime.BoundIfaces.Items) > 0 {
			iface = s.CdnAppRealtime.BoundIfaces.Items[0]
		}
	}
	if iface == "" {
		return stat.DestEntry{}, fmt.Errorf("no bound interface (apply the interface resource; to reach host processes, route to the node's net agent: net/<node>)")
	}
	if spec == nil {
		return stat.DestEntry{}, fmt.Errorf("no network spec reported yet")
	}
	var ns stat.NetworkSpecStat
	ns.FromProto(spec)
	d, err := stat.GetDestEntry(0, iface, &ns)
	if err != nil {
		return stat.DestEntry{}, err
	}
	if !d.IPAddr.Is4() || len(d.HardwareAddr) != 6 {
		return stat.DestEntry{}, fmt.Errorf("interface %s: need an IPv4 address and a 6-byte MAC (got %v / %v)", iface, d.IPAddr, d.HardwareAddr)
	}
	return d, nil
}
