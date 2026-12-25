// Package l4route is the l4_route resource: a VIP (proto, port) sent to one node,
// or spread per flow over a pool of nodes (B6). The generated store holds the
// declarations; this file resolves a declaration to the destinations the l4lb
// encapsulates to, shared by the reconcile loop (reconcile/l4route.go) and the
// Diff action.
package l4route

import (
	"fmt"
	"net/netip"
	"slices"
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
// in one route, not assembled from several — and more than MaxRoutes routes or
// MaxSources source entries.
func ValidateSet(items []*pbaccess.ResourceL4RouteActionGetResponseDTO) error {
	if len(items) > MaxRoutes {
		return fmt.Errorf("%d l4_routes: the l4lb takes at most %d", len(items), MaxRoutes)
	}
	sources := 0
	for _, it := range items {
		sources += len(it.AllowSources) + len(it.DenySources)
	}
	if sources > MaxSources {
		return fmt.Errorf("%d allow_sources and deny_sources entries over all l4_routes: the l4lb takes at most %d", sources, MaxSources)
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

// PortState is what is known of the receiver of one port on one node.
type PortState int

const (
	// PortReady: it is up, or nothing says what it is (a host process, a
	// host-network container: they declare no ports), which is not judged.
	PortReady PortState = iota
	// PortUnknown: a container declares the port there, but its node has not
	// reported its containers, or not for too long.
	PortUnknown
	// PortUnreported: as PortUnknown, of a node that is a member only because a
	// container is declared on it, not because someone named it, and that has
	// never said whether the container is there.
	PortUnreported
	// PortSettling: the container came up too recently to be ready.
	PortSettling
	// PortNotReady: a container declares the port there and is not up.
	PortNotReady
)

// Readiness tells whether what receives (proto, port) on the node with address
// addr is up; reason explains the states other than PortReady.
type Readiness interface {
	PortState(addr netip.Addr, proto string, port uint16) (state PortState, reason string)
	// LastPool is the addresses of the pool last computed for the l4lbs for
	// (proto, port) (nil: none yet, as after the control plane started).
	LastPool(proto string, port uint16) []netip.Addr
	// Resolved is told that sel names m now. settling says why m must not join a
	// pool with a ready member yet: it was left out and came back too recently.
	Resolved(sel string, m Member) (settling string)
	// Unresolved is told that sel does not resolve now, and returns the member it
	// named before while that one is to stay in the pool.
	Unresolved(sel string) (m Member, stay bool)
	// Drained reports whether sel (a selector of one node, or a CommonName) names
	// a node in maintenance (`node drain`).
	Drained(sel string) bool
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
	Members []Member // the members to send to, in declaration order (empty only when Resolve fails)
	// Unresolved says, per member left out because its node or address is not
	// known, why ("<selector>: <reason>").
	Unresolved []string
	// Held lists the members in Members that do not resolve now and stay for a
	// moment at their last address, with the reason they do not.
	Held []string
	// NotReady says the same per member that resolves but whose receiver of the
	// port is not up, or not for long enough. They are left out of Members,
	// unless FailOpen keeps them.
	NotReady []string
	// FailOpen: no member that resolves is up, so Members has those of the last
	// pool, or all of them.
	FailOpen bool
	// Unknown lists the members in Members whose readiness is not known yet.
	Unknown []string
	// Drained lists the members left out because their node is in maintenance and
	// another member stands in for it.
	Drained []string
	// DrainedAway says, per member that does not resolve and whose node is in
	// maintenance, why it does not (it is not in Unresolved then).
	DrainedAway []string
	// DrainKept is the members in Members although their node is in maintenance:
	// no other member can take over.
	DrainKept []Member
	// LeftOut is the addresses of the members that resolve and are not in Members,
	// whatever the reason.
	LeftOut []netip.Addr
	// Full lists the members left out only because the pool has MaxNodes others.
	Full []Member
}

// Resolve resolves one declaration: each node selector must name exactly one
// connected node, and that node must report a bound interface with an address
// (the interface resource; for host processes, name the node's net agent, e.g.
// "net/<node>", which owns the decap). Unlike an l4lb backend a member needs no
// ServerID: the route bypasses the consistent hash. A member that does not
// resolve, or whose node reports the address of an earlier member, is left out
// (listed in Unresolved) and the rest carry the port; a second selector for a
// node already a member adds nothing (and is not listed), nor does one for the net or
// workload agent of a machine whose other agent is a member, resolved or not. Resolve fails only
// when no member resolves.
//
// With ready, a member that stops resolving may stay for a moment at its last
// address (Held), and one that was left out counts as PortSettling at first when it
// resolves again (Readiness.Resolved).
//
// Of the members that resolve, those whose receiver of the port is not up are
// left out too (NotReady; ready nil: not judged). One that just came up
// (PortSettling) joins at once while no member is ready, and then stays as long
// as it is up: a member in the last pool is not taken out for having settled
// later than another, which would move its flows away and back. Once a member is
// ready, one that comes up waits until it has settled. Until then, that is for
// the first seconds of a recovery, a crash loop's short runs do join and leave:
// which of the containers that just came up will last is not known yet.
//
// When no member is up at all, the last pool stays, or without one (none of its
// members resolves, or the control plane just started) all members (FailOpen).
// Dropping
// the route would hand the port to the consistent hash, whose nodes do not run
// the service either. Keeping the last pool, not widening it to all, means that
// one container in a crash loop among nodes that are down does not switch the
// pool at every exit and start. So a route to one node is never changed by
// readiness, only reported.
//
// A member whose node is in maintenance (Readiness.Drained) is left out while
// one that is not can take over: one that is up, and does not settle while a
// drained member is ready (or of unknown readiness, or settling in the last pool).
// Nor is a port handed over to a member that is only held, which may be dead; one
// that took over before is trusted while held. Otherwise the drained members count as the others (DrainKept): the node is still
// there, and leaving it out would end the service before the maintenance does.
//
// A member that is PortUnreported waits outside a pool that has another member
// which may be up: a container just declared on more nodes is not up there yet.
// Otherwise it counts as PortUnknown.
//
// Of more than MaxNodes members left after all that (the nodes of a net_service's
// container; a declaration cannot name so many) the pool takes those of the last
// pool first, then the others in order: a node that comes back does not push
// another one out.
func Resolve(it *pbaccess.ResourceL4RouteActionGetResponseDTO, broker *dpbroker.Broker, cache StatSource, ready Readiness) (Target, error) {
	proto, port, err := ParsePort(it.Port)
	if err != nil {
		return Target{}, err
	}
	t := Target{Name: it.Name, Proto: proto, Port: port}
	nodes := map[string]bool{}
	addrs := map[netip.Addr]string{}
	var last []netip.Addr
	if ready != nil {
		last = ready.LastPool(proto, port)
	}
	var states []PortState // of t.Members
	var reasons []string
	var holding []bool
	count := map[PortState]int{}
	for _, sel := range Members(it.Node, it.Nodes) {
		m, err := resolveMember(sel, broker, cache)
		held, settling := false, ""
		if ready != nil {
			if err == nil {
				settling = ready.Resolved(sel, m)
			} else if last, stay := ready.Unresolved(sel); stay {
				m, held = last, true
			}
		}
		if err != nil && !held && ready != nil && ready.Drained(sel) {
			t.DrainedAway = append(t.DrainedAway, fmt.Sprintf("%s: %v", sel, err))
			continue
		}
		if err != nil && !held {
			t.Unresolved = append(t.Unresolved, fmt.Sprintf("%s: %v", sel, err))
			continue
		}
		cn, dest := m.Node, m.Dest
		if nodes[cn] {
			continue // two selectors for one node: one member
		}
		if other, dup := addrs[dest.IPAddr]; dup {
			if sameMachine(cn, other) {
				continue
			}
			t.Unresolved = append(t.Unresolved, fmt.Sprintf("%s: node %s has the address %v of %s", sel, cn, dest.IPAddr, other))
			continue
		}
		nodes[cn] = true
		addrs[dest.IPAddr] = cn
		if held {
			t.Held = append(t.Held, fmt.Sprintf("%s: %v", sel, err))
		}
		t.Members = append(t.Members, m)
		state, reason := PortReady, ""
		if ready != nil {
			state, reason = ready.PortState(dest.IPAddr, proto, port)
		}
		if settling != "" && state < PortSettling {
			state, reason = PortSettling, settling
		}
		states = append(states, state)
		holding = append(holding, held)
		reasons = append(reasons, fmt.Sprintf("%s: %s", sel, reason))
	}
	t.Unresolved = slices.DeleteFunc(t.Unresolved, func(u string) bool {
		sel, _, _ := strings.Cut(u, ": ")
		return slices.ContainsFunc(t.Members, func(m Member) bool { return sameMachine(sel, m.Node) })
	})
	if len(t.Members) == 0 {
		return t, fmt.Errorf("no node resolves: %s", strings.Join(append(slices.Clone(t.Unresolved), t.DrainedAway...), "; "))
	}
	resolved := slices.Clone(t.Members)
	t.judgeUnreported(last, states)
	if ready != nil {
		states, reasons = t.leaveOutDrained(ready, last, holding, states, reasons)
	}
	for _, s := range states {
		count[s]++
	}
	anyReady := count[PortReady]+count[PortUnknown] > 0
	t.FailOpen = !anyReady && count[PortSettling] == 0
	var pool, kept []Member // kept: the members of the last pool
	for i, m := range t.Members {
		inLast := slices.Contains(last, m.Dest.IPAddr)
		if inLast {
			kept = append(kept, m)
		}
		switch states[i] {
		case PortNotReady:
			t.NotReady = append(t.NotReady, reasons[i])
			continue
		case PortSettling:
			if anyReady && !inLast {
				t.NotReady = append(t.NotReady, reasons[i])
				continue
			}
		case PortUnknown:
			t.Unknown = append(t.Unknown, reasons[i])
		}
		pool = append(pool, m)
	}
	switch {
	case !t.FailOpen:
		t.Members = pool
	case len(kept) > 0:
		t.Members = kept
	}
	t.limit(last)
	for _, m := range resolved {
		if !slices.ContainsFunc(t.Members, func(in Member) bool { return in.Dest.IPAddr == m.Dest.IPAddr }) {
			t.LeftOut = append(t.LeftOut, m.Dest.IPAddr)
		}
	}
	if ready != nil {
		for _, m := range t.Members {
			if ready.Drained(m.Node) {
				t.DrainKept = append(t.DrainKept, m)
			}
		}
	}
	return t, nil
}

// judgeUnreported replaces PortUnreported in states (see Resolve).
func (t *Target) judgeUnreported(last []netip.Addr, states []PortState) {
	others := slices.ContainsFunc(states, func(s PortState) bool { return s != PortUnreported && s != PortNotReady })
	for i, m := range t.Members {
		if states[i] != PortUnreported {
			continue
		}
		states[i] = PortUnknown
		if others && len(last) > 0 && !slices.Contains(last, m.Dest.IPAddr) {
			states[i] = PortNotReady
		}
	}
}

// limit moves the members past MaxNodes from t.Members to t.Full (see Resolve).
func (t *Target) limit(last []netip.Addr) {
	if len(t.Members) <= MaxNodes {
		return
	}
	free := MaxNodes // the places not taken by members of the last pool
	for _, m := range t.Members {
		if slices.Contains(last, m.Dest.IPAddr) {
			free--
		}
	}
	var pool []Member
	for _, m := range t.Members {
		inLast := slices.Contains(last, m.Dest.IPAddr)
		if len(pool) == MaxNodes || !inLast && free <= 0 {
			t.Full = append(t.Full, m)
			continue
		}
		if !inLast {
			free--
		}
		pool = append(pool, m)
	}
	t.Members = pool
}

// leaveOutDrained moves the members in maintenance from t.Members to t.Drained if
// the others can take over (see Resolve), and returns the states and reasons of
// the members that stay.
func (t *Target) leaveOutDrained(ready Readiness, last []netip.Addr, held []bool, states []PortState, reasons []string) ([]PortState, []string) {
	const down = 2
	best := map[bool]int{true: down, false: down} // drained -> the best rank among them
	drained := make([]bool, len(t.Members))
	serving := false // a drained member is in the last pool: this would hand over
	for i, m := range t.Members {
		drained[i] = ready.Drained(m.Node)
		serving = serving || drained[i] && slices.Contains(last, m.Dest.IPAddr)
	}
	for i, m := range t.Members {
		rank := 0
		switch {
		case states[i] == PortNotReady:
			rank = down
		case states[i] == PortSettling && !slices.Contains(last, m.Dest.IPAddr):
			rank = 1
		case held[i] && serving:
			rank = 1
		}
		best[drained[i]] = min(best[drained[i]], rank)
	}
	if !slices.Contains(drained, true) || best[false] == down || best[false] > best[true] {
		return states, reasons
	}
	var members []Member
	var st []PortState
	var why []string
	for i, m := range t.Members {
		if drained[i] {
			t.Drained = append(t.Drained, m.Node)
			continue
		}
		members, st, why = append(members, m), append(st, states[i]), append(why, reasons[i])
	}
	t.Members = members
	return st, why
}

// Machine is the name of the machine that sel, a selector of one node ("<dp_type>/<node>",
// "<node>") or a CommonName, is on.
func Machine(sel string) string {
	name, _ := splitSelector(sel)
	return name
}

// splitSelector is the node name and the dp type ("": not said) of sel.
func splitSelector(sel string) (name, dpType string) {
	if t, n, ok := strings.Cut(sel, "/"); ok {
		return n, t
	}
	name, rest, _ := strings.Cut(sel, ".")
	dpType, _, _ = strings.Cut(rest, ".")
	return name, dpType
}

// sameMachine reports whether sel ("<dp_type>/<node>" or a CommonName) and the node cn
// are the net and the workload agent of one machine. Either stands for it in a pool: they
// have one address, and neither is what serves (agentlessDatapath in reconcile).
func sameMachine(sel, cn string) bool {
	an, at := splitSelector(sel)
	bn, bt := splitSelector(cn)
	return an == bn && (at == "net" && bt == "workload" || at == "workload" && bt == "net")
}

// resolveMember is the one connected node sel names and its reported address.
func resolveMember(sel string, broker *dpbroker.Broker, cache StatSource) (Member, error) {
	p, err := broker.Resolve(sel)
	if err != nil {
		return Member{}, err
	}
	cn := p.CommonName()
	dest, err := NodeAddr(cache.Get(cn))
	if err != nil {
		return Member{}, fmt.Errorf("node %s: %w", cn, err)
	}
	return Member{Node: cn, Dest: dest}, nil
}

// NotReadyNotes is the diff lines about members that are not ready, or not known
// to be, do not resolve and stay for a moment, are in maintenance, or do not fit
// in the pool, each
// starting with prefix.
func (t Target) NotReadyNotes(prefix string) []string {
	var out []string
	for _, u := range t.Held {
		out = append(out, fmt.Sprintf("%s: node unresolved, sent to for a moment more: %s", prefix, u))
	}
	for _, u := range t.NotReady {
		out = append(out, fmt.Sprintf("%s: node not ready: %s", prefix, u))
	}
	for _, u := range t.Unknown {
		out = append(out, fmt.Sprintf("%s: node readiness unknown, sent to: %s", prefix, u))
	}
	for _, u := range t.Drained {
		out = append(out, fmt.Sprintf("%s: node in maintenance, left out: %s", prefix, u))
	}
	for _, u := range t.DrainedAway {
		out = append(out, fmt.Sprintf("%s: node in maintenance, unresolved: %s", prefix, u))
	}
	for _, m := range t.DrainKept {
		out = append(out, fmt.Sprintf("%s: node in maintenance, still sent to (no other node is ready): %s", prefix, m.Node))
	}
	for _, m := range t.Full {
		out = append(out, fmt.Sprintf("%s: the pool is full (%d nodes), left out: %s", prefix, MaxNodes, m.Node))
	}
	if t.FailOpen {
		var to []string
		for _, m := range t.Members {
			to = append(to, m.Node)
		}
		out = append(out, fmt.Sprintf("%s: no node is ready: still sent to %s", prefix, strings.Join(to, ", ")))
	}
	return out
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
