package l4lbdrv

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"syscall"

	"github.com/cilium/ebpf"
)

// PortRoute sends VIP-destined traffic for one (Proto, Port) to Dest instead of
// spreading it over the popcache backends (lb.c port_route_map). Several
// PortRoutes with the same (Proto, Port) and different Dests make a pool: the
// XDP program picks one member per flow (rendezvous hashing, lb.c
// pick_pool_member). It applies to every VIP this l4lb serves; the map key
// carries the VIP so that several VIPs can later get different routes (B8).
type PortRoute struct {
	Proto uint8  // syscall.IPPROTO_TCP or syscall.IPPROTO_UDP
	Port  uint16 // host byte order
	Dest  DestinationEntry
}

func (r PortRoute) String() string {
	proto := "tcp"
	if r.Proto == syscall.IPPROTO_UDP {
		proto = "udp"
	}
	return fmt.Sprintf("%s:%d->%s", proto, r.Port, r.Dest.IPAddr)
}

type protoPort struct {
	proto uint8
	port  uint16
}

// ValidatePortRoutes rejects routes the XDP program cannot honour: a bad
// protocol, port or destination, a destination listed twice for one (proto,
// port), a pool larger than PORT_ROUTE_POOL_MAX, or more (proto, port)s than the
// map holds for both VIPs.
func ValidatePortRoutes(routes []PortRoute) error {
	members := map[protoPort]map[netip.Addr]bool{}
	for _, r := range routes {
		if r.Proto != syscall.IPPROTO_TCP && r.Proto != syscall.IPPROTO_UDP {
			return fmt.Errorf("port route %v: protocol %d is not tcp or udp", r, r.Proto)
		}
		if r.Port == 0 {
			return fmt.Errorf("port route %v: port 0", r)
		}
		if !r.Dest.IPAddr.Is4() {
			return fmt.Errorf("port route %v: destination must be an IPv4 address", r)
		}
		if len(r.Dest.HardwareAddr) != 6 {
			return fmt.Errorf("port route %v: destination MAC %v is not 6 bytes", r, r.Dest.HardwareAddr)
		}
		k := protoPort{r.Proto, r.Port}
		if members[k] == nil {
			members[k] = map[netip.Addr]bool{}
		}
		if members[k][r.Dest.IPAddr] {
			return fmt.Errorf("port route %v: destination listed twice for this (proto, port)", r)
		}
		members[k][r.Dest.IPAddr] = true
		if len(members[k]) > PORT_ROUTE_POOL_MAX {
			return fmt.Errorf("port route %v: more than %d destinations for one (proto, port)", r, PORT_ROUTE_POOL_MAX)
		}
	}
	// Every (proto, port) takes one entry per VIP, and an l4lb serves an IPv4
	// and an IPv6 VIP.
	if len(members) > PORT_ROUTE_MAP_SIZE/2 {
		return fmt.Errorf("%d routed (proto, port)s exceed %d (the map size %d over two VIPs)", len(members), PORT_ROUTE_MAP_SIZE/2, PORT_ROUTE_MAP_SIZE)
	}
	return nil
}

// mix32 mirrors lb.c mix32 (the MurmurHash3 32-bit finalizer).
func mix32(h uint32) uint32 {
	h ^= h >> 16
	h *= 0x85ebca6b
	h ^= h >> 13
	h *= 0xc2b2ae35
	h ^= h >> 16
	return h
}

// fnv1a32 is 32-bit FNV-1a.
func fnv1a32(b []byte) uint32 {
	h := uint32(2166136261)
	for _, c := range b {
		h ^= uint32(c)
		h *= 16777619
	}
	return h
}

// poolMemberKey is a pool member's rendezvous key (destination_entry.hash_key in
// port_route_value): it depends on the member's address alone, so a member
// keeps its key — and the flows it wins — whatever else joins or leaves the
// pool, and every l4lb front computes the same key.
func poolMemberKey(ip netip.Addr) uint32 {
	a := ip.As4()
	return mix32(fnv1a32(a[:]))
}

// portRouteValue is struct port_route_value: the action, the member count and
// PORT_ROUTE_POOL_MAX destination_entry slots, packed (PORT_ROUTE_VALUE_SIZE
// bytes). members is in canonical order (sortPoolMembers).
type portRouteValue struct {
	action  uint32
	members []DestinationEntry
}

func (v portRouteValue) MarshalBinary() ([]byte, error) {
	switch {
	case v.action == PORT_ROUTE_ACTION_ALLOW:
		if len(v.members) != 0 {
			return nil, fmt.Errorf("port filter ALLOW value has %d members, want none", len(v.members))
		}
	case len(v.members) == 0 || len(v.members) > PORT_ROUTE_POOL_MAX:
		return nil, fmt.Errorf("port route value has %d members, want 1..%d", len(v.members), PORT_ROUTE_POOL_MAX)
	}
	b := make([]byte, 8, PORT_ROUTE_VALUE_SIZE)
	binary.NativeEndian.PutUint32(b[0:4], v.action)
	binary.NativeEndian.PutUint32(b[4:8], uint32(len(v.members)))
	m, err := DestinationEntries(v.members).MarshalBinary()
	if err != nil {
		return nil, err
	}
	b = append(b, m...)
	b = append(b, make([]byte, (PORT_ROUTE_POOL_MAX-len(v.members))*DestinationEntrySize)...)
	if len(b) != PORT_ROUTE_VALUE_SIZE {
		return nil, fmt.Errorf("port route value is %d bytes, want %d", len(b), PORT_ROUTE_VALUE_SIZE)
	}
	return b, nil
}

// sortPoolMembers puts members in the order every l4lb front uses: by
// rendezvous key, then address. The order only matters on a score tie (the
// first member wins), but it must not depend on the order routes were pushed.
func sortPoolMembers(ms []DestinationEntry) {
	sort.Slice(ms, func(i, j int) bool {
		if ms[i].ServerID != ms[j].ServerID {
			return ms[i].ServerID < ms[j].ServerID
		}
		return ms[i].IPAddr.Less(ms[j].IPAddr)
	})
}

// portRouteKey builds the map key for vip: IPv4 is stored v4-mapped, the port in
// network byte order.
func portRouteKey(vip netip.Addr, proto uint8, port uint16) PortRouteKey {
	var be [2]byte
	binary.BigEndian.PutUint16(be[:], port)
	return PortRouteKey{
		Vip:   netip.AddrFrom16(vip.As16()).As16(),
		Port:  binary.NativeEndian.Uint16(be[:]),
		Proto: proto,
	}
}

// poolsOf groups routes into one pool per (proto, port), each member carrying
// its rendezvous key, in canonical order.
func poolsOf(routes []PortRoute) map[protoPort][]DestinationEntry {
	pools := map[protoPort][]DestinationEntry{}
	for _, r := range routes {
		k := protoPort{r.Proto, r.Port}
		pools[k] = append(pools[k], DestinationEntry{IPAddr: r.Dest.IPAddr, HardwareAddr: r.Dest.HardwareAddr, ServerID: poolMemberKey(r.Dest.IPAddr)})
	}
	for _, ms := range pools {
		sortPoolMembers(ms)
	}
	return pools
}

// desiredPortRoutes expands routes over the configured VIPs, and for each VIP
// the port filter is enforced on, adds an ALLOW entry for every allowed
// (proto, port) that has no route (a route allows its port by itself).
func desiredPortRoutes(cfg *DynamicConfig) map[PortRouteKey]portRouteValue {
	out := map[PortRouteKey]portRouteValue{}
	pools := poolsOf(cfg.PortRoutes)
	for _, vip := range []netip.Addr{cfg.VIP, cfg.VIPv6} {
		if !vip.IsValid() || vip.IsUnspecified() {
			continue
		}
		for k, ms := range pools {
			out[portRouteKey(vip, k.proto, k.port)] = portRouteValue{action: PORT_ROUTE_ACTION_FORWARD, members: ms}
		}
		allow, _ := cfg.PortFilter.allowedPorts(vip)
		for _, p := range allow {
			if _, routed := pools[protoPort{p.Proto, p.Port}]; routed {
				continue
			}
			out[portRouteKey(vip, p.Proto, p.Port)] = portRouteValue{action: PORT_ROUTE_ACTION_ALLOW}
		}
	}
	return out
}

// putPortRoutes writes every desired entry (adding and updating, deleting
// nothing).
func (lb *L4LB) putPortRoutes(want map[PortRouteKey]portRouteValue) error {
	for k, v := range want {
		if err := lb.bindings.PortRouteMap.Put(k, v); err != nil {
			return fmt.Errorf("put port route: %w", err)
		}
	}
	return nil
}

// deleteStalePortRoutes deletes every port_route_map entry not in want (a
// removed route or allowed port, or an old VIP's).
func (lb *L4LB) deleteStalePortRoutes(want map[PortRouteKey]portRouteValue) error {
	var stale []PortRouteKey
	var key PortRouteKey
	var raw []byte
	it := lb.bindings.PortRouteMap.Iterate()
	for it.Next(&key, &raw) {
		if _, ok := want[key]; !ok {
			stale = append(stale, key)
		}
	}
	if err := it.Err(); err != nil {
		return fmt.Errorf("iterate port_route_map: %w", err)
	}
	for _, k := range stale {
		if err := lb.bindings.PortRouteMap.Delete(k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return fmt.Errorf("delete port route: %w", err)
		}
	}
	return nil
}

// RoutesToNode reports whether the port table has a route that leads to a node, for a VIP
// of the config. It reads the map: after an UpdatePortRoutes that failed that may still be
// so. Up to the last step of Sync a failure leaves the routes from before, beside those of
// the new set that were written, with one exception: when the table did not take the new
// set, the stale entries were deleted for it, and it did not take it then either.
func (lb *L4LB) RoutesToNode() (bool, error) {
	var key PortRouteKey
	var raw []byte
	it := lb.bindings.PortRouteMap.Iterate()
	for it.Next(&key, &raw) {
		vip := netip.AddrFrom16(key.Vip).Unmap()
		if (vip == lb.cfg.VIP || vip == lb.cfg.VIPv6) && leadsToNode(raw) {
			return true, nil
		}
	}
	if err := it.Err(); err != nil {
		return false, fmt.Errorf("iterate port_route_map: %w", err)
	}
	return false, nil
}

// leadsToNode reports whether a port_route_value (portRouteValue.MarshalBinary) forwards to
// a node: not one that only allows the port or closes it (closedDest).
func leadsToNode(raw []byte) bool {
	if len(raw) != PORT_ROUTE_VALUE_SIZE || binary.NativeEndian.Uint32(raw[0:4]) != PORT_ROUTE_ACTION_FORWARD {
		return false
	}
	for i := range min(int(binary.NativeEndian.Uint32(raw[4:8])), PORT_ROUTE_POOL_MAX) {
		if ip := raw[8+i*DestinationEntrySize:]; netip.AddrFrom4([4]byte(ip[:4])) != netip.IPv4Unspecified() {
			return true
		}
	}
	return false
}

// UpdatePortRoutes replaces the port routes and the source policies of their ports
// and programs them: no packet meets a route without its policy. With an lb.o that
// predates source policies the set is kept, the routes without a policy are
// programmed as declared, the ports with one are closed (Sync), and
// ErrSourcePolicyUnsupported is returned.
func (lb *L4LB) UpdatePortRoutes(routes []PortRoute, policies []SourcePolicy) error {
	if err := ValidatePortRoutes(routes); err != nil {
		return err
	}
	if err := ValidateSourcePolicies(policies); err != nil {
		return err
	}
	if err := ValidatePortTable(routes, policies, lb.cfg.PortFilter); err != nil {
		return err
	}
	lb.cfg.PortRoutes, lb.cfg.SourcePolicies = routes, policies
	if err := lb.Sync(); err != nil {
		return err
	}
	if lb.bindings.sourcePolicyMissing && len(policies) > 0 {
		return ErrSourcePolicyUnsupported
	}
	return nil
}
