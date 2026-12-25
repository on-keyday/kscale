package l4lbdrv

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"syscall"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// SourcePolicy says which source addresses may send to one (Proto, Port) of the VIPs
// (lb.c source_policy_map; an l4_route's allow_sources / deny_sources). A source in
// Deny is dropped; else, with an empty Allow every source is let in, and otherwise
// only those in Allow. So an Allow with IPv4 prefixes only lets no IPv6 source in. An
// IPv6 prefix never covers IPv4 (::/0 is every IPv6 source).
//
// It covers TCP and UDP to a VIP, also while no PortRoute has the port, wherever the
// port is balanced to then.
type SourcePolicy struct {
	Proto uint8  // syscall.IPPROTO_TCP or syscall.IPPROTO_UDP
	Port  uint16 // host byte order
	Allow []netip.Prefix
	Deny  []netip.Prefix
}

func (p SourcePolicy) String() string {
	return fmt.Sprintf("%v allow %v deny %v", PortFilterPort{Proto: p.Proto, Port: p.Port}, p.Allow, p.Deny)
}

// MaxSourcePolicyPrefixes is the most prefixes all policies may have together, and
// maxSourcePolicies the most policies (as many as ports can be routed on both VIPs).
// Twice the prefixes and the two entries for the rest of each family of every policy fit
// SOURCE_POLICY_MAP_SIZE: while policies change the map holds the old and the new ones.
const (
	MaxSourcePolicyPrefixes = 2048
	maxSourcePolicies       = PORT_ROUTE_MAP_SIZE / 2
)

// maxSourcePolicyID is the highest id source_policy_key.scope has room for.
const maxSourcePolicyID = 1<<24 - 1

const (
	sourcePolicyMapName      = "source_policy_map"
	sourcePolicyPortsMapName = "source_policy_ports_map"
	sourcePolicyDropMapName  = "source_policy_drop_map"
	sourcePolicyKeySize      = 24
)

// ErrSourcePolicyUnsupported is returned when a port has a source policy but the lb.o
// predates them: the port is closed to every source (closePolicedPorts).
var ErrSourcePolicyUnsupported = errors.New("the balancer object (lb.o) has no source policies: a port that has one is closed to every source")

// standInSourcePolicyMaps adds unused maps to a spec whose object predates source
// policies; it reports whether it had to.
func standInSourcePolicyMaps(spec *ebpf.CollectionSpec) bool {
	if _, ok := spec.Maps[sourcePolicyMapName]; ok {
		return false
	}
	// Kernel object names are at most 15 bytes.
	spec.Maps[sourcePolicyMapName] = &ebpf.MapSpec{
		Name: "src_pol_standin", Type: ebpf.LPMTrie, Flags: unix.BPF_F_NO_PREALLOC,
		KeySize: sourcePolicyKeySize, ValueSize: 4, MaxEntries: SOURCE_POLICY_MAP_SIZE,
	}
	spec.Maps[sourcePolicyPortsMapName] = &ebpf.MapSpec{
		Name: "sp_port_standin", Type: ebpf.Array, KeySize: 4, ValueSize: 4, MaxEntries: 1,
	}
	spec.Maps[sourcePolicyDropMapName] = &ebpf.MapSpec{
		Name: "sp_drop_standin", Type: ebpf.PerCPUArray, KeySize: 4, ValueSize: 8, MaxEntries: 2,
	}
	return true
}

// ValidateSourcePolicies rejects a set the driver cannot program as declared: a bad
// protocol or port, a port with two policies, an invalid prefix, one listed twice, or
// more policies or prefixes than the map has room for.
func ValidateSourcePolicies(policies []SourcePolicy) error {
	if len(policies) > maxSourcePolicies {
		return fmt.Errorf("source policies: %d ports exceed %d", len(policies), maxSourcePolicies)
	}
	seen := map[protoPort]bool{}
	n := 0
	for _, p := range policies {
		if p.Proto != syscall.IPPROTO_TCP && p.Proto != syscall.IPPROTO_UDP {
			return fmt.Errorf("source policy: protocol %d is not tcp or udp", p.Proto)
		}
		k := protoPort{p.Proto, p.Port}
		name := PortFilterPort{Proto: p.Proto, Port: p.Port}
		if p.Port == 0 {
			return fmt.Errorf("source policy %v: port 0", name)
		}
		if seen[k] {
			return fmt.Errorf("source policy %v: the port has two policies", name)
		}
		seen[k] = true
		for list, prefixes := range map[string][]netip.Prefix{"allow": p.Allow, "deny": p.Deny} {
			have := map[netip.Prefix]bool{}
			for _, x := range prefixes {
				if !x.IsValid() {
					return fmt.Errorf("source policy %v: %s: invalid prefix", name, list)
				}
				x = NormalizeSourcePrefix(x)
				if have[x] {
					return fmt.Errorf("source policy %v: %s: %v listed twice", name, list, x)
				}
				have[x] = true
			}
		}
		n += len(p.Allow) + len(p.Deny)
	}
	if n > MaxSourcePolicyPrefixes {
		return fmt.Errorf("source policies: %d prefixes exceed %d", n, MaxSourcePolicyPrefixes)
	}
	return nil
}

// sourcePolicyEntry is one entry of a compiled policy.
type sourcePolicyEntry struct {
	prefix netip.Prefix
	allow  bool
}

var allIPv4, allIPv6 = netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")

// compile turns the policy into entries whose longest match is its verdict: every
// denied prefix, the allowed ones that no denied prefix contains (inside one, a longer
// allowed prefix would win the match), and a /0 per family for the rest. In the order
// sourcePolicyIDs deletes them: shortest prefix first.
func (p SourcePolicy) compile() []sourcePolicyEntry {
	rest := len(p.Allow) == 0
	verdict := map[netip.Prefix]bool{allIPv4: rest, allIPv6: rest}
	denied := map[netip.Prefix]bool{}
	for _, d := range p.Deny {
		denied[NormalizeSourcePrefix(d)] = true
	}
	for _, a := range p.Allow {
		a = NormalizeSourcePrefix(a)
		inside := false
		for bits := a.Bits(); bits >= 0 && !inside; bits-- {
			inside = denied[netip.PrefixFrom(a.Addr(), bits).Masked()]
		}
		if !inside {
			verdict[a] = true
		}
	}
	for d := range denied {
		verdict[d] = false
	}
	out := make([]sourcePolicyEntry, 0, len(verdict))
	for x, allow := range verdict {
		out = append(out, sourcePolicyEntry{x, allow})
	}
	slices.SortFunc(out, func(a, b sourcePolicyEntry) int {
		if a.prefix.Bits() != b.prefix.Bits() {
			return a.prefix.Bits() - b.prefix.Bits()
		}
		return a.prefix.Addr().Compare(b.prefix.Addr())
	})
	return out
}

// sourcePolicyKey is lb.c's struct source_policy_key for prefix under the policy id.
func sourcePolicyKey(id uint32, prefix netip.Prefix) []byte {
	b := make([]byte, sourcePolicyKeySize)
	family := uint32(SOURCE_POLICY_FAMILY_V6)
	if prefix.Addr().Is4() {
		family = SOURCE_POLICY_FAMILY_V4
	}
	binary.NativeEndian.PutUint32(b[0:4], 32+uint32(prefix.Bits()))
	binary.NativeEndian.PutUint32(b[4:8], id<<8|family)
	copy(b[8:], prefix.Addr().AsSlice())
	return b
}

// sourcePolicyIDs is the driver's record of source_policy_map.
type sourcePolicyIDs struct {
	last uint32 // the id handed out last
	// entries is what the map holds, by policy id.
	entries map[uint32][]sourcePolicyEntry
	// current is what source_policy_ports_map holds: the id of each port's policy.
	current map[protoPort]uint32
}

// next returns an id no policy in the map has (the map holds far fewer than there are).
func (s *sourcePolicyIDs) next() uint32 {
	for {
		s.last = s.last%maxSourcePolicyID + 1 // 1..maxSourcePolicyID
		if _, used := s.entries[s.last]; !used {
			return s.last
		}
	}
}

// sourcePolicySlot is the port's index in source_policy_ports_map.
func sourcePolicySlot(k protoPort) uint32 {
	slot := uint32(k.port)
	if k.proto == syscall.IPPROTO_UDP {
		slot += 1 << 16
	}
	return slot
}

// closedDest is the destination of a closed port. lb.c drops what it would send to
// 0.0.0.0, and has since before it had port routes, so a route there closes a port on
// every lb.o. The control plane closes ports on an older agent the same way
// (reconcile.closedRoute).
var closedDest = DestinationEntry{IPAddr: netip.IPv4Unspecified(), HardwareAddr: make(net.HardwareAddr, 6)}

// SourcePolicySupported reports whether the loaded lb.o enforces source policies; without,
// a port that has one is closed (closePolicedPorts).
func (lb *L4LB) SourcePolicySupported() bool { return !lb.bindings.sourcePolicyMissing }

// closePolicedPorts is cfg with every port that has a source policy closed, routed or
// not, for an lb.o that cannot enforce one. Left unrouted, the port would go to the
// popcache backends from every source.
func closePolicedPorts(cfg *DynamicConfig) *DynamicConfig {
	out := *cfg
	out.PortRoutes = nil
	policed := map[protoPort]bool{}
	for _, p := range cfg.SourcePolicies {
		policed[protoPort{p.Proto, p.Port}] = true
		out.PortRoutes = append(out.PortRoutes, PortRoute{Proto: p.Proto, Port: p.Port, Dest: closedDest})
	}
	for _, r := range cfg.PortRoutes {
		if !policed[protoPort{r.Proto, r.Port}] {
			out.PortRoutes = append(out.PortRoutes, r)
		}
	}
	return &out
}

// putSourcePolicies writes every new or changed policy of the config under a new id and
// puts its port on it, and returns the id of each port's policy. An unchanged policy
// keeps its id. It ends no policy: deleteStaleSourcePolicies does, once the routes of
// the ports that have none any more are deleted. With an lb.o that predates source
// policies it does nothing.
func (lb *L4LB) putSourcePolicies() (map[protoPort]uint32, error) {
	s := &lb.policies
	if s.entries == nil {
		s.entries, s.current = map[uint32][]sourcePolicyEntry{}, map[protoPort]uint32{}
	}
	ids := map[protoPort]uint32{}
	if lb.bindings.sourcePolicyMissing {
		return ids, nil
	}
	for _, p := range lb.cfg.SourcePolicies {
		k := protoPort{p.Proto, p.Port}
		want := p.compile()
		if id, ok := s.current[k]; ok && slices.Equal(s.entries[id], want) {
			ids[k] = id
			continue
		}
		id := s.next()
		err := lb.writeSourcePolicy(id, want)
		if err == nil {
			err = lb.bindings.SourcePolicyPorts.Put(sourcePolicySlot(k), id)
		}
		if err != nil {
			// No port is on it yet: take back what was written.
			return nil, errors.Join(fmt.Errorf("put source policy %v: %w", PortFilterPort{Proto: p.Proto, Port: p.Port}, err),
				lb.deleteSourcePolicy(id))
		}
		old, had := s.current[k]
		s.current[k], ids[k] = id, id
		if had {
			if err := lb.deleteSourcePolicy(old); err != nil {
				return nil, err
			}
		}
	}
	return ids, nil
}

// writeSourcePolicy writes the entries of one policy.
func (lb *L4LB) writeSourcePolicy(id uint32, entries []sourcePolicyEntry) error {
	for i, e := range entries {
		verdict := uint32(SOURCE_POLICY_DENY)
		if e.allow {
			verdict = SOURCE_POLICY_ALLOW
		}
		if err := lb.bindings.SourcePolicy.Put(sourcePolicyKey(id, e.prefix), verdict); err != nil {
			return fmt.Errorf("%v: %w", e.prefix, err)
		}
		lb.policies.entries[id] = entries[:i+1]
	}
	return nil
}

// deleteStaleSourcePolicies takes every port that is not in ids off its policy, and
// deletes every policy no port is on.
func (lb *L4LB) deleteStaleSourcePolicies(ids map[protoPort]uint32) error {
	s := &lb.policies
	for k := range s.current {
		if _, ok := ids[k]; ok {
			continue
		}
		if err := lb.bindings.SourcePolicyPorts.Put(sourcePolicySlot(k), uint32(0)); err != nil {
			return fmt.Errorf("clear source policy %v: %w", PortFilterPort{Proto: k.proto, Port: k.port}, err)
		}
		delete(s.current, k)
	}
	live := map[uint32]bool{}
	for _, id := range s.current {
		live[id] = true
	}
	for id := range s.entries {
		if !live[id] {
			if err := lb.deleteSourcePolicy(id); err != nil {
				return err
			}
		}
	}
	return nil
}

// deleteSourcePolicy deletes the entries of one policy, shortest prefix first. A
// packet that read the id just before its port left it may still look it up
// meanwhile: in this order it gets the policy's own verdict or, with no entry left
// that covers it, is dropped. In any other a denied source could meet the wider
// allowed prefix around it.
func (lb *L4LB) deleteSourcePolicy(id uint32) error {
	s := &lb.policies
	for len(s.entries[id]) > 0 {
		e := s.entries[id][0]
		if err := lb.bindings.SourcePolicy.Delete(sourcePolicyKey(id, e.prefix)); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return fmt.Errorf("delete source policy entry %v: %w", e.prefix, err)
		}
		s.entries[id] = s.entries[id][1:]
	}
	delete(s.entries, id)
	return nil
}

// SourcePolicyDrops returns how many TCP and UDP packets the source policies have
// dropped since this driver's maps were created (summed over CPUs). Zero with an lb.o
// that predates them.
func (lb *L4LB) SourcePolicyDrops() (tcp, udp uint64, err error) {
	if tcp, err = sumPerCPUSlot(lb.bindings.SourcePolicyDrop, SOURCE_POLICY_DROP_TCP); err != nil {
		return 0, 0, fmt.Errorf("source policy drop count: %w", err)
	}
	if udp, err = sumPerCPUSlot(lb.bindings.SourcePolicyDrop, SOURCE_POLICY_DROP_UDP); err != nil {
		return 0, 0, fmt.Errorf("source policy drop count: %w", err)
	}
	return tcp, udp, nil
}
