package l4lbdrv

import (
	"errors"
	"fmt"
	"net/netip"
	"syscall"
)

// PortFilter is the l4lb port filter (B7): for each VIP it names, VIP-destined
// TCP/UDP is forwarded only on the listed (proto, port)s and on routed ones
// (PortRoutes); everything else to that VIP is dropped in XDP and counted
// (PortFilterDrops). A VIP it does not name is not filtered: every port is
// balanced, as before the filter existed. A nil *PortFilter (never pushed) and
// one naming no VIP behave alike; a VIP named with no port drops every
// unrouted port.
//
// In lb.c the allowed ports are PORT_ROUTE_ACTION_ALLOW entries of
// port_route_map and the per-VIP switch is LB_CONFIG_FLAG_PORT_FILTER_V4 / _V6.
// An lb.o built before the filter ignores both and forwards every port
// (PortFilterSupported reports which kind is loaded).
type PortFilter struct {
	VIPs []PortFilterVIP
}

// PortFilterVIP is the filter of one VIP: the (proto, port)s it accepts.
type PortFilterVIP struct {
	VIP   netip.Addr
	Allow []PortFilterPort
}

// PortFilterPort is one accepted (proto, port).
type PortFilterPort struct {
	Proto uint8  // syscall.IPPROTO_TCP or syscall.IPPROTO_UDP
	Port  uint16 // host byte order
}

func (p PortFilterPort) String() string {
	proto := "tcp"
	if p.Proto == syscall.IPPROTO_UDP {
		proto = "udp"
	}
	return fmt.Sprintf("%s:%d", proto, p.Port)
}

func (f *PortFilter) String() string {
	if f == nil {
		return "<none>"
	}
	s := ""
	for i, v := range f.VIPs {
		if i > 0 {
			s += "; "
		}
		s += fmt.Sprintf("%s: %v", v.VIP, v.Allow)
	}
	return "[" + s + "]"
}

// LbConfigFlagPortFilterV4 / V6 mirror LB_CONFIG_FLAG_PORT_FILTER_V4 / _V6 in
// lb.c (hand-kept, like LbConfigFlagIcmpEchoReply).
const (
	LbConfigFlagPortFilterV4 uint32 = 1 << 3
	LbConfigFlagPortFilterV6 uint32 = 1 << 4
)

// ErrPortFilterUnsupported is returned when the filter names a VIP but the
// loaded lb.o predates the port filter: the set is kept (a later object that
// has it programs it), and meanwhile every port is forwarded.
var ErrPortFilterUnsupported = errors.New("the loaded balancer object (lb.o) has no port filter: every port is still forwarded")

// ValidatePortFilter rejects a filter the driver cannot program as declared: an
// invalid or repeated VIP, a protocol other than tcp/udp, port 0, or a port
// listed twice for one VIP.
func ValidatePortFilter(f *PortFilter) error {
	if f == nil {
		return nil
	}
	seen := map[netip.Addr]bool{}
	for _, v := range f.VIPs {
		vip := v.VIP.Unmap()
		if !vip.IsValid() || vip.IsUnspecified() {
			return fmt.Errorf("port filter: invalid VIP %v", v.VIP)
		}
		if seen[vip] {
			return fmt.Errorf("port filter: VIP %v listed twice", vip)
		}
		seen[vip] = true
		ports := map[PortFilterPort]bool{}
		for _, p := range v.Allow {
			if p.Proto != syscall.IPPROTO_TCP && p.Proto != syscall.IPPROTO_UDP {
				return fmt.Errorf("port filter %v: protocol %d is not tcp or udp", vip, p.Proto)
			}
			if p.Port == 0 {
				return fmt.Errorf("port filter %v: port 0", vip)
			}
			if ports[p] {
				return fmt.Errorf("port filter %v: %v listed twice", vip, p)
			}
			ports[p] = true
		}
	}
	return nil
}

// ValidatePortTable checks that the routes and the allowed ports fit
// port_route_map together: every (proto, port) routed or allowed on some VIP
// takes at most one entry per VIP, and an l4lb serves an IPv4 and an IPv6 VIP. A port
// with a source policy counts without a route too: an lb.o that predates the policies
// needs an entry to close it.
// The controller checks it before it stores either set: a stored set the table
// cannot hold would make every later Sync fail.
func ValidatePortTable(routes []PortRoute, policies []SourcePolicy, f *PortFilter) error {
	keys := map[protoPort]bool{}
	for _, r := range routes {
		keys[protoPort{r.Proto, r.Port}] = true
	}
	for _, p := range policies {
		keys[protoPort{p.Proto, p.Port}] = true
	}
	if f != nil {
		for _, v := range f.VIPs {
			for _, p := range v.Allow {
				keys[protoPort{p.Proto, p.Port}] = true
			}
		}
	}
	if len(keys) > PORT_ROUTE_MAP_SIZE/2 {
		return fmt.Errorf("%d routed or allowed (proto, port)s exceed %d (the port table size %d over two VIPs)", len(keys), PORT_ROUTE_MAP_SIZE/2, PORT_ROUTE_MAP_SIZE)
	}
	return nil
}

// allowedPorts returns the ports the filter accepts on vip, and whether the
// filter is enforced on it at all.
func (f *PortFilter) allowedPorts(vip netip.Addr) ([]PortFilterPort, bool) {
	if f == nil || !vip.IsValid() {
		return nil, false
	}
	for _, v := range f.VIPs {
		if v.VIP.Unmap() == vip.Unmap() {
			return v.Allow, true
		}
	}
	return nil, false
}

// enforces reports whether the filter is on for any VIP the config serves.
func (f *PortFilter) enforces(cfg *DynamicConfig) bool {
	_, v4 := f.allowedPorts(cfg.VIP)
	_, v6 := f.allowedPorts(cfg.VIPv6)
	return v4 || v6
}

// portFilterFlags is the LbConfig.Flags share of the filter.
func portFilterFlags(cfg *DynamicConfig) uint32 {
	var flags uint32
	if _, ok := cfg.PortFilter.allowedPorts(cfg.VIP); ok && cfg.VIP.IsValid() && !cfg.VIP.IsUnspecified() {
		flags |= LbConfigFlagPortFilterV4
	}
	if _, ok := cfg.PortFilter.allowedPorts(cfg.VIPv6); ok && cfg.VIPv6.IsValid() && !cfg.VIPv6.IsUnspecified() {
		flags |= LbConfigFlagPortFilterV6
	}
	return flags
}

// PortFilterSupported reports whether the loaded lb.o enforces the port filter.
func (lb *L4LB) PortFilterSupported() bool { return !lb.bindings.portFilterMissing }

// UpdatePortFilter replaces the port filter and programs it. With an lb.o that
// predates the filter the set is kept (and its ALLOW entries written, which such
// an object ignores) and ErrPortFilterUnsupported is returned when it names a
// VIP this driver serves.
func (lb *L4LB) UpdatePortFilter(f *PortFilter) error {
	if err := ValidatePortFilter(f); err != nil {
		return err
	}
	if err := ValidatePortTable(lb.cfg.PortRoutes, lb.cfg.SourcePolicies, f); err != nil {
		return err
	}
	lb.cfg.PortFilter = f
	if err := lb.Sync(); err != nil {
		return err
	}
	if !lb.PortFilterSupported() && f.enforces(lb.cfg) {
		return ErrPortFilterUnsupported
	}
	return nil
}

// PortFilterDrops returns how many TCP and UDP packets the port filter has
// dropped since this driver's maps were created (summed over CPUs). Zero with an
// lb.o that predates the filter.
func (lb *L4LB) PortFilterDrops() (tcp, udp uint64, err error) {
	if tcp, err = sumPerCPUSlot(lb.bindings.PortFilterDrop, PORT_FILTER_DROP_TCP); err != nil {
		return 0, 0, fmt.Errorf("port filter drop count: %w", err)
	}
	if udp, err = sumPerCPUSlot(lb.bindings.PortFilterDrop, PORT_FILTER_DROP_UDP); err != nil {
		return 0, 0, fmt.Errorf("port filter drop count: %w", err)
	}
	return tcp, udp, nil
}
