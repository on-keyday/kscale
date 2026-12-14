package workload

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// MaxEgressRules is how many Spec.Egress entries one container may declare.
const MaxEgressRules = 64

// EgressRule is one parsed Spec.Egress entry: the pod may start Proto
// connections (TCP) or datagrams (UDP) to Prefix, on Port (0 = every port).
// The datapath SNATs them to the node's address (workload/netdp).
type EgressRule struct {
	Proto  string // "tcp" | "udp"
	Prefix netip.Prefix
	Port   uint16 // 0 = every port
}

func (r EgressRule) String() string {
	if r.Port == 0 {
		return r.Proto + ":" + r.Prefix.String()
	}
	return fmt.Sprintf("%s:%s:%d", r.Proto, r.Prefix, r.Port)
}

// EgressExcept is a destination range carved out of every egress allow by the
// datapath. A Hard range is never reachable through the egress SNAT; a soft one
// only through an allow whose prefix is at least as long as the range's.
type EgressExcept struct {
	Prefix netip.Prefix
	Hard   bool
}

// EgressExcepts are the built-in ranges. Hard: "this network", loopback,
// link-local, multicast, reserved + broadcast. Soft: the private address
// spaces, where the node's LAN and the control plane live, so
// "tcp:0.0.0.0/0:443" reaches the internet but not them, while
// "tcp:192.168.10.0/24:5432" still reaches that subnet. The node's own
// addresses and the node's other pods are never reachable either (the datapath
// checks those itself; another pod of the node is reached only on the peer
// ports it declares, peer.go).
var EgressExcepts = []EgressExcept{
	{netip.MustParsePrefix("0.0.0.0/8"), true},
	{netip.MustParsePrefix("127.0.0.0/8"), true},
	{netip.MustParsePrefix("169.254.0.0/16"), true},
	{netip.MustParsePrefix("224.0.0.0/4"), true},
	{netip.MustParsePrefix("240.0.0.0/4"), true},
	{netip.MustParsePrefix("10.0.0.0/8"), false},
	{netip.MustParsePrefix("100.64.0.0/10"), false},
	{netip.MustParsePrefix("172.16.0.0/12"), false},
	{netip.MustParsePrefix("192.168.0.0/16"), false},
}

// ParseEgress parses "proto:<IPv4 address or CIDR>[:port]" entries, e.g.
// "tcp:203.0.113.0/24:443", "udp:198.51.100.53:53", "tcp:0.0.0.0/0" (every
// port). Only tcp and udp, only IPv4 (what the datapath SNATs). A rule wholly
// inside a hard EgressExcepts range is refused: it could never pass, and
// declaring it would only look like it does.
func ParseEgress(rules []string) ([]EgressRule, error) {
	if len(rules) > MaxEgressRules {
		return nil, fmt.Errorf("egress: %d rules, at most %d", len(rules), MaxEgressRules)
	}
	out := make([]EgressRule, 0, len(rules))
	for _, s := range rules {
		parts := strings.Split(s, ":")
		if len(parts) != 2 && len(parts) != 3 {
			return nil, fmt.Errorf("egress %q: want proto:cidr[:port]", s)
		}
		if parts[0] != "tcp" && parts[0] != "udp" {
			return nil, fmt.Errorf("egress %q: only tcp and udp are supported", s)
		}
		var p netip.Prefix
		var err error
		if strings.Contains(parts[1], "/") {
			p, err = netip.ParsePrefix(parts[1])
		} else {
			var a netip.Addr
			if a, err = netip.ParseAddr(parts[1]); err == nil {
				p = netip.PrefixFrom(a, a.BitLen())
			}
		}
		if err != nil || !p.Addr().Is4() {
			return nil, fmt.Errorf("egress %q: want an IPv4 address or CIDR", s)
		}
		if p != p.Masked() {
			return nil, fmt.Errorf("egress %q: %v has host bits set (did you mean %v?)", s, p, p.Masked())
		}
		r := EgressRule{Proto: parts[0], Prefix: p}
		if len(parts) == 3 {
			n, err := strconv.ParseUint(parts[2], 10, 16)
			if err != nil || n == 0 {
				return nil, fmt.Errorf("egress %q: bad port number", s)
			}
			r.Port = uint16(n)
		}
		for _, ex := range EgressExcepts {
			if ex.Hard && ex.Prefix.Bits() <= p.Bits() && ex.Prefix.Contains(p.Addr()) {
				return nil, fmt.Errorf("egress %q: %v is never reachable from a pod", s, ex.Prefix)
			}
		}
		out = append(out, r)
	}
	return out, nil
}
