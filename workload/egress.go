package workload

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// MaxEgressRules is how many Spec.Egress entries one container may declare.
const MaxEgressRules = 64

// MaxEgressRulesPerName is how many different proto[:port] one name may be
// allowed on, counting the wildcards that cover it (the datapath keeps them in
// one entry of that size).
const MaxEgressRulesPerName = 8

// maxEgressNameLabels bounds the labels of a declared name. The datapath looks
// at no more than this many of a name a pod asks for (DNS_LABELS in netdp.c).
const maxEgressNameLabels = 32

// EgressRule is one parsed Spec.Egress entry: the pod may start Proto
// connections (TCP) or datagrams (UDP) to a destination, on Port (0 = every
// port). The datapath SNATs them to the node's address (workload/netdp). The
// destination is Prefix or, when Name is set, the addresses that a DNS server
// the declaration trusts (EgressDNS) answers the pod with for that name.
type EgressRule struct {
	Proto  string // "tcp" | "udp" | EgressDNS
	Prefix netip.Prefix
	Port   uint16 // 0 = every port
	Name   string // "api.example.com" | "*.example.com", lower case; "" = Prefix
}

// EgressDNS is the Proto of a "dns:<IPv4 address>" entry: the pod may ask that
// server (UDP and TCP port 53), and the datapath believes its answers about the
// names the same declaration allows.
const EgressDNS = "dns"

// Bounds of Spec.EgressMaxAge, in seconds. The control plane confirms the declarations
// every 15 seconds (reconcile.confirmEvery).
const (
	MinEgressMaxAge = 60
	MaxEgressMaxAge = 7 * 24 * 3600
)

func validateEgressMaxAge(s Spec) error {
	switch {
	case s.EgressMaxAge == 0:
		return nil
	case s.EgressMaxAge < MinEgressMaxAge || s.EgressMaxAge > MaxEgressMaxAge:
		return fmt.Errorf("egress_max_age %d: want %d to %d seconds (0 = no limit)", s.EgressMaxAge, MinEgressMaxAge, MaxEgressMaxAge)
	case s.Network != NetworkPod:
		return fmt.Errorf("egress_max_age needs network %q (host network is not filtered)", NetworkPod)
	}
	return nil
}

func (r EgressRule) String() string {
	dst := r.Name
	if dst == "" {
		dst = r.Prefix.String()
	}
	if r.Proto == EgressDNS {
		return r.Proto + ":" + r.Prefix.Addr().String()
	}
	if r.Port == 0 {
		return r.Proto + ":" + dst
	}
	return fmt.Sprintf("%s:%s:%d", r.Proto, dst, r.Port)
}

// EgressNameRules returns, for each name rules declares, every rule that applies
// to it: its own and those of the wildcards that cover it, one per proto and
// port. The datapath uses only the most specific declared name that matches what
// a pod asked for, so that entry has to hold them all.
func EgressNameRules(rules []EgressRule) map[string][]EgressRule {
	type svc struct {
		proto string
		port  uint16
	}
	out := map[string][]EgressRule{}
	for _, n := range rules {
		if n.Name == "" || out[n.Name] != nil {
			continue
		}
		seen := map[svc]bool{}
		for _, r := range rules {
			if r.Name == "" || !egressNameCovers(r.Name, n.Name) || seen[svc{r.Proto, r.Port}] {
				continue
			}
			seen[svc{r.Proto, r.Port}] = true
			out[n.Name] = append(out[n.Name], r)
		}
	}
	return out
}

// EgressWithoutNames is rules for an agent from before egress by name, which refuses a
// name and a "dns:" entry: without the names, and with the servers as ordinary
// destinations, so that the pod still resolves. It opens nothing that rules does not.
// changed: rules has such entries. A rule that does not parse stays as it is.
func EgressWithoutNames(rules []string) (out []string, changed bool) {
	var servers []string
	for _, s := range rules {
		r, err := parseEgressRule(s)
		switch {
		case err != nil || r.Name == "" && r.Proto != EgressDNS:
			out = append(out, s)
		case r.Proto == EgressDNS:
			servers = append(servers, r.Prefix.Addr().String())
		}
	}
	if len(out) == len(rules) {
		return rules, false
	}
	// One entry becomes two. UDP first: where MaxEgressRules leaves no room for all, only
	// the TCP retry of a long answer is missing.
	for _, proto := range []string{"udp", "tcp"} {
		for _, a := range servers {
			if e := proto + ":" + a + ":53"; len(out) < MaxEgressRules && !slices.Contains(out, e) {
				out = append(out, e)
			}
		}
	}
	return out, true
}

// egressNameCovers reports whether every name that name stands for is one that
// pattern stands for. "*." stands for one or more labels, so not for the name
// after it.
func egressNameCovers(pattern, name string) bool {
	return pattern == name || strings.HasPrefix(pattern, "*.") && strings.HasSuffix(name, pattern[1:])
}

// parseEgressName checks a DNS name or "*." wildcard and returns it in lower
// case.
func parseEgressName(s string) (string, error) {
	s = strings.ToLower(s)
	base, wildcard := strings.CutPrefix(s, "*.")
	if len(base) > 253 {
		return "", fmt.Errorf("name of %d characters, at most 253", len(base))
	}
	labels := strings.Split(base, ".")
	if len(labels) > maxEgressNameLabels {
		return "", fmt.Errorf("name of %d labels, at most %d", len(labels), maxEgressNameLabels)
	}
	for _, l := range labels {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return "", fmt.Errorf("bad label %q (1 to 63 characters, no - at either end, no trailing dot)", l)
		}
		for _, c := range []byte(l) {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return "", fmt.Errorf("bad label %q (letters, digits, - and _; * only as the whole first label)", l)
			}
		}
	}
	last := labels[len(labels)-1]
	if strings.Trim(last, "0123456789") == "" {
		return "", fmt.Errorf("neither an IPv4 address or CIDR nor a DNS name")
	}
	// RFC 6761 section 6.3: always the loopback, which is never reachable.
	if last == "localhost" {
		return "", fmt.Errorf("localhost is never reachable from a pod")
	}
	// Anyone can register a name right under a top-level domain and answer for
	// it with any address: that would be 0.0.0.0/0 under another spelling.
	if len(labels) < 2 {
		if wildcard {
			return "", fmt.Errorf("a wildcard needs at least two labels after the *")
		}
		return "", fmt.Errorf("want a full name with at least two labels")
	}
	return s, nil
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
// "tcp:192.168.10.0/24:5432" still reaches that subnet. An address a pod learned
// from a DNS answer opens neither kind: whoever runs the name chooses the answer
// (DNS rebinding). The node's own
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

// ParseEgress parses "proto:<destination>[:port]" entries, where proto is tcp or
// udp and the destination an IPv4 address or CIDR (what the datapath SNATs) or a
// DNS name, e.g. "tcp:203.0.113.0/24:443", "tcp:0.0.0.0/0" (every port),
// "tcp:api.example.com:443", "tcp:*.example.com:443" (every name below
// example.com, not example.com itself), and "dns:<IPv4 address>" entries, the
// servers whose answers say which addresses a name has (EgressDNS). A name
// without such a server is refused, and so is a rule wholly inside a hard
// EgressExcepts range: it could never pass, and declaring it would only look
// like it does.
func ParseEgress(rules []string) ([]EgressRule, error) {
	if len(rules) > MaxEgressRules {
		return nil, fmt.Errorf("egress: %d rules, at most %d", len(rules), MaxEgressRules)
	}
	out := make([]EgressRule, 0, len(rules))
	named, dns := "", false
	for _, s := range rules {
		r, err := parseEgressRule(s)
		if err != nil {
			return nil, fmt.Errorf("egress %q: %w", s, err)
		}
		if r.Name != "" {
			named = s
		}
		dns = dns || r.Proto == EgressDNS
		out = append(out, r)
	}
	if named != "" && !dns {
		return nil, fmt.Errorf("egress %q: a name needs a DNS server whose answers are believed: declare dns:<IPv4 address>", named)
	}
	for name, rs := range EgressNameRules(out) {
		if len(rs) > MaxEgressRulesPerName {
			return nil, fmt.Errorf("egress: %s is allowed on %d proto:port (wildcards included), at most %d", name, len(rs), MaxEgressRulesPerName)
		}
	}
	return out, nil
}

func parseEgressRule(s string) (EgressRule, error) {
	var r EgressRule
	parts := strings.Split(s, ":")
	if len(parts) != 2 && len(parts) != 3 {
		return r, fmt.Errorf("want proto:destination[:port]")
	}
	r.Proto = parts[0]
	if r.Proto != "tcp" && r.Proto != "udp" && r.Proto != EgressDNS {
		return r, fmt.Errorf("only tcp, udp and dns are supported")
	}
	if strings.Contains(parts[1], "/") {
		p, err := netip.ParsePrefix(parts[1])
		if err != nil || !p.Addr().Is4() {
			return r, fmt.Errorf("want an IPv4 address or CIDR, or a DNS name")
		}
		if p != p.Masked() {
			return r, fmt.Errorf("%v has host bits set (did you mean %v?)", p, p.Masked())
		}
		r.Prefix = p
	} else if a, err := netip.ParseAddr(parts[1]); err == nil {
		if !a.Is4() {
			return r, fmt.Errorf("want an IPv4 address or CIDR, or a DNS name")
		}
		r.Prefix = netip.PrefixFrom(a, a.BitLen())
	} else if r.Name, err = parseEgressName(parts[1]); err != nil {
		return r, err
	}
	if r.Proto == EgressDNS {
		if r.Name != "" || !r.Prefix.IsSingleIP() || len(parts) == 3 {
			return r, fmt.Errorf("want dns:<IPv4 address> (its port is 53)")
		}
		r.Port = 53
	}
	if len(parts) == 3 {
		n, err := strconv.ParseUint(parts[2], 10, 16)
		if err != nil || n == 0 {
			return r, fmt.Errorf("bad port number")
		}
		r.Port = uint16(n)
	}
	if r.Name == "" {
		for _, ex := range EgressExcepts {
			if ex.Hard && ex.Prefix.Bits() <= r.Prefix.Bits() && ex.Prefix.Contains(r.Prefix.Addr()) {
				return r, fmt.Errorf("%v is never reachable from a pod", ex.Prefix)
			}
		}
	}
	return r, nil
}
