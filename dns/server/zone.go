package server

import (
	"fmt"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"strings"

	"codeberg.org/miekg/dns"
)

const recordTTL = 60

// zoneConfig is what the zone of the built-in server is made from.
type zoneConfig struct {
	domain      string // canonicalName; "" = none yet
	mail        string
	vips        []netip.Addr
	acmeToken   string
	nameservers []nameserver
	subdomains  map[string][]netip.Addr // canonicalName, relative to domain
}

// nameserver is one NS record of the zone, with the addresses it is given for a name
// inside the zone.
type nameserver struct {
	name  string // canonicalName
	addrs []netip.Addr
}

// zone is the data the built-in server is authoritative for. It is not modified once
// built. Names are canonicalName plus the final dot.
type zone struct {
	apex string
	// nodes has every name that exists, by RR type. A name that exists only because
	// one below it does (an empty non-terminal, RFC 8020) has no types.
	nodes map[string]map[uint16][]dns.RR
	soa   *dns.SOA
	// noAddress are the nameservers inside the zone that it has no address for.
	noAddress []string
}

// canonicalName is name in lower case, as names compare without regard to the case of
// ASCII letters alone (RFC 4343), and without the final dot.
func canonicalName(name string) string {
	b := []byte(strings.TrimSuffix(name, "."))
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// checkName reports whether name, without the final dot, can be put into a message.
func checkName(name string) error {
	if len(name) > 253 {
		return fmt.Errorf("name %q is longer than 253 bytes", name)
	}
	for label := range strings.SplitSeq(name, ".") {
		if label == "" || len(label) > 63 {
			return fmt.Errorf("name %q has a label that is empty or longer than 63 bytes", name)
		}
	}
	return nil
}

// parseNameservers parses dns_config's nameservers: "name=address" or "name". Several
// entries of one name add up.
func parseNameservers(entries []string) ([]nameserver, error) {
	var out []nameserver
	for _, e := range entries {
		name, addr, hasAddr := strings.Cut(strings.TrimSpace(e), "=")
		name = canonicalName(strings.TrimSpace(name))
		if err := checkName(name); err != nil {
			return nil, fmt.Errorf("nameserver %q: %w", e, err)
		}
		i := slices.IndexFunc(out, func(n nameserver) bool { return n.name == name })
		if i < 0 {
			i = len(out)
			out = append(out, nameserver{name: name})
		}
		if hasAddr {
			a, err := netip.ParseAddr(strings.TrimSpace(addr))
			if err != nil || a.Zone() != "" {
				return nil, fmt.Errorf("nameserver %q: %q is not an IP address", e, addr)
			}
			out[i].addrs = append(out[i].addrs, a.Unmap())
		}
	}
	return out, nil
}

// buildZone returns the zone of cfg with serial 0, or nil if cfg has no domain.
func buildZone(cfg zoneConfig) *zone {
	if cfg.domain == "" {
		return nil
	}
	z := &zone{apex: cfg.domain + ".", nodes: map[string]map[uint16][]dns.RR{}}
	servers := cfg.nameservers
	if len(servers) == 0 {
		servers = []nameserver{{name: "ns1." + cfg.domain}}
	}
	mail := canonicalName(strings.ReplaceAll(cfg.mail, "@", "."))
	if checkName(mail) != nil { // unset too; it must not take every negative answer with it
		mail = "hostmaster." + cfg.domain
	}
	z.soa = &dns.SOA{
		Ns: servers[0].name + ".", Mbox: mail + ".",
		Refresh: 3600, Retry: 600, Expire: 86400,
		Minttl: recordTTL, // how long a negative answer is kept (RFC 2308)
	}
	z.add(z.apex, z.soa)
	z.addAddrs(z.apex, cfg.vips)
	for _, ns := range servers {
		name := ns.name + "."
		z.add(z.apex, &dns.NS{Ns: name})
		// The apex has the VIPs, and data from outside the zone is not ours to serve.
		if name != z.apex && z.contains(name) {
			z.addAddrs(name, ns.addrs)
		}
	}
	for sub, addrs := range cfg.subdomains {
		z.addAddrs(sub+"."+z.apex, addrs)
	}
	if cfg.acmeToken != "" {
		z.add("_acme-challenge."+z.apex, &dns.TXT{Txt: []string{cfg.acmeToken}})
	}
	for _, ns := range servers {
		if name := ns.name + "."; z.contains(name) && len(z.addrs(name)) == 0 {
			z.noAddress = append(z.noAddress, ns.name)
			z.addNode(name)
		}
	}
	return z
}

// withSerial gives next, the zone that follows z (nil: none), its serial: that of z if
// nothing else differs, else now, or more if z has that already.
func (z *zone) withSerial(next *zone, now uint32) *zone {
	if next == nil {
		return nil
	}
	next.soa.Serial = now
	if z != nil {
		next.soa.Serial = z.soa.Serial
		if reflect.DeepEqual(z, next) {
			return z
		}
		if int32(now-z.soa.Serial) > 0 { // RFC 1982
			next.soa.Serial = now
		} else {
			next.soa.Serial++
		}
	}
	return next
}

func (z *zone) contains(name string) bool {
	return name == z.apex || strings.HasSuffix(name, "."+z.apex)
}

func (z *zone) add(name string, rr dns.RR) {
	*rr.Header() = dns.Header{Name: name, Class: dns.ClassINET, TTL: recordTTL}
	z.addNode(name)
	t := dns.RRToType(rr)
	z.nodes[name][t] = append(z.nodes[name][t], rr)
}

// addNode has name exist, and with it those between it and the apex.
func (z *zone) addNode(name string) {
	for z.nodes[name] == nil {
		z.nodes[name] = map[uint16][]dns.RR{}
		if name == z.apex {
			return
		}
		_, name, _ = strings.Cut(name, ".")
	}
}

func (z *zone) addAddrs(name string, addrs []netip.Addr) {
	seen := map[netip.Addr]bool{}
	for _, rr := range z.addrs(name) {
		switch rr := rr.(type) {
		case *dns.A:
			a, _ := netip.AddrFromSlice(rr.A)
			seen[a.Unmap()] = true
		case *dns.AAAA:
			a, _ := netip.AddrFromSlice(rr.AAAA)
			seen[a] = true
		}
	}
	for _, a := range addrs {
		a = a.Unmap()
		if seen[a] {
			continue
		}
		seen[a] = true
		if a.Is4() {
			z.add(name, &dns.A{A: net.IP(a.AsSlice())})
		} else {
			z.add(name, &dns.AAAA{AAAA: net.IP(a.AsSlice())})
		}
	}
}

func (z *zone) addrs(name string) []dns.RR {
	return slices.Concat(z.nodes[name][dns.TypeA], z.nodes[name][dns.TypeAAAA])
}

// lookup fills the sections and rcode of resp for the question (qname as it was asked,
// class IN). z may be nil.
func (z *zone) lookup(resp *dns.Msg, qname string, qtype uint16) {
	name := canonicalName(qname) + "."
	if z == nil || !z.contains(name) || qtype == dns.TypeAXFR || qtype == dns.TypeIXFR {
		resp.Rcode = dns.RcodeRefused
		return
	}
	node, exists := z.nodes[name]
	rrs := node[qtype]
	if qtype == dns.TypeANY { // one RRset is enough (RFC 8482)
		for _, t := range []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeTXT, dns.TypeSOA} {
			if rrs = node[t]; len(rrs) > 0 {
				break
			}
		}
	}
	noVIP := name == z.apex && qtype == dns.TypeA
	noGlue := name != z.apex && (qtype == dns.TypeA || qtype == dns.TypeAAAA) &&
		slices.Contains(z.noAddress, strings.TrimSuffix(name, "."))
	if len(rrs) == 0 && (noVIP || noGlue) {
		// The name has an address that nobody told us yet. To deny it would be cached:
		// that of the domain although another nameserver knows it, that of a
		// nameserver in place of the one the parent zone gives.
		resp.Rcode = dns.RcodeServerFailure
		return
	}
	resp.Authoritative = true
	if len(rrs) == 0 {
		if !exists {
			resp.Rcode = dns.RcodeNameError
		}
		resp.Ns = []dns.RR{z.soa}
		return
	}
	for _, rr := range rrs {
		rr = rr.Clone()
		rr.Header().Name = qname
		resp.Answer = append(resp.Answer, rr)
		if ns, ok := rr.(*dns.NS); ok && ns.Ns != z.apex {
			resp.Extra = append(resp.Extra, z.addrs(ns.Ns)...)
		}
	}
}
