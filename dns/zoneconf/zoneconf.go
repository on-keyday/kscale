// Package zoneconf reads and checks the fields of dns_config that the built-in DNS server
// makes its zone from. The control plane checks an apply with it, and the node what it is
// sent: a control plane of another version, or a stored entry, may not have been checked.
package zoneconf

import (
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strings"
)

// Nameserver is one NS record of the zone, with the addresses it is given for a name
// inside the zone.
type Nameserver struct {
	Name  string // CanonicalName
	Addrs []netip.Addr
}

// CanonicalName is name in lower case, as names compare without regard to the case of
// ASCII letters alone (RFC 4343), and without the final dot.
func CanonicalName(name string) string {
	b := []byte(strings.TrimSuffix(name, "."))
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// CheckName reports whether name, without the final dot, can be put into a message.
func CheckName(name string) error {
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

// ParseNameservers parses dns_config's nameservers: "name=address" or "name". Several
// entries of one name add up.
func ParseNameservers(entries []string) ([]Nameserver, error) {
	var out []Nameserver
	for _, e := range entries {
		name, addr, hasAddr := strings.Cut(strings.TrimSpace(e), "=")
		name = CanonicalName(strings.TrimSpace(name))
		if err := CheckName(name); err != nil {
			return nil, fmt.Errorf("nameserver %q: %w", e, err)
		}
		i := slices.IndexFunc(out, func(n Nameserver) bool { return n.Name == name })
		if i < 0 {
			i = len(out)
			out = append(out, Nameserver{Name: name})
		}
		if hasAddr {
			a, err := netip.ParseAddr(strings.TrimSpace(addr))
			if err != nil || a.Zone() != "" {
				return nil, fmt.Errorf("nameserver %q: %q is not an IP address", e, addr)
			}
			out[i].Addrs = append(out[i].Addrs, a.Unmap())
		}
	}
	return out, nil
}

// Check returns why the built-in server would refuse one of the fields. A field that is
// empty or zero is not set, which is fine.
func Check(port uint32, domain string, nameservers []string) error {
	if port > math.MaxUint16 {
		return fmt.Errorf("port %d is larger than %d", port, math.MaxUint16)
	}
	if domain = CanonicalName(domain); domain != "" {
		if err := CheckName(domain); err != nil {
			return fmt.Errorf("domain: %w", err)
		}
	}
	_, err := ParseNameservers(nameservers)
	return err
}
