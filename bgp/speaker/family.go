package speaker

import (
	"fmt"
	"net/netip"

	"github.com/on-keyday/kscale/bgp/wire"
)

// Family is an address family the speaker can carry (RFC 4760 <AFI, SAFI>).
type Family uint8

const (
	IPv4Unicast Family = iota
	IPv6Unicast
	numFamilies
)

// Families is every family the speaker carries, in the order it sends them.
var Families = []Family{IPv4Unicast, IPv6Unicast}

func (f Family) String() string {
	switch f {
	case IPv4Unicast:
		return "IPv4 unicast"
	case IPv6Unicast:
		return "IPv6 unicast"
	}
	return fmt.Sprintf("family %d", uint8(f))
}

// familySet says yes or no per family; the zero value is none.
type familySet [numFamilies]bool

func setOf(fs ...Family) familySet {
	var s familySet
	for _, f := range fs {
		s[f] = true
	}
	return s
}

func (f Family) afiSafi() (uint16, uint8) {
	if f == IPv6Unicast {
		return uint16(wire.AFI_IPv6), uint8(wire.SAFI_Unicast)
	}
	return uint16(wire.AFI_IPv4), uint8(wire.SAFI_Unicast)
}

// familyOf is the Family with this <AFI, SAFI>; false for one we do not carry.
func familyOf(afi uint16, safi uint8) (Family, bool) {
	for _, f := range Families {
		if a, s := f.afiSafi(); a == afi && s == safi {
			return f, true
		}
	}
	return 0, false
}

// prefixFamily is the family p is announced in. An IPv4-mapped IPv6 prefix has
// none: it is a way to write an IPv4 address, not a destination to route.
func prefixFamily(p netip.Prefix) (Family, error) {
	switch a := p.Addr(); {
	case !p.IsValid():
		return 0, fmt.Errorf("bgp: invalid prefix %v", p)
	case a.Is4():
		return IPv4Unicast, nil
	case a.Is4In6():
		return 0, fmt.Errorf("bgp: %v is an IPv4-mapped IPv6 prefix", p)
	}
	return IPv6Unicast, nil
}

// CheckNextHop refuses a next hop that routes of family f cannot carry: it must be
// the address of a host (RFC 4271 6.3), so not 0.0.0.0, a loopback, multicast or
// broadcast one. Nor a link-local one, of either family: alone, it does not tell the
// peer which link it is on (RFC 2545 3; unique local addresses count as global).
func CheckNextHop(f Family, nh netip.Addr) error {
	switch {
	case f == IPv4Unicast && !nh.Is4():
		return fmt.Errorf("next hop %v is not an IPv4 address", nh)
	case f == IPv4Unicast && !nh.IsGlobalUnicast():
		return fmt.Errorf("next hop %v is not the address of a host (zero, loopback, link-local, multicast or broadcast)", nh)
	case f == IPv6Unicast && (!nh.Is6() || nh.Is4In6() || !nh.IsGlobalUnicast()):
		return fmt.Errorf("next hop %v is not a global IPv6 address", nh)
	}
	return nil
}

// familiesOf is the families an OPEN's options offer. A peer that names none
// (no Multiprotocol capability) carries IPv4 unicast, as BGP-4 did before
// capabilities; a peer that names some carries those only (RFC 4760 8).
func familiesOf(opts []wire.BGPOption) familySet {
	var out familySet
	named := false
	for i := range opts {
		caps := opts[i].Capabilities()
		if caps == nil {
			continue
		}
		for j := range *caps {
			mp := (*caps)[j].MultiProtocol()
			if mp == nil {
				continue
			}
			named = true
			if f, ok := familyOf(mp.Afi, mp.Safi); ok {
				out[f] = true
			}
		}
	}
	if !named {
		out[IPv4Unicast] = true
	}
	return out
}
