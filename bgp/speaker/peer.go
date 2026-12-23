package speaker

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
)

// Port is the BGP port (RFC 4271 8.2.1).
const Port = 179

// ParsePeer reads a peer as an IPv4 address with an optional port ("192.0.2.1"
// or "192.0.2.1:1179"; port 179 when none is given). The session
// runs over IPv4 whatever families it carries, and a host name is refused: which router a node
// peers with should not depend on name resolution.
func ParsePeer(s string) (netip.AddrPort, error) {
	if a, err := netip.ParseAddr(s); err == nil {
		if !a.Is4() || a.IsUnspecified() {
			return netip.AddrPort{}, fmt.Errorf("bgp peer %q: must be a non-zero IPv4 address", s)
		}
		return netip.AddrPortFrom(a, Port), nil
	}
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("bgp peer %q: want an IPv4 address or address:port", s)
	}
	a, err := netip.ParseAddr(host)
	if err != nil || !a.Is4() || a.IsUnspecified() {
		return netip.AddrPort{}, fmt.Errorf("bgp peer %q: must be a non-zero IPv4 address", s)
	}
	p, err := strconv.ParseUint(port, 10, 16)
	if err != nil || p == 0 {
		return netip.AddrPort{}, fmt.Errorf("bgp peer %q: bad port", s)
	}
	return netip.AddrPortFrom(a, uint16(p)), nil
}

// CheckSession refuses session parameters the speaker cannot use: an AS outside
// the 2-octet range (the speaker does not negotiate 4-octet AS numbers, RFC
// 6793), AS 0, AS_TRANS (23456), and a hold time of 1 or 2 (RFC 4271 4.2).
// peerAS 0 is not accepted here: a declared session names its peer's AS.
func CheckSession(localAS, peerAS uint32, holdTime uint32) error {
	for _, as := range []struct {
		name string
		v    uint32
	}{{"local AS", localAS}, {"peer AS", peerAS}} {
		switch {
		case as.v == 0 || as.v > 65535:
			return fmt.Errorf("bgp %s %d: must be 1..65535 (2-octet AS)", as.name, as.v)
		case as.v == 23456:
			return fmt.Errorf("bgp %s 23456 is AS_TRANS (RFC 6793)", as.name)
		}
	}
	if holdTime == 1 || holdTime == 2 || holdTime > 65535 {
		return fmt.Errorf("bgp hold time %d: must be 0 (default 90) or 3..65535 seconds", holdTime)
	}
	return nil
}

// DefaultBFDDetectMult is the BFD detect multiplier when none is declared.
const DefaultBFDDetectMult = 3

// CheckBFD refuses BFD timers a declared session cannot have: an interval (in
// milliseconds, 0 = no BFD) outside 100..10000, a detect multiplier of 1 (one lost
// packet would take the routes out) or over 255, or a multiplier without an interval.
// Under 100 ms a pause of the router's or the node's CPU is easily taken for a failure,
// and each one moves established connections to other nodes.
func CheckBFD(intervalMs, detectMult uint32) error {
	switch {
	case intervalMs == 0 && detectMult != 0:
		return fmt.Errorf("bfd detect multiplier %d without an interval: BFD is off", detectMult)
	case intervalMs != 0 && (intervalMs < 100 || intervalMs > 10000):
		return fmt.Errorf("bfd interval %d: must be 0 (no BFD) or 100..10000 milliseconds", intervalMs)
	case detectMult == 1 || detectMult > 255:
		return fmt.Errorf("bfd detect multiplier %d: must be 0 (default %d) or 2..255", detectMult, DefaultBFDDetectMult)
	}
	return nil
}
