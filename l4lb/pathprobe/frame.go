package pathprobe

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"

	"github.com/on-keyday/kscale/l4lb/pathprobe/wire"
)

const (
	etherTypeIPv4 = 0x0800
	protoICMP     = 1
	protoIPIP     = 4
	icmpEcho      = 8
	icmpEchoReply = 0
	ethernetLen   = 14
	ipv4Len       = 20
	echoLen       = 8 + challengeLen // without the padding
	challengeLen  = 16
	tagLen        = 8 // of the challenge
	minProbeMTU   = 2*ipv4Len + echoLen
	outerTTL      = 64
)

// challenge is what the echo data begins with. Its first tagLen bytes are the Prober's
// tag, by which the balancer's XDP program knows the answers (count_path_probe_reply in
// l4lb/c/lb.c); the others are random for each probe.
type challenge [challengeLen]byte

// path is all that decides how a probe travels: when one of these changes, what was
// measured before says nothing about the path any more.
type path struct {
	iface            string
	self, vip, dest  netip.Addr
	selfMAC, destMAC [6]byte
	mtu              uint16
}

func newPath(t *Targets, d Node) (path, error) {
	p := path{iface: t.Interface, self: t.Self.Addr, vip: t.VIP, dest: d.Addr, mtu: t.MTU}
	if !p.self.Is4() || !p.vip.Is4() || !p.dest.Is4() {
		return path{}, fmt.Errorf("path %s -> %s (VIP %s): not IPv4", p.self, p.dest, p.vip)
	}
	if len(t.Self.MAC) != 6 || len(d.MAC) != 6 {
		return path{}, fmt.Errorf("path %s -> %s: MAC addresses %q, %q", p.self, p.dest, t.Self.MAC, d.MAC)
	}
	if p.mtu < minProbeMTU {
		return path{}, fmt.Errorf("MTU %d: less than a probe's %d bytes", p.mtu, minProbeMTU)
	}
	p.selfMAC, p.destMAC = [6]byte(t.Self.MAC), [6]byte(d.MAC)
	return p, nil
}

// request builds the frame of a probe: an ICMP echo request from the front to the
// VIP, in the outer headers of lb_main (l4lb/c/lb.c), as large as the largest packet
// the balancer forwards.
//
// The inner TTL is 1: the node that takes the packet out of the tunnel is the only
// one that may answer. Were the VIP missing there and the node a router, the packet
// would otherwise go on to a front, which may answer echo requests to the VIP itself.
func (p path) request(id, seq uint16, c challenge) ([]byte, error) {
	r := wire.Request{
		Ethernet: wire.EthernetHeader{Destination: p.destMAC, Source: p.selfMAC, EtherType: etherTypeIPv4},
		Outer:    ipv4Header(p.self, p.dest, protoIPIP, outerTTL, p.mtu),
		Inner:    ipv4Header(p.self, p.vip, protoICMP, 1, p.mtu-ipv4Len),
		Echo: wire.Echo{Type: icmpEcho, Identifier: id, Sequence: seq, Challenge: c,
			Padding: make([]byte, int(p.mtu)-minProbeMTU)},
	}
	for _, h := range []*wire.IPv4Header{&r.Outer, &r.Inner} {
		b, err := h.Append(nil)
		if err != nil {
			return nil, err
		}
		h.Checksum = internetChecksum(b)
	}
	b, err := r.Echo.Append(nil)
	if err != nil {
		return nil, err
	}
	r.Echo.Checksum = internetChecksum(b)
	return r.Append(nil)
}

func ipv4Header(src, dst netip.Addr, proto, ttl uint8, length uint16) wire.IPv4Header {
	h := wire.IPv4Header{TotalLength: length, Ttl: ttl, Protocol: proto, Source: src.As4(), Destination: dst.As4()}
	h.SetVersion(4)
	h.SetIhl(5)
	h.SetDontFragment(true)
	return h
}

var errNotReply = errors.New("not an echo reply")

// parseReply reads a frame that may be the answer to a probe. What it checks needs no
// knowledge of the probe; path.answers checks the rest.
func parseReply(frame []byte) (*wire.Reply, error) {
	if len(frame) < ethernetLen+ipv4Len+echoLen {
		return nil, errNotReply
	}
	// The IP length is the packet's; what follows it is Ethernet padding.
	end := ethernetLen + int(binary.BigEndian.Uint16(frame[ethernetLen+2:]))
	if end < ethernetLen+ipv4Len+echoLen || end > len(frame) {
		return nil, errNotReply
	}
	var r wire.Reply
	if err := r.DecodeExact(frame[:end]); err != nil {
		return nil, err
	}
	ip := &r.Ip
	if r.Ethernet.EtherType != etherTypeIPv4 || ip.Version() != 4 || ip.Ihl() != 5 || ip.Protocol != protoICMP ||
		ip.MoreFragments() || ip.FragmentOffset() != 0 || r.Echo.Type != icmpEchoReply || r.Echo.Code != 0 {
		return nil, errNotReply
	}
	if internetChecksum(frame[ethernetLen+ipv4Len:end]) != 0 {
		return nil, errors.New("ICMP checksum")
	}
	return &r, nil
}

// answers reports whether r is the answer to the probe with challenge c on p.
func (p path) answers(r *wire.Reply, c challenge) bool {
	return r.Echo.Challenge == c && r.Ip.Source == p.vip.As4() && r.Ip.Destination == p.self.As4() &&
		r.Ip.TotalLength == p.mtu-ipv4Len
}

// internetChecksum is the checksum of RFC 1071; 0 over data that includes a correct one.
func internetChecksum(b []byte) uint16 {
	var sum uint32
	for ; len(b) >= 2; b = b[2:] {
		sum += uint32(binary.BigEndian.Uint16(b))
	}
	if len(b) == 1 {
		sum += uint32(b[0]) << 8
	}
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	return ^uint16(sum)
}

// Node is an end of a path.
type Node struct {
	Addr netip.Addr
	MAC  net.HardwareAddr
}
