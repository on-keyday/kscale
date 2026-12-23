// Package speaker is a minimal BGP-4 speaker (RFC 4271) that announces
// kscale's own routes to one peer: IPv4 unicast and, over the same session,
// IPv6 unicast (RFC 4760, RFC 2545) when the peer offers it too; 2-octet AS,
// each route with its own next hop and MULTI_EXIT_DISC. Routes received from the peer are
// logged and dropped; so is an UPDATE it cannot read, without ending the
// session (RFC 7606; see readPacket). Receiver is the passive counterpart: it accepts sessions
// and keeps what they announce, the way a router would.
//
// Messages are encoded and decoded only through the reader / writer generated
// from bgp/wire/bgp.bgn.
package speaker

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"slices"

	"github.com/on-keyday/kscale/bgp/wire"
)

const headerLen = 19

var marker = [16]uint8{
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
}

// packet wraps a message body into a BGPPacket with the header filled in.
func packet(typ wire.BGPType, bodyLen int, set func(*wire.BGPPacket) bool) ([]byte, error) {
	if headerLen+bodyLen > 4096 {
		return nil, fmt.Errorf("bgp: message of %d bytes exceeds 4096", headerLen+bodyLen)
	}
	p := wire.BGPPacket{Header: wire.BGPHeader{Marker: marker, Length: uint16(headerLen + bodyLen), Type: typ}}
	if set != nil && !set(&p) {
		return nil, fmt.Errorf("bgp: cannot set body for %v", typ)
	}
	return p.Append(nil)
}

// openGR is the Graceful Restart capability an OPEN carries (RFC 4724 3).
type openGR struct {
	restartTime uint16 // seconds, at most 4095
	restarting  bool   // R: the speaker has restarted
	// families are the ones whose forwarding state the speaker can keep across
	// a restart. With none the capability says the speaker only helps a
	// restarting peer.
	families   []Family
	forwarding bool // F of each of them: the forwarding state was kept
}

// encodeOpen builds an OPEN with one Multiprotocol capability per family (none:
// the OPEN of a speaker that knows no multiprotocol extensions) and, with gr,
// the Graceful Restart capability.
func encodeOpen(localAS, hold uint16, routerID netip.Addr, families []Family, gr *openGR) ([]byte, error) {
	if !routerID.Is4() {
		return nil, errors.New("bgp: router id must be IPv4")
	}
	var caps []wire.Capability
	for _, f := range families {
		mp := wire.Capability{Code: wire.CapabilityCode_Multiprotocol, Len: 4}
		afi, safi := f.afiSafi()
		if !mp.SetMultiProtocol(wire.MultiProtocolCapability{Afi: afi, Safi: safi}) {
			return nil, errors.New("bgp: cannot set the multiprotocol capability")
		}
		caps = append(caps, mp)
	}
	if gr != nil {
		if gr.restartTime > 4095 {
			return nil, fmt.Errorf("bgp: restart time %d exceeds 4095 seconds", gr.restartTime)
		}
		var g wire.GracefulRestartCapability
		g.SetRestartState(gr.restarting)
		g.SetRestartTime(gr.restartTime)
		for _, f := range gr.families {
			afi, safi := f.afiSafi()
			w := wire.GracefulRestartFamily{Afi: afi, Safi: safi}
			w.SetForwardingState(gr.forwarding)
			g.Families = append(g.Families, w)
		}
		b, err := g.Append(nil)
		if err != nil {
			return nil, err
		}
		c := wire.Capability{Code: wire.CapabilityCode_GracefulRestart, Len: uint8(len(b))}
		if !c.SetGracefulRestart(g) {
			return nil, errors.New("bgp: cannot set the graceful restart capability")
		}
		caps = append(caps, c)
	}
	capsLen := 0
	for i := range caps {
		b, err := caps[i].Append(nil)
		if err != nil {
			return nil, err
		}
		capsLen += len(b)
	}
	var opts []wire.BGPOption
	var optBytes []byte
	if len(caps) > 0 {
		opt := wire.BGPOption{Type: wire.BGPOptionType_Capability, Len: uint8(capsLen)}
		opt.SetCapabilities(caps)
		b, err := opt.Append(nil)
		if err != nil {
			return nil, err
		}
		opts, optBytes = []wire.BGPOption{opt}, b
	}
	id := routerID.As4()
	o := wire.Open{
		Version: 4,
		As:      localAS,
		Hold:    hold,
		Id:      uint32(id[0])<<24 | uint32(id[1])<<16 | uint32(id[2])<<8 | uint32(id[3]),
		Optlen:  uint8(len(optBytes)),
		Options: opts,
	}
	body, err := o.Append(nil)
	if err != nil {
		return nil, err
	}
	return packet(wire.BGPType_Open, len(body), func(p *wire.BGPPacket) bool { return p.SetOpen(o) })
}

// peerGR is what an OPEN's Graceful Restart capability says.
type peerGR struct {
	present     bool   // the capability was sent
	restartTime uint16 // seconds
	restarting  bool   // R
	families    familySet
	forwarding  familySet // F, per family of families
}

// gracefulRestartOf reads the Graceful Restart capability from an OPEN's
// options. A speaker must send at most one (RFC 4724 3); of several, the last
// is used.
func gracefulRestartOf(opts []wire.BGPOption) peerGR {
	var out peerGR
	for i := range opts {
		caps := opts[i].Capabilities()
		if caps == nil {
			continue
		}
		for j := range *caps {
			g := (*caps)[j].GracefulRestart()
			if g == nil {
				continue
			}
			out = peerGR{present: true, restartTime: g.RestartTime(), restarting: g.RestartState()}
			for _, f := range g.Families {
				if fam, ok := familyOf(f.Afi, f.Safi); ok {
					out.families[fam], out.forwarding[fam] = true, f.ForwardingState()
				}
			}
		}
	}
	return out
}

// endOfRIBOf reports whether u is an End-of-RIB marker and for which family (RFC
// 4724 2): for IPv4 unicast an UPDATE with no withdrawn routes, no path
// attributes and no NLRI; for any other family one with only an MP_UNREACH_NLRI
// that withdraws nothing.
func endOfRIBOf(u *wire.Update) (Family, bool) {
	if len(u.WithdrawnRoutes.Data) != 0 || len(u.Nlri) != 0 {
		return 0, false
	}
	switch len(u.PathAttr.Data) {
	case 0:
		return IPv4Unicast, true
	case 1:
		if mp := u.PathAttr.Data[0].MpUnreachNlri(); mp != nil && len(mp.Withdrawn) == 0 {
			return familyOf(mp.Afi, mp.Safi)
		}
	}
	return 0, false
}

func encodeEndOfRIB(f Family) ([]byte, error) {
	if f == IPv4Unicast {
		return packUpdate(nil, nil, nil)
	}
	return encodeWithdraw(f, nil)
}

func encodeKeepalive() ([]byte, error) {
	return packet(wire.BGPType_Keepalive, 0, nil)
}

func encodeNotification(code, subcode uint8, data []byte) ([]byte, error) {
	n := wire.Notification{Code: code, Subcode: subcode, Data: data}
	return packet(wire.BGPType_Notification, 2+len(data), func(p *wire.BGPPacket) bool { return p.SetNotification(n) })
}

func toPrefix(p netip.Prefix) wire.Prefix {
	p = p.Masked()
	n := (p.Bits() + 7) / 8
	return wire.Prefix{PrefixLen: uint8(p.Bits()), Prefix: p.Addr().AsSlice()[:n]}
}

func toPrefixes(ps []netip.Prefix) []wire.Prefix {
	out := make([]wire.Prefix, 0, len(ps))
	for _, p := range ps {
		out = append(out, toPrefix(p))
	}
	return out
}

func fromPrefix(f Family, w wire.Prefix) (netip.Prefix, error) {
	var a [16]byte
	size := 4
	if f == IPv6Unicast {
		size = 16
	}
	if int(w.PrefixLen) > size*8 {
		return netip.Prefix{}, fmt.Errorf("bgp: %v prefix length %d", f, w.PrefixLen)
	}
	copy(a[:size], w.Prefix)
	addr, _ := netip.AddrFromSlice(a[:size])
	return addr.Prefix(int(w.PrefixLen))
}

func fromPrefixes(f Family, ws []wire.Prefix) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, w := range ws {
		p, err := fromPrefix(f, w)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

func prefixesLen(ps []wire.Prefix) int {
	n := 0
	for _, p := range ps {
		n += 1 + len(p.Prefix)
	}
	return n
}

// attr builds a path attribute whose payload is encoded by enc (to measure it)
// and stored by set.
func attr(code wire.AttributeCode, optional, transitive bool, payloadLen int, set func(*wire.PathAttribute) bool) (wire.PathAttribute, error) {
	var a wire.PathAttribute
	a.Type.Code = code
	a.Type.SetOptional(optional)
	a.Type.SetTransitive(transitive)
	a.Type.SetExtended(payloadLen > 255)
	a.SetLen(uint16(payloadLen))
	if set != nil && !set(&a) {
		return a, fmt.Errorf("bgp: cannot set attribute %v", code)
	}
	return a, nil
}

// updateAttrs are the attributes for routes kscale originates. The next hop's
// family is the routes' family.
type updateAttrs struct {
	localAS uint16
	ibgp    bool
	nextHop netip.Addr
	med     uint32
}

// mpReach is the MP_REACH_NLRI that announces ps (RFC 4760 3). The next hop is
// the global address alone, 16 octets for IPv6. RFC 2545 3 adds the link-local
// one when the next hop and the peer share a subnet, which the speaker cannot
// tell over an IPv4 session; the global address is enough to forward over.
func mpReach(f Family, nextHop netip.Addr, ps []netip.Prefix) (wire.PathAttribute, error) {
	var r wire.MPReachNLRI
	r.Afi, r.Safi = f.afiSafi()
	if !r.SetNextHop(nextHop.AsSlice()) {
		return wire.PathAttribute{}, fmt.Errorf("bgp: cannot set next hop %v", nextHop)
	}
	r.Nlri = toPrefixes(ps)
	b, err := r.Append(nil)
	if err != nil {
		return wire.PathAttribute{}, err
	}
	return attr(wire.AttributeCode_MP_REACH_NLRI, true, false, len(b), func(a *wire.PathAttribute) bool {
		return a.SetMpReachNlri(r)
	})
}

// build is the attributes without the next hop, which NEXT_HOP or MP_REACH_NLRI
// carries (encodeAnnounce).
func (u updateAttrs) build() ([]wire.PathAttribute, error) {
	origin, err := attr(wire.AttributeCode_ORIGIN, false, true, 1, func(a *wire.PathAttribute) bool {
		return a.SetOrigin(wire.Origin_IGP)
	})
	if err != nil {
		return nil, err
	}
	// eBGP: prepend our AS. iBGP: an empty AS_PATH (RFC 4271 5.1.2).
	var path wire.AsPath
	if !u.ibgp {
		var seg wire.AsPathSegment
		seg.Type = wire.AsPathSegmentType_AS_SEQUENCE
		seg.SetData([]uint16{u.localAS})
		path.Segments = []wire.AsPathSegment{seg}
	}
	pathBytes, err := path.Append(nil)
	if err != nil {
		return nil, err
	}
	asPath, err := attr(wire.AttributeCode_AS_PATH, false, true, len(pathBytes), func(a *wire.PathAttribute) bool {
		return a.SetAsPath(path)
	})
	if err != nil {
		return nil, err
	}
	// MULTI_EXIT_DISC: optional, non-transitive (RFC 4271 5.1.4). Always sent,
	// so a route's preference never depends on how the peer treats a missing
	// MED.
	med, err := attr(wire.AttributeCode_MULTI_EXIT_DISC, true, false, 4, func(a *wire.PathAttribute) bool {
		return a.SetMultiExitDisc(u.med)
	})
	if err != nil {
		return nil, err
	}
	attrs := []wire.PathAttribute{origin, asPath, med}
	if u.ibgp {
		lp, err := attr(wire.AttributeCode_LOCAL_PREF, false, true, 4, func(a *wire.PathAttribute) bool {
			return a.SetLocalPref(100)
		})
		if err != nil {
			return nil, err
		}
		attrs = append(attrs, lp)
	}
	return attrs, nil
}

// encodeAnnounce builds the UPDATE that announces ps, all of family f, with
// attrs. IPv4 unicast goes in the NLRI field with a NEXT_HOP; any other family
// goes in MP_REACH_NLRI, as the first attribute (RFC 7606 5.1) and without a
// NEXT_HOP (RFC 4760 3).
func encodeAnnounce(f Family, ps []netip.Prefix, attrs updateAttrs) ([]byte, error) {
	if err := CheckNextHop(f, attrs.nextHop); err != nil {
		return nil, fmt.Errorf("bgp: %w", err)
	}
	as, err := attrs.build()
	if err != nil {
		return nil, err
	}
	if f != IPv4Unicast {
		mp, err := mpReach(f, attrs.nextHop, ps)
		if err != nil {
			return nil, err
		}
		return packUpdate(nil, slices.Insert(as, 0, mp), nil)
	}
	nh, err := attr(wire.AttributeCode_NEXT_HOP, false, true, 4, func(a *wire.PathAttribute) bool {
		return a.SetNextHop(attrs.nextHop.As4())
	})
	if err != nil {
		return nil, err
	}
	return packUpdate(nil, slices.Insert(as, 2, nh), toPrefixes(ps)) // in type code order
}

// encodeWithdraw builds the UPDATE that withdraws ps, all of family f. It has no
// attributes but, for a family other than IPv4 unicast, the MP_UNREACH_NLRI
// that carries them (RFC 4271 4.3, RFC 4760 4).
func encodeWithdraw(f Family, ps []netip.Prefix) ([]byte, error) {
	if f == IPv4Unicast {
		return packUpdate(toPrefixes(ps), nil, nil)
	}
	var r wire.MPUnreachNLRI
	r.Afi, r.Safi = f.afiSafi()
	r.Withdrawn = toPrefixes(ps)
	b, err := r.Append(nil)
	if err != nil {
		return nil, err
	}
	a, err := attr(wire.AttributeCode_MP_UNREACH_NLRI, true, false, len(b), func(a *wire.PathAttribute) bool {
		return a.SetMpUnreachNlri(r)
	})
	if err != nil {
		return nil, err
	}
	return packUpdate(nil, []wire.PathAttribute{a}, nil)
}

// packUpdate builds one UPDATE from its three fields.
func packUpdate(withdrawn []wire.Prefix, attrs []wire.PathAttribute, nlri []wire.Prefix) ([]byte, error) {
	var u wire.Update
	u.WithdrawnRoutes = wire.WithdrawnRoutes{Len: uint16(prefixesLen(withdrawn)), Data: withdrawn}
	var buf bytes.Buffer
	for i := range attrs {
		if err := attrs[i].Write(&buf); err != nil {
			return nil, err
		}
	}
	u.PathAttr = wire.PathAttributes{Len: uint16(buf.Len()), Data: attrs}
	u.Nlri = nlri
	body, err := u.Append(nil)
	if err != nil {
		return nil, err
	}
	return packet(wire.BGPType_Update, len(body), func(p *wire.BGPPacket) bool { return p.SetUpdate(u) })
}
