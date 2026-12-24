// Package bgpspeaker holds the bgp_speaker resource: the BGP session each l4lb
// node announces its VIP routes over. The generated store keeps the
// declarations; Service checks an apply before it is stored, so a session the
// l4lb would refuse is refused here, at the operator, instead of as a push
// error later.
package bgpspeaker

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/on-keyday/kscale/bgp/speaker"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
)

// Service is the store with apply-time checks. The control plane registers it
// in place of the bare store; the reconcile loop reads *Handlers.
type Service struct {
	*Handlers
}

var _ pb.BgpSpeakerServiceServer = (*Service)(nil)

// Check refuses a declaration the l4lb could not run: no node selector (or one
// that can only match another dataplane type, or has spaces), a peer
// that is not an IPv4 address (with an optional port), an AS outside the
// 2-octet range, a hold time of 1 or 2, BFD timers out of range, a
// session protection the speaker does not know. It returns the peer in canonical
// form (address:port).
//
// hasKey says whether the store holds a TCP key for the entry: an empty key in the
// request then keeps that one, as in a re-applied dump. Without one tcp_auth is
// refused, so an entry never becomes a session that is only thought to be
// authenticated.
func Check(req *pbaccess.ResourceBgpSpeakerActionApplyArgsDTO, hasKey bool) (string, error) {
	switch n := req.Node; {
	case n == "":
		return "", fmt.Errorf("bgp_speaker: node is required (a node, \"l4lb/*\" or \"*\")")
	case strings.TrimSpace(n) != n || strings.ContainsAny(n, " \t"):
		return "", fmt.Errorf("bgp_speaker: node %q has spaces", n)
	case strings.Contains(n, "/") && !strings.HasPrefix(n, "l4lb/"):
		return "", fmt.Errorf("bgp_speaker: node %q can only match another dataplane type; only l4lb nodes run a speaker", n)
	}
	peer, err := speaker.ParsePeer(strings.TrimSpace(req.Peer))
	if err != nil {
		return "", fmt.Errorf("bgp_speaker %s: %w", req.Node, err)
	}
	if err := speaker.CheckSession(req.LocalAs, req.PeerAs, req.HoldTime); err != nil {
		return "", fmt.Errorf("bgp_speaker %s: %w", req.Node, err)
	}
	if err := speaker.CheckBFD(req.BfdInterval, req.BfdDetectMult); err != nil {
		return "", fmt.Errorf("bgp_speaker %s: %w", req.Node, err)
	}
	key := speaker.Key(req.TcpAuthKey)
	if key == "" && req.TcpAuth == speaker.TCPAuthMD5 {
		if !hasKey {
			return "", fmt.Errorf("bgp_speaker %s: tcp_auth %q needs tcp_auth_key: no key is stored for this entry", req.Node, req.TcpAuth)
		}
		key = "stored" // checked when it was stored
	}
	if _, err := speaker.ParseProtection(req.GtsmHops, req.TcpAuth, key); err != nil {
		return "", fmt.Errorf("bgp_speaker %s: %w", req.Node, err)
	}
	return peer.String(), nil
}

// Apply checks the declaration and stores it with the peer in canonical form.
func (s *Service) Apply(ctx context.Context, req *pbaccess.ResourceBgpSpeakerActionApplyArgsDTO) (*pbaccess.ResourceBgpSpeakerActionApplyResponseDTO, error) {
	entries := s.Handlers.Desired()
	i := slices.IndexFunc(entries, func(e *pbaccess.ResourceBgpSpeakerActionGetResponseDTO) bool {
		return e.Node == req.Node && e.TcpAuthKey != ""
	})
	peer, err := Check(req, i >= 0)
	if err != nil {
		return nil, err
	}
	// The store refuses this too (bound_to), but tells to set a key, which Check refuses
	// while tcp_auth is off.
	if i >= 0 && req.TcpAuth == "" && peer != entries[i].Peer {
		return nil, fmt.Errorf("bgp_speaker %s: peer changes, and the entry still has the tcp_auth_key of peer %s although tcp_auth is off: turning tcp_auth on again would use that key with the new peer. Delete the entry, which forgets the key, and apply it again (in between the l4lb announces no route, or by a wider entry); or set tcp_auth %q with a new tcp_auth_key", req.Node, entries[i].Peer, speaker.TCPAuthMD5)
	}
	cp := *req
	cp.Peer = peer
	return s.Handlers.Apply(ctx, &cp)
}
