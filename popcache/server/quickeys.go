package server

import (
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"os"

	"github.com/quic-go/quic-go"
	"golang.org/x/time/rate"

	"github.com/on-keyday/kscale/internal/privfile"
)

// NodeKey is a secret only this node has and keeps across restarts (LoadNodeKey).
type NodeKey [32]byte

// The HKDF info strings: what a key derived from the node key or from the QUIC-LB
// key is for. Changing one invalidates what was issued with it.
const (
	statelessResetInfo = "kscale popcache quic stateless reset"
	addressTokenInfo   = "kscale popcache quic address token"
)

// LoadNodeKey reads the node key at path, or makes one and stores it there: when
// there is none, and when the one there is damaged or was open to others. The key
// it returns is usable also with an error, which then says why it will not be the
// same after a restart.
func LoadNodeKey(path string) (NodeKey, error) {
	var key NodeKey
	readErr := readNodeKey(path, &key)
	if readErr == nil {
		return key, nil
	}
	if errors.Is(readErr, os.ErrNotExist) {
		readErr = nil
	}
	rand.Read(key[:]) // never fails
	privfile.RemoveTemps(path)
	if err := privfile.WriteDurable(path, key[:], 0o600); err != nil {
		return key, errors.Join(readErr, fmt.Errorf("the new node key is not stored: %w", err))
	}
	if readErr != nil {
		return key, fmt.Errorf("replaced the node key: %w", readErr)
	}
	return key, nil
}

func readNodeKey(path string, key *NodeKey) error {
	f, err := privfile.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, int64(len(key))+1))
	if err != nil {
		return err
	}
	if len(b) != len(key) {
		return fmt.Errorf("%s: not a key of %d bytes", path, len(key))
	}
	copy(key[:], b)
	return nil
}

// SetNodeKey gives the HTTP/3 listener the node's own key. Call before Start;
// without it the server sends no stateless resets.
func (s *Server) SetNodeKey(key NodeKey) { s.nodeKey = &key }

// statelessResetKey is what the stateless reset tokens of this node's connections
// are made with; nil = send none. It is the node's own and not one shared by the
// nodes: the l4lb sends the packets of a connection whose node is not among its
// destinations to another node, and also those it decrypts with a newer QUIC-LB
// key. With a shared key that node would answer with the connection's valid token
// while the connection lives (RFC 9000 section 21.11); with its own, the client
// ignores the answer.
func (s *Server) statelessResetKey() (*quic.StatelessResetKey, error) {
	if s.nodeKey == nil {
		return nil, nil
	}
	k, err := hkdf.Key(sha256.New, s.nodeKey[:], nil, statelessResetInfo, len(quic.StatelessResetKey{}))
	if err != nil {
		return nil, err
	}
	return (*quic.StatelessResetKey)(k), nil
}

// addressTokenKey is what the tokens in Retry packets and NEW_TOKEN frames are
// encrypted with, and which secret it is from. A client may bring a token to any
// node of the VIP, so it comes from the active QUIC-LB key, which all of them have;
// without one from the node's own; nil = quic-go makes one up.
//
// quic-go takes the key when the listener opens, so a QUIC-LB key that changes
// later counts from the next start. Until every node has the same one again, a
// NEW_TOKEN of another node is ignored, as if the client had none. A Retry token
// comes back to the node that issued it: the connection ID it goes with leads there
// (as for every packet of a connection, only if the l4lb has the QUIC-LB key too).
func (s *Server) addressTokenKey() (key *quic.TokenGeneratorKey, from string, err error) {
	const n = len(quic.TokenGeneratorKey{})
	k, ok, err := s.sharedSecret.DeriveKey(addressTokenInfo, n)
	from = "quic-lb"
	if err == nil && !ok {
		if s.nodeKey == nil {
			return nil, "random", nil
		}
		from = "node"
		k, err = hkdf.Key(sha256.New, s.nodeKey[:], nil, addressTokenInfo, n)
	}
	if err != nil {
		return nil, "", err
	}
	return (*quic.TokenGeneratorKey)(k), from, nil
}

// quicRetryLimits: up to rate Initials a second (burst at once) that open a
// connection from an address that is not validated start a handshake; the others are told to prove
// their address first (Retry, RFC 9000 section 8.1.2), which costs the server no
// state and an honest client one round trip. It is one limit for all sources: the
// flood it is against makes its source addresses up.
type quicRetryLimits struct {
	rate  rate.Limit
	burst int
}

// quic-go gives an unfinished handshake up after 5s of silence and after 10s in any
// case, so spoofed Initials hold at most about 10*100+200 of them.
var defaultQUICRetryLimits = quicRetryLimits{rate: 100, burst: 200}

// verifySourceAddress is quic.Transport.VerifySourceAddress: whether the client at
// addr, which brought no valid token, must validate its address first.
func (s *Server) verifySourceAddress() func(net.Addr) bool {
	lim := s.quicRetryLimits
	if lim == (quicRetryLimits{}) {
		lim = defaultQUICRetryLimits
	}
	l := rate.NewLimiter(lim.rate, lim.burst)
	return func(addr net.Addr) bool {
		if l.Allow() {
			return false
		}
		s.connStat.IncrementQuicRetriesTotal()
		s.connTracker.QUICRetry(addr)
		return true
	}
}
