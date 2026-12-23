package edge

import (
	"cmp"
	"context"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/tetratelabs/wazero/api"
)

// Source verdicts ("kscale.block_source"): a module asks that the address which
// sent it the current request be blocked for a while. The control plane reads the
// verdicts of every node, checks them against its own rules and has the l4lbs
// drop the addresses in XDP (service/sourceblock/verdict.go). Nothing on this
// node drops them, and the request goes on as the module routes it.
//
// The rest of what a request carries is data the host never acts on. This is the
// one thing about a request that leaves the node as an instruction, so a module
// does not get to name the address: it is the peer address of the connection, and
// only once that is known to be able to receive packets. Only a module declared
// with can_block_sources may ask.

const (
	// MaxSourceVerdicts bounds what a node holds. A full table refuses new
	// addresses rather than dropping one, so that a sender with many addresses
	// cannot free the first ones. The control plane takes no more from a node.
	MaxSourceVerdicts = 128
	// MaxSourceVerdictsPerClient bounds the addresses of one ClientKey among them:
	// an IPv6 host has a /64 to send from.
	MaxSourceVerdictsPerClient = 8
	// MaxSourceVerdictTTL is the longest a verdict holds; a longer one is cut to it.
	MaxSourceVerdictTTL     = time.Hour
	defaultSourceVerdictTTL = 10 * time.Minute
	// MaxSourceVerdictReason: a longer reason is cut.
	MaxSourceVerdictReason = 128
)

// SourceVerdict is one address a module asked to block.
type SourceVerdict struct {
	Addr     netip.Addr
	Expires  time.Time
	ModuleID uint32
	Reason   string
}

type sourceVerdicts struct {
	now func() time.Time
	// allowed reports whether a module is registered now and may ask. It is called
	// with mu held, so that dropModule, which comes after the registration changed,
	// leaves nothing a request still running could put back.
	allowed func(moduleID uint32) bool

	mu sync.Mutex
	m  map[netip.Addr]SourceVerdict
}

func newSourceVerdicts(allowed func(uint32) bool) *sourceVerdicts {
	return &sourceVerdicts{now: time.Now, allowed: allowed, m: make(map[netip.Addr]SourceVerdict)}
}

// add records a verdict and reports whether it is held. A verdict on an address
// already held replaces it unless it would end earlier.
func (s *sourceVerdicts) add(addr netip.Addr, moduleID uint32, ttl time.Duration, reason string) bool {
	addr = addr.Unmap().WithZone("")
	if !addr.IsValid() {
		return false
	}
	if ttl <= 0 {
		ttl = defaultSourceVerdictTTL
	}
	if len(reason) > MaxSourceVerdictReason {
		reason = reason[:MaxSourceVerdictReason]
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.allowed(moduleID) {
		return false
	}
	now := s.now()
	s.dropExpired(now)
	v := SourceVerdict{Addr: addr, Expires: now.Add(min(ttl, MaxSourceVerdictTTL)), ModuleID: moduleID, Reason: strings.ToValidUTF8(reason, "?")}
	if old, ok := s.m[addr]; ok {
		if v.Expires.After(old.Expires) {
			s.m[addr] = v
		}
		return true
	}
	if len(s.m) >= MaxSourceVerdicts {
		return false
	}
	client, same := ClientKey(addr), 0
	for a := range s.m {
		if ClientKey(a) == client {
			same++
		}
	}
	if same >= MaxSourceVerdictsPerClient {
		return false
	}
	s.m[addr] = v
	return true
}

func (s *sourceVerdicts) dropExpired(now time.Time) {
	for a, v := range s.m {
		if !v.Expires.After(now) {
			delete(s.m, a)
		}
	}
}

// dropModule forgets what a module asked for, once it is off the node or lost the
// permission. A new binary under the same declaration keeps its verdicts.
func (s *sourceVerdicts) dropModule(id uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for a, v := range s.m {
		if v.ModuleID == id {
			delete(s.m, a)
		}
	}
}

// list returns the verdicts in force, the one that ends first in front.
func (s *sourceVerdicts) list() []SourceVerdict {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dropExpired(s.now())
	out := make([]SourceVerdict, 0, len(s.m))
	for _, v := range s.m {
		out = append(out, v)
	}
	slices.SortFunc(out, func(a, b SourceVerdict) int {
		return cmp.Or(a.Expires.Compare(b.Expires), a.Addr.Compare(b.Addr))
	})
	return out
}

func (r *edgeComputing) SourceVerdicts() []SourceVerdict { return r.verdicts.list() }

// hostBlockSource is the "kscale.block_source" host function:
// block_source(ttl_ms, reason_ptr, reason_size) -> 1 if the node holds the
// verdict, 0 if not (the module may not, too many verdicts, an unproven address).
// ttl_ms 0 = the default. 1 does not say that the control plane accepts it.
func (r *edgeComputing) hostBlockSource(c context.Context, mod api.Module, ttlMs, reasonPtr, reasonSize uint32) uint32 {
	h, ok := r.handleFromCtx(c)
	if !ok {
		return 0
	}
	var addr netip.Addr
	var moduleID uint32
	h.withLock(func(h *HandleContext) error {
		moduleID = h.moduleID
		if h.req == nil || h.rawReq == nil {
			return nil
		}
		// A TCP peer has completed its handshake. A QUIC one has when TLS has; an
		// earlier (0-RTT) request may come from a forged address (RFC 9000, 8.1).
		if h.rawReq.ProtoMajor >= 3 && (h.rawReq.TLS == nil || !h.rawReq.TLS.HandshakeComplete) {
			return nil
		}
		addr, _ = addressToAddr(&h.req.Remote.Addr)
		return nil
	})
	reason, ok := mod.Memory().Read(reasonPtr, min(reasonSize, MaxSourceVerdictReason))
	if !ok {
		r.logger.Error("block_source: failed to read the reason", "ptr", reasonPtr, "size", reasonSize)
		return 0
	}
	if !r.verdicts.add(addr, moduleID, time.Duration(ttlMs)*time.Millisecond, string(reason)) {
		return 0
	}
	return 1
}
