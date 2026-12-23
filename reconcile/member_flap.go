package reconcile

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/on-keyday/kscale/service/l4route"
)

const (
	// memberHold is how long a pool member stays at its last address after its node
	// stopped resolving (its agent is not connected, or reports no address). An
	// agent that lost its connection waits 5 s before it connects again, and its
	// address comes with its first stats after that. The price: a node that died is
	// sent its share of the new connections for this much longer after its
	// connection timed out (the control plane cannot tell the two apart).
	memberHold = 20 * time.Second
	// memberSettle is how long a member that had been left out must resolve before
	// it takes connections again beside a ready one.
	memberSettle = portReadinessSettle
)

// agentlessDatapath are the dp types whose datapath runs on without the agent, so
// that a lost connection to the agent says nothing about it: workload's programs and
// flow tables are pinned (--netdp-pin-dir; without it the pods are fenced while the
// agent is down, which the control plane does not know) and its containers are the
// runtime's, net's tunnels and VIP are the kernel's, l4lb's program hangs on a pinned
// link. A popcache or dns agent is the
// service itself: gone with it.
var agentlessDatapath = map[string]bool{"workload": true, "net": true, "l4lb": true}

// memberSeen is what the l4_route loop knows of one node selector of a route.
type memberSeen struct {
	member  l4route.Member // what it last resolved to
	outAt   time.Time      // when it was first seen not to resolve (zero: it resolves)
	inPool  bool           // it was in the pool of some port at outAt
	readyAt time.Time      // it came back and has settled then (zero: never left out)
}

// held reports whether the member stays although it does not resolve now. One that
// was in no pool (its container is down, or it was settling) has nothing to keep.
func (s memberSeen) held(now time.Time) bool {
	_, rest, _ := strings.Cut(s.member.Node, ".")
	dpType, _, _ := strings.Cut(rest, ".")
	return s.inPool && agentlessDatapath[dpType] && now.Before(s.outAt.Add(memberHold))
}

// Resolved implements l4route.Readiness. A member seen for the first time (a new
// declaration, a control plane that just started) needs no settling.
func (r *PortReadiness) Resolved(sel string, m l4route.Member) (settling string) {
	if r == nil {
		return ""
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	s := r.members[sel]
	if !s.outAt.IsZero() && !s.held(now) {
		s.readyAt = now.Add(memberSettle)
	}
	s.member, s.outAt = m, time.Time{}
	r.members[sel] = s
	if now.Before(s.readyAt) {
		return fmt.Sprintf("node %s came back less than %v ago", m.Node, memberSettle)
	}
	return ""
}

// Unresolved implements l4route.Readiness.
func (r *PortReadiness) Unresolved(sel string) (l4route.Member, bool) {
	if r == nil {
		return l4route.Member{}, false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	s, ok := r.members[sel]
	if !ok {
		return l4route.Member{}, false
	}
	if s.outAt.IsZero() {
		s.outAt, s.inPool = r.now(), false
		for _, pool := range r.pools {
			s.inPool = s.inPool || slices.Contains(pool, s.member.Dest.IPAddr)
		}
		r.members[sel] = s
	}
	return s.member, s.held(r.now())
}

// forgetMembers drops the selectors no route names any more.
func (r *PortReadiness) forgetMembers(named map[string]bool) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for sel := range r.members {
		if !named[sel] {
			delete(r.members, sel)
		}
	}
}
