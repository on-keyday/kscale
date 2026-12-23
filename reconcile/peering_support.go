// Package reconcile — peering_support holds the hand-written runtime shared by the
// generated membership-driven peering controllers (peering_gen.go): the stat-cache
// accessor interface, the batch->DestEntry extraction and the members' hold. The per-binding loops
// and push helpers are generated from resource.yaml's `peering:` section.
package reconcile

import (
	"cmp"
	"log/slog"
	"slices"
	"time"

	"github.com/on-keyday/kscale/consts"
	"github.com/on-keyday/kscale/peer"
	pbstat "github.com/on-keyday/kscale/protobuf/proto/stat"
	"github.com/on-keyday/kscale/stat"
)

// peeringStartupGrace is how long after a target first appears to a peering
// controller (after a CP start, or the target's reconnect) a push with NO sources
// is held back. Counting from the target, not from the CP start, matters: agents
// can take far longer than the grace to reconnect after a CP restart (~45s in the
// e2e harness), which a CP-start clock would already have used up. The stat cache
// starts empty and fills as nodes stream in; a target whose own stats arrive first would otherwise be
// pushed an empty source set — on a live CP restart the l4lb dest table went
// self-only (no popcache backends) for ~21s until the popcache stats landed
// (notes/bugs/bug_2026_09_25_cp_restart_l4lb_self_only_dests.md). After the grace an
// empty set is pushed as before (all sources really gone). Partial sets are still
// pushed during the grace: they shrink the table but keep serving.
const peeringStartupGrace = 30 * time.Second

// peeringEmptyGrace is how long after a target appeared a push with no source nodes is
// held back. A target that was sent nothing yet may have fronts from before, which
// forward without their agent (agentlessDatapath): those get the time that a member the
// control plane remembers gets. After it the empty set is pushed, so that a target that
// was away when its last front stopped does not keep it.
func peeringEmptyGrace(sourceType string, mgr *stat.DestManager) time.Duration {
	if mgr == nil && agentlessDatapath[sourceType] {
		return peeringHold
	}
	return peeringStartupGrace
}

// DestStatSource is the per-node stat snapshot the peering reconcile reads
// (satisfied by service/stats.Cache; an interface to avoid the import).
type DestStatSource interface {
	Get(commonName string) *pbstat.StatBatch
}

// destFromBatch merges a node's StatBatch (NetworkSpec rides the base entry,
// CdnAppRealtime a separate per-dp entry) into the single Stats the membership
// gate reads, then extracts its DestEntry.
func destFromBatch(batch *pbstat.StatBatch) (stat.DestEntry, error) {
	merged := &pbstat.Stats{}
	for _, s := range batch.Stats {
		if s.NetworkSpec != nil {
			merged.NetworkSpec = s.NetworkSpec
		}
		if s.CdnAppRealtime != nil {
			merged.CdnAppRealtime = s.CdnAppRealtime
		}
	}
	return stat.GetDestEntryFromStat(merged)
}

// peeringHold is how long a member whose datapath runs on without its agent
// (agentlessDatapath) stays in the peering after it last passed the membership gate.
// It has to cover an agent's restart, and a repair by hand of one that does not come
// back; what an l4lb forwards meanwhile is lost at the nodes without their tunnel to it.
// The price is small: for this long after an l4lb is gone, the nodes still decapsulate
// packets from its address. (memberHold, 20s, is short because a pool member that died
// is sent connections.)
const peeringHold = 10 * time.Minute

// peeringMembers gives a peering controller the entries of its nodes: those that pass
// the membership gate and, for an agentlessDatapath, those that did less than
// peeringHold ago. Not connected, not reporting yet, not started yet or a failed start
// all leave the program of the earlier agent forwarding. A node that reports Stopped
// has taken it off and goes at once.
//
// Not safe for concurrent use: the controller's lock guards it.
type peeringMembers struct {
	cache  DestStatSource
	logger *slog.Logger
	now    func() time.Time
	last   map[string]peeringMember // by CommonName; agentlessDatapath only
}

type peeringMember struct {
	dpType string
	entry  stat.DestEntry
	at     time.Time // when it last passed the gate
}

func newPeeringMembers(cache DestStatSource, logger *slog.Logger) *peeringMembers {
	return &peeringMembers{cache: cache, logger: logger, now: time.Now, last: map[string]peeringMember{}}
}

// entry returns cn's entry, or why it has none.
func (m *peeringMembers) entry(dpType, cn string) (stat.DestEntry, error) {
	e, _, err := m.lookup(dpType, cn)
	return e, err
}

func (m *peeringMembers) lookup(dpType, cn string) (e stat.DestEntry, held bool, err error) {
	batch := m.cache.Get(cn)
	e, err = destFromBatch(batch)
	if err == nil {
		if agentlessDatapath[dpType] {
			m.last[cn] = peeringMember{dpType: dpType, entry: e, at: m.now()}
		}
		return e, false, nil
	}
	l, ok := m.last[cn]
	if !ok {
		return e, false, err
	}
	if reportsStopped(batch) || m.now().Sub(l.at) >= peeringHold {
		delete(m.last, cn)
		m.logger.Info("peering: member dropped", "node", cn, "last_running", l.at, "reason", err)
		return e, false, err
	}
	return l.entry, true, nil
}

// entries returns the entries of the dpType nodes, sorted by ServerID: the connected
// ones and those held. A held one gives way to a node that has its address now.
func (m *peeringMembers) entries(dpType string, connected []*peer.Peer) []stat.DestEntry {
	cns := map[string]bool{}
	for _, p := range connected {
		cns[p.CommonName()] = true
	}
	for cn, l := range m.last {
		if l.dpType == dpType {
			cns[cn] = true
		}
	}
	var out []stat.DestEntry
	held := map[string]stat.DestEntry{}
	for cn := range cns {
		e, isHeld, err := m.lookup(dpType, cn)
		switch {
		case err != nil:
			if err != stat.ErrNoBoundInterface {
				m.logger.Debug("peering: skip source node", "node", cn, "error", err)
			}
		case isHeld:
			held[cn] = e
		default:
			out = append(out, e)
		}
	}
	live := len(out)
	for cn, h := range held {
		if slices.ContainsFunc(out[:live], func(e stat.DestEntry) bool {
			return e.IPAddr == h.IPAddr || e.HardwareAddr.String() == h.HardwareAddr.String()
		}) {
			delete(m.last, cn) // or it would come back while that node's agent restarts
			continue
		}
		out = append(out, h)
	}
	slices.SortFunc(out, func(a, b stat.DestEntry) int { return cmp.Compare(a.ServerID, b.ServerID) })
	return out
}

func reportsStopped(batch *pbstat.StatBatch) bool {
	return slices.ContainsFunc(batch.Stats, func(s *pbstat.Stats) bool {
		return s.CdnAppRealtime != nil && s.CdnAppRealtime.Appstat != nil &&
			consts.AppStatus(*s.CdnAppRealtime.Appstat) == consts.AppStatusStopped
	})
}
