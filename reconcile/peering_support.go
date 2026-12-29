// Package reconcile — peering_support holds the hand-written runtime shared by the
// generated membership-driven peering controllers (peering_gen.go): the stat-cache
// accessor interface, the batch->DestEntry extraction and the members' hold. The per-binding loops
// and push helpers are generated from resource.yaml's `peering:` section.
package reconcile

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/on-keyday/kscale/consts"
	"github.com/on-keyday/kscale/internal/privfile"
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
// is sent connections.) A start of the control plane begins it anew (peeringMembersPath).
const peeringHold = 10 * time.Minute

// peeringMaxAge is how long ago a member may have last passed the gate for a control plane
// that starts to hold it: after a long stop, or from an old copy of the data directory, its
// address may be another machine's by now. Generous, because an l4lb forwards on however
// long the control plane is away, and dropping one that does costs its traffic. The agents
// restore the same fronts for as long (their --restore-max-age).
const peeringMaxAge = 7 * 24 * time.Hour

// peeringSeenRefresh is how far the time a member was last seen may be behind in the file.
const peeringSeenRefresh = time.Hour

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
	// leaving is since when the nodes report that they are leaving, by CommonName.
	leaving map[string]time.Time

	path       string                 // where last outlives the control plane ("": it does not)
	saved      map[string]savedMember // what path has (nil: nothing usable)
	saveFailed bool
}

type peeringMember struct {
	dpType string
	entry  stat.DestEntry
	at     time.Time // the start of its hold: when it last passed the gate, or the start of the control plane
	seen   time.Time // when it last passed the gate (zero: the file does not say)
}

func newPeeringMembers(cache DestStatSource, path string, logger *slog.Logger) *peeringMembers {
	m := &peeringMembers{cache: cache, logger: logger, now: time.Now, last: map[string]peeringMember{}, leaving: map[string]time.Time{}, path: path}
	m.load()
	return m
}

// peeringMembersPath is the file in the control plane's data directory with the members
// of a peering whose sources are held (agentlessDatapath). Without it a restarted control
// plane knows only the sources that have reported since, and the first set it sends takes
// the others away from the targets: net deletes their tunnels, workload stops
// taking their packets, although they forward. "" for the other peerings, and without a dir.
func peeringMembersPath(dir, source, target string) string {
	if dir == "" || !agentlessDatapath[source] {
		return ""
	}
	return filepath.Join(dir, "peering."+source+"-"+target+".json")
}

// savedPeering is the content of that file: observed state, which the agents report
// again. A file that is lost or refused costs what is described above, nothing more.
type savedPeering struct {
	Version int                    `json:"version"`
	Members map[string]savedMember `json:"members"` // by CommonName
}

type savedMember struct {
	DpType   string     `json:"dp_type"`
	ServerID uint32     `json:"server_id"`
	MAC      string     `json:"mac"`
	IP       netip.Addr `json:"ip"`
	// SeenAt is when it last passed the gate, up to peeringSeenRefresh behind. Of each
	// member, not of the file: control planes that restart again and again must not keep one
	// alive that none of them has seen. nil in a file from before this field: accepted.
	SeenAt *time.Time `json:"seen_at,omitempty"`
}

const savedPeeringVersion = 1

func (m *peeringMembers) load() {
	if m.path == "" {
		return
	}
	privfile.RemoveTemps(m.path)
	f, err := privfile.Open(m.path)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	var raw []byte
	if err == nil {
		raw, err = io.ReadAll(f)
		f.Close()
	}
	var s savedPeering
	if err == nil {
		err = json.Unmarshal(raw, &s)
	}
	if err == nil && s.Version != savedPeeringVersion {
		err = fmt.Errorf("version %d, want %d", s.Version, savedPeeringVersion)
	}
	if err != nil {
		m.logger.Warn("peering: the members from before the restart are not known", "path", m.path, "error", err)
		return
	}
	m.saved = s.Members
	for cn, e := range s.Members {
		mac, err := net.ParseMAC(e.MAC)
		if err != nil || !e.IP.IsValid() || e.ServerID == 0 {
			m.logger.Warn("peering: a member from before the restart is unusable", "path", m.path, "node", cn, "member", e)
			continue
		}
		now, seen := m.now(), time.Time{}
		if e.SeenAt != nil {
			seen = *e.SeenAt
			// A time ahead of now says that a clock is or was wrong, not that the member is
			// old: it is held, as one of unknown age.
			if age := now.Sub(seen); age > peeringMaxAge {
				m.logger.Warn("peering: a member from before the restart was last seen too long ago; not held", "path", m.path, "node", cn, "seen_at", seen, "age", age.Round(time.Second), "limit", peeringMaxAge)
				continue
			}
		}
		// Held from now on: its agent has had no control plane to report to.
		m.last[cn] = peeringMember{dpType: e.DpType, entry: stat.DestEntry{ServerID: e.ServerID, HardwareAddr: mac, IPAddr: e.IP}, at: now, seen: seen}
	}
}

// save writes last if its members or their addresses changed, or the file is
// peeringSeenRefresh behind on when one was seen. One that fails is tried again with the
// next pass.
func (m *peeringMembers) save() {
	if m.path == "" {
		return
	}
	s := savedPeering{Version: savedPeeringVersion, Members: map[string]savedMember{}}
	for cn, l := range m.last {
		e := savedMember{DpType: l.dpType, ServerID: l.entry.ServerID, MAC: l.entry.HardwareAddr.String(), IP: l.entry.IPAddr}
		if !l.seen.IsZero() {
			seen := l.seen.UTC() // without the monotonic reading, as in the file
			e.SeenAt = &seen
		}
		s.Members[cn] = e
	}
	if maps.EqualFunc(s.Members, m.saved, savedMember.current) {
		return
	}
	raw, err := json.Marshal(s)
	if err == nil {
		err = privfile.WriteDurable(m.path, raw, 0o600)
	}
	if err == nil {
		m.saved, m.saveFailed = s.Members, false
		return
	}
	if !m.saveFailed {
		m.logger.Error("peering: members not saved; a restart of the control plane would forget them", "path", m.path, "error", err)
	}
	m.saveFailed = true
}

// current reports whether saved still does for e.
func (e savedMember) current(saved savedMember) bool {
	a, b := e.SeenAt, saved.SeenAt
	e.SeenAt, saved.SeenAt = nil, nil
	if e != saved || a == nil || b == nil {
		return e == saved && a == b
	}
	return a.Sub(*b).Abs() < peeringSeenRefresh // both ways: the clock may have been set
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
			now := m.now()
			m.last[cn] = peeringMember{dpType: dpType, entry: e, at: now, seen: now}
		}
		return e, false, nil
	}
	l, ok := m.last[cn]
	if !ok {
		return e, false, err
	}
	if reportsStopped(batch) || m.now().Sub(l.at) >= peeringHold {
		delete(m.last, cn)
		m.logger.Info("peering: member dropped", "node", cn, "last_running", l.seen, "reason", err)
		return e, false, err
	}
	return l.entry, true, nil
}

// entries returns the entries of the dpType nodes, sorted by ServerID: the connected
// ones and those held. A held one gives way to a node that has its address now.
// Those that are leaving (their agent was told to stop, and serves on for a moment) are
// left out if another one is not, so that the targets send them nothing when they close.
// If all are, the one that was seen to begin last stays, as the one that likely serves the
// longest. (Those seen in the same pass stay together, as all do after a restart of the
// control plane. One that reconnects while it leaves counts from then.)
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
	var out, leaving []stat.DestEntry
	now := m.now()                  // one for the pass: see above
	since := map[string]time.Time{} // the next m.leaving
	var latest time.Time            // of since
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
		case reportsLeaving(m.cache.Get(cn)):
			at, ok := m.leaving[cn]
			if !ok {
				at = now
			}
			since[cn] = at
			if at.After(latest) {
				latest, leaving = at, nil
			}
			if at.Equal(latest) {
				leaving = append(leaving, e)
			}
		default:
			out = append(out, e)
		}
	}
	m.leaving = since
	if len(out) == 0 {
		out = leaving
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
	m.save()
	return out
}

func reportsLeaving(batch *pbstat.StatBatch) bool {
	return slices.ContainsFunc(batch.Stats, func(s *pbstat.Stats) bool {
		return s.CdnAppRealtime != nil && s.CdnAppRealtime.Leaving != nil && *s.CdnAppRealtime.Leaving
	})
}

func reportsStopped(batch *pbstat.StatBatch) bool {
	return slices.ContainsFunc(batch.Stats, func(s *pbstat.Stats) bool {
		return s.CdnAppRealtime != nil && s.CdnAppRealtime.Appstat != nil &&
			consts.AppStatus(*s.CdnAppRealtime.Appstat) == consts.AppStatusStopped
	})
}
