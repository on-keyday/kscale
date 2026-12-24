package reconcile

import (
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/on-keyday/kscale/bgp/vipadvert"
	"github.com/on-keyday/kscale/consts"
	"github.com/on-keyday/kscale/dpbroker"
	pbstat "github.com/on-keyday/kscale/protobuf/proto/stat"
	"github.com/on-keyday/kscale/service/l4route"
)

// NodeDrains is the nodes in maintenance (expected_node.drained_at, written by
// `node drain` / `node undrain`) and what still sends to them.
//
// Two entrances follow it. The l4_route loop leaves a drained node out of the
// pools of l4_route and net_service (l4route.Resolve), and the bgp_speaker loop
// sets the drain flag of a drained l4lb's session, so it withdraws its VIP
// routes and forwards on; when others stand in for some of the VIPs only, it
// leaves those out of the l4lb's VIPs instead, and the l4lb announces the rest.
// All do so only while another node can take over: a drain is announced, so the
// last node serves until it really goes, instead of ending the service earlier
// than the reboot would. Nothing new is sent to an agent, so an old one follows
// a drain too.
//
// The other entrances stay, and Remaining names them: the popcache ring, DNS
// answers, and VIP traffic a router sends to an l4lb by other means than BGP.
//
// A nil NodeDrains has no node in maintenance.
type NodeDrains struct {
	store NodeRunDesired
	cache l4route.StatSource

	mu    sync.Mutex
	pools map[string][]string // node CN -> why the l4_route loop still sends to it
	all   string              // why the pools may not have followed the last pass ("" = they have)
	seen  drainSet            // the nodes in maintenance the last pass went by
	bgp   map[string]bgpTold  // l4lb CN -> what it has been told
	// others is, per drained l4lb that still has VIPs to announce, why the other
	// l4lbs do not announce those, as they report it.
	others map[string][]string
}

// bgpTold is what the bgp_speaker loop has told an l4lb.
type bgpTold struct {
	why    string   // why it has not been told to withdraw every route ("" = it has, or has no session)
	kept   []string // the VIPs it is to go on announcing for want of another, while in maintenance
	partly bool     // it was told to withdraw the other VIPs
}

// drainSet is the nodes in maintenance at one moment. A pass of the l4_route loop
// goes by one set from start to end, so that what it reports is what it pushed.
type drainSet map[string]string // CommonName -> dp type

func (s drainSet) has(sel string) bool {
	for cn, dpType := range s {
		if dpbroker.MatchSelector(sel, dpType, cn) == 3 {
			return true
		}
	}
	return false
}

// passReadiness is the PortReadiness of one pass, with its drainSet.
type passReadiness struct {
	*PortReadiness
	drained drainSet
}

func (r passReadiness) Drained(sel string) bool { return r.drained.has(sel) }

// drainPoolsNotYet is NodeDrains.all until the l4_route loop has pushed once.
const drainPoolsNotYet = "l4_route: the control plane just started and waits for the pools' nodes: no pool changed yet"

// NewNodeDrains reads the maintenance declarations from store (expected_node).
func NewNodeDrains(store NodeRunDesired, cache l4route.StatSource) *NodeDrains {
	return &NodeDrains{store: store, cache: cache, all: drainPoolsNotYet, bgp: map[string]bgpTold{}, others: map[string][]string{}}
}

// OnChange registers f, called after the set of nodes in maintenance changed (not
// on the store's other changes: `node start` must not wait for f's pushes).
func (d *NodeDrains) OnChange(f func()) {
	if d == nil {
		return
	}
	var mu sync.Mutex
	last := d.set()
	d.store.OnChange(func() {
		mu.Lock()
		now := d.set()
		same := maps.Equal(last, now)
		last = now
		mu.Unlock()
		if !same {
			f()
		}
	})
}

// set is the nodes in maintenance now.
func (d *NodeDrains) set() drainSet {
	if d == nil {
		return nil
	}
	out := drainSet{}
	for _, n := range d.store.Desired() {
		if n.DrainedAt != "" {
			out[n.CommonName] = n.DpType
		}
	}
	return out
}

// awayL4lbs is the l4lbs that are not connected: the declared ones, and those in
// known, the l4lbs of earlier passes (CommonName -> it was declared), which it
// updates. One whose declaration was deleted is gone for good and forgotten; the
// entry that drain made for one nobody declared is no declaration. One in
// maintenance counts too: its XDP program may forward on.
func (d *NodeDrains) awayL4lbs(broker *dpbroker.Broker, known map[string]bool) []string {
	if d == nil {
		return nil
	}
	live, declared := map[string]bool{}, map[string]bool{}
	for _, p := range broker.List("l4lb") {
		live[p.CommonName()] = true
		known[p.CommonName()] = known[p.CommonName()]
	}
	for _, n := range d.store.Desired() {
		if n.DpType != "l4lb" {
			continue
		}
		declared[n.CommonName] = true
		known[n.CommonName] = n.DrainEntryRevision == 0 || n.DrainEntryRevision != n.Revision
	}
	var out []string
	for cn, was := range known {
		switch {
		case live[cn]:
			known[cn] = was && declared[cn]
		case was && !declared[cn]:
			delete(known, cn)
		default:
			out = append(out, cn)
		}
	}
	slices.Sort(out)
	return out
}

// Drained reports whether sel (a CommonName, or a selector of one node) names a
// node in maintenance.
func (d *NodeDrains) Drained(sel string) bool {
	return d.set().has(sel)
}

// setPools records the state of a pass of the l4_route loop that goes by seen:
// what it could not take drained nodes out of, and why the l4lbs may not have its
// pools (while it pushes, or when a push failed).
func (d *NodeDrains) setPools(seen drainSet, pools map[string][]string, all string) {
	if d == nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.seen, d.pools, d.all = seen, pools, all
}

const (
	bgpNotTold  = "the push of its session is under way or failed: it may not have withdrawn"
	bgpAnnounce = "not told to withdraw (just drained, or no other l4lb out of maintenance announces its VIPs)"
)

// setBgp records what the l4lb cn has been told.
func (d *NodeDrains) setBgp(cn string, told bgpTold) {
	if d == nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.bgp[cn] = told
}

// setOthers records why the other l4lbs do not stand in for the drained cn.
func (d *NodeDrains) setOthers(cn string, why []string) {
	if d == nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.others[cn] = why
}

// Remaining is what still sends to the drained node cn, one line per entrance
// with the reason. It reads the node's last stats, so what the node itself does
// (its BGP session, whether it runs) lags by a few seconds.
//
// It says when a node may be rebooted, so what is not known to have happened
// remains: the pools until a pass that went by this node's maintenance has reached
// every l4lb, and the BGP routes until the l4lb took the push to withdraw them and
// says, over an established session, that it did. A VIP only this l4lb announces
// remains until another one announces it or the node goes: the line names what
// keeps the others from it. An l4lb this control plane has
// neither a declaration of nor seen since it started is not known here.
func (d *NodeDrains) Remaining(cn, dpType string) []string {
	if d == nil {
		return nil
	}
	var out []string
	d.mu.Lock()
	if dpType != "l4lb" && dpType != "dns" && dpType != "router" { // those are no pool members
		if d.all != "" {
			out = append(out, d.all)
		} else if _, ok := d.seen[cn]; !ok {
			out = append(out, "l4_route: just drained: the pools have not followed yet")
		}
	}
	out = append(out, d.pools[cn]...)
	told, pushed := d.bgp[cn]
	if !pushed {
		told.why = bgpNotTold
	}
	others := ""
	if why := d.others[cn]; len(why) > 0 {
		others = "; " + strings.Join(why, "; ")
	}
	d.mu.Unlock()

	var bgp *pbstat.BgpStat
	reported, app := false, consts.AppStatusUnknown
	if batch := d.cache.Get(cn); batch != nil {
		for _, s := range batch.Stats {
			if s == nil {
				continue
			}
			reported = true
			if s.CdnAppRealtime != nil && s.CdnAppRealtime.Appstat != nil {
				app = consts.AppStatus(*s.CdnAppRealtime.Appstat)
			}
			if s.Bgp != nil {
				bgp = s.Bgp
			}
		}
	}
	// Only a node that is stopped on purpose serves nothing: one that is not running
	// for another reason (its agent just restarted) is about to be started.
	stopped := false
	switch d.desiredRun(cn) {
	case RunStateStopped:
		stopped = reported && app != consts.AppStatusRunning && app != consts.AppStatusUnknown
	case "":
		stopped = app == consts.AppStatusStopped
	}
	switch dpType {
	case "l4lb":
		vips := announcedVIPs(d.cache, cn)
		switch {
		case !reported:
			out = append(out, "bgp_speaker: the node reports nothing (away, or just connected): what it announces is not known")
		case len(vips) > 0:
			out = append(out, "bgp_speaker: still announces "+strings.Join(slices.Sorted(maps.Keys(vips)), ", ")+
				" (just drained, or no other l4lb out of maintenance announces them"+others+")")
		case bgp == nil:
			if !stopped {
				out = append(out, "vip: no BGP session: a route to this node that the router has by other means stays")
			}
		case !strings.HasPrefix(bgp.BgpSession, "established"):
			// Nothing announced, but nothing withdrawn either: under graceful restart
			// the router keeps the routes of a session that dropped.
			out = append(out, "bgp_speaker: the session is not established ("+bgp.BgpSession+"): the router may still have the node's routes")
		case stopped:
		case strings.Contains(bgp.BgpSession, vipadvert.SessionHoldsRoutes):
			out = append(out, "bgp_speaker: "+vipadvert.SessionHoldsRoutes+" of its agent (at most the restart time)")
		case len(told.kept) > 0 && leavesOutOnly(bgp, told.kept):
			// It has none of them, and says that it cannot: nothing to wait for.
		case told.partly:
			out = append(out, "bgp_speaker: told to withdraw all but "+strings.Join(told.kept, ", ")+
				" (no other l4lb out of maintenance announces them"+others+"); the node has not reported that it did")
		case told.why != "":
			out = append(out, "bgp_speaker: "+told.why)
		case !leftOutDrained(bgp):
			out = append(out, "bgp_speaker: told to withdraw; the node has not reported that it did")
		}
	case "popcache":
		if !stopped {
			out = append(out, "popcache ring: not covered by drain (node stop takes the node out)")
		}
	case "dns":
		if !stopped {
			out = append(out, "dns: queries to this node are not covered by drain")
		}
	}
	return out
}

// leftOutDrained reports whether the node says it announces nothing because it is
// drained, or has no VIP to announce.
func leftOutDrained(b *pbstat.BgpStat) bool {
	return b.BgpLeftOut == nil || len(b.BgpLeftOut.Items) == 0 ||
		slices.ContainsFunc(b.BgpLeftOut.Items, func(s string) bool { return strings.Contains(s, vipadvert.ReasonDrained) })
}

// leavesOutOnly reports whether the node, told to announce kept alone, says that
// it can announce none of them, and nothing about any other VIP (which would be
// from before it was told). Then a node that announces nothing has withdrawn all
// it had.
func leavesOutOnly(b *pbstat.BgpStat, kept []string) bool {
	if b.BgpLeftOut == nil {
		return false
	}
	items := b.BgpLeftOut.Items
	return !slices.ContainsFunc(kept, func(v string) bool { return len(leftOutOf(items, v)) == 0 }) &&
		!slices.ContainsFunc(items, func(s string) bool {
			return !slices.ContainsFunc(kept, func(v string) bool { return len(leftOutOf([]string{s}, v)) > 0 })
		})
}

// leftOutOf is the entries of items (BgpLeftOut) that say why vip in particular is
// not announced.
func leftOutOf(items []string, vip string) []string {
	a, err := netip.ParseAddr(vip)
	if err != nil {
		return nil
	}
	var out []string
	for _, s := range items {
		if vipadvert.LeavesOut(s, a) {
			out = append(out, s)
		}
	}
	return out
}

func (d *NodeDrains) desiredRun(cn string) string {
	for _, n := range d.store.Desired() {
		if n.CommonName == cn {
			return n.DesiredRun
		}
	}
	return ""
}

func (d *NodeDrains) statCache() l4route.StatSource {
	if d == nil {
		return nil
	}
	return d.cache
}

// announcedVIPs is the prefixes the l4lb cn reports it announces over BGP.
func announcedVIPs(cache l4route.StatSource, cn string) map[string]bool {
	if cache == nil {
		return nil
	}
	batch := cache.Get(cn)
	if batch == nil {
		return nil
	}
	out := map[string]bool{}
	for _, s := range batch.Stats {
		if s == nil || s.Bgp == nil || s.Bgp.BgpAnnounced == nil {
			continue
		}
		for _, p := range s.Bgp.BgpAnnounced.Items {
			out[p] = true
		}
	}
	return out
}

// bgpDrain decides, for the bgp_speaker loop (under its lock), which routes a
// drained l4lb withdraws.
type bgpDrain struct {
	drains *NodeDrains
	now    func() time.Time
	// holdUntil is the end of the startup hold: until then a drained node that no
	// other can stand in for as far as is known (the others may not have
	// reconnected) gets no push, and keeps the session it has.
	holdUntil time.Time
	covered   map[string]map[string]time.Time // drained CN -> VIP -> when another last stood in for it
	// last is, per l4lb, the prefixes it has reported to announce since it was first
	// seen out of maintenance (never empty). A report with fewer takes none away: a
	// restarted agent announces one family before the other. What a node reports that
	// was in maintenance from the start is no such set: it may have been told to
	// withdraw the others, by a control plane before this one.
	last map[string]map[string]bool
}

func newBgpDrain(drains *NodeDrains, startupGrace time.Duration, now func() time.Time) *bgpDrain {
	return &bgpDrain{drains: drains, now: now, holdUntil: now().Add(startupGrace), covered: map[string]map[string]time.Time{}, last: map[string]map[string]bool{}}
}

// decide returns whether cn, one of the connected l4lbs, is to withdraw all its
// routes for maintenance; if not, keep is the VIPs it is to announce, all of vips
// or fewer. With wait this is not known yet.
//
// A drained l4lb withdraws each VIP that another l4lb, not in maintenance, reports
// to announce, and keeps the others: a VIP nobody else can announce (an IPv6 one,
// when the other nodes have no IPv6 address, say) neither loses its last route nor
// holds the rest back. It keeps only VIPs it has announced, as far as that is known
// (its own withdrawal, or a session that is down, does not make them fewer). When
// it is not known, that is every VIP: the l4lb itself then announces what it can
// and says why not the rest (Remaining). It takes a VIP back when no other has
// announced it for memberHold: an agent that reconnects has no stats for a moment
// while its routes stay.
func (b *bgpDrain) decide(cn string, l4lbs, vips []string) (withdraw bool, keep []string, wait bool) {
	drained := b.drains.Drained(cn)
	last, known := b.last[cn]
	if a := announcedVIPs(b.drains.statCache(), cn); len(a) > 0 {
		if known {
			maps.Copy(last, a)
		} else if !drained {
			b.last[cn] = a
		}
	}
	if !drained {
		delete(b.covered, cn)
		b.drains.setOthers(cn, nil)
		return false, vips, false
	}
	now := b.now()
	others := map[string]bool{}
	for _, o := range l4lbs {
		if o != cn && !b.drains.Drained(o) {
			maps.Copy(others, announcedVIPs(b.drains.cache, o))
		}
	}
	covered := b.covered[cn]
	if covered == nil {
		covered = map[string]time.Time{}
		b.covered[cn] = covered
	}
	some := false // another stands in for one of vips
	for _, v := range vips {
		a, err := netip.ParseAddr(v)
		if err != nil {
			continue // never announced
		}
		if _, ok := vipadvert.FamilyOf(a); !ok {
			continue // likewise
		}
		p := netip.PrefixFrom(a, a.BitLen()).String()
		if others[p] {
			covered[v] = now
		}
		if at, was := covered[v]; was && now.Before(at.Add(memberHold)) {
			some = true
		} else if !known || last[p] {
			keep = append(keep, v)
		}
	}
	b.drains.setOthers(cn, b.whyNotOthers(cn, l4lbs, keep))
	if some && len(keep) == 0 {
		return true, nil, false
	}
	if !some {
		keep = vips
	}
	return false, keep, now.Before(b.holdUntil)
}

// whyNotOthers is what the l4lbs that could stand in for cn report about why they do
// not announce vips.
func (b *bgpDrain) whyNotOthers(cn string, l4lbs, vips []string) []string {
	var out []string
	for _, o := range l4lbs {
		if o == cn || b.drains.Drained(o) {
			continue
		}
		batch := b.drains.cache.Get(o)
		if batch == nil {
			continue
		}
		for _, s := range batch.Stats {
			if s == nil || s.Bgp == nil || s.Bgp.BgpLeftOut == nil {
				continue
			}
			for _, v := range vips {
				for _, why := range leftOutOf(s.Bgp.BgpLeftOut.Items, v) {
					if line := o + ": " + why; !slices.Contains(out, line) {
						out = append(out, line)
					}
				}
			}
		}
	}
	return out
}

// poolDrainNotes collects, over one pass of the l4_route loop, the drained nodes
// still in a pool.
type poolDrainNotes map[string][]string

func (n poolDrainNotes) add(name, port string, t l4route.Target) {
	for _, m := range t.DrainKept {
		n[m.Node] = append(n[m.Node], fmt.Sprintf("%s (%s): no other node of the pool is ready", name, port))
	}
}

// log says once per change which drained nodes a pass still sends to.
func (n poolDrainNotes) log(last *string, logger *slog.Logger) {
	var b strings.Builder
	for _, cn := range slices.Sorted(maps.Keys(n)) {
		fmt.Fprintf(&b, "%s: %s; ", cn, strings.Join(n[cn], ", "))
	}
	if s := b.String(); s != *last {
		*last = s
		if s != "" {
			logger.Warn("reconcile l4_route: still sending to nodes in maintenance", "nodes", s)
		}
	}
}
