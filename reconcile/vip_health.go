package reconcile

import (
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/on-keyday/kscale/consts"
	"github.com/on-keyday/kscale/dpbroker"
	"github.com/on-keyday/kscale/service/l4route"
)

const (
	// vipHealthHold is how long a VIP must go without an l4lb that serves it before
	// the dns nodes stop answering with it, and be served again before they resume. An
	// l4lb whose agent restarts forwards on meanwhile, unseen. The TTL of the built-in
	// server is as long: clients do not follow a shorter outage anyway.
	vipHealthHold = 60 * time.Second
	// vipHealthTick is how often the l4lbs' stats, sent every 2s, are looked at.
	vipHealthTick = 5 * time.Second
)

// VipHealth decides which of the desired VIPs the dns nodes answer with: those that
// an l4lb serves, as the l4lbs' own stats say. An l4lb serves a VIP if its balancer
// runs, has the VIP programmed (it holds one per address family), and, where a BGP
// session is declared for it, announces the VIP's route.
//
// What is not seen may serve all the same (an l4lb forwards on without its agent,
// and a router may have a static route), so a VIP is withheld only while another one
// is seen to be served, for clients to go to. With none served all are answered with:
// to leave the name without an address helps nobody.
//
// Only the VIPs are judged, never the nameservers or their addresses: these have to
// match the delegation in the parent zone. IPv6 VIPs are not judged either, as the
// dns nodes do not publish them.
type VipHealth struct {
	cache  l4route.StatSource
	l4lbs  func() []string // the connected ones' CommonNames
	logger *slog.Logger
	now    func() time.Time
	hold   time.Duration
	tick   time.Duration

	mu      sync.Mutex
	started bool
	vips    map[string]*vipSeen // the desired IPv4 ones
}

type vipSeen struct {
	// restored: desired before the control plane started. Until it was seen served or
	// the l4lbs had the time to connect, nothing is known of it.
	restored bool
	served   bool      // by some l4lb, when last looked at
	servedAt time.Time // when last seen served; before that, when it became known
	since    time.Time // served without a gap since (only while served)
	withheld bool
	why      string // it is not served
}

// NewVipHealth reads what the l4lbs connected to broker report from cache.
func NewVipHealth(cache l4route.StatSource, broker *dpbroker.Broker, logger *slog.Logger) *VipHealth {
	return &VipHealth{
		cache: cache, logger: logger, now: time.Now, hold: vipHealthHold, tick: vipHealthTick, vips: map[string]*vipSeen{},
		l4lbs: func() (out []string) {
			for _, p := range broker.List("l4lb") {
				out = append(out, p.CommonName())
			}
			return out
		},
	}
}

// Withheld returns why the dns nodes are told not to answer with vip, "" if they are
// not told so.
func (h *VipHealth) Withheld(vip string) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	v := h.vips[vip]
	switch {
	case v == nil || !v.withheld:
		return ""
	case v.served:
		return fmt.Sprintf("served again since %s; the dns nodes answer with it after %v of that", v.since.UTC().Format(time.RFC3339), h.hold)
	}
	return v.why
}

// split looks at the l4lbs and splits the desired VIPs. One of which nothing is known
// yet is in neither list: a dns node leaves it as it is, published or not.
func (h *VipHealth) split(desired []string) (publish, withhold []string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.now()
	first := !h.started
	h.started = true

	seen := map[string]*vipSeen{}
	nodes := h.l4lbs()
	slices.Sort(nodes)
	anyServed := false
	for _, s := range desired {
		a, err := netip.ParseAddr(s)
		if err != nil || !a.Unmap().Is4() {
			continue
		}
		v := h.vips[s]
		if v == nil {
			v = &vipSeen{restored: first, servedAt: now}
		}
		seen[s] = v
		was := v.served
		v.why = h.notServed(a.Unmap(), nodes)
		if v.served = v.why == ""; v.served {
			if !was {
				v.since = now
			}
			v.servedAt, v.restored = now, false
			anyServed = true
		}
	}
	h.vips = seen

	expired := func(v *vipSeen) bool { return now.Sub(v.servedAt) >= h.hold }
	before := map[string]bool{}
	answered, held := false, false // with a VIP that is served; with one that may be
	for s, v := range seen {
		before[s] = v.withheld
		switch {
		case !anyServed: // no evidence for a change
		case v.served:
			v.withheld = v.withheld && now.Sub(v.since) < h.hold
		case expired(v):
			v.withheld = true
		}
		answered = answered || v.served && !v.withheld
		held = held || !v.withheld && !expired(v)
	}
	for _, v := range seen {
		// The only ones that are served do not wait to settle.
		if anyServed && !answered && v.served || !anyServed && !held {
			v.withheld = false
		}
	}

	for _, s := range desired {
		v := seen[s]
		switch {
		case v == nil:
			publish = append(publish, s)
		case v.withheld:
			withhold = append(withhold, s)
		case v.restored && !expired(v):
		default:
			publish = append(publish, s)
		}
		if v == nil || v.withheld == before[s] {
			continue
		}
		before[s] = v.withheld
		if v.withheld {
			h.logger.Warn("dns: a VIP is not served; the dns nodes stop answering with it", "vip", s, "reason", v.why)
		} else {
			h.logger.Info("dns: the dns nodes answer with a withheld VIP again", "vip", s, "served", v.served, "any_vip_served", anyServed)
		}
	}
	return publish, withhold
}

// notServed returns why none of the l4lbs nodes serves vip, "" if one does.
func (h *VipHealth) notServed(vip netip.Addr, nodes []string) string {
	if len(nodes) == 0 {
		return "no l4lb is connected"
	}
	var why []string
	for _, cn := range nodes {
		r := h.notServedBy(vip, cn)
		if r == "" {
			return ""
		}
		why = append(why, cn+": "+r)
	}
	return strings.Join(why, "; ")
}

func (h *VipHealth) notServedBy(vip netip.Addr, cn string) string {
	batch := h.cache.Get(cn)
	if batch == nil || len(batch.Stats) == 0 {
		return "no stats yet"
	}
	running, bgp := false, false
	var session string
	var has []string
	for _, s := range batch.Stats {
		if s == nil {
			continue
		}
		if app := s.CdnAppRealtime; app != nil {
			running = running || app.Appstat != nil && consts.AppStatus(*app.Appstat) == consts.AppStatusRunning
			if app.Vip != nil {
				has = append(has, app.Vip.Items...)
			}
		}
		if s.Bgp != nil {
			bgp, session = true, s.Bgp.BgpSession
		}
	}
	switch {
	case !running:
		return "not running"
	case !slices.ContainsFunc(has, func(s string) bool { a, err := netip.ParseAddr(s); return err == nil && a.Unmap() == vip }):
		return fmt.Sprintf("not programmed (a balancer holds one VIP per address family; this one has %s)", strings.Join(has, ", "))
	case bgp && !announcedVIPs(h.cache, cn)[netip.PrefixFrom(vip, vip.BitLen()).String()]:
		return fmt.Sprintf("not announced over BGP (session: %s)", session)
	}
	return ""
}
