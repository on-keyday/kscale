package control

import (
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/on-keyday/kscale/bgp/speaker"
	"github.com/on-keyday/kscale/dataplane"
	"github.com/on-keyday/kscale/l4lb/l4lbdrv"
)

// BFD beside the BGP session (bgp_speaker's bfd_interval). The balancer's XDP program
// answers the router's BFD packets (l4lbdrv/bfd.go), so the router's session with this
// node lasts while the node forwards, and an agent restart does not end it. The agent
// only declares the session to the driver and watches it: when it fails, the BGP session
// is ended without waiting for the hold timer (speaker.PathDown), and when it comes up a
// speaker that waits to redial does so at once (speaker.PathUp). The router takes the
// routes out by its own BFD state; the agent's part is that they come back soon after the
// path does.

// bfdDriver is a driver that runs a BFD session.
type bfdDriver interface {
	UpdateBFD(l4lbdrv.BFDSession) error
	BFDStatus() (l4lbdrv.BFDStatus, error)
}

var _ bfdDriver = (*l4lbdrv.L4LB)(nil)

// bfdPoll is how often bgpLoop looks at the BFD session, if one is declared, and at
// whether the balancer still runs.
const bfdPoll = 100 * time.Millisecond

// bfdSession is the BFD session the declaration asks for with local as this node's
// address; the zero value when it asks for none.
func bfdSession(d *dataplane.BgpSpeakerConfig, local netip.Addr) l4lbdrv.BFDSession {
	if d == nil || d.BFDInterval == 0 {
		return l4lbdrv.BFDSession{}
	}
	mult := d.BFDDetectMult
	if mult == 0 {
		mult = speaker.DefaultBFDDetectMult
	}
	return l4lbdrv.BFDSession{Peer: d.Peer.Addr(), Local: local,
		Interval: time.Duration(d.BFDInterval) * time.Millisecond, DetectMult: mult}
}

// setBFD stages (before start) or applies (after) the BFD session, if it is another one.
func (c *Controller) setBFD(s l4lbdrv.BFDSession) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.dyn.BFD != nil && *c.dyn.BFD == s {
		return
	}
	c.dyn.BFD = &s
	c.bfdSeen = nil
	drv, ok := c.drv.(bfdDriver)
	if !ok {
		return
	}
	err := drv.UpdateBFD(s)
	if err != nil && !errors.Is(err, l4lbdrv.ErrNoBFD) {
		c.dyn.BFD = nil // not applied: bgpLoop's next round tries again
	}
	if err != nil && c.logger != nil {
		c.logger.Error("l4lb: bfd session", "error", err)
	}
}

// bfdSeen is what the agent knows of the BFD session from its last look.
type bfdSeen struct {
	up bool
	// downs is how many failures of BFDStatus.Downs are dealt with.
	downs uint32
}

// next takes a new look at the session and reports whether it has failed since the last
// one: it ran out, or the program counted a failure in between. A session the router
// turned off (AdminDown) has not failed (RFC 5882 3.2).
func (b *bfdSeen) next(st l4lbdrv.BFDStatus) (failed bool) {
	switch {
	case st.Expired && b.up:
		// The program will count this one when the next packet arrives.
		failed, b.downs = true, st.Downs+1
	case st.Downs > b.downs:
		failed, b.downs = true, st.Downs
	case st.Downs+1 < b.downs:
		b.downs = st.Downs // the program started a new session
	}
	b.up = st.Up
	return failed
}

// watchBFD looks at the BFD session and ends sp's BGP session if it has failed.
func (c *Controller) watchBFD(sp *speaker.Speaker) {
	c.mu.Lock()
	defer c.mu.Unlock()
	drv, ok := c.drv.(bfdDriver)
	if !ok || c.dyn.BFD == nil || !c.dyn.BFD.Peer.IsValid() {
		c.bfdSeen = nil
		return
	}
	st, err := drv.BFDStatus()
	if err != nil { // bfdStatLocked reports it
		if errors.Is(err, l4lbdrv.ErrNoBFD) {
			c.bfdSeen = nil // the session stands still with this object
		}
		return
	}
	if c.bfdSeen == nil {
		// An agent that just started, or a session just declared: what failed before is
		// no news, also if the program has yet to count it.
		c.bfdSeen = &bfdSeen{up: st.Up, downs: st.Downs}
		if st.Expired {
			c.bfdSeen.downs++
		}
		return
	}
	was := c.bfdSeen.up
	failed := c.bfdSeen.next(st)
	if c.logger != nil && (failed || was != st.Up) {
		c.logger.Info("l4lb: bfd", "peer", c.dyn.BFD.Peer, "up", st.Up, "failed", failed, "router_admin_down", st.AdminDown, "detection_time", st.Detect)
	}
	if sp == nil {
		return
	}
	if failed {
		sp.PathDown("bfd: the session with the router went down")
	}
	if !was && st.Up {
		sp.PathUp()
	}
}

// bfdStatLocked describes the BFD session for the bgp Stats entry ("" when none is
// declared). Caller holds mu.
func (c *Controller) bfdStatLocked() string {
	if c.bgpSet.Speaker == nil || c.bgpSet.Speaker.BFDInterval == 0 {
		return ""
	}
	drv, ok := c.drv.(bfdDriver)
	if !ok {
		return "; bfd not running (no balancer)"
	}
	if c.dyn.BFD == nil {
		return "; bfd not running (not programmed yet)"
	}
	st, err := drv.BFDStatus()
	var out string
	switch {
	case errors.Is(err, l4lbdrv.ErrNoBFD):
		return "; bfd not running: " + err.Error()
	case err != nil:
		return "; bfd unknown: " + err.Error()
	case st.Up:
		out = fmt.Sprintf("; bfd up (detection time %v)", st.Detect)
	case st.AdminDown:
		out = "; bfd down (turned off at the router)"
	default:
		out = "; bfd down"
	}
	if st.Downs > 0 {
		out += fmt.Sprintf(", failed %d times", st.Downs)
	}
	if st.Discarded > 0 {
		out += fmt.Sprintf(", %d packets of the router discarded (not from this link, or not of this session)", st.Discarded)
	}
	return out
}
