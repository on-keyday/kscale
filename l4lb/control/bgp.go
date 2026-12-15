package control

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/on-keyday/kscale/bgp/speaker"
	"github.com/on-keyday/kscale/bgp/vipadvert"
	"github.com/on-keyday/kscale/dataplane"
	"github.com/on-keyday/kscale/l4lb/l4lbdrv"
	pbstat "github.com/on-keyday/kscale/protobuf/proto/stat"
)

// The l4lb's BGP speaker (bgp_speaker resource). While the control plane
// declares a session for this node, one goroutine (bgpLoop) owns a
// speaker.Speaker: it keeps the session to the declared peer and, on every
// change of the inputs and every bgpPoll, decides with vipadvert.Decide which
// VIP/32 routes this node announces and hands them to the speaker. The inputs:
//   - the desired VIP set and the session (SetBgpSpeaker);
//   - the balancer's health, from the controller's own state: the driver is
//     built on a bound interface, the IPv4 VIP the driver last programmed
//     without an error, and whether the port filter (B7) drops undeclared
//     proto:port to that VIP (portFilterOnLocked);
//   - the next hop and router ID: the bound interface's IPv4 address.
// With no session declared no goroutine runs and nothing is dialed.

// portFilterSupporter reports whether the loaded balancer object enforces the
// port filter (l4lbdrv.L4LB.PortFilterSupported; an lb.o built before B7
// ignores the filter and forwards every port). The stub driver does not
// implement it: it filters nothing.
type portFilterSupporter interface {
	PortFilterSupported() bool
}

var _ portFilterSupporter = (*l4lbdrv.L4LB)(nil)

// portFilterOnLocked reports whether VIP traffic to vip on a proto:port
// nobody declared is dropped in XDP: the loaded object enforces the filter,
// the filter was programmed without an error, and it names vip (the filter is
// opt-in per VIP: vip.port_filter). vipadvert requires it before a route is
// announced: a VIP/32 route sends every port of the VIP to this node, so
// without it the route would open ports the router's ACL keeps closed.
// Caller holds mu.
func (c *Controller) portFilterOnLocked(vip netip.Addr) bool {
	pf, ok := c.drv.(portFilterSupporter)
	if !ok || !pf.PortFilterSupported() || !c.portFilterLive || c.dyn.PortFilter == nil || !vip.IsValid() {
		return false
	}
	for _, v := range c.dyn.PortFilter.VIPs {
		if v.VIP.Unmap() == vip.Unmap() {
			return true
		}
	}
	return false
}

// bgpPoll is how often the decision is made again without a change signal: it
// picks up what the controller is not told about (an address on the interface,
// the driver's port filter) and refreshes the reported state.
const bgpPoll = 5 * time.Second

// interfaceIPv4 is the first global unicast IPv4 address on the interface.
func interfaceIPv4(name string) (netip.Addr, error) {
	if name == "" {
		return netip.Addr{}, errors.New("no interface bound")
	}
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		return netip.Addr{}, err
	}
	addrs, err := ifi.Addrs()
	if err != nil {
		return netip.Addr{}, err
	}
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip, ok := netip.AddrFromSlice(ipn.IP)
		if ip = ip.Unmap(); ok && ip.Is4() && ip.IsGlobalUnicast() {
			return ip, nil
		}
	}
	return netip.Addr{}, fmt.Errorf("no IPv4 address on interface %s", name)
}

// SetBgpSpeaker sets the declared session and the desired VIP set. With a
// session it starts the speaker (or makes the running one follow); without one
// it stops the speaker, which sends Cease so the router drops this node's
// routes at once.
func (c *Controller) SetBgpSpeaker(set dataplane.BgpSpeakerSetting) error {
	if set.Speaker != nil {
		if err := checkSpeaker(set.Speaker); err != nil {
			return err
		}
	}
	c.bgpMu.Lock()
	defer c.bgpMu.Unlock()
	c.mu.Lock()
	c.bgpSet = dataplane.BgpSpeakerSetting{VIPs: append([]netip.Addr(nil), set.VIPs...)}
	if set.Speaker != nil {
		sp := *set.Speaker
		c.bgpSet.Speaker = &sp
	}
	c.mu.Unlock()
	if set.Speaker == nil {
		c.stopBGPLocked()
		return nil
	}
	if c.bgpCancel == nil {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		c.bgpCancel, c.bgpDone = cancel, done
		go func() {
			defer close(done)
			c.bgpLoop(ctx)
		}()
	}
	c.kickBGP()
	return nil
}

// CloseBGP stops the speaker, if one runs (Cease to the peer). The agent calls
// it on its way out.
func (c *Controller) CloseBGP() {
	c.bgpMu.Lock()
	defer c.bgpMu.Unlock()
	c.stopBGPLocked()
}

// stopBGPLocked ends bgpLoop and waits for it. Caller holds bgpMu (not mu: the
// loop takes mu).
func (c *Controller) stopBGPLocked() {
	if c.bgpCancel == nil {
		return
	}
	c.bgpCancel()
	<-c.bgpDone
	c.bgpCancel, c.bgpDone = nil, nil
}

// kickBGP asks bgpLoop to decide again. It never blocks, so it may be called
// with mu held.
func (c *Controller) kickBGP() {
	select {
	case c.bgpKick <- struct{}{}:
	default:
	}
}

func checkSpeaker(d *dataplane.BgpSpeakerConfig) error {
	if !d.Peer.Addr().Is4() || d.Peer.Addr().IsUnspecified() || d.Peer.Port() == 0 {
		return fmt.Errorf("l4lb: bgp peer %v: must be a non-zero IPv4 address and a port", d.Peer)
	}
	if err := speaker.CheckSession(uint32(d.LocalAS), uint32(d.PeerAS), uint32(d.HoldTime)); err != nil {
		return fmt.Errorf("l4lb: %w", err)
	}
	return nil
}

// speakerConfig is the speaker's configuration for the declared session, with
// the node's own address as its BGP identifier.
func (c *Controller) speakerConfig(d *dataplane.BgpSpeakerConfig, routerID netip.Addr) (speaker.Config, error) {
	if err := checkSpeaker(d); err != nil {
		return speaker.Config{}, err
	}
	return speaker.Config{
		Peer: d.Peer.String(), LocalAS: d.LocalAS, PeerAS: d.PeerAS, RouterID: routerID,
		HoldTime: d.HoldTime, RetryMin: c.bgpRetryMin, Logger: c.logger,
	}, nil
}

// bgpHealthLocked is what the controller knows about the balancer. Caller
// holds mu.
func (c *Controller) bgpHealthLocked() vipadvert.Health {
	var h vipadvert.Health
	if c.drv == nil || c.dyn.InterfaceName == "" {
		return h
	}
	h.Running = true
	if c.servingV4.IsValid() {
		h.Serving = []netip.Addr{c.servingV4}
	}
	h.DropsUndeclaredPorts = c.portFilterOnLocked(c.servingV4)
	return h
}

// bgpLoop owns the speaker until ctx ends, then stops it (Cease).
func (c *Controller) bgpLoop(ctx context.Context) {
	var (
		sp       *speaker.Speaker
		spCfg    speaker.Config
		spCancel context.CancelFunc
		spDone   chan struct{}
	)
	stop := func() {
		if sp == nil {
			return
		}
		spCancel()
		<-spDone
		sp = nil
		c.mu.Lock()
		c.bgpSp = nil
		c.mu.Unlock()
	}
	defer stop()
	defer func() {
		c.mu.Lock()
		c.bgpLeftOut, c.bgpNotRunning = nil, ""
		c.mu.Unlock()
	}()
	t := time.NewTicker(c.bgpPollEvery)
	defer t.Stop()
	for {
		c.mu.Lock()
		set := c.bgpSet
		iface := c.dyn.InterfaceName
		health := c.bgpHealthLocked()
		c.mu.Unlock()
		if set.Speaker == nil {
			// The session was just removed; SetBgpSpeaker is ending this loop.
			stop()
			<-ctx.Done()
			return
		}

		var (
			want     speaker.Config
			notReady string
		)
		nextHop, err := c.ifaceAddr(iface)
		if err != nil {
			notReady = "no router ID / next hop: " + err.Error()
		} else if want, err = c.speakerConfig(set.Speaker, nextHop); err != nil {
			notReady = err.Error()
		}
		if notReady != "" || want != spCfg {
			stop()
		}
		if notReady == "" && sp == nil {
			sp, spCfg = speaker.New(want), want
			sctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			spCancel, spDone = cancel, done
			run := sp
			go func() {
				defer close(done)
				if err := run.Run(sctx); err != nil && sctx.Err() == nil && c.logger != nil {
					c.logger.Error("l4lb: bgp speaker stopped", "error", err)
				}
			}()
			c.mu.Lock()
			c.bgpSp = sp
			c.mu.Unlock()
		}
		if notReady != "" {
			spCfg = speaker.Config{}
		}

		d := vipadvert.Decide(vipadvert.Input{
			VIPs: set.VIPs, NextHop: nextHop, MED: set.Speaker.MED, Drain: set.Speaker.Drain, Health: health,
		})
		if sp != nil {
			if err := sp.SetRoutes(d.Routes); err != nil && c.logger != nil {
				c.logger.Error("l4lb: bgp routes", "error", err)
			}
		}
		c.mu.Lock()
		c.bgpLeftOut, c.bgpNotRunning = d.LeftOut, notReady
		c.mu.Unlock()

		select {
		case <-ctx.Done():
			return
		case <-c.bgpKick:
		case <-t.C:
		}
	}
}

// bgpStatLocked is the bgp Stats entry: nil when no session is declared.
// Caller holds mu.
func (c *Controller) bgpStatLocked() *pbstat.Stats {
	if c.bgpSet.Speaker == nil {
		return nil
	}
	b := &pbstat.BgpStat{
		BgpPeer:      c.bgpSet.Speaker.Peer.String(),
		BgpLeftOut:   &pbstat.StringList{Items: append([]string{}, c.bgpLeftOut...)},
		BgpAnnounced: &pbstat.StringList{Items: []string{}},
	}
	switch {
	case c.bgpSp == nil && c.bgpNotRunning != "":
		b.BgpSession = "not running: " + c.bgpNotRunning
	case c.bgpSp == nil:
		b.BgpSession = "starting"
	default:
		st := c.bgpSp.Status()
		if st.Established {
			b.BgpSession = "established since " + st.Since.UTC().Format(time.RFC3339)
		} else {
			b.BgpSession = "connecting"
		}
		if st.UpdatesDiscarded > 0 {
			b.BgpSession += fmt.Sprintf("; %d unreadable UPDATEs from the peer discarded (last: %s)", st.UpdatesDiscarded, st.LastDiscard)
		}
		b.BgpLastError = st.LastError
		for _, p := range st.Advertised {
			b.BgpAnnounced.Items = append(b.BgpAnnounced.Items, p.String())
		}
	}
	return &pbstat.Stats{Bgp: b}
}
