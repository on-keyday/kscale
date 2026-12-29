package control

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"slices"
	"strings"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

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
// VIP routes (IPv4 /32, IPv6 /128) this node announces and hands them to the
// speaker, which carries both families over the one session to the peer's IPv4
// address, IPv6 only when the peer offers it. The inputs:
//   - the desired VIP set and the session (SetBgpSpeaker);
//   - the balancer's health, from the controller's own state: the driver is
//     built on a bound interface and its XDP program is not off it
//     (detachedLocked), it has a node to forward to (hasBackendLocked), the IPv4
//     and the IPv6 VIP the driver last programmed without an error, and whether
//     the port filter (B7) drops undeclared proto:port to each of them
//     (portFilterOnLocked);
//   - the router ID and IPv4 next hop: the bound interface's IPv4 address, the one in
//     the router's subnet if it has several (pickIPv4). The session is dialed from it
//     too, so it is the one address the router needs as a neighbor; only for a router
//     in no subnet of that interface is the source left to the kernel's routes, as it
//     may be reached over another interface;
//   - the IPv6 next hop: the bound interface's global IPv6 address (pickIPv6).
//     Without one only the IPv6 VIPs are left out; while it cannot be read the
//     last one stays.
//
// One session carries both families, so what makes the router end it for one ends
// it for both: a prefix limit (maximum-prefix) set for IPv6 on the router takes the
// IPv4 VIPs down too when it is exceeded. Leave room in it for every VIP, or have
// it warn only.
//
// With no session declared no goroutine runs and nothing is dialed.
//
// With gtsm_hops or tcp_auth declared the session is protected (speaker.Protection). A
// change of that alone closes the session as for a restart, so the router keeps the
// routes while it is given the same setting.
//
// With bfd_interval declared the router also runs BFD with this node (bfd.go).
//
// Restarts and stops. The balancer's XDP program stays attached, with its
// maps, when the agent process exits (l4lbdrv.XDPAttached): only Stop
// (StopDataplane) detaches it. So an agent restart (a deploy, a rollback, a
// crash) does not stop forwarding, and the speaker uses graceful restart (RFC
// 4724) to keep the router forwarding to this node meanwhile:
//   - it advertises the capability, with the F bit set while the balancer's
//     XDP program is attached to the bound interface (xdpForwarding);
//   - the agent leaving (CloseBGP) closes the session without a NOTIFICATION
//     when the program stays attached, so the router keeps the routes as
//     stale for bgpRestartTime. Not when the machine goes down (systemStopping):
//     then it sends Cease;
//   - the restarted agent holds each family's End-of-RIB while the program that
//     the earlier process left is the one that forwards: it has the whole
//     configuration of the routes the router keeps. That ends when this agent's
//     own balancer replaces that program (or the family has no desired VIP, or
//     nothing is attached any more, or bgpRestartTime has passed). From then on
//     the routes are what Decide says of the new balancer: if it is not ready for
//     a family (no port filter, no backend), the router drops that family's
//     stale routes at once and other nodes take over. As a rule it is ready:
//     Start takes what the control plane has not sent yet from the node's
//     checkpoint (dataplane, checkpoint.fillLocked);
//   - a stop of the data plane (Stop) withdraws the routes first and detaches
//     after (drainBGPBeforeStop), and removing the session sends Cease: the
//     router drops the routes at once in both.
//
// What remains, because the router cannot tell it from an agent's restart: while no
// agent runs nothing changes what the program does (a removed backend or VIP, a drain, a
// source block), for at most bgpRestartTime until the router drops the routes; and a
// machine that crashes and answers again within the hold time, with a TCP reset, is kept
// in the routes until its agent is back and says F = 0, or for the restart time. With
// BFD (bfd.go), which the program itself answers, a router that heeds the C bit (RFC
// 5882 4.3.1) learns that the forwarding stopped.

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
// announced: a VIP route sends every port of the VIP to this node, so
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

// bgpProtectionRetryMax is the longest wait before a redial after the session's
// protection was changed.
const bgpProtectionRetryMax = 10 * time.Second

// interfaceIPv4 is the interface's IPv4 address to use toward router (pickIPv4).
func interfaceIPv4(name string, router netip.Addr, vips []netip.Addr) (addr netip.Addr, onLink bool, err error) {
	if name == "" {
		return netip.Addr{}, false, errors.New("no interface bound")
	}
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		return netip.Addr{}, false, err
	}
	addrs, err := ifi.Addrs()
	if err != nil {
		return netip.Addr{}, false, err
	}
	if addr, onLink = pickIPv4(addrs, router, vips); !addr.IsValid() {
		return netip.Addr{}, false, fmt.Errorf("no IPv4 address on interface %s", name)
	}
	return addr, onLink, nil
}

// pickIPv4 is the first global unicast IPv4 address of addrs whose subnet router is in
// (onLink), or else the first one at all; invalid when there is none. One of vips is not
// taken, as in pickIPv6: every l4lb would have the same router ID and next hop.
func pickIPv4(addrs []net.Addr, router netip.Addr, vips []netip.Addr) (addr netip.Addr, onLink bool) {
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip, ok := netip.AddrFromSlice(ipn.IP)
		if ip = ip.Unmap(); !ok || !ip.Is4() || !ip.IsGlobalUnicast() || slices.Contains(vips, ip) {
			continue
		}
		if ipn.Contains(router.AsSlice()) {
			return ip, true
		}
		if !addr.IsValid() {
			addr = ip
		}
	}
	return addr, false
}

// errNoIPv6 says that the interface was read and has no address for a next hop. Any
// other error of interfaceIPv6 leaves open whether it has one.
var errNoIPv6 = errors.New("no global IPv6 address")

// interfaceIPv6 is the interface's IPv6 address to use as a next hop (pickIPv6).
func interfaceIPv6(name string, vips []netip.Addr) (netip.Addr, error) {
	if name == "" {
		return netip.Addr{}, errors.New("no interface bound")
	}
	link, err := netlink.LinkByName(name)
	if err != nil {
		return netip.Addr{}, err
	}
	addrs, err := netlink.AddrList(link, netlink.FAMILY_V6)
	if err != nil {
		return netip.Addr{}, err
	}
	if ip := pickIPv6(addrs, vips); ip.IsValid() {
		return ip, nil
	}
	return netip.Addr{}, fmt.Errorf("%w on interface %s", errNoIPv6, name)
}

// pickIPv6 is the lowest global unicast IPv6 address of addrs that can serve as a
// next hop (invalid when there is none). An interface often has several, and the
// kernel's order changes as they come and go; the lowest stays the same, so the
// routes are not announced again for nothing (and a 2000::/3 address goes before
// a unique local one). Not taken: an address that is not known to be this node's
// (duplicate address detection under way or failed) and a temporary one (RFC
// 8981), which is replaced within days. A deprecated one still receives, so it is
// taken when there is no other. Nor is one of vips taken: every l4lb may have it, and
// the route to it would point at itself. Which of several subnets the router is in is
// not known here: the session runs over IPv4, and the prefix length does not tell (a
// DHCPv6 address is a /128 on a shared link).
func pickIPv6(addrs []netlink.Addr, vips []netip.Addr) netip.Addr {
	var best, deprecated netip.Addr
	for _, a := range addrs {
		if a.IPNet == nil || a.Flags&(unix.IFA_F_TENTATIVE|unix.IFA_F_DADFAILED|unix.IFA_F_TEMPORARY) != 0 {
			continue
		}
		ip, ok := netip.AddrFromSlice(a.IP)
		if !ok || speaker.CheckNextHop(speaker.IPv6Unicast, ip) != nil || slices.Contains(vips, ip) {
			continue
		}
		to := &best
		if a.Flags&unix.IFA_F_DEPRECATED != 0 {
			to = &deprecated
		}
		if !to.IsValid() || ip.Less(*to) {
			*to = ip
		}
	}
	if best.IsValid() {
		return best
	}
	return deprecated
}

// xdpForwarding is the speaker's ForwardingState: the data plane forwards
// while the balancer's XDP program is attached to the bound interface,
// whether this process attached it or the one before it did.
type xdpForwarding struct{ c *Controller }

func (f *xdpForwarding) ForwardingPreserved() bool {
	f.c.mu.Lock()
	iface := f.c.dyn.InterfaceName
	// This process's program may not have what the routes need yet. An earlier one's is
	// taken to have it: its routes were not announced otherwise.
	able := f.c.drv == nil || f.c.bgpHealthLocked().Running
	f.c.mu.Unlock()
	return able && f.c.forwardingOn(iface)
}

// systemStopping reports whether systemd is shutting the machine down (or rebooting it).
// The agent is then stopped as for a restart, but the program goes too, within seconds.
// false where that cannot be told (no systemd, as in a container).
func systemStopping() bool {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	// It exits with an error in every state but "running".
	out, _ := exec.CommandContext(ctx, "systemctl", "is-system-running").Output()
	return strings.TrimSpace(string(out)) == "stopping"
}

// forwardingOn reports whether the balancer's XDP program is attached to
// iface; an interface or program that cannot be read counts as not forwarding.
// It takes mu.
func (c *Controller) forwardingOn(iface string) bool {
	if iface == "" {
		return false
	}
	c.mu.Lock()
	pinDir := c.fix.EBPFPinDir
	c.mu.Unlock()
	on, err := c.xdpAttached(iface, pinDir)
	if err != nil {
		if c.logger != nil {
			c.logger.Warn("l4lb: bgp: cannot tell whether XDP is attached", "interface", iface, "error", err)
		}
		return false
	}
	return on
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
		c.stopBGPLocked(nil)
		c.setBFD(l4lbdrv.BFDSession{}) // also one that an earlier agent left in the program
		return nil
	}
	if c.bgpCancel == nil {
		ctx, cancel := context.WithCancelCause(context.Background())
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

// CloseBGP stops the speaker, if one runs. The agent calls it on its way out.
// While an XDP program stays attached to the bound interface the data plane
// outlives the process, so the session closes for a restart (no NOTIFICATION;
// the router keeps the routes for the restart time, if it helps graceful
// restart); otherwise, and when the machine is going down, the speaker sends Cease.
func (c *Controller) CloseBGP() {
	c.bgpMu.Lock()
	defer c.bgpMu.Unlock()
	if c.bgpCancel == nil {
		return
	}
	var cause error
	if c.bgpForwarding.ForwardingPreserved() && !c.hostStopping() {
		cause = speaker.ErrRestart
	}
	c.stopBGPLocked(cause)
}

// stopBGPLocked ends bgpLoop and waits for it; cause is passed to the speaker
// (speaker.ErrRestart, or nil for Cease). Caller holds bgpMu (not mu: the loop
// takes mu).
func (c *Controller) stopBGPLocked(cause error) {
	if c.bgpCancel == nil {
		return
	}
	c.bgpCancel(cause)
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
	if err := speaker.CheckBFD(d.BFDInterval, uint32(d.BFDDetectMult)); err != nil {
		return fmt.Errorf("l4lb: %w", err)
	}
	if err := protection(d).Check(); err != nil {
		return fmt.Errorf("l4lb: %w", err)
	}
	return nil
}

// protection is the session protection the declaration asks for.
func protection(d *dataplane.BgpSpeakerConfig) speaker.Protection {
	return speaker.Protection{GTSMHops: d.GTSMHops, MD5Key: d.TCPMD5Key}
}

// speakerConfig is the speaker's configuration for the declared session, with
// the node's own address as its BGP identifier and, with onLink, as the source.
func (c *Controller) speakerConfig(d *dataplane.BgpSpeakerConfig, routerID netip.Addr, onLink bool) (speaker.Config, error) {
	if err := checkSpeaker(d); err != nil {
		return speaker.Config{}, err
	}
	var source netip.Addr
	if onLink {
		source = routerID
	}
	return speaker.Config{
		Peer: d.Peer.String(), LocalAddr: source, LocalAS: d.LocalAS, PeerAS: d.PeerAS, RouterID: routerID,
		HoldTime: d.HoldTime, RetryMin: c.bgpRetryMin, Logger: c.logger,
		GracefulRestart: speaker.GracefulRestart{
			RestartTime: uint16(min(c.bgpRestartTime/time.Second, 4095)),
			Forwarding:  c.bgpForwarding,
		},
		Protection: protection(d),
	}, nil
}

// reasonDetached is why the VIPs are left out while the program is off the interface.
const reasonDetached = "the balancer's XDP program is not attached to the interface (xdp_attach_error says why)"

// reasonNoDestinations is why they are while the balancer has no destinations. The first
// one is the node's own entry, with the source addresses of everything that is forwarded,
// the routed ports included.
const reasonNoDestinations = "the balancer has no destinations yet"

// reasonNoBackend is why they are while it has only the node's own entry and no port
// route: it would drop every connection.
const reasonNoBackend = "the balancer has no backend: no popcache node and no port route to a node"

// sourcePolicySupporter reports whether the loaded balancer object enforces source
// policies (l4lbdrv.L4LB.SourcePolicySupported). Without, a port that has one is closed.
// The stub driver does not implement it: it closes nothing.
type sourcePolicySupporter interface {
	SourcePolicySupported() bool
}

var _ sourcePolicySupporter = (*l4lbdrv.L4LB)(nil)

// hasBackendLocked reports whether the balancer has a node to forward to: a popcache
// node (the destinations after the first, which is this node), or the node of a port
// route. A route to the unspecified address closes its port (reconcile.closedRoute), and
// so does a source policy that the balancer object cannot enforce.
// Which ports that covers is not looked at: a VIP route is for all of them, and the
// control plane sends every l4lb the same backends. While the declared routes are not
// programmed, the port table itself is asked (routesToNodeLocked): a refused update must not take
// the VIPs from every l4lb while the routes from before forward. Caller holds mu.
func (c *Controller) hasBackendLocked() bool {
	if len(c.dyn.Dests) > 1 {
		return true
	}
	sp, ok := c.drv.(sourcePolicySupporter)
	closes := ok && !sp.SourcePolicySupported()
	if !c.routesLive {
		return c.routesToNodeLocked()
	}
	return slices.ContainsFunc(c.dyn.PortRoutes, func(r l4lbdrv.PortRoute) bool {
		return !r.Dest.IPAddr.IsUnspecified() && !(closes && slices.ContainsFunc(c.dyn.SourcePolicies, func(p l4lbdrv.SourcePolicy) bool {
			return p.Proto == r.Proto && p.Port == r.Port
		}))
	})
}

// bgpHealthLocked is what the controller knows about the balancer. Caller
// holds mu.
func (c *Controller) bgpHealthLocked() vipadvert.Health {
	var h vipadvert.Health
	if c.drv == nil || c.dyn.InterfaceName == "" || c.bgpStopping {
		return h
	}
	switch {
	case c.detachedLocked():
		h.NotRunning = reasonDetached
	case !c.destsLive:
		h.NotRunning = reasonNoDestinations
	case !c.hasBackendLocked():
		h.NotRunning = reasonNoBackend
	default:
		h.Running = true
	}
	for _, v := range []netip.Addr{c.servingV4, c.servingV6} {
		if v.IsValid() {
			h.Serving = append(h.Serving, v)
		}
	}
	h.DropsUndeclaredPorts = c.portFilterOnLocked(c.servingV4)
	h.DropsUndeclaredPorts6 = c.portFilterOnLocked(c.servingV6)
	return h
}

// pendingFamilies is the families whose decision is not final yet. With earlier (this
// agent has no balancer yet, so what forwards is the program an earlier process left) it
// is each one with a desired VIP. After that only IPv6 can be, while its next hop cannot
// be read (hop6Unknown) and the balancer is ready for it otherwise. A balancer that is
// not ready for a family is no reason to wait: the router would go on sending it what it
// cannot carry, or what the port filter should drop.
func pendingFamilies(vips []netip.Addr, h vipadvert.Health, earlier, hop6Unknown bool) []speaker.Family {
	var out []speaker.Family
	for _, f := range speaker.Families {
		hop := f == speaker.IPv6Unicast && hop6Unknown && h.Running && h.DropsUndeclaredPorts6
		if desiresFamily(vips, f) && (earlier || hop) {
			out = append(out, f)
		}
	}
	return out
}

// desiresFamily reports whether vips has one of family f.
func desiresFamily(vips []netip.Addr, f speaker.Family) bool {
	return slices.ContainsFunc(vips, func(v netip.Addr) bool {
		vf, ok := vipadvert.FamilyOf(v)
		return ok && vf == f
	})
}

// ipv6NextHop is the IPv6 next hop over the decisions of one bgpLoop.
type ipv6NextHop struct {
	iface string
	addr  netip.Addr // invalid: none, or not known
	err   string     // of the last read ("" = it gave addr)
}

// read reads the next hop from iface, for a node with the given VIPs. known is false
// when that failed in a way that does not say there is none (a netlink error): then
// the address read before from the same interface stays, instead of the routes
// going for it. A failure is logged once, not on every decision.
func (n *ipv6NextHop) read(c *Controller, iface string, vips []netip.Addr) (known bool) {
	if n.iface != iface {
		*n = ipv6NextHop{iface: iface}
	}
	ip, err := c.ifaceAddr6(iface, vips)
	known = err == nil || iface == "" || errors.Is(err, errNoIPv6)
	if known {
		n.addr = ip
	}
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	if !desiresFamily(vips, speaker.IPv6Unicast) {
		n.err = "" // a failure matters, and is logged, once there is an IPv6 VIP
		return known
	}
	if msg != n.err && c.logger != nil {
		switch {
		case msg == "":
			c.logger.Info("l4lb: bgp: IPv6 next hop", "interface", iface, "next_hop", n.addr)
		case known:
			c.logger.Warn("l4lb: bgp: no IPv6 next hop: the IPv6 VIPs are not announced", "interface", iface, "error", err)
		default:
			c.logger.Warn("l4lb: bgp: cannot read the IPv6 next hop; the last one stays", "interface", iface, "next_hop", n.addr, "error", err)
		}
	}
	n.err = msg
	return known
}

// bgpLoop owns the speaker until ctx ends, then stops it with ctx's cause
// (CloseBGP: speaker.ErrRestart for a restart, else Cease).
func (c *Controller) bgpLoop(ctx context.Context) {
	var (
		sp       *speaker.Speaker
		spCfg    speaker.Config
		spCancel context.CancelCauseFunc
		spDone   chan struct{}
	)
	stop := func(cause error) {
		if sp == nil {
			return
		}
		spCancel(cause)
		<-spDone
		held := sp.Status().HeldUntil
		sp = nil
		c.mu.Lock()
		c.bgpSp, c.bgpHeldUntil = nil, held
		c.mu.Unlock()
	}
	defer func() { stop(context.Cause(ctx)) }()
	defer func() {
		c.mu.Lock()
		c.bgpLeftOut, c.bgpNotRunning = nil, ""
		c.mu.Unlock()
	}()
	t := time.NewTicker(c.bgpPollEvery)
	defer t.Stop()
	look := time.NewTicker(bfdPoll)
	defer look.Stop()
	// started bounds how long End-of-RIB is held for a balancer that is not
	// back (complete below).
	started := time.Now()
	c.mu.Lock()
	c.bgpHeldUntil = started.Add(c.bgpRestartTime) // of an agent before this one, as in speaker.New
	c.mu.Unlock()
	var hop6 ipv6NextHop
	for {
		c.mu.Lock()
		set := c.bgpSet
		iface := c.dyn.InterfaceName
		health := c.bgpHealthLocked()
		// In one look with health: a balancer built after it is for the next round.
		earlier, stopping := c.drv == nil, c.bgpStopping
		c.mu.Unlock()
		if set.Speaker == nil {
			// The session was just removed; SetBgpSpeaker is ending this loop.
			stop(nil)
			<-ctx.Done()
			return
		}

		var (
			want     speaker.Config
			notReady string
		)
		vips := slices.Concat(set.VIPs, health.Serving)
		nextHop, onLink, err := c.ifaceAddr(iface, set.Speaker.Peer.Addr(), vips)
		if err != nil {
			notReady = "no router ID / next hop: " + err.Error()
		} else if want, err = c.speakerConfig(set.Speaker, nextHop, onLink); err != nil {
			notReady = err.Error()
		}
		if nextHop.IsValid() {
			// Without an address (the interface is changing) the session stays as it is.
			c.setBFD(bfdSession(set.Speaker, nextHop))
		}
		protectionChange := false
		if notReady != "" || want != spCfg {
			var cause error
			same := want
			same.Protection = spCfg.Protection
			if notReady == "" && same == spCfg && c.forwardingOn(iface) {
				// Only the protection changed, and the router has to follow: it keeps
				// the routes as stale until the new session is up, for at most the
				// restart time.
				cause, protectionChange = speaker.ErrRestart, true
			}
			stop(cause)
		}
		if notReady == "" && sp == nil {
			spCfg = want
			if protectionChange {
				// Notice soon that the router has followed: the restart time is running.
				want.RetryMax = bgpProtectionRetryMax
			}
			sp = speaker.New(want)
			sctx, cancel := context.WithCancelCause(context.Background())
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

		// No IPv6 address is no error: Decide leaves out the IPv6 VIPs, if any.
		hop6Known := hop6.read(c, iface, vips)
		d := vipadvert.Decide(vipadvert.Input{
			VIPs: set.VIPs, NextHop: nextHop, NextHop6: hop6.addr, Router: set.Speaker.Peer.Addr(), MED: set.Speaker.MED, Drain: set.Speaker.Drain, Health: health,
		})
		if sp != nil {
			// A family's set is complete once this agent's balancer has replaced
			// the program attached before a restart (pendingFamilies), or Stop is
			// draining it (drainBGPBeforeStop needs End-of-RIB), or the node is
			// drained: then it is empty whatever the balancer does. Until then a
			// router that kept this node's routes over the restart keeps them,
			// for at most the restart time.
			pending := pendingFamilies(set.VIPs, health, earlier, !hop6Known && !hop6.addr.IsValid())
			if stopping || set.Speaker.Drain || !c.forwardingOn(iface) || time.Since(started) >= c.bgpRestartTime {
				pending = nil
			}
			if err := sp.SetPendingRoutes(d.Routes, pending...); err != nil && c.logger != nil {
				c.logger.Error("l4lb: bgp routes", "error", err)
			}
		}
		c.mu.Lock()
		c.bgpLeftOut, c.bgpNotRunning = d.LeftOut, notReady
		c.mu.Unlock()

		for wait := true; wait; {
			select {
			case <-ctx.Done():
				return
			case <-c.bgpKick:
				wait = false
			case <-t.C:
				wait = false
			case <-look.C:
				c.watchBFD(sp)
				// The driver does not say when its program goes off or back on.
				c.mu.Lock()
				wait = c.bgpHealthLocked().Running == health.Running
				c.mu.Unlock()
			}
		}
	}
}

// drainBGPBeforeStop withdraws the VIP routes before Stop detaches the
// program: the balancer counts as not running for the decision, and Stop waits
// until the router has no route of the node (bgpWithdrawnLocked), for at most
// bgpDrainWait, then bgpDrainSettle more for the router to act on the
// withdrawal (BGP has no acknowledgement of an UPDATE).
// A session that is down ends the wait only if the router cannot hold the
// routes as stale: under graceful restart only End-of-RIB in a new session (or
// the restart time) clears them, so the speaker is told to redial at once.
// Without the drain the router keeps sending to the node from the detach until
// the next decision.
func (c *Controller) drainBGPBeforeStop() {
	running := func() bool {
		c.bgpMu.Lock()
		defer c.bgpMu.Unlock()
		return c.bgpCancel != nil
	}
	if !running() {
		return
	}
	c.mu.Lock()
	if c.drv == nil || c.bgpWithdrawnLocked() {
		c.mu.Unlock()
		return // nothing announced to withdraw
	}
	c.bgpStopping = true
	c.mu.Unlock()
	c.kickBGP()
	deadline := time.Now().Add(c.bgpDrainWait)
	var redialed *speaker.Speaker
	for running() { // CloseBGP may end the loop, with Cease
		c.mu.Lock()
		sp, done := c.bgpSp, c.bgpWithdrawnLocked() // bgpLoop may replace the speaker meanwhile
		c.mu.Unlock()
		if done {
			time.Sleep(c.bgpDrainSettle)
			return
		}
		if sp != nil && sp != redialed && !sp.Status().Established {
			sp.PathUp()
			redialed = sp
		}
		if !time.Now().Before(deadline) {
			if c.logger != nil {
				c.logger.Warn("l4lb: bgp: the withdrawal was not sent before the stop", "waited", c.bgpDrainWait)
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// bgpWithdrawnLocked reports whether the router has no route of this node: the session
// is Established, nothing is announced in it and End-of-RIB is sent; or it is down and
// the router keeps nothing as stale; or no speaker can run, and the same is so of the last
// one (or of an earlier agent's). That one's Cease is not taken to have arrived: it had no
// session to send it in, or had just lost the address it sends from. Caller holds mu, and
// bgpLoop runs.
func (c *Controller) bgpWithdrawnLocked() bool {
	if c.bgpSp == nil {
		return c.bgpNotRunning != "" && !time.Now().Before(c.bgpHeldUntil)
	}
	st := c.bgpSp.Status()
	if st.Established {
		return len(st.Advertised) == 0 && st.EndOfRIBSent
	}
	return !time.Now().Before(st.HeldUntil)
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
		if st.GracefulRestart && !st.EndOfRIBSent {
			b.BgpSession += "; " + vipadvert.SessionHoldsRoutes
		}
		if st.UpdatesDiscarded > 0 {
			b.BgpSession += fmt.Sprintf("; %d unreadable UPDATEs from the peer discarded (last: %s)", st.UpdatesDiscarded, st.LastDiscard)
		}
		if p := protection(c.bgpSet.Speaker).String(); p != "" {
			b.BgpSession += "; protected by " + p
		}
		b.BgpSession += c.bfdStatLocked()
		b.BgpLastError = st.LastError
		for _, p := range st.Advertised {
			b.BgpAnnounced.Items = append(b.BgpAnnounced.Items, p.String())
		}
		for _, p := range st.NotOffered {
			family := speaker.IPv4Unicast
			if p.Addr().Is6() {
				family = speaker.IPv6Unicast
			}
			b.BgpLeftOut.Items = append(b.BgpLeftOut.Items, fmt.Sprintf("%v: the peer did not offer %v in its OPEN", p.Addr(), family))
		}
	}
	return &pbstat.Stats{Bgp: b}
}
