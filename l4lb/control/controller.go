// Package control is the kscale-native l4lb dataplane controller — the
// framework-free re-home of ksdk's l4lbControllerAgent (agent/control). It keeps
// the original's stateful stage-or-apply lifecycle, just without the agent.Agent
// (Run/AgentContext) framework: the dpagent calls these methods directly from
// its DataplaneService handlers.
//
// The original pattern, preserved here: every operation runs under a lock and,
// while the eBPF instance is not yet started, stages the value into the dynamic
// config; once StartDataplane has created the instance, the same operation is
// applied live. StartDataplane builds the driver from the staged config;
// StopDataplane tears it down.
package control

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/on-keyday/kscale/bgp/speaker"
	"github.com/on-keyday/kscale/consts"
	"github.com/on-keyday/kscale/dataplane"

	"github.com/on-keyday/kscale/l4lb/l4lbdrv"
	"github.com/on-keyday/kscale/l4lb/pathprobe"
	pbstat "github.com/on-keyday/kscale/protobuf/proto/stat"
	"github.com/on-keyday/kscale/stat"
)

// Driver is the l4lb dataplane's programming surface. l4lbdrv.L4LB satisfies it
// (the real eBPF driver); StubDriver stands in on hosts without XDP.
type Driver interface {
	UpdateVIP(vip netip.Addr, icmpEcho bool) error
	// RemoveVIP stops serving vip. After an error it still counts as the family's VIP.
	RemoveVIP(vip netip.Addr) error
	UpdateDestinations(dests l4lbdrv.DestinationEntries) error
	SyncSecret(secret []byte, logger *slog.Logger) error
	UpdatePortRoutes(routes []l4lbdrv.PortRoute, policies []l4lbdrv.SourcePolicy) error
	UpdateSourceBlocks(blocks []l4lbdrv.SourceBlock) error
	// ResyncSourceBlocks programs them again if the wall clock was set since, or if the
	// last time failed in part; done is whether it had to.
	ResyncSourceBlocks() (done bool, err error)
	UpdatePortFilter(f *l4lbdrv.PortFilter) error
	Sync() error
	// Close stops the dataplane: it detaches what the driver attached.
	Close() error
	// Release frees the driver without detaching: a driver the factory built with
	// this one as prev has taken its attachment over.
	Release() error
}

var _ Driver = (*l4lbdrv.L4LB)(nil)

// statSource is the eBPF stat-counter surface of the live driver. The real
// *l4lbdrv.L4LB satisfies it; StubDriver does not (no kernel maps to read), so a
// type-assert on the staged driver cleanly distinguishes "running on XDP host"
// from "stub / not started" without widening the Driver contract.
type statSource interface {
	GetCounters() (*l4lbdrv.StatCounters, error)
	GetSrcIPCounters() (*l4lbdrv.SrcIPCounts, error)
	GetSrcIPSynCounters() (*l4lbdrv.SrcIPCounts, error)
	GetPacketSizeCounters(thresholds []uint32) (*l4lbdrv.PacketSizeDist, error)
	GetISNLsbDistribution(thresholds []uint8) (*l4lbdrv.ISNLeastSignificantByteMap, error)
}

var _ statSource = (*l4lbdrv.L4LB)(nil)

// quicLongSource is the per-source QUIC long header counts, read apart from
// statSource so a source without them still reports the rest.
type quicLongSource interface {
	GetQUICLongCounters() (*l4lbdrv.QUICLongCounts, error)
}

var _ quicLongSource = (*l4lbdrv.L4LB)(nil)

// portFilterStatSource is the port filter's drop count, read apart from
// statSource so a source without it still reports the rest.
type portFilterStatSource interface {
	PortFilterDrops() (tcp, udp uint64, err error)
}

var _ portFilterStatSource = (*l4lbdrv.L4LB)(nil)

// sourcePolicyStatSource is the source policies' drop count, read apart from
// statSource like the port filter's.
type sourcePolicyStatSource interface {
	SourcePolicyDrops() (tcp, udp uint64, err error)
}

var _ sourcePolicyStatSource = (*l4lbdrv.L4LB)(nil)

// attachReporter says what is wrong with the program's attachment to the interface
// ("": nothing); the stub driver attaches nothing and does not have it.
type attachReporter interface {
	AttachProblem() string
}

var _ attachReporter = (*l4lbdrv.L4LB)(nil)

// detachReporter says whether the program came off the interface and could not be put
// back: of the attachReporter's problems, the one with which nothing forwards.
type detachReporter interface {
	Detached() bool
}

var _ detachReporter = (*l4lbdrv.L4LB)(nil)

// routeReporter says whether the port table leads to a node, whatever was declared; without
// it, routes that failed to update do not count.
type routeReporter interface {
	RoutesToNode() (bool, error)
}

var _ routeReporter = (*l4lbdrv.L4LB)(nil)

// fragNeededStatSource is the counts of path MTU errors (ICMPv4 Fragmentation
// Needed, ICMPv6 Packet Too Big) to the VIPs,
// read apart from statSource like the port filter's.
type fragNeededStatSource interface {
	FragNeededCounts() (forwarded, dropped uint64, err error)
}

var _ fragNeededStatSource = (*l4lbdrv.L4LB)(nil)

// pathProbeStatSource is the count of the answers to the path probes, read apart from
// statSource like the port filter's.
type pathProbeStatSource interface {
	PathProbeReplies() (uint64, error)
}

var _ pathProbeStatSource = (*l4lbdrv.L4LB)(nil)

// packetSizeBuckets / isnLsbBuckets are the histogram thresholds the eBPF stat
// maps are aggregated into — copied verbatim from ksdk's sendEBPFStats so the
// prometheus series line up with the data plane's kernel-side bucketing.
var packetSizeBuckets = []uint32{64, 128, 256, 512, 1024, 1280, 1460, 1500, 1518, 9000}

var isnLsbBuckets = []uint8{
	0x00, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80,
	0x90, 0xA0, 0xB0, 0xC0, 0xD0, 0xE0, 0xF0, 0xFF,
}

// DriverFactory builds the driver from the staged config. prev is nil at Start;
// on a balancer-object reload it is the running driver, which the new one takes
// over from without a gap. On error prev must still be running as before; on
// success the caller Releases prev.
type DriverFactory func(fix *l4lbdrv.FixedConfig, dyn *l4lbdrv.DynamicConfig, prev Driver) (Driver, error)

// L4lbdrvFactory builds the real eBPF driver (needs an XDP host + eBPF objects).
func L4lbdrvFactory(logger *slog.Logger) DriverFactory {
	return func(fix *l4lbdrv.FixedConfig, dyn *l4lbdrv.DynamicConfig, prev Driver) (Driver, error) {
		if prev == nil {
			return l4lbdrv.New(logger, fix, dyn)
		}
		p, ok := prev.(*l4lbdrv.L4LB)
		if !ok {
			return nil, fmt.Errorf("l4lb: cannot take over from a %T", prev)
		}
		return l4lbdrv.Replace(logger, fix, dyn, p)
	}
}

// StubFactory builds a logging stub driver (demos / non-XDP hosts).
func StubFactory(logger *slog.Logger) DriverFactory {
	return func(_ *l4lbdrv.FixedConfig, _ *l4lbdrv.DynamicConfig, _ Driver) (Driver, error) {
		return &StubDriver{logger: logger}, nil
	}
}

// Controller holds the l4lb instance (nil until Start) and the staged config,
// guarding all access with a lock — mirroring l4lbControllerAgent.
type Controller struct {
	mu      sync.Mutex
	drv     Driver
	fix     *l4lbdrv.FixedConfig
	dyn     *l4lbdrv.DynamicConfig
	factory DriverFactory
	logger  *slog.Logger
	// promMetrics is the live prometheus surface served at /metrics-over-transport.
	promMetrics *stat.PromMetrics
	// serverID is this node's CP-assigned ServerID, reported back as LbId so the
	// peering identity is symmetric with popcache backends.
	serverID uint32
	// lc tracks the authoritative app lifecycle (Initialized/Running/Stopped/Error),
	// reported as the first Stats entry's AppStatus.
	lc *stat.AppLifecycle
	// loaded identifies the eBPF objects the running driver was built from (zero
	// while stopped), so a SetBalancerObject naming the same objects is a no-op.
	loaded objectIdentity
	// refused says which selected objects this binary could not run and why (""
	// when the running ones are the selected ones): the previous or the embedded
	// pair runs instead, or nothing does. startErr is why the last Start failed.
	refused  string
	startErr string
	// standIn: the running driver is the embedded pair, in place of the selection
	// c.fix names. triedID is what that selection's files were when last tried.
	standIn bool
	triedID objectIdentity
	// embedded reports whether this binary carries its own objects
	// (l4lbdrv.EmbeddedObjects; tests replace it).
	embedded func() (*l4lbdrv.ObjectPair, error)
	// servingV4 and servingV6 are the VIPs the running driver programmed without
	// an error (invalid while stopped, or after an update of that VIP failed):
	// what the BGP speaker may announce (bgp.go).
	servingV4 netip.Addr
	servingV6 netip.Addr
	// portFilterLive: the running driver programmed c.dyn.PortFilter without
	// an error (at build, or the last live SetPortFilter). The BGP speaker
	// announces a VIP only while the filter covers it (bgp.go).
	portFilterLive bool
	// destsLive: the running driver has destinations, programmed without an error. It
	// carries no packet without (bgp.go). They start with the node itself, so they alone
	// do not say that there is a backend (hasBackendLocked).
	destsLive bool
	// routesLive: the running driver programmed c.dyn.PortRoutes without an error. If not,
	// the port table says what it has instead (routesToNodeLocked).
	routesLive bool

	// BGP speaker (bgp.go). bgpMu serializes starting and stopping bgpLoop and
	// is never taken with mu held; the fields below it are under mu, except
	// bgpCancel / bgpDone (under bgpMu) and bgpKick.
	bgpMu         sync.Mutex
	bgpCancel     context.CancelCauseFunc
	bgpDone       chan struct{}
	bgpKick       chan struct{}
	bgpSet        dataplane.BgpSpeakerSetting
	bgpSp         *speaker.Speaker // the running speaker, nil when none
	bgpLeftOut    []string         // the last decision's VIPs left out, and why
	bgpNotRunning string           // why no speaker runs while one is declared
	bgpHeldUntil  time.Time        // with no speaker: until when the router may keep routes of the last one
	// bgpStopping: Stop is withdrawing the routes before it detaches (the
	// balancer counts as not running for the decision).
	bgpStopping bool
	// bfdSeen is the last look at the BFD session (bfd.go); nil: none yet.
	bfdSeen *bfdSeen
	// ifaceAddr and ifaceAddr6 find the bound interface's IPv4 and IPv6 address
	// (interfaceIPv4, interfaceIPv6; tests replace them), bgpPollEvery and bgpRetryMin pace the loop and the
	// speaker's redial (0: the speaker's default).
	ifaceAddr    func(iface string, router netip.Addr, vips []netip.Addr) (addr netip.Addr, onLink bool, err error)
	ifaceAddr6   func(string, []netip.Addr) (netip.Addr, error)
	bgpPollEvery time.Duration
	bgpRetryMin  time.Duration
	// xdpAttached reports whether the balancer's XDP program is attached to
	// the interface (l4lbdrv.XDPAttached; tests replace it): whether the data
	// plane forwards whatever this process does (bgp.go, graceful restart).
	xdpAttached func(iface, pinDir string) (bool, error)
	// hostStopping reports whether the machine is going down (systemStopping; tests
	// replace it).
	hostStopping func() bool
	// bgpRestartTime is the graceful restart time the speaker advertises and
	// the longest End-of-RIB is held for a balancer that is not back yet;
	// bgpDrainWait bounds how long Stop waits for the withdrawal to be sent
	// and bgpDrainSettle is how long it then gives the router (bgp.go).
	bgpRestartTime time.Duration
	bgpDrainWait   time.Duration
	bgpDrainSettle time.Duration
	bgpForwarding  *xdpForwarding

	// probes measures the paths to the destinations (pathprobe.go).
	probes *pathprobe.Prober
}

// objectIdentity is what a driver was built from: the object paths and pin dir,
// plus the content hash of each object file ("" for an unset path). The embedded
// pair has the path l4lbdrv.EmbeddedName.
type objectIdentity struct {
	bin, crypto, pinDir string
	binSum, cryptoSum   string
}

// identify hashes the object files fix names. An unreadable file is reported as
// an error: the caller treats that as "changed" and lets the driver build fail
// with the real cause.
func (c *Controller) identify(fix *l4lbdrv.FixedConfig) (objectIdentity, error) {
	if fix.UsesEmbedded() {
		id := objectIdentity{pinDir: fix.EBPFPinDir}
		if p, err := c.embedded(); err == nil {
			id.bin, id.crypto = l4lbdrv.EmbeddedName, l4lbdrv.EmbeddedName
			id.binSum, id.cryptoSum = p.LB.Sum(), p.Crypto.Sum()
		}
		return id, nil
	}
	id := objectIdentity{bin: fix.BinPath, crypto: fix.CryptoBin, pinDir: fix.EBPFPinDir}
	var err error
	if id.binSum, err = fileSum(fix.BinPath); err != nil {
		return id, err
	}
	id.cryptoSum, err = fileSum(fix.CryptoBin)
	return id, err
}

func fileSum(path string) (string, error) {
	if path == "" {
		return "", nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

// buildLocked creates a driver from fix (identified as id; idErr if the files could
// not be hashed) and makes it the running one, fix the staged config and id what
// it was built from. With prev (the running driver) the new driver takes over
// from it and prev is Released; if the build fails, prev stays the running driver
// and nothing changes. Caller holds c.mu; c.drv is prev.
func (c *Controller) buildLocked(why string, fix *l4lbdrv.FixedConfig, id objectIdentity, idErr error, prev Driver) error {
	d, err := c.factory(fix, c.dyn, prev)
	if err != nil {
		if prev == nil {
			c.lc.SetError()
		}
		return err
	}
	if prev != nil {
		if err := prev.Release(); err != nil && c.logger != nil {
			c.logger.Warn("l4lb: release the replaced driver", "error", err)
		}
	}
	c.drv = d
	c.fix = fix
	c.refused, c.startErr, c.standIn = "", "", false
	c.loaded = id
	c.servingV4, c.servingV6 = netip.Addr{}, netip.Addr{}
	if c.dyn.VIP.Is4() {
		c.servingV4 = c.dyn.VIP
	}
	if c.dyn.VIPv6.Is6() {
		c.servingV6 = c.dyn.VIPv6
	}
	c.portFilterLive = true // a built driver programmed the staged filter
	c.destsLive = len(c.dyn.Dests) > 0
	c.routesLive = true // likewise
	c.kickBGP()
	if idErr != nil {
		c.loaded = objectIdentity{} // unknown: the next SetBalancerObject reloads
	}
	c.lc.SetRunning()
	if c.logger != nil {
		c.logger.Info("l4lb: driver built", "why", why, "object", id.bin, "object_sha256", short(id.binSum),
			"crypto_object", id.crypto, "crypto_sha256", short(id.cryptoSum), "pin_dir", id.pinDir)
	}
	return nil
}

func short(sum string) string {
	if len(sum) > 16 {
		return sum[:16]
	}
	return sum
}

// SetServerID records the CP-assigned ServerID (reported back as LbId).
func (c *Controller) SetServerID(id uint32) {
	c.mu.Lock()
	c.serverID = id
	c.mu.Unlock()
}

func (c *Controller) UpdateRemote(_ []stat.DestEntry) error { return nil } // popcache-only

// UpdateDestinations stages (before start) or applies (after) the eBPF dest table
// — the popcache backends the CP computed from reported stats (stat/dest.go).
func (c *Controller) UpdateDestinations(dests []stat.DestEntry) error {
	entries := make(l4lbdrv.DestinationEntries, len(dests))
	for i, d := range dests {
		entries[i] = l4lbdrv.DestinationEntry{IPAddr: d.IPAddr, HardwareAddr: d.HardwareAddr, ServerID: d.ServerID}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.drv == nil {
		c.dyn.Dests = entries
		return nil
	}
	defer c.kickBGP()
	if err := c.drv.UpdateDestinations(entries); err != nil {
		c.destsLive = false // not known to be programmed: announce nothing over BGP
		return err
	}
	if len(entries) > 0 { // the driver keeps what it has over an empty set
		c.dyn.Dests = entries // the real driver shares c.dyn and has done it already
		c.destsLive = true
		c.syncedLocked()
	}
	return nil
}

// syncedLocked is for after an update that the driver took: each one programs the whole
// config (l4lbdrv.L4LB.Sync), so also the port routes that failed before. Caller holds mu.
func (c *Controller) syncedLocked() {
	if !c.routesLive {
		c.routesLive = true
		c.kickBGP()
	}
}

// SetPortRoutes stages (before start) or applies (after) the port routes: the
// (proto, port)s sent to one node, or per flow to a pool of nodes (several
// routes with the same (proto, port)), instead of the popcache backends (the
// l4_route resource), and with them which sources may send to a port (policies; a port
// without one takes every source). The staged set is part of the dynamic config, so a
// driver rebuilt by Start or SetBalancerObject programs it too. With a balancer object
// that predates source policies the set is still staged, and the error says that the
// ports with a policy are closed. A set that does not fit the port table beside the port
// filter is taken only in part (dataplane.PortTableFullError).
func (c *Controller) SetPortRoutes(routes []dataplane.PortRoute, policies []dataplane.SourcePolicy) error {
	out, pols, err := driverRoutes(routes, policies)
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	// Routes and the port filter share one table: a set it cannot hold is
	// not stored (the running driver's config is c.dyn).
	if err := l4lbdrv.ValidatePortTable(out, pols, c.dyn.PortFilter); err != nil {
		err = fmt.Errorf("l4lb: %w", err)
		if c.dyn.PortRoutes == nil {
			return err // none were pushed yet: there is nothing to take away
		}
		had := c.tablePortsLocked()
		routes = slices.DeleteFunc(slices.Clone(routes), func(r dataplane.PortRoute) bool { return !had[tablePort{r.Proto, r.Port}] })
		policies = slices.DeleteFunc(slices.Clone(policies), func(p dataplane.SourcePolicy) bool { return !had[tablePort{p.Proto, p.Port}] })
		out, pols, terr := driverRoutes(routes, policies)
		if terr != nil {
			return errors.Join(err, terr)
		}
		// Once stored it is what this process goes by, whatever the driver says of it: the
		// checkpoint must have it too, or its two sets may not fit together.
		terr = c.applyRoutesLocked(out, pols)
		return &dataplane.PortTableFullError{Err: errors.Join(err, terr), Routes: routes, Policies: policies}
	}
	return c.applyRoutesLocked(out, pols)
}

// applyRoutesLocked stores routes and policies, which fit the port table, and programs
// them. Caller holds mu.
func (c *Controller) applyRoutesLocked(routes []l4lbdrv.PortRoute, policies []l4lbdrv.SourcePolicy) error {
	c.dyn.PortRoutes, c.dyn.SourcePolicies = routes, policies
	if c.drv == nil {
		return nil
	}
	defer c.kickBGP()
	err := c.drv.UpdatePortRoutes(routes, policies)
	// Without source policies in the object the routes are programmed all the same.
	c.routesLive = err == nil || errors.Is(err, l4lbdrv.ErrSourcePolicyUnsupported)
	if errors.Is(err, l4lbdrv.ErrSourcePolicyUnsupported) {
		return fmt.Errorf("l4lb: %w: %w", dataplane.ErrSourcePolicyWithheld, err)
	}
	return err
}

// routesToNodeLocked reports whether the running driver's port table is known to lead to a
// node. Caller holds mu.
func (c *Controller) routesToNodeLocked() bool {
	r, ok := c.drv.(routeReporter)
	if !ok {
		return false
	}
	left, err := r.RoutesToNode()
	if err != nil && c.logger != nil {
		c.logger.Error("l4lb: cannot tell which port routes are left after the failed update", "error", err)
	}
	return left && err == nil
}

// tablePort is a port in the port table.
type tablePort struct {
	proto string
	port  uint16
}

// tablePortsLocked is the ports that take room in the port table now
// (l4lbdrv.ValidatePortTable). A set of routes, or a filter, without others fits beside
// what is there. Caller holds mu.
func (c *Controller) tablePortsLocked() map[tablePort]bool {
	had := map[tablePort]bool{}
	add := func(proto uint8, port uint16) {
		name := "tcp"
		if proto == syscall.IPPROTO_UDP {
			name = "udp"
		}
		had[tablePort{name, port}] = true
	}
	for _, r := range c.dyn.PortRoutes {
		add(r.Proto, r.Port)
	}
	for _, p := range c.dyn.SourcePolicies {
		add(p.Proto, p.Port)
	}
	if c.dyn.PortFilter != nil {
		for _, v := range c.dyn.PortFilter.VIPs {
			for _, p := range v.Allow {
				add(p.Proto, p.Port)
			}
		}
	}
	return had
}

// driverRoutes is routes and policies as the driver takes them, checked but for the room
// in the port table.
func driverRoutes(routes []dataplane.PortRoute, policies []dataplane.SourcePolicy) ([]l4lbdrv.PortRoute, []l4lbdrv.SourcePolicy, error) {
	out := make([]l4lbdrv.PortRoute, 0, len(routes))
	for _, r := range routes {
		proto, err := ipProto(r.Proto)
		if err != nil {
			return nil, nil, fmt.Errorf("l4lb: port route %s:%d: %w", r.Proto, r.Port, err)
		}
		out = append(out, l4lbdrv.PortRoute{Proto: proto, Port: r.Port,
			Dest: l4lbdrv.DestinationEntry{IPAddr: r.Dest.IPAddr, HardwareAddr: r.Dest.HardwareAddr}})
	}
	if err := l4lbdrv.ValidatePortRoutes(out); err != nil {
		return nil, nil, fmt.Errorf("l4lb: %w", err)
	}
	pols := make([]l4lbdrv.SourcePolicy, 0, len(policies))
	for _, p := range policies {
		proto, err := ipProto(p.Proto)
		if err != nil {
			return nil, nil, fmt.Errorf("l4lb: source policy %s:%d: %w", p.Proto, p.Port, err)
		}
		pols = append(pols, l4lbdrv.SourcePolicy{Proto: proto, Port: p.Port, Allow: p.Allow, Deny: p.Deny})
	}
	if err := l4lbdrv.ValidateSourcePolicies(pols); err != nil {
		return nil, nil, fmt.Errorf("l4lb: %w", err)
	}
	return out, pols, nil
}

// ipProto is the IP protocol number of "tcp" or "udp".
func ipProto(name string) (uint8, error) {
	switch name {
	case "tcp":
		return syscall.IPPROTO_TCP, nil
	case "udp":
		return syscall.IPPROTO_UDP, nil
	}
	return 0, errors.New("protocol must be tcp or udp")
}

// SetSourceBlocks stages (before start) or applies (after) the source blocks:
// source prefixes whose VIP-destined packets XDP drops until each one's expiry
// (the source_block resource). Like the port routes, the staged set is part of
// the dynamic config, so a rebuilt driver programs it too.
func (c *Controller) SetSourceBlocks(blocks []dataplane.SourceBlock) error {
	out := make([]l4lbdrv.SourceBlock, 0, len(blocks))
	for _, b := range blocks {
		out = append(out, l4lbdrv.SourceBlock{Prefix: b.Prefix, Expires: b.Expires})
	}
	if err := l4lbdrv.ValidateSourceBlocks(out); err != nil {
		return fmt.Errorf("l4lb: %w", err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.dyn.SourceBlocks = out
	if c.drv == nil {
		return nil
	}
	return c.drv.UpdateSourceBlocks(out)
}

// sourceBlockResyncEvery is how soon source blocks follow a change of the node's clock
// and a failed write is tried again: the control plane's own retry of a push.
const sourceBlockResyncEvery = 5 * time.Second

// RunSourceBlockResync keeps the programmed source blocks right between two pushes,
// until ctx ends. The control plane pushes a set only when it changes, and may be out of
// reach: neither a clock that was set after a restore nor a write that failed then would
// be made up for.
func (c *Controller) RunSourceBlockResync(ctx context.Context) {
	t := time.NewTicker(sourceBlockResyncEvery)
	defer t.Stop()
	last := ""
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			last = c.resyncSourceBlocks(last)
		}
	}
}

// resyncSourceBlocks is one round of RunSourceBlockResync. It returns the error it
// met ("": none); last is the round before's, not logged again.
func (c *Controller) resyncSourceBlocks(last string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.drv == nil {
		return ""
	}
	done, err := c.drv.ResyncSourceBlocks()
	if err != nil {
		if c.logger != nil && err.Error() != last {
			c.logger.Error("l4lb: source blocks are not all programmed; trying again", "every", sourceBlockResyncEvery, "error", err)
		}
		return err.Error()
	}
	if done && c.logger != nil {
		c.logger.Info("l4lb: source blocks programmed again: the clock was set, or a write had failed", "blocks", len(c.dyn.SourceBlocks))
	}
	return ""
}

// SetPortFilter stages (before start) or applies (after) the port filter: per
// VIP, the only (proto, port)s forwarded besides routed ones (B7; derived by
// the control plane from the router ACL declarations, switched on per VIP by
// the vip resource's port_filter). Part of the dynamic config like the routes,
// so a rebuilt driver programs it too. With a balancer object that predates the
// filter the set is still staged, and the error says every port is forwarded. A set
// that does not fit the port table beside the routes is taken only in part
// (dataplane.PortTableFullError); a VIP not filtered so far then stays so, for its declared
// ports would be closed.
func (c *Controller) SetPortFilter(vips []dataplane.PortFilterVIP) error {
	f, err := driverFilter(vips)
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	// Not stored, as for the routes (shared table).
	if err := l4lbdrv.ValidatePortTable(c.dyn.PortRoutes, c.dyn.SourcePolicies, f); err != nil {
		err = fmt.Errorf("l4lb: %w", err)
		if c.dyn.PortFilter == nil {
			return err // none was pushed yet: there is nothing to take away
		}
		had, filtered := c.tablePortsLocked(), map[netip.Addr]bool{}
		for _, v := range c.dyn.PortFilter.VIPs {
			filtered[v.VIP.Unmap()] = true
		}
		part := []dataplane.PortFilterVIP{}
		for _, v := range vips {
			if filtered[v.VIP.Unmap()] {
				v.Ports = slices.DeleteFunc(slices.Clone(v.Ports), func(p dataplane.PortFilterPort) bool { return !had[tablePort{p.Proto, p.Port}] })
				part = append(part, v)
			}
		}
		f, terr := driverFilter(part)
		if terr != nil {
			return errors.Join(err, terr)
		}
		terr = c.applyFilterLocked(f) // stored whatever it says, as for the routes
		return &dataplane.PortTableFullError{Err: errors.Join(err, terr), Filter: part}
	}
	return c.applyFilterLocked(f)
}

// driverFilter is vips as the driver takes them, checked but for the room in the port table.
func driverFilter(vips []dataplane.PortFilterVIP) (*l4lbdrv.PortFilter, error) {
	f := &l4lbdrv.PortFilter{VIPs: make([]l4lbdrv.PortFilterVIP, 0, len(vips))}
	for _, v := range vips {
		fv := l4lbdrv.PortFilterVIP{VIP: v.VIP, Allow: make([]l4lbdrv.PortFilterPort, 0, len(v.Ports))}
		for _, p := range v.Ports {
			proto, err := ipProto(p.Proto)
			if err != nil {
				return nil, fmt.Errorf("l4lb: port filter %s: %s:%d: %w", v.VIP, p.Proto, p.Port, err)
			}
			fv.Allow = append(fv.Allow, l4lbdrv.PortFilterPort{Proto: proto, Port: p.Port})
		}
		f.VIPs = append(f.VIPs, fv)
	}
	if err := l4lbdrv.ValidatePortFilter(f); err != nil {
		return nil, fmt.Errorf("l4lb: %w", err)
	}
	return f, nil
}

// applyFilterLocked stores f, which fits the port table, and programs it. Caller holds mu.
func (c *Controller) applyFilterLocked(f *l4lbdrv.PortFilter) error {
	// Stored whatever the live driver says (as the routes are): a rebuilt
	// driver (another object) programs it, and with an object that predates
	// the filter it waits there for one that has it.
	c.dyn.PortFilter = f
	if c.drv == nil {
		return nil
	}
	defer c.kickBGP()
	if err := c.drv.UpdatePortFilter(f); err != nil {
		c.portFilterLive = false // not known to be programmed: announce nothing over BGP
		return fmt.Errorf("l4lb: %w", err)
	}
	c.portFilterLive = true
	c.syncedLocked()
	return nil
}

// New returns a Controller staged with the original's defaults (MTU 1500, fixed
// routing salt) and the given driver factory. logger is used for live SyncSecret
// programming (may be nil).
func New(fix *l4lbdrv.FixedConfig, factory DriverFactory, logger *slog.Logger) *Controller {
	c := &Controller{
		fix:          fix,
		dyn:          &l4lbdrv.DynamicConfig{MTU: 1500, RoutingRandom: [4]byte{0xa5, 0xa5, 0xa5, 0xa5}},
		factory:      factory,
		logger:       logger,
		promMetrics:  &stat.PromMetrics{},
		lc:           stat.NewAppLifecycle(),
		embedded:     l4lbdrv.EmbeddedObjects,
		bgpKick:      make(chan struct{}, 1),
		ifaceAddr:    interfaceIPv4,
		ifaceAddr6:   interfaceIPv6,
		bgpPollEvery: bgpPoll,
		xdpAttached:  l4lbdrv.XDPAttached,
		hostStopping: systemStopping,
		// The restart time covers the agent's restart, plus the restore of the
		// last applied config (the default --restore-after is a minute) when
		// the control plane is unreachable; 120s is also the common default
		// of routers' restart timers.
		bgpRestartTime: 120 * time.Second,
		bgpDrainWait:   5 * time.Second,
		bgpDrainSettle: time.Second,
	}
	c.bgpForwarding = &xdpForwarding{c: c}
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	c.probes = pathprobe.New(c.probeTargets, logger)
	c.dyn.PathProbeTag = c.probes.Tag()
	return c
}

// DpType identifies this dataplane to the common substrate (dataplane.Hooks).
func (c *Controller) DpType() string { return "l4lb" }

// RestoresAppliedConfig opts l4lb into dataplane.Restorable: every setting it
// serves arrives through the Hooks, and staged values replayed before Start
// build the same driver the control plane's pushes would.
func (c *Controller) RestoresAppliedConfig() {}

var _ dataplane.Restorable = (*Controller)(nil)

// loadedObjectsLocked names the running driver's objects as dp_object names a
// slot's: "balancer/<role>=<file>@sha256:<12 hex>".
func (c *Controller) loadedObjectsLocked() []string {
	if c.drv == nil {
		return nil
	}
	var out []string
	for _, o := range []struct{ role, path, sum string }{{"crypto", c.loaded.crypto, c.loaded.cryptoSum}, {"lb", c.loaded.bin, c.loaded.binSum}} {
		if o.sum != "" {
			out = append(out, "balancer/"+o.role+"="+filepath.Base(o.path)+"@sha256:"+o.sum[:12])
		}
	}
	return out
}

func (c *Controller) refusedObjectsLocked() []string {
	if c.refused == "" {
		return nil
	}
	return []string{"balancer: " + c.refused}
}

// objectStatLocked reports which objects run and which were refused (nil: neither).
func (c *Controller) objectStatLocked() *pbstat.Stats {
	loaded, refused := c.loadedObjectsLocked(), c.refusedObjectsLocked()
	if len(loaded) == 0 && len(refused) == 0 {
		return nil
	}
	st := &pbstat.DpObjectStat{}
	if len(loaded) > 0 {
		st.LoadedObjects = &pbstat.StringList{Items: loaded}
	}
	if len(refused) > 0 {
		st.RefusedObjects = &pbstat.StringList{Items: refused}
	}
	return &pbstat.Stats{DpObject: st}
}

// attachProblemLocked says what is wrong with the running driver's attachment to the
// interface. Caller holds c.mu.
func (c *Controller) attachProblemLocked() string {
	if r, ok := c.drv.(attachReporter); ok {
		return r.AttachProblem()
	}
	return ""
}

// detachedLocked reports whether the running driver's program is off the interface.
// Caller holds c.mu.
func (c *Controller) detachedLocked() bool {
	r, ok := c.drv.(detachReporter)
	return ok && r.Detached()
}

// LocalStatus is what the node's status file says (dataplane.LocalStatusReporter).
func (c *Controller) LocalStatus() dataplane.LocalStatus {
	c.mu.Lock()
	defer c.mu.Unlock()
	return dataplane.LocalStatus{
		AppStatus:      c.lc.Status().String(),
		Error:          c.startErr,
		Degraded:       c.attachProblemLocked(),
		LoadedObjects:  c.loadedObjectsLocked(),
		RefusedObjects: c.refusedObjectsLocked(),
	}
}

var _ dataplane.LocalStatusReporter = (*Controller)(nil)

// Stats returns the per-dp extra Stats entries reported via StreamStats: the
// observed VIP set as the Vip resource's status, plus the eBPF stat counters when
// the live driver is running on an XDP host. The substrate supplies node identity
// / host realtime on a separate base entry.
func (c *Controller) Stats() []*pbstat.Stats {
	c.mu.Lock()
	defer c.mu.Unlock()
	var entries []*pbstat.Stats
	// Observed VIP set -> Vip resource status; plus peering identity (bound
	// interface / LbId / AppStatus) once the driver is running, mirroring popcache.
	vips := c.vipsLocked()
	running := c.drv != nil && c.dyn.InterfaceName != "" && c.serverID != 0
	if len(vips) > 0 || running {
		app := &pbstat.CdnAppRealtimeStat{}
		if len(vips) > 0 {
			app.Vip = &pbstat.StringList{Items: vips}
		}
		if running {
			id := c.serverID
			appstat := uint32(consts.AppStatusRunning)
			app.BoundIfaces = &pbstat.StringList{Items: []string{c.dyn.InterfaceName}}
			app.LbId = &id
			app.Appstat = &appstat
		}
		entries = append(entries, &pbstat.Stats{CdnAppRealtime: app})
	}
	// eBPF counters -> L4Lb stat + live prometheus update.
	if l4 := c.sampleL4lbStatLocked(); l4 != nil {
		entries = append(entries, &pbstat.Stats{L4Lb: l4})
	}
	if o := c.objectStatLocked(); o != nil {
		entries = append(entries, o)
	}
	// BGP session, the routes announced and why a VIP is not (bgp.go).
	if b := c.bgpStatLocked(); b != nil {
		entries = append(entries, b)
	}
	return append([]*pbstat.Stats{c.lc.Stat()}, entries...)
}

// sampleL4lbStatLocked polls the eBPF stat maps (only when the live driver exposes
// them — i.e. started on an XDP host), updates the prometheus surface, and returns
// the L4Lb stat proto (nil on the stub driver or before start). Unlike ksdk's
// l4lbControllerAgent.sendEBPFStats it reports every sample, not only on change:
// the kscale CP cache replaces a node's whole batch, so an unchanged-and-skipped
// entry would drop out of the CP (see dns/control Stats). Caller must hold c.mu.
func (c *Controller) sampleL4lbStatLocked() *pbstat.L4LbStat {
	src, ok := c.drv.(statSource)
	if !ok {
		return nil // stub driver / not started: no eBPF maps to read
	}
	counters, err := src.GetCounters()
	if err != nil {
		c.logf("get eBPF counters", err)
		return nil
	}
	ips, err := src.GetSrcIPCounters()
	if err != nil {
		c.logf("get source IP counters", err)
		return nil
	}
	// An lb.o built before per-source SYN counting has no SYN map: report
	// no SYN counts rather than dropping the whole sample.
	syns := &l4lbdrv.SrcIPCounts{}
	if s, err := src.GetSrcIPSynCounters(); err == nil {
		syns = s
	} else if !errors.Is(err, l4lbdrv.ErrNoSynCounters) {
		c.logf("get source IP SYN counters", err)
		return nil
	}
	// Likewise the QUIC long header counts: an lb.o built before them (or a
	// driver without them) reports none.
	quicLong := &l4lbdrv.QUICLongCounts{}
	if qs, ok := c.drv.(quicLongSource); ok {
		if q, err := qs.GetQUICLongCounters(); err == nil {
			quicLong = q
		} else if !errors.Is(err, l4lbdrv.ErrNoQUICLongCounters) {
			c.logf("get QUIC long header counters", err)
			return nil
		}
	}
	pkts, err := src.GetPacketSizeCounters(packetSizeBuckets)
	if err != nil {
		c.logf("get packet size counters", err)
		return nil
	}
	dist, err := src.GetISNLsbDistribution(isnLsbBuckets)
	if err != nil {
		c.logf("get ISN LSB distribution", err)
		return nil
	}
	var pfDrops uint64
	if pf, ok := c.drv.(portFilterStatSource); ok {
		tcp, udp, err := pf.PortFilterDrops()
		if err != nil {
			c.logf("get port filter drop counts", err)
			return nil
		}
		pfDrops = tcp + udp
	}
	var spDrops uint64
	if sp, ok := c.drv.(sourcePolicyStatSource); ok {
		tcp, udp, err := sp.SourcePolicyDrops()
		if err != nil {
			c.logf("get source policy drop counts", err)
			return nil
		}
		spDrops = tcp + udp
	}
	var fnForwarded, fnDropped uint64
	if fn, ok := c.drv.(fragNeededStatSource); ok {
		if fnForwarded, fnDropped, err = fn.FragNeededCounts(); err != nil {
			c.logf("get frag needed counts", err)
			return nil
		}
	}
	var probeReplies uint64
	if pp, ok := c.drv.(pathProbeStatSource); ok {
		if probeReplies, err = pp.PathProbeReplies(); err != nil {
			c.logf("get path probe reply count", err)
			return nil
		}
	}
	probes, probeErr := c.probes.Stat()
	newStat := stat.L4lbStat{
		EbpfStats:                           *counters,
		SourceIPPacketCount:                 *ips,
		SourceIPSynCount:                    *syns,
		QUICLongHeaderCount:                 *quicLong,
		PacketSizeDistribution:              *pkts,
		ISNLeastSignificantByteDistribution: *dist,
		PortFilterDropTotal:                 pfDrops,
		FragNeededForwardTotal:              fnForwarded,
		FragNeededDropTotal:                 fnDropped,
		XdpAttachError:                      c.attachProblemLocked(),
		PathProbes:                          probes,
		PathProbeError:                      probeErr,
		SourcePolicyDropTotal:               spDrops,
		PathProbeReplyTotal:                 probeReplies,
	}
	c.promMetrics.L4lbEbpfEnabled = true
	c.promMetrics.UpdateL4lbStat(&newStat)
	return newStat.ToProto()
}

func (c *Controller) logf(msg string, err error) {
	if c.logger != nil {
		c.logger.Error("l4lb stat: "+msg, "error", err)
	}
}

// PromMetrics returns the live prometheus surface (eBPF counters once the data
// plane is running on an XDP host) served at /metrics-over-transport.
func (c *Controller) PromMetrics() *stat.PromMetrics { return c.promMetrics }

// vipsLocked is the VIPs reported to the control plane (vip.applied_on, and
// reconcile.VipHealth, by which the dns nodes answer): the one of each address family
// that the driver has programmed or, before the start, will. Not every VIP the node
// was told: the one told last replaces the others of its family. Caller holds mu.
func (c *Controller) vipsLocked() []string {
	v4, v6 := c.dyn.VIP, c.dyn.VIPv6
	if c.drv != nil {
		v4, v6 = c.servingV4, c.servingV6
	}
	var out []string
	for _, v := range []netip.Addr{v4, v6} {
		if v.IsValid() {
			out = append(out, v.String())
		}
	}
	return out
}

// Start builds the eBPF instance from the staged config. The context argument
// satisfies dataplane.Hooks (StartDataplane); l4lb start is synchronous so it is
// unused.
//
// If the selected objects are what fails (l4lbdrv.ObjectError: another layout, a
// missing file, a verifier refusal), Start builds from the pair embedded in this
// binary instead: nothing is serving, and that pair is the one the binary was made
// with. Any other failure fails the start, and the control plane retries it with the
// selection. The selection stays the desired one: it is tried again, without a gap,
// on every push of it and when one of its files changes, and by a later Stop ->
// Start. The refusal is reported (Stats, LocalStatus).
func (c *Controller) Start(_ context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.drv != nil {
		return fmt.Errorf("l4lb: already started")
	}
	c.refused = "" // this attempt's outcome replaces the last one's
	id, idErr := c.identify(c.fix)
	err := c.buildLocked("start", c.fix, id, idErr, nil)
	var objErr *l4lbdrv.ObjectError
	if err != nil && errors.As(err, &objErr) && !c.fix.UsesEmbedded() {
		selected, refused := c.fix, refusal(id, objErr)
		emb := selected.WithEmbedded()
		if _, eerr := c.embedded(); eerr != nil {
			err = errors.Join(err, eerr)
		} else {
			eid, eidErr := c.identify(emb)
			if eerr := c.buildLocked("start: selected objects refused, using the embedded ones", emb, eid, eidErr, nil); eerr != nil {
				err = errors.Join(err, fmt.Errorf("embedded objects: %w", eerr))
			} else {
				err = nil
				c.standIn, c.triedID = true, id
				if c.logger != nil {
					c.logger.Error("l4lb: the selected balancer objects cannot run; serving with the embedded ones", "refused", refused)
				}
			}
		}
		c.fix = selected
		c.refused = refused
	}
	if err != nil {
		c.startErr = err.Error()
		return fmt.Errorf("l4lb: start: %w", err)
	}
	return nil
}

// refusal describes selected objects that could not be run: which files, why, and what
// was in them.
func refusal(id objectIdentity, err error) string {
	return fmt.Sprintf("%s + %s: %v%s", filepath.Base(id.bin), filepath.Base(id.crypto), err, id.contents())
}

// contents is " (<file>@sha256:<12 hex>, ...)" for the object files that could be read,
// in the form of loadedObjectsLocked; "" if none could.
func (id objectIdentity) contents() string {
	var out []string
	for _, o := range []struct{ path, sum string }{{id.bin, id.binSum}, {id.crypto, id.cryptoSum}} {
		if o.sum != "" {
			out = append(out, filepath.Base(o.path)+"@sha256:"+o.sum[:12])
		}
	}
	if len(out) == 0 {
		return ""
	}
	return " (" + strings.Join(out, ", ") + ")"
}

// SetBalancerObject configures which eBPF objects this l4lb node loads (the l4lb_object
// resource). The paths are staged into the fixed config and take effect at the next
// StartDataplane; if the dataplane is already running, the driver is reloaded live —
// but only when the objects actually differ from what it was built from (paths, pin
// dir, or file content). The control plane re-pushes the desired object on every
// (re)connect, CP restarts included, and reconcile assumes a repeated push is a no-op;
// reloading unconditionally re-attached XDP each time
// (notes/bugs/bug_2026_10_15_l4lb_object_reload_on_every_connect.md). A new file
// shipped under the same name is still picked up: its content hash differs.
//
// A live reload is make-before-break (dataplane.ObjectSlot's contract): the new
// driver loads, programs its maps and swaps the XDP program while the running one
// keeps serving the VIP. If any of that fails — an object the verifier rejects, a
// truncated ELF — the error is returned (the CP records it as the node's
// l4lb_object status), the running driver and the lifecycle stay as they were,
// and the fixed config keeps naming the running objects: a later Stop -> Start
// rebuilds those (from whatever is at their paths by then), not the rejected
// ones. The CP re-pushes on every reconnect, so the new objects are retried then,
// each attempt again without a gap.
//
// While the dataplane is not started, objects this binary cannot run are staged
// without an error: the control plane does not start a node whose last push failed
// (reconcile node_run), and Start can serve with the embedded objects. The refusal
// is reported once Start has met it (Stats, LocalStatus). While the embedded pair
// stands in for a selection, a push of that selection tries it again; if it still
// fails, that is reported the same way and not as an error, which would hold back the
// start after a later stop. The fixed config names that selection, not the embedded
// pair, so Stop -> Start tries it again. Both names empty select the embedded pair.
func (c *Controller) SetBalancerObject(binPath, cryptoBin, pinDir string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	next := *c.fix
	next.BinPath = binPath
	next.CryptoBin = cryptoBin
	next.EBPFPinDir = pinDir
	if c.drv == nil {
		c.fix = &next
		c.refused = "" // about an earlier attempt; Start tries this selection
		return nil     // staged; applied at the next Start
	}
	id, idErr := c.identify(&next)
	return c.reloadLocked(&next, id, idErr)
}

// reloadLocked moves the running driver to the objects next names (identified as id),
// or keeps it and says why (SetBalancerObject). Caller holds c.mu; c.drv is not nil.
func (c *Controller) reloadLocked(next *l4lbdrv.FixedConfig, id objectIdentity, idErr error) error {
	if idErr == nil && id == c.loaded {
		c.fix, c.refused, c.standIn = next, "", false // the selection is what runs
		return nil                                    // same objects as running: nothing to reload
	}
	stoodInFor := c.standIn && *next == *c.fix
	if stoodInFor {
		c.triedID = id
	}
	if err := c.buildLocked("balancer object changed", next, id, idErr, c.drv); err != nil {
		c.refused = refusal(id, err)
		if c.logger != nil {
			c.logger.Warn("l4lb: balancer object rejected; still running the previous one",
				"object", id.bin, "object_sha256", id.binSum, "crypto_object", id.crypto, "crypto_sha256", id.cryptoSum,
				"running_object", c.loaded.bin, "running_object_sha256", c.loaded.binSum,
				"running_crypto_object", c.loaded.crypto, "running_crypto_sha256", c.loaded.cryptoSum,
				"error", err)
		}
		if stoodInFor {
			return nil // reported by c.refused
		}
		return fmt.Errorf("l4lb: reload balancer object (previous object still running): %w%s", err, id.contents())
	}
	return nil
}

// OnFileReceived tries the selection again when one of its files arrives while the
// embedded pair stands in for it: the file may have been missing, or another one, when
// it was last tried (dataplane.FileReceiver). An older control plane sends the
// files again on every reconnect; unchanged ones are left to the push of the selection.
func (c *Controller) OnFileReceived(name string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.drv == nil || !c.standIn || (filepath.Base(c.fix.BinPath) != name && filepath.Base(c.fix.CryptoBin) != name) {
		return
	}
	next := *c.fix
	id, idErr := c.identify(&next)
	if id == c.triedID {
		return
	}
	_ = c.reloadLocked(&next, id, idErr) // logs and reports its failure
}

var _ dataplane.FileReceiver = (*Controller)(nil)

// Stop tears the eBPF instance down. A running BGP speaker first withdraws
// this node's VIP routes (drainBGPBeforeStop), so the router moves the traffic
// before the program is detached rather than after.
func (c *Controller) Stop() error {
	c.drainBGPBeforeStop()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.bgpStopping = false
	if c.drv == nil {
		return fmt.Errorf("l4lb: not started")
	}
	// The driver is gone whatever Close reports, so Stop succeeded: an error here
	// would leave the caller (and the applied-config checkpoint) believing the
	// dataplane still runs, and a retry would only get "not started".
	if err := c.drv.Close(); err != nil && c.logger != nil {
		c.logger.Warn("l4lb: close on stop", "error", err)
	}
	c.drv = nil
	c.loaded = objectIdentity{}
	c.refused, c.standIn = "", false // the next Start tries the selection again
	c.servingV4, c.servingV6 = netip.Addr{}, netip.Addr{}
	c.portFilterLive = false
	c.lc.SetStopped()
	c.kickBGP()
	return nil
}

// UpdateVip stages (before start) or applies (after) a VIP, choosing v4/v6.
// icmpEcho toggles the in-XDP echo reply for pings to this VIP. As with the VIP
// itself, there is one per family: the last applied VIP's.
func (c *Controller) UpdateVip(vip netip.Addr, icmpEcho bool) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if vip.Is4() {
		c.dyn.IcmpEcho = icmpEcho
	} else {
		c.dyn.IcmpEchoV6 = icmpEcho
	}
	defer c.kickBGP()
	if c.drv == nil {
		if vip.Is4() {
			c.dyn.VIP = vip
		} else {
			c.dyn.VIPv6 = vip
		}
		return nil
	}
	if err := c.drv.UpdateVIP(vip, icmpEcho); err != nil {
		if vip.Is4() {
			c.servingV4 = netip.Addr{} // unknown: not announced until a VIP update succeeds
		} else {
			c.servingV6 = netip.Addr{}
		}
		return err
	}
	// The real driver shares c.dyn and has set it already; the stub has not. A
	// driver rebuilt later (SetBalancerObject) programs this VIP.
	if vip.Is4() {
		c.dyn.VIP = vip
		c.servingV4 = vip
	} else if vip.Is6() {
		c.dyn.VIPv6 = vip
		c.servingV6 = vip
	}
	c.syncedLocked()
	return nil
}

// RemoveVip stops serving a deleted VIP: its packets go to the kernel like any that are
// not to the VIP, it is not reported any more and its BGP route is withdrawn. A VIP that
// another one of its family has replaced is not there any more, which is no error.
func (c *Controller) RemoveVip(vip netip.Addr) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.dyn.VIPDeleted = true // also if it is not here: an earlier process' program may serve it
	cur, echo, serving := &c.dyn.VIPv6, &c.dyn.IcmpEchoV6, &c.servingV6
	if vip.Is4() {
		cur, echo, serving = &c.dyn.VIP, &c.dyn.IcmpEcho, &c.servingV4
	}
	if !vip.IsValid() || *cur != vip {
		return nil
	}
	defer c.kickBGP()
	*serving = netip.Addr{} // whether or not the driver manages: not to be announced
	if c.drv != nil {
		if err := c.drv.RemoveVIP(vip); err != nil {
			return err
		}
		c.syncedLocked()
	}
	*cur, *echo = netip.Addr{}, false // the real driver shares c.dyn and has done it already
	return nil
}

// SyncSecret stages or applies the active QUIC-LB config's key. The XDP program
// holds one key and does not read the CID's config codepoint yet, so an accept-only
// config is ignored: installing it would decrypt the active config's CIDs with the
// wrong key until the active push that follows.
func (c *Controller) SyncSecret(cfg dataplane.SecretConfig) error {
	if cfg.AcceptOnly {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.drv == nil {
		c.dyn.SharedKey = cfg.Key
		return nil
	}
	return c.drv.SyncSecret(cfg.Key, c.logger)
}

// BindInterface stages the interface to attach XDP to (only valid before start).
func (c *Controller) BindInterface(iface string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.drv != nil {
		// Already started: the reconcile loop keeps pushing the desired interface, so
		// a redundant re-bind to the same value is a no-op; only a *different* one is
		// an error (the XDP attach can't be moved live).
		if iface == c.dyn.InterfaceName {
			return nil
		}
		return fmt.Errorf("l4lb: cannot rebind interface %q->%q after start", c.dyn.InterfaceName, iface)
	}
	c.dyn.InterfaceName = iface
	c.kickBGP()
	return nil
}

// UpdateMtu stages the MTU and re-syncs the running instance.
func (c *Controller) UpdateMtu(mtu uint16) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.dyn.MTU = mtu
	if c.drv == nil {
		return nil
	}
	if err := c.drv.Sync(); err != nil {
		return err
	}
	c.syncedLocked()
	return nil
}

// StubDriver logs instead of programming the kernel.
type StubDriver struct{ logger *slog.Logger }

func (s *StubDriver) UpdateVIP(vip netip.Addr, icmpEcho bool) error {
	s.logger.Info("l4lb stub: UpdateVIP", "vip", vip)
	return nil
}
func (s *StubDriver) RemoveVIP(vip netip.Addr) error {
	s.logger.Info("l4lb stub: RemoveVIP", "vip", vip)
	return nil
}
func (s *StubDriver) UpdateDestinations(dests l4lbdrv.DestinationEntries) error {
	s.logger.Info("l4lb stub: UpdateDestinations", "count", len(dests), "dests", dests)
	return nil
}
func (s *StubDriver) SyncSecret(secret []byte, _ *slog.Logger) error {
	s.logger.Info("l4lb stub: SyncSecret", "bytes", len(secret))
	return nil
}
func (s *StubDriver) UpdatePortRoutes(routes []l4lbdrv.PortRoute, policies []l4lbdrv.SourcePolicy) error {
	s.logger.Info("l4lb stub: UpdatePortRoutes", "routes", routes, "source_policies", policies)
	return nil
}
func (s *StubDriver) UpdateSourceBlocks(blocks []l4lbdrv.SourceBlock) error {
	s.logger.Info("l4lb stub: UpdateSourceBlocks", "blocks", blocks)
	return nil
}
func (s *StubDriver) ResyncSourceBlocks() (bool, error) { return false, nil }
func (s *StubDriver) UpdatePortFilter(f *l4lbdrv.PortFilter) error {
	s.logger.Info("l4lb stub: UpdatePortFilter", "port_filter", f.String())
	return nil
}
func (s *StubDriver) Sync() error { return nil }
func (s *StubDriver) Close() error {
	s.logger.Info("l4lb stub: Close")
	return nil
}
func (s *StubDriver) Release() error {
	s.logger.Info("l4lb stub: Release")
	return nil
}
