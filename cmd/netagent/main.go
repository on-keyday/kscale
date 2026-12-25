// Command netagent is the node's network agent (dp_type "net"): the one owner, per
// node, of the kernel state that lets l4lb-forwarded VIP traffic arrive — the VIP
// on lo (an IPv4 and an IPv6 one), a decap tunnel to each l4lb front (IPIP, and sit
// for the IPv6 VIP), rp_filter on those devices, and TCP MTU probing (docs/path-mtu.md).
//
// It exists so the processes that face the internet hold no CAP_NET_ADMIN:
// popcache serves the decapped traffic but no longer configures the network, and
// a host-ingress node (the GPU node) needs no workload agent for it either. Only
// netagent holds CAP_NET_ADMIN, and it opens no port. Design:
// notes/ai/2026_11_18_netagent_design.md.
//
// The control plane drives it through the common DataplaneService like any dp:
// UpdateVip (vip resource, dp_type "*"), BindInterface (interface resource, "*")
// and UpdateRemote (peering l4lb -> net). They arrive in no fixed order, so the
// fronts are remembered until the interface is bound. The kernel objects outlive
// the agent: if it stops, decap keeps working for the fronts it last saw. The
// tunnels carry an owner mark (netmgr.TunnelGroup) and every UpdateRemote
// reconciles the kernel's marked tunnels against the pushed fronts, so a
// restarted agent removes the tunnels of fronts dropped while it was down and
// keeps the others as they are. It does so again every convergeInterval: the control
// plane does not push what has not changed there, while the interface's address, a
// tunnel or the VIP on lo may have changed here.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/on-keyday/kscale/client"
	"github.com/on-keyday/kscale/dataplane"
	"github.com/on-keyday/kscale/internal/safe"
	"github.com/on-keyday/kscale/internal/sigctx"
	"github.com/on-keyday/kscale/logbuf"
	"github.com/on-keyday/kscale/netmgr"
	pbstat "github.com/on-keyday/kscale/protobuf/proto/stat"
	"github.com/on-keyday/kscale/stat"
)

// domain is the CA domain; default "kscale.local", overridden by --ca-domain at startup.
// It MUST match the control plane's --ca-domain (it forms this node's cert CommonName).
var domain = "kscale.local"

// vipManager is what netHooks uses of netmgr.VIPManager.
type vipManager interface {
	BindToDevice(dev string, logger *slog.Logger) error
	UpdateRemote(remotes []netmgr.RemoteInfo, logger *slog.Logger) error
	UpdateVIP(vip netip.Prefix, logger *slog.Logger) error
	RemoveVIP(vip netip.Addr, logger *slog.Logger) error
	AppliedVIPs() []netip.Addr
	Converge(logger *slog.Logger)
}

// netHooks implements dataplane.Hooks over a netmgr.VIPManager.
type netHooks struct {
	logger      *slog.Logger
	mgr         vipManager
	lc          *stat.AppLifecycle
	promMetrics *stat.PromMetrics

	mu      sync.Mutex
	iface   string // the device the tunnels are bound to ("" until BindInterface succeeds)
	remotes []netmgr.RemoteInfo
}

// startNetHooks returns the hooks over mgr and compares its state with the kernel's every
// convergeInterval until ctx ends.
func startNetHooks(ctx context.Context, mgr vipManager, logger *slog.Logger) *netHooks {
	h := newNetHooks(mgr, logger)
	safe.Go(logger, "net-converge", func() { h.keepConverged(ctx) })
	return h
}

func newNetHooks(mgr vipManager, logger *slog.Logger) *netHooks {
	lc := stat.NewAppLifecycle()
	// No start gate: the agent only applies what the CP pushes, so it is
	// operational from boot (as the workload agent). Without this Stats reports
	// no app status and the CP shows "Unknown".
	lc.SetRunning()
	return &netHooks{logger: logger, mgr: mgr, lc: lc, promMetrics: &stat.PromMetrics{}}
}

func (h *netHooks) DpType() string                            { return "net" }
func (h *netHooks) Start(context.Context) error               { h.lc.SetRunning(); return nil }
func (h *netHooks) Stop() error                               { h.lc.SetStopped(); return nil }
func (h *netHooks) SyncSecret(dataplane.SecretConfig) error   { return nil }
func (h *netHooks) UpdateMtu(uint16) error                    { return nil }
func (h *netHooks) SetServerID(uint32)                        {}
func (h *netHooks) UpdateDestinations([]stat.DestEntry) error { return nil }

// RestoresAppliedConfig opts in to dataplane.Restorable: the VIP and the tunnels
// outlive the agent but not a reboot of the node, and everything they are made
// from arrives through the Hooks. A replay over what is still there ends in
// the same state (the tunnels are reconciled against the same fronts).
func (h *netHooks) RestoresAppliedConfig() {}

// RestoreOmits: this agent has no use for the QUIC-LB secret and no start gate.
func (h *netHooks) RestoreOmits() dataplane.RestoreOmits {
	return dataplane.RestoreOmits{Secret: true, Run: true}
}

var (
	_ dataplane.Restorable     = (*netHooks)(nil)
	_ dataplane.RestoreOmitter = (*netHooks)(nil)
)

// PromMetrics is non-nil so the substrate serves /metrics (host/process/go
// telemetry); nil would leave the CP's ScrapeMetrics on a stream that closes.
func (h *netHooks) PromMetrics() *stat.PromMetrics { return h.promMetrics }

// UpdateVip puts the VIP on lo, so the decapped inner packets are local.
func (h *netHooks) UpdateVip(v netip.Addr, _ bool) error { // icmpEcho: l4lb-only
	if !v.IsValid() {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if err := h.mgr.UpdateVIP(netip.PrefixFrom(v, v.BitLen()), h.logger); err != nil {
		return fmt.Errorf("net: VIP %s on lo: %w", v, err)
	}
	return nil
}

// RemoveVip takes a deleted VIP off lo, also one that a previous run put there.
func (h *netHooks) RemoveVip(v netip.Addr) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if err := h.mgr.RemoveVIP(v, h.logger); err != nil {
		return fmt.Errorf("net: VIP %s off lo: %w", v, err)
	}
	return nil
}

// BindInterface arms the tunnels on iface, then applies the fronts that arrived
// before it. It fails only if iface cannot be bound (see applyRemotes).
func (h *netHooks) BindInterface(iface string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if iface == "" || iface == h.iface {
		return nil
	}
	if err := h.mgr.BindToDevice(iface, h.logger); err != nil {
		return fmt.Errorf("net: bind %s: %w", iface, err)
	}
	h.iface = iface
	// nil until the first UpdateRemote; an empty list received before the
	// bind is still applied, so the tunnels a previous run left are removed.
	if h.remotes != nil {
		h.applyRemotes()
	}
	return nil
}

// applyRemotes makes the tunnels of h.remotes. A failure is no error of the push that
// led here: the fronts are known, and what is missing is tried again every
// convergeInterval. As an error it would keep the push out of the checkpoint, and the
// control plane would send UpdateRemote every 3 s and BindInterface never again. The
// control plane sees it by the VIP that is missing in Stats.
func (h *netHooks) applyRemotes() {
	if err := h.mgr.UpdateRemote(h.remotes, h.logger); err != nil {
		h.logger.Error("Failed to set up the tunnels; will retry", "error", err)
	}
}

// UpdateRemote keeps one tunnel per l4lb front and VIP family (peering l4lb -> net):
// applied at once when bound, else remembered for BindInterface.
func (h *netHooks) UpdateRemote(remotes []stat.DestEntry) error {
	infos := make([]netmgr.RemoteInfo, 0, len(remotes))
	for _, r := range remotes {
		if !r.IPAddr.Is4() || len(r.HardwareAddr) != 6 {
			continue
		}
		infos = append(infos, netmgr.RemoteInfo{Address: r.IPAddr, MacAddress: [6]byte(r.HardwareAddr)})
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.remotes = infos
	if h.iface == "" {
		return nil
	}
	h.applyRemotes()
	return nil
}

// convergeInterval is how often the VIPs and the tunnels are compared with the kernel's.
// After a change of the interface's address the VIP is not served for up to this long.
const convergeInterval = 10 * time.Second

func (h *netHooks) keepConverged(ctx context.Context) {
	t := time.NewTicker(convergeInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			h.mgr.Converge(h.logger)
		}
	}
}

// Stats reports, in the lifecycle entry (readers take the first CdnAppRealtime),
// the bound interface — so the interface resource's applied_on shows this node
// and an l4_route can resolve to its address — and the VIPs whose packets the
// node takes (netmgr.AppliedVIPs), for the vip resource's applied_on.
func (h *netHooks) Stats() []*pbstat.Stats {
	life := h.lc.Stat()
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.iface != "" {
		life.CdnAppRealtime.BoundIfaces = &pbstat.StringList{Items: []string{h.iface}}
	}
	var vips []string
	for _, v := range h.mgr.AppliedVIPs() {
		vips = append(vips, v.String())
	}
	if vips != nil {
		life.CdnAppRealtime.Vip = &pbstat.StringList{Items: vips}
	}
	return []*pbstat.Stats{life}
}

func main() {
	logger := logbuf.NewStderrLogger(os.Stderr, slog.LevelInfo)
	fs := flag.NewFlagSet("netagent", flag.ExitOnError)
	addr := fs.String("addr", "127.0.0.1:9443", "control-plane UDP address")
	dataDir := fs.String("data", "/tmp/kscale-ca", "dir holding the net bootstrap token / saved cert")
	requireCAPin := client.RequireCAPinFlag(fs)
	keyStore := client.KeyStoreFlag(fs)
	node := fs.String("node", "node1", "this node's name")
	fileDir := fs.String("file-dir", "", "node-local file store (default <data>/dp_files)")
	domainFlag := fs.String("ca-domain", domain, "CA domain — must match the control plane's --ca-domain")
	restoreAfter := fs.Duration("restore-after", time.Minute, "if the control plane has not connected this long after startup, set up the VIP and the tunnels it last declared (kept in <data>/applied.net.json); 0 disables and deletes that file")
	restoreMaxAge := fs.Duration("restore-max-age", 7*24*time.Hour, "do not restore what a connected control plane last confirmed longer ago than this (0 = no limit)")
	_ = fs.Parse(os.Args[1:])
	domain = *domainFlag

	ctx, stop := sigctx.Context()
	defer stop()

	mgr, _ := netmgr.NewVIPManager() // never errors (no netlink until BindToDevice)
	hooks := startNetHooks(ctx, mgr, logger)
	if err := dataplane.Run(ctx, dataplane.Config{
		Addr:         *addr,
		DataDir:      *dataDir,
		RequireCAPin: *requireCAPin,
		Keys:         *keyStore,
		Node:         *node,
		App:          "net",
		Domain:       domain,
		FileDir:      *fileDir,
		Hooks:        hooks,
		Restore:      dataplane.RestoreConfig{After: *restoreAfter, MaxAge: *restoreMaxAge},
	}, logger); err != nil && ctx.Err() == nil && !errors.Is(err, context.Canceled) {
		logger.Error("netagent exited", "error", err)
		os.Exit(1)
	}
}
