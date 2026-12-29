// Package control is the kscale-native popcache dataplane controller — the
// framework-free re-home of ksdk's serverAgent control surface (popcache/server).
// It owns the popcache node's running HTTP cache Server and applies live config
// (TLS paths, listen ports, origin, qlog) by delegating to the Server's exported
// methods; the popcacheagent calls these controller methods directly from its
// PopcacheControlService handlers instead of routing through the agent framework.
package control

import (
	"context"
	"log/slog"
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/on-keyday/kscale/consts"
	"github.com/on-keyday/kscale/dataplane"
	"github.com/on-keyday/kscale/popcache/cache"
	"github.com/on-keyday/kscale/popcache/server"
	pbstat "github.com/on-keyday/kscale/protobuf/proto/stat"
	"github.com/on-keyday/kscale/stat"
)

// Controller owns the popcache HTTP cache Server and applies config to it live.
type Controller struct {
	srv    *server.Server
	logger *slog.Logger

	// Peering identity reported via StreamStats so the control plane can build
	// l4lb destination entries for this backend (stat/dest.go membership gate:
	// non-zero serverID + bound interface + running).
	mu         sync.Mutex
	serverID   uint32
	boundIface string
	started    bool
	runCtx     context.Context // Start's: the listeners' lifetime
	restored   bool            // see MarkRestored
	pushed     bool            // a config was pushed since the restore
	leaving    bool            // see Leave

	// opMu serializes what opens and closes the listeners.
	opMu sync.Mutex

	// lc tracks the authoritative app lifecycle, reported as the first Stats entry.
	lc *stat.AppLifecycle
}

// New builds the popcache Server (ports/origin are then set via the setters
// before Run). fileDir is the node-local file root — shared with the dataplane
// substrate's file plane so WasmService.Register reads the same files DpFile.send
// writes; "" falls back to the working directory.
// cacheLimits bounds the HTTP cache's memory; the zero value means the defaults.
func New(logger *slog.Logger, fileDir string, cacheLimits cache.Limits) (*Controller, error) {
	if fileDir == "" {
		fileDir = "."
	}
	root, err := os.OpenRoot(fileDir)
	if err != nil {
		return nil, err
	}
	srv, err := server.NewServer(server.Config{
		NodeID:             "popcache",
		InsecureListenAddr: ":80",
		SecureListenAddr:   ":443",
		HTTP3ListenAddr:    ":443",
		OriginURL:          "http://127.0.0.1:8080",
		FileDir:            root,
		CacheLimits:        cacheLimits,
	}, logger)
	if err != nil {
		return nil, err
	}
	return &Controller{srv: srv, logger: logger, lc: stat.NewAppLifecycle()}, nil
}

// Server exposes the underlying HTTP cache Server (e.g. for the agent to register
// its WasmService on the RPC manager).
func (c *Controller) Server() *server.Server { return c.srv }

// Run starts the HTTP / HTTPS / HTTP3 listeners and the metrics goroutine.
func (c *Controller) Run(ctx context.Context) error { return c.srv.Start(ctx) }

// DpType identifies this dataplane to the common substrate (dataplane.Hooks).
func (c *Controller) DpType() string { return "popcache" }

// Start satisfies dataplane.Hooks (StartDataplane) — popcache's "dataplane" is
// the HTTP cache server; bring up its listeners.
// Start is idempotent: a Start while already running (e.g. the CP's node_run
// reconcile re-issuing it after a CP restart, before this node's stats reached
// the fresh CP) is a no-op rather than an "already running" error.
func (c *Controller) Start(ctx context.Context) error {
	c.opMu.Lock()
	defer c.opMu.Unlock()
	c.mu.Lock()
	started := c.started
	c.mu.Unlock()
	if started {
		return nil
	}
	if err := c.srv.Start(ctx); err != nil {
		c.lc.SetError()
		return err
	}
	c.mu.Lock()
	c.started = true
	c.runCtx = ctx
	c.mu.Unlock()
	c.lc.SetRunning()
	return nil
}

// Stop tears down the running listeners. Returns error to satisfy dataplane.Hooks.
func (c *Controller) Stop() error {
	c.opMu.Lock()
	defer c.opMu.Unlock()
	c.srv.Stop()
	c.mu.Lock()
	c.started = false
	c.restored = false
	c.mu.Unlock()
	c.lc.SetStopped()
	return nil
}

// Leave ends the service before the process ends, without a moment in which the l4lbs send
// new connections to a node where nothing listens. It reports that the node is leaving and
// serves on for wait, in which the control plane takes the node out of the l4lbs'
// destinations if another popcache serves (reconcile's peeringMembers); then it closes the
// listeners and returns when the requests are answered or cut.
//
// The node does not become Stopped: that is what an operator does to it, and this one is
// to be started again with the next process.
func (c *Controller) Leave(wait time.Duration) {
	c.mu.Lock()
	c.leaving = true
	started := c.started // else no l4lb has it
	c.mu.Unlock()
	if started {
		c.logger.Info("popcache: leaving; serving on until the l4lbs send nothing new", "wait", wait)
		c.opMu.Lock()
		c.srv.Leave()
		c.opMu.Unlock()
		time.Sleep(wait)
	}
	c.opMu.Lock()
	defer c.opMu.Unlock()
	c.srv.StopAndWait()
}

// RestoresAppliedConfig opts popcache into dataplane.Restorable. Of the Hooks'
// values it uses the QUIC-LB secret; its config, sites and wasm modules arrive
// over its own services, which popcacheagent records (dataplane.ServiceRecord).
func (c *Controller) RestoresAppliedConfig() {}

// RestoreOmits: popcache issues connection IDs with the active QUIC-LB config and
// ignores the others.
func (c *Controller) RestoreOmits() dataplane.RestoreOmits {
	return dataplane.RestoreOmits{InactiveSecrets: true}
}

var (
	_ dataplane.Restorable     = (*Controller)(nil)
	_ dataplane.RestoreOmitter = (*Controller)(nil)
	_ dataplane.FileReceiver   = (*Controller)(nil)
)

// MarkRestored says that the config set so far is a restored one, so the Start
// that follows opens the listeners before the control plane was heard.
func (c *Controller) MarkRestored() {
	c.mu.Lock()
	c.restored, c.pushed = true, false
	c.mu.Unlock()
}

// ConfigPushed is called after a config from the control plane is applied. The
// first one after a restore reopens the listeners if they were opened with other
// ports, TLS or qlog settings: without the restore they would open only now, and
// the control plane, which sees the node running, will not start it again. Later
// changes of those settings wait for a start, as ever.
//
// If the new certificate is not on the node yet, the listeners stay as they are
// until a file arrives (OnFileReceived, ReloadTlsCert). A failure to open the new
// ones is not the push's: it leaves the node stopped with an error status, and
// the control plane starts it again (node_run), which it would not do for a node
// whose config push failed.
func (c *Controller) ConfigPushed() {
	c.mu.Lock()
	c.pushed = true
	c.mu.Unlock()
	c.reopenRestored()
}

// OnFileReceived (dataplane.FileReceiver) opens the listeners ConfigPushed could
// not, and loads a geoip database that arrived.
func (c *Controller) OnFileReceived(name string) {
	c.reopenRestored()
	c.srv.FileReceived(name)
}

func (c *Controller) reopenRestored() {
	c.opMu.Lock()
	defer c.opMu.Unlock()
	c.mu.Lock()
	due, started, ctx := c.restored && c.pushed, c.started, c.runCtx
	c.mu.Unlock()
	if !due {
		return
	}
	reopen := started && c.srv.ListenersOutdated()
	if reopen {
		if err := c.srv.CheckDefaultCert(); err != nil {
			c.logger.Warn("popcache: the control plane's listen settings differ from the restored ones, but the certificate does not load; keeping the listeners until it does", "error", err)
			return
		}
	}
	c.mu.Lock()
	c.restored = false
	c.mu.Unlock()
	if !reopen {
		return
	}
	c.logger.Info("popcache: the control plane's listen settings differ from the restored ones; reopening the listeners")
	if err := c.srv.Restart(ctx); err != nil {
		c.logger.Error("popcache: reopen the listeners", "error", err)
		c.mu.Lock()
		c.started = false
		c.mu.Unlock()
		c.lc.SetError()
	}
}

// UpdateVip is a no-op: the node's VIP on lo (and the IPIP decap tunnels) belong
// to netagent (dp_type net), so the internet-facing cache holds no CAP_NET_ADMIN.
// See notes/ai/2026_11_18_netagent_design.md.
func (c *Controller) UpdateVip(netip.Addr, bool) error { return nil }

// RemoveVip is a no-op like UpdateVip.
func (c *Controller) RemoveVip(netip.Addr) error { return nil }

// UpdateMtu is l4lb-specific (XDP MTU re-sync) and has no meaning for popcache; it
// is a no-op so the shared DataplaneService surface is uniform.
func (c *Controller) UpdateMtu(_ uint16) error                    { return nil }
func (c *Controller) UpdateDestinations(_ []stat.DestEntry) error { return nil } // l4lb-only

// BindInterface records popcache's serving interface — l4lb encapsulates to this
// interface's MAC/IP (reported via NetworkSpec), so the CP needs to know which
// interface this node is bound to. (For l4lb the same interface drives XDP.) The
// decap side of that interface is netagent's.
func (c *Controller) BindInterface(iface string) error {
	c.mu.Lock()
	c.boundIface = iface
	c.mu.Unlock()
	return nil
}

// UpdateRemote is a no-op: the l4lb fronts are peered to netagent, which owns
// the IPIP decap tunnels on this node.
func (c *Controller) UpdateRemote([]stat.DestEntry) error { return nil }

// Stats returns the per-dp extra Stats entries reported via StreamStats: the
// HTTP cache server's own metrics (hits/misses, origin) plus — when running and
// bound — a CdnAppRealtime entry carrying this backend's peering identity
// (serverID/LbId, bound interface, AppStatus) for the CP's dest reconcile. The
// substrate supplies node identity / host realtime / NetworkSpec on a base entry.
func (c *Controller) Stats() []*pbstat.Stats {
	var entries []*pbstat.Stats
	if popStat, popSpec := c.Metrics(); popStat != nil || popSpec != nil {
		entries = append(entries, &pbstat.Stats{Popcache: popStat, PopcacheSpec: popSpec})
	}
	c.mu.Lock()
	// The peering identity (BoundIfaces/LbId for the CP's dest reconcile), once
	// ready. No Vip: the VIP is netagent's, so vip.applied_on lists the net node.
	if c.started && c.boundIface != "" && c.serverID != 0 {
		id := c.serverID
		appstat := uint32(consts.AppStatusRunning)
		identity := &pbstat.CdnAppRealtimeStat{
			BoundIfaces: &pbstat.StringList{Items: []string{c.boundIface}},
			LbId:        &id,
			Appstat:     &appstat,
		}
		if leaving := c.leaving; leaving {
			identity.Leaving = &leaving
		}
		entries = append(entries, &pbstat.Stats{CdnAppRealtime: identity})
	}
	c.mu.Unlock()
	return append([]*pbstat.Stats{c.lc.Stat()}, entries...)
}

func (c *Controller) SetCertPath(p string)     { c.srv.SetCertPath(p) }
func (c *Controller) SetKeyPath(p string)      { c.srv.SetKeyPath(p) }
func (c *Controller) SetHttpPort(p uint16)     { c.srv.SetHttpPort(p) }
func (c *Controller) SetHttpsPort(p uint16)    { c.srv.SetHttpsPort(p) }
func (c *Controller) SetHttp3Port(p uint16)    { c.srv.SetHttp3Port(p) }
func (c *Controller) SetOrigin(o string) error { return c.srv.SetOrigin(o) }
func (c *Controller) SetQlogEnabled(e bool)    { c.srv.SetQlogEnabled(e) }

// SetWasmComputeBudgets sets the node-wide default/ceiling for per-module wasm
// compute budgets (0 = built-in default).
func (c *Controller) SetWasmComputeBudgets(defaultMs, maxMs uint32) {
	c.srv.SetWasmComputeBudgets(defaultMs, maxMs)
}

// SetSites replaces the set of declared sites and returns why a site's
// certificate did not load, by host name.
func (c *Controller) SetSites(sites []server.Site) map[string]error { return c.srv.SetSites(sites) }

// ReloadTlsCert re-reads the certificates (the default one and the sites') from
// disk and swaps the live ones.
func (c *Controller) ReloadTlsCert() error {
	err := c.srv.ReloadTlsCert()
	c.reopenRestored()
	return err
}

// SyncSecret makes an active QUIC-LB config the one new connection IDs are issued
// with. An accept-only config is for the load balancers alone: a server never issues
// with it, and the QUIC stack finds its own connections by the CIDs it issued, so
// there is nothing to do.
func (c *Controller) SyncSecret(cfg dataplane.SecretConfig) error {
	if cfg.AcceptOnly {
		return nil
	}
	return c.srv.SetQUICLBConfig(cfg.ConfigID, cfg.Key)
}

// SetServerID updates the server ID used by the connection-ID generator and
// records it for the peering-identity report (LbId).
func (c *Controller) SetServerID(id uint32) {
	c.mu.Lock()
	c.serverID = id
	c.mu.Unlock()
	c.srv.SetServerID(id)
}

// Metrics returns the latest popcache stat snapshots for streaming over StreamStats.
func (c *Controller) Metrics() (*pbstat.PopcacheStat, *pbstat.PopcacheSpecStat) {
	return c.srv.Metrics()
}

// PromMetrics returns the live prometheus metrics for serving at /metrics.
func (c *Controller) PromMetrics() *stat.PromMetrics { return c.srv.PromMetrics() }
