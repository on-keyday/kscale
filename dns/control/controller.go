// Package control is the kscale-native dns dataplane controller — the
// framework-free re-home of ksdk's dnsAgent (dns/agent.go). It owns the running
// authoritative DNS server (built-in miekg or the Cloudflare API backend), applies
// live config (port/domain/mail/API token/zone/ACME tokens) by delegating to the
// server's exported methods, and surfaces the server's request metrics. The
// dnsagent calls these controller methods directly from its DnsControlService
// handlers instead of routing through the agent framework; the metrics/zone
// reporting that ksdk's sendMetrics ran on a ticker is folded into Stats(),
// pull-driven by the dataplane substrate's StreamStats loop.
package control

import (
	"context"
	"log/slog"
	"net/netip"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/on-keyday/kscale/consts"
	"github.com/on-keyday/kscale/dataplane"
	"github.com/on-keyday/kscale/dns/dnsmetrics"
	"github.com/on-keyday/kscale/dns/server"
	pbstat "github.com/on-keyday/kscale/protobuf/proto/stat"
	"github.com/on-keyday/kscale/stat"
)

// Controller owns the DNS server and applies config to it live. The dns request
// counters live in `dns` (the server increments them via SetMetricsCounter);
// `zones` is the managed-zone spec, guarded by the same metrics lock as ksdk did.
type Controller struct {
	srv         server.Server
	logger      *slog.Logger
	dns         dnsmetrics.DNSMetricsWithLock
	zones       stat.DnsSpecStat
	promMetrics *stat.PromMetrics
	mu          sync.Mutex
	// vips and withdrawn are what the control plane sent on the current connection
	// (IPv4, sorted), conn that connection's number.
	vips, withdrawn []netip.Addr
	conn            int
	connCtx         context.Context // ends with the connection (nil: none yet)
	// out is every VIP that SetVips withdrew, on whichever connection, and did not name
	// as desired since; told that there was a SetVips on this connection.
	out  []netip.Addr
	told bool
	// NoSetVips is how long a connection may go without a SetVips before its control
	// plane counts as one that has none (UpdateVip). Longer than a current one takes: it
	// may first wait for two rounds of pushes, of 30s each, that another node holds up.
	// Set it before use.
	NoSetVips time.Duration
	runCtx    context.Context // Start's: the listener's lifetime
	restored  bool            // see MarkRestored
	// lc tracks the authoritative app lifecycle, reported as the first Stats entry.
	lc *stat.AppLifecycle
}

// New wires the controller to a DNS server backend (built-in or Cloudflare) and
// hooks the server's request counters into this controller's metrics so Stats()
// can report them.
func New(logger *slog.Logger, srv server.Server) *Controller {
	c := &Controller{srv: srv, logger: logger, promMetrics: &stat.PromMetrics{DnsEnabled: true}, lc: stat.NewAppLifecycle(), NoSetVips: 90 * time.Second}
	srv.SetMetricsCounter(&c.dns)
	return c
}

// Server exposes the underlying DNS server.
func (c *Controller) Server() server.Server { return c.srv }

// DpType identifies this dataplane to the common substrate (dataplane.Hooks).
func (c *Controller) DpType() string { return "dns" }

// Start brings up the DNS listener (built-in server); Cloudflare's Start reconciles
// records via the API. An error with the server running (Cloudflare refused, and
// the server retries) leaves the lifecycle at Running: a Stop must still reach it. Idempotent: a Start while running is a no-op (it used to
// fail "already running" AND flip the lifecycle to Error on a healthy server).
func (c *Controller) Start(ctx context.Context) error {
	if c.lc.Status() == consts.AppStatusRunning {
		return nil
	}
	err := c.srv.Start(ctx)
	if err != nil && !c.srv.IsRunning() {
		c.lc.SetError()
		return err
	}
	c.mu.Lock()
	c.runCtx = ctx
	c.mu.Unlock()
	c.lc.SetRunning()
	return err
}

// RestoresAppliedConfig opts dns into dataplane.Restorable: the VIP arrives through
// the Hooks, the zone over DnsControlService, which dnsagent records
// (dataplane.ServiceRecord). dnsagent turns the restore off for the Cloudflare
// backend.
func (c *Controller) RestoresAppliedConfig() {}

// RestoreOmits: dns has no use for the QUIC-LB secret.
func (c *Controller) RestoreOmits() dataplane.RestoreOmits {
	return dataplane.RestoreOmits{Secret: true}
}

var (
	_ dataplane.Restorable     = (*Controller)(nil)
	_ dataplane.RestoreOmitter = (*Controller)(nil)
)

// MarkRestored says that the config set so far is a restored one: until
// ConfigPushed, SetPort may move the running listener.
func (c *Controller) MarkRestored() { c.setRestored(true) }

// ConfigPushed is called after a config from the control plane is applied.
func (c *Controller) ConfigPushed() { c.setRestored(false) }

func (c *Controller) setRestored(v bool) {
	c.mu.Lock()
	c.restored = v
	c.mu.Unlock()
}

// Stop tears the server down. Returns error to satisfy dataplane.Hooks.
func (c *Controller) Stop() error {
	err := c.srv.Stop()
	c.lc.SetStopped()
	return err
}

// UpdateVip adds one VIP to those the domain resolves to (IPv4 only: an IPv6
// one is left out, which vip.applied_on shows). It does not wait for an external
// DNS: SetVips, which follows it, does and reports the outcome.
//
// One that SetVips withdrew is left to the next SetVips: this push may have started
// before the VIP was deleted, and an older control plane's names every VIP, also one that
// it withholds. On a new
// connection the control plane may be an older one, without SetVips: the VIP is added
// if none came within NoSetVips.
func (c *Controller) UpdateVip(vip netip.Addr, _ bool) error { // icmpEcho: l4lb-only
	vip = vip.Unmap()
	if !vip.Is4() {
		c.logger.Info("dns: only IPv4 VIPs are published; leaving this one out", "vip", vip)
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if slices.Contains(c.out, vip) {
		if !c.told {
			n := c.conn
			time.AfterFunc(c.NoSetVips, func() { c.addAnyway(vip, n) })
		}
		return nil
	}
	return c.setVipsLocked(v4Set(append(slices.Clone(c.vips), vip)), c.withdrawn)
}

// RemoveVip is a no-op: SetVips, which follows it, withdraws the deleted VIPs and
// reports whether the zone took it.
func (c *Controller) RemoveVip(netip.Addr) error { return nil }

// addAnyway adds a withdrawn VIP if connection n is still there and had no SetVips.
func (c *Controller) addAnyway(vip netip.Addr, n int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn != n || c.told || c.connCtx != nil && c.connCtx.Err() != nil {
		return
	}
	c.out = slices.DeleteFunc(c.out, func(a netip.Addr) bool { return a == vip })
	if err := c.setVipsLocked(v4Set(append(slices.Clone(c.vips), vip)), c.withdrawn); err != nil {
		c.logger.Error("dns: publish a VIP", "vip", vip, "error", err)
	}
}

// SetVips takes the VIPs to publish and those to withdraw, and waits
// until that is published. After an error it is kept, and an external DNS retries.
func (c *Controller) SetVips(ctx context.Context, vips, withdrawn []netip.Addr) error {
	c.mu.Lock()
	if err := ctx.Err(); err != nil { // of a connection that is over: it must not resume the writes
		c.mu.Unlock()
		return err
	}
	next := v4Set(vips)
	gone := slices.DeleteFunc(v4Set(withdrawn), func(a netip.Addr) bool { return slices.Contains(next, a) })
	err := c.setVipsLocked(next, gone)
	if err == nil {
		c.told = true
		c.out = slices.DeleteFunc(v4Set(slices.Concat(c.out, gone)), func(a netip.Addr) bool { return slices.Contains(next, a) })
	}
	c.mu.Unlock()
	if err != nil {
		return err
	}
	return c.srv.SyncVIPs(ctx)
}

// Withdrawn returns the VIPs that SetVips withdrew, also earlier ones that the last
// SetVips named neither to publish nor to withdraw.
func (c *Controller) Withdrawn() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []string
	for _, a := range c.out {
		out = append(out, a.String())
	}
	return out
}

// v4Set returns the IPv4 addresses of vips, sorted, each once.
func v4Set(vips []netip.Addr) []netip.Addr {
	var out []netip.Addr
	for _, v := range vips {
		if v = v.Unmap(); v.Is4() {
			out = append(out, v)
		}
	}
	slices.SortFunc(out, netip.Addr.Compare)
	return slices.Compact(out)
}

func (c *Controller) setVipsLocked(vips, withdrawn []netip.Addr) error {
	if err := c.srv.SetV4VIPs(vips, withdrawn); err != nil {
		return err
	}
	c.vips, c.withdrawn = vips, withdrawn
	return nil
}

// ControlPlaneConnected is called for each new connection, before its pushes, with a
// context that ends with it. Until the connection's first VIP push, and after its
// end, an external DNS is not written to.
func (c *Controller) ControlPlaneConnected(conn context.Context) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.conn++
	n := c.conn
	c.vips, c.withdrawn = nil, nil
	c.connCtx, c.told = conn, false
	c.srv.PauseWrites()
	context.AfterFunc(conn, func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.conn == n { // else a newer one is there
			c.srv.PauseWrites()
		}
	})
}

// SyncSecret / BindInterface / UpdateMtu are l4lb-specific and have no meaning for
// dns; they are no-ops so the shared DataplaneService surface stays uniform.
func (c *Controller) SyncSecret(dataplane.SecretConfig) error     { return nil }
func (c *Controller) BindInterface(_ string) error                { return nil }
func (c *Controller) UpdateMtu(_ uint16) error                    { return nil }
func (c *Controller) UpdateDestinations(_ []stat.DestEntry) error { return nil } // l4lb-only
func (c *Controller) UpdateRemote(_ []stat.DestEntry) error       { return nil } // popcache-only
func (c *Controller) SetServerID(_ uint32)                        {}             // ServerID is meaningless for this dp

// Stats returns the per-dp extra Stats entries reported via StreamStats: the DNS
// request counters (Dns) and the managed-zone spec (DnsSpec), folded into the live
// prometheus surface. Both are reported EVERY call, not only on change as ksdk's
// dnsAgent.sendMetrics did: ksdk's CP merged per category, but the kscale CP cache
// replaces a node's whole batch, so a skipped entry vanished from the CP (and the
// substrate calls Stats from two goroutines, which a "last sent" snapshot races).
// Measured by e2e/compose/measure_stats_freshness.sh.
func (c *Controller) Stats() []*pbstat.Stats {
	var counters dnsmetrics.DNSMetrics
	var zones stat.DnsSpecStat
	c.dns.WithLock(func(m *dnsmetrics.DNSMetrics) {
		counters = *m
		zones = c.zones
	})
	zones.NameserversWithoutAddress = c.srv.NameserversWithoutAddress()
	ps := stat.DnsStat{DnsStats: counters}

	c.promMetrics.UpdateDnsStat(&ps)
	entries := []*pbstat.Stats{{Dns: ps.ToProto()}, {DnsSpec: zones.ToProto()}}
	// Report the published VIP set (vip.applied_on source) every snapshot, like the
	// other dataplanes — the CP's VipObserver reads the latest batch, so this entry
	// must not be delta-gated. It is what the server publishes, not what was pushed.
	if published := c.srv.PublishedVIPs(); len(published) > 0 {
		vips := make([]string, 0, len(published))
		for _, v := range published {
			vips = append(vips, v.String())
		}
		sort.Strings(vips)
		entries = append(entries, &pbstat.Stats{CdnAppRealtime: &pbstat.CdnAppRealtimeStat{Vip: &pbstat.StringList{Items: vips}}})
	}
	return append([]*pbstat.Stats{c.lc.Stat()}, entries...)
}

// PromMetrics returns the live prometheus surface served at /metrics-over-transport.
func (c *Controller) PromMetrics() *stat.PromMetrics { return c.promMetrics }

// setZones records the managed-zone list under the metrics lock (ksdk parity).
func (c *Controller) setZones(zones []string) {
	c.dns.WithLock(func(*dnsmetrics.DNSMetrics) {
		c.zones.ManagedDNSZones = zones
	})
}

// --- live config, called from the dnsagent's DnsControlService handlers ---

// CheckConfig returns why the server would refuse one of the fields; call it before
// setting several of them, so that none is set if one is wrong.
func (c *Controller) CheckConfig(port uint32, domain string, nameservers []string) error {
	return c.srv.CheckConfig(port, domain, nameservers)
}

// SetPort sets the listen port (built-in server only) and records it in metrics.
// A running server refuses another port, except one that a restore started: the
// port it listens on may be out of date, and the control plane, which sees it
// running, will not start it again. If it cannot listen on the new port it is left
// stopped with an error status, and the control plane starts it again (node_run).
func (c *Controller) SetPort(port uint16) error {
	err := c.srv.SetPort(port)
	c.mu.Lock()
	move, ctx := c.restored && port != 0, c.runCtx
	c.mu.Unlock()
	if err != nil && move && c.lc.Status() == consts.AppStatusRunning {
		c.logger.Info("dns: the control plane's port differs from the restored one; moving the listener", "port", port)
		if err := c.Stop(); err != nil {
			return err
		}
		if err := c.srv.SetPort(port); err != nil {
			return err
		}
		if err := c.Start(ctx); err != nil {
			c.logger.Error("dns: listen on the new port", "port", port, "error", err)
		}
		err = nil
	}
	if err != nil {
		return err
	}
	c.dns.SetDnsPort(port)
	return nil
}

// SetDomain sets the authoritative domain and records it as the managed zone. For
// nameservers see server.Server.
func (c *Controller) SetDomain(domain string, nameservers ...string) error {
	if err := c.srv.SetDomain(domain, nameservers...); err != nil {
		return err
	}
	c.setZones([]string{domain})
	return nil
}

func (c *Controller) SetMailAddress(mail string) error { return c.srv.SetMailAddress(mail) }
func (c *Controller) SetNameservers(entries []string) error {
	return c.srv.SetNameservers(entries)
}
func (c *Controller) SetAPIToken(token string) error { return c.srv.SetAPIToken(token) }
func (c *Controller) SetZoneID(zoneID string) error  { return c.srv.SetZoneID(zoneID) }
func (c *Controller) ResetAcmeToken(domain string) error {
	return c.srv.ResetAcmeToken(domain)
}
func (c *Controller) SetAcmeToken(domain, token string) error {
	return c.srv.SetAcmeToken(domain, token)
}
func (c *Controller) ClearAcmeToken(domain, token string) error {
	return c.srv.ClearAcmeToken(domain, token)
}
