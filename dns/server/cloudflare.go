package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/cloudflare/cloudflare-go"
	"github.com/on-keyday/kscale/dns/dnsmetrics"
)

// managedComment marks the A records this backend created. Only a record that
// carries it is ever deleted, so changing it orphans the records that exist.
const managedComment = "Created via kscale"

const (
	cfSyncTimeout = 20 * time.Second // one sync, the client's own retries included
	cfRetryMin    = 5 * time.Second
	cfRetryMax    = 5 * time.Minute
	// How often the zone is looked at though nothing changed here: somebody else
	// may have changed it.
	cfResync = 10 * time.Minute
)

// cloudflareServer keeps an A record of domain for every VIP, and removes those of
// the withdrawn ones, through the Cloudflare API while it runs. It owns the A records named exactly domain
// that carry managedComment; every other record of the zone is left alone.
//
// Stop leaves the records in place: Cloudflare answers whether or not this agent
// runs, the VIPs still serve, and another agent may manage the same name. A name
// is withdrawn by deleting the VIP while the agent runs.
type cloudflareServer struct {
	logger   *slog.Logger
	opts     []cloudflare.Option
	retryMin time.Duration
	resync   time.Duration

	kick chan struct{} // cap 1: the worker has something to look at
	sem  chan struct{} // cap 1: held by the one sync that may run

	lock      sync.RWMutex
	cfg       cloudflareConfig
	seq       uint64 // bumped with every change of cfg
	synced    uint64 // the seq the zone was last made equal to
	published []netip.Addr
	paused    bool               // see PauseWrites
	abort     context.CancelFunc // ends the sync that runs; nil: none does
	runCtx    context.Context    // nil: not running
	cancel    context.CancelFunc
}

type cloudflareConfig struct {
	apiToken string
	zoneID   string
	domain   string
	// Neither is modified in place.
	vips      []netip.Addr
	withdrawn []netip.Addr
}

func (cfg cloudflareConfig) check() error {
	switch {
	case cfg.apiToken == "":
		return fmt.Errorf("cloudflare dns server: api token is not set")
	case cfg.zoneID == "":
		return fmt.Errorf("cloudflare dns server: zone ID is not set")
	case cfg.domain == "":
		return fmt.Errorf("cloudflare dns server: domain is not set")
	}
	return nil
}

// NewCloudflareDNS returns the Cloudflare backend. opts go to the API client.
func NewCloudflareDNS(logger *slog.Logger, opts ...cloudflare.Option) Server {
	return newCloudflareDNS(logger, opts...)
}

func newCloudflareDNS(logger *slog.Logger, opts ...cloudflare.Option) *cloudflareServer {
	return &cloudflareServer{logger: logger, opts: opts, retryMin: cfRetryMin, resync: cfResync,
		kick: make(chan struct{}, 1), sem: make(chan struct{}, 1), seq: 1}
}

func (c *cloudflareServer) config() cloudflareConfig {
	c.lock.RLock()
	defer c.lock.RUnlock()
	return c.cfg
}

// listRecords returns every record of the zone, and the zone's name.
func (c *cloudflareServer) listRecords(ctx context.Context, cfg cloudflareConfig) (*cloudflare.API, string, []cloudflare.DNSRecord, error) {
	if err := cfg.check(); err != nil {
		return nil, "", nil, err
	}
	api, err := cloudflare.NewWithAPIToken(cfg.apiToken, c.opts...)
	if err != nil {
		return nil, "", nil, fmt.Errorf("cloudflare dns server: failed to create API client: %w", err)
	}
	zone, err := api.ZoneDetails(ctx, cfg.zoneID)
	if err != nil {
		return nil, "", nil, fmt.Errorf("cloudflare dns server: failed to get zone details: %w", err)
	}
	// domain must be subdomain of zone
	if !strings.HasSuffix(cfg.domain, "."+zone.Name) {
		return nil, "", nil, fmt.Errorf("cloudflare dns server: domain %s is not a subdomain of zone %s", cfg.domain, zone.Name)
	}
	records, _, err := api.ListDNSRecords(ctx, cloudflare.ZoneIdentifier(cfg.zoneID), cloudflare.ListDNSRecordsParams{})
	if err != nil {
		return nil, "", nil, fmt.Errorf("cloudflare dns server: failed to list DNS records: %w", err)
	}
	return api, zone.Name, records, nil
}

// apply creates the A records of cfg.vips that are missing, then deletes the managed
// ones of cfg.withdrawn (not when that would leave the domain without any of the
// wanted VIPs). A managed record of any other VIP stays and is reported. A VIP that an unmarked
// record already names is published and gets no second record. known reports whether
// published is what the zone has now; it is so after a failed write too.
func (c *cloudflareServer) apply(ctx context.Context, cfg cloudflareConfig) (published []netip.Addr, known bool, err error) {
	api, _, records, err := c.listRecords(ctx, cfg)
	if err != nil {
		return nil, false, err
	}
	zone := cloudflare.ZoneIdentifier(cfg.zoneID)
	var stale []cloudflare.DNSRecord
	for _, r := range records {
		if r.Type != "A" || !strings.EqualFold(r.Name, cfg.domain) {
			continue
		}
		addr, err := netip.ParseAddr(r.Content)
		if err != nil {
			continue
		}
		wanted, managed := slices.Contains(cfg.vips, addr), r.Comment == managedComment
		if !wanted && managed && slices.Contains(cfg.withdrawn, addr) {
			stale = append(stale, r)
		}
		if (wanted || managed) && !slices.Contains(published, addr) {
			published = append(published, addr)
		}
	}
	var errs []error
	serving := len(cfg.vips) == 0
	for _, addr := range cfg.vips {
		if slices.Contains(published, addr) {
			serving = true
			continue
		}
		if _, err := api.CreateDNSRecord(ctx, zone, cloudflare.CreateDNSRecordParams{
			Type:    "A",
			Name:    cfg.domain,
			Content: addr.String(),
			TTL:     300,
			Proxied: cloudflare.BoolPtr(false), // CDNを通すか (true/false)
			Comment: managedComment,
		}); err != nil {
			errs = append(errs, fmt.Errorf("cloudflare dns server: failed to create the A record for %s: %w", addr, err))
			continue
		}
		serving = true
		published = append(published, addr)
		c.logger.Info("cloudflare dns: created an A record", "domain", cfg.domain, "vip", addr)
	}
	if !serving {
		return published, true, errors.Join(errs...)
	}
	var kept []string
	for _, r := range stale {
		var gone *cloudflare.NotFoundError
		if err := api.DeleteDNSRecord(ctx, zone, r.ID); err != nil && !errors.As(err, &gone) {
			errs = append(errs, fmt.Errorf("cloudflare dns server: failed to delete the stale A record for %s: %w", r.Content, err))
			kept = append(kept, r.Content)
			continue
		}
		c.logger.Info("cloudflare dns: deleted a stale A record", "domain", cfg.domain, "vip", r.Content)
	}
	published = slices.DeleteFunc(published, func(a netip.Addr) bool {
		return !slices.Contains(cfg.vips, a) && slices.Contains(cfg.withdrawn, a) && !slices.Contains(kept, a.String())
	})
	return published, true, errors.Join(errs...)
}

// syncOnce brings the zone up to date with the current config, unless it is or
// writes are paused.
func (c *cloudflareServer) syncOnce(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, cfSyncTimeout)
	defer cancel()
	select {
	case c.sem <- struct{}{}:
		defer func() { <-c.sem }()
	case <-ctx.Done():
		return fmt.Errorf("cloudflare dns server: waiting for an earlier sync: %w", ctx.Err())
	}
	c.lock.Lock()
	cfg, seq := c.cfg, c.seq
	if c.paused || seq == c.synced {
		c.lock.Unlock()
		return nil
	}
	c.abort = cancel
	c.lock.Unlock()
	published, known, err := c.apply(ctx, cfg)
	if err != nil && known {
		// Another agent of the same name may have made the change between the list
		// and the write: look again before calling it a failure.
		if p, k, err2 := c.apply(ctx, cfg); k {
			published, err = p, err2
		}
	}
	c.lock.Lock()
	defer c.lock.Unlock()
	c.abort = nil
	if known && c.cfg.domain == cfg.domain && c.cfg.zoneID == cfg.zoneID {
		c.published = published
	}
	if err == nil {
		c.synced = seq
	}
	return err
}

// Start publishes the set and keeps it published until Stop or the end of ctx. If
// the first sync fails it returns the error but runs, and tries again: an agent
// restarted during an outage of the API must not miss the changes that follow. It
// does not run without a token, zone and domain.
func (c *cloudflareServer) Start(ctx context.Context) error {
	c.lock.Lock()
	if c.runCtx != nil {
		c.lock.Unlock()
		return fmt.Errorf("cloudflare dns server: already running")
	}
	if err := c.cfg.check(); err != nil {
		c.lock.Unlock()
		return err
	}
	c.synced = 0 // look at the zone even if nothing changed since the last run
	runCtx, cancel := context.WithCancel(ctx)
	c.runCtx, c.cancel = runCtx, cancel
	c.lock.Unlock()
	err := c.syncOnce(runCtx)
	go c.run(runCtx)
	c.kickWorker() // what changed during the sync, or its retry
	return err
}

// run syncs on every change, again with a growing delay while that fails, and
// every c.resync.
func (c *cloudflareServer) run(ctx context.Context) {
	delay := c.retryMin
	next := time.After(c.resync)
	for {
		select {
		case <-ctx.Done():
			return
		case <-c.kick:
		case <-next:
			c.lock.Lock()
			c.synced = 0
			c.lock.Unlock()
		}
		err := c.syncOnce(ctx)
		if ctx.Err() != nil {
			c.kickWorker() // it may have been meant for the worker of a new Start
			return
		}
		if err == nil {
			delay, next = c.retryMin, time.After(c.resync)
			continue
		}
		c.logger.Error("cloudflare dns: the zone is not up to date; will retry", "retry_in", delay, "error", err)
		next = time.After(delay)
		delay = min(delay*2, cfRetryMax)
	}
}

func (c *cloudflareServer) kickWorker() {
	select {
	case c.kick <- struct{}{}:
	default:
	}
}

// Stop ends the syncing; a write that is under way may still take effect. The records
// stay (see cloudflareServer).
func (c *cloudflareServer) Stop() error {
	c.lock.Lock()
	defer c.lock.Unlock()
	if c.runCtx != nil {
		c.cancel()
		c.runCtx, c.cancel = nil, nil
	}
	return nil
}

func (c *cloudflareServer) IsRunning() bool {
	c.lock.RLock()
	defer c.lock.RUnlock()
	return c.runCtx != nil
}

// SetPort is a no-op for the Cloudflare backend: it's an API client, not a local
// listener, so a "listen port" is meaningless. Silently ignore it rather than failing the
// whole ApplyConfig/Start (a port in dns_config is only for the built-in server).
func (c *cloudflareServer) SetPort(port uint16) error {
	return nil
}

// SetAcmeToken adds a TXT record to those of the challenge. One that the zone has already
// is no error: another agent of the zone may have made it, or this one before it connected
// again.
func (c *cloudflareServer) SetAcmeToken(domain string, token string) error {
	cfg := c.config()
	api, rootDomain, records, err := c.listRecords(context.Background(), cfg)
	if err != nil {
		return err
	}
	// check domain is subdomain of managed domain
	if !strings.HasSuffix(domain, "."+rootDomain) || domain == "."+rootDomain {
		return fmt.Errorf("cloudflare dns server: acme domain %s is not a subdomain of managed domain %s", domain, cfg.domain)
	}
	if !strings.HasSuffix(domain, "."+cfg.domain) && domain != cfg.domain {
		return fmt.Errorf("cloudflare dns server: acme domain %s is not a subdomain of managed domain %s", domain, cfg.domain)
	}
	acmeRecordName := "_acme-challenge." + domain
	isThere := func(records []cloudflare.DNSRecord) bool {
		return slices.ContainsFunc(records, func(r cloudflare.DNSRecord) bool {
			return r.Type == "TXT" && r.Name == acmeRecordName && r.Content == token
		})
	}
	if isThere(records) {
		return nil
	}
	// add record for token
	newRecord := cloudflare.CreateDNSRecordParams{
		Type:    "TXT",
		Name:    acmeRecordName,
		Content: token,
		TTL:     120,
		Proxied: cloudflare.BoolPtr(false),
		Comment: "ACME challenge record created via kscale",
	}
	_, err = api.CreateDNSRecord(context.Background(), cloudflare.ZoneIdentifier(cfg.zoneID), newRecord)
	if err != nil {
		// Cloudflare refuses an identical record, which somebody may have made just now.
		if _, _, records, listErr := c.listRecords(context.Background(), cfg); listErr == nil && isThere(records) {
			return nil
		}
		return fmt.Errorf("cloudflare dns server: failed to create ACME challenge DNS record: %w", err)
	}
	return nil
}

func (c *cloudflareServer) ClearAcmeToken(domain string, token string) error {
	cfg := c.config()
	api, rootDomain, records, err := c.listRecords(context.Background(), cfg)
	if err != nil {
		return err
	}
	// check domain is subdomain of managed domain
	if !strings.HasSuffix(domain, "."+rootDomain) || domain == "."+rootDomain {
		return fmt.Errorf("cloudflare dns server: acme domain %s is not a subdomain of managed domain %s", domain, cfg.domain)
	}
	if !strings.HasSuffix(domain, "."+cfg.domain) && domain != cfg.domain {
		return fmt.Errorf("cloudflare dns server: acme domain %s is not a subdomain of managed domain %s", domain, cfg.domain)
	}
	acmeRecordName := "_acme-challenge." + domain
	// find and delete record for token
	for _, record := range records {
		if record.Type == "TXT" && record.Name == acmeRecordName && record.Content == token {
			err := api.DeleteDNSRecord(context.Background(), cloudflare.ZoneIdentifier(cfg.zoneID), record.ID)
			if err != nil {
				return fmt.Errorf("cloudflare dns server: failed to delete ACME challenge DNS record: %w", err)
			}
			return nil
		}
	}
	// no existance is not error
	return nil
}

func (c *cloudflareServer) ResetAcmeToken(domain string) error {
	cfg := c.config()
	api, rootDomain, records, err := c.listRecords(context.Background(), cfg)
	if err != nil {
		return err
	}
	// check domain is subdomain of managed domain
	if !strings.HasSuffix(domain, "."+rootDomain) || domain == "."+rootDomain {
		return fmt.Errorf("cloudflare dns server: acme domain %s is not a subdomain of managed domain %s", domain, cfg.domain)
	}
	if !strings.HasSuffix(domain, "."+cfg.domain) && domain != cfg.domain {
		return fmt.Errorf("cloudflare dns server: acme domain %s is not a subdomain of managed domain %s", domain, cfg.domain)
	}
	acmeRecordName := "_acme-challenge." + domain
	// find and delete record
	for _, record := range records {
		if record.Type == "TXT" && record.Name == acmeRecordName {
			err := api.DeleteDNSRecord(context.Background(), cloudflare.ZoneIdentifier(cfg.zoneID), record.ID)
			if err != nil {
				return fmt.Errorf("cloudflare dns server: failed to delete ACME challenge DNS record: %w", err)
			}
		}
	}
	return nil
}

// change applies f to the config and, if that changed it, has the zone synced. A
// change of the name or the zone makes what was published unknown.
func (c *cloudflareServer) change(f func(*cloudflareConfig)) {
	c.lock.Lock()
	defer c.lock.Unlock()
	next := c.cfg
	f(&next)
	if next.apiToken == c.cfg.apiToken && next.zoneID == c.cfg.zoneID && next.domain == c.cfg.domain &&
		slices.Equal(next.vips, c.cfg.vips) && slices.Equal(next.withdrawn, c.cfg.withdrawn) {
		return
	}
	if next.domain != c.cfg.domain || next.zoneID != c.cfg.zoneID {
		if len(c.published) > 0 {
			c.logger.Warn("cloudflare dns: the domain or zone changed; the A records of the old one are left in place", "domain", c.cfg.domain, "vips", c.published)
		}
		c.published = nil
	}
	c.cfg = next
	c.seq++
	c.kickWorker()
}

func (c *cloudflareServer) PauseWrites() {
	c.lock.Lock()
	defer c.lock.Unlock()
	c.paused = true
	if c.abort != nil {
		c.abort()
	}
}

func (c *cloudflareServer) SetV4VIPs(vips, withdrawn []netip.Addr) error {
	for _, addr := range vips {
		if !addr.Is4() {
			return fmt.Errorf("cloudflare dns server: only IPv4 addresses are supported as VIP")
		}
	}
	c.change(func(cfg *cloudflareConfig) { cfg.vips, cfg.withdrawn = slices.Clone(vips), slices.Clone(withdrawn) })
	c.lock.Lock()
	defer c.lock.Unlock()
	if c.paused {
		c.paused = false
		c.kickWorker() // a sync may be owed
	}
	return nil
}

// SyncVIPs syncs now, in the caller. When not running there is nothing to do:
// Start syncs.
func (c *cloudflareServer) SyncVIPs(ctx context.Context) error {
	c.lock.RLock()
	runCtx := c.runCtx
	c.lock.RUnlock()
	if runCtx == nil {
		return nil
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(runCtx, cancel)() // Stop ends it
	if err := c.syncOnce(ctx); err != nil {
		return err
	}
	c.lock.RLock()
	defer c.lock.RUnlock()
	if c.paused { // while this waited for the worker's sync, or for its own
		return fmt.Errorf("cloudflare dns server: the connection to the control plane ended before the zone was up to date")
	}
	return nil
}

func (c *cloudflareServer) PublishedVIPs() []netip.Addr {
	c.lock.RLock()
	defer c.lock.RUnlock()
	return slices.Clone(c.published)
}

func (c *cloudflareServer) AddSubdomain(subdomain string, addrs []netip.Addr) error {
	return fmt.Errorf("dns server: AddSubdomain is not supported for Cloudflare DNS")
}

func (c *cloudflareServer) RemoveSubdomain(subdomain string, addrs []netip.Addr) error {
	return fmt.Errorf("dns server: RemoveSubdomain is not supported for Cloudflare DNS")
}

func (c *cloudflareServer) SetDomain(domain string, _ ...string) error {
	c.change(func(cfg *cloudflareConfig) { cfg.domain = domain })
	return nil
}

func (c *cloudflareServer) SetZoneID(zoneID string) error {
	c.change(func(cfg *cloudflareConfig) { cfg.zoneID = zoneID })
	return nil
}

func (c *cloudflareServer) SetMailAddress(mail string) error {
	return fmt.Errorf("dns server: SetMailAddress is not supported for Cloudflare DNS")
}

// CheckConfig finds nothing wrong: the port and the nameservers are ignored, and
// Cloudflare is the one to judge the domain.
func (c *cloudflareServer) CheckConfig(uint32, string, []string) error { return nil }

// SetNameservers is a no-op for the same reason as SetPort: the zone's nameservers are
// Cloudflare's, and dns_config goes to the nodes of either backend.
func (c *cloudflareServer) SetNameservers(entries []string) error { return nil }

func (c *cloudflareServer) NameserversWithoutAddress() []string { return nil }

func (c *cloudflareServer) SetAPIToken(token string) error {
	c.change(func(cfg *cloudflareConfig) { cfg.apiToken = token })
	return nil
}

func (c *cloudflareServer) SetMetricsCounter(m dnsmetrics.DNSMetricsMetricsInterface) {
}
