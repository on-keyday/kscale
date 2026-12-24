package server

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/on-keyday/kscale/dns/dnsmetrics"
	"github.com/on-keyday/kscale/dns/zoneconf"
)

// server is the built-in backend, authoritative for one zone. The zone is built anew
// from cfg with every change of it, and answers are read from there (zone.lookup).
type server struct {
	logger  *slog.Logger
	tcpIdle time.Duration
	udpRate uint32

	confLock   sync.RWMutex
	cfg        zoneConfig // slices in it are not modified in place
	zone       *zone      // nil: no domain yet
	portNumber uint16
	canceller  func() // nil: not running
	metrics    dnsmetrics.DNSMetricsMetricsInterface
}

// maxAcmeTokens bounds the tokens that stay when nobody removes them: the control plane
// may be gone before it does. An order has at most two for the domain.
const maxAcmeTokens = 8

// change applies f to the config and rebuilds the zone.
func (s *server) change(f func(*zoneConfig)) {
	s.confLock.Lock()
	defer s.confLock.Unlock()
	s.changeLocked(f)
}

func (s *server) changeLocked(f func(*zoneConfig)) {
	f(&s.cfg)
	prev := s.zone
	s.zone = prev.withSerial(buildZone(s.cfg), uint32(time.Now().Unix()))
	if s.zone != nil && len(s.zone.noAddress) > 0 && (prev == nil || !slices.Equal(prev.noAddress, s.zone.noAddress)) {
		s.logger.Warn("dns server: the zone names nameservers without an address; give it in dns_config's nameservers", "nameservers", s.zone.noAddress)
	}
}

type Server interface {
	// Start: an external DNS that could not be brought up to date returns an error
	// and runs all the same (IsRunning), trying again.
	Start(ctx context.Context) error
	Stop() error
	IsRunning() bool
	// CheckConfig returns why the server would refuse one of the fields, before any of
	// them is set. One that is empty or zero is not looked at, nor one that the server
	// ignores.
	CheckConfig(port uint32, domain string, nameservers []string) error
	SetPort(port uint16) error
	// SetAcmeToken adds a token to those of domain: one certificate for a name and its
	// wildcard is validated with two at once.
	SetAcmeToken(domain string, token string) error
	// ClearAcmeToken removes one token. One that is not there is no error.
	ClearAcmeToken(domain string, token string) error
	ResetAcmeToken(domain string) error
	// SetV4VIPs has the domain resolve to vips, and no longer to those of withdrawn
	// that are not in vips. A VIP in neither that the domain resolves to stays: its
	// absence does not say that it was deleted.
	SetV4VIPs(vips, withdrawn []netip.Addr) error
	// PauseWrites keeps an external DNS from being written to until the next
	// SetV4VIPs: without a control plane, what this server was told may be out of
	// date, and another agent of the same name may have published something newer.
	PauseWrites()
	// SyncVIPs waits until a running server publishes the set, and returns why it
	// does not. An external DNS keeps trying after an error.
	SyncVIPs(ctx context.Context) error
	// PublishedVIPs is, for an external DNS, the VIPs its zone was last seen to
	// name, not what was asked for; for the built-in server, the set it answers from
	// (running or not).
	PublishedVIPs() []netip.Addr
	AddSubdomain(subdomain string, addr []netip.Addr) error
	RemoveSubdomain(subdomain string, addr []netip.Addr) error
	// SetDomain also replaces the nameservers if any are given (see SetNameservers).
	// Without, another domain drops those of the old one.
	SetDomain(domain string, nameservers ...string) error
	SetMailAddress(mail string) error
	// SetNameservers replaces the zone's nameservers (dns_config's nameservers). Like
	// SetPort, an external DNS ignores it.
	SetNameservers(entries []string) error
	// NameserversWithoutAddress are the nameservers inside the zone that this server
	// has no address for.
	NameserversWithoutAddress() []string
	SetAPIToken(token string) error // if server implementation is external API-based DNS, set API token for it
	SetZoneID(zoneID string) error  // if server implementation is external API-based DNS, set zone ID for it
	SetMetricsCounter(m dnsmetrics.DNSMetricsMetricsInterface)
}

func (s *server) IsRunning() bool {
	s.confLock.RLock()
	defer s.confLock.RUnlock()
	return s.canceller != nil
}

func (s *server) SetMetricsCounter(m dnsmetrics.DNSMetricsMetricsInterface) {
	s.confLock.Lock()
	defer s.confLock.Unlock()
	s.metrics = m
}

func (s *server) SetAPIToken(token string) error {
	// no-op for built-in DNS server
	return fmt.Errorf("dns server: SetAPIToken is not supported for built-in DNS server")
}

func (s *server) SetZoneID(zoneID string) error {
	// no-op for built-in DNS server
	return fmt.Errorf("dns server: SetZoneID is not supported for built-in DNS server")
}

func (s *server) AddSubdomain(subdomain string, addrs []netip.Addr) error {
	subdomain = zoneconf.CanonicalName(subdomain)
	if err := zoneconf.CheckName(subdomain); err != nil {
		return fmt.Errorf("dns server: %w", err)
	}
	s.change(func(cfg *zoneConfig) { cfg.subdomains[subdomain] = slices.Clone(addrs) })
	return nil
}

func (s *server) RemoveSubdomain(subdomain string, addrs []netip.Addr) error {
	s.change(func(cfg *zoneConfig) { delete(cfg.subdomains, zoneconf.CanonicalName(subdomain)) })
	return nil
}

func (s *server) SetMailAddress(mail string) error {
	s.change(func(cfg *zoneConfig) { cfg.mail = mail })
	return nil
}

func (s *server) SetNameservers(entries []string) error {
	servers, err := zoneconf.ParseNameservers(entries)
	if err != nil {
		return fmt.Errorf("dns server: %w", err)
	}
	s.change(func(cfg *zoneConfig) { cfg.nameservers = servers })
	return nil
}

func (s *server) NameserversWithoutAddress() []string {
	s.confLock.RLock()
	defer s.confLock.RUnlock()
	if s.zone == nil {
		return nil
	}
	return slices.Clone(s.zone.noAddress)
}

func (s *server) CheckConfig(port uint32, domain string, nameservers []string) error {
	if err := zoneconf.Check(port, domain, nameservers); err != nil {
		return fmt.Errorf("dns server: %w", err)
	}
	return nil
}

func (s *server) SetPort(port uint16) error {
	if port == 0 {
		return fmt.Errorf("dns server: invalid port number: %d", port)
	}
	s.confLock.Lock()
	defer s.confLock.Unlock()
	if s.canceller != nil && port != s.portNumber {
		return fmt.Errorf("dns server: cannot change port while server is running")
	}
	s.portNumber = port
	return nil
}

func (s *server) SetAcmeToken(domain string, token string) error {
	s.confLock.Lock()
	defer s.confLock.Unlock()
	if zoneconf.CanonicalName(domain) != s.cfg.domain {
		return fmt.Errorf("dns server: domain mismatch: got %s, want %s", domain, s.cfg.domain)
	}
	if slices.Contains(s.cfg.acmeTokens, token) {
		return nil
	}
	s.changeLocked(func(cfg *zoneConfig) {
		tokens := append(slices.Clone(cfg.acmeTokens), token)
		cfg.acmeTokens = tokens[max(0, len(tokens)-maxAcmeTokens):]
	})
	return nil
}

func (s *server) ClearAcmeToken(domain string, token string) error {
	s.confLock.Lock()
	defer s.confLock.Unlock()
	if zoneconf.CanonicalName(domain) != s.cfg.domain {
		return fmt.Errorf("dns server: domain mismatch: got %s, want %s", domain, s.cfg.domain)
	}
	s.changeLocked(func(cfg *zoneConfig) {
		cfg.acmeTokens = slices.DeleteFunc(slices.Clone(cfg.acmeTokens), func(t string) bool { return t == token })
	})
	return nil
}

func (s *server) ResetAcmeToken(domain string) error {
	s.confLock.Lock()
	defer s.confLock.Unlock()
	if zoneconf.CanonicalName(domain) != s.cfg.domain {
		return fmt.Errorf("dns server: domain mismatch: got %s, want %s", domain, s.cfg.domain)
	}
	s.changeLocked(func(cfg *zoneConfig) { cfg.acmeTokens = nil })
	return nil
}

// PauseWrites: the built-in server writes nowhere.
func (s *server) PauseWrites() {}

func (s *server) SetV4VIPs(vips, withdrawn []netip.Addr) error {
	for _, addr := range vips {
		if !addr.Is4() {
			return fmt.Errorf("dns server: only IPv4 addresses are supported as VIP")
		}
	}
	s.confLock.Lock()
	defer s.confLock.Unlock()
	next := slices.Clone(vips)
	for _, addr := range s.cfg.vips {
		if !slices.Contains(next, addr) && !slices.Contains(withdrawn, addr) {
			next = append(next, addr)
		}
	}
	slices.SortFunc(next, netip.Addr.Compare)
	s.changeLocked(func(cfg *zoneConfig) { cfg.vips = next })
	return nil
}

// SyncVIPs: the built-in server answers from the set itself.
func (s *server) SyncVIPs(context.Context) error { return nil }

func (s *server) PublishedVIPs() []netip.Addr {
	s.confLock.RLock()
	defer s.confLock.RUnlock()
	return slices.Clone(s.cfg.vips)
}

func (s *server) SetDomain(domain string, nameservers ...string) error {
	domain = zoneconf.CanonicalName(domain)
	if domain != "" {
		if err := zoneconf.CheckName(domain); err != nil {
			return fmt.Errorf("dns server: %w", err)
		}
	}
	servers, err := zoneconf.ParseNameservers(nameservers)
	if err != nil {
		return fmt.Errorf("dns server: %w", err)
	}
	s.change(func(cfg *zoneConfig) {
		if len(servers) > 0 || domain != cfg.domain {
			cfg.nameservers = servers
		}
		cfg.domain = domain
	})
	return nil
}

func NewServer(l *slog.Logger) Server {
	return &server{
		logger:     l,
		tcpIdle:    tcpIdleTimeout,
		udpRate:    udpRate,
		portNumber: 53,
		cfg:        zoneConfig{subdomains: map[string][]netip.Addr{}},
		metrics:    &dnsmetrics.DNSMetrics{},
	}
}

var _ Server = (*server)(nil)

// Start listens until Stop or the end of ctx.
func (s *server) Start(ctx context.Context) error {
	s.confLock.Lock()
	defer s.confLock.Unlock()
	if s.canceller != nil {
		return fmt.Errorf("dns server: server is already running")
	}
	l, err := listen(s.portNumber, s.tcpIdle, s.udpRate, s.logger, s.respond)
	if err != nil {
		return fmt.Errorf("dns server: failed to start listening: %w", err)
	}
	s.logger.Info("dns server: started listening", "port", s.portNumber)
	stopAfter := context.AfterFunc(ctx, l.close)
	s.canceller = func() {
		stopAfter()
		l.close()
	}
	return nil
}

func (s *server) Stop() error {
	s.confLock.Lock()
	defer s.confLock.Unlock()
	if s.canceller == nil {
		return fmt.Errorf("dns server: server is not running")
	}
	s.canceller()
	s.canceller = nil
	s.logger.Info("dns server: server stop requested")
	return nil
}
