package main

import (
	"cmp"
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/on-keyday/kscale/dataplane"
	"github.com/on-keyday/kscale/dns/control"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	"github.com/on-keyday/kscale/protobuf/wkt"
)

// dnsControl serves DnsControlService, bridging each method onto the dns
// controller. This is the typed-RPC replacement for ksdk's GenericControl set-dns-*
// commands and the StreamMagicACME bidi stream (now SetupAcmeChallenge /
// CleanupAcmeChallenge unary RPCs).
type dnsControl struct {
	pb.UnimplementedDnsControlServiceServer
	c      *control.Controller
	record *dataplane.ServiceRecord
	zone   *dataplane.Section[appliedZone]
	vips   *dataplane.Section[appliedVips]
}

// appliedVips is what SetVips adds to the VIPs in the Hooks' part of the record, which
// only grows by UpdateVip: those withdrawn (deleted, or served by no l4lb).
type appliedVips struct {
	Withdrawn []string `json:"withdrawn,omitempty"`
}

// appliedZone is what an agent that starts without the control plane answers
// from, besides the VIP (dataplane.Hooks). The API token and zone ID are left out
// on purpose: the built-in server, the only one that is restored, has no use for
// them. An ACME challenge is left out as the control plane that set it is gone.
type appliedZone struct {
	Port   uint16 `json:"port,omitempty"`
	Domain string `json:"domain,omitempty"`
	Mail   string `json:"mail,omitempty"`
	// Nameservers as in dns_config.
	Nameservers []string `json:"nameservers,omitempty"`
}

// setDomain drops the nameservers of another domain, as the server does.
func (z *appliedZone) setDomain(domain string) {
	if !strings.EqualFold(strings.TrimSuffix(domain, "."), strings.TrimSuffix(z.Domain, ".")) {
		z.Nameservers = nil
	}
	z.Domain = domain
}

func newDnsControl(c *control.Controller) *dnsControl {
	s := &dnsControl{c: c}
	s.record = dataplane.NewServiceRecord(s.replay)
	s.zone = dataplane.NewSection[appliedZone](s.record, "dns_zone")
	s.vips = dataplane.NewSection[appliedVips](s.record, "dns_vips")
	return s
}

func (s *dnsControl) replay(ctx context.Context, ac *dataplane.AppliedConfig) error {
	z, ok, err := s.zone.Applied(ac)
	if err != nil {
		return err
	}
	if ok { // else the zone came from flags
		if err := s.apply(&pb.DnsControlServiceApplyConfigRequest{Port: uint32(z.Port), Domain: z.Domain, Mail: z.Mail, Nameservers: z.Nameservers}); err != nil {
			return fmt.Errorf("dns zone: %w", err)
		}
	}
	v, ok, err := s.vips.Applied(ac)
	if err != nil {
		return err
	}
	if ok { // the Hooks' VIPs are in place
		withdrawn, err := parseVips(v.Withdrawn)
		if err == nil {
			vips := slices.DeleteFunc(s.c.Server().PublishedVIPs(), func(a netip.Addr) bool { return slices.Contains(withdrawn, a) })
			err = s.c.SetVips(ctx, vips, withdrawn)
		}
		if err != nil {
			return fmt.Errorf("dns vips: %w", err)
		}
	}
	s.c.MarkRestored()
	return nil
}

func (s *dnsControl) SetDnsPort(ctx context.Context, req *pb.DnsControlServiceSetDnsPortRequest) (*wkt.Empty, error) {
	return empty(s.zone.Record(func() error { return s.c.SetPort(req.Port) }, func(z *appliedZone) { z.Port = req.Port }))
}
func (s *dnsControl) SetDnsDomain(ctx context.Context, req *pb.DnsControlServiceSetDnsDomainRequest) (*wkt.Empty, error) {
	return empty(s.zone.Record(func() error { return s.c.SetDomain(req.Domain) }, func(z *appliedZone) { z.setDomain(req.Domain) }))
}
func (s *dnsControl) SetDnsMail(ctx context.Context, req *pb.DnsControlServiceSetDnsMailRequest) (*wkt.Empty, error) {
	return empty(s.zone.Record(func() error { return s.c.SetMailAddress(req.Mail) }, func(z *appliedZone) { z.Mail = req.Mail }))
}
func (s *dnsControl) SetDnsApiToken(ctx context.Context, req *pb.DnsControlServiceSetDnsApiTokenRequest) (*wkt.Empty, error) {
	return empty(s.c.SetAPIToken(req.Token))
}
func (s *dnsControl) SetDnsApiZoneId(ctx context.Context, req *pb.DnsControlServiceSetDnsApiZoneIdRequest) (*wkt.Empty, error) {
	return empty(s.c.SetZoneID(req.ZoneId))
}

// ApplyConfig is the combined setter the dns_config resource's reconcile drives:
// apply port / domain / mail / api-token / api-zone-id / nameservers in one call. Empty/zero fields
// leave that setting unchanged. The api-token is never logged.
func (s *dnsControl) ApplyConfig(ctx context.Context, req *pb.DnsControlServiceApplyConfigRequest) (*wkt.Empty, error) {
	return empty(s.zone.Record(func() error {
		if err := s.apply(req); err != nil {
			return err
		}
		s.c.ConfigPushed()
		return nil
	}, func(z *appliedZone) {
		z.Port = cmp.Or(uint16(req.Port), z.Port)
		if req.Domain != "" {
			z.setDomain(req.Domain)
		}
		z.Mail = cmp.Or(req.Mail, z.Mail)
		if len(req.Nameservers) > 0 {
			z.Nameservers = req.Nameservers
		}
	}))
}

// apply sets port, domain, nameservers and mail, or none of them if one is wrong. The port
// comes first: a running server refuses another one. What can still fail after it is a field
// that the backend does not have: API token and zone ID for the built-in server, mail for
// Cloudflare. Those before it stay applied then.
func (s *dnsControl) apply(req *pb.DnsControlServiceApplyConfigRequest) error {
	if err := s.c.CheckConfig(uint32(req.Port), req.Domain, req.Nameservers); err != nil {
		return err
	}
	if req.Port != 0 {
		if err := s.c.SetPort(uint16(req.Port)); err != nil {
			return err
		}
	}
	if req.Domain != "" {
		if err := s.c.SetDomain(req.Domain, req.Nameservers...); err != nil {
			return err
		}
	} else if len(req.Nameservers) > 0 {
		if err := s.c.SetNameservers(req.Nameservers); err != nil {
			return err
		}
	}
	if req.Mail != "" {
		if err := s.c.SetMailAddress(req.Mail); err != nil {
			return err
		}
	}
	if req.ApiToken != "" {
		if err := s.c.SetAPIToken(req.ApiToken); err != nil {
			return err
		}
	}
	if req.ApiZoneId != "" {
		if err := s.c.SetZoneID(req.ApiZoneId); err != nil {
			return err
		}
	}
	return nil
}

// SetVips takes the VIPs to publish and those to withdraw.
func (s *dnsControl) SetVips(ctx context.Context, req *pb.DnsControlServiceSetVipsRequest) (*wkt.Empty, error) {
	vips, err := parseVips(req.Vips)
	if err != nil {
		return nil, err
	}
	withdrawn, err := parseVips(req.Withdrawn)
	if err != nil {
		return nil, err
	}
	return empty(s.vips.Record(func() error { return s.c.SetVips(ctx, vips, withdrawn) }, func(v *appliedVips) { v.Withdrawn = s.c.Withdrawn() }))
}

func parseVips(vips []string) ([]netip.Addr, error) {
	addrs := make([]netip.Addr, 0, len(vips))
	for _, v := range vips {
		a, err := netip.ParseAddr(v)
		if err != nil {
			return nil, fmt.Errorf("invalid vip %q: %w", v, err)
		}
		addrs = append(addrs, a)
	}
	return addrs, nil
}

func (s *dnsControl) ResetDnsAcme(ctx context.Context, req *pb.DnsControlServiceResetDnsAcmeRequest) (*wkt.Empty, error) {
	return empty(s.c.ResetAcmeToken(req.Domain))
}
func (s *dnsControl) SetupAcmeChallenge(ctx context.Context, req *pb.DnsControlServiceSetupAcmeChallengeRequest) (*wkt.Empty, error) {
	return empty(s.c.SetAcmeToken(req.Domain, req.Token))
}
func (s *dnsControl) CleanupAcmeChallenge(ctx context.Context, req *pb.DnsControlServiceCleanupAcmeChallengeRequest) (*wkt.Empty, error) {
	return empty(s.c.ClearAcmeToken(req.Domain, req.Token))
}

func empty(err error) (*wkt.Empty, error) {
	if err != nil {
		return nil, err
	}
	return &wkt.Empty{}, nil
}
