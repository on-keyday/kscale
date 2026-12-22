package main

import (
	"cmp"
	"context"
	"fmt"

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
}

// appliedZone is what an agent that starts without the control plane answers
// from, besides the VIP (dataplane.Hooks). The API token and zone ID are left out
// on purpose: the built-in server, the only one that is restored, has no use for
// them. An ACME challenge is left out as the control plane that set it is gone.
type appliedZone struct {
	Port   uint16 `json:"port,omitempty"`
	Domain string `json:"domain,omitempty"`
	Mail   string `json:"mail,omitempty"`
}

func newDnsControl(c *control.Controller) *dnsControl {
	s := &dnsControl{c: c}
	s.record = dataplane.NewServiceRecord(s.replay)
	s.zone = dataplane.NewSection[appliedZone](s.record, "dns_zone")
	return s
}

func (s *dnsControl) replay(_ context.Context, ac *dataplane.AppliedConfig) error {
	z, ok, err := s.zone.Applied(ac)
	if err != nil {
		return err
	}
	if ok { // else the zone came from flags
		if err := s.apply(&pb.DnsControlServiceApplyConfigRequest{Port: uint32(z.Port), Domain: z.Domain, Mail: z.Mail}); err != nil {
			return fmt.Errorf("dns zone: %w", err)
		}
	}
	s.c.MarkRestored()
	return nil
}

func (s *dnsControl) SetDnsPort(ctx context.Context, req *pb.DnsControlServiceSetDnsPortRequest) (*wkt.Empty, error) {
	return empty(s.zone.Record(func() error { return s.c.SetPort(req.Port) }, func(z *appliedZone) { z.Port = req.Port }))
}
func (s *dnsControl) SetDnsDomain(ctx context.Context, req *pb.DnsControlServiceSetDnsDomainRequest) (*wkt.Empty, error) {
	return empty(s.zone.Record(func() error { return s.c.SetDomain(req.Domain) }, func(z *appliedZone) { z.Domain = req.Domain }))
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
// apply port / domain / mail / api-token / api-zone-id in one call. Empty/zero fields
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
		z.Domain = cmp.Or(req.Domain, z.Domain)
		z.Mail = cmp.Or(req.Mail, z.Mail)
	}))
}

func (s *dnsControl) apply(req *pb.DnsControlServiceApplyConfigRequest) error {
	if req.Port != 0 {
		if err := s.c.SetPort(uint16(req.Port)); err != nil {
			return err
		}
	}
	if req.Domain != "" {
		if err := s.c.SetDomain(req.Domain); err != nil {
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
