// Package acme is the control-plane ACME (Let's Encrypt) certificate provisioning
// business: it drives the salvaged lego client (popcache/encrypt) with a DNS-01
// challenge provider that fans the _acme-challenge TXT record out to the dns
// dataplane (DnsControlService), then distributes the obtained cert to popcache
// over the transport (DataplaneService.SendFile + ReloadTlsCert). Re-home of
// ksdk's agent/system/acme.go without the agent framework.
package acme

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/on-keyday/kscale/dpbroker"
	"github.com/on-keyday/kscale/peer"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	"github.com/on-keyday/kscale/rpc"
)

// Challenges are the DNS-01 records that orders wait for the CA to check. It implements
// lego's challenge.Provider (Present/CleanUp) by fanning the _acme-challenge TXT record
// out to every connected dns dataplane node (DnsControlService), and gives it to a node
// that connects meanwhile as well: the CA may ask any of them.
type Challenges struct {
	broker *dpbroker.Broker
	logger *slog.Logger
	ctx    context.Context // bounds the RPCs: lego's interface carries no context
	call   func(ctx context.Context, p *peer.Peer, setup bool, c dnsChallenge) error
	// retry is the time before a connecting node is told of a challenge; it doubles with
	// every try, to at most 16 times this.
	retry time.Duration

	mu     sync.Mutex
	active []dnsChallenge
}

type dnsChallenge struct{ domain, value string }

// NewChallenges is called once for a broker. ctx is the control plane's lifetime.
func NewChallenges(ctx context.Context, broker *dpbroker.Broker, logger *slog.Logger) *Challenges {
	s := &Challenges{broker: broker, logger: logger, ctx: ctx, retry: time.Second}
	s.call = func(ctx context.Context, p *peer.Peer, setup bool, c dnsChallenge) (err error) {
		client := pb.NewDnsControlServiceClient(rpc.NewTrsfStreamSource(p.Streams(), logger))
		if setup {
			_, err = client.SetupAcmeChallenge(ctx, &pb.DnsControlServiceSetupAcmeChallengeRequest{Domain: c.domain, Token: c.value})
		} else {
			_, err = client.CleanupAcmeChallenge(ctx, &pb.DnsControlServiceCleanupAcmeChallengeRequest{Domain: c.domain, Token: c.value})
		}
		return err
	}
	broker.OnConnect(func(dpType string, p *peer.Peer) {
		if !dpbroker.Matches("dns", dpType) {
			return
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, c := range s.active {
			go s.catchUp(p, c)
		}
	})
	return s
}

func (s *Challenges) isActive(c dnsChallenge) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Contains(s.active, c)
}

// catchUp gives c to a node that has just connected. A node that was started anew refuses
// it until it has its dns_config, which is on its way too, so it is tried until the
// challenge is over.
func (s *Challenges) catchUp(p *peer.Peer, c dnsChallenge) {
	for wait := s.retry; ; wait = min(2*wait, 16*s.retry) {
		select {
		case <-time.After(wait):
		case <-p.Done():
			return
		case <-s.ctx.Done():
			return
		}
		if !s.isActive(c) {
			return
		}
		if err := s.callNode(s.ctx, p, true, c); err != nil {
			s.logger.Info("acme dns-01: a node that connected during a challenge did not take it yet", "domain", c.domain, "node", p.CommonName(), "error", err)
			continue
		}
		if !s.isActive(c) { // CleanUp may have been there before it
			if err := s.callNode(s.ctx, p, false, c); err != nil {
				s.logger.Warn("acme dns-01: clean up on a node that connected meanwhile", "domain", c.domain, "node", p.CommonName(), "error", err)
			}
		}
		return
	}
}

// keyAuthToValue derives the DNS-01 TXT record value from lego's key
// authorization: base64url(sha256(keyAuth)) (RFC 8555 §8.4). Matches ksdk.
func keyAuthToValue(keyAuth string) string {
	sum := sha256.Sum256([]byte(keyAuth))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// challengeTimeout bounds one challenge fan-out: a dns node that never answers
// must not hold up every later order.
const challengeTimeout = 30 * time.Second

func (s *Challenges) callNode(ctx context.Context, p *peer.Peer, setup bool, c dnsChallenge) error {
	ctx, cancel := context.WithTimeout(ctx, challengeTimeout)
	defer cancel()
	return s.call(ctx, p, setup, c)
}

func (s *Challenges) Present(domain, _, keyAuth string) error {
	c := dnsChallenge{domain, keyAuthToValue(keyAuth)}
	// Before the nodes are listed: one that connects later finds it there. lego calls
	// CleanUp after an error too.
	s.mu.Lock()
	s.active = append(s.active, c)
	s.mu.Unlock()
	return s.fanout(true, c)
}

func (s *Challenges) CleanUp(domain, _, keyAuth string) error {
	c := dnsChallenge{domain, keyAuthToValue(keyAuth)}
	s.mu.Lock()
	if i := slices.Index(s.active, c); i >= 0 {
		s.active = slices.Delete(s.active, i, i+1)
	}
	s.mu.Unlock()
	return s.fanout(false, c)
}

// fanout returns the first error of a setup, as the order fails then. A cleanup goes to
// the other nodes all the same.
func (s *Challenges) fanout(setup bool, c dnsChallenge) error {
	ctx, cancel := context.WithTimeout(s.ctx, challengeTimeout)
	defer cancel()
	peers := s.broker.List("dns")
	if len(peers) == 0 {
		return errors.New("acme dns-01: no dns dataplane node connected")
	}
	var errs []error
	for _, p := range peers {
		if err := s.call(ctx, p, setup, c); err != nil {
			errs = append(errs, fmt.Errorf("acme dns-01 %s on %s: %w", c.domain, p.CommonName(), err))
			if setup {
				break
			}
		}
	}
	return errors.Join(errs...)
}
