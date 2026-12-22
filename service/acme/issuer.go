package acme

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/on-keyday/kscale/ca"
	"github.com/on-keyday/kscale/ca/storage"
	"github.com/on-keyday/kscale/dpbroker"
	"github.com/on-keyday/kscale/popcache/encrypt"
	"github.com/on-keyday/kscale/service/edgecertificate"
)

// orderMu lets one ACME order run at a time, from obtain or from the renewal
// loop: the built-in DNS server holds a single challenge token.
var orderMu sync.Mutex

// Issuer is edge_certificate's way to the ACME CA. Certificates and keys live in
// the CA storage, under the same names as those of `acme obtain`.
type Issuer struct {
	CA     *ca.CA
	Broker *dpbroker.Broker
	Logger *slog.Logger
	Ctx    context.Context // bounds the DNS-01 fan-out, as Handlers.Ctx
}

var _ edgecertificate.Issuer = (*Issuer)(nil)

func (i *Issuer) Stored(spec edgecertificate.Spec) (*encrypt.AcmeResponse, error) {
	res, err := encrypt.StoredCertificate(i.CA, spec.Domains, spec.CADirURL)
	if errors.Is(err, storage.ErrNotExist) {
		return nil, nil
	}
	return res, err
}

func (i *Issuer) Ready() error {
	if len(i.Broker.List("dns")) == 0 {
		return errors.New("waiting for a dns node to answer the DNS-01 challenge: none is connected")
	}
	return nil
}

func (i *Issuer) RenewalInfo(spec edgecertificate.Spec, leaf *x509.Certificate) (encrypt.Window, time.Duration, error) {
	agent, err := i.agent(spec)
	if err != nil {
		return encrypt.Window{}, 0, err
	}
	return agent.RenewalInfo(leaf)
}

func (i *Issuer) Order(spec edgecertificate.Spec, replaces *x509.Certificate) error {
	orderMu.Lock()
	defer orderMu.Unlock()
	agent, err := i.agent(spec)
	if err != nil {
		return err
	}
	_, err = agent.OrderCertificate(spec.Domains, replaces)
	return err
}

func (i *Issuer) agent(spec edgecertificate.Spec) (*encrypt.AcmeAgent, error) {
	agent, err := encrypt.SetupAcme(i.CA, &dnsProvider{broker: i.Broker, logger: i.Logger, ctx: i.Ctx}, spec.Email, spec.CADirURL)
	if err != nil {
		return nil, fmt.Errorf("acme setup: %w", err)
	}
	return agent, nil
}
