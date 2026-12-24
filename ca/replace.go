package ca

import (
	"crypto/x509"
	"errors"
	"fmt"
	"time"

	"github.com/on-keyday/kscale/ca/storage"
)

// ReplaceCertificate gives commonName a certificate for pubKey without a handshake: the
// control plane issues it on behalf of a holder that cannot renew by itself (a container's
// identity, reconcile/container_identity.go). It issues the first certificate of the name,
// or replaces the one the name has.
//
// The replaced certificate stays accepted until the new one is first presented, as after a
// renewal (renew_grace.go). keep, when it is still accepted, is the certificate to treat so:
// the one its caller knows the holder has. Without it that is the name's current one, which
// the holder may never have received.
func (ca *CA) ReplaceCertificate(commonName string, pubKey any, appName string, expires time.Duration, keep []byte) ([]byte, error) {
	certDER, err := ca.replaceCertificate(commonName, pubKey, appName, expires, keep)
	ca.outcomes.count(opIssue, err)
	return certDER, err
}

func (ca *CA) replaceCertificate(commonName string, pubKey any, appName string, expires time.Duration, keep []byte) ([]byte, error) {
	current, err := ca.loadCurrent(commonName)
	if err != nil {
		return nil, err
	}
	if current == nil || ca.clock().After(current.NotAfter) {
		return ca.issueNew(commonName, pubKey, appName, expires)
	}
	presented := current
	if len(keep) > 0 {
		c, err := x509.ParseCertificate(keep)
		if err != nil {
			return nil, fmt.Errorf("parse the certificate to keep: %w", err)
		}
		if c.Subject.CommonName == commonName && !ca.clock().After(c.NotAfter) && ca.checkCertificate(c) == nil {
			presented = c
		}
	}
	der, _, err := ca.renewCertificate(commonName, pubKey, appName, expires, presented)
	return der, err
}

// loadCurrent is the certificate the index has for commonName, nil when it has none.
func (ca *CA) loadCurrent(commonName string) (*x509.Certificate, error) {
	ca.caLock.Lock()
	defer ca.caLock.Unlock()
	if ca.storage == nil { // on migration, storage can be nil
		return nil, ErrOnMigration
	}
	der, err := ca.storage.LoadCertificate(ca.mgrID, commonName)
	if errors.Is(err, storage.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("load the certificate of %q: %w", commonName, err)
	}
	return x509.ParseCertificate(der)
}
