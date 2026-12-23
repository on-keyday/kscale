package ca

import (
	"crypto/x509"
	"errors"
	"fmt"
	"time"

	"github.com/on-keyday/kscale/ca/storage"
	"github.com/on-keyday/kscale/ca/storage/index"
)

// What a name's holder has, as opposed to what the CA issued last.
//
// The index holds the certificate the CA issued last. After a renewal whose result never
// reached the holder's disk that is not the one the holder has: it goes on with the
// previous one (renew_grace.go), renews with it again and again, and is locked out when
// that one expires, while the index shows a fresh certificate all along. So the CA also
// remembers, for each name, the certificate that was presented last in a handshake whose
// signature was good.
//
// In memory only. A restart of the control plane ends every connection, so a node that is
// connected has presented its certificate to this process. The count of renewals starts
// again then, which delays its second one by up to two renewal intervals.

// PresentedCertificate is the certificate a name presented last.
type PresentedCertificate struct {
	SerialNumber string
	NotAfter     time.Time
	PresentedAt  time.Time

	// Unadopted counts the certificates issued to the name since the one above that are
	// known not to have come into use: each was the name's current certificate when the
	// previous one was presented instead. 0 after the current one is presented. One can be
	// a lost response, which the next renewal makes good, or a connection that was being
	// made while the renewal ran.
	Unadopted int
	// UnadoptedSince is when the first of them was noticed.
	UnadoptedSince time.Time

	unadoptedSerial index.SerialNumber // the last one counted
}

// NotAdopted says in words that renewed certificates did not come into use; "" when none is
// known not to have.
func (p PresentedCertificate) NotAdopted() string {
	if p.Unadopted == 0 {
		return ""
	}
	return fmt.Sprintf("still presents its previous certificate (serial %s, valid until %s, last presented %s); renewed certificates that did not come into use: %d, noticed since %s. The node may not have received them, or could not save them (disk full, permissions): look in its log for \"cert renewal failed\"",
		p.SerialNumber, p.NotAfter.UTC().Format(time.RFC3339), p.PresentedAt.UTC().Format(time.RFC3339), p.Unadopted, p.UnadoptedSince.UTC().Format(time.RFC3339))
}

// PresentedCertificate returns the certificate commonName presented last. ok is false when
// it has presented none since the control plane started, or since it was enrolled or revoked.
func (ca *CA) PresentedCertificate(commonName string) (_ PresentedCertificate, ok bool) {
	ca.caLock.Lock()
	defer ca.caLock.Unlock()
	p, ok := ca.presented[commonName]
	return p, ok
}

// certPresented records that the holder of cert presented it, and drops the name's previous
// certificate when cert is the current one: the new certificate has reached its holder, so
// the one it replaced is no longer needed, and the bootstrap token it was enrolled with, if
// it is the first one, is spent (bootstrap_token.go). Called by CAHandshake after the peer's signature
// is verified.
func (ca *CA) certPresented(cert *x509.Certificate) error {
	ca.caLock.Lock()
	defer ca.caLock.Unlock()
	if ca.storage == nil { // on migration, storage can be nil
		return ErrOnMigration
	}
	name := cert.Subject.CommonName
	idx, err := ca.storage.GetCertificateRawIndex(ca.mgrID, name)
	if err != nil {
		return nil // revoked meanwhile; nothing to compare with
	}
	current, err := ca.isCurrentCert(idx, cert)
	if err != nil {
		return err
	}
	p := PresentedCertificate{SerialNumber: cert.SerialNumber.String(), NotAfter: cert.NotAfter, PresentedAt: ca.clock()}
	if !current {
		// Keep the previous certificate's record: its holder needs it. When cert is not
		// that one either, the name was enrolled again since the handshake checked cert.
		prev, err := ca.isPrevCert(cert)
		if err != nil || !prev {
			return err
		}
		old := ca.presented[name]
		p.Unadopted, p.UnadoptedSince, p.unadoptedSerial = old.Unadopted, old.UnadoptedSince, idx.SerialNumber
		if p.Unadopted == 0 {
			p.UnadoptedSince = p.PresentedAt
		}
		if p.Unadopted == 0 || old.unadoptedSerial != p.unadoptedSerial {
			p.Unadopted++
		}
	}
	if ca.presented == nil {
		ca.presented = make(map[string]PresentedCertificate)
	}
	ca.presented[name] = p
	if !current {
		return nil
	}
	tokenErr := ca.confirmToken(cert)
	mgr := ca.prevCertManagerID()
	if _, err := ca.storage.GetBlobRawIndex(mgr, name); err != nil {
		return tokenErr // no previous certificate: the common case
	}
	return errors.Join(tokenErr, ca.storage.DeleteBlob(mgr, name), ca.saveCAState())
}

// prunePresented forgets the names that are no longer in the index. caLock held.
func (ca *CA) prunePresented() {
	for name := range ca.presented {
		if _, err := ca.storage.GetCertificateRawIndex(ca.mgrID, name); errors.Is(err, storage.ErrNotExist) {
			delete(ca.presented, name)
		}
	}
}
