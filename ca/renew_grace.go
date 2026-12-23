package ca

import (
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"errors"
	"fmt"
	"math/big"
	"time"

	"github.com/on-keyday/kscale/ca/storage"
	"github.com/on-keyday/kscale/ca/storage/index"
	pbca "github.com/on-keyday/kscale/protobuf/proto/ca"
)

// Which certificate a name may authenticate with.
//
// A certificate the CA signed is accepted only while it is the one the index holds for its
// name. The index record has the serial and a keyed hash of the whole certificate, and both
// must match. The serial alone is not enough: it names one certificate only as long as the
// CA never issues a serial twice, and a CA put back to an older copy of its storage and
// state does. The name's new certificate could then get the serial of one issued after that
// copy, and that one, revoked or stolen, would be accepted again.
//
// Renewal grace: the "previous certificate" record.
//
// The index holds one certificate per name. A renewal moves the index to the new one BEFORE
// the client has it, so when the client never stores it (the response is lost, the client
// rejects it, crashes, or fails to write it) the certificate it still holds is rejected from
// then on and the node cannot renew again without being enrolled from scratch.
//
// To close that gap, a renewal also records the certificate that authenticated it, under the
// name. checkCertificate accepts that certificate as well, until the name's current
// certificate is presented for the first time; then the record is dropped and only the
// current one is accepted again. A client that retries the renewal with the certificate it
// still holds gets yet another new certificate, and the record keeps naming the certificate
// it holds.
//
// What this costs: after a renewal the previous certificate stays usable until the new one
// is first presented (normally the next renewal or reconnect), and at the latest until the
// previous certificate's own NotAfter, which is also the record's validity, so
// DeleteExpired removes a record nobody used. With an expired-renewal window W for the name
// (renew_expired.go) the record is kept until NotAfter+W, and the previous certificate can
// renew (only renew) until then, as the name's current certificate can.
//
// Records are blobs under prevCertManagerID, named by the common name; the body is the
// certificate in the index's IssuedCert format. Before, it was only the serial, in the
// SerialNumber format. Such a record is still read, and matches by the serial: refusing it
// would lock out a node whose last renewal failed before the CA was upgraded. For such a
// record the serial alone still decides, so if that serial had been issued twice before the
// upgrade, either certificate passes. The record goes away like any other, at the latest at
// the end of its validity, and none is written any more.

// prevCertManagerID derives the manager id the records are kept under from the CA's own,
// so they share neither a namespace with certificates nor with other users of blobs, and no
// extra state needs to be saved to find them.
func (ca *CA) prevCertManagerID() storage.ManagerID {
	h := sha256.New()
	// The text dates from when a record held the serial. Changing it would lose the records.
	h.Write([]byte("kscale/ca: previous serial accepted after a renewal\x00"))
	h.Write(ca.mgrID.Id[:])
	var id storage.ManagerID
	copy(id.Id[:], h.Sum(nil))
	return id
}

// putPrevCert records presented as commonName's previous certificate, kept until window
// past its NotAfter. caLock held.
func (ca *CA) putPrevCert(commonName string, presented *x509.Certificate, window time.Duration) error {
	var rec index.IssuedCert
	if !rec.SetCertificate(presented.Raw) {
		return fmt.Errorf("certificate of %d bytes does not fit the record", len(presented.Raw))
	}
	body, err := rec.Encode()
	if err != nil {
		return err
	}
	// The index keeps whole seconds and floors; round up so the record does not end before
	// the window does.
	keepUntil := presented.NotAfter.Add(window)
	if t := keepUntil.Truncate(time.Second); !t.Equal(keepUntil) {
		keepUntil = t.Add(time.Second)
	}
	validity := storage.ValidityInfo{NotBefore: presented.NotBefore, NotAfter: keepUntil}
	mgr := ca.prevCertManagerID()
	if _, err := ca.storage.GetBlobRawIndex(mgr, commonName); err == nil {
		return ca.storage.UpdateBlob(mgr, commonName, validity, body)
	}
	return ca.storage.SaveBlob(mgr, commonName, validity, body)
}

// serialRecordSize is the size of a record that holds only the serial. An IssuedCert record
// is never this short: 18 bytes do not hold a certificate.
const serialRecordSize = len(storage.SerialNumber{}.Serial)

// isPrevCert reports whether cert is its name's previous certificate. caLock held.
func (ca *CA) isPrevCert(cert *x509.Certificate) (bool, error) {
	body, err := ca.storage.LoadBlob(ca.prevCertManagerID(), cert.Subject.CommonName)
	if errors.Is(err, storage.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if len(body) == serialRecordSize {
		var sn storage.SerialNumber
		if err := sn.DecodeExact(body); err != nil {
			return false, fmt.Errorf("failed to decode serial: %w", err)
		}
		return new(big.Int).SetBytes(sn.Serial[:]).Cmp(cert.SerialNumber) == 0, nil
	}
	var rec index.IssuedCert
	if err := rec.DecodeExact(body); err != nil {
		return false, fmt.Errorf("failed to decode certificate: %w", err)
	}
	return subtle.ConstantTimeCompare(rec.Certificate, cert.Raw) == 1, nil
}

// dropPrevCert removes commonName's previous-certificate record; having none is not an error. It
// writes to storage, so the caller saves the CA state afterwards. caLock held.
func (ca *CA) dropPrevCert(commonName string) error {
	mgr := ca.prevCertManagerID()
	if _, err := ca.storage.GetBlobRawIndex(mgr, commonName); err != nil {
		return nil
	}
	return ca.storage.DeleteBlob(mgr, commonName)
}

// checkCertificate accepts cert when it is its name's current certificate, or the name's
// previous one (see above). It does not write; retirePrevCert does, once the holder of the
// current certificate has proven it holds the key.
func (ca *CA) checkCertificate(cert *x509.Certificate) error {
	ca.caLock.Lock()
	defer ca.caLock.Unlock()
	if ca.storage == nil { // on migration, storage can be nil
		return ErrOnMigration
	}
	return ca.checkCertificateLocked(cert)
}

// checkCertificateLocked is checkCertificate with caLock held.
func (ca *CA) checkCertificateLocked(cert *x509.Certificate) error {
	name := cert.Subject.CommonName
	idx, err := ca.storage.GetCertificateRawIndex(ca.mgrID, name)
	if errors.Is(err, storage.ErrNotExist) { // revoked, or never issued
		return refuse(pbca.HandshakeRejectCode_REJECT_CERT_NOT_CURRENT, fmt.Errorf("failed to get certificate index: %w", err))
	}
	if err != nil {
		return fmt.Errorf("failed to get certificate index: %w", err)
	}
	current, err := ca.isCurrentCert(idx, cert)
	if err != nil {
		return err
	}
	if current {
		return nil
	}
	prev, err := ca.isPrevCert(cert)
	if err != nil {
		return fmt.Errorf("failed to load previous certificate: %w", err)
	}
	if prev {
		return nil
	}
	idxSerial := new(big.Int).SetBytes(idx.SerialNumber.Serial[:])
	if idxSerial.Cmp(cert.SerialNumber) == 0 {
		return refuse(pbca.HandshakeRejectCode_REJECT_CERT_NOT_CURRENT,
			fmt.Errorf("certificate mismatch: serial number %d was issued again, and %q now holds another certificate with it", idxSerial, name))
	}
	return refuse(pbca.HandshakeRejectCode_REJECT_CERT_NOT_CURRENT,
		fmt.Errorf("certificate serial number mismatch: expected %d, got %d", idxSerial, cert.SerialNumber))
}

// isCurrentCert reports whether cert is the certificate idx, its name's index record, was
// written for. caLock held.
func (ca *CA) isCurrentCert(idx *index.CertIndex, cert *x509.Certificate) (bool, error) {
	if new(big.Int).SetBytes(idx.SerialNumber.Serial[:]).Cmp(cert.SerialNumber) != 0 {
		return false, nil
	}
	ok, err := ca.storage.MatchCertificate(ca.mgrID, cert.Subject.CommonName, cert.Raw)
	if err != nil {
		return false, fmt.Errorf("failed to compare with the index: %w", err)
	}
	return ok, nil
}

// retirePrevCert drops the name's previous certificate when cert is the name's current one:
// the new certificate has reached its holder, so the one it replaced is no longer needed.
// Called by CAHandshake after the peer's signature is verified.
func (ca *CA) retirePrevCert(cert *x509.Certificate) error {
	ca.caLock.Lock()
	defer ca.caLock.Unlock()
	if ca.storage == nil { // on migration, storage can be nil
		return ErrOnMigration
	}
	name := cert.Subject.CommonName
	mgr := ca.prevCertManagerID()
	if _, err := ca.storage.GetBlobRawIndex(mgr, name); err != nil {
		return nil // no previous certificate: the common case
	}
	idx, err := ca.storage.GetCertificateRawIndex(ca.mgrID, name)
	if err != nil {
		return nil // revoked meanwhile; nothing to retire against
	}
	current, err := ca.isCurrentCert(idx, cert)
	if err != nil {
		return err
	}
	if !current {
		return nil // presented the previous certificate: keep the record
	}
	if err := ca.storage.DeleteBlob(mgr, name); err != nil {
		return errors.Join(err, ca.saveCAState())
	}
	return ca.saveCAState()
}
