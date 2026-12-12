package ca

import (
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"math/big"
	"time"

	"github.com/on-keyday/kscale/ca/storage"
)

// Renewal grace: the "previous serial" record.
//
// The index holds one serial per name, and VerifyCertificate accepts only that serial. A
// renewal moves the index to the new serial BEFORE the client has the new certificate, so
// when the client never stores it (the response is lost, the client rejects it, crashes, or
// fails to write it) the certificate it still holds is rejected from then on and the node
// cannot renew again without being enrolled from scratch.
//
// To close that gap, a renewal also records the serial of the certificate that
// authenticated it, under the name. checkSerial accepts that serial as well, until the
// name's current serial is presented for the first time; then the record is dropped and only
// the current serial is accepted again. A client that retries the renewal with the certificate
// it still holds gets yet another new certificate, and the record keeps naming the
// certificate it holds.
//
// What this costs: after a renewal the previous certificate stays usable until the new one
// is first presented (normally the next renewal or reconnect), and at the latest until the
// previous certificate's own NotAfter, which is also the record's validity, so
// DeleteExpired removes a record nobody used. With an expired-renewal window W for the name
// (renew_expired.go) the record is kept until NotAfter+W, and the previous certificate can
// renew (only renew) until then, as the name's current certificate can.
//
// Records are blobs under prevSerialManagerID, named by the common name; the body is the
// serial in the index's SerialNumber format.

// prevSerialManagerID derives the manager id the records are kept under from the CA's own,
// so they share neither a namespace with certificates nor with other users of blobs, and no
// extra state needs to be saved to find them.
func (ca *CA) prevSerialManagerID() storage.ManagerID {
	h := sha256.New()
	h.Write([]byte("kscale/ca: previous serial accepted after a renewal\x00"))
	h.Write(ca.mgrID.Id[:])
	var id storage.ManagerID
	copy(id.Id[:], h.Sum(nil))
	return id
}

// putPrevSerial records presented's serial as commonName's previous serial, kept until
// window past presented's NotAfter. caLock held.
func (ca *CA) putPrevSerial(commonName string, presented *x509.Certificate, window time.Duration) error {
	sn, err := storage.SerialNumberFromBigInt(presented.SerialNumber)
	if err != nil {
		return err
	}
	body, err := sn.Encode()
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
	mgr := ca.prevSerialManagerID()
	if _, err := ca.storage.GetBlobRawIndex(mgr, commonName); err == nil {
		return ca.storage.UpdateBlob(mgr, commonName, validity, body)
	}
	return ca.storage.SaveBlob(mgr, commonName, validity, body)
}

// loadPrevSerial returns commonName's previous serial, or nil when there is none. caLock held.
func (ca *CA) loadPrevSerial(commonName string) (*big.Int, error) {
	body, err := ca.storage.LoadBlob(ca.prevSerialManagerID(), commonName)
	if errors.Is(err, storage.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var sn storage.SerialNumber
	if err := sn.DecodeExact(body); err != nil {
		return nil, fmt.Errorf("failed to decode previous serial: %w", err)
	}
	return new(big.Int).SetBytes(sn.Serial[:]), nil
}

// dropPrevSerial removes commonName's previous serial; having none is not an error. It
// writes to storage, so the caller saves the CA state afterwards. caLock held.
func (ca *CA) dropPrevSerial(commonName string) error {
	mgr := ca.prevSerialManagerID()
	if _, err := ca.storage.GetBlobRawIndex(mgr, commonName); err != nil {
		return nil
	}
	return ca.storage.DeleteBlob(mgr, commonName)
}

// checkSerial accepts cert when its serial is its name's current serial, or the name's
// previous serial (see above). It does not write; retirePrevSerial does, once the holder of
// the current certificate has proven it holds the key.
func (ca *CA) checkSerial(cert *x509.Certificate) error {
	ca.caLock.Lock()
	defer ca.caLock.Unlock()
	if ca.storage == nil { // on migration, storage can be nil
		return ErrOnMigration
	}
	return ca.checkSerialLocked(cert)
}

// checkSerialLocked is checkSerial with caLock held.
func (ca *CA) checkSerialLocked(cert *x509.Certificate) error {
	name := cert.Subject.CommonName
	idx, err := ca.storage.GetCertificateRawIndex(ca.mgrID, name)
	if err != nil { // if fail, maybe revoked
		return fmt.Errorf("failed to get certificate index: %w", err)
	}
	idxSerial := new(big.Int).SetBytes(idx.SerialNumber.Serial[:])
	if idxSerial.Cmp(cert.SerialNumber) == 0 {
		return nil
	}
	prev, err := ca.loadPrevSerial(name)
	if err != nil {
		return fmt.Errorf("failed to load previous serial: %w", err)
	}
	if prev != nil && prev.Cmp(cert.SerialNumber) == 0 {
		return nil
	}
	return fmt.Errorf("certificate serial number mismatch: expected %d, got %d", idxSerial, cert.SerialNumber)
}

// retirePrevSerial drops the name's previous serial when cert is the name's current
// certificate: the new certificate has reached its holder, so the one it replaced is no
// longer needed. Called by CAHandshake after the peer's signature is verified.
func (ca *CA) retirePrevSerial(cert *x509.Certificate) error {
	ca.caLock.Lock()
	defer ca.caLock.Unlock()
	if ca.storage == nil { // on migration, storage can be nil
		return ErrOnMigration
	}
	name := cert.Subject.CommonName
	mgr := ca.prevSerialManagerID()
	if _, err := ca.storage.GetBlobRawIndex(mgr, name); err != nil {
		return nil // no previous serial: the common case
	}
	idx, err := ca.storage.GetCertificateRawIndex(ca.mgrID, name)
	if err != nil {
		return nil // revoked meanwhile; nothing to retire against
	}
	if new(big.Int).SetBytes(idx.SerialNumber.Serial[:]).Cmp(cert.SerialNumber) != 0 {
		return nil // presented the previous certificate: keep the record
	}
	if err := ca.storage.DeleteBlob(mgr, name); err != nil {
		return errors.Join(err, ca.saveCAState())
	}
	return ca.saveCAState()
}
