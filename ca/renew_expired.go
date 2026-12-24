package ca

import (
	"crypto/x509"
	"fmt"
	"time"

	pbca "github.com/on-keyday/kscale/protobuf/proto/ca"
)

// Renewal of an expired certificate.
//
// A node renews its certificate over the control plane before it expires. When the control
// plane is unreachable for longer than the certificate's lifetime, every node's certificate
// expires, and an expired certificate cannot authenticate the renewal: the node could only
// come back by being enrolled again with a bootstrap token, which needs a person per node.
//
// So the update_cert role, and only it, accepts a certificate that expired at most W ago,
// W = ExpiredRenewWindow(app, CN) capped by the storage's expired-record retention, when:
//   - the chain verifies with the leaf taken at its own NotAfter (the last moment it was
//     valid), so signature, issuer and key usage are checked as for any certificate;
//   - the CA certificate itself is valid now;
//   - the app (OU) passes validateApp, as for any certificate;
//   - the name's index record is still there and holds this certificate, or this is the
//     name's previous certificate (renew_grace.go). A revoked name has no record, and a
//     name enrolled again since has another certificate, so neither renews.
//
// The connection still proves possession of the certificate's key (CAHandshake checks the
// transcript signature), and a renewal is one-shot: the server closes the connection after
// sending the new certificate, so an expired certificate never reaches RPC.
//
// What this costs: a key stolen from a node stays good for one renewal for W after its
// certificate expired, as it already was until NotAfter. A node that is taken out of
// service must therefore be revoked, not just left to expire (expected-node retire,
// service/expectednode).

// expiredRenewWindow is how long after NotAfter a certificate of app and commonName may be
// renewed: the ExpiredRenewWindow hook capped by the storage's retention of expired records
// (past that the record is gone and the renewal would be refused anyway; capping makes the
// rule not depend on when the prune last ran). 0 when either is unset. ErrOnMigration when the
// storage, and so the retention, cannot be read.
func (ca *CA) expiredRenewWindow(app, commonName string) (time.Duration, error) {
	if ca.ExpiredRenewWindow == nil {
		return 0, nil
	}
	w := ca.ExpiredRenewWindow(app, commonName)
	if w <= 0 {
		return 0, nil
	}
	ca.caLock.Lock()
	st := ca.storage
	ca.caLock.Unlock()
	if st == nil { // on migration
		return 0, ErrOnMigration
	}
	if r := st.ExpiredCertRetention(); w > r {
		w = r
	}
	return w, nil
}

// verifyCertificateForRenewal is VerifyCertificate for the update_cert role: it also accepts
// a certificate that expired within the window (see above). expired reports that the
// certificate is past its NotAfter, also when it is refused.
func (ca *CA) verifyCertificateForRenewal(certDER []byte, app string, validateApp func(certApp, candidateApp string) error) (_ *x509.Certificate, expired bool, _ error) {
	cert, verifyErr := ca.VerifyCertificate(certDER, app, validateApp)
	if verifyErr == nil {
		return cert, false, nil
	}
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, false, verifyErr
	}
	now := ca.clock()
	if !now.After(cert.NotAfter) {
		return nil, false, verifyErr // not (only) an expiry
	}
	if now.Before(ca.caCert.NotBefore) || now.After(ca.caCert.NotAfter) {
		return nil, true, fmt.Errorf("%w (not after %s)", ErrCAExpired, ca.caCert.NotAfter.UTC().Format(time.RFC3339))
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca.caCert)
	if _, err := cert.Verify(x509.VerifyOptions{
		Roots:       roots,
		CurrentTime: cert.NotAfter,
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		return nil, true, refuse(pbca.HandshakeRejectCode_REJECT_CERT_UNTRUSTED, fmt.Errorf("failed to verify expired certificate: %w", err))
	}
	if len(cert.Subject.OrganizationalUnit) != 1 {
		return nil, true, refuse(pbca.HandshakeRejectCode_REJECT_USAGE_MISMATCH, fmt.Errorf("certificate organization is invalid"))
	}
	if err := validateApp(cert.Subject.OrganizationalUnit[0], app); err != nil {
		return nil, true, refuse(pbca.HandshakeRejectCode_REJECT_USAGE_MISMATCH, fmt.Errorf("failed to validate certificate organization: %w", err))
	}
	window, err := ca.expiredRenewWindow(app, cert.Subject.CommonName)
	if err != nil {
		return nil, true, err
	}
	if window <= 0 || now.After(cert.NotAfter.Add(window)) {
		return nil, true, refuse(pbca.HandshakeRejectCode_REJECT_RENEW_WINDOW_PASSED,
			fmt.Errorf("%w (expired %s ago, renewal window %s)", verifyErr, now.Sub(cert.NotAfter).Round(time.Second), window))
	}
	if err := ca.checkCertificate(cert); err != nil {
		return nil, true, err
	}
	return cert, true, nil
}
