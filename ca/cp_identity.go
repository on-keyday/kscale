package ca

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"sync"
	"time"
)

// The control plane answers the handshake of a dataplane agent, the CLI or any other
// client with its own certificate (the "CP leaf"), not with the root CA's. The root CA's
// key signs certificates and the bootstrap response (which needs a valid single-use
// token), and no other per-connection transcript: a transcript holds bytes the client chose (its handshake packet, the app name), so
// signing it with the issuing key mixed two purposes on the one key that every node
// trusts (NIST SP 800-57 Part 1 Rev. 5 §5.2: one key, one purpose).
//
// The CP leaf:
//   - is issued by the CA, with ExtKeyUsage serverAuth only and CommonName
//     ControlPlaneCommonName. The CA issues node certificates with clientAuth only and
//     refuses ControlPlaneCommonName for them (makeCertificateTemplate), so a node's
//     certificate passes neither check a client makes of the control plane
//     (verifyControlPlanePeer).
//   - has a key that exists only in the control plane's memory. It is generated at
//     every start (PrepareControlPlaneCertificate) and every renewal. No client pins it,
//     so nothing has to keep it; it is never written to disk.
//   - is renewed by the control plane itself, on the first handshake after half its
//     validity has passed, or after the clock was set back to before its issuance
//     (controlPlaneIdentity).
//
// Its signature over the transcript is pure Ed25519, as the CA's was, so a client built
// before this change still accepts it (it checks the chain to its anchors with Go's
// default serverAuth usage and the signature with the presented certificate). The key
// also signs the refusals the control plane sends (reject.go). Those, and any later message
// the CP leaf signs, must use Ed25519ctx (RFC 8032 §5.1) with their own context string: an
// Ed25519ctx signature cannot be taken for a pure Ed25519 one (RFC 8032 §8.3), so the two
// stay apart without changing this one.

// ControlPlaneCommonName is the CommonName of the control plane's own certificate, the
// one it answers handshakes with. The CA refuses it for any other certificate.
const ControlPlaneCommonName = "kscale control plane"

const (
	// cpCertValidity is how long a CP leaf is valid, at most: it is cut to the CA's
	// NotAfter like any certificate the CA issues.
	cpCertValidity = 30 * 24 * time.Hour
	// cpCertBackdate is how far before issuance the CP leaf's NotBefore is set. A client
	// checks the leaf against its own clock, and a fresh one is presented after every
	// control plane restart; with the CertBackdate of node certificates, a client whose
	// clock is behind by more than 5 minutes would refuse the control plane until the
	// clocks met. When the CA certificate itself was presented, its NotBefore lay years
	// back. A day keeps that tolerance for any clock that is off by less than a day.
	cpCertBackdate = 24 * time.Hour
	// cpCertRetry is how long after a failed renewal the next handshake tries again,
	// while the current CP leaf is still valid. Without it every handshake would repeat
	// the key generation and the state save, holding the others up, until the leaf
	// expired.
	cpCertRetry = 5 * time.Minute
	// cpCertClockBack is how far the control plane's clock may be behind the moment the CP
	// leaf was issued before the leaf is replaced. A clock that was ahead then (a host that
	// starts before its time is synchronized) and was corrected since leaves a leaf that is
	// not valid yet for clients, or that takes away from the tolerance of cpCertBackdate. A
	// smaller step costs that tolerance no more than this, and no serial and state save.
	cpCertClockBack = 5 * time.Minute
)

// ErrControlPlaneCommonNameReserved is returned when a certificate other than the
// control plane's own is requested for ControlPlaneCommonName.
var ErrControlPlaneCommonNameReserved = errors.New("common name is reserved for the control plane's own certificate")

type cpIdentity struct {
	key  ed25519.PrivateKey
	cert *x509.Certificate
	// issuedAt and renewAt are wall clock times, without the monotonic reading of
	// time.Now: with one on both sides, Before compares the time that has passed and does
	// not see the clock being set, forward or back.
	issuedAt time.Time
	// renewAt is when a handshake issues the next CP leaf: half the validity after
	// issuance, or the NotAfter when the CA's NotAfter cut the validity short (issuing
	// again would not move it).
	renewAt time.Time
}

type cpIdentityHolder struct {
	mu  sync.Mutex
	cur *cpIdentity
	// retryAt is when a renewal of cur that failed may be tried again; without a valid cur,
	// when a refusal may try to issue one. It keeps its monotonic reading, unlike issuedAt
	// and renewAt: it is a wait, which must not grow to days when the clock is set back.
	retryAt time.Time
}

// controlPlaneIdentity returns the CP leaf to answer a handshake with, issuing one when
// there is none yet, the current one is due for renewal, or the clock now shows a time before
// the current one was issued (cpCertClockBack). A renewal that fails while
// the current leaf is still valid keeps the current one (logged), so a storage migration
// or a failed state save does not stop handshakes.
func (ca *CA) controlPlaneIdentity(logger *slog.Logger) (*cpIdentity, error) {
	ca.cpIdent.mu.Lock()
	defer ca.cpIdent.mu.Unlock()
	now := ca.clock()
	cur := ca.cpIdent.cur
	clockBack := cur != nil && now.Before(cur.issuedAt.Add(-cpCertClockBack))
	if cur != nil && ((now.Before(cur.renewAt) && !clockBack) || (now.Before(ca.cpIdent.retryAt) && now.Before(cur.cert.NotAfter))) {
		return cur, nil
	}
	if clockBack {
		logger.Warn("the clock was set back to before the control plane certificate was issued; issuing another, since clients may take the current one for not valid yet",
			"serial_number", cur.cert.SerialNumber.String(), "issued_at", cur.issuedAt, "not_before", cur.cert.NotBefore)
	}
	next, err := ca.issueControlPlaneIdentity(now)
	if err != nil {
		if cur != nil && now.Before(cur.cert.NotAfter) {
			ca.cpIdent.retryAt = now.Add(cpCertRetry)
			logger.Error("failed to renew the control plane certificate; answering with the current one until it expires",
				"error", err, "serial_number", cur.cert.SerialNumber.String(), "not_after", cur.cert.NotAfter, "retry_at", ca.cpIdent.retryAt)
			return cur, nil
		}
		ca.cpIdent.retryAt = now.Add(cpCertRetry) // for refusalIdentity only
		return nil, fmt.Errorf("no control plane certificate to answer handshakes with: %w", err)
	}
	ca.cpIdent.cur = next
	ca.cpIdent.retryAt = time.Time{}
	logger.Info("issued the control plane certificate", "common_name", ControlPlaneCommonName,
		"serial_number", next.cert.SerialNumber.String(), "not_after", next.cert.NotAfter, "renew_at", next.renewAt)
	return next, nil
}

// PrepareControlPlaneCertificate issues the CP leaf, so that a CA state that cannot be saved
// stops the control plane at its start. Left to the first handshake, the only sign of it
// would be that no client can connect.
func (ca *CA) PrepareControlPlaneCertificate(logger *slog.Logger) error {
	_, err := ca.controlPlaneIdentity(logger)
	return err
}

// refusalIdentity is controlPlaneIdentity for signing a refusal, which any peer can provoke:
// while there is no valid CP leaf and issuing one has just failed, it does not try again
// (each try costs a key, a serial and a state save) until cpCertRetry has passed.
func (ca *CA) refusalIdentity(logger *slog.Logger) (*cpIdentity, error) {
	ca.cpIdent.mu.Lock()
	now, cur := ca.clock(), ca.cpIdent.cur
	wait := (cur == nil || !now.Before(cur.cert.NotAfter)) && now.Before(ca.cpIdent.retryAt)
	ca.cpIdent.mu.Unlock()
	if wait {
		return nil, errors.New("no control plane certificate, and issuing one failed recently")
	}
	return ca.controlPlaneIdentity(logger)
}

func (ca *CA) issueControlPlaneIdentity(now time.Time) (*cpIdentity, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate control plane key: %w", err)
	}
	ca.caLock.Lock()
	defer ca.caLock.Unlock()
	// The serial goes into the CA state, which is saved through the storage.
	if ca.storage == nil {
		return nil, ErrOnMigration
	}
	notAfter, err := ca.clampNotAfter(now, now.Add(cpCertValidity))
	if err != nil {
		return nil, err
	}
	// Used up here whatever happens next, as in makeCertificateTemplate. The CP leaf has
	// no record in the storage (nothing looks it up), so the saved state is what keeps
	// its serial from being handed out again after a restart: it is saved before the
	// certificate is used.
	serial := new(big.Int).Set(ca.serialNum)
	ca.serialNum.Add(ca.serialNum, big.NewInt(1))
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: ControlPlaneCommonName},
		NotBefore:             now.Add(-cpCertBackdate),
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.caCert, pub, ca.privateKey)
	if err != nil {
		return nil, fmt.Errorf("create control plane certificate: %w", err)
	}
	if err := ca.saveCAState(); err != nil {
		return nil, fmt.Errorf("save CA state after issuing the control plane certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parse control plane certificate: %w", err)
	}
	issuedAt := now.Round(0) // see cpIdentity
	renewAt := issuedAt.Add(cpCertValidity / 2)
	if cert.NotAfter.Before(renewAt) {
		renewAt = cert.NotAfter
	}
	return &cpIdentity{key: priv, cert: cert, issuedAt: issuedAt, renewAt: renewAt}, nil
}

// verifyControlPlanePeer checks the certificate a peer presented as the control plane,
// and its signature over signed. It accepts:
//
//   - the CP leaf: a certificate that chains to roots, carries ExtKeyUsage serverAuth,
//     is not a CA, has CommonName ControlPlaneCommonName and an Ed25519 key that made
//     sig. A node's certificate (clientAuth only, and never that name) fails here.
//   - one of the client's own trust anchors, byte for byte (anchors), signing with the
//     CA key: what a control plane built before the CP leaf presents. Kept so a client
//     can be upgraded before the control plane; drop it once no such control plane is
//     left (docs/ca-rollover.md).
func verifyControlPlanePeer(peer *x509.Certificate, roots *x509.CertPool, anchors [][]byte, now time.Time, signed, sig []byte) error {
	for _, a := range anchors {
		if bytes.Equal(peer.Raw, a) {
			if _, err := peer.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: now}); err != nil {
				return fmt.Errorf("failed to verify peer CA certificate: %w", err)
			}
			if err := peer.CheckSignature(peer.SignatureAlgorithm, signed, sig); err != nil {
				return fmt.Errorf("failed to verify peer signature: %w", err)
			}
			return nil
		}
	}
	pub, err := verifyControlPlaneLeaf(peer, roots, now)
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, signed, sig) {
		return fmt.Errorf("failed to verify peer signature: ed25519 verification failure")
	}
	return nil
}

// verifyControlPlaneLeaf checks that peer is a CP leaf (the first case of
// verifyControlPlanePeer) and returns its key.
func verifyControlPlaneLeaf(peer *x509.Certificate, roots *x509.CertPool, now time.Time) (ed25519.PublicKey, error) {
	if _, err := peer.Verify(x509.VerifyOptions{
		Roots:       roots,
		CurrentTime: now,
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		return nil, fmt.Errorf("failed to verify peer certificate as the control plane: %w", err)
	}
	if peer.IsCA {
		return nil, fmt.Errorf("peer certificate %q is a CA certificate that is not one of the trust anchors", peer.Subject.CommonName)
	}
	if peer.Subject.CommonName != ControlPlaneCommonName {
		return nil, fmt.Errorf("peer certificate is for %q, not the control plane (%q)", peer.Subject.CommonName, ControlPlaneCommonName)
	}
	pub, ok := peer.PublicKey.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("control plane certificate has a %T key, want ed25519", peer.PublicKey)
	}
	return pub, nil
}
