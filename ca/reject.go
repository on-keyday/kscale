package ca

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"time"

	pbca "github.com/on-keyday/kscale/protobuf/proto/ca"
	"github.com/on-keyday/objtrsf/objproto"
)

// Why the control plane refused a handshake, told to the client.
//
// Before closing the connection of a bootstrap, renewal or handshake it refuses, the
// control plane sends a HandshakeReject: a code, signed. Without it a refusal looked like a
// control plane that is down, so a client that needs a new token tried again every few
// seconds and only the control plane's log said why.
//
// The code is signed because a client waits longer after a refusal that a retry cannot
// change, and anyone on the path could otherwise make it wait. The signature is made with
// the CP leaf (cp_identity.go), not the root CA's key: a refusal needs no credential to
// provoke. It is Ed25519ctx with a context of its own, so it cannot be taken for the leaf's
// handshake signature, and it covers the hash of the connection's transcript, so it cannot
// be replayed on another connection. A client that is enrolling holds no CA yet, only pins,
// so the refusal then carries the CA certificate too and the client checks it against the
// pins, exactly as it does the CA of a successful bootstrap (with no pins it trusts the CA
// presented, as it would there).
//
// A refusal that does not verify (or an unsigned one, which the control plane sends when it
// has no CP leaf, e.g. when the root CA has expired) is still returned, for the log, but its
// class is RejectUnknown. A refusal is one datagram and may be lost; the client then times
// out, as it does with a control plane from before this message.
//
// What a refusal gives away: an unusable token gets one code, whether it never existed, was
// used, revoked, or expired. Whether a certificate is still its name's current one is told only to a
// peer that has proven it holds the certificate's key; that it expired, for which app it is,
// and whether the renewal window has passed is told to whoever presents it. A refused
// bootstrap shows the root CA certificate, which is public, to anyone. No code comes with a detail (an expected name
// suffix, a window); those stay in the control plane's log.

// rejectSigContext is the Ed25519ctx context (RFC 8032 section 5.1) of a refusal's signature.
const rejectSigContext = "kscale/ca handshake reject v1"

// RejectClass is what a client can do about a refusal.
type RejectClass int

const (
	// RejectUnknown: no refusal, one that did not verify, or a code this build does not know.
	RejectUnknown RejectClass = iota
	// RejectTemporary: the same request may succeed later. A refused bootstrap does not
	// spend its token, but one that failed inside the control plane (REJECT_INTERNAL) can count
	// toward maxTokenCertificates (bootstrap_token.go).
	RejectTemporary
	// RejectCredential: it will not succeed with this token or certificate; a new one is needed.
	RejectCredential
	// RejectConfig: the client and the control plane disagree about a name, an app or the
	// protocol, or the CA is unusable; someone has to change one of them.
	RejectConfig
)

func (c RejectClass) String() string {
	switch c {
	case RejectTemporary:
		return "temporary"
	case RejectCredential:
		return "credential"
	case RejectConfig:
		return "config"
	default:
		return "unknown"
	}
}

// rejectInfo's REJECT_CERT_EXPIRED is temporary because the control plane gives it only while
// it would still renew the certificate: the client's renewal failed for a passing reason, or
// its clock is behind. One that cannot be renewed gets the renewal's code instead. REJECT_CA_EXPIRED reaches a client unsigned
// (no CP leaf outlives the CA), so in practice its class is RejectUnknown and only its text counts.
var rejectInfo = map[pbca.HandshakeRejectCode]struct {
	class RejectClass
	text  string
}{
	pbca.HandshakeRejectCode_REJECT_ON_MIGRATION:        {RejectTemporary, "the CA storage is being migrated"},
	pbca.HandshakeRejectCode_REJECT_INTERNAL:            {RejectTemporary, "the control plane could not process the request (see its log)"},
	pbca.HandshakeRejectCode_REJECT_BAD_REQUEST:         {RejectConfig, "the request is malformed or its signature does not verify"},
	pbca.HandshakeRejectCode_REJECT_TOKEN_INVALID:       {RejectCredential, "the bootstrap token is unknown, already used, revoked, or expired; a new token is needed"},
	pbca.HandshakeRejectCode_REJECT_NAME_NOT_ALLOWED:    {RejectConfig, "the common name is not allowed for this bootstrap token or by the CA"},
	pbca.HandshakeRejectCode_REJECT_NAME_IN_USE:         {RejectConfig, "the common name already holds an unexpired certificate; revoke it to enroll the name again"},
	pbca.HandshakeRejectCode_REJECT_USAGE_MISMATCH:      {RejectConfig, "the bootstrap token or certificate was issued for another app"},
	pbca.HandshakeRejectCode_REJECT_CERT_UNTRUSTED:      {RejectCredential, "the certificate was not issued by the control plane's CA; set the cached certificate aside (it is used before any token) and enroll again with a new bootstrap token"},
	pbca.HandshakeRejectCode_REJECT_CERT_NOT_CURRENT:    {RejectCredential, "the certificate was revoked or replaced; set the cached certificate aside (it is used before any token) and enroll again with a new bootstrap token"},
	pbca.HandshakeRejectCode_REJECT_CERT_EXPIRED:        {RejectTemporary, "the certificate has expired but can still be renewed"},
	pbca.HandshakeRejectCode_REJECT_RENEW_WINDOW_PASSED: {RejectCredential, "the certificate has been expired for longer than the control plane renews; set the cached certificate aside (it is used before any token) and enroll again with a new bootstrap token"},
	pbca.HandshakeRejectCode_REJECT_CA_EXPIRED:          {RejectConfig, "the root CA certificate has expired"},
	pbca.HandshakeRejectCode_REJECT_RENEWAL_NOT_ALLOWED: {RejectConfig, "a certificate of this kind does not renew itself; the control plane replaces it where it was delivered"},
}

// HandshakeRejectedError is a refusal the control plane sent.
type HandshakeRejectedError struct {
	Code pbca.HandshakeRejectCode
	// Unverified is why the refusal could not be shown to come from the control plane; nil
	// when it was. Code is then only a hint for a person to read.
	Unverified error
}

// Class is what can be done about the refusal; RejectUnknown for an unverified one.
func (e *HandshakeRejectedError) Class() RejectClass {
	if e.Unverified != nil {
		return RejectUnknown
	}
	return rejectInfo[e.Code].class
}

func (e *HandshakeRejectedError) Error() string {
	text := rejectInfo[e.Code].text
	if text == "" {
		text = "no known reason"
	}
	if e.Unverified != nil {
		return fmt.Sprintf("refused by a peer not verified as the control plane (%v); it claims: %s (code %d)", e.Unverified, text, e.Code)
	}
	return fmt.Sprintf("the control plane refused: %s (code %d)", text, e.Code)
}

func (e *HandshakeRejectedError) Unwrap() error { return e.Unverified }

// RejectClassOf is the class of the refusal in err's chain, RejectUnknown when there is none.
func RejectClassOf(err error) RejectClass {
	var r *HandshakeRejectedError
	if errors.As(err, &r) {
		return r.Class()
	}
	return RejectUnknown
}

// refusal marks an error of the CA's side of a handshake with the code the client is told.
type refusal struct {
	code pbca.HandshakeRejectCode
	err  error
}

func (r *refusal) Error() string { return r.err.Error() }
func (r *refusal) Unwrap() error { return r.err }

func refuse(code pbca.HandshakeRejectCode, err error) error { return &refusal{code: code, err: err} }

// rejectCodeOf is the code for err: the outermost refusal's, or one that follows from a known
// error. Anything else (a storage or signing failure) says nothing about the client's
// request, so it is REJECT_INTERNAL, which is temporary.
func rejectCodeOf(err error) pbca.HandshakeRejectCode {
	var r *refusal
	switch {
	case errors.As(err, &r):
		return r.code
	case errors.Is(err, ErrOnMigration):
		return pbca.HandshakeRejectCode_REJECT_ON_MIGRATION
	case errors.Is(err, ErrCAExpired):
		return pbca.HandshakeRejectCode_REJECT_CA_EXPIRED
	default:
		return pbca.HandshakeRejectCode_REJECT_INTERNAL
	}
}

// chainRefusal marks err, x509's refusal of cert at now.
func (ca *CA) chainRefusal(cert *x509.Certificate, now time.Time, err error) error {
	switch {
	case now.After(ca.caCert.NotAfter):
		return refuse(pbca.HandshakeRejectCode_REJECT_CA_EXPIRED, err)
	case now.After(cert.NotAfter):
		return refuse(pbca.HandshakeRejectCode_REJECT_CERT_EXPIRED, err)
	case now.Before(cert.NotBefore) && cert.CheckSignatureFrom(ca.caCert) == nil:
		return err // this host's clock is behind: not the client's doing
	default:
		return refuse(pbca.HandshakeRejectCode_REJECT_CERT_UNTRUSTED, err)
	}
}

// newReject builds the refusal for err on the connection with transcript. withCA adds the CA
// certificate. Without a CP leaf to sign with the refusal is unsigned.
func (ca *CA) newReject(logger *slog.Logger, transcript []byte, withCA bool, err error) *pbca.HandshakeReject {
	sum := sha256.Sum256(transcript)
	rej := &pbca.HandshakeReject{Body: mustEncodeProto(&pbca.HandshakeRejectBody{Code: rejectCodeOf(err), TranscriptSha256: sum[:]})}
	id, idErr := ca.refusalIdentity(logger)
	if idErr != nil {
		logger.Error("no control plane certificate to sign the refusal with; sending it unsigned", "error", idErr)
		return rej
	}
	sig, sigErr := id.key.Sign(nil, rej.Body, &ed25519.Options{Context: rejectSigContext})
	if sigErr != nil {
		logger.Error("failed to sign the refusal; sending it unsigned", "error", sigErr)
		return rej
	}
	rej.Sig = sig
	rej.X509 = id.cert.Raw
	if withCA {
		rej.CaX509 = ca.CACertificate()
	}
	return rej
}

// rejectedError turns a received refusal into a *HandshakeRejectedError. roots are the
// client's trust anchors.
func rejectedError(rej *pbca.HandshakeReject, transcript []byte, roots *x509.CertPool) error {
	var body pbca.HandshakeRejectBody
	if err := body.Decode(rej.Body); err != nil {
		return &HandshakeRejectedError{Unverified: fmt.Errorf("decode refusal: %w", err)}
	}
	return &HandshakeRejectedError{Code: body.Code, Unverified: verifyReject(rej, &body, transcript, roots)}
}

// bootstrapRejectedError is rejectedError for a client that is enrolling: its trust anchor is
// the CA certificate the refusal carries, if pin accepts it.
func bootstrapRejectedError(rej *pbca.HandshakeReject, transcript []byte, pin CAPinPolicy) error {
	roots := x509.NewCertPool()
	// Without a CA certificate roots stays empty and the refusal is unverified.
	if len(rej.CaX509) != 0 {
		caCert, err := x509.ParseCertificate(rej.CaX509)
		if err == nil {
			err = pin.check(caCert)
		}
		if errors.Is(err, ErrCAPinMismatch) {
			// The same finding as in a successful bootstrap, and the more useful one: this
			// is not the control plane the pin names.
			return err
		}
		if err == nil {
			roots.AddCert(caCert)
		}
	}
	return rejectedError(rej, transcript, roots)
}

func verifyReject(rej *pbca.HandshakeReject, body *pbca.HandshakeRejectBody, transcript []byte, roots *x509.CertPool) error {
	if len(rej.Sig) == 0 || len(rej.X509) == 0 {
		return errors.New("the refusal is not signed")
	}
	leaf, err := x509.ParseCertificate(rej.X509)
	if err != nil {
		return fmt.Errorf("parse the refusal's certificate: %w", err)
	}
	pub, err := verifyControlPlaneLeaf(leaf, roots, time.Time{})
	if err != nil {
		return err
	}
	if err := ed25519.VerifyWithOptions(pub, rej.Body, rej.Sig, &ed25519.Options{Context: rejectSigContext}); err != nil {
		return fmt.Errorf("the refusal's signature: %w", err)
	}
	if sum := sha256.Sum256(transcript); !bytes.Equal(body.TranscriptSha256, sum[:]) {
		return errors.New("the refusal is for another connection")
	}
	return nil
}

// sendReject tells the client why it is refused. Best effort: the connection is closed next
// either way.
func (ca *CA) sendReject(logger *slog.Logger, conn objproto.Connection, wrap func(*pbca.HandshakeReject) []byte, withCA bool, err error) {
	rej := ca.newReject(logger, conn.GetTranscript(), withCA, err)
	if _, _, sendErr := conn.SendMessage(wrap(rej)); sendErr != nil {
		logger.Warn("failed to send the refusal", "error", sendErr)
	}
}

func rejectInResponse(rej *pbca.HandshakeReject) []byte {
	return mustEncodeProto(&pbca.HandshakeResponse{Reject: rej})
}

func rejectInCertificate(rej *pbca.HandshakeReject) []byte {
	return mustEncodeProto(&pbca.Certificate{Reject: rej})
}
