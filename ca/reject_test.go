package ca

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"log/slog"
	"math/big"
	"testing"
	"time"

	pbca "github.com/on-keyday/kscale/protobuf/proto/ca"
	"github.com/on-keyday/objtrsf/objproto"
)

// wantReject checks that err is a verified refusal with code and class.
func wantReject(t *testing.T, err error, code pbca.HandshakeRejectCode, class RejectClass) {
	t.Helper()
	var r *HandshakeRejectedError
	if !errors.As(err, &r) {
		t.Fatalf("err = %v, want a refusal", err)
	}
	if r.Unverified != nil || r.Code != code || r.Class() != class || RejectClassOf(err) != class {
		t.Fatalf("refusal = %v (code %v, class %v), want code %v, class %v, verified", r, r.Code, r.Class(), code, class)
	}
}

// wantUnverified checks that err is a refusal that decides nothing.
func wantUnverified(t *testing.T, err error) {
	t.Helper()
	var r *HandshakeRejectedError
	if !errors.As(err, &r) {
		t.Fatalf("err = %v, want a refusal", err)
	}
	if r.Unverified == nil || RejectClassOf(err) != RejectUnknown {
		t.Fatalf("refusal = %v (class %v), want an unverified one of unknown class", r, r.Class())
	}
}

// quick fails when what it times took as long as a client's timeout.
func quick(t *testing.T) func() {
	t.Helper()
	start := time.Now()
	return func() {
		t.Helper()
		if d := time.Since(start); d > 3*time.Second {
			t.Fatalf("the refusal took %v: the client timed out", d)
		}
	}
}

func (e *graceEnv) pin(t *testing.T) CAPinPolicy {
	t.Helper()
	p, err := ParseCAPinPolicy(must(CAPin(e.ca.CACertificate())), true)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func (e *graceEnv) bootstrap(t *testing.T, cn string, token []byte, app string, pin CAPinPolicy) error {
	t.Helper()
	_, err := BootstrapProtocol(context.Background(), e.cid(t), e.sess, "ed25519", cn, token, app, pin)
	return err
}

func (e *graceEnv) token(t *testing.T, ttl time.Duration) []byte {
	t.Helper()
	return must(e.ca.GenerateBootstrapToken(ttl, "app", ".grace.test", time.Hour))
}

func TestRejectRevoked(t *testing.T) {
	e := newGraceEnv(t)
	const cn = "rej1.grace.test"
	boot := e.enroll(t, cn, time.Hour)
	if err := e.ca.RevokeCertificate(cn); err != nil {
		t.Fatal(err)
	}
	done := quick(t)
	_, err := e.renew(cn, boot)
	wantReject(t, err, pbca.HandshakeRejectCode_REJECT_CERT_NOT_CURRENT, RejectCredential)
	wantReject(t, e.handshake(boot), pbca.HandshakeRejectCode_REJECT_CERT_NOT_CURRENT, RejectCredential)
	done()
}

// A certificate without its key learns nothing about the certificate's state.
func TestRejectRevokedOnlyToKeyHolder(t *testing.T) {
	e := newGraceEnv(t)
	const cn = "rej2.grace.test"
	boot := e.enroll(t, cn, time.Hour)
	if err := e.ca.RevokeCertificate(cn); err != nil {
		t.Fatal(err)
	}
	_, other, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	stolen := *boot
	stolen.PrivateKey = other
	wantReject(t, e.handshake(&stolen), pbca.HandshakeRejectCode_REJECT_BAD_REQUEST, RejectConfig)
}

func TestRejectExpired(t *testing.T) {
	e := newExpiredEnv(t, 24*time.Hour, 2*time.Hour)
	const cn = "rej3.grace.test"
	boot := e.enrollExpired(t, cn, 3*time.Hour)
	done := quick(t)
	_, err := e.renew(cn, boot)
	wantReject(t, err, pbca.HandshakeRejectCode_REJECT_RENEW_WINDOW_PASSED, RejectCredential)
	// A handshake is told the same: this certificate cannot come back by renewing it.
	wantReject(t, e.handshake(boot), pbca.HandshakeRejectCode_REJECT_RENEW_WINDOW_PASSED, RejectCredential)
	const cnRenewable = "rej3b.grace.test"
	renewable := e.enrollExpired(t, cnRenewable, time.Hour)
	wantReject(t, e.handshake(renewable), pbca.HandshakeRejectCode_REJECT_CERT_EXPIRED, RejectTemporary)
	if err := e.ca.RevokeCertificate(cnRenewable); err != nil {
		t.Fatal(err)
	}
	wantReject(t, e.handshake(renewable), pbca.HandshakeRejectCode_REJECT_CERT_NOT_CURRENT, RejectCredential)
	done()
}

func TestRejectUsageMismatch(t *testing.T) {
	e := newGraceEnv(t)
	boot := e.enroll(t, "rej4.grace.test", time.Hour)
	conn, err := HandshakeProtocol(context.Background(), e.sess, mustCID(), "client", "other", boot)
	if conn != nil {
		conn.Close()
	}
	wantReject(t, err, pbca.HandshakeRejectCode_REJECT_USAGE_MISMATCH, RejectConfig)
}

func TestRejectBootstrap(t *testing.T) {
	e := newGraceEnv(t)
	pin := e.pin(t)
	const cn = "rej5.grace.test"
	used := e.token(t, time.Minute)
	if err := e.bootstrap(t, cn, used, "app", pin); err != nil {
		t.Fatal(err)
	}
	expired := e.token(t, -time.Second)
	done := quick(t)
	for name, token := range map[string][]byte{"used": used, "expired": expired, "unknown": []byte("no such token")} {
		t.Run(name, func(t *testing.T) {
			wantReject(t, e.bootstrap(t, "rej6.grace.test", token, "app", pin), pbca.HandshakeRejectCode_REJECT_TOKEN_INVALID, RejectCredential)
		})
	}
	wantReject(t, e.bootstrap(t, "rej6.other.test", e.token(t, time.Minute), "app", pin), pbca.HandshakeRejectCode_REJECT_NAME_NOT_ALLOWED, RejectConfig)
	wantReject(t, e.bootstrap(t, "rej6.grace.test", e.token(t, time.Minute), "other", pin), pbca.HandshakeRejectCode_REJECT_USAGE_MISMATCH, RejectConfig)
	wantReject(t, e.bootstrap(t, cn, e.token(t, time.Minute), "app", pin), pbca.HandshakeRejectCode_REJECT_NAME_IN_USE, RejectConfig)
	// Without a pin the CA presented is trusted, as in a bootstrap that succeeds.
	wantReject(t, e.bootstrap(t, "rej6.grace.test", used, "app", CAPinPolicy{}), pbca.HandshakeRejectCode_REJECT_TOKEN_INVALID, RejectCredential)
	done()
	// A refusal by another CA than the pinned one is a pin mismatch, not a refusal.
	err := e.bootstrap(t, "rej6.grace.test", used, "app", newGraceEnv(t).pin(t))
	if !errors.Is(err, ErrCAPinMismatch) || RejectClassOf(err) != RejectUnknown {
		t.Fatalf("refusal by an unpinned CA: %v", err)
	}
}

func (e *graceEnv) migrate(t *testing.T) (end func()) {
	t.Helper()
	e.ca.caLock.Lock()
	st := e.ca.storage
	e.ca.storage = nil
	e.ca.caLock.Unlock()
	return func() {
		e.ca.caLock.Lock()
		e.ca.storage = st
		e.ca.caLock.Unlock()
	}
}

func TestRejectOnMigration(t *testing.T) {
	e := newExpiredEnv(t, 24*time.Hour, 24*time.Hour)
	const cn, cnExpired = "rej7.grace.test", "rej8.grace.test"
	expired := e.enrollExpired(t, cnExpired, time.Hour)
	boot := e.enroll(t, cn, time.Hour)
	if err := e.handshake(boot); err != nil { // the control plane holds its leaf from here on
		t.Fatal(err)
	}
	token := e.token(t, time.Minute)
	end := e.migrate(t)
	_, err := e.renew(cn, boot)
	wantReject(t, err, pbca.HandshakeRejectCode_REJECT_ON_MIGRATION, RejectTemporary)
	// An expired certificate within its window is not told that the window has passed.
	_, err = e.renew(cnExpired, expired)
	wantReject(t, err, pbca.HandshakeRejectCode_REJECT_ON_MIGRATION, RejectTemporary)
	wantReject(t, e.bootstrap(t, "rej9.grace.test", token, "app", e.pin(t)), pbca.HandshakeRejectCode_REJECT_ON_MIGRATION, RejectTemporary)
	end()
	if err := e.bootstrap(t, "rej9.grace.test", token, "app", e.pin(t)); err != nil {
		t.Fatalf("the migration spent the token: %v", err)
	}
	for name, b := range map[string]*BootstrapInfo{cn: boot, cnExpired: expired} {
		if _, err := e.renew(name, b); err != nil {
			t.Fatalf("renewal of %s after the migration: %v", name, err)
		}
	}
}

// With no leaf to sign with, the refusal is sent unsigned and decides nothing.
func TestRejectUnsigned(t *testing.T) {
	e := newGraceEnv(t)
	boot := e.enroll(t, "rej10.grace.test", time.Hour)
	defer e.migrate(t)()
	done := quick(t)
	wantUnverified(t, e.handshake(boot))
	done()
	// Issuing the leaf is not tried again for every refusal.
	if _, err := e.ca.refusalIdentity(slog.Default()); err == nil || errors.Is(err, ErrOnMigration) {
		t.Fatalf("a second refusal tried to issue a leaf: %v", err)
	}
}

// A refusal counts only when the control plane signed it for this connection.
func TestRejectForged(t *testing.T) {
	e := newGraceEnv(t)
	boot := e.enroll(t, "rej11.grace.test", time.Hour)
	other := newGraceEnv(t)
	roots := must(boot.TrustAnchors())
	revoked := refuse(pbca.HandshakeRejectCode_REJECT_CERT_NOT_CURRENT, errors.New("revoked"))
	transcript := []byte("this connection")
	good := func() *pbca.HandshakeReject { return e.ca.newReject(slog.Default(), transcript, true, revoked) }
	wantReject(t, rejectedError(good(), transcript, roots), pbca.HandshakeRejectCode_REJECT_CERT_NOT_CURRENT, RejectCredential)

	sum := sha256.Sum256(transcript)
	forgedBody := mustEncodeProto(&pbca.HandshakeRejectBody{Code: pbca.HandshakeRejectCode_REJECT_TOKEN_INVALID, TranscriptSha256: sum[:]})
	id := must(e.ca.controlPlaneIdentity(slog.Default()))
	for name, rej := range map[string]*pbca.HandshakeReject{
		"empty":              {},
		"garbage body":       {Body: []byte{0xff}},
		"no signature":       {Body: forgedBody},
		"another body":       {Body: forgedBody, Sig: good().Sig, X509: good().X509},
		"another connection": e.ca.newReject(slog.Default(), []byte("another"), false, revoked),
		"another CA":         other.ca.newReject(slog.Default(), transcript, true, revoked),
		"handshake signature": {Body: forgedBody, X509: id.cert.Raw,
			Sig: ed25519.Sign(id.key, forgedBody)}, // pure Ed25519, without the context
		"signed by a node": {Body: forgedBody, X509: boot.SelfCert,
			Sig: must(boot.PrivateKey.Sign(nil, forgedBody, &ed25519.Options{Context: rejectSigContext}))},
	} {
		t.Run(name, func(t *testing.T) { wantUnverified(t, rejectedError(rej, transcript, roots)) })
	}
	t.Run("bootstrap without a CA certificate", func(t *testing.T) {
		rej := good()
		rej.CaX509 = nil
		wantUnverified(t, bootstrapRejectedError(rej, transcript, CAPinPolicy{}))
	})

	// Over a connection: the client gets the error at once, and the class stays unknown.
	forge := func(conn objproto.Connection) {
		_, _ = conn.ReceiveMessageTimeout(context.Background(), 3*time.Second)
		_, _, _ = conn.SendMessage(rejectInResponse(&pbca.HandshakeReject{Body: forgedBody}))
		conn.Close()
	}
	e.server.Store(&forge)
	done := quick(t)
	wantUnverified(t, e.handshake(boot))
	wantUnverified(t, e.bootstrap(t, "rej12.grace.test", []byte("token"), "app", e.pin(t)))
	done()
}

// The refusal is one datagram, and the transport may not fragment it.
func TestRejectFitsDatagram(t *testing.T) {
	e := newGraceEnv(t)
	rej := e.ca.newReject(slog.Default(), []byte("t"), true, ErrOnMigration)
	if len(rej.Sig) == 0 || len(rej.X509) == 0 || len(rej.CaX509) == 0 {
		t.Fatal("the refusal lacks its signature or a certificate: not the largest one")
	}
	n := len(rejectInResponse(rej))
	t.Logf("%d bytes", n)
	if n > 1100 {
		t.Fatalf("a bootstrap refusal takes %d bytes", n)
	}
}

// A certificate that is not valid yet is this host's fault only if the CA issued it: anyone
// can make another one, and must not be able to have a fault counted (outcome.go).
func TestRejectNotYetValid(t *testing.T) {
	e := newExpiredEnv(t, 24*time.Hour, 0)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	own, err := e.ca.IssueCertificate("nyv1.grace.test", pub, "app", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	behind := time.Now().Add(-CertBackdate - time.Hour)
	e.ca.now = func() time.Time { return behind }
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	foreign, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		der  []byte
		want pbca.HandshakeRejectCode
	}{
		{"the CA's own", own, pbca.HandshakeRejectCode_REJECT_INTERNAL},
		{"another one", foreign, pbca.HandshakeRejectCode_REJECT_CERT_UNTRUSTED},
	} {
		if _, err := e.ca.VerifyCertificate(c.der, "app", EqualAppName); err == nil || rejectCodeOf(err) != c.want {
			t.Errorf("%s: %v (code %v), want %v", c.name, err, rejectCodeOf(err), c.want)
		}
	}
}

// Every code but the zero one has a class and a text.
func TestRejectCodesKnown(t *testing.T) {
	for c := pbca.HandshakeRejectCode_REJECT_ON_MIGRATION; c <= pbca.HandshakeRejectCode_REJECT_CA_EXPIRED; c++ {
		if i := rejectInfo[c]; i.class == RejectUnknown || i.text == "" {
			t.Errorf("code %d has no class or text", c)
		}
	}
	if got := (&HandshakeRejectedError{Code: 9999}).Class(); got != RejectUnknown {
		t.Errorf("a code from a newer control plane has class %v", got)
	}
}
