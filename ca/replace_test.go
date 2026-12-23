package ca

import (
	"crypto/ed25519"
	"errors"
	"testing"
	"time"

	pbca "github.com/on-keyday/kscale/protobuf/proto/ca"
)

func (e *graceEnv) replace(t *testing.T, cn string, keep *BootstrapInfo) *BootstrapInfo {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	var der []byte
	if keep != nil {
		der = keep.SelfCert
	}
	cert, err := e.ca.ReplaceCertificate(cn, pub, "app", time.Hour, der)
	if err != nil {
		t.Fatalf("ReplaceCertificate: %v", err)
	}
	return &BootstrapInfo{CACert: e.ca.CACertificate(), PeerCert: e.ca.CACertificate(), SelfCert: cert, PrivateKey: priv}
}

// The certificate the holder has stays good through replacements that never reach it, and
// is refused once a later one is presented.
func TestReplaceCertificateKeepsTheDeliveredOne(t *testing.T) {
	e := newGraceEnv(t)
	const cn = "c.grace.test"
	held := e.replace(t, cn, nil)
	if err := e.handshake(held); err != nil {
		t.Fatalf("first: %v", err)
	}
	e.replace(t, cn, held) // lost
	e.replace(t, cn, held) // lost
	if err := e.handshake(held); err != nil {
		t.Fatalf("the delivered certificate after two lost ones: %v", err)
	}
	next := e.replace(t, cn, held)
	if err := e.handshake(next); err != nil {
		t.Fatalf("the new one: %v", err)
	}
	if err := e.handshake(held); err == nil {
		t.Fatal("the replaced certificate is accepted after the new one was presented")
	}
	if err := e.ca.RevokeCertificate(cn); err != nil {
		t.Fatal(err)
	}
	if err := e.handshake(next); err == nil {
		t.Fatal("accepted after the revocation")
	}
	if err := e.handshake(e.replace(t, cn, next)); err != nil {
		t.Fatalf("issued again after the revocation: %v", err)
	}
	if err := e.handshake(next); err == nil {
		t.Fatal("a revoked certificate came back as the one to keep")
	}
}

func TestReplaceCertificateAfterExpiry(t *testing.T) {
	e := newGraceEnvWithRetention(t, 24*time.Hour)
	const cn = "c.grace.test"
	e.skew.Store(int64(-3 * time.Hour))
	old := e.replace(t, cn, nil)
	e.skew.Store(0)
	if err := e.handshake(e.replace(t, cn, old)); err != nil {
		t.Fatal(err)
	}
}

func TestNoSelfRenewal(t *testing.T) {
	e := newGraceEnv(t)
	const cn = "c.grace.test"
	e.ca.NoSelfRenewal = func(_, name string) bool { return name == cn }
	held := e.replace(t, cn, nil)
	_, err := e.renew(cn, held)
	var r *HandshakeRejectedError
	if !errors.As(err, &r) || r.Code != pbca.HandshakeRejectCode_REJECT_RENEWAL_NOT_ALLOWED || r.Class() != RejectConfig {
		t.Fatalf("renewal of itself: %v", err)
	}
	if err := e.handshake(held); err != nil {
		t.Fatalf("a refused renewal spent the certificate: %v", err)
	}
	other := e.enroll(t, "d.grace.test", time.Hour)
	if _, err := e.renew("d.grace.test", other); err != nil {
		t.Fatalf("another name's renewal: %v", err)
	}
}
