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

// A control plane from before NoSelfRenewal must not renew such a certificate after a
// rollback. It refuses every certificate that does not have exactly one organizational unit.
func TestNoSelfRenewalIsRefusedByAnOlderControlPlane(t *testing.T) {
	e := newGraceEnv(t)
	const cn = "c.grace.test"
	e.ca.NoSelfRenewal = func(_, name string) bool { return name == cn }
	held := e.replace(t, cn, nil)
	if ou := parse(t, held.SelfCert).Subject.OrganizationalUnit; len(ou) == 1 {
		t.Fatalf("organizational units %q: an older control plane accepts them", ou)
	}
	if ou := parse(t, e.enroll(t, "d.grace.test", time.Hour).SelfCert).Subject.OrganizationalUnit; len(ou) != 1 {
		t.Fatalf("another name's certificate has the organizational units %q", ou)
	}
	// The mark counts by itself, whatever the control plane's rule says now.
	e.ca.NoSelfRenewal = nil
	if err := e.handshake(held); err != nil {
		t.Fatal(err)
	}
	var r *HandshakeRejectedError
	if _, err := e.renew(cn, held); !errors.As(err, &r) || r.Code != pbca.HandshakeRejectCode_REJECT_RENEWAL_NOT_ALLOWED {
		t.Fatalf("renewal of itself: %v", err)
	}
}

// A certificate that renewed itself under an older control plane has no mark. Back under
// this one it is refused at once, not only when its replacement is presented.
func TestNoSelfRenewalRefusesAnUnmarkedCertificate(t *testing.T) {
	e := newGraceEnv(t)
	const cn = "c.grace.test"
	stolen := e.replace(t, cn, nil) // as an older control plane issues it
	stolen, err := e.renew(cn, stolen)
	if err != nil {
		t.Fatal(err)
	}
	e.ca.NoSelfRenewal = func(_, name string) bool { return name == cn }
	var r *HandshakeRejectedError
	if err := e.handshake(stolen); !errors.As(err, &r) || r.Code != pbca.HandshakeRejectCode_REJECT_CERT_NOT_CURRENT {
		t.Fatalf("connect: %v", err)
	}
	if _, err := e.renew(cn, stolen); err == nil {
		t.Fatal("renewed")
	}
	if err := e.handshake(e.replace(t, cn, nil)); err != nil {
		t.Fatalf("its replacement: %v", err)
	}
}
