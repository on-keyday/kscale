package ca

import (
	"crypto/ed25519"
	"log/slog"
	"testing"
	"time"
)

func TestPresentedCertificate(t *testing.T) {
	e := newGraceEnv(t)
	const cn = "node1.grace.test"
	seen := func() PresentedCertificate {
		t.Helper()
		p, ok := e.ca.PresentedCertificate(cn)
		if !ok {
			t.Fatal("nothing recorded")
		}
		return p
	}
	boot := e.enroll(t, cn, time.Hour)
	if p, ok := e.ca.PresentedCertificate(cn); ok {
		t.Fatalf("recorded before any was presented: %+v", p)
	}
	held := parse(t, boot.SelfCert)

	// The renewal itself presents the held certificate, while it is the current one.
	e.renewAndDiscard(t, cn, boot)
	if p := seen(); p.SerialNumber != held.SerialNumber.String() || !p.NotAfter.Equal(held.NotAfter) || p.Unadopted != 0 || p.NotAdopted() != "" {
		t.Fatalf("first renewal: %+v", p)
	}
	// Each lost certificate counts once, however often the held one is presented.
	for range 2 {
		if err := e.handshake(boot); err != nil {
			t.Fatal(err)
		}
	}
	first := seen()
	if first.Unadopted != 1 || first.UnadoptedSince.IsZero() || first.NotAdopted() == "" {
		t.Fatalf("one lost: %+v", first)
	}
	e.renewAndDiscard(t, cn, boot)
	e.renewAndDiscard(t, cn, boot)
	if p := seen(); p.Unadopted != 2 || !p.UnadoptedSince.Equal(first.UnadoptedSince) || !p.NotAfter.Equal(held.NotAfter) {
		t.Fatalf("two lost: %+v, first noticed %v", p, first.UnadoptedSince)
	}
	renewed, err := e.renew(cn, boot)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.handshake(renewed); err != nil {
		t.Fatal(err)
	}
	if p := seen(); p.Unadopted != 0 || p.SerialNumber != parse(t, renewed.SelfCert).SerialNumber.String() {
		t.Fatalf("new certificate presented: %+v", p)
	}
	// A refused certificate is not recorded.
	if err := e.handshake(boot); err == nil {
		t.Fatal("retired certificate accepted")
	}
	if p := seen(); p.Unadopted != 0 {
		t.Fatalf("after a refused handshake: %+v", p)
	}
	// Nor is one whose name was enrolled again after the handshake had checked it.
	if err := e.ca.RevokeCertificate(cn); err != nil {
		t.Fatal(err)
	}
	if p, ok := e.ca.PresentedCertificate(cn); ok {
		t.Fatalf("after revoke: %+v", p)
	}
	e.enroll(t, cn, time.Hour)
	if err := e.ca.certPresented(parse(t, renewed.SelfCert)); err != nil {
		t.Fatal(err)
	}
	if p, ok := e.ca.PresentedCertificate(cn); ok {
		t.Fatalf("the earlier holder's certificate was recorded: %+v", p)
	}
}

// A connection that presents a valid certificate under a signature it could not have made is
// refused, and it records nothing: what the CA remembers is what a holder of the private key
// presented, so the refused connection must leave the record — and the grace of the held
// certificate — exactly as they were.
func TestPresentedNotRecordedOnBadSignature(t *testing.T) {
	e := newGraceEnv(t)
	const cn = "node1.grace.test"
	boot := e.enroll(t, cn, time.Hour)
	if err := e.handshake(boot); err != nil {
		t.Fatal(err)
	}
	held := parse(t, boot.SelfCert)
	lost := e.renewAndDiscard(t, cn, boot)

	// The lost certificate is the current one, but the connection signs with a key picked
	// now: it shows nothing about who holds the certificate's key.
	forged := *boot
	forged.SelfCert = lost
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	forged.PrivateKey = priv
	if err := e.handshake(&forged); err == nil {
		t.Fatal("connection signing the presented certificate with another key accepted")
	}
	p, ok := e.ca.PresentedCertificate(cn)
	if !ok || p.SerialNumber != held.SerialNumber.String() {
		t.Fatalf("the refused connection recorded its certificate: %+v", p)
	}
	// The held certificate still presents: the refused connection did not retire it.
	if err := e.handshake(boot); err != nil {
		t.Fatalf("held certificate after the refused connection: %v", err)
	}
}

// A prune that removes a name's certificate also forgets what the name presented.
func TestPrunePresented(t *testing.T) {
	e := newGraceEnv(t)
	const cn = "node1.grace.test"
	boot := e.enroll(t, cn, time.Hour)
	if err := e.handshake(boot); err != nil {
		t.Fatal(err)
	}
	if err := e.ca.deleteExpiredCertificatesAt(slog.Default(), time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.ca.PresentedCertificate(cn); !ok {
		t.Fatal("forgotten while the certificate is valid")
	}
	if err := e.ca.deleteExpiredCertificatesAt(slog.Default(), time.Now().Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if p, ok := e.ca.PresentedCertificate(cn); ok {
		t.Fatalf("kept after the certificate was pruned: %+v", p)
	}
}
