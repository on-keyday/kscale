package ca

import (
	"crypto/ed25519"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/on-keyday/kscale/ca/storage"
)

// Re-enrolling a name whose certificate has expired, with the storage and CA as the control
// plane runs them by default: no expired-certificate retention and no expired-renewal window.
// The expired record is still in the index until the next prune; enrolling the name with a
// bootstrap token must not be refused as "already exists" in the meantime, and the earlier
// certificate must not be accepted next to the new one.
func TestReenrollExpiredNameDefaultStorage(t *testing.T) {
	e := newGraceEnv(t)
	const cn = "reenroll1.grace.test"
	old := e.enrollExpired(t, cn, time.Minute)
	oldCert := parse(t, old.SelfCert)
	if _, err := e.ca.storage.GetCertificateRawIndex(e.ca.mgrID, cn); err != nil {
		t.Fatalf("expired record already gone before the re-enrollment (the test needs it in the index): %v", err)
	}

	fresh := e.enroll(t, cn, time.Hour)
	if err := e.handshake(fresh); err != nil {
		t.Fatalf("handshake with the re-enrolled certificate: %v", err)
	}
	if _, err := e.ca.VerifyCertificate(old.SelfCert, "app", EqualAppName); err == nil {
		t.Fatal("expired certificate accepted after its name was enrolled again")
	}
	// Not only because it has expired: with the CA's clock inside its validity, the serial
	// check still refuses it.
	e.skew.Store(int64(time.Until(oldCert.NotAfter.Add(-10 * time.Minute))))
	if _, err := e.ca.VerifyCertificate(old.SelfCert, "app", EqualAppName); err == nil || !strings.Contains(err.Error(), "serial number mismatch") {
		t.Fatalf("earlier serial after its name was enrolled again: got %v, want a serial mismatch", err)
	}
	e.skew.Store(0)

	// The re-enrollment rewrote the record in place; it loads as the new certificate.
	c := e.restart(t)
	c.now = func() time.Time { return time.Now().Add(time.Duration(e.skew.Load())) }
	e.serve(c)
	if err := e.handshake(fresh); err != nil {
		t.Fatalf("handshake with the re-enrolled certificate after a restart: %v", err)
	}
	e.skew.Store(int64(time.Until(oldCert.NotAfter.Add(-10 * time.Minute))))
	if _, err := e.ca.VerifyCertificate(old.SelfCert, "app", EqualAppName); err == nil || !strings.Contains(err.Error(), "serial number mismatch") {
		t.Fatalf("earlier serial after a restart: got %v, want a serial mismatch", err)
	}
}

// A renewal records the serial it replaced (renew_grace.go). When the renewed certificate
// expires before the one it replaced (a renewal policy that shortened the period), the
// name's record has expired while its previous serial is still within its validity.
// Re-enrolling the name must drop that serial too.
func TestReenrollExpiredNameDropsPreviousSerial(t *testing.T) {
	e := newGraceEnv(t)
	const cn = "reenroll2.grace.test"
	e.ca.RenewCertExp = func(string, string) time.Duration { return time.Hour }

	// A is valid until now+1h; its renewal B, issued 2h back for 1h, expired 1h ago.
	e.skew.Store(int64(-2 * time.Hour))
	a := e.enroll(t, cn, 3*time.Hour)
	bDER := e.renewAndDiscard(t, cn, a)
	e.skew.Store(0)
	if b := parse(t, bDER); !time.Now().After(b.NotAfter) {
		t.Fatalf("renewed certificate not expired: NotAfter %v", b.NotAfter)
	}
	if _, err := e.ca.VerifyCertificate(a.SelfCert, "app", EqualAppName); err != nil {
		t.Fatalf("setup: the previous certificate should still be accepted before the re-enrollment: %v", err)
	}

	fresh := e.enroll(t, cn, time.Hour)
	// Checked before the fresh certificate is presented: presenting it would retire the
	// record by itself.
	if _, err := e.ca.VerifyCertificate(a.SelfCert, "app", EqualAppName); err == nil || !strings.Contains(err.Error(), "serial number mismatch") {
		t.Fatalf("previous serial next to the re-enrolled certificate: got %v, want a serial mismatch", err)
	}
	if _, err := e.ca.storage.GetBlobRawIndex(e.ca.prevSerialManagerID(), cn); err == nil {
		t.Fatal("previous-serial record left after the re-enrollment")
	}
	if _, err := e.renew(cn, a); err == nil {
		t.Fatal("previous certificate renewed after the name was enrolled again")
	}
	if err := e.handshake(fresh); err != nil {
		t.Fatalf("handshake with the re-enrolled certificate: %v", err)
	}
}

// The first admin's path, at the CA's API: the root-issuer (cmd/controlplane) counts admins
// with GetSuffixCommonNames, which leaves out an expired admin so a first-admin token is
// minted again. Issuing for the same CN, as the enrollment with that token does, must then
// succeed, and GetSuffixCommonNames must count the admin again. An admin with an unexpired
// certificate is still not replaced. IssueCertificate is called directly: with the CA's
// clock ahead of the client's, the bootstrap client would reject the certificate's
// NotBefore.
func TestReenrollExpiredAdminCN(t *testing.T) {
	e := newGraceEnv(t)
	const cn = "admin.mgmt.grace.test"
	const suffix = "mgmt.grace.test"
	old := e.enroll(t, cn, time.Hour)
	names, err := e.ca.GetSuffixCommonNames(suffix)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(names, cn) {
		t.Fatalf("admin with a valid certificate not counted: %v", names)
	}

	e.skew.Store(int64(2 * time.Hour)) // the admin's certificate has expired on the CA's clock
	names, err = e.ca.GetSuffixCommonNames(suffix)
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(names, cn) {
		t.Fatalf("admin whose certificate expired on the CA's clock still counted: %v", names)
	}

	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	der, err := e.ca.IssueCertificate(cn, pub, "app", time.Hour)
	if err != nil {
		t.Fatalf("enrolling the expired admin's CN again: %v", err)
	}
	if _, err := e.ca.VerifyCertificate(der, "app", EqualAppName); err != nil {
		t.Fatalf("re-enrolled admin certificate rejected: %v", err)
	}
	if _, err := e.ca.VerifyCertificate(old.SelfCert, "app", EqualAppName); err == nil {
		t.Fatal("expired admin certificate accepted")
	}
	names, err = e.ca.GetSuffixCommonNames(suffix)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(names, cn) {
		t.Fatalf("re-enrolled admin not counted: %v", names)
	}

	pub2, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.ca.IssueCertificate(cn, pub2, "app", time.Hour); !errors.Is(err, storage.ErrExist) {
		t.Fatalf("enrolling a CN that holds an unexpired certificate: got %v, want ErrExist", err)
	}
	if _, err := e.ca.VerifyCertificate(der, "app", EqualAppName); err != nil {
		t.Fatalf("refused enrollment disturbed the current certificate: %v", err)
	}
}
