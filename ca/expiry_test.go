package ca

import (
	"crypto/ed25519"
	"crypto/x509"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/on-keyday/kscale/ca/storage"
)

func newTestCA(t *testing.T, cn string, validity time.Duration) *CA {
	t.Helper()
	dir := t.TempDir()
	secret := make([]byte, 32)
	for i := range secret {
		secret[i] = byte(i + 1)
	}
	if err := os.MkdirAll(filepath.Join(dir, "storage"), 0o700); err != nil {
		t.Fatal(err)
	}
	st, err := storage.NewDirStorage(filepath.Join(dir, "storage"), time.Now, secret)
	if err != nil {
		t.Fatalf("storage: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewSelfSignedCAWithValidity(priv, cn, st, filepath.Join(dir, "ca_state.dat"), secret, validity)
	if err != nil {
		t.Fatalf("new CA: %v", err)
	}
	return c
}

func mustParse(t *testing.T, der []byte) *x509.Certificate {
	t.Helper()
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestNewSelfSignedCA_DefaultValidity(t *testing.T) {
	c := newTestCA(t, "Test CA", DefaultCAValidity)
	// NotBefore is backdated by certBackdate, so take it out of the span.
	got := c.CAInfo().NotAfter.Sub(c.CAInfo().NotBefore) - certBackdate
	// x509 stores whole seconds, so allow the truncation.
	if d := got - DefaultCAValidity; d < -2*time.Second || d > 2*time.Second {
		t.Fatalf("CA validity = %v, want %v", got, DefaultCAValidity)
	}
}

// A leaf asked to outlive the CA gets the CA's NotAfter; a shorter one keeps its own.
func TestIssueAndUpdate_ClampLeafToCANotAfter(t *testing.T) {
	c := newTestCA(t, "Short CA", time.Hour)
	caNotAfter := c.CAInfo().NotAfter

	pub, _, _ := ed25519.GenerateKey(nil)
	der, err := c.IssueCertificate("node-a", pub, "app", 24*time.Hour)
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	if na := mustParse(t, der).NotAfter; !na.Equal(caNotAfter) {
		t.Fatalf("issued NotAfter = %v, want clamped to CA NotAfter %v", na, caNotAfter)
	}

	pub2, _, _ := ed25519.GenerateKey(nil)
	der, _, err = c.UpdateCertificate("node-a", pub2, "app", 24*time.Hour)
	if err != nil {
		t.Fatalf("update: %v", err)
	}
	if na := mustParse(t, der).NotAfter; na.After(caNotAfter) {
		t.Fatalf("updated NotAfter = %v exceeds CA NotAfter %v", na, caNotAfter)
	}
	// Stored validity must match the certificate, or GC would keep it past its end.
	found := false
	for _, ci := range c.ListCertificates() {
		if ci.CommonName == "node-a" {
			found = true
			if ci.ExpiresAt.After(caNotAfter) {
				t.Fatalf("stored ExpiresAt %v exceeds CA NotAfter %v", ci.ExpiresAt, caNotAfter)
			}
		}
	}
	if !found {
		t.Fatal("node-a not in the CA's certificate list")
	}

	pub3, _, _ := ed25519.GenerateKey(nil)
	der, err = c.IssueCertificate("node-b", pub3, "app", 10*time.Minute)
	if err != nil {
		t.Fatalf("issue short: %v", err)
	}
	leaf := mustParse(t, der)
	if got := leaf.NotAfter.Sub(leaf.NotBefore) - certBackdate; got < 9*time.Minute || got > 11*time.Minute {
		t.Fatalf("short leaf validity = %v, want ~10m (must not be clamped)", got)
	}
}

func TestClampNotAfter_RefusesAfterCAExpiry(t *testing.T) {
	c := newTestCA(t, "Short CA", time.Hour)
	caNotAfter := c.CAInfo().NotAfter
	_, err := c.clampNotAfter(caNotAfter, caNotAfter.Add(time.Hour))
	if !errors.Is(err, ErrCAExpired) {
		t.Fatalf("clamp at CA NotAfter: err = %v, want ErrCAExpired", err)
	}
}

// The CA key pair lives in the same storage with the CA's validity; pruning after the
// CA expired would delete it. The prune must refuse and leave the key pair loadable.
func TestDeleteExpiredCertificates_KeepsExpiredCAKeyPair(t *testing.T) {
	c := newTestCA(t, "Short CA", time.Hour)
	info := c.CAInfo()

	if err := c.deleteExpiredCertificatesAt(slog.Default(), time.Now()); err != nil {
		t.Fatalf("prune before expiry: %v", err)
	}
	err := c.deleteExpiredCertificatesAt(slog.Default(), info.NotAfter.Add(time.Hour))
	if !errors.Is(err, ErrCAExpired) {
		t.Fatalf("prune after expiry: err = %v, want ErrCAExpired", err)
	}
	if _, _, err := c.storage.LoadKeyPair(c.mgrID, info.CommonName); err != nil {
		t.Fatalf("CA key pair gone after refused prune: %v", err)
	}
}

func TestCAInfo_MatchesCertificate(t *testing.T) {
	c := newTestCA(t, "Info CA", 48*time.Hour)
	cert := mustParse(t, c.CACertificate())
	info := c.CAInfo()
	if !info.NotAfter.Equal(cert.NotAfter) || !info.NotBefore.Equal(cert.NotBefore) {
		t.Fatalf("CAInfo validity %v..%v != certificate %v..%v", info.NotBefore, info.NotAfter, cert.NotBefore, cert.NotAfter)
	}
	if info.CommonName != "Info CA" || info.SerialNumber != cert.SerialNumber.String() {
		t.Fatalf("CAInfo = %+v", info)
	}
}

// Loading the state of an expired CA fails with ErrCAExpired instead of a bare
// "key pair index" error.
func TestNewFromCAState_ExpiredCA(t *testing.T) {
	c := newTestCA(t, "Short CA", time.Hour)
	state, err := c.DumpCAState()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := newFromCAStateAt(state, c.storage, c.caStatePath, c.caStateSecret, time.Now()); err != nil {
		t.Fatalf("load before expiry: %v", err)
	}
	_, err = newFromCAStateAt(state, c.storage, c.caStatePath, c.caStateSecret, c.CAInfo().NotAfter.Add(time.Second))
	if !errors.Is(err, ErrCAExpired) {
		t.Fatalf("load after expiry: err = %v, want ErrCAExpired", err)
	}
}
