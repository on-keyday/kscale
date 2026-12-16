package client

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/on-keyday/kscale/ca"
	"github.com/on-keyday/objtrsf/objproto"
)

func selfSignedCA(t *testing.T, cn string) []byte {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(nil)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageCertSign, IsCA: true, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(nil, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// A cert cached with more than one CA (saved during a CA rollover) is reloaded by
// Enroll with every CA, so the next handshake trusts the same set.
func TestEnroll_ReloadsSavedCABundle(t *testing.T) {
	caA, caB := selfSignedCA(t, "CA A"), selfSignedCA(t, "CA B")
	_, priv, _ := ed25519.GenerateKey(nil)
	info := &ca.BootstrapInfo{
		CACert: caA, PeerCert: caA, SelfCert: selfSignedCA(t, "self"), PrivateKey: priv,
		ExtraCACerts: [][]byte{caB},
	}
	dumped, err := info.DumpResult()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "client.test.boot")
	if err := os.WriteFile(path, dumped, 0o600); err != nil {
		t.Fatal(err)
	}
	// No endpoint and no token: Enroll must be served from the saved file.
	got, err := Enroll(context.Background(), nil, objproto.ConnectionID{}, "cn", nil, "app", path, ca.CAPinPolicy{})
	if err != nil {
		t.Fatalf("Enroll from saved bundle: %v", err)
	}
	if !bytes.Equal(got.CACert, caA) || len(got.ExtraCACerts) != 1 || !bytes.Equal(got.ExtraCACerts[0], caB) {
		t.Fatalf("reloaded trust anchors differ: extras=%d", len(got.ExtraCACerts))
	}
	if _, err := got.TrustAnchors(); err != nil {
		t.Fatalf("TrustAnchors: %v", err)
	}
}
