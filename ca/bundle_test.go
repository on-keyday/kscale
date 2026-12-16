package ca_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/on-keyday/kscale/ca"
	"github.com/on-keyday/kscale/ca/storage"
	"github.com/on-keyday/kscale/ca/storage/index"
	"github.com/on-keyday/objtrsf/objproto"
)

// standaloneCA is a CA with no server attached, for issuing certificates directly.
func standaloneCA(t *testing.T, cn string) *ca.CA {
	t.Helper()
	dir := t.TempDir()
	secret := bytes.Repeat([]byte{7}, 32)
	if err := os.MkdirAll(filepath.Join(dir, "storage"), 0o700); err != nil {
		t.Fatal(err)
	}
	st, err := storage.NewDirStorage(filepath.Join(dir, "storage"), time.Now, secret)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	_, priv, _ := ed25519.GenerateKey(nil)
	c, err := ca.NewSelfSignedCA(priv, cn, st, filepath.Join(dir, "ca_state.dat"), secret)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func issueLeaf(t *testing.T, c *ca.CA, cn string) ([]byte, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(nil)
	der, err := c.IssueCertificate(cn, pub, "app", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return der, priv
}

// legacyDump encodes info exactly the way DumpResult did before the CA bundle
// existed: a bare index.BootInfo holding one CA certificate.
func legacyDump(t *testing.T, info *ca.BootstrapInfo) []byte {
	t.Helper()
	boot := index.BootInfo{}
	if !boot.PeerCert.SetCertificate(info.PeerCert) {
		t.Fatal("set peer")
	}
	if !bytes.Equal(info.CACert, info.PeerCert) {
		boot.SetPeerIsSelfSigned(false)
		iss := index.IssuedCert{}
		if !iss.SetCertificate(info.CACert) || !boot.SetCaCert(iss) {
			t.Fatal("set ca")
		}
	} else {
		boot.SetPeerIsSelfSigned(true)
	}
	if !boot.SelfCert.Cert.SetCertificate(info.SelfCert) {
		t.Fatal("set self")
	}
	priv, err := x509.MarshalPKCS8PrivateKey(info.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	if !boot.SelfCert.SetPrivateKey(priv) {
		t.Fatal("set key")
	}
	out, err := boot.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestLoadCertInfo_LegacySingleCA(t *testing.T) {
	a := standaloneCA(t, "CA A")
	self, priv := issueLeaf(t, a, "node")
	info := &ca.BootstrapInfo{CACert: a.CACertificate(), PeerCert: a.CACertificate(), SelfCert: self, PrivateKey: priv}
	legacy := legacyDump(t, info)

	loaded, err := ca.LoadCertInfo(legacy)
	if err != nil {
		t.Fatalf("load legacy: %v", err)
	}
	if !bytes.Equal(loaded.CACert, a.CACertificate()) || !bytes.Equal(loaded.SelfCert, self) || len(loaded.ExtraCACerts) != 0 {
		t.Fatalf("legacy load mismatch: extras=%d", len(loaded.ExtraCACerts))
	}
	// With no extra CA, the saved form stays the legacy one, so an older binary can
	// still read what a newer one wrote.
	dumped, err := info.DumpResult()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(dumped, legacy) {
		t.Fatalf("single-CA DumpResult differs from the legacy encoding")
	}
}

func TestDumpLoad_ExtraCACertsRoundTrip(t *testing.T) {
	a, b, c := standaloneCA(t, "CA A"), standaloneCA(t, "CA B"), standaloneCA(t, "CA C")
	self, priv := issueLeaf(t, a, "node")
	info := &ca.BootstrapInfo{
		CACert: a.CACertificate(), PeerCert: a.CACertificate(), SelfCert: self, PrivateKey: priv,
		ExtraCACerts: [][]byte{b.CACertificate(), c.CACertificate()},
	}
	dumped, err := info.DumpResult()
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := ca.LoadCertInfo(dumped)
	if err != nil {
		t.Fatalf("load bundle: %v", err)
	}
	if !bytes.Equal(loaded.CACert, a.CACertificate()) || !bytes.Equal(loaded.SelfCert, self) {
		t.Fatal("bundle load: base fields mismatch")
	}
	if len(loaded.ExtraCACerts) != 2 || !bytes.Equal(loaded.ExtraCACerts[0], b.CACertificate()) || !bytes.Equal(loaded.ExtraCACerts[1], c.CACertificate()) {
		t.Fatalf("bundle load: extras mismatch (%d)", len(loaded.ExtraCACerts))
	}
	// A corrupted bundle must fail, not fall back to the legacy decoder.
	if _, err := ca.LoadCertInfo(dumped[:len(dumped)-1]); err == nil {
		t.Fatal("truncated bundle loaded without error")
	}
}

// A client that trusts two CAs verifies a peer certificate issued by either; one that
// trusts only the first rejects the second's.
func TestTrustAnchors_TwoCAs(t *testing.T) {
	a, b := standaloneCA(t, "CA A"), standaloneCA(t, "CA B")
	fromA, _ := issueLeaf(t, a, "peer-a")
	fromB, _ := issueLeaf(t, b, "peer-b")
	verify := func(info *ca.BootstrapInfo, der []byte) error {
		roots, err := info.TrustAnchors()
		if err != nil {
			return err
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return err
		}
		_, err = cert.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
		return err
	}
	both := &ca.BootstrapInfo{CACert: a.CACertificate(), ExtraCACerts: [][]byte{b.CACertificate()}}
	for name, der := range map[string][]byte{"A": fromA, "B": fromB} {
		if err := verify(both, der); err != nil {
			t.Fatalf("two-CA client rejected peer from %s: %v", name, err)
		}
	}
	onlyA := &ca.BootstrapInfo{CACert: a.CACertificate()}
	if err := verify(onlyA, fromB); err == nil {
		t.Fatal("single-CA client accepted a peer from the other CA")
	}
}

// End to end: a client whose bootstrap CA is A but which also trusts B can handshake
// with and renew from a CA server running B (the state after the CP switched to the
// new CA), and the renewal keeps the extra anchor.
func TestHandshakeAndRenew_WithExtraCA(t *testing.T) {
	serverCA, sess := commonSetup(t) // the CP's (new) CA
	other := standaloneCA(t, "CA old")
	newCID := func() objproto.ConnectionID {
		cid, err := objproto.NewRandomConnectionID("mock", netip.MustParseAddrPort("127.0.0.1:8080"))
		if err != nil {
			t.Fatal(err)
		}
		return cid
	}
	token, err := serverCA.GenerateBootstrapToken(time.Minute, "app", "suffix", 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	boot, err := ca.BootstrapProtocol(ctx, newCID(), sess, "ed25519", "node.suffix", token, "app", ca.CAPinPolicy{})
	if err != nil {
		t.Fatalf("bootstrap: %v", err)
	}

	onlyOther := *boot
	onlyOther.CACert = other.CACertificate()
	onlyOther.PeerCert = other.CACertificate()
	if conn, err := ca.HandshakeProtocol(ctx, sess, newCID(), "client", "app", &onlyOther); err == nil {
		conn.Close()
		t.Fatal("handshake passed while trusting only an unrelated CA")
	} else if conn != nil {
		conn.Close()
	}

	bundled := onlyOther
	bundled.ExtraCACerts = [][]byte{serverCA.CACertificate()}
	conn, err := ca.HandshakeProtocol(ctx, sess, newCID(), "client", "app", &bundled)
	if err != nil {
		t.Fatalf("handshake with the server CA as an extra anchor: %v", err)
	}
	conn.Close()

	renewed, err := ca.UpdateCertProtocol(ctx, sess, newCID(), "node.suffix", "app", &bundled)
	if err != nil {
		t.Fatalf("renew with the server CA as an extra anchor: %v", err)
	}
	if len(renewed.ExtraCACerts) != 1 || !bytes.Equal(renewed.ExtraCACerts[0], serverCA.CACertificate()) {
		t.Fatal("renewal dropped the extra CA certificates")
	}
}
