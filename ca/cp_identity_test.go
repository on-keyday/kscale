package ca

import (
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"log/slog"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/on-keyday/kscale/ca/storage"
	pbca "github.com/on-keyday/kscale/protobuf/proto/ca"
	"github.com/on-keyday/objtrsf/objproto"
	"github.com/on-keyday/objtrsf/objproto/packet"
)

// rawHandshake runs the client side of a certificate-based handshake by hand and returns
// the control plane's response undecided, with the bytes it is meant to have signed.
func (e *graceEnv) rawHandshake(t *testing.T, role string, boot *BootstrapInfo) (objproto.Connection, *pbca.HandshakeResponse, []byte) {
	t.Helper()
	ctx := context.Background()
	conn, err := objproto.DoECDHHandshake(ctx, e.sess, mustCID(), ecdh.P521(), packet.CommonKeyKind_Aes128Gcm)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	signed := append(slices.Clone(conn.GetTranscript()), "app"...)
	sig, err := crypto.SignMessage(boot.PrivateKey, rand.Reader, signed, crypto.Hash(0))
	if err != nil {
		t.Fatal(err)
	}
	req := &pbca.HandshakeRequest{Role: role, App: "app", Sig: sig, X509: boot.SelfCert}
	if _, _, err := conn.SendMessage(mustEncodeProto(req)); err != nil {
		t.Fatal(err)
	}
	msg, err := conn.ReceiveMessageTimeout(ctx, 5*time.Second)
	if err != nil {
		t.Fatalf("receive handshake response: %v", err)
	}
	resp, err := decodeHandshakeResponse(msg)
	if err != nil {
		t.Fatal(err)
	}
	return conn, resp, signed
}

// legacyClientVerify is the check a client built before the CP leaf makes of the control
// plane's handshake response (HandshakeProtocolEx as it was): the chain to its anchors with
// Go's default key usage (serverAuth), then the signature with the presented certificate.
func legacyClientVerify(roots *x509.CertPool, resp *pbca.HandshakeResponse, signed []byte) error {
	peerCert, err := x509.ParseCertificate(resp.X509)
	if err != nil {
		return err
	}
	if _, err := peerCert.Verify(x509.VerifyOptions{Roots: roots}); err != nil {
		return err
	}
	return peerCert.CheckSignature(peerCert.SignatureAlgorithm, signed, resp.Sig)
}

// The control plane answers a handshake with its own leaf, not with the root CA: the
// signature does not verify with the CA key over the transcript, and verifies with the
// leaf's key. A client built before this change still accepts the answer, for the plain
// handshake and for a renewal, and the renewal still goes through.
func TestHandshakeAnsweredByControlPlaneLeaf(t *testing.T) {
	e := newGraceEnv(t)
	boot := e.enroll(t, "leaf.grace.test", time.Hour)
	roots, err := boot.TrustAnchors()
	if err != nil {
		t.Fatal(err)
	}
	caPub := e.ca.caCert.PublicKey.(ed25519.PublicKey)

	for _, role := range []string{"client", "update_cert"} {
		t.Run(role, func(t *testing.T) {
			conn, resp, signed := e.rawHandshake(t, role, boot)
			if resp.SelfSigned {
				t.Error("response says self_signed")
			}
			if string(resp.X509) == string(e.ca.CACertificate()) {
				t.Fatal("the control plane presented the CA certificate")
			}
			if ed25519.Verify(caPub, signed, resp.Sig) {
				t.Fatal("the response signature verifies with the CA key over the bare transcript||app")
			}
			leaf := parse(t, resp.X509)
			if leaf.Subject.CommonName != ControlPlaneCommonName || leaf.IsCA ||
				!slices.Equal(leaf.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}) {
				t.Fatalf("leaf: cn %q, is_ca %v, eku %v", leaf.Subject.CommonName, leaf.IsCA, leaf.ExtKeyUsage)
			}
			if err := leaf.CheckSignatureFrom(e.ca.caCert); err != nil {
				t.Fatalf("leaf not issued by the CA: %v", err)
			}
			if !ed25519.Verify(leaf.PublicKey.(ed25519.PublicKey), signed, resp.Sig) {
				t.Fatal("the response signature does not verify with the leaf key")
			}
			if err := legacyClientVerify(roots, resp, signed); err != nil {
				t.Fatalf("a client from before the CP leaf rejects the response: %v", err)
			}
			if role != "update_cert" {
				return
			}
			// The rest of the renewal, as every client does it.
			newPub, newPriv, err := ed25519.GenerateKey(nil)
			if err != nil {
				t.Fatal(err)
			}
			upd := concatUpdateCert(boot.SelfCert, newPub, "leaf.grace.test", "app", conn.GetTranscript())
			req := &pbca.UpdateCertRequest{PubkeyKind: "ed25519", Pubkey: newPub, Sig: ed25519.Sign(newPriv, upd)}
			if _, _, err := conn.SendMessage(mustEncodeProto(req)); err != nil {
				t.Fatal(err)
			}
			msg, err := conn.ReceiveMessageTimeout(context.Background(), 5*time.Second)
			if err != nil {
				t.Fatalf("receive renewed certificate: %v", err)
			}
			cert, err := decodeCertificate(msg)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := parse(t, cert.X509).Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
				t.Fatalf("renewed certificate: %v", err)
			}
		})
	}
}

// fakeControlPlane makes e's server answer every handshake with cert and a signature by key
// over the transcript and the app, whoever cert names. Each connection is served on its
// own goroutine, so one that waits for its client does not hold up the next.
func (e *graceEnv) fakeControlPlane(cert []byte, key crypto.Signer) {
	serve := func(conn objproto.Connection) { go e.fakeServe(conn, cert, key) }
	e.server.Store(&serve)
}

func (e *graceEnv) fakeServe(conn objproto.Connection, cert []byte, key crypto.Signer) {
	defer conn.Close()
	msg, err := conn.ReceiveMessageContext(context.Background())
	if err != nil {
		return
	}
	req := &pbca.HandshakeRequest{}
	if err := req.Decode(msg.Data); err != nil {
		return
	}
	signed := append(slices.Clone(conn.GetTranscript()), req.App...)
	sig, err := crypto.SignMessage(key, rand.Reader, signed, crypto.Hash(0))
	if err != nil {
		return
	}
	conn.SendMessage(mustEncodeProto(&pbca.HandshakeResponse{Role: "server", X509: cert, Sig: sig}))
	// Wait for the client to give up, so its error is the verification's.
	conn.ReceiveMessageTimeout(context.Background(), 5*time.Second)
}

// issueByCA signs a certificate for key with the CA key directly, as a CA that went wrong
// would: it shows each check of the client on its own.
func issueByCA(t *testing.T, c *CA, cn string, eku []x509.ExtKeyUsage, isCA bool, pub any) []byte {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           eku,
		BasicConstraintsValid: true,
		IsCA:                  isCA,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.caCert, pub, c.privateKey)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// A client takes as the control plane only the CP leaf, or (for a control plane from
// before the CP leaf) its own trust anchor signing with the CA key. A peer presenting a
// node's certificate, which the same CA issued, is refused.
func TestClientChecksControlPlaneIdentity(t *testing.T) {
	e := newGraceEnv(t)
	boot := e.enroll(t, "client.grace.test", time.Hour)
	node := e.enroll(t, "node.grace.test", time.Hour)
	otherPub, otherPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	other := newTestCA(t, "Other CA", time.Hour)

	cases := []struct {
		name    string
		cert    []byte
		key     crypto.Signer
		wantErr string // "" accepts
	}{
		{"node certificate (clientAuth only)", node.SelfCert, node.PrivateKey, "as the control plane"},
		{"serverAuth leaf with another name", issueByCA(t, e.ca, "node.grace.test", []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, false, otherPub), otherPriv, "not the control plane"},
		{"control plane name without serverAuth", issueByCA(t, e.ca, ControlPlaneCommonName, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, false, otherPub), otherPriv, "as the control plane"},
		{"CA certificate that is not an anchor", issueByCA(t, e.ca, ControlPlaneCommonName, nil, true, otherPub), otherPriv, "not one of the trust anchors"},
		{"another CA's own certificate", other.CACertificate(), other.privateKey, "as the control plane"},
		{"control plane leaf signed by the wrong key", issueByCA(t, e.ca, ControlPlaneCommonName, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, false, otherPub), node.PrivateKey, "verification failure"},
		{"control plane leaf", issueByCA(t, e.ca, ControlPlaneCommonName, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, false, otherPub), otherPriv, ""},
		// What a control plane from before the CP leaf answers with.
		{"trust anchor signing with the CA key", e.ca.CACertificate(), e.ca.privateKey, ""},
		// The anchor's bytes are public: presenting them proves nothing without the CA key.
		{"trust anchor signed by another key", e.ca.CACertificate(), otherPriv, "failed to verify peer signature"},
		{"trust anchor signed by a node key", e.ca.CACertificate(), node.PrivateKey, "failed to verify peer signature"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e.fakeControlPlane(tc.cert, tc.key)
			err := e.handshake(boot)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("got %v, want an error containing %q", err, tc.wantErr)
			}
		})
	}
	e.server.Store(nil)
	if err := e.handshake(boot); err != nil {
		t.Fatalf("handshake with the real control plane: %v", err)
	}
}

// The CA never issues a node a certificate that could pass as the control plane: node
// certificates carry clientAuth only, at enrollment and renewal, and the control plane's
// name is refused. The CP leaf, the other way, does not authenticate as a client.
func TestNodeCertificatesCannotPassAsControlPlane(t *testing.T) {
	e := newGraceEnv(t)
	boot := e.enroll(t, "eku.grace.test", time.Hour)
	renewed, err := e.renew("eku.grace.test", boot)
	if err != nil {
		t.Fatalf("renew: %v", err)
	}
	for name, der := range map[string][]byte{"enrolled": boot.SelfCert, "renewed": renewed.SelfCert, "replaced": e.replace(t, "eku.grace.test", nil).SelfCert} {
		c := parse(t, der)
		if !slices.Equal(c.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}) || len(c.UnknownExtKeyUsage) != 0 || c.IsCA {
			t.Errorf("%s node certificate: eku %v, unknown eku %v, is_ca %v", name, c.ExtKeyUsage, c.UnknownExtKeyUsage, c.IsCA)
		}
	}

	pub := freshPub(t)
	if _, err := e.ca.IssueCertificate(ControlPlaneCommonName, pub, "app", time.Hour); !errors.Is(err, ErrControlPlaneCommonNameReserved) {
		t.Fatalf("IssueCertificate(%q): %v, want ErrControlPlaneCommonNameReserved", ControlPlaneCommonName, err)
	}
	token, err := e.ca.GenerateBootstrapToken(time.Minute, "app", "", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	// The control plane closes the connection without an answer; the client's deadline ends it.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := BootstrapProtocol(ctx, mustCID(), e.sess, "ed25519", ControlPlaneCommonName, token, "app", CAPinPolicy{}); err == nil {
		t.Fatalf("bootstrap as %q succeeded", ControlPlaneCommonName)
	}
	if names, _ := e.ca.ListCommonNames(); slices.Contains(names, ControlPlaneCommonName) {
		t.Fatalf("the CA stored a certificate for %q", ControlPlaneCommonName)
	}

	id, err := e.ca.controlPlaneIdentity(slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.ca.VerifyCertificate(id.cert.Raw, "app", func(string, string) error { return nil }); err == nil {
		t.Fatal("the CA accepts the CP leaf as a client certificate")
	}
	// VerifyCertificate also refuses it for its missing app and record. The usage alone has to do.
	roots := x509.NewCertPool()
	roots.AddCert(e.ca.caCert)
	var invalid x509.CertificateInvalidError
	if _, err := id.cert.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); !errors.As(err, &invalid) || invalid.Reason != x509.IncompatibleUsage {
		t.Fatalf("the CP leaf as a client certificate: %v, want an incompatible usage", err)
	}
}

// The control plane renews its leaf itself, on the first handshake after half its
// validity, and keeps the current one when a renewal fails while it is still valid. The
// serial it used is saved, so it is not handed out again after a restart.
func TestControlPlaneLeafRenewal(t *testing.T) {
	e := newGraceEnv(t)
	logger := slog.Default()
	first, err := e.ca.controlPlaneIdentity(logger)
	if err != nil {
		t.Fatal(err)
	}
	if again, _ := e.ca.controlPlaneIdentity(logger); again != first {
		t.Fatal("a second handshake issued a new leaf before renewal was due")
	}
	// Issued a day after its NotBefore, due 15 days after that.
	if want := first.cert.NotBefore.Add(16 * 24 * time.Hour); first.renewAt.Sub(want).Abs() > time.Second {
		t.Fatalf("renew_at %v, want %v", first.renewAt, want)
	}

	e.skew.Store(int64(time.Until(first.renewAt) + time.Minute))
	second, err := e.ca.controlPlaneIdentity(logger)
	if err != nil {
		t.Fatal(err)
	}
	if second == first || second.cert.SerialNumber.Cmp(first.cert.SerialNumber) <= 0 || second.key.Equal(first.key) {
		t.Fatalf("no new leaf and key after renew_at: serials %v -> %v", first.cert.SerialNumber, second.cert.SerialNumber)
	}

	// A renewal that cannot save the state keeps the current leaf while it is valid, and
	// is not tried again on every handshake ...
	e.ca.caLock.Lock()
	saved := e.ca.storage
	e.ca.storage = nil
	serialBefore := new(big.Int).Set(e.ca.serialNum)
	e.ca.caLock.Unlock()
	e.skew.Store(int64(time.Until(second.renewAt) + time.Minute))
	if got, err := e.ca.controlPlaneIdentity(logger); err != nil || got != second {
		t.Fatalf("failed renewal: got %v, %v; want the current leaf", got, err)
	}
	retryAt := e.ca.cpIdent.retryAt
	if want := e.ca.clock().Add(cpCertRetry); retryAt.Sub(want).Abs() > time.Second {
		t.Fatalf("retry_at %v, want about %v", retryAt, want)
	}
	e.ca.caLock.Lock()
	e.ca.storage = saved
	e.ca.caLock.Unlock()
	if got, _ := e.ca.controlPlaneIdentity(logger); got != second {
		t.Fatal("renewal tried again before retry_at")
	}
	e.ca.caLock.Lock()
	if e.ca.serialNum.Cmp(serialBefore) != 0 {
		t.Fatalf("serial moved from %v to %v: renewal attempted while storage was unset (ErrOnMigration comes before the serial)", serialBefore, e.ca.serialNum)
	}
	e.ca.storage = nil
	e.ca.caLock.Unlock()
	// ... and fails the handshake once it has expired.
	e.skew.Store(int64(time.Until(second.cert.NotAfter) + time.Minute))
	if _, err := e.ca.controlPlaneIdentity(logger); !errors.Is(err, ErrOnMigration) {
		t.Fatalf("expired leaf and failed renewal: %v, want ErrOnMigration", err)
	}
	e.ca.caLock.Lock()
	e.ca.storage = saved
	e.ca.caLock.Unlock()
	e.skew.Store(0)

	restarted := e.restart(t)
	der, err := restarted.IssueCertificate("after-restart.grace.test", freshPub(t), "app", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if got := parse(t, der).SerialNumber; got.Cmp(second.cert.SerialNumber) <= 0 {
		t.Fatalf("serial %v after restart, not above the CP leaf's %v", got, second.cert.SerialNumber)
	}
}

// Near the CA's expiry the leaf is cut to the CA's NotAfter, and is not issued again on
// every handshake for that.
func TestControlPlaneLeafClampedToCA(t *testing.T) {
	c := newTestCA(t, "Short CA", 2*time.Hour)
	id, err := c.controlPlaneIdentity(slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	if !id.cert.NotAfter.Equal(c.caCert.NotAfter) || !id.renewAt.Equal(id.cert.NotAfter) {
		t.Fatalf("not_after %v, renew_at %v, CA not_after %v", id.cert.NotAfter, id.renewAt, c.caCert.NotAfter)
	}
	if again, _ := c.controlPlaneIdentity(slog.Default()); again != id {
		t.Fatal("re-issued the clamped leaf")
	}
}

// A leaf issued while the control plane's clock was days ahead is not used any more once the
// clock is right: a client would take it for not valid yet.
func TestControlPlaneLeafReplacedWhenClockSetBack(t *testing.T) {
	e := newGraceEnv(t)
	boot := e.enroll(t, "clock.grace.test", time.Hour)
	issue := func(ahead time.Duration) *cpIdentity {
		t.Helper()
		e.skew.Store(int64(ahead))
		id, err := e.ca.controlPlaneIdentity(slog.Default())
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	ahead := issue(72 * time.Hour)
	if !ahead.cert.NotBefore.After(time.Now()) {
		t.Fatalf("not_before %v: the leaf is valid already, the test shows nothing", ahead.cert.NotBefore)
	}
	e.skew.Store(0)
	if err := e.handshake(boot); err != nil {
		t.Fatalf("handshake after the clock was corrected: %v", err)
	}

	// A small step back does not cost a certificate, a larger one does.
	cur := issue(0)
	if issue(-4*time.Minute) != cur {
		t.Error("issued again for a step back of 4 minutes")
	}
	next := issue(-6 * time.Minute)
	if next == cur {
		t.Error("not issued again for a step back of 6 minutes")
	}

	// While issuing fails, the current one stays and not every handshake tries again.
	setStorage := func(st storage.CertificateStorage) {
		e.ca.caLock.Lock()
		defer e.ca.caLock.Unlock()
		e.ca.storage = st
	}
	setStorage(nil)
	if issue(-20*time.Minute) != next {
		t.Error("a failed issuance did not keep the current leaf")
	}
	setStorage(e.certStorage)
	if issue(-20*time.Minute) != next {
		t.Error("tried again before retry_at")
	}
	if issue(-14*time.Minute) == next {
		t.Error("not tried again after retry_at")
	}
}

// The times that decide about a renewal follow the wall clock. With a monotonic reading they
// would not see it being set, and the clock of the tests, which moves both, cannot show that.
func TestControlPlaneLeafTimesAreWallClock(t *testing.T) {
	id, err := newTestCA(t, "Wall CA", DefaultCAValidity).controlPlaneIdentity(slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	for name, at := range map[string]time.Time{"issuedAt": id.issuedAt, "renewAt": id.renewAt} {
		if at != at.Round(0) { // == compares the monotonic reading too
			t.Errorf("%s has a monotonic reading: %v", name, at)
		}
	}
}

// A client accepts a fresh leaf while its clock is less than a day behind the control plane's.
func TestControlPlaneLeafClientClockTolerance(t *testing.T) {
	c := newTestCA(t, "Tolerance CA", DefaultCAValidity)
	// The CA certificate must not be what refuses an early clock.
	c.now = func() time.Time { return time.Now().Add(10 * 24 * time.Hour) }
	id, err := c.controlPlaneIdentity(slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(c.caCert)
	signed := []byte("transcript")
	for _, tc := range []struct {
		off time.Duration // the client's clock less the control plane's
		ok  bool
	}{
		{-24*time.Hour - time.Minute, false},
		{-24*time.Hour + time.Minute, true},
		{0, true},
		{30*24*time.Hour - time.Minute, true},
		{30*24*time.Hour + time.Minute, false},
	} {
		err := verifyControlPlanePeer(id.cert, roots, [][]byte{c.CACertificate()}, c.clock().Add(tc.off), signed, ed25519.Sign(id.key, signed))
		if (err == nil) != tc.ok {
			t.Errorf("client clock off by %v: %v, want accepted: %v", tc.off, err, tc.ok)
		}
	}
}
