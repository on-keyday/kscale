package ca

import (
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/on-keyday/kscale/ca/storage"
	"github.com/on-keyday/kscale/ca/storage/index"
	pbca "github.com/on-keyday/kscale/protobuf/proto/ca"
	"github.com/on-keyday/objtrsf/objproto"
	"github.com/on-keyday/objtrsf/objproto/packet"
	"github.com/on-keyday/objtrsf/transport"
)

type graceEnv struct {
	ca          *CA
	sess        objproto.Endpoint
	skew        *atomic.Int64 // CA clock minus the client's (real) clock, in ns
	storageDir  string
	statePath   string
	secret      []byte
	certStorage storage.CertificateStorage
	retention   time.Duration // storage.DirStorageOptions.ExpiredCertRetention
	// server, when set, handles each accepted connection in place of the default (the CA
	// handshake, then close).
	server atomic.Pointer[func(objproto.Connection)]
}

func newGraceEnv(t *testing.T) *graceEnv {
	t.Helper()
	return newGraceEnvWithRetention(t, 0)
}

func newGraceEnvWithRetention(t *testing.T, retention time.Duration) *graceEnv {
	t.Helper()
	tmp := t.TempDir()
	secret := make([]byte, 32)
	for i := range secret {
		secret[i] = byte(i + 1)
	}
	storageDir := filepath.Join(tmp, "storage")
	if err := os.MkdirAll(storageDir, 0o700); err != nil {
		t.Fatal(err)
	}
	// NewDirStorage and the CA may wipe the slice they are given; hand them copies.
	st, err := storage.NewDirStorageWithOptions(storageDir, time.Now, clone(secret), storage.DirStorageOptions{ExpiredCertRetention: retention})
	if err != nil {
		t.Fatalf("storage: %v", err)
	}
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	statePath := filepath.Join(tmp, "ca_state.dat")
	// Created two days back, so a test can set the CA's clock back to issue a certificate
	// that is already expired and the CA certificate still predates it.
	c, err := newSelfSignedCAAt(priv, "Test CA", st, statePath, clone(secret), DefaultCAValidity, time.Now().Add(-48*time.Hour))
	if err != nil {
		t.Fatalf("CA: %v", err)
	}
	skew := new(atomic.Int64)
	c.now = func() time.Time { return time.Now().Add(time.Duration(skew.Load())) }
	peer, self := transport.InMemoryPipeSession(slog.Default())
	e := &graceEnv{ca: c, sess: self, skew: skew, storageDir: storageDir, statePath: statePath, secret: secret, certStorage: st, retention: retention}
	go func() {
		for conn := range peer.GetNewActiveConnectionChannel() {
			if serve := e.server.Load(); serve != nil {
				(*serve)(conn)
				continue
			}
			_, err := c.CAHandshake(context.Background(), slog.Default(), conn, "server", EqualAppName, func(string) error { return nil })
			if err != nil {
				slog.Default().Info("CA handshake failed (may be expected)", "error", err)
			}
			conn.Close()
		}
	}()
	return e
}

func (e *graceEnv) cid(t *testing.T) objproto.ConnectionID {
	t.Helper()
	cid, err := objproto.NewRandomConnectionID("mock", netip.MustParseAddrPort("192.0.2.1:8080"))
	if err != nil {
		t.Fatal(err)
	}
	return cid
}

func (e *graceEnv) enroll(t *testing.T, cn string, certExp time.Duration) *BootstrapInfo {
	t.Helper()
	token, err := e.ca.GenerateBootstrapToken(time.Minute, "app", ".grace.test", certExp)
	if err != nil {
		t.Fatal(err)
	}
	boot, err := BootstrapProtocol(context.Background(), e.cid(t), e.sess, "ed25519", cn, token, "app", CAPinPolicy{})
	if err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	return boot
}

func (e *graceEnv) handshake(boot *BootstrapInfo) error {
	conn, err := HandshakeProtocol(context.Background(), e.sess, mustCID(), "client", "app", boot)
	if conn != nil {
		conn.Close()
	}
	return err
}

func (e *graceEnv) renew(cn string, boot *BootstrapInfo) (*BootstrapInfo, error) {
	return UpdateCertProtocol(context.Background(), e.sess, mustCID(), cn, "app", boot)
}

// renewAndDiscard runs the renewal up to receiving the new certificate and then throws it
// away, as a client does whose response is lost, or who dies or fails before storing it.
// Returns the discarded certificate.
func (e *graceEnv) renewAndDiscard(t *testing.T, cn string, boot *BootstrapInfo) []byte {
	t.Helper()
	ctx := context.Background()
	conn, err := objproto.DoECDHHandshake(ctx, e.sess, mustCID(), ecdh.P521(), packet.CommonKeyKind_Aes128Gcm)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := HandshakeProtocolEx(ctx, conn, "update_cert", "app", boot); err != nil {
		t.Fatalf("update_cert handshake: %v", err)
	}
	newPub, newPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	signed := concatUpdateCert(boot.SelfCert, newPub, cn, "app", conn.GetTranscript())
	sig, err := crypto.SignMessage(newPriv, rand.Reader, signed, crypto.Hash(0))
	if err != nil {
		t.Fatal(err)
	}
	req := &pbca.UpdateCertRequest{PubkeyKind: "ed25519", Pubkey: newPub, Sig: sig}
	if _, _, err := conn.SendMessage(mustEncodeProto(req)); err != nil {
		t.Fatal(err)
	}
	msg, err := conn.ReceiveMessageTimeout(ctx, 5*time.Second)
	if err != nil {
		t.Fatalf("receive new cert: %v", err)
	}
	cert, err := decodeCertificate(msg)
	if err != nil {
		t.Fatal(err)
	}
	return cert.X509
}

// restart reloads the CA from the state file and storage on disk, as a control plane
// restart does. A storage write without a following saveCAState fails here: the control
// plane recovers from that (newFromCAStateAt catches the state up), but every code path is
// still meant to save the state after it writes.
func (e *graceEnv) restart(t *testing.T) *CA {
	t.Helper()
	state, err := storage.LoadAESEncryptedDataFromFile(e.statePath, clone(e.secret))
	if err != nil {
		t.Fatalf("load CA state file: %v", err)
	}
	e.certStorage.Close()
	st, err := storage.NewDirStorageWithOptions(e.storageDir, time.Now, clone(e.secret), storage.DirStorageOptions{ExpiredCertRetention: e.retention})
	if err != nil {
		t.Fatalf("reopen storage: %v", err)
	}
	var saved index.CAState
	if err := saved.DecodeExact(state); err != nil {
		t.Fatalf("decode CA state: %v", err)
	}
	if got := st.GetRecordCounter(); got != saved.RecordCounter {
		t.Fatalf("storage was written without saving the CA state after it: record counter %d, state %d", got, saved.RecordCounter)
	}
	e.certStorage = st
	t.Cleanup(func() { st.Close() })
	c, err := NewFromCAState(state, st, e.statePath, clone(e.secret))
	if err != nil {
		t.Fatalf("reload CA: %v", err)
	}
	return c
}

func clone(b []byte) []byte { return append([]byte(nil), b...) }

func mustCID() objproto.ConnectionID {
	cid, err := objproto.NewRandomConnectionID("mock", netip.MustParseAddrPort("192.0.2.1:8080"))
	if err != nil {
		panic(err)
	}
	return cid
}

func parse(t *testing.T, der []byte) *x509.Certificate {
	t.Helper()
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// A client whose clock is behind the CA's used to reject the certificate it was just issued,
// because NotBefore was the CA's "now" (truncated to the second). Two minutes is past the old
// one-second window and within certBackdate.
func TestRenewWithClientClockBehindCA(t *testing.T) {
	e := newGraceEnv(t)
	const cn = "node1.grace.test"
	e.skew.Store(int64(2 * time.Minute))
	boot := e.enroll(t, cn, time.Hour)
	renewed, err := e.renew(cn, boot)
	if err != nil {
		t.Fatalf("renewal with the client 2m behind the CA: %v", err)
	}
	if err := e.handshake(renewed); err != nil {
		t.Fatalf("handshake with the renewed cert: %v", err)
	}
	got := parse(t, renewed.SelfCert)
	if !got.NotBefore.Before(time.Now()) {
		t.Fatalf("NotBefore %v is not in the client's past", got.NotBefore)
	}
}

// The incident: one renewal fails on the client (here the client is behind the CA by more
// than certBackdate, so it rejects the new certificate), the control plane restarts, and the
// node must still be able to connect and renew with the certificate it holds.
func TestRenewRecoversAfterClientRejectsNewCertAcrossRestart(t *testing.T) {
	e := newGraceEnv(t)
	const cn = "node2.grace.test"
	boot := e.enroll(t, cn, time.Hour)

	e.skew.Store(int64(10 * time.Minute))
	if _, err := e.renew(cn, boot); err == nil {
		t.Fatal("expected the client to reject a certificate whose NotBefore is in its future")
	}
	e.skew.Store(0)

	e.ca = e.restart(t)
	// Serve the restarted CA on a fresh pipe.
	peer, self := transport.InMemoryPipeSession(slog.Default())
	e.sess = self
	go func() {
		for conn := range peer.GetNewActiveConnectionChannel() {
			_, _ = e.ca.CAHandshake(context.Background(), slog.Default(), conn, "server", EqualAppName, func(string) error { return nil })
			conn.Close()
		}
	}()

	if err := e.handshake(boot); err != nil {
		t.Fatalf("reconnect with the certificate the client still holds: %v", err)
	}
	renewed, err := e.renew(cn, boot)
	if err != nil {
		t.Fatalf("renewal with the certificate the client still holds: %v", err)
	}
	if err := e.handshake(renewed); err != nil {
		t.Fatalf("handshake with the renewed cert: %v", err)
	}
	// The renewed certificate has now been presented: the old one is retired.
	if err := e.handshake(boot); err == nil {
		t.Fatal("old certificate still accepted after the renewed one was presented")
	}
}

func TestRenewRecoversAfterLostResponse(t *testing.T) {
	e := newGraceEnv(t)
	const cn = "node3.grace.test"
	boot := e.enroll(t, cn, time.Hour)

	lost1 := e.renewAndDiscard(t, cn, boot)
	lost2 := e.renewAndDiscard(t, cn, boot) // a retry that is lost too
	if err := e.handshake(boot); err != nil {
		t.Fatalf("held certificate rejected after lost renewals: %v", err)
	}
	renewed, err := e.renew(cn, boot)
	if err != nil {
		t.Fatalf("renewal after lost responses: %v", err)
	}
	if err := e.handshake(renewed); err != nil {
		t.Fatalf("handshake with the renewed cert: %v", err)
	}
	for i, der := range [][]byte{boot.SelfCert, lost1, lost2} {
		if _, err := e.ca.VerifyCertificate(der, "app", EqualAppName); err == nil {
			t.Fatalf("certificate %d still accepted after the renewed one was presented", i)
		}
	}
	// The next renewal goes through normally from the renewed certificate.
	again, err := e.renew(cn, renewed)
	if err != nil {
		t.Fatalf("second renewal: %v", err)
	}
	if err := e.handshake(again); err != nil {
		t.Fatalf("handshake after second renewal: %v", err)
	}
}

// Backdating NotBefore widens NotAfter-NotBefore; carrying the period forward must not grow
// it by certBackdate on every renewal.
func TestRenewKeepsPeriod(t *testing.T) {
	e := newGraceEnv(t)
	const cn = "node4.grace.test"
	boot := e.enroll(t, cn, time.Hour)
	want := time.Hour + certBackdate
	for i := 0; i < 3; i++ {
		c := parse(t, boot.SelfCert)
		if d := c.NotAfter.Sub(c.NotBefore); d < want-2*time.Second || d > want+2*time.Second {
			t.Fatalf("renewal %d: span %v, want %v", i, d, want)
		}
		var err error
		boot, err = e.renew(cn, boot)
		if err != nil {
			t.Fatalf("renewal %d: %v", i, err)
		}
	}
}

func TestRevokeClearsPreviousSerial(t *testing.T) {
	e := newGraceEnv(t)
	const cn = "node5.grace.test"
	boot := e.enroll(t, cn, time.Hour)
	e.renewAndDiscard(t, cn, boot)
	if err := e.ca.RevokeCertificate(cn); err != nil {
		t.Fatal(err)
	}
	if _, err := e.ca.VerifyCertificate(boot.SelfCert, "app", EqualAppName); err == nil {
		t.Fatal("previous certificate accepted after revoke")
	}
	if _, err := e.ca.storage.GetBlobRawIndex(e.ca.prevSerialManagerID(), cn); err == nil {
		t.Fatal("previous-serial record left after revoke")
	}
}

// A record left behind when the name's certificate went away without it must not let the
// earlier holder's certificate in once the name is enrolled again.
func TestFreshEnrollDropsStalePreviousSerial(t *testing.T) {
	e := newGraceEnv(t)
	const cn = "node6.grace.test"
	boot := e.enroll(t, cn, time.Hour)
	e.renewAndDiscard(t, cn, boot)
	// Remove the certificate the way expiry does: storage only, the record stays.
	if err := e.ca.storage.DeleteCertificate(e.ca.mgrID, cn); err != nil {
		t.Fatal(err)
	}
	if err := e.ca.saveCAState(); err != nil {
		t.Fatal(err)
	}
	fresh := e.enroll(t, cn, time.Hour)
	// Checked before the fresh certificate is presented: presenting it would retire any
	// record by itself and hide a record that survived the enrollment.
	if _, err := e.ca.VerifyCertificate(boot.SelfCert, "app", EqualAppName); err == nil {
		t.Fatal("earlier holder's certificate accepted after a fresh enrollment")
	}
	if err := e.handshake(fresh); err != nil {
		t.Fatalf("fresh enrollment: %v", err)
	}
}

// A name revoked while its renewal is in flight: the record is written, the index update
// then fails. The saved state must still match storage, or the CA cannot restart.
func TestRenewOfRevokedNameKeepsStateConsistent(t *testing.T) {
	e := newGraceEnv(t)
	const cn = "node7.grace.test"
	boot := e.enroll(t, cn, time.Hour)
	held := parse(t, boot.SelfCert)
	if err := e.ca.RevokeCertificate(cn); err != nil {
		t.Fatal(err)
	}
	newPub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.ca.renewCertificate(cn, newPub, "app", time.Hour, held); err == nil {
		t.Fatal("renewal of a revoked name succeeded")
	}
	c := e.restart(t)
	if _, err := c.VerifyCertificate(boot.SelfCert, "app", EqualAppName); err == nil {
		t.Fatal("revoked certificate accepted after restart")
	}
}
