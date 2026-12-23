package ca

import (
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"log/slog"
	"testing"
	"time"

	pbca "github.com/on-keyday/kscale/protobuf/proto/ca"
	"github.com/on-keyday/objtrsf/objproto"
	"github.com/on-keyday/objtrsf/objproto/packet"
	"github.com/on-keyday/objtrsf/transport"
)

// newExpiredEnv is a CA whose storage keeps expired records for retention and whose
// ExpiredRenewWindow is window for every name.
func newExpiredEnv(t *testing.T, retention, window time.Duration) *graceEnv {
	t.Helper()
	e := newGraceEnvWithRetention(t, retention)
	e.ca.ExpiredRenewWindow = func(string, string) time.Duration { return window }
	return e
}

// enrollExpired enrolls cn with a certificate that expired `ago` before the (real) now:
// the CA's clock is set back while it issues, then put right.
func (e *graceEnv) enrollExpired(t *testing.T, cn string, ago time.Duration) *BootstrapInfo {
	t.Helper()
	const lifetime = time.Hour
	e.skew.Store(int64(-(lifetime + ago)))
	boot := e.enroll(t, cn, lifetime)
	e.skew.Store(0)
	if c := parse(t, boot.SelfCert); !time.Now().After(c.NotAfter) {
		t.Fatalf("certificate not expired: NotAfter %v", c.NotAfter)
	}
	return boot
}

// serve swaps in c (e.g. from restart) and serves it on a fresh pipe.
func (e *graceEnv) serve(c *CA) {
	e.ca = c
	peer, self := transport.InMemoryPipeSession(slog.Default())
	e.sess = self
	go func() {
		for conn := range peer.GetNewActiveConnectionChannel() {
			_, _ = c.CAHandshake(context.Background(), slog.Default(), conn, "server", EqualAppName, func(string) error { return nil })
			conn.Close()
		}
	}()
}

func TestRenewExpiredWithinWindow(t *testing.T) {
	e := newExpiredEnv(t, 24*time.Hour, 24*time.Hour)
	const cn = "exp1.grace.test"
	boot := e.enrollExpired(t, cn, 3*time.Hour)
	renewed, err := e.renew(cn, boot)
	if err != nil {
		t.Fatalf("renewal of a certificate expired 3h ago, window 24h: %v", err)
	}
	if err := e.handshake(renewed); err != nil {
		t.Fatalf("handshake with the renewed certificate: %v", err)
	}
	if c := parse(t, renewed.SelfCert); !c.NotAfter.After(time.Now()) {
		t.Fatalf("renewed certificate already expired: %v", c.NotAfter)
	}
	// Presenting the renewed certificate retired the expired one: it does not renew again.
	if _, err := e.renew(cn, boot); err == nil {
		t.Fatal("expired certificate renewed again after its successor was presented")
	}
}

func TestRenewExpiredPastWindowRejected(t *testing.T) {
	e := newExpiredEnv(t, 24*time.Hour, 2*time.Hour)
	const cn = "exp2.grace.test"
	boot := e.enrollExpired(t, cn, 3*time.Hour)
	if _, err := e.renew(cn, boot); err == nil {
		t.Fatal("certificate expired 3h ago renewed with a 2h window")
	}
}

// The window is capped by how long the storage keeps the record, whatever the hook says.
func TestRenewExpiredCappedByRetention(t *testing.T) {
	e := newExpiredEnv(t, time.Hour, 24*time.Hour)
	const cn = "exp3.grace.test"
	boot := e.enrollExpired(t, cn, 3*time.Hour)
	if _, err := e.renew(cn, boot); err == nil {
		t.Fatal("certificate expired 3h ago renewed with a 1h storage retention")
	}
}

func TestRenewExpiredDisabledByDefault(t *testing.T) {
	e := newGraceEnvWithRetention(t, 24*time.Hour) // no ExpiredRenewWindow hook
	const cn = "exp4.grace.test"
	boot := e.enrollExpired(t, cn, time.Minute)
	if _, err := e.renew(cn, boot); err == nil {
		t.Fatal("expired certificate renewed without a window")
	}
}

func TestRenewExpiredRevokedRejected(t *testing.T) {
	e := newExpiredEnv(t, 24*time.Hour, 24*time.Hour)
	const cn = "exp5.grace.test"
	boot := e.enrollExpired(t, cn, time.Hour)
	if err := e.ca.RevokeCertificate(cn); err != nil {
		t.Fatal(err)
	}
	if _, err := e.renew(cn, boot); err == nil {
		t.Fatal("revoked expired certificate renewed")
	}
}

// Enrolling the name again replaces the expired record (it is no longer refused as
// "already exists"), and the earlier certificate's serial no longer renews.
func TestReenrollReplacesExpiredRecord(t *testing.T) {
	e := newExpiredEnv(t, 24*time.Hour, 24*time.Hour)
	const cn = "exp6.grace.test"
	old := e.enrollExpired(t, cn, time.Hour)
	fresh := e.enroll(t, cn, time.Hour)
	if _, err := e.renew(cn, old); err == nil {
		t.Fatal("expired certificate renewed after its name was enrolled again (serial mismatch)")
	}
	if err := e.handshake(fresh); err != nil {
		t.Fatalf("handshake with the re-enrolled certificate: %v", err)
	}
	// An unexpired record is still not replaced by a second enrollment.
	token, err := e.ca.GenerateBootstrapToken(time.Minute, "app", ".grace.test", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, err := BootstrapProtocol(ctx, e.cid(t), e.sess, "ed25519", cn, token, "app", CAPinPolicy{}); err == nil {
		t.Fatal("enrollment replaced an unexpired certificate")
	} else {
		wantReject(t, err, pbca.HandshakeRejectCode_REJECT_NAME_IN_USE, RejectConfig)
	}
}

// Only the renewal accepts an expired certificate; a client connection does not.
func TestExpiredCertRejectedForClientRole(t *testing.T) {
	e := newExpiredEnv(t, 24*time.Hour, 24*time.Hour)
	const cn = "exp7.grace.test"
	boot := e.enrollExpired(t, cn, time.Hour)
	if err := e.handshake(boot); err == nil {
		t.Fatal("expired certificate accepted for the client role")
	}
	if _, err := e.ca.VerifyCertificate(boot.SelfCert, "app", EqualAppName); err == nil {
		t.Fatal("VerifyCertificate accepted an expired certificate")
	}
}

// The control plane was down: the prune runs and the CA restarts before the node comes
// back. The record must survive both within the window.
func TestRenewExpiredAfterPruneAndRestart(t *testing.T) {
	e := newExpiredEnv(t, 24*time.Hour, 24*time.Hour)
	const cn = "exp8.grace.test"
	boot := e.enrollExpired(t, cn, 2*time.Hour)
	if err := e.ca.DeleteExpiredCertificates(slog.Default()); err != nil {
		t.Fatal(err)
	}
	c := e.restart(t)
	c.ExpiredRenewWindow = e.ca.ExpiredRenewWindow
	e.serve(c)
	if err := c.DeleteExpiredCertificates(slog.Default()); err != nil {
		t.Fatal(err)
	}
	names, err := c.ListCommonNames()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, n := range names {
		found = found || n == cn
	}
	if !found {
		t.Fatalf("expired record not kept across prune and restart: %v", names)
	}
	renewed, err := e.renew(cn, boot)
	if err != nil {
		t.Fatalf("renewal after prune and restart: %v", err)
	}
	if err := e.handshake(renewed); err != nil {
		t.Fatalf("handshake with the renewed certificate: %v", err)
	}
}

// Past the retention, prune and reload drop the record, as before.
func TestExpiredRecordDroppedPastRetention(t *testing.T) {
	e := newExpiredEnv(t, time.Hour, time.Hour)
	const cn = "exp9.grace.test"
	e.enrollExpired(t, cn, 2*time.Hour)
	if err := e.ca.DeleteExpiredCertificates(slog.Default()); err != nil {
		t.Fatal(err)
	}
	for _, n := range must(e.ca.ListCommonNames()) {
		if n == cn {
			t.Fatal("record past the retention survived the prune")
		}
	}
}

// A renewal of an expired certificate whose response is lost: the node still holds only the
// expired certificate, and must be able to renew with it again, across a prune and restart.
func TestRenewExpiredRecoversAfterLostResponse(t *testing.T) {
	e := newExpiredEnv(t, 24*time.Hour, 24*time.Hour)
	const cn = "exp10.grace.test"
	boot := e.enrollExpired(t, cn, time.Hour)
	e.renewAndDiscard(t, cn, boot)
	if err := e.ca.DeleteExpiredCertificates(slog.Default()); err != nil {
		t.Fatal(err)
	}
	c := e.restart(t)
	c.ExpiredRenewWindow = e.ca.ExpiredRenewWindow
	e.serve(c)
	renewed, err := e.renew(cn, boot)
	if err != nil {
		t.Fatalf("renewal with the expired certificate after a lost response: %v", err)
	}
	if err := e.handshake(renewed); err != nil {
		t.Fatalf("handshake with the renewed certificate: %v", err)
	}
}

// The renewal is authenticated, then the name is enrolled again before the client sends its
// new key. The renewal must not replace the newly enrolled certificate.
func TestRenewalRacingReenrollDoesNotReplaceIt(t *testing.T) {
	e := newExpiredEnv(t, 24*time.Hour, 24*time.Hour)
	const cn = "exp11.grace.test"
	old := e.enrollExpired(t, cn, time.Hour)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := objproto.DoECDHHandshake(ctx, e.sess, mustCID(), ecdh.P521(), packet.CommonKeyKind_Aes128Gcm)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := HandshakeProtocolEx(ctx, conn, "update_cert", "app", old); err != nil {
		t.Fatalf("update_cert handshake: %v", err)
	}
	// Enrolled again directly at the CA: the test server serves one connection at a time,
	// and this one is held open. Replaces the expired record.
	freshPub, freshPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	freshDER, err := e.ca.IssueCertificate(cn, freshPub, "app", time.Hour)
	if err != nil {
		t.Fatalf("enroll again: %v", err)
	}
	fresh := &BootstrapInfo{CACert: old.CACert, PeerCert: old.PeerCert, SelfCert: freshDER, PrivateKey: freshPriv}
	newPub, newPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := crypto.SignMessage(newPriv, rand.Reader, concatUpdateCert(old.SelfCert, newPub, cn, "app", conn.GetTranscript()), crypto.Hash(0))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := conn.SendMessage(mustEncodeProto(&pbca.UpdateCertRequest{PubkeyKind: "ed25519", Pubkey: newPub, Sig: sig})); err != nil {
		t.Fatal(err)
	}
	msg, err := conn.ReceiveMessageTimeout(ctx, 3*time.Second)
	if err != nil {
		t.Fatalf("no refusal after the name was enrolled again: %v", err)
	}
	answer, err := decodeCertificate(msg)
	if err != nil {
		t.Fatal(err)
	}
	if len(answer.X509) != 0 || answer.Reject == nil {
		t.Fatal("renewal completed after the name was enrolled again")
	}
	roots := must(old.TrustAnchors())
	wantReject(t, rejectedError(answer.Reject, conn.GetTranscript(), roots), pbca.HandshakeRejectCode_REJECT_CERT_NOT_CURRENT, RejectCredential)
	if err := e.handshake(fresh); err != nil {
		t.Fatalf("re-enrolled certificate rejected after the racing renewal: %v", err)
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}
