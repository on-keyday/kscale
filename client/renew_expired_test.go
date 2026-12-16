package client

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/on-keyday/kscale/ca"
	"github.com/on-keyday/kscale/ca/storage"
	"github.com/on-keyday/objtrsf/objproto"
	"github.com/on-keyday/objtrsf/transport"
)

// expiredCA is a CA served over an in-memory pipe, with an expired-renew window of window
// (0 = off, the control plane's default) for every name.
type expiredCA struct {
	ca   *ca.CA
	sess objproto.Endpoint
}

func newExpiredCA(t *testing.T, window time.Duration) *expiredCA {
	t.Helper()
	dir := t.TempDir()
	secret := bytes.Repeat([]byte{7}, 32)
	stDir := filepath.Join(dir, "storage")
	if err := os.MkdirAll(stDir, 0o700); err != nil {
		t.Fatal(err)
	}
	st, err := storage.NewDirStorageWithOptions(stDir, time.Now, bytes.Clone(secret), storage.DirStorageOptions{ExpiredCertRetention: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	c, err := ca.NewSelfSignedCA(priv, "Test CA", st, filepath.Join(dir, "ca_state.dat"), bytes.Clone(secret))
	if err != nil {
		t.Fatal(err)
	}
	c.ExpiredRenewWindow = func(string, string) time.Duration { return window }
	c.RenewCertExp = func(string, string) time.Duration { return time.Hour }
	peer, self := transport.InMemoryPipeSession(slog.Default())
	go func() {
		for conn := range peer.GetNewActiveConnectionChannel() {
			_, _ = c.CAHandshake(context.Background(), slog.Default(), conn, "server", ca.EqualAppName, func(string) error { return nil })
			conn.Close()
		}
	}()
	return &expiredCA{ca: c, sess: self}
}

func testCID(t *testing.T) objproto.ConnectionID {
	t.Helper()
	cid, err := objproto.NewRandomConnectionID("mock", netip.MustParseAddrPort("192.0.2.1:8080"))
	if err != nil {
		t.Fatal(err)
	}
	return cid
}

func (e *expiredCA) token(t *testing.T, certExp time.Duration) []byte {
	t.Helper()
	tok, err := e.ca.GenerateBootstrapToken(time.Minute, "app", ".expired.test", certExp)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

// enrollExpired enrolls cn with a one-second certificate, saves it at path (as Enroll
// does), and waits until it has expired.
func (e *expiredCA) enrollExpired(t *testing.T, cn, path string) *ca.BootstrapInfo {
	t.Helper()
	boot, err := Enroll(context.Background(), e.sess, testCID(t), cn, e.token(t, time.Second), "app", path, ca.CAPinPolicy{})
	if err != nil {
		t.Fatalf("enroll: %v", err)
	}
	time.Sleep(time.Until(notAfter(t, boot)) + 100*time.Millisecond)
	return boot
}

func (e *expiredCA) handshake(t *testing.T, boot *ca.BootstrapInfo) error {
	t.Helper()
	conn, err := ca.HandshakeProtocol(context.Background(), e.sess, testCID(t), "client", "app", boot)
	if conn != nil {
		conn.Close()
	}
	return err
}

func notAfter(t *testing.T, boot *ca.BootstrapInfo) time.Time {
	t.Helper()
	c, err := x509.ParseCertificate(boot.SelfCert)
	if err != nil {
		t.Fatal(err)
	}
	return c.NotAfter
}

func savedCert(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	b, err := ca.LoadCertInfo(data)
	if err != nil {
		t.Fatal(err)
	}
	return b.SelfCert
}

// The control plane accepts the expired certificate for renewal: Enroll renews it with
// itself, without a token, saves the result, and the result connects.
func TestEnrollRenewsExpiredCachedCert(t *testing.T) {
	e := newExpiredCA(t, time.Hour)
	path := filepath.Join(t.TempDir(), "client.app.boot")
	old := e.enrollExpired(t, "n1.expired.test", path)
	if err := e.handshake(t, old); err == nil {
		t.Fatal("expired certificate passed the client handshake")
	}
	got, err := Enroll(context.Background(), e.sess, testCID(t), "n1.expired.test", nil, "app", path, ca.CAPinPolicy{})
	if err != nil {
		t.Fatalf("Enroll with an expired cached cert: %v", err)
	}
	if bytes.Equal(got.SelfCert, old.SelfCert) {
		t.Fatal("Enroll returned the expired certificate")
	}
	if !notAfter(t, got).After(time.Now()) {
		t.Fatal("renewed certificate already expired")
	}
	if !bytes.Equal(savedCert(t, path), got.SelfCert) {
		t.Fatal("renewed certificate not saved")
	}
	if err := e.handshake(t, got); err != nil {
		t.Fatalf("handshake with the renewed certificate: %v", err)
	}
}

// With the window off the renewal is refused: without a token Enroll returns the cached
// certificate as before (the handshake is then refused); with one it enrolls afresh.
func TestEnrollExpiredWindowOff(t *testing.T) {
	e := newExpiredCA(t, 0)
	path := filepath.Join(t.TempDir(), "client.app.boot")
	const cn = "n2.expired.test"
	old := e.enrollExpired(t, cn, path)

	got, err := Enroll(context.Background(), e.sess, testCID(t), cn, nil, "app", path, ca.CAPinPolicy{})
	if err != nil {
		t.Fatalf("Enroll without a token: %v", err)
	}
	if !bytes.Equal(got.SelfCert, old.SelfCert) || !bytes.Equal(savedCert(t, path), old.SelfCert) {
		t.Fatal("refused renewal changed the cached certificate")
	}

	got, err = Enroll(context.Background(), e.sess, testCID(t), cn, e.token(t, time.Hour), "app", path, ca.CAPinPolicy{})
	if err != nil {
		t.Fatalf("Enroll with a token after a refused renewal: %v", err)
	}
	if bytes.Equal(got.SelfCert, old.SelfCert) || !bytes.Equal(savedCert(t, path), got.SelfCert) {
		t.Fatal("token did not enroll afresh")
	}
	if err := e.handshake(t, got); err != nil {
		t.Fatalf("handshake with the re-enrolled certificate: %v", err)
	}
}

// Two renewals that start from the same certificate: the second returns what the first
// saved instead of renewing again. Renewing again would leave the CA knowing only the
// second result and the starting certificate, and the first result refused.
func TestRenewAndSaveKeepsSavedSuccessor(t *testing.T) {
	e := newExpiredCA(t, time.Hour)
	path := filepath.Join(t.TempDir(), "client.app.boot")
	const cn = "n3.expired.test"
	old := e.enrollExpired(t, cn, path)

	first, renewed, err := RenewAndSave(context.Background(), e.sess, testCID(t), cn, "app", path, old)
	if err != nil || !renewed {
		t.Fatalf("first renewal: renewed=%v err=%v", renewed, err)
	}
	second, renewed, err := RenewAndSave(context.Background(), e.sess, testCID(t), cn, "app", path, old)
	if err != nil {
		t.Fatalf("second renewal: %v", err)
	}
	if err := e.handshake(t, first); err != nil {
		t.Fatalf("handshake with the first renewal's certificate: %v", err)
	}
	if renewed || !bytes.Equal(second.SelfCert, first.SelfCert) {
		t.Fatalf("second renewal from the same certificate renewed again (renewed=%v)", renewed)
	}
}

// A reconnect path holding an expired certificate renews it before connecting and holds
// the result; an unexpired one is left alone.
func TestBootHolderRenewIfExpired(t *testing.T) {
	e := newExpiredCA(t, time.Hour)
	path := filepath.Join(t.TempDir(), "client.app.boot")
	const cn = "n4.expired.test"
	old := e.enrollExpired(t, cn, path)
	h := NewBootHolder(old)

	got, err := h.RenewIfExpired(context.Background(), e.sess, testCID(t), cn, "app", path)
	if err != nil {
		t.Fatalf("RenewIfExpired: %v", err)
	}
	if bytes.Equal(got.SelfCert, old.SelfCert) || h.Get() != got {
		t.Fatal("expired certificate not renewed and held")
	}
	if err := e.handshake(t, got); err != nil {
		t.Fatalf("handshake with the renewed certificate: %v", err)
	}
	again, err := h.RenewIfExpired(context.Background(), e.sess, testCID(t), cn, "app", path)
	if err != nil || again != got {
		t.Fatalf("unexpired certificate renewed again (err=%v)", err)
	}
}
