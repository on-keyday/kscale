package alert

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/on-keyday/kscale/access"
	"github.com/on-keyday/kscale/ca"
	"github.com/on-keyday/kscale/ca/storage"
	"github.com/on-keyday/kscale/client"
	"github.com/on-keyday/kscale/dpbroker"
	"github.com/on-keyday/kscale/peer"
	"github.com/on-keyday/kscale/reconcile"
	"github.com/on-keyday/kscale/service/stats"
	"github.com/on-keyday/objtrsf/objproto"
	"github.com/on-keyday/objtrsf/transport"
	"github.com/on-keyday/objtrsf/trsf"
)

const certTestNode = "s1.l4lb.dp.system.alert.test"

// certEnv is a CA that answers handshakes, and an evaluator that sees certTestNode
// connected.
type certEnv struct {
	ca   *ca.CA
	sess objproto.Endpoint
	eval *Evaluator
}

type certConn struct {
	objproto.Connection
	done chan struct{}
}

func (c *certConn) ConnectionID() objproto.ConnectionID {
	return objproto.NewConnectionID("test", netip.AddrPort{}, 0)
}
func (c *certConn) Done() <-chan struct{} { return c.done }

type certClient struct{ conn *certConn }

func (c certClient) Connection() objproto.Connection { return c.conn }
func (c certClient) Streams() trsf.Multiplexer       { return nil }

func newCertEnv(t *testing.T) *certEnv {
	t.Helper()
	dir := t.TempDir()
	secret := bytes.Repeat([]byte{7}, 32)
	stDir := filepath.Join(dir, "storage")
	if err := os.MkdirAll(stDir, 0o700); err != nil {
		t.Fatal(err)
	}
	st, err := storage.NewDirStorage(stDir, time.Now, bytes.Clone(secret))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	c, err := ca.NewSelfSignedCA(priv, "Test CA", st, filepath.Join(dir, "ca_state.dat"), bytes.Clone(secret))
	if err != nil {
		t.Fatal(err)
	}
	server, self := transport.InMemoryPipeSession(slog.Default())
	go func() {
		for conn := range server.GetNewActiveConnectionChannel() {
			_, _ = c.CAHandshake(context.Background(), slog.Default(), conn, "server", ca.EqualAppName, func(string) error { return nil })
			conn.Close()
		}
	}()
	fc := &certConn{done: make(chan struct{})}
	t.Cleanup(func() { close(fc.done) })
	b := dpbroker.New()
	b.Add("l4lb", peer.NewPeer(certClient{fc}, access.NewContextCollector().CollectUser(access.NewUserContext(access.NewRootAuthority(certTestNode), nil))))
	return &certEnv{ca: c, sess: self, eval: &Evaluator{
		Broker: b, Stat: stats.NewCache(), Reconcile: reconcile.NewStatus(), CA: c,
		Logger: slog.Default(), CertExpiryWarn: 8 * time.Hour,
	}}
}

func (e *certEnv) cid(t *testing.T) objproto.ConnectionID {
	t.Helper()
	cid, err := objproto.NewRandomConnectionID("mock", netip.MustParseAddrPort("192.0.2.1:8080"))
	if err != nil {
		t.Fatal(err)
	}
	return cid
}

func (e *certEnv) enroll(t *testing.T, validity time.Duration) *ca.BootstrapInfo {
	t.Helper()
	token, err := e.ca.GenerateBootstrapToken(time.Minute, "app", ".alert.test", validity)
	if err != nil {
		t.Fatal(err)
	}
	boot, err := ca.BootstrapProtocol(context.Background(), e.cid(t), e.sess, "ed25519", certTestNode, token, "app", ca.CAPinPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	return boot
}

func (e *certEnv) connect(t *testing.T, boot *ca.BootstrapInfo) {
	t.Helper()
	conn, err := ca.HandshakeProtocol(context.Background(), e.sess, e.cid(t), "client", "app", boot)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
}

// renewUnsaved runs an agent's renewal where the renewed certificate cannot be saved:
// savePath is a directory, which the rename at the end of the save cannot replace. The
// agent goes on with boot.
func (e *certEnv) renewUnsaved(t *testing.T, boot *ca.BootstrapInfo, savePath string) {
	t.Helper()
	_, _, err := client.RenewAndSave(context.Background(), e.sess, e.cid(t), certTestNode, "app", savePath, boot)
	if err == nil || !strings.Contains(err.Error(), "save") {
		t.Fatalf("renewal: %v, want a failed save", err)
	}
}

func bootNotAfter(t *testing.T, boot *ca.BootstrapInfo) time.Time {
	t.Helper()
	c, err := x509.ParseCertificate(boot.SelfCert)
	if err != nil {
		t.Fatal(err)
	}
	return c.NotAfter
}

// A node that cannot save its renewed certificates goes on with the one it has. The CA's
// latest certificate for it is always fresh; the one it holds is what runs out.
func TestCertExpiringFollowsTheCertificateTheNodeHolds(t *testing.T) {
	e := newCertEnv(t)
	held := e.enroll(t, 24*time.Hour)
	e.ca.RenewCertExp = func(string, string) time.Duration { return 168 * time.Hour }
	e.connect(t, held)
	dir := t.TempDir()
	for range 3 {
		e.renewUnsaved(t, held, dir)
	}
	expiry := bootNotAfter(t, held)
	k := key("cert_expiring", certTestNode)
	if a, ok := e.eval.evaluate(expiry.Add(-9 * time.Hour))[k]; ok {
		t.Fatalf("before the window: %+v", a)
	}
	if a := e.eval.evaluate(expiry.Add(-7 * time.Hour))[k]; a.Severity != SevWarning {
		t.Fatalf("7h before the held certificate expires: %+v, want a warning", a)
	}
	if a := e.eval.evaluate(expiry.Add(-time.Hour))[k]; a.Severity != SevCritical {
		t.Fatalf("1h before the held certificate expires: %+v, want critical", a)
	}
}

// cert_not_adopted fires with its reason from the second renewed certificate that the node
// did not take into use, and ends when the node presents a new one.
func TestCertNotAdopted(t *testing.T) {
	e := newCertEnv(t)
	held := e.enroll(t, 24*time.Hour)
	k := key(KindCertNotAdopted, certTestNode)
	dir := t.TempDir()
	fires := func() (Alert, bool) {
		a, ok := e.eval.evaluate(time.Now())[k]
		return a, ok
	}
	e.renewUnsaved(t, held, dir)
	e.connect(t, held)
	e.connect(t, held) // reconnects do not count: it is the same lost certificate
	if a, ok := fires(); ok {
		t.Fatalf("after one lost renewal: %+v", a)
	}
	e.renewUnsaved(t, held, dir)
	e.renewUnsaved(t, held, dir)
	a, ok := fires()
	if !ok || a.Severity != SevWarning || !strings.Contains(a.Message, "could not save") {
		t.Fatalf("after two: %+v", a)
	}
	renewed, _, err := client.RenewAndSave(context.Background(), e.sess, e.cid(t), certTestNode, "app", filepath.Join(dir, "cert"), held)
	if err != nil {
		t.Fatal(err)
	}
	e.connect(t, renewed)
	if a, ok := fires(); ok {
		t.Fatalf("after the new certificate was presented: %+v", a)
	}
}

// A node that takes each renewed certificate into use raises nothing, and one that has
// presented none is judged by the certificate the CA issued.
func TestHealthyAndUnseenNodeCertificates(t *testing.T) {
	e := newCertEnv(t)
	boot := e.enroll(t, 24*time.Hour)
	issued := bootNotAfter(t, boot)
	if got := e.eval.evaluate(time.Now()); len(got) != 0 {
		t.Fatalf("nothing presented yet: %+v", got)
	}
	if _, ok := e.eval.evaluate(issued.Add(-7 * time.Hour))[key(KindCertExpiring, certTestNode)]; !ok {
		t.Fatal("nothing presented yet: no alert 7h before the issued certificate expires")
	}
	// From here on the node renews to a longer lifetime. The first renewal presents the
	// certificate it replaces, which must not count as the one the node holds.
	e.ca.RenewCertExp = func(string, string) time.Duration { return 168 * time.Hour }
	path := filepath.Join(t.TempDir(), "cert")
	for i := range 4 {
		var err error
		if i > 0 {
			e.connect(t, boot)
		}
		if boot, _, err = client.RenewAndSave(context.Background(), e.sess, e.cid(t), certTestNode, "app", path, boot); err != nil {
			t.Fatal(err)
		}
		if got := e.eval.evaluate(issued.Add(-time.Hour)); len(got) != 0 {
			t.Fatalf("healthy node, renewal %d, 1h before its first certificate expires: %+v", i, got)
		}
	}
}
