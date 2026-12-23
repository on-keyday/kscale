package expectednode

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"errors"
	"log/slog"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/on-keyday/kscale/ca"
	"github.com/on-keyday/kscale/ca/storage"
	"github.com/on-keyday/kscale/desiredstate"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/objtrsf/objproto"
	"github.com/on-keyday/objtrsf/transport"
)

const (
	testDomain = "kscale.test"
	node1      = "s1.l4lb.dp.system." + testDomain
	node2      = "s2.l4lb.dp.system." + testDomain
)

func del(s *Service, cn string, rev uint64) error {
	_, err := s.Delete(context.Background(), &pbaccess.ResourceExpectedNodeActionDeleteArgsDTO{CommonName: cn, ExpectRevision: rev})
	return err
}

func declare(t *testing.T, s *Service, cn string) uint64 {
	t.Helper()
	r, err := s.Apply(context.Background(), &pbaccess.ResourceExpectedNodeActionApplyArgsDTO{CommonName: cn, DpType: "l4lb"})
	if err != nil {
		t.Fatal(err)
	}
	return r.Revision
}

// caEnv is a real CA served over an in-memory endpoint.
type caEnv struct {
	t    *testing.T
	ca   *ca.CA
	sess objproto.Endpoint
}

func newCAEnv(t *testing.T) *caEnv {
	t.Helper()
	dir := t.TempDir()
	secret := func() []byte { return []byte(strings.Repeat("k", 32)) } // each user may wipe its copy
	st, err := storage.NewDirStorageWithOptions(dir, time.Now, secret(), storage.DirStorageOptions{ExpiredCertRetention: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	c, err := ca.NewSelfSignedCA(key, "Test CA", st, filepath.Join(t.TempDir(), "ca_state.dat"), secret())
	if err != nil {
		t.Fatal(err)
	}
	c.ExpiredRenewWindow = func(string, string) time.Duration { return time.Hour }
	server, client := transport.InMemoryPipeSession(slog.Default())
	go func() {
		for conn := range server.GetNewActiveConnectionChannel() {
			_, _ = c.CAHandshake(context.Background(), slog.Default(), conn, "server", ca.EqualAppName, func(string) error { return nil })
			conn.Close()
		}
	}()
	return &caEnv{t: t, ca: c, sess: client}
}

func (e *caEnv) cid() objproto.ConnectionID {
	e.t.Helper()
	cid, err := objproto.NewRandomConnectionID("mock", netip.MustParseAddrPort("192.0.2.1:8080"))
	if err != nil {
		e.t.Fatal(err)
	}
	return cid
}

func (e *caEnv) enroll(cn string, lifetime time.Duration) *ca.BootstrapInfo {
	e.t.Helper()
	token, err := e.ca.GenerateBootstrapToken(time.Minute, "l4lb", ".l4lb.dp.system."+testDomain, lifetime)
	if err != nil {
		e.t.Fatal(err)
	}
	boot, err := ca.BootstrapProtocol(context.Background(), e.cid(), e.sess, "ed25519", cn, token, "l4lb", ca.CAPinPolicy{})
	if err != nil {
		e.t.Fatalf("enroll %s: %v", cn, err)
	}
	return boot
}

func (e *caEnv) renew(cn string, boot *ca.BootstrapInfo) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err := ca.UpdateCertProtocol(ctx, e.sess, e.cid(), cn, "l4lb", boot)
	return err
}

func (e *caEnv) connect(boot *ca.BootstrapInfo) error {
	conn, err := ca.HandshakeProtocol(context.Background(), e.sess, e.cid(), "client", "l4lb", boot)
	if conn != nil {
		conn.Close()
	}
	return err
}

func (e *caEnv) service() *Service {
	return &Service{Handlers: New(), Domain: testDomain, RevokeCertificate: e.ca.RevokeCertificate, Logger: slog.Default()}
}

// After the delete the node's certificate neither connects nor renews, its open
// connections are closed, and it comes back with a new token.
func TestDeleteEndsTheCertificate(t *testing.T) {
	e := newCAEnv(t)
	s := e.service()
	declare(t, s, node1)
	declare(t, s, node2)
	gone, stays := e.enroll(node1, time.Hour), e.enroll(node2, time.Hour)
	if err := e.connect(gone); err != nil {
		t.Fatalf("connect before the delete: %v", err)
	}
	cert, err := x509.ParseCertificate(gone.SelfCert)
	if err != nil {
		t.Fatal(err)
	}
	closed := make(chan string, 1)
	defer e.ca.NewSessionGuard(slog.Default()).Track(cert, func(reason string) { closed <- reason })()

	if err := del(s, node1, 0); err != nil {
		t.Fatal(err)
	}
	select {
	case <-closed:
	default:
		t.Error("the node's connection is still up after the delete")
	}
	if e.connect(gone) == nil {
		t.Error("the deleted node connected")
	}
	if e.renew(node1, gone) == nil {
		t.Error("the deleted node renewed its certificate")
	}
	if err := e.renew(node2, stays); err != nil {
		t.Errorf("the other node cannot renew: %v", err)
	}
	if err := e.connect(e.enroll(node1, time.Hour)); err != nil {
		t.Errorf("the node enrolled again cannot connect: %v", err)
	}
}

// The same for a certificate that has expired but is within the renewal window.
func TestDeleteEndsTheExpiredCertificate(t *testing.T) {
	e := newCAEnv(t)
	s := e.service()
	declare(t, s, node1)
	declare(t, s, node2)
	gone, stays := e.enroll(node1, time.Second), e.enroll(node2, time.Second)
	time.Sleep(2100 * time.Millisecond)
	if err := del(s, node1, 0); err != nil {
		t.Fatal(err)
	}
	if e.connect(stays) == nil {
		t.Fatal("the certificate has not expired: the test shows nothing")
	}
	if e.renew(node1, gone) == nil {
		t.Error("the deleted node renewed its expired certificate")
	}
	if err := e.renew(node2, stays); err != nil {
		t.Errorf("the other node cannot renew its expired certificate: %v", err)
	}
}

func TestDeleteRevokes(t *testing.T) {
	const admin = "admin.manager.ca.admin." + testDomain
	var revoked []string
	certs := map[string]bool{node1: true, admin: true}
	fail := errors.New("disk")
	var revokeErr error
	s := &Service{Handlers: New(), Domain: testDomain, Logger: slog.Default(), RevokeCertificate: func(cn string) error {
		if revokeErr != nil {
			return revokeErr
		}
		if !certs[cn] {
			return storage.ErrNotExist
		}
		delete(certs, cn)
		revoked = append(revoked, cn)
		return nil
	}}

	// A delete refused for its revision revokes nothing.
	rev := declare(t, s, node1)
	if err := del(s, node1, rev+1); !desiredstate.IsConflict(err) || len(revoked) != 0 {
		t.Fatalf("stale delete: err %v, revoked %v", err, revoked)
	}
	// A failed revoke is reported and leaves the entry, so the same delete finishes it.
	revokeErr = fail
	if err := del(s, node1, rev); !errors.Is(err, fail) || len(s.Desired()) != 1 {
		t.Fatalf("failed revoke: err %v, left %v", err, s.Desired())
	}
	revokeErr = nil
	if err := del(s, node1, rev); err != nil || !slices.Equal(revoked, []string{node1}) {
		t.Fatalf("retry: err %v, revoked %v", err, revoked)
	}
	// Connected without a declaration.
	certs[node1] = true
	if err := del(s, node1, 0); err != nil || certs[node1] {
		t.Errorf("undeclared node: err %v, certificate kept %v", err, certs[node1])
	}
	// Nothing left under the name.
	if err := del(s, node1, 0); err == nil {
		t.Error("deleting a name with no declaration and no certificate succeeded")
	}
	// Declared, never enrolled.
	declare(t, s, node2)
	if err := del(s, node2, 0); err != nil {
		t.Errorf("node without a certificate: %v", err)
	}
	// Not a node's name: the entry goes, the certificate stays.
	declare(t, s, admin)
	if err := del(s, admin, 0); err != nil || !certs[admin] || len(s.Desired()) != 0 {
		t.Errorf("admin: err %v, certificate kept %v, left %v", err, certs[admin], s.Desired())
	}
	if err := del(s, admin, 0); err == nil || !certs[admin] {
		t.Errorf("undeclared admin: err %v, certificate kept %v", err, certs[admin])
	}
}

// The entry, and with it the node's maintenance state, goes only when the node is cut
// off and out of the connected ones.
func TestDeleteRemovesTheEntryLast(t *testing.T) {
	var revoked bool
	polls := 0
	s := &Service{Handlers: New(), Domain: testDomain, Logger: slog.Default(),
		RevokeCertificate: func(string) error { revoked = true; return nil },
		Connected:         func(string) bool { polls++; return polls < 3 },
	}
	declare(t, s, node1)
	s.SetDrained(map[string]string{node1: "l4lb"}, "2026-01-02T03:04:05Z")
	notified := 0
	s.OnChange(func() {
		notified++
		if !revoked || polls != 3 {
			t.Errorf("entry removed with revoked=%v after %d polls", revoked, polls)
		}
	})
	if err := del(s, node1, 0); err != nil || notified != 1 {
		t.Fatalf("err %v, notified %d", err, notified)
	}
}
