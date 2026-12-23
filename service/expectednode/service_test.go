package expectednode

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"errors"
	"log/slog"
	"maps"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/on-keyday/kscale/ca"
	"github.com/on-keyday/kscale/ca/storage"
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

func retire(s *Service, cn string, force bool) error {
	r, err := s.Retire(context.Background(), &pbaccess.ResourceExpectedNodeActionRetireArgsDTO{CommonName: cn, Force: force})
	if err == nil && !r.CertificateRevoked {
		return errors.New("retire succeeded without saying that it revoked")
	}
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
	return &Service{Handlers: New(), Domain: testDomain, Logger: slog.Default(),
		RevokeCertificate: e.ca.RevokeCertificate, CertificateNames: e.ca.ListCommonNames,
		Connected: func(string) bool { return false }}
}

// A delete leaves the node's certificate as it is, which Undeclared tells. After the
// retire it neither connects nor renews, the node's connections are closed, and the node
// comes back with a new token.
func TestRetireEndsTheCertificate(t *testing.T) {
	e := newCAEnv(t)
	s := e.service()
	declare(t, s, node1)
	declare(t, s, node2)
	gone, stays := e.enroll(node1, time.Hour), e.enroll(node2, time.Hour)
	cert, err := x509.ParseCertificate(gone.SelfCert)
	if err != nil {
		t.Fatal(err)
	}
	closed := make(chan string, 1)
	defer e.ca.NewSessionGuard(slog.Default()).Track(cert, func(reason string) { closed <- reason })()

	if err := del(s, node1, 0); err != nil {
		t.Fatal(err)
	}
	if err := e.connect(gone); err != nil || len(closed) != 0 {
		t.Fatalf("the delete touched the certificate: connect %v, connections closed %d", err, len(closed))
	}
	if got, err := s.Undeclared(); err != nil || !slices.Equal(got, []string{node1}) {
		t.Errorf("undeclared after the delete = %v, %v", got, err)
	}
	if err := retire(s, node1, false); err != nil {
		t.Fatal(err)
	}
	if len(closed) != 1 {
		t.Error("the node's connection is still up after the retire")
	}
	if e.connect(gone) == nil {
		t.Error("the retired node connected")
	}
	if e.renew(node1, gone) == nil {
		t.Error("the retired node renewed its certificate")
	}
	if got, err := s.Undeclared(); err != nil || len(got) != 0 {
		t.Errorf("undeclared after the retire = %v, %v", got, err)
	}
	if err := e.renew(node2, stays); err != nil {
		t.Errorf("the other node cannot renew: %v", err)
	}
	if err := e.connect(e.enroll(node1, time.Hour)); err != nil {
		t.Errorf("the node enrolled again cannot connect: %v", err)
	}
}

// The same for a certificate that has expired but is within the renewal window.
func TestRetireEndsTheExpiredCertificate(t *testing.T) {
	e := newCAEnv(t)
	s := e.service()
	declare(t, s, node2)
	// The renewed certificate gets the same lifetime, less up to a second (NotAfter is in
	// whole seconds), and must still be valid when the client checks it.
	const lifetime = 3 * time.Second
	gone, stays := e.enroll(node1, lifetime), e.enroll(node2, lifetime)
	time.Sleep(lifetime + 100*time.Millisecond)
	if err := retire(s, node1, false); err != nil {
		t.Fatal(err)
	}
	if e.connect(stays) == nil {
		t.Fatal("the certificate has not expired: the test shows nothing")
	}
	if e.renew(node1, gone) == nil {
		t.Error("the retired node renewed its expired certificate")
	}
	if err := e.renew(node2, stays); err != nil {
		t.Errorf("the other node cannot renew its expired certificate: %v", err)
	}
}

// Every refusal leaves all certificates and entries, and says nothing was revoked.
func TestRetireRefusals(t *testing.T) {
	const admin = "admin.manager.ca.admin." + testDomain
	certs := map[string]bool{node1: true, node2: true, admin: true}
	var revokeErr error
	connected := map[string]bool{}
	s := &Service{Handlers: New(), Domain: testDomain, Logger: slog.Default(),
		Connected:        func(cn string) bool { return connected[cn] },
		CertificateNames: func() ([]string, error) { return slices.Collect(maps.Keys(certs)), nil },
		RevokeCertificate: func(cn string) error {
			if revokeErr != nil {
				return revokeErr
			}
			if !certs[cn] {
				return storage.ErrNotExist
			}
			delete(certs, cn)
			return nil
		}}
	declare(t, s, node2)
	connected[node1] = true
	for _, c := range []struct {
		name, cn string
		force    bool
	}{
		{"declared", node2, false},
		{"declared, forced", node2, true},
		{"connected", node1, false},
		{"no certificate", "s9.l4lb.dp.system." + testDomain, true},
		{"other case", strings.ToUpper(node1[:2]) + node1[2:], true},
		{"trailing dot", node1 + ".", true},
		{"short name", "s1", true},
		{"not a node", admin, true},
	} {
		if err := retire(s, c.cn, c.force); err == nil {
			t.Errorf("%s: succeeded", c.name)
		}
		if len(certs) != 3 || len(s.Desired()) != 1 {
			t.Fatalf("%s: left certificates %v, entries %v", c.name, certs, s.Desired())
		}
	}
	revokeErr = errors.New("disk")
	if err := retire(s, node1, true); !errors.Is(err, revokeErr) {
		t.Errorf("failed revoke: %v", err)
	}
	revokeErr = nil
	// node drain's entry is no declaration, and goes with the node.
	s.SetDrained(map[string]string{node1: "l4lb"}, "2026-01-02T03:04:05Z")
	if err := retire(s, node1, true); err != nil || certs[node1] {
		t.Errorf("connected, forced: err %v, certificate kept %v", err, certs[node1])
	}
	if all := s.Desired(); len(all) != 1 || all[0].CommonName != node2 {
		t.Errorf("entries after the retire: %v", all)
	}
}

// Delete and apply give a node back an unset run-state, without a revoke.
func TestDeleteAndApplyClearsTheRunState(t *testing.T) {
	s := &Service{Handlers: New(), Domain: testDomain, Logger: slog.Default(),
		RevokeCertificate: func(cn string) error { t.Errorf("revoked %s", cn); return nil }}
	declare(t, s, node1)
	s.SetDesiredRun(map[string]string{node1: "l4lb"}, "running")
	declare(t, s, node1)
	if n := s.Desired()[0]; n.DesiredRun != "running" || !n.Declared {
		t.Fatalf("applied again: %+v", n)
	}
	if err := del(s, node1, s.Desired()[0].Revision); err != nil {
		t.Fatal(err)
	}
	declare(t, s, node1)
	if n := s.Desired()[0]; n.DesiredRun != "" || n.RunGeneration != 0 {
		t.Errorf("deleted and applied: %+v", n)
	}
}

// Entries that only node start or drain made are no inventory: nothing is undeclared
// until apply writes one.
func TestUndeclaredNeedsAnInventory(t *testing.T) {
	const monitor = "monitor.manager.ca.admin." + testDomain
	s := &Service{Handlers: New(), Domain: testDomain, Logger: slog.Default(),
		CertificateNames: func() ([]string, error) { return []string{node1, node2, monitor}, nil }}
	check := func(when string, want ...string) {
		t.Helper()
		if got, err := s.Undeclared(); err != nil || !slices.Equal(got, want) {
			t.Errorf("%s: undeclared = %v, %v, want %v", when, got, err, want)
		}
	}
	check("empty")
	s.SetDesiredRun(map[string]string{node1: "l4lb"}, "running")
	s.SetDrained(map[string]string{node2: "l4lb"}, "2026-01-02T03:04:05Z")
	check("started and drained only")
	declare(t, s, node1)
	check("one applied", node2)
	raw, err := s.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Restore(raw); err != nil {
		t.Fatal(err)
	}
	check("restored", node2)
	// From before the declared field: an entry without a run-state came from apply.
	if err := s.Restore([]byte(`{"` + node1 + `":{"common_name":"` + node1 + `","revision":3}}`)); err != nil {
		t.Fatal(err)
	}
	check("old snapshot", node2)
}

// Without an inventory a name typed wrong would not be noticed: retire asks for force.
func TestRetireWithoutAnInventory(t *testing.T) {
	revoked := 0
	s := &Service{Handlers: New(), Domain: testDomain, Logger: slog.Default(),
		Connected:         func(string) bool { return false },
		RevokeCertificate: func(string) error { revoked++; return nil }}
	s.SetDesiredRun(map[string]string{node2: "l4lb"}, "running")
	if err := retire(s, node1, false); err == nil || revoked != 0 {
		t.Errorf("err %v, revoked %d", err, revoked)
	}
	if err := retire(s, node1, true); err != nil || revoked != 1 {
		t.Errorf("forced: err %v, revoked %d", err, revoked)
	}
}

// A revoke that took effect but failed to save the CA's state says that it took effect.
func TestRetireReportsAPartialRevoke(t *testing.T) {
	disk := errors.New("disk")
	s := &Service{Handlers: New(), Domain: testDomain, Logger: slog.Default(),
		Connected:         func(string) bool { return false },
		CertificateNames:  func() ([]string, error) { return []string{node2}, nil },
		RevokeCertificate: func(string) error { return disk }}
	declare(t, s, node2)
	if err := retire(s, node1, false); !errors.Is(err, disk) || !strings.Contains(err.Error(), "is revoked") {
		t.Errorf("err = %v", err)
	}
}
