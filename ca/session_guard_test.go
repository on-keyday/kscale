package ca

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/on-keyday/kscale/ca/storage"
	"github.com/on-keyday/kscale/ca/storage/index"
	"github.com/on-keyday/objtrsf/objproto"
	"github.com/on-keyday/objtrsf/trsf"
	"github.com/on-keyday/objtrsf/trsf/wire"
)

// guardEnv is graceEnv whose server keeps each authenticated connection open and tracks it
// in a SessionGuard, as the control plane does.
type guardEnv struct {
	*graceEnv
	guard    *SessionGuard
	admitted chan admittedConn
}

type admittedConn struct {
	cn     string
	conn   objproto.Connection
	reason chan string
}

func newGuardEnv(t *testing.T) *guardEnv {
	t.Helper()
	g := newGraceEnv(t)
	e := &guardEnv{graceEnv: g, guard: g.ca.NewSessionGuard(slog.Default()), admitted: make(chan admittedConn, 16)}
	serve := func(conn objproto.Connection) {
		res, err := g.ca.CAHandshake(context.Background(), slog.Default(), conn, "server", EqualAppName, func(string) error { return nil })
		if err != nil || res.OneShot() {
			conn.Close()
			return
		}
		reason := make(chan string, 1)
		release := e.guard.Track(res.Certificate, func(r string) {
			reason <- r
			_ = trsf.SendCloseBody(conn, wire.CloseStatus_Failed, []byte(r))
			conn.Close()
		})
		go func() { <-conn.Done(); release() }()
		e.admitted <- admittedConn{cn: res.CommonName, conn: conn, reason: reason}
	}
	g.server.Store(&serve)
	return e
}

// connect authenticates with boot and returns the server's side of the connection. The
// client's side is closed when the test ends.
func (e *guardEnv) connect(t *testing.T, boot *BootstrapInfo) admittedConn {
	t.Helper()
	conn, err := HandshakeProtocol(context.Background(), e.sess, mustCID(), "client", "app", boot)
	if err != nil {
		t.Fatalf("handshake: %v", err)
	}
	t.Cleanup(func() { conn.Close() })
	select {
	case a := <-e.admitted:
		return a
	case <-time.After(5 * time.Second):
		t.Fatal("server never admitted the connection")
	}
	return admittedConn{}
}

func closedWith(t *testing.T, a admittedConn, want string) {
	t.Helper()
	select {
	case <-a.conn.Done():
	case <-time.After(5 * time.Second):
		t.Fatalf("connection of %s still open", a.cn)
	}
	select {
	case got := <-a.reason:
		if got != want {
			t.Fatalf("connection of %s closed for %q, want %q", a.cn, got, want)
		}
	default:
		t.Fatalf("connection of %s closed, but not by the guard", a.cn)
	}
}

func stillOpen(t *testing.T, a admittedConn) {
	t.Helper()
	select {
	case <-a.conn.Done():
		t.Fatalf("connection of %s closed", a.cn)
	default:
	}
}

func TestSessionGuardRevokeClosesOnlyThatName(t *testing.T) {
	e := newGuardEnv(t)
	bootA := e.enroll(t, "a.grace.test", time.Hour)
	bootB := e.enroll(t, "b.grace.test", time.Hour)
	a1 := e.connect(t, bootA)
	a2 := e.connect(t, bootA)
	b := e.connect(t, bootB)
	if n := e.guard.Tracked("a.grace.test"); n != 2 {
		t.Fatalf("tracked %d connections of a, want 2", n)
	}

	if err := e.ca.RevokeCertificate("a.grace.test"); err != nil {
		t.Fatal(err)
	}
	// Closed by the time RevokeCertificate returns: no sweep involved.
	closedWith(t, a1, SessionClosedRevoked)
	closedWith(t, a2, SessionClosedRevoked)
	stillOpen(t, b)
	if n := e.guard.Sweep(); n != 0 {
		t.Fatalf("sweep closed %d more connections", n)
	}
	stillOpen(t, b)
	if n := e.guard.Tracked("a.grace.test"); n != 0 {
		t.Fatalf("still tracking %d connections of a revoked name", n)
	}
}

func TestSessionGuardClosesAtNotAfter(t *testing.T) {
	e := newGuardEnv(t)
	boot := e.enroll(t, "a.grace.test", time.Hour)
	other := e.enroll(t, "b.grace.test", 3*time.Hour)
	a := e.connect(t, boot)
	b := e.connect(t, other)
	notAfter := parse(t, boot.SelfCert).NotAfter

	e.skew.Store(int64(time.Until(notAfter) - time.Minute))
	if n := e.guard.Sweep(); n != 0 {
		t.Fatalf("sweep before NotAfter closed %d connections", n)
	}
	stillOpen(t, a)

	e.skew.Store(int64(time.Until(notAfter) + time.Second))
	if n := e.guard.Sweep(); n != 1 {
		t.Fatalf("sweep past NotAfter closed %d connections, want 1", n)
	}
	closedWith(t, a, SessionClosedExpired)
	stillOpen(t, b)
}

// A connection made with a certificate that is then renewed stays up: through the renewal,
// through the new certificate's first use (which retires the previous serial), and through
// a second renewal. It ends at its own certificate's NotAfter.
func TestSessionGuardKeepsConnectionAcrossRenewals(t *testing.T) {
	e := newGuardEnv(t)
	boot := e.enroll(t, "a.grace.test", time.Hour)
	main := e.connect(t, boot)

	// Renew two minutes later on the CA's clock (within CertBackdate, so the client takes
	// the new certificate), so the renewed certificate ends after boot's.
	e.skew.Store(int64(2 * time.Minute))
	renewed, err := e.renew("a.grace.test", boot)
	if err != nil {
		t.Fatal(err)
	}
	e.guard.Sweep()
	stillOpen(t, main)

	fresh := e.connect(t, renewed) // retires boot's serial
	e.guard.Sweep()
	stillOpen(t, main)
	stillOpen(t, fresh)
	if err := e.handshake(boot); err == nil {
		t.Fatal("the replaced certificate still opens new connections")
	}

	if _, err := e.renew("a.grace.test", renewed); err != nil {
		t.Fatal(err)
	}
	e.guard.Sweep()
	stillOpen(t, main)
	stillOpen(t, fresh)

	e.skew.Store(int64(time.Until(parse(t, boot.SelfCert).NotAfter) + time.Second))
	e.guard.Sweep()
	closedWith(t, main, SessionClosedExpired)
	stillOpen(t, fresh) // renewed later, so its NotAfter is later
}

// A revoke that runs after the handshake checked the certificate but before the connection
// is tracked finds nothing to close; Track's own check must.
func TestSessionGuardTrackAfterRevoke(t *testing.T) {
	e := newGuardEnv(t)
	boot := e.enroll(t, "a.grace.test", time.Hour)
	cert := parse(t, boot.SelfCert)
	if err := e.ca.RevokeCertificate("a.grace.test"); err != nil {
		t.Fatal(err)
	}
	var got string
	release := e.guard.Track(cert, func(r string) { got = r })
	defer release()
	if got != SessionClosedRevoked {
		t.Fatalf("Track of a revoked certificate: close reason %q", got)
	}
	if n := e.guard.Tracked("a.grace.test"); n != 0 {
		t.Fatalf("still tracking %d connections", n)
	}
}

// DeleteExpired prunes a name's certificate without RevokeCertificate; the sweep notices.
func TestSessionGuardSweepClosesNameGoneFromIndex(t *testing.T) {
	e := newGuardEnv(t)
	boot := e.enroll(t, "a.grace.test", time.Hour)
	a := e.connect(t, boot)
	e.ca.caLock.Lock()
	err := e.ca.storage.DeleteCertificate(e.ca.mgrID, "a.grace.test")
	e.ca.caLock.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	stillOpen(t, a)
	if n := e.guard.Sweep(); n != 1 {
		t.Fatalf("sweep closed %d connections, want 1", n)
	}
	closedWith(t, a, SessionClosedRevoked)
}

// readErrorStorage makes the index read of one name fail with a storage error that is not
// "not found" (an I/O failure, too many open files). Every other name, and every other call
// of this storage, behaves as the real one.
type readErrorStorage struct {
	storage.CertificateStorage
	cn  string
	err error
}

func (s *readErrorStorage) GetCertificateRawIndex(id storage.ManagerID, name string) (*index.CertIndex, error) {
	if name == s.cn {
		return nil, s.err
	}
	return s.CertificateStorage.GetCertificateRawIndex(id, name)
}

// warnNames collects the common_name of every warning a guard logs.
type warnNames struct {
	mu    sync.Mutex
	names []string
}

func (w *warnNames) Enabled(context.Context, slog.Level) bool { return true }

func (w *warnNames) Handle(_ context.Context, r slog.Record) error {
	if r.Level < slog.LevelWarn {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	r.Attrs(func(a slog.Attr) bool {
		if a.Key == "common_name" {
			w.names = append(w.names, a.Value.String())
		}
		return true
	})
	return nil
}

func (w *warnNames) WithAttrs([]slog.Attr) slog.Handler { return w }
func (w *warnNames) WithGroup(string) slog.Handler      { return w }

func (w *warnNames) count(name string) int {
	w.mu.Lock()
	defer w.mu.Unlock()
	n := 0
	for _, got := range w.names {
		if got == name {
			n++
		}
	}
	return n
}

// An index read that failed for some reason other than the name being absent proves nothing
// about the name: the sweep leaves its connections up and warns once for that name. A name
// the index really reports absent is still closed by the same sweep.
func TestSessionGuardSweepIgnoresIndexReadError(t *testing.T) {
	e := newGuardEnv(t)
	bad := e.enroll(t, "a.grace.test", time.Hour)
	gone := e.enroll(t, "b.grace.test", time.Hour)
	a1 := e.connect(t, bad)
	a2 := e.connect(t, bad)
	b := e.connect(t, gone)
	warns := &warnNames{}
	e.guard.logger = slog.New(warns)

	readErr := errors.New("index read failed: too many open files")
	e.ca.caLock.Lock()
	e.ca.storage = &readErrorStorage{CertificateStorage: e.ca.storage, cn: "a.grace.test", err: readErr}
	err := e.ca.storage.DeleteCertificate(e.ca.mgrID, "b.grace.test")
	e.ca.caLock.Unlock()
	if err != nil {
		t.Fatal(err)
	}

	stillOpen(t, b) // the sweep that finds it gone has not run yet
	if n := e.guard.Sweep(); n != 1 {
		t.Fatalf("sweep closed %d connections, want 1: only the name the index reports absent", n)
	}
	closedWith(t, b, SessionClosedRevoked)
	stillOpen(t, a1)
	stillOpen(t, a2)
	if n := e.guard.Tracked("a.grace.test"); n != 2 {
		t.Fatalf("tracking %d connections of the name whose index read failed, want 2", n)
	}
	if n := warns.count("a.grace.test"); n != 1 {
		t.Fatalf("sweep warned %d times for the unreadable name, want once for the name, not once per connection", n)
	}
}
