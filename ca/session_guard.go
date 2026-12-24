package ca

import (
	"context"
	"crypto/x509"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/on-keyday/kscale/ca/storage"
)

// SessionGuard closes connections whose certificate stopped being valid after the
// handshake that admitted them.
//
// CAHandshake checks a certificate once, when the connection is made. A control-plane
// connection then lasts as long as the client keeps it up, so without the guard a revoked
// certificate kept every connection it had already made (RPC, the reconcile pushes, the
// exec relay), and a certificate that expired went on serving its connection until the
// client happened to reconnect, which hid the expiry until then.
//
// The server tracks each connection it admits (Track) with the certificate it presented.
// The guard closes it when:
//   - its name is revoked (RevokeCertificate, or DeleteCertificate for the CA's own
//     names): at once, before the revoking call returns;
//   - its name has no certificate in the index any more for another reason, or the
//     certificate it presented is past its NotAfter on the CA's clock: at the next Sweep
//     (Run sweeps every interval).
//
// A renewal does not close anything. The client renews on a separate connection and goes
// on using its existing connections with the certificate it made them with; the index then
// holds a newer certificate for the same name. Matching certificates here, as
// checkCertificate does at the handshake, would close those connections at the first renewal
// or, at the latest, when the next renewal retires the previous certificate
// (renew_grace.go). Instead a connection lasts at most until the NotAfter of the certificate
// it was made with, and the client reconnects with the certificate it holds by then.
type SessionGuard struct {
	ca     *CA
	logger *slog.Logger

	mu     sync.Mutex
	byName map[string]map[*guardedSession]struct{}
}

type guardedSession struct {
	name     string
	notAfter time.Time
	close    func(reason string)
	once     sync.Once
}

// Reasons passed to a tracked connection's close function. Revoked also covers a name
// whose certificate left the index by other means. Replaced is Track's: the name still
// has a certificate, but no longer accepts the one presented (re-enrolled, or a previous
// certificate retired, between the handshake and the registration).
const (
	SessionClosedRevoked  = "certificate revoked"
	SessionClosedExpired  = "certificate expired"
	SessionClosedReplaced = "certificate no longer accepted"
)

// NewSessionGuard returns the CA's guard, creating it on the first call. Revocations
// through the CA close tracked connections from then on.
func (ca *CA) NewSessionGuard(logger *slog.Logger) *SessionGuard {
	if logger == nil {
		logger = slog.Default()
	}
	g := &SessionGuard{ca: ca, logger: logger, byName: make(map[string]map[*guardedSession]struct{})}
	if !ca.guard.CompareAndSwap(nil, g) {
		return ca.guard.Load()
	}
	return g
}

// Track registers a connection admitted with cert (HandshakeResult.Certificate). close is
// called at most once, from the goroutine that found the connection invalid (it may be a
// caller of RevokeCertificate), and must not block for long. The caller calls release when
// the connection ends.
//
// Track checks cert against the index once more after registering it: a revoke that ran
// between the handshake's check and the registration found nothing to close, and the check
// here sees it. Registration comes first, so a revoke after this check finds the entry.
// When the check fails, close has been called before Track returns.
func (g *SessionGuard) Track(cert *x509.Certificate, close func(reason string)) (release func()) {
	s := &guardedSession{name: cert.Subject.CommonName, notAfter: cert.NotAfter, close: close}
	g.mu.Lock()
	set := g.byName[s.name]
	if set == nil {
		set = make(map[*guardedSession]struct{})
		g.byName[s.name] = set
	}
	set[s] = struct{}{}
	g.mu.Unlock()
	release = func() { g.remove(s) }
	err := g.ca.checkCertificate(cert)
	switch {
	case errors.Is(err, ErrOnMigration):
		// The storage is being replaced and cannot be read; a revoke cannot complete
		// during that either. The next Sweep checks the name.
	case err != nil:
		reason := SessionClosedRevoked
		if g.ca.hasCertificate(s.name) == nil {
			reason = SessionClosedReplaced
		}
		g.closeSession(s, reason, err)
	case g.ca.clock().After(s.notAfter):
		g.closeSession(s, SessionClosedExpired, nil)
	}
	return release
}

func (g *SessionGuard) remove(s *guardedSession) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if set := g.byName[s.name]; set != nil {
		delete(set, s)
		if len(set) == 0 {
			delete(g.byName, s.name)
		}
	}
}

// Tracked returns how many connections are tracked for name.
func (g *SessionGuard) Tracked(name string) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.byName[name])
}

// closeSession closes s unless something closed it already, and reports whether it did.
func (g *SessionGuard) closeSession(s *guardedSession, reason string, cause error) (closed bool) {
	s.once.Do(func() {
		closed = true
		g.ca.outcomes.countSessionClose(reason)
		attrs := []any{"common_name", s.name, "reason", reason, "cert_not_after", s.notAfter}
		if cause != nil {
			attrs = append(attrs, "error", cause)
		}
		g.logger.Warn("closing a connection whose certificate is no longer valid", attrs...)
		g.remove(s)
		s.close(reason)
	})
	return closed
}

// revoked closes every tracked connection of name. The CA calls it after removing the
// name's certificate from the index, without caLock.
func (g *SessionGuard) revoked(name string) {
	g.mu.Lock()
	victims := make([]*guardedSession, 0, len(g.byName[name]))
	for s := range g.byName[name] {
		victims = append(victims, s)
	}
	g.mu.Unlock()
	for _, s := range victims {
		g.closeSession(s, SessionClosedRevoked, nil)
	}
}

// Sweep checks every tracked connection and closes those whose name has no certificate in
// the index, or whose certificate is past its NotAfter on the CA's clock (as x509 judges
// it: valid at NotAfter itself). It returns how many it closed.
//
// A name counts as revoked only when the index says so (storage.ErrNotExist). A read that
// failed for another reason proves nothing about the name: the storage is being migrated
// (ErrOnMigration), or the read itself failed, and closing on that would cut every
// connection of the name because one sweep could not read the index. Such a name is left up
// and reported once per sweep.
func (g *SessionGuard) Sweep() int {
	g.mu.Lock()
	all := make([]*guardedSession, 0)
	for _, set := range g.byName {
		for s := range set {
			all = append(all, s)
		}
	}
	g.mu.Unlock()
	now := g.ca.clock()
	closed := 0
	present := make(map[string]error)
	for _, s := range all {
		if now.After(s.notAfter) {
			if g.closeSession(s, SessionClosedExpired, nil) {
				closed++
			}
			continue
		}
		err, seen := present[s.name]
		if !seen {
			err = g.ca.hasCertificate(s.name)
			present[s.name] = err
			if err != nil && !errors.Is(err, storage.ErrNotExist) && !errors.Is(err, ErrOnMigration) {
				g.logger.Warn("could not read a name's certificate from the index; its connections are left up",
					"common_name", s.name, "error", err)
			}
		}
		if errors.Is(err, storage.ErrNotExist) && g.closeSession(s, SessionClosedRevoked, err) {
			closed++
		}
	}
	return closed
}

// Run sweeps every interval until ctx ends.
func (g *SessionGuard) Run(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			g.Sweep()
		}
	}
}

// hasCertificate reports whether name has a certificate in the index (nil) or not.
func (ca *CA) hasCertificate(name string) error {
	ca.caLock.Lock()
	defer ca.caLock.Unlock()
	if ca.storage == nil { // on migration, storage can be nil
		return ErrOnMigration
	}
	_, err := ca.storage.GetCertificateRawIndex(ca.mgrID, name)
	return err
}

// notifyRevoked tells the session guard, if there is one, that name's certificate is gone
// from the index. Called without caLock.
func (ca *CA) notifyRevoked(name string) {
	if g := ca.guard.Load(); g != nil {
		g.revoked(name)
	}
}
