package client

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/on-keyday/kscale/ca"
	"github.com/on-keyday/kscale/ca/storage"
	"github.com/on-keyday/objtrsf/objproto"
)

// DefaultCertRenewInterval mirrors the dataplane substrate's cadence (dataplane.renewCert).
const DefaultCertRenewInterval = 30 * time.Minute

// ClientCertPath is where a role's enrolled cert is cached (and re-read on reconnect).
// Shared so the renewal loop and enroll agree on the file.
func ClientCertPath(dataDir, role string) string {
	return filepath.Join(dataDir, "client."+role+".boot")
}

// BootHolder guards the latest BootstrapInfo, shared between a client's (re)connect path
// (which sets it after enroll) and RenewCertLoop (which renews it). Standalone clients
// that don't ride the dataplane substrate — metricsgw, nodewatch — use this to get the
// cert auto-renewal the substrate gives the dataplane agents.
type BootHolder struct {
	mu   sync.Mutex
	boot *ca.BootstrapInfo
}

// NewBootHolder returns a holder seeded with boot (may be nil until the first enroll).
func NewBootHolder(boot *ca.BootstrapInfo) *BootHolder { return &BootHolder{boot: boot} }

// Get returns the current BootstrapInfo (nil before the first enroll).
func (h *BootHolder) Get() *ca.BootstrapInfo {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.boot
}

// Set replaces the current BootstrapInfo.
func (h *BootHolder) Set(boot *ca.BootstrapInfo) {
	h.mu.Lock()
	h.boot = boot
	h.mu.Unlock()
}

// RenewIfExpired renews the held certificate when it has expired on this host's clock (the
// package-level RenewIfExpired) and holds the result. It returns the certificate to connect
// with: the renewed one, or the held one when it has not expired, or with the error when its
// renewal failed (the handshake will then be refused, and the next attempt tries again).
// A reconnect path calls it before each connect, so a client whose certificate expired while
// the control plane was away is back once it returns, not one RenewCertLoop period later.
func (h *BootHolder) RenewIfExpired(ctx context.Context, ep objproto.Endpoint, cid objproto.ConnectionID, commonName, app, savePath string) (*ca.BootstrapInfo, error) {
	boot := h.Get()
	if boot == nil {
		return nil, nil
	}
	renewed, err := RenewIfExpired(ctx, ep, cid, commonName, app, savePath, boot)
	if err != nil {
		return boot, err
	}
	if renewed != boot {
		h.Set(renewed)
	}
	return renewed, nil
}

// RenewCertLoop renews the enrolled cert every `every` via the update-cert protocol
// (which reuses the current cert — no bootstrap token needed), saves the result to
// savePath, and updates holder so the next reconnect uses it. It mirrors
// dataplane.renewCert for standalone clients (metricsgw / nodewatch), which otherwise
// die when the enrolled cert expires (the bootstrap token is single-use, so they can't
// re-enroll). Each renewal goes through RenewAndSave (a fresh connection id, renewals of
// savePath serialized with the reconnect path's RenewIfExpired). Errors are logged and
// non-fatal; returns when ctx is done.
func RenewCertLoop(ctx context.Context, ep objproto.Endpoint, cid objproto.ConnectionID, commonName, app, savePath string, every time.Duration, holder *BootHolder, logger *slog.Logger) {
	if every <= 0 {
		every = DefaultCertRenewInterval
	}
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		boot := holder.Get()
		if boot == nil {
			continue // not enrolled yet
		}
		newInfo, renewed, err := RenewAndSave(ctx, ep, cid, commonName, app, savePath, boot)
		if err != nil {
			logger.Error("cert renewal failed (non-fatal)", "error", err)
			continue
		}
		holder.Set(newInfo)
		if renewed {
			logger.Info("certificate renewed", "common_name", commonName)
		}
	}
}

// Renewals of one saved certificate are serialized, within the process and between the
// processes that share the file. Two renewals that start from the same certificate both
// succeed at the CA (the second one presents what is by then the name's previous certificate, see
// ca/renew_grace.go), and the CA then knows only the second result and the certificate both
// started from: whoever kept the first result holds a certificate the CA refuses for
// everything, renewal included. Within a process the paths that can collide are a reconnect
// and the periodic loop; between processes they are the commands a person runs from one data
// dir (two cli invocations at once, a cli beside a katui), each of which may renew on its
// way in (Enroll).
var renewLocks sync.Map // savePath -> chan struct{} of capacity 1, held while it has an element

// lockRenewal takes savePath's renewal lock: the process's own (given up when ctx is done,
// as the file lock is), then an exclusive lock on
// the file savePath+".lock" (lockRenewalFile), which is created on first use and left in
// place. A lock file that cannot be opened or locked is an error and nothing is renewed: a
// directory that cannot take the lock file could not take the renewed certificate either.
//
// Data dirs whose savePath is a link to one file share that file, so the lock is beside it.
func lockRenewal(ctx context.Context, savePath string) (unlock func(), _ error) {
	if savePath != "" {
		var err error
		if savePath, err = storage.ResolveLink(savePath); err != nil {
			return nil, err
		}
	}
	m, _ := renewLocks.LoadOrStore(savePath, make(chan struct{}, 1))
	mu := m.(chan struct{})
	select {
	case mu <- struct{}{}:
	case <-ctx.Done():
		return nil, fmt.Errorf("waiting for this process's renewal of %q: %w", savePath, ctx.Err())
	}
	if savePath == "" {
		return func() { <-mu }, nil
	}
	unlockFile, err := lockRenewalFile(ctx, savePath+".lock")
	if err != nil {
		<-mu
		return nil, err
	}
	return func() {
		unlockFile()
		<-mu
	}, nil
}

// lockRenewalFile takes an exclusive flock on path, creating the file when it is missing.
// While another holder has it, it tries again every renewalLockPoll until ctx is done. The
// kernel drops the lock when the holder exits, so a process killed in the middle of a
// renewal does not leave the certificate locked.
func lockRenewalFile(ctx context.Context, path string) (unlock func(), _ error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	for {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return func() { f.Close() }, nil
		}
		if err != syscall.EWOULDBLOCK && err != syscall.EINTR {
			f.Close()
			return nil, err
		}
		select {
		case <-ctx.Done():
			f.Close()
			return nil, fmt.Errorf("waiting for %s: %w", path, ctx.Err())
		case <-time.After(renewalLockPoll):
		}
	}
}

const renewalLockPoll = 50 * time.Millisecond

// RenewAndSave renews boot with the update-cert protocol over a fresh connection id (cid's
// transport and address; a fixed id wedges on the previous renewal's lingering connection)
// and writes the result to savePath ("" = do not save). renewed reports that a renewal ran.
//
// When the certificate saved at savePath expires later than boot's, a renewal saved it
// after boot was read; that certificate is returned as is, with renewed false, because
// renewing boot again would make the CA forget it (see renewLocks).
func RenewAndSave(ctx context.Context, ep objproto.Endpoint, cid objproto.ConnectionID, commonName, app, savePath string, boot *ca.BootstrapInfo) (_ *ca.BootstrapInfo, renewed bool, _ error) {
	return renewSaved(ctx, ep, cid, commonName, app, savePath, boot, nil)
}

// RenewIfExpired returns boot when its certificate has not expired on this host's clock.
// When it has, it renews it as RenewAndSave does and returns the renewed one: the control
// plane accepts an expired certificate for renewal, and for nothing else, for a window after
// its NotAfter when it is configured to (controlplane --expired-renew-window; see
// ca/renew_expired.go). Outside that window, or with the window off, the renewal is refused
// and the error says so; the caller decides whether a bootstrap token takes over.
func RenewIfExpired(ctx context.Context, ep objproto.Endpoint, cid objproto.ConnectionID, commonName, app, savePath string, boot *ca.BootstrapInfo) (*ca.BootstrapInfo, error) {
	if !certExpired(boot, time.Now()) {
		return boot, nil
	}
	got, _, err := renewSaved(ctx, ep, cid, commonName, app, savePath, boot, certExpired)
	return got, err
}

// RenewIfDue returns boot when its certificate is not yet due for renewal on this host's
// clock (certRenewalDue: a third of its lifetime has passed). When it is due, it renews it
// as RenewAndSave does and returns the renewed one; renewed reports that a renewal ran here.
//
// This is the renewal of a client that has no RenewCertLoop: a command that runs and exits
// (cli, remoteshell) or holds one enrollment for its whole run (katui). Enroll calls it, so
// such a certificate is renewed by being used, and expires only when it goes unused for the
// two thirds of its lifetime that remain after the renewal becomes due.
func RenewIfDue(ctx context.Context, ep objproto.Endpoint, cid objproto.ConnectionID, commonName, app, savePath string, boot *ca.BootstrapInfo) (_ *ca.BootstrapInfo, renewed bool, _ error) {
	if !certRenewalDue(boot, time.Now()) {
		return boot, false, nil
	}
	return renewSaved(ctx, ep, cid, commonName, app, savePath, boot, certRenewalDue)
}

// renewSaved renews boot, or the certificate saved at savePath when that one is newer, and
// saves the result. due, when not nil, limits it to a certificate for which it holds: a
// newer saved certificate, or boot itself by the time the lock is held, that is not due is
// returned as is. With due nil boot is always renewed, and a newer saved certificate is
// returned as is (RenewAndSave).
func renewSaved(ctx context.Context, ep objproto.Endpoint, cid objproto.ConnectionID, commonName, app, savePath string, boot *ca.BootstrapInfo, due func(*ca.BootstrapInfo, time.Time) bool) (*ca.BootstrapInfo, bool, error) {
	unlock, err := lockRenewal(ctx, savePath)
	if err != nil {
		return nil, false, fmt.Errorf("cert renewal: lock: %w", err)
	}
	defer unlock()
	cur := boot
	saved, err := savedUnlessKeyElsewhere(savePath, keysOf(boot))
	if err != nil {
		return nil, false, fmt.Errorf("cert renewal: saved certificate %s: %w", savePath, err)
	}
	if saved != nil && certNotAfter(saved).After(certNotAfter(boot)) {
		cur = saved
		if due == nil {
			return cur, false, nil
		}
	}
	if due != nil && !due(cur, time.Now()) {
		return cur, false, nil
	}
	if savePath != "" {
		dumped, err := cur.DumpResult()
		if err != nil {
			return nil, false, fmt.Errorf("cert renewal: dump: %w", err)
		}
		if err := checkSavable(savePath, len(dumped)+renewProbeMargin); err != nil {
			return nil, false, fmt.Errorf("cert renewal: the certificate could not be saved, so none is requested: %w", err)
		}
	}
	renewCID, err := objproto.NewRandomConnectionID(cid.Transport, cid.Addr)
	if err != nil {
		return nil, false, fmt.Errorf("cert renewal: connection id: %w", err)
	}
	newInfo, err := ca.UpdateCertProtocol(ctx, ep, renewCID, commonName, app, cur)
	if err != nil {
		return nil, false, fmt.Errorf("cert renewal: %w", err)
	}
	if savePath != "" {
		dumped, err := newInfo.DumpResult()
		if err != nil {
			return nil, false, fmt.Errorf("cert renewal: dump: %w", err)
		}
		if err := writeFileAtomic(savePath, dumped, 0o600); err != nil {
			return nil, false, fmt.Errorf("cert renewal: save: %w", err)
		}
	}
	return newInfo, true, nil
}

// writeFileAtomic replaces path with data through a synced temporary file, a rename, and a
// sync of the directory.
// The cached certificate is read on every reconnect, and once it exists the bootstrap token
// is never read again (EnrollFromDataDir): a half-written file, from a crash or a reader
// racing the writer, would otherwise leave the node unable to load its identity until
// someone deleted the file. When path is a link, the file it leads to is replaced
// (storage.ResolveLink).
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	path, err := storage.ResolveLink(path)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	// The rename is durable only once the directory is. After a power loss that undid it the
	// old certificate would be back; had the new one been presented by then, the CA accepts
	// neither the old serial (retired) nor anything this host still has.
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return fmt.Errorf("sync directory of %s: %w", path, err)
	}
	defer dir.Close()
	// A file system that cannot sync a directory at all lost nothing here (as in ca/storage).
	if err := dir.Sync(); err != nil && !errors.Is(err, syscall.EINVAL) && !errors.Is(err, syscall.ENOTSUP) {
		return fmt.Errorf("sync directory of %s: %w", path, err)
	}
	return nil
}

// How much checkSavable writes. An enrollment has no certificate yet to go by, and one that is
// not saved uses up one of the few its token may get: more than a certificate with its CAs
// takes. A renewal goes by the certificate it replaces, plus one more CA (a rollover adds it):
// asking for much more would let a certificate expire on a disk that has room for the new one.
// Too little is not fatal there, since the save fails and the CA still accepts the old
// certificate (ca/renew_grace.go).
const (
	enrollProbeSize  = 16 << 10
	renewProbeMargin = 1 << 10
)

// checkSavable writes size bytes to a file next to savePath the way the certificate will be
// written, and removes it, so that a full or read-only disk shows before a certificate is
// requested.
func checkSavable(savePath string, size int) error {
	savePath, err := storage.ResolveLink(savePath) // the directory the certificate goes to
	if err != nil {
		return err
	}
	probe := savePath + ".probe"
	defer os.Remove(probe)
	return writeFileAtomic(probe, make([]byte, size), 0o600)
}

// newerSaved returns the certificate saved at savePath when it expires later than boot's,
// and boot otherwise: what to connect with after a renewal of boot did not succeed here.
// A later NotAfter means a renewal by another holder of the file saved it since boot was
// read (as in renewSaved).
func newerSaved(savePath string, boot *ca.BootstrapInfo) *ca.BootstrapInfo {
	if saved := loadSaved(savePath, keysOf(boot)); saved != nil && certNotAfter(saved).After(certNotAfter(boot)) {
		return saved
	}
	return boot
}

// CachedCert reads the certificate cached at savePath (ClientCertPath), whose private key is
// in keys (nil: in the file); nil when there is none or it does not load. For a client that holds one enrollment across reconnects and shares the file with other
// commands: one of them may have renewed it since (Enroll), and the control plane then
// refuses the certificate read before.
func CachedCert(savePath string, keys ca.KeyStore) *ca.BootstrapInfo {
	return loadSaved(savePath, keys)
}

// keysOf is the store of boot's private key; nil when it is the file.
func keysOf(boot *ca.BootstrapInfo) ca.KeyStore {
	if boot == nil {
		return nil
	}
	return boot.Keys
}

// loadSaved reads the certificate saved at savePath, whose private key is in keys (nil: in
// the file); nil when there is none or it does not load.
func loadSaved(savePath string, keys ca.KeyStore) *ca.BootstrapInfo {
	boot, _ := savedUnlessKeyElsewhere(savePath, keys)
	return boot
}

// savedUnlessKeyElsewhere is loadSaved for a caller that is about to replace the file. It
// fails when the file's key is in a store and does not load (ca.ErrKeyNotLoaded): another
// process may use it from there, and what replaces it could be a key in the file. A file that
// is missing or broken is nil without an error, and is replaced.
func savedUnlessKeyElsewhere(savePath string, keys ca.KeyStore) (*ca.BootstrapInfo, error) {
	if savePath == "" {
		return nil, nil
	}
	data, err := os.ReadFile(savePath)
	if err != nil {
		return nil, nil
	}
	boot, err := ca.LoadCertInfoWithKeys(data, keys)
	if errors.Is(err, ca.ErrKeyNotLoaded) {
		return nil, err
	}
	if err != nil {
		return nil, nil
	}
	return boot, nil
}

// certNotAfter is boot's certificate's NotAfter; the zero time when it does not parse.
func certNotAfter(boot *ca.BootstrapInfo) time.Time {
	if boot == nil {
		return time.Time{}
	}
	c, err := x509.ParseCertificate(boot.SelfCert)
	if err != nil {
		return time.Time{}
	}
	return c.NotAfter
}

// certExpired reports that boot's certificate is past its NotAfter at now. A certificate
// that does not parse is not called expired: renewing it cannot help, and the handshake
// reports what is wrong with it.
func certExpired(boot *ca.BootstrapInfo, now time.Time) bool {
	na := certNotAfter(boot)
	return !na.IsZero() && now.After(na)
}

// certRenewalDue reports that boot's certificate should be renewed at now: it has expired,
// or a third of its lifetime (NotBefore to NotAfter) has passed. The fraction is the one
// kmgm applies by default (renew when less than two thirds of the validity is left); it is
// early on purpose, because the certificates this decides for are renewed only when a
// person runs a command, and what is left when it becomes due is how long they may stay
// away. A certificate that does not parse is not due, as it is not expired.
func certRenewalDue(boot *ca.BootstrapInfo, now time.Time) bool {
	if boot == nil {
		return false
	}
	c, err := x509.ParseCertificate(boot.SelfCert)
	if err != nil {
		return false
	}
	if now.After(c.NotAfter) {
		return true
	}
	return now.After(c.NotBefore.Add(c.NotAfter.Sub(c.NotBefore) / 3))
}
