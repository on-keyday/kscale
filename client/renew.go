package client

import (
	"context"
	"crypto/x509"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/on-keyday/kscale/ca"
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

// Renewals of one saved certificate are serialized within the process. Two renewals that
// start from the same certificate both succeed at the CA (the second one presents what is
// by then the name's previous serial, see ca/renew_grace.go), and the CA then knows only the
// second result and the certificate both started from: whichever process path kept the
// first result holds a certificate the CA refuses for everything, renewal included.
var renewLocks sync.Map // savePath -> *sync.Mutex

func lockRenewal(savePath string) (unlock func()) {
	m, _ := renewLocks.LoadOrStore(savePath, new(sync.Mutex))
	mu := m.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}

// RenewAndSave renews boot with the update-cert protocol over a fresh connection id (cid's
// transport and address; a fixed id wedges on the previous renewal's lingering connection)
// and writes the result to savePath ("" = do not save). renewed reports that a renewal ran.
//
// When the certificate saved at savePath expires later than boot's, a renewal saved it
// after boot was read; that certificate is returned as is, with renewed false, because
// renewing boot again would make the CA forget it (see renewLocks).
func RenewAndSave(ctx context.Context, ep objproto.Endpoint, cid objproto.ConnectionID, commonName, app, savePath string, boot *ca.BootstrapInfo) (_ *ca.BootstrapInfo, renewed bool, _ error) {
	return renewSaved(ctx, ep, cid, commonName, app, savePath, boot, false)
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
	got, _, err := renewSaved(ctx, ep, cid, commonName, app, savePath, boot, true)
	return got, err
}

func renewSaved(ctx context.Context, ep objproto.Endpoint, cid objproto.ConnectionID, commonName, app, savePath string, boot *ca.BootstrapInfo, onlyExpired bool) (*ca.BootstrapInfo, bool, error) {
	unlock := lockRenewal(savePath)
	defer unlock()
	cur := boot
	if saved := loadSaved(savePath); saved != nil && certNotAfter(saved).After(certNotAfter(boot)) {
		cur = saved
		if !onlyExpired || !certExpired(cur, time.Now()) {
			return cur, false, nil
		}
	}
	if onlyExpired && !certExpired(cur, time.Now()) {
		return cur, false, nil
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

// writeFileAtomic replaces path with data through a synced temporary file and a rename.
// The cached certificate is read on every reconnect, and once it exists the bootstrap token
// is never read again (EnrollFromDataDir): a half-written file, from a crash or a reader
// racing the writer, would otherwise leave the node unable to load its identity until
// someone deleted the file.
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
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
	return os.Rename(tmp.Name(), path)
}

// loadSaved reads the certificate saved at savePath; nil when there is none or it does not
// load.
func loadSaved(savePath string) *ca.BootstrapInfo {
	if savePath == "" {
		return nil
	}
	data, err := os.ReadFile(savePath)
	if err != nil {
		return nil
	}
	boot, err := ca.LoadCertInfo(data)
	if err != nil {
		return nil
	}
	return boot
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
