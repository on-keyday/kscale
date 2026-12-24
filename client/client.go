// Package client is the resource-agnostic client plumbing for talking to a
// kscale control-plane peer: kubelet-style bootstrap enrollment, the mTLS
// handshake, peer wrapping, and building a StreamSource that any generated typed
// RPC client (pb.New{Resource}ServiceClient) can ride. Written once here so each
// resource's CLI/dispatch does not re-spell it (kscale charter, client codegen).
//
// Demo identity policy (which CommonName, which token, where the cert is cached)
// stays with the caller; this package only does the transport-level plumbing.
package client

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"time"

	"github.com/on-keyday/kscale/ca"
	"github.com/on-keyday/kscale/ca/storage"
	"github.com/on-keyday/kscale/peer"
	wire "github.com/on-keyday/kscale/protobuf/wire"
	"github.com/on-keyday/kscale/rpc"
	"github.com/on-keyday/objtrsf/objproto"
)

// Tests replace these to save a file just after it was found missing.
var (
	readFile = os.ReadFile
	statFile = os.Stat
)

// Enroll returns the BootstrapInfo for commonName, reusing a cert previously
// cached at savePath if present (so repeated calls share one identity and avoid
// re-issuing the same CommonName), otherwise enrolling via the bootstrap token
// and caching the result. app is the cert usage/application carried into the
// handshake (it becomes the caller's roles=[app]). pin is checked against the CA
// the peer presents when enrolling (see ca.BootstrapProtocol); a cached cert is
// returned (or renewed) without it.
//
// A cached cert that has expired on this host's clock is first renewed with itself
// (RenewIfExpired), which the control plane accepts within its expired-renew window. When
// that is refused, a non-empty token enrolls afresh (callers in this repo pass a token
// only when nothing is cached, so for them this does not arise); without one the expired cert is
// returned as before, the caller's handshake is refused (Connect's error then names the
// expiry), and its next attempt tries the renewal again (the control plane may be back by
// then).
//
// A cached cert that has not expired but is due for renewal (RenewIfDue: a third of its
// lifetime has passed) is renewed with itself too, and the result cached. Nothing else
// renews the certificate of a client without a RenewCertLoop (cli, katui, remoteshell): the
// admin's lasted from its enrollment to its NotAfter and then locked the operator out. A
// failed renewal here is only logged, with the cert's NotAfter; the cached cert is still
// good and is returned, read again from savePath in case another process renewed it
// meanwhile (newerSaved).
//
// An enrollment is returned only once it is saved at savePath ("" = do not save), and
// processes that share savePath enroll one at a time: the others return what the first saved.
func Enroll(ctx context.Context, ep objproto.Endpoint, cid objproto.ConnectionID, commonName string, token []byte, app, savePath string, pin ca.CAPinPolicy) (*ca.BootstrapInfo, error) {
	return EnrollWithKeys(ctx, ep, cid, commonName, token, app, savePath, pin, nil)
}

// EnrollWithKeys is Enroll with the certificate's private key in keys, which is nil (the key
// is in the file at savePath) or a store such as ca/tpmkey's. Renewals of the result make
// their keys there too. A cached cert whose key is still in the file is used, and gets a key
// from keys when it is renewed. One whose key keys cannot load is an error, and is neither
// replaced nor enrolled over: docs/node-key.md says what to do.
func EnrollWithKeys(ctx context.Context, ep objproto.Endpoint, cid objproto.ConnectionID, commonName string, token []byte, app, savePath string, pin ca.CAPinPolicy, keys ca.KeyStore) (*ca.BootstrapInfo, error) {
	boot, err := enrollWithKeys(ctx, ep, cid, commonName, token, app, savePath, pin, keys)
	if err == nil && savePath != "" {
		warnKeyInFile(boot, savePath)
	}
	return boot, err
}

func enrollWithKeys(ctx context.Context, ep objproto.Endpoint, cid objproto.ConnectionID, commonName string, token []byte, app, savePath string, pin ca.CAPinPolicy, keys ca.KeyStore) (*ca.BootstrapInfo, error) {
	var renewErr error
	if savePath != "" {
		if data, found, err := storage.ReadIfThere(savePath, readFile); found {
			cached, err := ca.LoadCertInfoWithKeys(data, keys)
			if err != nil {
				return nil, fmt.Errorf("cached certificate %s: %w", savePath, err)
			}
			if !certExpired(cached, time.Now()) {
				got, renewed, err := RenewIfDue(ctx, ep, cid, commonName, app, savePath, cached)
				if err != nil {
					// cached was read before the renewal's lock. Another process may have
					// renewed the file and presented the result since, and the control
					// plane then refuses cached: return what is saved now when it is newer.
					use := newerSaved(savePath, cached)
					slog.Warn("cached certificate is due for renewal and its renewal failed; using the cached one",
						"common_name", commonName, "path", savePath, "not_after", certNotAfter(use).UTC().Format(time.RFC3339),
						"renewed_by_another_process", use != cached, "error", err)
					return use, nil
				}
				if renewed {
					slog.Info("renewed the cached certificate", "common_name", commonName, "path", savePath,
						"not_after", certNotAfter(got).UTC().Format(time.RFC3339))
				}
				return got, nil
			}
			renewed, err := RenewIfExpired(ctx, ep, cid, commonName, app, savePath, cached)
			if err == nil {
				if renewed != cached {
					slog.Info("using a renewed certificate in place of the expired cache", "common_name", commonName, "path", savePath)
				}
				return renewed, nil
			}
			if use := newerSaved(savePath, cached); use != cached {
				// As above: another process renewed the file while this one failed to.
				slog.Warn("renewal of the expired cached certificate failed; using the one another process saved meanwhile",
					"common_name", commonName, "path", savePath, "not_after", certNotAfter(use).UTC().Format(time.RFC3339), "error", err)
				return use, nil
			}
			if len(token) == 0 {
				slog.Warn("cached certificate has expired and its renewal failed; no bootstrap token to enroll again",
					"common_name", commonName, "path", savePath, "not_after", certNotAfter(cached).UTC().Format(time.RFC3339), "error", err)
				return cached, nil
			}
			renewErr = fmt.Errorf("renew expired cached certificate: %w", err)
		} else if errors.Is(err, fs.ErrNotExist) {
			// Before the token is used: a link to a place that is not there is not "no
			// certificate yet".
			return nil, fmt.Errorf("cached certificate: %w", err)
		}
	}
	if savePath != "" {
		// One process at a time, renewals included. A second enrollment with the same token
		// replaces the first one's certificate at the control plane, and whichever process
		// saved last would decide which of the two stays in the file.
		unlock, err := lockRenewal(ctx, savePath)
		if err != nil {
			return nil, fmt.Errorf("enroll: lock: %w", err)
		}
		defer unlock()
		saved, err := savedUnlessKeyElsewhere(savePath, keys)
		if err != nil {
			return nil, fmt.Errorf("enroll: saved certificate %s: %w", savePath, err)
		}
		if saved != nil && !certExpired(saved, time.Now()) {
			slog.Info("using the certificate another process enrolled or renewed meanwhile", "common_name", commonName, "path", savePath)
			return saved, nil
		}
		if err := checkSavable(savePath, enrollProbeSize); err != nil {
			return nil, fmt.Errorf("enroll: the certificate could not be saved, so none is requested: %w", err)
		}
	}
	boot, err := ca.BootstrapProtocolWithKeys(ctx, cid, ep, keys, commonName, token, app, pin)
	if err != nil {
		err = fmt.Errorf("bootstrap enroll: %w", err)
		if renewErr != nil {
			// As text: a refusal in the chain is the last attempt's (ca.RejectClassOf).
			err = fmt.Errorf("%w (before it: %v)", err, renewErr)
		}
		return nil, err
	}
	if savePath != "" {
		// Without the saved certificate the caller must not connect: the first handshake with
		// it spends the token, and this identity would then be lost with the process. Until
		// then the same token enrolls the same name again.
		dumped, err := boot.DumpResult()
		if err != nil {
			return nil, fmt.Errorf("enroll: dump: %w", err)
		}
		if err := writeFileAtomic(savePath, dumped, 0o600); err != nil {
			return nil, fmt.Errorf("enroll: save: %w", err)
		}
	}
	return boot, nil
}

// Connect runs the mTLS handshake with boot and wraps the connection in a peer.
// It returns both the *peer.Peer — the connection handle, for lifecycle
// (p.Connection().Close()), the verified CommonName, and any future
// control-handler / extra streams — and a StreamSource ready to build typed RPC
// clients over it (rpc.NewTrsfStreamSource). Resource-agnostic.
//
// A handshake that fails while boot's certificate is past its NotAfter on this host's clock
// returns a *CertExpiredError around the handshake's error.
func Connect(ctx context.Context, ep objproto.Endpoint, cid objproto.ConnectionID, app string, boot *ca.BootstrapInfo, pingInterval time.Duration, logger *slog.Logger) (*peer.Peer, *wire.StreamSource, error) {
	conn, err := ca.HandshakeProtocol(ctx, ep, cid, "client", app, boot)
	if err != nil {
		// The control plane says why it refuses (ca.HandshakeRejectedError), but one from
		// before that message, or a lost datagram, leaves a timeout here. The one refusal
		// the client can see for itself is its own expiry.
		if now := time.Now(); certExpired(boot, now) {
			return nil, nil, fmt.Errorf("mTLS handshake: %w", &CertExpiredError{NotAfter: certNotAfter(boot), Now: now, Err: err})
		}
		return nil, nil, fmt.Errorf("mTLS handshake: %w", err)
	}
	p := peer.WrapAcceptedConn(ctx, conn, false, pingInterval, nil, logger, nil)
	return p, rpc.NewTrsfStreamSource(p.Streams(), logger), nil
}

// CertExpiredError is a failed handshake whose client certificate had expired on this
// host's clock: most likely why it failed, though the handshake was still tried, since the
// control plane's clock decides and this host's may be ahead of it. Err is what the
// handshake returned: the control plane's refusal (ca.HandshakeRejectedError), or a timeout
// when none arrived.
type CertExpiredError struct {
	NotAfter time.Time
	Now      time.Time
	Err      error
}

func (e *CertExpiredError) Error() string {
	return fmt.Sprintf("the client certificate expired at %s (%s ago by this host's clock), and the handshake failed; unless the control plane renews expired certificates of this kind, set the cached certificate aside and enroll again with a new bootstrap token: %v",
		e.NotAfter.UTC().Format(time.RFC3339), e.Now.Sub(e.NotAfter).Round(time.Second), e.Err)
}

func (e *CertExpiredError) Unwrap() error { return e.Err }
