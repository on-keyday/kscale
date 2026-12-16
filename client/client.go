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
	"log/slog"
	"os"
	"time"

	"github.com/on-keyday/kscale/ca"
	"github.com/on-keyday/kscale/peer"
	wire "github.com/on-keyday/kscale/protobuf/wire"
	"github.com/on-keyday/kscale/rpc"
	"github.com/on-keyday/objtrsf/objproto"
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
// returned as before, the caller's handshake is refused, and its next attempt tries the
// renewal again (the control plane may be back by then).
func Enroll(ctx context.Context, ep objproto.Endpoint, cid objproto.ConnectionID, commonName string, token []byte, app, savePath string, pin ca.CAPinPolicy) (*ca.BootstrapInfo, error) {
	var renewErr error
	if savePath != "" {
		if data, err := os.ReadFile(savePath); err == nil {
			cached, err := ca.LoadCertInfo(data)
			if err != nil {
				return nil, err
			}
			renewed, err := RenewIfExpired(ctx, ep, cid, commonName, app, savePath, cached)
			if err == nil {
				if renewed != cached {
					slog.Info("using a renewed certificate in place of the expired cache", "common_name", commonName, "path", savePath)
				}
				return renewed, nil
			}
			if len(token) == 0 {
				slog.Warn("cached certificate has expired and its renewal failed; no bootstrap token to enroll again",
					"common_name", commonName, "path", savePath, "error", err)
				return cached, nil
			}
			renewErr = fmt.Errorf("renew expired cached certificate: %w", err)
		}
	}
	boot, err := ca.BootstrapProtocol(ctx, cid, ep, "ed25519", commonName, token, app, pin)
	if err != nil {
		return nil, errors.Join(renewErr, fmt.Errorf("bootstrap enroll: %w", err))
	}
	if savePath != "" {
		if dumped, err := boot.DumpResult(); err == nil {
			_ = writeFileAtomic(savePath, dumped, 0o600)
		}
	}
	return boot, nil
}

// Connect runs the mTLS handshake with boot and wraps the connection in a peer.
// It returns both the *peer.Peer — the connection handle, for lifecycle
// (p.Connection().Close()), the verified CommonName, and any future
// control-handler / extra streams — and a StreamSource ready to build typed RPC
// clients over it (rpc.NewTrsfStreamSource). Resource-agnostic.
func Connect(ctx context.Context, ep objproto.Endpoint, cid objproto.ConnectionID, app string, boot *ca.BootstrapInfo, pingInterval time.Duration, logger *slog.Logger) (*peer.Peer, *wire.StreamSource, error) {
	conn, err := ca.HandshakeProtocol(ctx, ep, cid, "client", app, boot)
	if err != nil {
		return nil, nil, fmt.Errorf("mTLS handshake: %w", err)
	}
	p := peer.WrapAcceptedConn(ctx, conn, false, pingInterval, nil, logger, nil)
	return p, rpc.NewTrsfStreamSource(p.Streams(), logger), nil
}
