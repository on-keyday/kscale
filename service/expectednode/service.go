package expectednode

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/on-keyday/kscale/access"
	"github.com/on-keyday/kscale/ca/storage"
	"github.com/on-keyday/kscale/desiredstate"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
)

// Service is the expected_node business handler: the generated store, with a delete
// that takes the node out of service. The inventory does not gate admission (a node
// may enroll before it is declared), but a node taken out of it must not go on
// authenticating: its certificate would last until it expires, and be renewed.
type Service struct {
	*Handlers
	// Domain is the CA domain the common names end in.
	Domain string
	// RevokeCertificate revokes the certificate of a common name and closes its
	// connections (ca.CA.RevokeCertificate). storage.ErrNotExist: it has none.
	RevokeCertificate func(commonName string) error
	// Connected reports whether a node is among the connected ones. Optional.
	Connected func(commonName string) bool
	Logger    *slog.Logger
}

var _ pb.ExpectedNodeServiceServer = (*Service)(nil)

// disconnectTimeout bounds the wait for the inventory of connected nodes to drop a
// node whose connections the revoke closed.
const disconnectTimeout = 2 * time.Second

// Delete revokes the node's certificate and removes the declaration, so the node can
// come back only by enrolling with a new bootstrap token. It also takes a name that is
// not declared: a node that is connected without a declaration. A name with neither a
// declaration nor a certificate is an error, so that a mistyped name does not pass for
// a node taken out of service.
//
// The declaration goes last. When the revoke fails it is still there, for the same
// command, or the next `cli --apply --set`, to try again. And the entry holds the node's
// maintenance state: removed while the node is connected, it would put a drained node
// back into the entrances just before it is cut off.
func (s *Service) Delete(ctx context.Context, req *pbaccess.ResourceExpectedNodeActionDeleteArgsDTO) (*pbaccess.ResourceExpectedNodeActionDeleteResponseDTO, error) {
	cn := req.CommonName
	prev, getErr := s.Handlers.Get(ctx, &pbaccess.ResourceExpectedNodeActionGetArgsDTO{CommonName: cn})
	declared := getErr == nil
	var rev uint64
	if declared {
		rev = prev.Revision
	}
	// A refused delete must not have revoked anything.
	if err := desiredstate.CheckPrecondition("expected_node", cn, declared, rev, req.ExpectRevision, false); err != nil {
		return nil, err
	}
	if !isNodeName(cn, s.Domain) {
		// apply takes any name. Deleting an entry must not revoke an administrator's
		// or a monitor's certificate.
		if !declared {
			return nil, getErr
		}
		s.Logger.Warn("deleting an expected_node that is not the name of a dataplane node; no certificate is revoked", "common_name", cn)
		return s.Handlers.Delete(ctx, req)
	}
	err := s.RevokeCertificate(cn)
	switch {
	case err == nil:
		s.Logger.Info("certificate revoked: its expected_node is deleted", "common_name", cn)
		s.waitDisconnected(ctx, cn)
	case !errors.Is(err, storage.ErrNotExist):
		return nil, fmt.Errorf("expected_node %q is not deleted: revoking its certificate failed: %w", cn, err)
	case !declared:
		return nil, fmt.Errorf("%w, and no certificate is issued to it", getErr)
	}
	resp, err := s.Handlers.Delete(ctx, req)
	if err != nil { // changed since the check above
		return nil, fmt.Errorf("the certificate of %q is revoked, but its expected_node is not deleted: %w", cn, err)
	}
	return resp, nil
}

// waitDisconnected returns when cn is no longer among the connected nodes: its
// connections are closed by now, but the inventory follows a moment later.
func (s *Service) waitDisconnected(ctx context.Context, cn string) {
	if s.Connected == nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, disconnectTimeout)
	defer cancel()
	t := time.NewTicker(10 * time.Millisecond)
	defer t.Stop()
	for s.Connected(cn) {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// isNodeName reports whether cn is a dataplane node's, <node>.<dp_type>.dp.system.<domain>:
// the authority every dataplane policy asks for. Management identities (admin, viewer,
// monitor) are under manager.ca.admin.
func isNodeName(cn, domain string) bool {
	fn, err := access.ParseCommonNameToFullNameStrict(cn, domain)
	return err == nil && len(fn.Names) >= 4 && fn.Names[0] == "system" && fn.Names[1] == "dp"
}
