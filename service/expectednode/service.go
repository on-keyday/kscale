package expectednode

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"slices"

	"github.com/on-keyday/kscale/access"
	"github.com/on-keyday/kscale/ca/storage"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
)

// Service is the expected_node business handler: the generated store, and retire, which
// ends the certificate of a node taken out of the inventory.
//
// Coming back from a revoke takes work at the node, so nothing but retire revokes: a
// delete also happens because a document applied as a set no longer has the entry. What a
// delete leaves behind is reported instead (Undeclared, and nodewatch).
type Service struct {
	*Handlers
	// Domain is the CA domain the common names end in.
	Domain string
	// RevokeCertificate revokes the certificate of a common name and closes its
	// connections (ca.CA.RevokeCertificate). storage.ErrNotExist: it has none.
	RevokeCertificate func(commonName string) error
	// CertificateNames returns the common names that hold a certificate
	// (ca.CA.ListCommonNames).
	CertificateNames func() ([]string, error)
	// Connected reports whether a node is among the connected ones.
	Connected func(commonName string) bool
	Logger    *slog.Logger
}

var _ pb.ExpectedNodeServiceServer = (*Service)(nil)

// Apply is the store's, and marks the entry as declared by someone.
func (s *Service) Apply(ctx context.Context, req *pbaccess.ResourceExpectedNodeActionApplyArgsDTO) (*pbaccess.ResourceExpectedNodeActionApplyResponseDTO, error) {
	if req.MemoryReservedBytes > math.MaxInt64 { // a negative number, as the client sends it
		return nil, fmt.Errorf("expected_node %q: memory_reserved_bytes %d: out of range", req.CommonName, req.MemoryReservedBytes)
	}
	if req.DpType != "workload" && (req.MemoryReservedBytes != 0 || req.CpuReservedMillicores != 0) {
		return nil, fmt.Errorf("expected_node %q: memory_reserved_bytes and cpu_reserved_millicores are for workload nodes, the ones that run containers (dp_type is %q)", req.CommonName, req.DpType)
	}
	resp, err := s.Handlers.Apply(ctx, req)
	if resp != nil { // stored, whatever became of the push
		s.markDeclared(req.CommonName)
		resp.Declared = true
	}
	return resp, err
}

// Delete is the store's. The certificate stays valid, which the log says.
func (s *Service) Delete(ctx context.Context, req *pbaccess.ResourceExpectedNodeActionDeleteArgsDTO) (*pbaccess.ResourceExpectedNodeActionDeleteResponseDTO, error) {
	resp, err := s.Handlers.Delete(ctx, req)
	if err == nil {
		s.Logger.Info("expected_node deleted; no certificate is revoked (expected-node retire does that)", "common_name", req.CommonName)
	}
	return resp, err
}

// Retire revokes the certificate of a node that is no longer declared. It succeeds only
// when it revoked one. The refusals are for a name typed wrong: another node's name is
// declared as a rule, and connected. force is for a node that cannot be stopped, and for
// a control plane without an inventory, where the first of the two says nothing.
func (s *Service) Retire(ctx context.Context, req *pbaccess.ResourceExpectedNodeActionRetireArgsDTO) (*pbaccess.ResourceExpectedNodeActionRetireResponseDTO, error) {
	cn := req.CommonName
	if !isNodeName(cn, s.Domain) {
		return nil, fmt.Errorf("%q is not a dataplane node's name (<node>.<dp_type>.dp.system.%s); nothing is revoked", cn, s.Domain)
	}
	listed, kept := s.inventory()
	switch {
	case listed[cn]:
		return nil, fmt.Errorf("%q is still in the inventory; nothing is revoked (expected-node delete takes it out)", cn)
	case !req.Force && !kept:
		return nil, fmt.Errorf("no node is declared, so nothing tells whether %q is in service; nothing is revoked (declare the nodes that are, or pass force=true)", cn)
	case !req.Force && s.Connected(cn):
		return nil, fmt.Errorf("%q is connected; nothing is revoked (stop its agent first, or pass force=true if that cannot be done)", cn)
	}
	err := s.RevokeCertificate(cn)
	if errors.Is(err, storage.ErrNotExist) {
		return nil, fmt.Errorf("no certificate is issued to %q; nothing is revoked", cn)
	}
	if err != nil {
		// The CA may have removed the certificate and then failed to save its state.
		if names, nerr := s.CertificateNames(); nerr != nil || slices.Contains(names, cn) {
			return nil, fmt.Errorf("revoke the certificate of %q: %w", cn, err)
		}
		err = fmt.Errorf("the certificate of %q is revoked, but the CA reported: %w", cn, err)
	}
	s.Logger.Info("node retired: its certificate is revoked", "common_name", cn)
	// An entry that node drain made goes with the node.
	s.SetDrained(map[string]string{cn: ""}, "")
	if err != nil {
		return nil, err
	}
	return &pbaccess.ResourceExpectedNodeActionRetireResponseDTO{CommonName: cn, CertificateRevoked: true}, nil
}

// inventory returns the nodes that have an entry (one that node drain made does not
// count), and whether someone keeps an inventory, that is, apply wrote one of them.
func (s *Service) inventory() (listed map[string]bool, kept bool) {
	listed = map[string]bool{}
	for _, e := range s.Desired() {
		if madeByDrain(e) {
			continue
		}
		listed[e.CommonName] = true
		// An entry without a run-state is apply's too: node start and stop set one.
		// That recognizes entries from before the declared field.
		kept = kept || e.Declared || e.DesiredRun == ""
	}
	return listed, kept
}

// Undeclared returns the nodes that hold a certificate but are not in the inventory,
// connected or not. None while nobody keeps an inventory: every node would be one.
func (s *Service) Undeclared() ([]string, error) {
	listed, kept := s.inventory()
	if !kept {
		return nil, nil
	}
	names, err := s.CertificateNames()
	if err != nil {
		return nil, err
	}
	var out []string
	for _, cn := range names {
		if isNodeName(cn, s.Domain) && !listed[cn] {
			out = append(out, cn)
		}
	}
	return out, nil
}

// madeByDrain reports whether e is only there because node drain needed an entry for a
// node nobody declared.
func madeByDrain(e *pbaccess.ResourceExpectedNodeActionGetResponseDTO) bool {
	return e.DrainEntryRevision != 0 && e.DrainEntryRevision == e.Revision
}

// isNodeName reports whether cn is a dataplane node's, <node>.<dp_type>.dp.system.<domain>:
// the authority every dataplane policy asks for. Management identities (admin, viewer,
// monitor) are under manager.ca.admin.
func isNodeName(cn, domain string) bool {
	fn, err := access.ParseCommonNameToFullNameStrict(cn, domain)
	return err == nil && len(fn.Names) >= 4 && fn.Names[0] == "system" && fn.Names[1] == "dp"
}
