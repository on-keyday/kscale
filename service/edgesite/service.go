// Package edgesite is the edge_site resource: a host name the popcache nodes
// serve with a certificate of its own. reconcile/edge_site.go delivers the set;
// popcache/server/sites.go picks the certificate by SNI.
package edgesite

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"path"
	"path/filepath"
	"slices"
	"strings"

	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
)

// Service composes the generated store with apply-time validation and Diff. The
// control plane registers it in place of the bare store.
type Service struct {
	*Handlers
	// NotLoadedOn returns "<node>: <reason>" for every node whose last push could
	// not load the site's certificate.
	NotLoadedOn func(hostname string) []string
	// PushError is the last push failure, nil if none.
	PushError func() error
}

var _ pb.EdgeSiteServiceServer = (*Service)(nil)

// ParseHostname returns the name in lower case, the form it is stored under. It
// refuses what a TLS client never sends as a server name (RFC 6066 section 3):
// an address, a wildcard, a port, a trailing dot, or non-ASCII letters.
func ParseHostname(s string) (string, error) {
	h := strings.ToLower(s)
	if h == "" || len(h) > 253 {
		return "", fmt.Errorf("hostname %q: must be 1 to 253 characters", s)
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return "", fmt.Errorf("hostname %q: is an IP address", s)
	}
	for label := range strings.SplitSeq(h, ".") {
		bad := func(r rune) bool { return (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' }
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' || strings.ContainsFunc(label, bad) {
			return "", fmt.Errorf("hostname %q: want one DNS name such as www.example.com (no scheme, port, wildcard or trailing dot; an international name in its xn-- form)", s)
		}
	}
	return h, nil
}

func parsePath(field, p string) (string, error) {
	if p == "" {
		return "", fmt.Errorf("%s is required", field)
	}
	if !filepath.IsLocal(p) {
		return "", fmt.Errorf("%s %q: must be relative to the node's file store and stay inside it", field, p)
	}
	return path.Clean(p), nil
}

// Apply stores the site and pushes it. A site whose certificate a node could not
// load is stored all the same, and the error says so: the push is retried, so
// the certificate may be delivered after the declaration.
func (s *Service) Apply(ctx context.Context, req *pbaccess.ResourceEdgeSiteActionApplyArgsDTO) (*pbaccess.ResourceEdgeSiteActionApplyResponseDTO, error) {
	r := *req
	var errs [3]error
	r.Hostname, errs[0] = ParseHostname(req.Hostname)
	r.CertPath, errs[1] = parsePath("cert_path", req.CertPath)
	r.KeyPath, errs[2] = parsePath("key_path", req.KeyPath)
	if err := errors.Join(errs[:]...); err != nil {
		return nil, fmt.Errorf("edge_site: %w", err)
	}
	resp, err := s.Handlers.Apply(ctx, &r)
	if err != nil {
		return resp, err
	}
	if n := s.notLoadedOn(r.Hostname); len(n) > 0 {
		return resp, fmt.Errorf("edge_site %s is stored, but its certificate is not loaded on %d node(s) (retried until it is): %s", r.Hostname, len(n), strings.Join(n, "; "))
	}
	return resp, nil
}

// Get and Delete take the name in any case, as Apply does.
func (s *Service) Get(ctx context.Context, req *pbaccess.ResourceEdgeSiteActionGetArgsDTO) (*pbaccess.ResourceEdgeSiteActionGetResponseDTO, error) {
	r := *req
	r.Hostname = strings.ToLower(req.Hostname)
	return s.Handlers.Get(ctx, &r)
}

func (s *Service) Delete(ctx context.Context, req *pbaccess.ResourceEdgeSiteActionDeleteArgsDTO) (*pbaccess.ResourceEdgeSiteActionDeleteResponseDTO, error) {
	r := *req
	r.Hostname = strings.ToLower(req.Hostname)
	return s.Handlers.Delete(ctx, &r)
}

// Diff reports each site whose certificate a node could not load, and the last
// failed push. Empty: every connected popcache node has every site's certificate.
func (s *Service) Diff(ctx context.Context, _ *pbaccess.ResourceEdgeSiteActionDiffArgsDTO) (*pbaccess.ResourceEdgeSiteActionDiffResponseDTO, error) {
	var entries []string
	for _, it := range s.Desired() {
		for _, n := range s.notLoadedOn(it.Hostname) {
			entries = append(entries, fmt.Sprintf("%s: certificate not loaded on %s", it.Hostname, n))
		}
	}
	slices.Sort(entries)
	if s.PushError != nil {
		if err := s.PushError(); err != nil {
			entries = append(entries, err.Error())
		}
	}
	return &pbaccess.ResourceEdgeSiteActionDiffResponseDTO{Entries: entries}, nil
}

func (s *Service) notLoadedOn(hostname string) []string {
	if s.NotLoadedOn == nil {
		return nil
	}
	return s.NotLoadedOn(hostname)
}

// UsesFiles reports whether a declared site uses this certificate and key.
func (h *Handlers) UsesFiles(certPath, keyPath string) bool {
	return slices.ContainsFunc(h.Desired(), func(it *pbaccess.ResourceEdgeSiteActionGetResponseDTO) bool {
		return it.CertPath == certPath && it.KeyPath == keyPath
	})
}
