// Package edgecertificate is the edge_certificate resource: a public TLS
// certificate the control plane obtains by ACME and renews without an operator
// (Renewer). reconcile/edge_certificate.go delivers it to the popcache nodes.
package edgecertificate

import (
	"context"
	"errors"
	"fmt"
	"net/mail"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/service/edgesite"
)

// Service composes the generated store with apply-time validation, the renewal
// state in get and list, and Diff. The control plane registers it in place of the
// bare store.
type Service struct {
	*Handlers
	Renewer *Renewer
	// NotDelivered returns what kept a node from getting or loading the
	// certificates at the last push.
	NotDelivered func() []string
}

var _ pb.EdgeCertificateServiceServer = (*Service)(nil)

// FileName is the file on the popcache nodes that holds the certificate, its
// chain and its key.
func FileName(name string) string { return "edge-cert-" + name + ".pem" }

var nameRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// maxDomains is the most names one certificate of the common CAs can carry.
const maxDomains = 100

func validate(r *pbaccess.ResourceEdgeCertificateActionApplyArgsDTO) error {
	var errs []error
	if !nameRE.MatchString(r.Name) {
		errs = append(errs, fmt.Errorf("name %q: want 1 to 63 of a-z, 0-9 and -, not starting or ending with -", r.Name))
	}
	if len(r.Domains) == 0 || len(r.Domains) > maxDomains {
		errs = append(errs, fmt.Errorf("domains: want 1 to %d, got %d", maxDomains, len(r.Domains)))
	}
	domains := make([]string, 0, len(r.Domains))
	for _, d := range r.Domains {
		base, wildcard := strings.CutPrefix(strings.TrimSpace(d), "*.")
		h, err := edgesite.ParseHostname(base)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if wildcard {
			h = "*." + h
		}
		if slices.Contains(domains, h) {
			errs = append(errs, fmt.Errorf("domain %s is given twice", h))
		}
		domains = append(domains, h)
	}
	r.Domains = domains
	if u, err := url.Parse(r.CaDirUrl); err != nil || u.Scheme != "https" || u.Host == "" {
		errs = append(errs, fmt.Errorf("ca_dir_url %q: want the https URL of the CA's ACME directory; there is no default", r.CaDirUrl))
	}
	if r.Email != "" {
		if a, err := mail.ParseAddress(r.Email); err != nil || a.Address != r.Email {
			errs = append(errs, fmt.Errorf("email %q: want a plain address, or none", r.Email))
		}
	}
	return errors.Join(errs...)
}

// Apply stores the declaration. The certificate is obtained afterwards, by the
// Renewer: get shows the outcome.
func (s *Service) Apply(ctx context.Context, req *pbaccess.ResourceEdgeCertificateActionApplyArgsDTO) (*pbaccess.ResourceEdgeCertificateActionApplyResponseDTO, error) {
	r := *req
	if err := validate(&r); err != nil {
		return nil, fmt.Errorf("edge_certificate: %w", err)
	}
	return s.Handlers.Apply(ctx, &r)
}

func (s *Service) Get(ctx context.Context, req *pbaccess.ResourceEdgeCertificateActionGetArgsDTO) (*pbaccess.ResourceEdgeCertificateActionGetResponseDTO, error) {
	it, err := s.Handlers.Get(ctx, req)
	if err != nil {
		return nil, err
	}
	return s.withStatus(it), nil
}

func (s *Service) List(ctx context.Context, req *pbaccess.ResourceEdgeCertificateActionListArgsDTO) (*pbaccess.ResourceEdgeCertificateActionListResponseDTO, error) {
	resp, err := s.Handlers.List(ctx, req)
	if err != nil {
		return nil, err
	}
	for i, it := range resp.Items {
		resp.Items[i] = s.withStatus(it)
	}
	return resp, nil
}

// Delete also forgets the renewal state, so that applying the certificate again
// tries at once.
func (s *Service) Delete(ctx context.Context, req *pbaccess.ResourceEdgeCertificateActionDeleteArgsDTO) (*pbaccess.ResourceEdgeCertificateActionDeleteResponseDTO, error) {
	resp, err := s.Handlers.Delete(ctx, req)
	if err == nil {
		s.Renewer.forget(req.Name)
	}
	return resp, err
}

// withStatus returns a copy of it with the renewal state filled in.
func (s *Service) withStatus(it *pbaccess.ResourceEdgeCertificateActionGetResponseDTO) *pbaccess.ResourceEdgeCertificateActionGetResponseDTO {
	st := s.Renewer.status(it)
	out := *it
	out.File = FileName(it.Name)
	out.NotAfter = formatTime(st.NotAfter)
	out.RenewAt = formatTime(st.RenewAt)
	out.Failures = uint32(st.Failures)
	out.NextAttempt = formatTime(st.NextAttempt)
	out.LastError = st.LastError
	return &out
}

func formatTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// Diff lists what is wrong with the certificates and the nodes they did not
// reach. Empty: all are issued, in time, and on every connected popcache node.
func (s *Service) Diff(ctx context.Context, _ *pbaccess.ResourceEdgeCertificateActionDiffArgsDTO) (*pbaccess.ResourceEdgeCertificateActionDiffResponseDTO, error) {
	var entries []string
	for _, st := range s.Renewer.Statuses() {
		problems := st.Problems(s.Renewer.now())
		for _, p := range problems {
			entries = append(entries, st.Name+": "+p.Message)
		}
		if len(problems) == 0 && st.NotAfter.IsZero() {
			entries = append(entries, st.Name+": no certificate has been issued yet")
		}
	}
	if s.NotDelivered != nil {
		entries = append(entries, s.NotDelivered()...)
	}
	return &pbaccess.ResourceEdgeCertificateActionDiffResponseDTO{Entries: entries}, nil
}

// ManagedBy returns the edge_certificate declared for these domains and CA, or "".
func (h *Handlers) ManagedBy(domains []string, caDirURL string) string {
	for _, it := range h.Desired() {
		if it.CaDirUrl == caDirURL && slices.EqualFunc(it.Domains, domains, strings.EqualFold) {
			return it.Name
		}
	}
	return ""
}
