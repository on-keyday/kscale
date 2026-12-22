package acme

import (
	"strings"
	"testing"

	"github.com/on-keyday/kscale/dpbroker"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
)

// obtain and delete-cert leave a certificate edge_certificate manages alone.
func TestManagedCertificateIsRefused(t *testing.T) {
	h := &Handlers{ManagedBy: func(domains []string, caDirURL string) string {
		if len(domains) == 2 && caDirURL == "https://ca.example/dir" {
			return "site"
		}
		return ""
	}}
	const domain, dir = "example.com, www.example.com", "https://ca.example/dir"
	if _, err := h.Obtain(t.Context(), &pbaccess.ResourceAcmeActionObtainArgsDTO{Domain: domain, CaDirUrl: dir}); err == nil || !strings.Contains(err.Error(), "edge_certificate site") {
		t.Errorf("obtain: %v", err)
	}
	if _, err := h.DeleteCert(t.Context(), &pbaccess.ResourceAcmeActionDeleteCertArgsDTO{Domain: domain, CaDirUrl: dir}); err == nil || !strings.Contains(err.Error(), "edge_certificate site") {
		t.Errorf("delete-cert: %v", err)
	}
}

func TestIssuerNeedsDNSNode(t *testing.T) {
	if err := (&Issuer{Broker: dpbroker.New()}).Ready(); err == nil {
		t.Error("ready without a dns node")
	}
}
