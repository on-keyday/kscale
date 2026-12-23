package dataplanenode

import (
	"log/slog"
	"testing"
	"time"

	"github.com/on-keyday/kscale/ca"
	"github.com/on-keyday/kscale/dpbroker"
)

// The certificate columns are filled for connected nodes and for declared ones that are
// not, and stay empty for a node that has presented none.
func TestSnapshotCarriesPresentedCertificate(t *testing.T) {
	const (
		stuck   = "s1.l4lb.dp.system.kscale.local"
		offline = "s2.l4lb.dp.system.kscale.local"
		unseen  = "s3.l4lb.dp.system.kscale.local"
	)
	b := dpbroker.New()
	b.Add("l4lb", connectedPeer(t, stuck))
	na := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	h := &Handlers{
		Broker:        b,
		Logger:        slog.Default(),
		ExpectedNodes: func() map[string]string { return map[string]string{offline: "l4lb", unseen: "l4lb"} },
		PresentedCert: func(cn string) (ca.PresentedCertificate, bool) {
			switch cn {
			case stuck:
				return ca.PresentedCertificate{NotAfter: na, Unadopted: 1}, true
			case offline:
				return ca.PresentedCertificate{NotAfter: na}, true
			}
			return ca.PresentedCertificate{}, false
		},
	}
	rows := h.snapshot()
	if len(rows) != 3 {
		t.Fatalf("rows = %+v", rows)
	}
	for _, r := range rows {
		wantNA := "2026-12-01T00:00:00Z"
		if r.CommonName == unseen {
			wantNA = ""
		}
		if r.CertNotAfter != wantNA || (r.CertNotAdopted != "") != (r.CommonName == stuck) {
			t.Errorf("%s: cert_not_after %q, cert_not_adopted %q", r.CommonName, r.CertNotAfter, r.CertNotAdopted)
		}
	}
}
