package alert

import (
	"testing"
	"time"

	"github.com/on-keyday/kscale/dpbroker"
	"github.com/on-keyday/kscale/service/edgecertificate"
)

// A certificate that runs out and one that cannot be renewed fire under their
// own names; a good one does not.
func TestEdgeCertificateAlerts(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	const day = 24 * time.Hour
	cert := func(name string, left time.Duration, failures int) edgecertificate.Status {
		return edgecertificate.Status{Name: name, NotBefore: now.Add(left - 90*day), NotAfter: now.Add(left), RenewAt: now.Add(left - 30*day), Failures: failures}
	}
	e := &Evaluator{Broker: dpbroker.New(), EdgeCertificates: func() []edgecertificate.Status {
		return []edgecertificate.Status{cert("good", 60*day, 0), cert("failing", 28*day, 3), cert("soon", 20*day, 9), cert("now", 2*day, 20)}
	}}
	got := e.evaluate(now)
	for k, sev := range map[string]string{
		key(KindEdgeCertRenewal, "edge_certificate/failing"): SevWarning,
		key(KindEdgeCertExpiring, "edge_certificate/soon"):   SevWarning,
		key(KindEdgeCertExpiring, "edge_certificate/now"):    SevCritical,
	} {
		if got[k].Severity != sev {
			t.Errorf("%q: %q, want %q", k, got[k].Severity, sev)
		}
	}
	if len(got) != 3 {
		t.Errorf("alerts: %v", got)
	}
}

// A node that holds a certificate without being declared is an alert, connected or not.
func TestUndeclaredNodeAlert(t *testing.T) {
	e := &Evaluator{Broker: dpbroker.New(), UndeclaredNodes: func() ([]string, error) { return []string{"s1"}, nil }}
	got := e.evaluate(time.Now())
	if a, ok := got[key(KindUndeclaredNode, "s1")]; !ok || len(got) != 1 || a.Severity != SevWarning {
		t.Fatalf("alerts = %+v", got)
	}
}
