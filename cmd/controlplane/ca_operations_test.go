package main

import (
	"crypto/ed25519"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

func TestCAOperationsCollector(t *testing.T) {
	caObj, err := setupCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	reg := prometheus.NewPedanticRegistry()
	reg.MustRegister(newCAOperationsCollector(caObj))
	gather := func() map[string]float64 {
		t.Helper()
		mfs, err := reg.Gather()
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]float64{}
		for _, mf := range mfs {
			for _, m := range mf.GetMetric() {
				key := mf.GetName()
				for _, l := range m.GetLabel() {
					key += " " + l.GetValue()
				}
				got[key] = m.GetCounter().GetValue()
			}
		}
		return got
	}

	before := gather()
	for k, v := range before {
		if v != 0 {
			t.Errorf("%s = %v before anything happened", k, v)
		}
	}
	const cn = "node1.metrics.test"
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := caObj.IssueCertificate(cn, pub, "app", time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := caObj.RevokeCertificate(cn); err != nil {
		t.Fatal(err)
	}
	if err := caObj.RevokeCertificate(cn); err == nil {
		t.Fatal("revoked a name without a certificate")
	}
	want := map[string]float64{
		"kscale_ca_operations_total issue ok":         1,
		"kscale_ca_operations_total revoke ok":        1,
		"kscale_ca_operations_total revoke not_found": 1,
	}
	after := gather()
	for k, v := range after {
		if _, ok := before[k]; !ok {
			t.Errorf("new series %s", k)
		}
		if v != want[k] {
			t.Errorf("%s = %v, want %v", k, v, want[k])
		}
	}
	// Also the series that are still 0 are there: an increase from nothing is not seen.
	for _, k := range []string{
		"kscale_ca_operations_total renew ok", "kscale_ca_operations_total connect cert_revoked",
		"kscale_ca_operations_total bootstrap token_invalid", "kscale_ca_operations_total issue ok",
		"kscale_ca_operations_total revoke ok", "kscale_ca_operations_total revoke not_found",
		"kscale_ca_sessions_closed_total revoked", "kscale_ca_sessions_closed_total expired",
		"kscale_ca_sessions_closed_total replaced",
	} {
		if _, ok := after[k]; !ok {
			t.Errorf("no series %s", k)
		}
	}
}
