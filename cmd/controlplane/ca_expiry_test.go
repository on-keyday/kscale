package main

import (
	"bytes"
	"crypto/x509"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/on-keyday/kscale/ca"
	"github.com/prometheus/client_golang/prometheus"
)

func TestCAExpiryGauge_MatchesCertificate(t *testing.T) {
	caObj, err := setupCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	reg := prometheus.NewRegistry()
	reg.MustRegister(newCAExpiryGauge(caObj))
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	if len(mfs) != 1 || mfs[0].GetName() != "kscale_ca_not_after_seconds" || len(mfs[0].GetMetric()) != 1 {
		t.Fatalf("unexpected metric families: %v", mfs)
	}
	cert, err := x509.ParseCertificate(caObj.CACertificate())
	if err != nil {
		t.Fatal(err)
	}
	if got, want := mfs[0].GetMetric()[0].GetGauge().GetValue(), float64(cert.NotAfter.Unix()); got != want {
		t.Fatalf("kscale_ca_not_after_seconds = %v, want the CA certificate's NotAfter %v", got, want)
	}
}

// A fresh CA from setupCA gets DefaultCAValidity, not the old 365 days.
func TestSetupCA_NewCAValidity(t *testing.T) {
	caObj, err := setupCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	info := caObj.CAInfo()
	if got := info.NotAfter.Sub(info.NotBefore); got < ca.DefaultCAValidity-time.Minute {
		t.Fatalf("new CA validity = %v, want ~%v", got, ca.DefaultCAValidity)
	}
}

func TestLogCAExpiry_Levels(t *testing.T) {
	notAfter := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	info := ca.CAInfo{CommonName: "kscale Root CA", NotAfter: notAfter}
	for _, tc := range []struct {
		before time.Duration
		level  string
	}{
		{365 * 24 * time.Hour, "level=INFO"},
		{89 * 24 * time.Hour, "level=WARN"},
	} {
		var buf bytes.Buffer
		logCAExpiry(slog.New(slog.NewTextHandler(&buf, nil)), info, notAfter.Add(-tc.before))
		if !strings.Contains(buf.String(), tc.level) {
			t.Errorf("%v before expiry: got %q, want %s", tc.before, buf.String(), tc.level)
		}
	}
}

// The CA info read after a restart is the persisted CA's, not a new one.
func TestSetupCA_ReloadKeepsCAInfo(t *testing.T) {
	dir := t.TempDir()
	a, err := setupCA(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "ca_state.dat")); err != nil {
		t.Fatal(err)
	}
	b, err := setupCA(dir)
	if err != nil {
		t.Fatal(err)
	}
	if a.CAInfo() != b.CAInfo() {
		t.Fatalf("CAInfo changed across reload: %+v vs %+v", a.CAInfo(), b.CAInfo())
	}
}
