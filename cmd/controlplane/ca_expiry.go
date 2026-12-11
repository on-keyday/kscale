package main

import (
	"log/slog"
	"time"

	"github.com/on-keyday/kscale/ca"
	"github.com/prometheus/client_golang/prometheus"
)

// caExpiryWarnThreshold is how close to its NotAfter the root CA has to be for the CP
// to warn at startup. A rollover (docs/ca-rollover.md) has to reach every node, and a
// node only picks up the new CA when it renews its certificate, so the warning has to
// come well before the expiry.
const caExpiryWarnThreshold = 90 * 24 * time.Hour

// newCAExpiryGauge exports the root CA's NotAfter as unix seconds, read from the CA
// certificate on every scrape. Alert on `kscale_ca_not_after_seconds - time()`.
func newCAExpiryGauge(caObj *ca.CA) prometheus.GaugeFunc {
	return prometheus.NewGaugeFunc(prometheus.GaugeOpts{
		Name: "kscale_ca_not_after_seconds",
		Help: "NotAfter of the root CA certificate, in unix seconds. Every certificate the CA issued stops verifying at this time.",
	}, func() float64 {
		return float64(caObj.CAInfo().NotAfter.Unix())
	})
}

// logCAExpiry logs the root CA's expiry at startup: WARN when it is within
// caExpiryWarnThreshold, INFO otherwise. An already expired CA never gets here:
// setupCA fails with ca.ErrCAExpired.
func logCAExpiry(logger *slog.Logger, info ca.CAInfo, now time.Time) {
	remaining := info.Remaining(now)
	attrs := []any{
		"common_name", info.CommonName,
		"not_after", info.NotAfter.UTC().Format(time.RFC3339),
		"remaining_days", int64(remaining / (24 * time.Hour)),
	}
	if remaining < caExpiryWarnThreshold {
		logger.Warn("root CA certificate expires soon: start a CA rollover before it does (docs/ca-rollover.md)", attrs...)
		return
	}
	logger.Info("root CA certificate", attrs...)
}
