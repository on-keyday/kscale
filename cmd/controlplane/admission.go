package main

import (
	"github.com/on-keyday/kscale/peer"
	"github.com/prometheus/client_golang/prometheus"
)

// admissionCollector exports peer.AdmissionStats.
type admissionCollector struct {
	stats   func() peer.AdmissionStats
	waiting *prometheus.Desc
	dropped *prometheus.Desc
}

func newAdmissionCollector(stats func() peer.AdmissionStats) prometheus.Collector {
	return &admissionCollector{
		stats: stats,
		waiting: prometheus.NewDesc("kscale_cp_unauthenticated_connections",
			"Connections to the control plane waiting for authentication.", nil, nil),
		dropped: prometheus.NewDesc("kscale_cp_unauthenticated_dropped_total",
			"Connections closed before authentication because a limit was reached. limit: total or source. action: refused (the new connection) or evicted (one that had been silent, to admit the new one).",
			[]string{"limit", "action"}, nil),
	}
}

func (c *admissionCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- c.waiting
	ch <- c.dropped
}

func (c *admissionCollector) Collect(ch chan<- prometheus.Metric) {
	s := c.stats()
	ch <- prometheus.MustNewConstMetric(c.waiting, prometheus.GaugeValue, float64(s.Waiting))
	for _, d := range []struct {
		limit, action string
		n             uint64
	}{
		{"total", "refused", s.RefusedTotal},
		{"total", "evicted", s.EvictedTotal},
		{"source", "refused", s.RefusedPerSource},
		{"source", "evicted", s.EvictedPerSource},
	} {
		ch <- prometheus.MustNewConstMetric(c.dropped, prometheus.CounterValue, float64(d.n), d.limit, d.action)
	}
}
