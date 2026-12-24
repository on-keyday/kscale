package main

import (
	"github.com/on-keyday/kscale/ca"
	"github.com/prometheus/client_golang/prometheus"
)

// caOperationsCollector exports how the CA's operations ended (docs/ca-metrics.md).
type caOperationsCollector struct {
	ca             *ca.CA
	operations     *prometheus.Desc
	sessionsClosed *prometheus.Desc
}

func newCAOperationsCollector(caObj *ca.CA) prometheus.Collector {
	return &caOperationsCollector{
		ca: caObj,
		operations: prometheus.NewDesc("kscale_ca_operations_total",
			"Handshakes with the CA, certificates it issued to others without one, and revocations, by how they ended. result: ok, or why not.",
			[]string{"operation", "result"}, nil),
		sessionsClosed: prometheus.NewDesc("kscale_ca_sessions_closed_total",
			"Connections closed after they were admitted, because their certificate was no longer valid. reason: revoked, expired or replaced.",
			[]string{"reason"}, nil),
	}
}

func (c *caOperationsCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- c.operations
	ch <- c.sessionsClosed
}

func (c *caOperationsCollector) Collect(ch chan<- prometheus.Metric) {
	for _, o := range c.ca.OperationCounts() {
		ch <- prometheus.MustNewConstMetric(c.operations, prometheus.CounterValue, float64(o.Count), o.Operation, o.Result)
	}
	for _, s := range c.ca.SessionCloseCounts() {
		ch <- prometheus.MustNewConstMetric(c.sessionsClosed, prometheus.CounterValue, float64(s.Count), s.Reason)
	}
}
