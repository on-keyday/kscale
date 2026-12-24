package main

import (
	"github.com/prometheus/client_golang/prometheus"

	"github.com/on-keyday/kscale/workload/netdp"
)

var egressSessionsDesc = prometheus.NewDesc("ksdk_workload_container_egress_sessions",
	"Egress sessions that the container held in the node's session table after the last sweep (docs/egress-sessions.md). Only containers with an egress declaration.",
	[]string{"container"}, nil)

// egressUse exports whose the sessions in the node's egress session table are. How
// full the table is as a whole is in the node's stats (netdp.Datapath.Metrics).
type egressUse struct {
	use func() (netdp.SNATUse, bool)
}

// Describe implements prometheus.Collector.
func (e egressUse) Describe(ch chan<- *prometheus.Desc) { ch <- egressSessionsDesc }

// Collect implements prometheus.Collector.
func (e egressUse) Collect(ch chan<- prometheus.Metric) {
	use, ok := e.use()
	if !ok {
		return
	}
	for name, n := range use.PerContainer {
		ch <- prometheus.MustNewConstMetric(egressSessionsDesc, prometheus.GaugeValue, float64(n), name)
	}
}

var _ prometheus.Collector = egressUse{}
