package main

import (
	"github.com/on-keyday/kscale/nodeclock"
	"github.com/prometheus/client_golang/prometheus"
)

// nodeClockCollector exports the measured clocks of the connected nodes. A node whose clock
// was not measured lately has no sample.
type nodeClockCollector struct {
	readings                                  func() map[string]nodeclock.Reading
	offset, offsetError, synced, maxKernelErr *prometheus.Desc
}

func newNodeClockCollector(readings func() map[string]nodeclock.Reading) prometheus.Collector {
	desc := func(name, help string) *prometheus.Desc {
		return prometheus.NewDesc("kscale_node_clock_"+name, help, []string{"node"}, nil)
	}
	return &nodeClockCollector{
		readings:     readings,
		offset:       desc("offset_seconds", "The node's clock less the control plane's. Negative: the node is behind."),
		offsetError:  desc("offset_error_seconds", "The most that kscale_node_clock_offset_seconds can be off: half of the round trip of its measurement."),
		synced:       desc("synced", "0 if nothing keeps the clock of the node's host synchronized, by its kernel, else 1."),
		maxKernelErr: desc("max_error_seconds", "The kernel's maximum error of the node's clock (adjtimex). It grows until a time daemon sets the clock, up to 16."),
	}
}

func (c *nodeClockCollector) Describe(ch chan<- *prometheus.Desc) {
	for _, d := range []*prometheus.Desc{c.offset, c.offsetError, c.synced, c.maxKernelErr} {
		ch <- d
	}
}

func (c *nodeClockCollector) Collect(ch chan<- prometheus.Metric) {
	for cn, r := range c.readings() {
		gauge := func(d *prometheus.Desc, v float64) {
			ch <- prometheus.MustNewConstMetric(d, prometheus.GaugeValue, v, cn)
		}
		gauge(c.offset, r.Offset.Seconds())
		gauge(c.offsetError, r.Error.Seconds())
		if k := r.Kernel; k != nil {
			synced := 0.0
			if k.Synced {
				synced = 1
			}
			gauge(c.synced, synced)
			gauge(c.maxKernelErr, k.MaxError.Seconds())
		}
	}
}
