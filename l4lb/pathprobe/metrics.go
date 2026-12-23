package pathprobe

import "github.com/prometheus/client_golang/prometheus"

func desc(name, help string) *prometheus.Desc {
	return prometheus.NewDesc("ksdk_l4lb_path_probe_"+name, help, []string{"dest"}, nil)
}

var (
	sentDesc        = desc("sent_total", "Path probes (IPIP, as the balancer forwards) to the destination whose outcome is known; one that could not be sent counts as lost")
	lostDesc        = desc("lost_total", "Path probes to the destination that were not answered in time")
	reachableDesc   = desc("reachable", "1 if the destination answers path probes, 0 if the last ones in a row were all lost; no series while that is not known")
	rttDesc         = desc("rtt_seconds", "Mean round trip time of the path probes answered in the last minute; no series if none was")
	lastSuccessDesc = desc("last_success_timestamp_seconds", "When a path probe was last answered; no series if none was")
)

// Describe implements prometheus.Collector.
func (p *Prober) Describe(ch chan<- *prometheus.Desc) {
	for _, d := range []*prometheus.Desc{sentDesc, lostDesc, reachableDesc, rttDesc, lastSuccessDesc} {
		ch <- d
	}
}

// Collect implements prometheus.Collector. A destination that is not probed any more, or
// a balancer that does not run, has no series.
func (p *Prober) Collect(ch chan<- prometheus.Metric) {
	stats, _ := p.Stat()
	for _, s := range stats {
		send := func(d *prometheus.Desc, t prometheus.ValueType, v float64) {
			ch <- prometheus.MustNewConstMetric(d, t, v, s.Dest)
		}
		send(sentDesc, prometheus.CounterValue, float64(s.SentTotal))
		send(lostDesc, prometheus.CounterValue, float64(s.LostTotal))
		switch s.State {
		case StateReachable:
			send(reachableDesc, prometheus.GaugeValue, 1)
		case StateUnreachable:
			send(reachableDesc, prometheus.GaugeValue, 0)
		}
		if s.ProbeRTT > 0 {
			send(rttDesc, prometheus.GaugeValue, s.ProbeRTT.Seconds())
		}
		if s.LastSuccess > 0 {
			send(lastSuccessDesc, prometheus.GaugeValue, float64(s.LastSuccess))
		}
	}
}
