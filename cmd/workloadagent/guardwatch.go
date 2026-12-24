package main

import (
	"context"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

// guardWatch looks regularly whether every pod still has the CNI plugin's guard
// (netdp.Datapath.Unguarded), which fences the pods once this agent is gone
// and keeps forwarded traffic from them at all times, and says so in the log and in /metrics. It repairs nothing: the guard is
// root's, so that this agent cannot take it away. See docs/pod-guard.md.
type guardWatch struct {
	check  func() ([]string, error)
	every  time.Duration
	logger *slog.Logger
	now    func() time.Time

	mu      sync.Mutex
	at      time.Time // the last look
	missing []string
	err     error
}

func (g *guardWatch) run(ctx context.Context) {
	t := time.NewTicker(g.every)
	defer t.Stop()
	for {
		g.look()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// look checks once and logs what changed since the last look.
func (g *guardWatch) look() {
	missing, err := g.check()
	g.mu.Lock()
	defer g.mu.Unlock()
	was, wasErr := strings.Join(g.missing, " "), g.err
	g.at, g.missing, g.err = g.now(), missing, err
	switch is := strings.Join(missing, " "); {
	case is == was:
	case is != "":
		g.logger.Warn("pod guard missing: without the ingress one nothing fences the pod while the agent is down, without the egress one the node forwards to the pod even now (as root: kscale-cni ensure-guards)", "missing", missing)
	case err == nil:
		g.logger.Info("pod guard: back on every pod")
	}
	switch {
	case err != nil && (wasErr == nil || err.Error() != wasErr.Error()):
		g.logger.Warn("pod guard: could not look at every pod", "error", err)
	case err == nil && wasErr != nil:
		g.logger.Info("pod guard: every pod can be looked at again")
	}
}

var (
	guardMissingDesc = prometheus.NewDesc("ksdk_workload_pod_guard_missing", "Pods' hooks that have no program of the CNI plugin's pod guard (two per pod). Without the ingress one nothing fences the pod while the agent is down; without the egress one the node forwards to the pod even now. No series: not known (see pod_guard_check_ok).", nil, nil)
	guardCheckOKDesc = prometheus.NewDesc("ksdk_workload_pod_guard_check_ok", "Whether the last look for the pod guards saw every pod and is recent.", nil, nil)
)

// Describe implements prometheus.Collector.
func (g *guardWatch) Describe(ch chan<- *prometheus.Desc) {
	ch <- guardMissingDesc
	ch <- guardCheckOKDesc
}

// Collect implements prometheus.Collector with the state after the last look.
func (g *guardWatch) Collect(ch chan<- prometheus.Metric) {
	g.mu.Lock()
	defer g.mu.Unlock()
	recent := !g.at.IsZero() && g.now().Sub(g.at) <= 3*g.every
	ok := 0.0
	if recent && g.err == nil {
		ok = 1
	}
	ch <- prometheus.MustNewConstMetric(guardCheckOKDesc, prometheus.GaugeValue, ok)
	// What was found missing is missing, also if the look did not see every pod.
	if ok == 1 || (recent && len(g.missing) > 0) {
		ch <- prometheus.MustNewConstMetric(guardMissingDesc, prometheus.GaugeValue, float64(len(g.missing)))
	}
}

var _ prometheus.Collector = (*guardWatch)(nil)
