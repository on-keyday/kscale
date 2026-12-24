package main

import (
	"maps"
	"testing"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/on-keyday/kscale/stat"
	"github.com/on-keyday/kscale/workload/netdp"
	"github.com/on-keyday/kscale/workload/netdp/netdpmetrics"
)

// Whose the egress sessions are is a series per container; before the first sweep
// there is none, not a 0.
func TestEgressUseMetrics(t *testing.T) {
	ok := false
	c := egressUse{use: func() (netdp.SNATUse, bool) {
		return netdp.SNATUse{PerContainer: map[string]int{"web": 12, "idle": 0}}, ok
	}}
	series := func() map[string]float64 {
		t.Helper()
		reg := prometheus.NewRegistry()
		reg.MustRegister(c)
		fams, err := reg.Gather()
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]float64{}
		for _, f := range fams {
			for _, m := range f.GetMetric() {
				out[f.GetName()+"/"+m.GetLabel()[0].GetValue()] = m.GetGauge().GetValue()
			}
		}
		return out
	}
	if got := series(); len(got) != 0 {
		t.Fatalf("before the first sweep: %v", got)
	}
	ok = true
	want := map[string]float64{"ksdk_workload_container_egress_sessions/idle": 0, "ksdk_workload_container_egress_sessions/web": 12}
	if got := series(); !maps.Equal(got, want) {
		t.Fatalf("series %v, want %v", got, want)
	}
	found := false
	for _, mc := range (&workloadHooks{dp: netdp.New(nil)}).MetricsCollectors() {
		_, is := mc.(egressUse)
		found = found || is
	}
	if !found {
		t.Error("the agent does not register it for /metrics")
	}
}

// The use of the node's table is in what the agent serves.
func TestEgressTableMetrics(t *testing.T) {
	m := &stat.PromMetrics{WorkloadNetdpEnabled: true}
	m.UpdateWorkloadStat(&stat.WorkloadStat{NetdpStats: netdpmetrics.NetdpMetrics{EgressSessions: 5, EgressSessionsCapacity: 65536}})
	if m.WorkloadNetdpEgressSessions != 5 || m.WorkloadNetdpEgressSessionsCapacity != 65536 {
		t.Errorf("sessions %v of %v", m.WorkloadNetdpEgressSessions, m.WorkloadNetdpEgressSessionsCapacity)
	}
}
