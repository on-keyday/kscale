package main

import (
	"maps"
	"testing"
	"time"

	"github.com/on-keyday/kscale/nodeclock"
	"github.com/prometheus/client_golang/prometheus"
)

func TestNodeClockCollector(t *testing.T) {
	reg := prometheus.NewPedanticRegistry()
	reg.MustRegister(newNodeClockCollector(func() map[string]nodeclock.Reading {
		return map[string]nodeclock.Reading{
			"a": {Offset: -90 * time.Second, Error: 5 * time.Millisecond, Kernel: &nodeclock.Kernel{Synced: true, MaxError: 250 * time.Millisecond}},
			"b": {Offset: time.Second, Kernel: &nodeclock.Kernel{MaxError: 16 * time.Second}},
			"c": {},
		}
	}))
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]float64{}
	for _, mf := range mfs {
		for _, m := range mf.GetMetric() {
			got[mf.GetName()+" "+m.GetLabel()[0].GetValue()] = m.GetGauge().GetValue()
		}
	}
	want := map[string]float64{
		"kscale_node_clock_offset_seconds a": -90, "kscale_node_clock_offset_error_seconds a": 0.005,
		"kscale_node_clock_synced a": 1, "kscale_node_clock_max_error_seconds a": 0.25,
		"kscale_node_clock_offset_seconds b": 1, "kscale_node_clock_offset_error_seconds b": 0,
		"kscale_node_clock_synced b": 0, "kscale_node_clock_max_error_seconds b": 16,
		// c could not tell of its kernel: that is not unsynchronized.
		"kscale_node_clock_offset_seconds c": 0, "kscale_node_clock_offset_error_seconds c": 0,
	}
	if !maps.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}
