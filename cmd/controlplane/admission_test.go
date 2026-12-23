package main

import (
	"testing"

	"github.com/on-keyday/kscale/peer"
	"github.com/prometheus/client_golang/prometheus"
)

func TestAdmissionCollector(t *testing.T) {
	reg := prometheus.NewPedanticRegistry()
	reg.MustRegister(newAdmissionCollector(func() peer.AdmissionStats {
		return peer.AdmissionStats{Waiting: 5, RefusedTotal: 1, EvictedTotal: 2, RefusedPerSource: 3, EvictedPerSource: 4}
	}))
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]float64{}
	for _, mf := range mfs {
		for _, m := range mf.GetMetric() {
			key := mf.GetName()
			for _, l := range m.GetLabel() {
				key += " " + l.GetValue()
			}
			got[key] = m.GetGauge().GetValue() + m.GetCounter().GetValue()
		}
	}
	want := map[string]float64{ // labels sorted by name: action, limit
		"kscale_cp_unauthenticated_connections":                  5,
		"kscale_cp_unauthenticated_dropped_total refused total":  1,
		"kscale_cp_unauthenticated_dropped_total evicted total":  2,
		"kscale_cp_unauthenticated_dropped_total refused source": 3,
		"kscale_cp_unauthenticated_dropped_total evicted source": 4,
	}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %v, want %v", k, got[k], v)
		}
	}
}
