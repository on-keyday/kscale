package dataplane

import (
	"testing"

	"github.com/prometheus/client_golang/prometheus"
)

func TestGoCollectorHasSchedLatencies(t *testing.T) {
	reg := prometheus.NewRegistry()
	reg.MustRegister(goCollector())
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, mf := range mfs {
		found[mf.GetName()] = true
	}
	if !found["go_sched_latencies_seconds"] || !found["go_goroutines"] {
		t.Errorf("got %v", found)
	}
}
