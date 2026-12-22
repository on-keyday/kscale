package server

import (
	"testing"

	"github.com/on-keyday/kscale/popcache/edge"
)

type stateStatsEdge struct {
	fakeEdge
	st edge.StateStats
}

func (e *stateStatsEdge) SweepState() edge.StateStats { return e.st }

// The gauges follow the state's use up and down, the totals only grow.
func TestStateMetrics(t *testing.T) {
	fe := &stateStatsEdge{}
	s, _ := serverWithEdge(t, fe)
	for _, st := range []edge.StateStats{
		{Entries: 3, Bytes: 1500, Evictions: 2, TooLarge: 1},
		{Entries: 3, Bytes: 1500, Evictions: 2, TooLarge: 1},
		{Entries: 1, Bytes: 500, Evictions: 7, TooLarge: 4},
	} {
		fe.st = st
		s.syncStateMetrics()
		m := s.connStat.GetMetrics()
		got := edge.StateStats{Entries: int(m.WasmStateEntries), Bytes: int64(m.WasmStateBytes), Evictions: m.WasmStateEvictionsTotal, TooLarge: m.WasmStateTooLargeTotal}
		if got != st {
			t.Errorf("metrics %+v, want %+v", got, st)
		}
	}
}
