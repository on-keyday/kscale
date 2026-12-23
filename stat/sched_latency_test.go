package stat

import (
	"math"
	"testing"
	"time"
)

func TestSchedLatencyWindow(t *testing.T) {
	buckets := []float64{0, 0.001, 0.002, 0.1, math.Inf(1)}
	at := time.Unix(1000, 0)
	var l SchedLatency
	step := func(after time.Duration, counts ...uint64) (p50, p99 time.Duration, n uint64) {
		at = at.Add(after)
		p := l.add(at, counts, buckets)
		if p == nil {
			return 0, 0, 0
		}
		return time.Duration(p.SchedLatencyP50), time.Duration(p.SchedLatencyP99), p.SchedLatencySamples
	}
	const ms = time.Millisecond
	for i, c := range []struct {
		after    time.Duration
		counts   []uint64
		p50, p99 time.Duration
		n        uint64
	}{
		{0, []uint64{1000, 0, 500, 0}, 0, 0, 0},                             // what was before is unknown
		{2 * time.Second, []uint64{1000, 0, 500, 0}, 0, 0, 0},               // nothing ran: no summary
		{2 * time.Second, []uint64{1098, 0, 502, 0}, 1 * ms, 100 * ms, 100}, // the 99th of 100 is slow
		{2 * time.Second, []uint64{1099, 0, 502, 0}, 1 * ms, 100 * ms, 101},
		{60 * time.Second, []uint64{1099, 10, 502, 0}, 2 * ms, 2 * ms, 10},    // the slow ones are over a minute ago
		{60 * time.Second, []uint64{1099, 10, 502, 7}, 100 * ms, 100 * ms, 7}, // no upper bound: the lower
	} {
		p50, p99, n := step(c.after, c.counts...)
		if p50 != c.p50 || p99 != c.p99 || n != c.n {
			t.Errorf("step %d: got %v %v %d, want %v %v %d", i, p50, p99, n, c.p50, c.p99, c.n)
		}
	}
	for range 100 {
		step(2*time.Second, 1099, 10, 502, 7)
	}
	if len(l.past) > 32 {
		t.Errorf("keeps %d histograms", len(l.past))
	}
}

// The runtime has the histogram, and its form is what add expects.
func TestSchedLatencyOfThisProcess(t *testing.T) {
	var l SchedLatency
	if got := l.Sample(time.Now()); got != nil {
		t.Fatalf("first: %+v", got)
	}
	done := make(chan struct{})
	for range 1000 { // the runtime measures one in eight
		go func() { done <- struct{}{} }()
	}
	for range 1000 {
		<-done
	}
	got := l.Sample(time.Now())
	if got == nil || got.SchedLatencySamples == 0 || got.SchedLatencyP99 <= 0 || got.SchedLatencyP99 < got.SchedLatencyP50 {
		t.Fatalf("got %+v", got)
	}
}
