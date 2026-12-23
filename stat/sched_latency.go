package stat

import (
	"math"
	"runtime/metrics"
	"time"

	pbstat "github.com/on-keyday/kscale/protobuf/proto/stat"
)

// schedLatencyWindow is the time a SchedLatency summarizes.
const schedLatencyWindow = time.Minute

// SchedLatency summarizes how long the goroutines of this process were ready to run before
// they ran, over the last minute: a delay inside the process, whatever the network does. The
// runtime only has a histogram since the start of the process, so it keeps the ones of the
// last minute to subtract. Not safe for concurrent use.
type SchedLatency struct {
	past []schedSample // oldest first
}

type schedSample struct {
	at     time.Time
	counts []uint64
}

// Sample reads the histogram and returns the summary since the one from a minute ago, or the
// oldest if there is none that old. It returns nil when there is nothing to summarize (the
// first call, or no goroutine was measured): that is not a latency of 0.
func (l *SchedLatency) Sample(now time.Time) *pbstat.ProcessStat {
	s := []metrics.Sample{{Name: "/sched/latencies:seconds"}} // new each time: Read reuses its memory
	metrics.Read(s)
	if s[0].Value.Kind() != metrics.KindFloat64Histogram {
		return nil
	}
	h := s[0].Value.Float64Histogram()
	return l.add(now, h.Counts, h.Buckets)
}

// add is Sample for a histogram that was read: counts[i] is for buckets[i] to buckets[i+1].
func (l *SchedLatency) add(now time.Time, counts []uint64, buckets []float64) *pbstat.ProcessStat {
	l.past = append(l.past, schedSample{now, counts})
	for len(l.past) > 2 && now.Sub(l.past[1].at) >= schedLatencyWindow {
		l.past = l.past[1:]
	}
	diff := make([]uint64, len(counts))
	var n uint64
	for i, c := range l.past[0].counts {
		diff[i] = counts[i] - c
		n += diff[i]
	}
	if n == 0 {
		return nil
	}
	return (&ProcessStat{
		SchedLatencyP50:     bucketQuantile(diff, buckets, n, 0.50),
		SchedLatencyP99:     bucketQuantile(diff, buckets, n, 0.99),
		SchedLatencySamples: n,
	}).ToProto()
}

// bucketQuantile returns the upper bound of the bucket the quantile is in: at most this long.
// The last bucket has none, so there it is the lower bound.
func bucketQuantile(counts []uint64, buckets []float64, n uint64, q float64) time.Duration {
	rank := uint64(math.Ceil(q * float64(n)))
	var sum uint64
	for i, c := range counts {
		if sum += c; sum >= rank {
			bound := buckets[i+1]
			if math.IsInf(bound, 1) {
				bound = buckets[i]
			}
			return time.Duration(bound * float64(time.Second))
		}
	}
	return 0 // not reached: the counts add up to n
}
