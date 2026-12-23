package pathprobe

import (
	"fmt"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

// TestMetrics: /metrics has what is probed now, and nothing once the balancer stopped.
func TestMetrics(t *testing.T) {
	b := newBench(t)
	reg := prometheus.NewRegistry()
	if err := reg.Register(b.Prober); err != nil {
		t.Fatal(err)
	}
	gather := func() map[string]float64 {
		t.Helper()
		families, err := reg.Gather()
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]float64{}
		for _, f := range families {
			for _, m := range f.Metric {
				out[fmt.Sprintf("%s %s", f.GetName(), m.Label[0].GetValue())] = m.GetGauge().GetValue() + m.GetCounter().GetValue()
			}
		}
		return out
	}
	for range 4 {
		b.reply(b.next()[testD1.Addr], 2*time.Millisecond, nil)
	}
	got := gather()
	const pre = "ksdk_l4lb_path_probe_"
	up, down := " "+testD1.Addr.String(), " "+testD2.Addr.String()
	for name, want := range map[string]float64{
		"reachable" + up: 1, "reachable" + down: 0, "sent_total" + up: 4, "lost_total" + up: 0,
		"sent_total" + down: 3, "lost_total" + down: 3, "rtt_seconds" + up: 0.002,
	} {
		if v, ok := got[pre+name]; !ok || v != want {
			t.Errorf("%s = %v (present: %v), want %v", name, v, ok, want)
		}
	}
	for _, name := range []string{"rtt_seconds" + down, "last_success_timestamp_seconds" + down} {
		if _, ok := got[pre+name]; ok {
			t.Errorf("%s of a destination that never answered", name)
		}
	}
	b.targets = nil
	b.next()
	if got := gather(); len(got) != 0 {
		t.Errorf("after the stop: %v", got)
	}
}
