package nodewatch

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

func roomExposition(metric string, used, capacity int) string {
	return fmt.Sprintf("# TYPE up_x gauge\nup_x{instance=\"g1.net\"} 1\n"+
		"# TYPE %[1]s gauge\n%[1]s{instance=\"s1.net\"} %[2]d\n# TYPE %[1]s_capacity gauge\n%[1]s_capacity{instance=\"s1.net\"} %[3]d\n",
		metric, used, capacity)
}

// Each thing egress sessions can run out of is a finding from 80 % on.
func TestEgressRoom(t *testing.T) {
	call := fakeCaller(map[string]string{"node_list": metricsNodes}, nil)
	check := func(metric string, used, capacity int) []Finding {
		return CheckMetrics(context.Background(), call, scrapeOf(roomExposition(metric, used, capacity), nil))
	}
	for metric, key := range map[string]string{
		"ksdk_workload_netdp_egress_sessions":     "egress_room:s1.net:sessions",
		"ksdk_workload_netdp_egress_shared":       "egress_room:s1.net:shared",
		"ksdk_workload_netdp_egress_remote_ports": "egress_room:s1.net:ports",
	} {
		f := check(metric, 800, 1000)
		if len(f) != 1 || f[0].Key != key || f[0].Settling || f[0].Level != 0 || !strings.Contains(f[0].Text, "800 of 1000 (80%)") {
			t.Errorf("%s at 80%%: %+v", metric, f)
		}
		if f := check(metric, 960, 1000); len(f) != 1 || f[0].Level != 1 {
			t.Errorf("%s at 96%%: %+v, want a worse one", metric, f)
		}
		if f := check(metric, 699, 1000); len(f) != 0 {
			t.Errorf("%s at 69.9%%: %+v", metric, f)
		}
		if f := check(metric, 0, 0); len(f) != 0 {
			t.Errorf("%s of a node without a table: %+v", metric, f)
		}
	}

	// Just below the line nobody is told, but what was told is not over yet.
	const m = "ksdk_workload_netdp_egress_sessions"
	a, now := NewAlerter(), time.Now()
	plan := func(used int) int {
		n := a.Plan(now, check(m, used, 1000))
		for _, x := range n {
			a.Delivered(x)
		}
		return len(n)
	}
	for i, c := range []struct{ used, notices int }{{790, 0}, {810, 1}, {790, 0}, {810, 0}, {600, 1}} {
		if n := plan(c.used); n != c.notices {
			t.Errorf("step %d, %d of 1000: %d notices, want %d", i, c.used, n, c.notices)
		}
	}
}

// Around 95 % it is told once that it got worse, also when notices about something else
// go out in between; again only after it was below 90 %.
func TestEgressRoomWorseOnce(t *testing.T) {
	call := fakeCaller(map[string]string{"node_list": metricsNodes}, nil)
	a, now := NewAlerter(), time.Now()
	for i, c := range []struct {
		used  int
		other bool // another finding is there
		worse bool
	}{
		{850, false, false}, {960, false, true}, {940, true, false}, {960, true, false}, {910, false, false}, {960, false, false},
		{890, false, false}, {960, false, true}, {890, true, false}, {960, true, true},
	} {
		fs := CheckMetrics(context.Background(), call, scrapeOf(roomExposition("ksdk_workload_netdp_egress_sessions", c.used, 1000), nil))
		if c.other {
			fs = append(fs, Finding{Key: "node:x", Text: "node x is Error"})
		}
		text := ""
		for _, n := range a.Plan(now, fs) {
			text += n.Text
			a.Delivered(n)
		}
		if got := strings.Contains(text, "worse: "); got != c.worse {
			t.Errorf("step %d, %d of 1000: worse %v, want %v: %q", i, c.used, got, c.worse, text)
		}
	}
}

// SNAT ports that the node's own sockets can get are a finding, however few.
func TestEgressPortsUnreserved(t *testing.T) {
	call := fakeCaller(map[string]string{"node_list": metricsNodes}, nil)
	for n, want := range map[int]int{0: 0, 1: 1, 4536: 1} {
		text := fmt.Sprintf("# TYPE up_x gauge\nup_x{instance=\"g1.net\"} 1\n"+
			"# TYPE ksdk_workload_netdp_egress_ports_unreserved gauge\nksdk_workload_netdp_egress_ports_unreserved{instance=\"s1.net\"} %d\n", n)
		f := CheckMetrics(context.Background(), call, scrapeOf(text, nil))
		if len(f) != want || want == 1 && (f[0].Key != "egress_ports:s1.net" || !strings.Contains(f[0].Text, fmt.Sprintf("give %d of", n))) {
			t.Errorf("%d ports: %+v", n, f)
		}
	}
}
