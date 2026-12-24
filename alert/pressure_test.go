package alert

import (
	"slices"
	"strings"
	"testing"
	"time"

	pbstat "github.com/on-keyday/kscale/protobuf/proto/stat"
)

// host is a 4-core host with this CPU usage, load and pressure (avg60, by "resource kind").
func host(cpu, load float64, pressure map[string]float64) *pbstat.HostRealtimeStat {
	hr := &pbstat.HostRealtimeStat{CpuUsages: []float64{cpu, cpu, cpu, cpu}, LoadAvg: []float64{load, load, load}}
	for k, pct := range pressure {
		resource, kind, _ := strings.Cut(k, " ")
		hr.Pressure = append(hr.Pressure, &pbstat.PressureStat{Resource: resource, Kind: kind, Avg60: pct})
	}
	return hr
}

func TestResourceHigh(t *testing.T) {
	type psi = map[string]float64
	for _, c := range []struct {
		name string
		hr   *pbstat.HostRealtimeStat
		want string // in the message; "": no alert
	}{
		{"tasks wait for a CPU", host(98, 12, psi{"cpu some": 80}), "waited for a CPU 80%"},
		{"high load, nothing waits", host(20, 40, psi{"cpu some": 1}), ""},
		{"CPUs used up, little waits", host(99, 4, psi{"cpu some": 10}), ""},
		{"waits for its own CPU limit", host(15, 2, psi{"cpu some": 95}), ""},
		{"memory", host(20, 1, psi{"cpu some": 0, "memory some": 40, "memory full": 15}), "for memory 15%"},
		{"memory, some tasks only", host(20, 1, psi{"cpu some": 0, "memory some": 40, "memory full": 5}), ""},
		{"I/O", host(5, 20, psi{"cpu some": 0, "io some": 95, "io full": 90}), "for I/O 90%"},
		{"I/O of a single backup", host(5, 1, psi{"cpu some": 0, "io some": 99, "io full": 99}), ""},
		{"I/O, some tasks only", host(5, 20, psi{"cpu some": 0, "io some": 95, "io full": 40}), ""},
		{"no PSI, high load", host(20, 12, nil), "load 12.00 over 4 cores"},
		{"no PSI, high CPU", host(95, 4, nil), "CPU 95%"},
		{"no PSI, both", host(95, 12, nil), "CPU 95%; load"},
		{"no PSI, fine", host(20, 4, nil), ""},
		{"no CPU pressure read", host(20, 12, psi{"io full": 0}), "load 12.00"},
	} {
		e := resourceEnv(t, "n", "fine")
		e.report("n", nil, c.hr)
		e.report("fine", nil, host(20, 1, psi{"cpu some": 1, "memory full": 0, "io full": 0}))
		got := e.evaluate(time.Now())
		a, ok := got[key(KindResourceHigh, "n")]
		if ok != (c.want != "") || !strings.Contains(a.Message, c.want) || (ok && len(got) != 1) || (!ok && len(got) != 0) {
			t.Errorf("%s: %+v, want %q", c.name, got, c.want)
		}
	}
}

func TestPressureThresholdsCanBeSet(t *testing.T) {
	e := resourceEnv(t, "n")
	e.report("n", nil, host(90, 20, map[string]float64{"cpu some": 90, "memory full": 90, "io full": 90}))
	e.CPUPressurePct, e.MemoryPressurePct, e.IOPressurePct = -1, -1, -1
	if got := e.evaluate(time.Now()); len(got) != 0 {
		t.Errorf("turned off: %+v", got)
	}
	e.IOPressurePct = 85
	if got := e.evaluate(time.Now()); len(got) != 1 {
		t.Errorf("I/O at 85%%: %+v", got)
	}
}

func TestResourceHighDoesNotFlap(t *testing.T) {
	e := resourceEnv(t, "n")
	for i, c := range []struct {
		pct  float64
		want int
	}{{59, 0}, {61, 1}, {59, 1}, {49, 1}, {47, 0}, {59, 0}} {
		e.report("n", nil, host(100, 1, map[string]float64{"cpu some": c.pct}))
		e.tick(time.Now())
		if got := e.Active(); len(got) != c.want {
			t.Errorf("step %d, %v%%: %+v, want %d", i, c.pct, got, c.want)
		}
	}
}

// The usage is a sample of 2s: one with less work does not end the alert, a host that has
// become idle does.
func TestResourceHighOverADipInUsage(t *testing.T) {
	e := resourceEnv(t, "n")
	for i, c := range []struct {
		cpu  float64
		want int
	}{{100, 1}, {30, 1}, {100, 1}, {10, 0}, {10, 0}} {
		if i == 3 { // idle for long
			e.hosts["n"] = hostState{cpu: 10, high: map[string]bool{"cpu some": true}}
		}
		e.report("n", nil, host(c.cpu, 1, map[string]float64{"cpu some": 80}))
		e.tick(time.Now())
		if got := e.Active(); len(got) != c.want {
			t.Errorf("step %d, usage %v%%: %+v, want %d", i, c.cpu, got, c.want)
		}
	}
}

// The load the "io full" pressure is judged by has the same width as the pressure: a load that
// wobbles over its line does not end the alert, and its start time stays where it began.
func TestIOPressureLoadDoesNotFlap(t *testing.T) {
	e := resourceEnv(t, "n")
	var since time.Time
	for i, c := range []struct {
		load float64
		want int
	}{{7.6, 0}, {8.4, 1}, {7.6, 1}, {6.8, 1}, {6.0, 0}, {7.6, 0}} {
		e.report("n", nil, host(0, c.load, map[string]float64{"cpu some": 0, "io full": 90}))
		e.tick(time.Now())
		got := e.Active()
		if len(got) != c.want {
			t.Errorf("step %d, load %.1f over 4 cores: %+v, want %d", i, c.load, got, c.want)
			continue
		}
		if c.want == 0 {
			continue
		}
		if i == 1 {
			since = got[0].Since
		} else if !got[0].Since.Equal(since) {
			t.Errorf("step %d, load %.1f: began at %s, want %s", i, c.load, got[0].Since, since)
		}
	}
}

// The lower threshold for ending is for the resource that was over, not for the others.
func TestPressureOfAnotherResource(t *testing.T) {
	e := resourceEnv(t, "n")
	e.report("n", nil, host(100, 20, map[string]float64{"cpu some": 90, "io full": 45}))
	e.tick(time.Now())
	if got := e.Active(); len(got) != 1 || strings.Contains(got[0].Message, "I/O") {
		t.Fatalf("CPU: %+v", got)
	}
	e.report("n", nil, host(100, 20, map[string]float64{"cpu some": 5, "io full": 45}))
	e.tick(time.Now())
	if got := e.Active(); len(got) != 0 {
		t.Errorf("I/O at 45%% was never over: %+v", got)
	}
}

// firingKinds is the kinds of the alerts an evaluator holds, sorted and joined.
func firingKinds(e *Evaluator) string {
	var out []string
	for _, a := range e.Active() {
		out = append(out, a.Kind)
	}
	slices.Sort(out)
	return strings.Join(out, " ")
}

// Stats that stopped coming neither start an alert nor end one, and that they stopped is one.
func TestStaleStatsAreNotJudged(t *testing.T) {
	bad := host(100, 1, map[string]float64{"cpu some": 90})
	bad.DiskUsage, bad.MemoryUsage = 100*gib, 16*gib
	good := host(1, 1, map[string]float64{"cpu some": 0})
	good.DiskUsage, good.DiskAvailable, good.MemoryUsage = 1, 99*gib, 1
	spec := &pbstat.HostSpecStat{DiskTotal: 100 * gib, MemoryTotal: 16 * gib}
	stale := func() time.Time { return time.Now().Add(statMaxAge + time.Second) }
	kinds := firingKinds

	e := resourceEnv(t, "n")
	e.tick(time.Now())
	if got := kinds(e); got != "" {
		t.Errorf("no stats yet: %s", got)
	}
	e.report("n", spec, bad)
	e.tick(stale())
	if got := kinds(e); got != "stats_stale" {
		t.Errorf("started by stale stats: %s", got)
	}
	e.tick(time.Now())
	if got := kinds(e); got != "disk_low memory_low resource_high" {
		t.Errorf("fresh stats: %s", got)
	}
	e.report("n", spec, good)
	e.tick(stale())
	if got := kinds(e); got != "disk_low memory_low resource_high stats_stale" {
		t.Errorf("ended by stale stats: %s", got)
	}
	e.tick(time.Now())
	if got := kinds(e); got != "" {
		t.Errorf("fresh again: %s", got)
	}
}

// A report without the readings (the agent failed to take them) does not end the alert.
func TestFailedReadingDoesNotEndResourceHigh(t *testing.T) {
	e := resourceEnv(t, "n")
	for i, hr := range []*pbstat.HostRealtimeStat{
		host(100, 1, map[string]float64{"cpu some": 90}),
		{ServerUptime: 1},
	} {
		e.report("n", nil, hr)
		e.tick(time.Now())
		if got := e.Active(); len(got) != 1 {
			t.Errorf("step %d: %+v", i, got)
		}
	}
}

// A disk or memory reading the agent did not take — its usage is 0, the node's capacity is not
// known, or the usage does not fit the capacity — says nothing about now: it neither starts an
// alert nor ends one that is firing, as a batch that did not come at all does not. Only a
// reading that is back and good ends it. While one reading is missing the other is judged.
func TestUnreadableReadingDoesNotEndDiskOrMemoryLow(t *testing.T) {
	spec := &pbstat.HostSpecStat{DiskTotal: 100 * gib, MemoryTotal: 16 * gib}
	// Both readings say little is left.
	shortage := &pbstat.HostRealtimeStat{DiskUsage: 95 * gib, DiskAvailable: 5 * gib, MemoryUsage: 15 * gib}
	// Both readings are back and say plenty is.
	enough := &pbstat.HostRealtimeStat{DiskUsage: 5 * gib, DiskAvailable: 95 * gib, MemoryUsage: gib}
	readsWell := &pbstat.HostRealtimeStat{DiskUsage: 5 * gib, DiskAvailable: 95 * gib, MemoryUsage: gib}
	for _, c := range []struct {
		name string
		spec *pbstat.HostSpecStat
		hr   *pbstat.HostRealtimeStat // the report with the reading missing
		want string                   // what is still firing while it is missing
	}{
		{"no spec", nil, readsWell, "disk_low memory_low"},
		{"spec without the totals", &pbstat.HostSpecStat{CpuCount: 4}, readsWell, "disk_low memory_low"},
		{"disk not read", spec, &pbstat.HostRealtimeStat{MemoryUsage: gib}, "disk_low"},
		{"memory not read", spec, &pbstat.HostRealtimeStat{DiskUsage: 5 * gib, DiskAvailable: 95 * gib}, "memory_low"},
		{"memory over the total", spec, &pbstat.HostRealtimeStat{DiskUsage: 5 * gib, DiskAvailable: 95 * gib, MemoryUsage: 40 * gib}, "memory_low"},
	} {
		e := resourceEnv(t, "n")
		e.report("n", c.spec, c.hr)
		e.tick(time.Now())
		if got := firingKinds(e); got != "" {
			t.Errorf("%s: started an alert where none was firing: %s", c.name, got)
		}
		e.report("n", spec, shortage)
		e.tick(time.Now())
		if got := firingKinds(e); got != "disk_low memory_low" {
			t.Fatalf("%s: firing both: %s", c.name, got)
		}
		e.report("n", c.spec, c.hr)
		e.tick(time.Now())
		if got := firingKinds(e); got != c.want {
			t.Errorf("%s: ended by a reading that says nothing: %s, want %s", c.name, got, c.want)
		}
		e.report("n", spec, enough)
		e.tick(time.Now())
		if got := firingKinds(e); got != "" {
			t.Errorf("%s: the readings are back and good: %s", c.name, got)
		}
	}
}
