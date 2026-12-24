package workload

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/on-keyday/kscale/cri"
	criapi "github.com/on-keyday/kscale/protobuf/proto/cri"
	"github.com/prometheus/client_golang/prometheus"
)

// usageFake is fakeRuntime with stats: a container has them if it is in stats.
type usageFake struct {
	*fakeRuntime
	stats      map[string]*criapi.ContainerStats // by container id
	statsErr   error
	statsHang  bool   // if set, ListContainerStats does not answer before ctx ends
	statsCalls int    // how often ListContainerStats was asked for
	statsHook  func() // if set, runs while ListContainerStats answers: a container exits during the walk it takes
	listErr    error
	pids       map[string]int // by container id
	verbose    error          // if set, ContainerStatus fails with it
	statusHang bool           // if set, ContainerStatus does not answer before ctx ends
}

func (f *usageFake) ListContainers(ctx context.Context, r *criapi.ListContainersRequest) (*criapi.ListContainersResponse, error) {
	if f.listErr != nil {
		return nil, f.listErr
	}
	return f.fakeRuntime.ListContainers(ctx, r)
}

func (f *usageFake) ListContainerStats(ctx context.Context, r *criapi.ListContainerStatsRequest) (*criapi.ListContainerStatsResponse, error) {
	f.statsCalls++
	if f.statsHook != nil {
		f.statsHook()
	}
	if f.statsHang {
		<-ctx.Done()
		return nil, fmt.Errorf("runtime did not answer: %w", ctx.Err())
	}
	if f.statsErr != nil {
		return nil, f.statsErr
	}
	resp := &criapi.ListContainerStatsResponse{}
	for id, st := range f.stats {
		if c := f.ctrs[id]; c != nil && labelMatch(c.Labels, r.Filter.LabelSelector) {
			resp.Stats = append(resp.Stats, st)
		}
	}
	return resp, nil
}

func (f *usageFake) ContainerStatus(ctx context.Context, r *criapi.ContainerStatusRequest) (*criapi.ContainerStatusResponse, error) {
	if f.statusHang {
		<-ctx.Done()
		return nil, fmt.Errorf("runtime did not answer: %w", ctx.Err())
	}
	if f.verbose != nil {
		return nil, f.verbose
	}
	resp, err := f.fakeRuntime.ContainerStatus(ctx, r)
	if err == nil {
		resp.Status.State = f.ctrs[r.ContainerId].State
	}
	if err == nil && r.Verbose {
		resp.Info = map[string]string{"info": fmt.Sprintf(`{"pid":%d,"config":{"envs":[{"key":"K","value":"v"}]}}`, f.pids[r.ContainerId])}
	}
	return resp, err
}

// usageBed is a collector over a fake runtime and a proc and cgroup tree in files.
type usageBed struct {
	t   *testing.T
	f   *usageFake
	c   *UsageCollector
	now time.Time
}

func newUsageBed(t *testing.T, names ...string) *usageBed {
	b := &usageBed{t: t, now: time.Unix(1_700_000_000, 0)}
	b.f = &usageFake{fakeRuntime: newFake(), stats: map[string]*criapi.ContainerStats{}, pids: map[string]int{}}
	b.c = NewUsageCollector(b.f, time.Minute, nil)
	b.c.now = func() time.Time { return b.now }
	b.c.procRoot, b.c.cgroupRoot = t.TempDir(), t.TempDir()
	for i, name := range names {
		id := fmt.Sprintf("%s-%064d", name, i)
		b.f.ctrs[id] = &criapi.Container{
			Id: id, Metadata: &criapi.ContainerMetadata{Name: name},
			Labels: map[string]string{labelManaged: "true"}, State: criapi.ContainerState_CONTAINER_RUNNING,
		}
		b.f.res[id] = &criapi.LinuxContainerResources{CpuQuota: 50_000, CpuPeriod: 100_000, MemoryLimitInBytes: 64 << 20}
		b.f.stats[id] = &criapi.ContainerStats{
			Attributes: &criapi.ContainerAttributes{Id: id},
			Cpu:        &criapi.CpuUsage{Timestamp: 1, UsageCoreNanoSeconds: &criapi.UInt64Value{Value: 2_500_000_000}},
			Memory:     &criapi.MemoryUsage{Timestamp: 1, WorkingSetBytes: &criapi.UInt64Value{Value: 10 << 20}},
		}
		b.f.pids[id] = 100 + i
		b.cgroup(id, "/kscale.slice/cri-containerd-"+id+".scope", "")
	}
	return b
}

func (b *usageBed) write(path, content string) {
	b.t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		b.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		b.t.Fatal(err)
	}
}

// cgroup makes dir container id's cgroup, with its first process in dir+sub, and
// gives that process an OOM score.
func (b *usageBed) cgroup(id, dir, sub string) {
	b.write(filepath.Join(b.c.procRoot, fmt.Sprint(b.f.pids[id]), "cgroup"), "0::"+dir+sub+"\n")
	b.write(filepath.Join(b.c.procRoot, fmt.Sprint(b.f.pids[id]), "oom_score_adj"), "-998\n")
	b.write(filepath.Join(b.c.cgroupRoot, dir, "cpu.stat"), "usage_usec 2500000\nnr_periods 40\nnr_throttled 7\nthrottled_usec 1500000\n")
	b.write(filepath.Join(b.c.cgroupRoot, dir, "memory.events"), "low 0\nhigh 0\nmax 12\noom 3\noom_kill 2\n")
	b.write(filepath.Join(b.c.cgroupRoot, dir, "pids.current"), "5\n")
	b.write(filepath.Join(b.c.cgroupRoot, dir, "pids.max"), "512\n")
	b.write(filepath.Join(b.c.cgroupRoot, dir, "pids.events"), "max 4\n")
}

func (b *usageBed) id(name string) string { return b.f.byName(name).Id }

// want collects and compares the samples of one container with want, both as
// "<metric without its prefix>[/part]=<value>".
func (b *usageBed) want(name string, want ...string) {
	b.t.Helper()
	reg := prometheus.NewPedanticRegistry()
	reg.MustRegister(b.c)
	fams, err := reg.Gather()
	if err != nil {
		b.t.Fatal(err)
	}
	got := map[string]bool{}
	for _, f := range fams {
		for _, m := range f.Metric {
			labels := map[string]string{}
			for _, l := range m.Label {
				labels[l.GetName()] = l.GetValue()
			}
			if labels["container"] != name {
				continue
			}
			key := strings.TrimPrefix(f.GetName(), "ksdk_workload_container_")
			if p := labels["part"]; p != "" {
				key += "/" + p
			}
			got[fmt.Sprintf("%s=%v", key, m.GetGauge().GetValue()+m.GetCounter().GetValue())] = true
		}
	}
	for _, w := range want {
		if !got[w] {
			b.t.Errorf("%s: no %s", name, w)
		}
		delete(got, w)
	}
	for g := range got {
		b.t.Errorf("%s: unexpected %s", name, g)
	}
}

func (b *usageBed) wantSampled(want float64) {
	b.t.Helper()
	reg := prometheus.NewPedanticRegistry()
	reg.MustRegister(b.c)
	fams, err := reg.Gather()
	if err != nil {
		b.t.Fatal(err)
	}
	for _, f := range fams {
		if f.GetName() == usagePrefix+"usage_sampled" {
			if got := f.Metric[0].GetGauge().GetValue(); got != want {
				b.t.Errorf("usage_sampled = %v, want %v", got, want)
			}
			return
		}
	}
	b.t.Error("no usage_sampled")
}

var (
	usageSamples  = []string{"cpu_usage_seconds_total=2.5", "memory_working_set_bytes=1.048576e+07", "usage_measured/usage=1"}
	limitSamples  = []string{"cpu_limit_cores=0.5", "memory_limit_bytes=6.7108864e+07", "usage_measured/limits=1"}
	cgroupSamples = []string{"cpu_periods_total=40", "cpu_throttled_periods_total=7", "cpu_throttled_seconds_total=1.5",
		"memory_limit_hits_total=12", "oom_kills_total=2", "pids=5", "pids_limit=512", "pids_limit_hits_total=4", "oom_score_adj=-998", "usage_measured/events=1"}
)

func samples(sets ...[]string) []string {
	var out []string
	for _, s := range sets {
		out = append(out, s...)
	}
	return out
}

func TestUsageMeasured(t *testing.T) {
	b := newUsageBed(t, "web")
	b.want("web") // nothing before the first sample
	b.wantSampled(0)
	b.c.Sample(context.Background())
	b.want("web", samples(usageSamples, limitSamples, cgroupSamples)...)
	b.wantSampled(1)
}

// A container that stops between the list and its status is not one that runs
// and cannot be measured.
func TestUsageOfContainerStoppingMeanwhile(t *testing.T) {
	b := newUsageBed(t, "web", "db")
	web := b.id("web")
	b.f.statusHook = func(id string) {
		if id == web {
			// A copy: the list has the old state.
			c := *b.f.ctrs[id]
			c.State = criapi.ContainerState_CONTAINER_EXITED
			b.f.ctrs[id] = &c
		}
	}
	b.c.Sample(context.Background())
	b.want("web")
	b.want("db", samples(usageSamples, limitSamples, cgroupSamples)...)

	b.f.verbose = &cri.StatusError{Code: 5, Message: "not found"}
	b.c.Sample(context.Background())
	b.want("db")
	b.wantSampled(1)
}

// A container that stops while the runtime walks the stats of every container has no
// stats of its own left, and it is the one that stopped before its status was read by
// another name: it leaves no series and no "not measured" warning, not even the values
// of the sample before it. What is missing of a container that runs and has no stats is
// still said to be missing.
func TestUsageOfContainerStoppingDuringStats(t *testing.T) {
	b := newUsageBed(t, "web", "db")
	var log bytes.Buffer
	b.c.logger = slog.New(slog.NewTextHandler(&log, nil))
	web, db := b.id("web"), b.id("db")
	b.c.Sample(context.Background())
	b.want("web", samples(usageSamples, limitSamples, cgroupSamples)...)

	delete(b.f.stats, db) // it runs: the stats the runtime gives simply do not have it
	b.f.statsHook = func() {
		// A copy: the sample has the container as it was when it was listed running.
		c := *b.f.ctrs[web]
		c.State = criapi.ContainerState_CONTAINER_EXITED
		b.f.ctrs[web] = &c
		delete(b.f.stats, web) // the runtime's stats of it go with its cgroup
	}
	b.c.Sample(context.Background())
	b.want("web")
	b.want("db", samples([]string{"usage_measured/usage=0"}, limitSamples, cgroupSamples)...)
	b.wantSampled(1)
	for _, part := range []string{usagePartLimits, usagePartEvents, usagePartUsage} {
		if s := log.String(); strings.Contains(s, "web "+part) {
			t.Errorf("the dropped container warned about %s: %s", part, s)
		}
	}
	if s := log.String(); !strings.Contains(s, "db "+usagePartUsage) {
		t.Errorf("a running container with no stats of its own did not say so: %s", s)
	}
}

// What a stopped container had failed to be read before it stopped goes with it: the
// sample says it no longer runs, which says nothing about a read failing, so neither
// its values nor a warning of its parts are left. A container that runs keeps both.
func TestUsageOfContainerStoppingDuringStatsLeavesNoFailedRead(t *testing.T) {
	b := newUsageBed(t, "web", "db")
	var log bytes.Buffer
	b.c.logger = slog.New(slog.NewTextHandler(&log, nil))
	web, db := b.id("web"), b.id("db")
	// The events of neither container can be read: the cgroup's memory.events is gone
	// before the sample begins, so both fail on the status read that comes first.
	for _, id := range []string{web, db} {
		file := filepath.Join(b.c.cgroupRoot, "/kscale.slice/cri-containerd-"+id+".scope", "memory.events")
		if err := os.Remove(file); err != nil {
			t.Fatal(err)
		}
	}
	b.f.statsHook = func() {
		// A copy: the sample has the container as it was when it was listed running.
		c := *b.f.ctrs[web]
		c.State = criapi.ContainerState_CONTAINER_EXITED
		b.f.ctrs[web] = &c
		delete(b.f.stats, web) // the runtime's stats of it go with its cgroup
	}
	b.c.Sample(context.Background())
	b.want("web")
	// The other one runs: its events are still what could not be read, and the rest of
	// its sample is measured.
	b.want("db", samples(usageSamples, limitSamples, []string{"cpu_periods_total=40", "cpu_throttled_periods_total=7",
		"cpu_throttled_seconds_total=1.5", "pids=5", "pids_limit=512", "pids_limit_hits_total=4",
		"oom_score_adj=-998", "usage_measured/events=0"})...)
	b.wantSampled(1)
	if s := log.String(); strings.Contains(s, "web "+usagePartEvents) {
		t.Errorf("the dropped container warned about %s: %s", usagePartEvents, s)
	}
	if s := log.String(); !strings.Contains(s, "db "+usagePartEvents) {
		t.Errorf("a running container whose events read failed did not say so: %s", s)
	}
}

// What could not be read is absent and said to be, never 0; the other
// containers and the other parts are not affected.
func TestUsageNotMeasuredIsNotZero(t *testing.T) {
	ctx := context.Background()
	b := newUsageBed(t, "web", "db")
	b.c.Sample(ctx)

	delete(b.f.stats, b.id("web"))
	b.c.Sample(ctx)
	b.want("web", samples([]string{"usage_measured/usage=0"}, limitSamples, cgroupSamples)...)
	b.want("db", samples(usageSamples, limitSamples, cgroupSamples)...)

	b.f.stats[b.id("web")] = &criapi.ContainerStats{Attributes: &criapi.ContainerAttributes{Id: b.id("web")},
		Memory: &criapi.MemoryUsage{Timestamp: 1, WorkingSetBytes: &criapi.UInt64Value{Value: 5}}}
	b.c.Sample(ctx)
	b.want("web", samples([]string{"memory_working_set_bytes=5", "usage_measured/usage=0"}, limitSamples, cgroupSamples)...)

	b.f.statsErr = errors.New("stats down")
	b.c.Sample(ctx)
	for _, name := range []string{"web", "db"} {
		b.want(name, samples([]string{"usage_measured/usage=0"}, limitSamples, cgroupSamples)...)
	}

	b.f.statsErr, b.f.verbose = nil, errors.New("status down")
	b.c.Sample(ctx)
	b.want("db", samples(usageSamples, []string{"usage_measured/limits=0", "usage_measured/events=0"})...)
}

// A ListContainerStats that does not answer before the sample's limit takes the
// usage part of that sample and nothing else: the limits and the cgroup's counters
// of every container are read before it, so they are not held up by it.
func TestUsageOfUnansweredStatsKeepsTheRest(t *testing.T) {
	b := newUsageBed(t, "web", "db")
	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	b.f.statsHang = true
	b.c.Sample(ctx)
	b.wantSampled(1)
	for _, name := range []string{"web", "db"} {
		b.want(name, samples([]string{"usage_measured/usage=0"}, limitSamples, cgroupSamples)...)
	}
}

// A runtime that keeps ContainerStatus from answering uses the sample's limit before
// the stats are ever asked for. The usage part says the call was not asked for: it is
// not the runtime refusing a stats call it was given, and no stats call is made.
func TestUsageStatsNotAskedForIsSaidAsSuch(t *testing.T) {
	b := newUsageBed(t, "web", "db")
	b.f.statusHang = true
	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	_, failed := b.c.sample(ctx)
	if b.f.statsCalls != 0 {
		t.Errorf("ListContainerStats asked for %d times, want never", b.f.statsCalls)
	}
	for _, name := range []string{"web", "db"} {
		err := failed[name+" "+usagePartUsage]
		if err == nil {
			t.Errorf("%s: the usage part is not said to have failed", name)
			continue
		}
		if !strings.HasPrefix(err.Error(), "container stats not asked for: ") {
			t.Errorf("%s: usage failure = %q, want it to say the call was not asked for", name, err)
		}
	}
	// A stats call that was asked for and failed keeps its own wording.
	b.f.statusHang, b.f.statsErr = false, errors.New("stats down")
	_, failed = b.c.sample(context.Background())
	if err := failed["web "+usagePartUsage]; err == nil || !strings.HasPrefix(err.Error(), "list container stats: ") {
		t.Errorf("a stats call that failed: %q", err)
	}
}

// A sample cut short because the agent is stopping says nothing about the runtime: the
// last sample stays reported and no "not measured" warning is left in the log. A sample
// cut by its own limit is the runtime being slow, and is still said.
func TestUsageOfSampleCutByStoppingAgent(t *testing.T) {
	b := newUsageBed(t, "web")
	var log bytes.Buffer
	b.c.logger = slog.New(slog.NewTextHandler(&log, nil))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b.c.Sample(ctx)
	want := samples(usageSamples, limitSamples, cgroupSamples)
	b.want("web", want...)

	b.f.statusHook = func(string) { cancel() } // the agent stops while the sample is taken
	b.c.Sample(ctx)
	if s := log.String(); strings.Contains(s, "not measured") {
		t.Errorf("the cut short sample warned: %s", s)
	}
	b.want("web", want...) // the sample before it is still what is reported
	b.wantSampled(1)

	b.f.statusHook, b.f.statsHang = nil, true
	slow, cancelSlow := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancelSlow()
	b.c.Sample(slow)
	if !strings.Contains(log.String(), "not measured") {
		t.Error("a sample cut by its own limit did not say the usage was not measured")
	}
	b.want("web", samples([]string{"usage_measured/usage=0"}, limitSamples, cgroupSamples)...)
}

func TestUsageOfStoppedContainerIsDropped(t *testing.T) {
	ctx := context.Background()
	b := newUsageBed(t, "web", "db")
	b.c.Sample(ctx)
	// The runtime may still have its last stats.
	b.f.byName("web").State = criapi.ContainerState_CONTAINER_EXITED
	b.c.Sample(ctx)
	b.want("web")
	b.want("db", samples(usageSamples, limitSamples, cgroupSamples)...)

	b.f.listErr = errors.New("runtime down")
	b.c.Sample(ctx)
	b.want("db")
	b.wantSampled(0)
}

// A sample is not reported for longer than the runtime can be expected to give
// the next one: a sampler that hangs must not keep its last values alive.
func TestUsageSampleExpires(t *testing.T) {
	b := newUsageBed(t, "web")
	b.c.Sample(context.Background())
	b.now = b.now.Add(b.c.maxAge() + time.Second)
	b.want("web")
	b.wantSampled(0)
}

func TestUsageNoLimitIsNoSeries(t *testing.T) {
	b := newUsageBed(t, "web")
	b.f.res[b.id("web")] = &criapi.LinuxContainerResources{CpuQuota: -1, MemoryLimitInBytes: -1}
	b.c.Sample(context.Background())
	b.want("web", samples(usageSamples, []string{"usage_measured/limits=1"}, cgroupSamples)...)
	b.f.noRes = true // the runtime does not say: not the same as no limit
	b.c.Sample(context.Background())
	b.want("web", samples(usageSamples, []string{"usage_measured/limits=0"}, cgroupSamples)...)
}

func TestUsageCgroup(t *testing.T) {
	ctx := context.Background()
	b := newUsageBed(t, "web")
	id := b.id("web")
	// Its first process may have moved itself below the container's cgroup, into
	// one of any name.
	b.cgroup(id, "/kscale/"+id, "/init/"+id)
	b.c.Sample(ctx)
	b.want("web", samples(usageSamples, limitSamples, cgroupSamples)...)

	noEvents := samples(usageSamples, limitSamples, []string{"usage_measured/events=0"})
	for what, line := range map[string]string{
		"the pid is another process's by now": "0::/system.slice/sshd.service\n",
		"outside the agent's cgroup tree":     "0::/../" + id + "\n",
		"cgroup v1":                           "4:memory:/kscale/" + id + "\n",
	} {
		b.write(filepath.Join(b.c.procRoot, "100", "cgroup"), line)
		b.c.Sample(ctx)
		t.Log(what)
		b.want("web", noEvents...)
	}

	// A counter the kernel does not have is absent; the rest is reported.
	dir := "/kscale/" + id
	b.cgroup(id, dir, "")
	b.write(filepath.Join(b.c.cgroupRoot, dir, "cpu.stat"), "usage_usec 2500000\n")
	b.c.Sample(ctx)
	b.want("web", samples(noEvents, []string{"memory_limit_hits_total=12", "oom_kills_total=2", "pids=5", "pids_limit=512", "pids_limit_hits_total=4", "oom_score_adj=-998"})...)

	// Nor does a score that cannot be read take the counters away.
	b.cgroup(id, dir, "")
	b.write(filepath.Join(b.c.procRoot, "100", "oom_score_adj"), "")
	b.c.Sample(ctx)
	b.want("web", samples(noEvents, []string{"cpu_periods_total=40", "cpu_throttled_periods_total=7", "cpu_throttled_seconds_total=1.5",
		"memory_limit_hits_total=12", "oom_kills_total=2", "pids=5", "pids_limit=512", "pids_limit_hits_total=4"})...)

	// No pids limit, as the kernel says it and as a lifted one is: no series, and
	// nothing is missing. Without the controller there are no files.
	noLimit := samples(usageSamples, limitSamples, []string{"cpu_periods_total=40", "cpu_throttled_periods_total=7", "cpu_throttled_seconds_total=1.5",
		"memory_limit_hits_total=12", "oom_kills_total=2", "pids=5", "pids_limit_hits_total=4", "oom_score_adj=-998", "usage_measured/events=1"})
	for _, max := range []string{"max\n", "4194304\n"} {
		b.cgroup(id, dir, "")
		b.write(filepath.Join(b.c.cgroupRoot, dir, "pids.max"), max)
		b.c.Sample(ctx)
		b.want("web", noLimit...)
	}
	for _, file := range []string{"pids.max", "pids.current", "pids.events"} {
		if err := os.Remove(filepath.Join(b.c.cgroupRoot, dir, file)); err != nil {
			t.Fatal(err)
		}
	}
	b.c.Sample(ctx)
	b.want("web", samples(noEvents, []string{"cpu_periods_total=40", "cpu_throttled_periods_total=7", "cpu_throttled_seconds_total=1.5",
		"memory_limit_hits_total=12", "oom_kills_total=2", "oom_score_adj=-998"})...)
}
