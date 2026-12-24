package workload

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/on-keyday/kscale/cri"
	criapi "github.com/on-keyday/kscale/protobuf/proto/cri"
	"github.com/prometheus/client_golang/prometheus"
)

// UsageRuntime is what UsageCollector asks the runtime. *cri.CRI satisfies it.
type UsageRuntime interface {
	ListContainers(context.Context, *criapi.ListContainersRequest) (*criapi.ListContainersResponse, error)
	ListContainerStats(context.Context, *criapi.ListContainerStatsRequest) (*criapi.ListContainerStatsResponse, error)
	ContainerStatus(context.Context, *criapi.ContainerStatusRequest) (*criapi.ContainerStatusResponse, error)
}

// UsageCollector measures what the managed containers that run use of CPU,
// memory and pids, and how often they run into their limits, and reports it as Prometheus
// metrics (docs/container-usage.md). Independent of the Engine: a slow
// runtime holds up neither converge nor a scrape.
//
// A value that could not be read has no series, and usage_measured is 0 for its
// part (or usage_sampled is 0 and there is nothing else): 0 always means that 0 was
// measured. Every Sample replaces the one before
// it, so a container that stopped, or a read that failed, leaves no old value.
type UsageCollector struct {
	rt         UsageRuntime
	interval   time.Duration
	logger     *slog.Logger
	now        func() time.Time
	procRoot   string
	cgroupRoot string

	mu   sync.Mutex
	last []containerUsage
	ok   bool      // the containers could be listed
	at   time.Time // when last was complete

	failing map[string]bool // what was logged as failing (Sample only)
}

// containerUsage is one container's sample; nil = not measured, or no limit.
type containerUsage struct {
	name string
	id   string // the runtime's container id, which its stats are under

	cpuSeconds, workingSet *float64
	cpuLimit, memoryLimit  *float64
	oomScoreAdj            *float64 // of its first process
	cgroupUsage

	measured map[string]bool // by part
}

// cgroupUsage is what only the kernel's cgroup files say.
type cgroupUsage struct {
	periods, throttledPeriods, throttledSeconds *float64 // cpu.stat
	limitHits, oomKills                         *float64 // memory.events
	pids, pidsLimit, pidsLimitHits              *float64 // pids.current, pids.max, pids.events
}

// The parts of a sample that fail apart from each other.
const (
	usagePartUsage  = "usage"  // CRI ListContainerStats
	usagePartLimits = "limits" // CRI ContainerStatus
	usagePartEvents = "events" // the container's cgroup and its first process
)

const usagePrefix = "ksdk_workload_container_"

func usageDesc(name, help string, labels ...string) *prometheus.Desc {
	return prometheus.NewDesc(usagePrefix+name, help, append([]string{"container"}, labels...), nil)
}

// usageMetrics are the metrics with one value per container.
var usageMetrics = []struct {
	desc  *prometheus.Desc
	typ   prometheus.ValueType
	value func(*containerUsage) *float64
}{
	{usageDesc("cpu_usage_seconds_total", "CPU time the container has used, over all cores. Starts from 0 when the container is recreated."),
		prometheus.CounterValue, func(u *containerUsage) *float64 { return u.cpuSeconds }},
	{usageDesc("memory_working_set_bytes", "Memory the container uses, without the inactive page cache."),
		prometheus.GaugeValue, func(u *containerUsage) *float64 { return u.workingSet }},
	{usageDesc("cpu_limit_cores", "The CPU limit in force. No series: no limit (see usage_measured)."),
		prometheus.GaugeValue, func(u *containerUsage) *float64 { return u.cpuLimit }},
	{usageDesc("memory_limit_bytes", "The memory limit in force. No series: no limit (see usage_measured)."),
		prometheus.GaugeValue, func(u *containerUsage) *float64 { return u.memoryLimit }},
	{usageDesc("cpu_periods_total", "CPU limit periods in which the container had something to run."),
		prometheus.CounterValue, func(u *containerUsage) *float64 { return u.periods }},
	{usageDesc("cpu_throttled_periods_total", "CPU limit periods in which the container was held back by its CPU limit."),
		prometheus.CounterValue, func(u *containerUsage) *float64 { return u.throttledPeriods }},
	{usageDesc("cpu_throttled_seconds_total", "Time the container was held back by its CPU limit."),
		prometheus.CounterValue, func(u *containerUsage) *float64 { return u.throttledSeconds }},
	{usageDesc("memory_limit_hits_total", "Times the container's memory was about to exceed its limit and the kernel had to reclaim first."),
		prometheus.CounterValue, func(u *containerUsage) *float64 { return u.limitHits }},
	{usageDesc("oom_kills_total", "Processes of the container the OOM killer killed, also when the container kept running."),
		prometheus.CounterValue, func(u *containerUsage) *float64 { return u.oomKills }},
	{usageDesc("pids", "Processes and threads the container has."),
		prometheus.GaugeValue, func(u *containerUsage) *float64 { return u.pids }},
	{usageDesc("pids_limit", "How many processes and threads the container may have, declared or the default of the node. No series: no limit (see usage_measured)."),
		prometheus.GaugeValue, func(u *containerUsage) *float64 { return u.pidsLimit }},
	{usageDesc("pids_limit_hits_total", "Times a new process or thread of the container was refused because of its pids limit (on older kernels also because of one above it)."),
		prometheus.CounterValue, func(u *containerUsage) *float64 { return u.pidsLimitHits }},
	{usageDesc("oom_score_adj", "The oom_score_adj of the container's first process: how early the kernel kills it when the node runs out of memory."),
		prometheus.GaugeValue, func(u *containerUsage) *float64 { return u.oomScoreAdj }},
}

var usageMeasuredDesc = usageDesc("usage_measured",
	"Whether the last sample of a running container has this part complete: usage (CPU, memory), limits, events (throttling, OOM kills, pids, OOM score). What is missing of a part at 0 is unknown, not 0.", "part")

var usageSampledDesc = prometheus.NewDesc(usagePrefix+"usage_sampled",
	"Whether the running containers could be listed for the last sample, and that sample is recent. At 0 no container has a series here.", nil, nil)

// Where the kernel's files are.
const (
	defaultProcRoot   = "/proc"
	defaultCgroupRoot = "/sys/fs/cgroup"
)

// usageTimeout is when a sample begins no further call. One that is under way ends
// by the receive timeout of rt's connection.
const usageTimeout = 10 * time.Second

// NewUsageCollector measures over rt every interval once Run is called. rt should
// have a connection of its own: a call that times out ends the connection.
func NewUsageCollector(rt UsageRuntime, interval time.Duration, logger *slog.Logger) *UsageCollector {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	return &UsageCollector{rt: rt, interval: interval, logger: logger, now: time.Now,
		procRoot: defaultProcRoot, cgroupRoot: defaultCgroupRoot, failing: map[string]bool{}}
}

// Run samples until ctx ends.
func (c *UsageCollector) Run(ctx context.Context) {
	t := time.NewTicker(c.interval)
	defer t.Stop()
	for {
		c.Sample(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// maxAge is how long a sample is reported if no other replaces it: longer than a
// slow next one takes.
func (c *UsageCollector) maxAge() time.Duration { return 2*c.interval + 2*usageTimeout }

// Sample measures every managed container that runs. Not for concurrent use.
func (c *UsageCollector) Sample(ctx context.Context) {
	agent := ctx // canceled when the agent is stopping, which is not the runtime's fault
	ctx, cancel := context.WithTimeout(ctx, usageTimeout)
	defer cancel()
	usages, failed := c.sample(ctx)
	if errors.Is(agent.Err(), context.Canceled) {
		// The agent is on its way out and this sample is cut short by it. Nothing here
		// says anything about the runtime: keep the last sample as reported (until it
		// is too old, in Collect) and leave no "not measured" warning in the log.
		return
	}
	c.mu.Lock()
	c.last, c.ok, c.at = usages, failed["all"] == nil, c.now()
	c.mu.Unlock()
	for what, err := range failed {
		if !c.failing[what] {
			c.logger.Warn("workload: container usage not measured", "what", what, "error", err)
		}
	}
	c.failing = make(map[string]bool, len(failed))
	for what := range failed {
		c.failing[what] = true
	}
}

// sample also returns what failed, by "<container> <part>" or "all".
func (c *UsageCollector) sample(ctx context.Context) ([]containerUsage, map[string]error) {
	failed := map[string]error{}
	managed := map[string]string{labelManaged: "true"}
	list, err := c.rt.ListContainers(ctx, &criapi.ListContainersRequest{Filter: &criapi.ContainerFilter{LabelSelector: managed}})
	if err != nil {
		failed["all"] = fmt.Errorf("list containers: %w", err)
		return nil, failed
	}
	running := map[string]*criapi.Container{} // by name, as Engine.managed
	for _, ctr := range list.Containers {
		if ctr.Metadata != nil && ctr.State == criapi.ContainerState_CONTAINER_RUNNING {
			running[ctr.Metadata.Name] = ctr
		}
	}
	if len(running) == 0 {
		return nil, failed
	}
	// note records one part of one container: what failed is said by "<name> <part>".
	note := func(u *containerUsage, part string, err error) {
		u.measured[part] = err == nil
		if err != nil {
			failed[u.name+" "+part] = err
		}
	}
	// The status of every container is read first, and ListContainerStats is asked for
	// once after it. That call is the one a runtime can fail to answer at all: it walks
	// every container the runtime has, and one stuck container among them uses the rest
	// of the sample's limit. Asked for first, it took the limits and the cgroup's
	// counters of every container with it, instead of only the usage part of them.
	out := make([]containerUsage, 0, len(running))
	for name, ctr := range running {
		u := containerUsage{name: name, id: ctr.Id, measured: map[string]bool{}}
		limits, events := c.readStatus(ctx, &u, ctr.Id)
		if errors.Is(limits, errNotRunning) {
			continue
		}
		note(&u, usagePartLimits, limits)
		note(&u, usagePartEvents, events)
		out = append(out, u)
	}
	if len(out) == 0 {
		return out, failed // none of them runs any more: nothing to measure
	}
	stats := map[string]*criapi.ContainerStats{}
	// The status reads can use up the sample's limit. Then the call is not asked for at
	// all, and to report it as one that failed would blame the runtime for a stats call
	// it was never given.
	statsErr := ctx.Err()
	if statsErr != nil {
		statsErr = fmt.Errorf("container stats not asked for: %w", statsErr)
	} else {
		var resp *criapi.ListContainerStatsResponse
		resp, statsErr = c.rt.ListContainerStats(ctx, &criapi.ListContainerStatsRequest{Filter: &criapi.ContainerStatsFilter{LabelSelector: managed}})
		if statsErr != nil {
			statsErr = fmt.Errorf("list container stats: %w", statsErr)
		} else {
			for _, st := range resp.Stats {
				if st.Attributes != nil {
					stats[st.Attributes.Id] = st
				}
			}
		}
	}
	// forget says nothing about a container that turns out not to run: nothing of it was
	// a read that failed.
	forget := func(u *containerUsage) {
		for _, part := range []string{usagePartLimits, usagePartEvents, usagePartUsage} {
			delete(failed, u.name+" "+part)
		}
	}
	kept := out[:0]
	for i := range out {
		u := &out[i]
		usageErr := statsErr
		if usageErr == nil {
			usageErr = u.readStats(stats[u.id])
			// The walk of the stats takes time: a container can stop during it, and then
			// the runtime has no stats of it left. That is the same container that stopped
			// before its status was read, not one whose usage failed to be measured, so
			// for those alone the status is read a second time to tell them apart. The
			// runtime is not asked again when the stats call itself failed, or was never
			// asked for: that is a failure of every container's usage, running or not.
			if usageErr != nil && c.stoppedSince(ctx, u) {
				forget(u)
				continue
			}
		}
		note(u, usagePartUsage, usageErr)
		kept = append(kept, *u)
	}
	return kept, failed
}

// stoppedSince is whether the runtime no longer has the container, which its missing
// stats can mean in either of the two ways. The values read are put in `again`, a sample
// of its own: one that is kept keeps what the sample measured, not what this says.
func (c *UsageCollector) stoppedSince(ctx context.Context, u *containerUsage) bool {
	again := containerUsage{name: u.name, id: u.id, measured: map[string]bool{}}
	limits, _ := c.readStatus(ctx, &again, u.id)
	return errors.Is(limits, errNotRunning)
}

func number(v float64) *float64 { return &v }

// readStats takes the CPU time as the counter it is. The runtime's own rate
// (usage_nano_cores) is over a window that depends on who else asks.
func (u *containerUsage) readStats(st *criapi.ContainerStats) error {
	if st == nil {
		return errors.New("the runtime returned no stats")
	}
	var errs []error
	if st.Cpu != nil && st.Cpu.UsageCoreNanoSeconds != nil {
		u.cpuSeconds = number(float64(st.Cpu.UsageCoreNanoSeconds.Value) / 1e9)
	} else {
		errs = append(errs, errors.New("no CPU usage in the runtime's stats"))
	}
	if st.Memory != nil && st.Memory.WorkingSetBytes != nil {
		u.workingSet = number(float64(st.Memory.WorkingSetBytes.Value))
	} else {
		errs = append(errs, errors.New("no working set in the runtime's stats"))
	}
	return errors.Join(errs...)
}

// errNotRunning: the container stopped since it was listed.
var errNotRunning = errors.New("the container does not run any more")

// grpcNotFound is the gRPC status code of a container the runtime does not have.
const grpcNotFound = 5

// readStatus reads the limits from the container's status, and the OOM score and
// the events from the pid in it and the cgroup that leads to.
func (c *UsageCollector) readStatus(ctx context.Context, u *containerUsage, id string) (limits, events error) {
	if err := ctx.Err(); err != nil { // the calls below do not end with ctx
		return err, err
	}
	resp, err := c.rt.ContainerStatus(ctx, &criapi.ContainerStatusRequest{ContainerId: id, Verbose: true})
	if st := (*cri.StatusError)(nil); errors.As(err, &st) && st.Code == grpcNotFound {
		return errNotRunning, errNotRunning
	}
	if err == nil && resp.Status == nil {
		err = errors.New("empty status")
	}
	if err != nil {
		err = fmt.Errorf("container status: %w", err)
		return err, err
	}
	if resp.Status.State != criapi.ContainerState_CONTAINER_RUNNING {
		return errNotRunning, errNotRunning
	}
	if r := resp.Status.Resources; r == nil || r.Linux == nil {
		limits = errors.New("no resources in the container's status")
	} else {
		l := limitsFromCRI(r.Linux)
		if l.CPUQuota > 0 && l.CPUPeriod > 0 {
			u.cpuLimit = number(float64(l.CPUQuota) / float64(l.CPUPeriod))
		}
		if l.Memory > 0 {
			u.memoryLimit = number(float64(l.Memory))
		}
	}
	pid, err := firstPid(resp)
	if err != nil {
		return limits, err
	}
	// The score before the cgroup: that the pid is still the container's after the
	// read is what makes the score the container's.
	score, scoreErr := c.oomScoreAdjOf(pid)
	dir, err := cgroupOf(c.procRoot, c.cgroupRoot, pid, id)
	if err != nil {
		return limits, err
	}
	u.oomScoreAdj = score
	return limits, errors.Join(scoreErr, u.cgroupUsage.read(dir))
}

// firstPid is the container's first process, from its verbose status.
func firstPid(resp *criapi.ContainerStatusResponse) (int, error) {
	// The rest of info (the container's environment among it) is not looked at.
	var info struct {
		Pid int `json:"pid"`
	}
	if json.Unmarshal([]byte(resp.Info["info"]), &info) != nil || info.Pid <= 0 {
		return 0, errors.New("no pid in the container's verbose status")
	}
	return info.Pid, nil
}

// oomScoreAdjOf is what the kernel has for pid, not what the runtime was asked for.
func (c *UsageCollector) oomScoreAdjOf(pid int) (*float64, error) {
	file := filepath.Join(c.procRoot, strconv.Itoa(pid), "oom_score_adj")
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	return number(float64(n)), nil
}

// cgroupOf is the directory of container id's cgroup, pid being its first process.
// Its path depends on the cgroup driver and the OCI runtime, but always has the
// container's id in the name of the container's own cgroup. The process may have
// moved below that, so it is the first such name from the root; and with none the
// pid is another process's by now.
func cgroupOf(procRoot, cgroupRoot string, pid int, id string) (string, error) {
	data, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "cgroup"))
	if err != nil {
		return "", err
	}
	for line := range strings.Lines(string(data)) {
		path, ok := strings.CutPrefix(strings.TrimSuffix(line, "\n"), "0::/")
		if !ok {
			continue // cgroup v1
		}
		dir := cgroupRoot
		for elem := range strings.SplitSeq(path, "/") {
			if elem == ".." {
				return "", errors.New("the container's cgroup is outside the agent's cgroup namespace")
			}
			dir = filepath.Join(dir, elem)
			if strings.Contains(elem, id) {
				return dir, nil
			}
		}
	}
	return "", errors.New("the container's process is in no cgroup v2 named after the container")
}

// read takes the counters of the cgroup in dir: its own CPU limit's, and the
// memory events and pids of it and the cgroups below it.
func (u *cgroupUsage) read(dir string) error {
	cpuErr := readCounters(filepath.Join(dir, "cpu.stat"), map[string]**float64{
		"nr_periods": &u.periods, "nr_throttled": &u.throttledPeriods, "throttled_usec": &u.throttledSeconds,
	})
	if u.throttledSeconds != nil {
		*u.throttledSeconds /= 1e6
	}
	return errors.Join(cpuErr, readCounters(filepath.Join(dir, "memory.events"), map[string]**float64{
		"max": &u.limitHits, "oom_kill": &u.oomKills,
	}), u.readPids(dir))
}

func (u *cgroupUsage) readPids(dir string) error {
	hitsErr := readCounters(filepath.Join(dir, "pids.events"), map[string]**float64{"max": &u.pidsLimitHits})
	limit, limitErr := readPidsMax(dir)
	if limitErr == nil && limit > 0 {
		u.pidsLimit = number(float64(limit))
	}
	file := filepath.Join(dir, "pids.current")
	data, err := os.ReadFile(file)
	if err == nil {
		var n uint64
		if n, err = strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64); err == nil {
			u.pids = number(float64(n))
		} else {
			err = fmt.Errorf("%s: %w", file, err)
		}
	}
	return errors.Join(err, limitErr, hitsErr)
}

// readCounters reads a cgroup file of "<key> <number>" lines into dst. A key the
// file does not have stays nil and is an error (its controller is off, say).
func readCounters(file string, dst map[string]**float64) error {
	data, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	for line := range strings.Lines(string(data)) {
		key, val, _ := strings.Cut(strings.TrimSpace(line), " ")
		if d := dst[key]; d != nil {
			if n, err := strconv.ParseUint(val, 10, 64); err == nil {
				*d = number(float64(n))
			}
		}
	}
	var missing []string
	for key, d := range dst {
		if *d == nil {
			missing = append(missing, key)
		}
	}
	if len(missing) > 0 {
		slices.Sort(missing)
		return fmt.Errorf("%s: no %s", file, strings.Join(missing, ", "))
	}
	return nil
}

// Describe implements prometheus.Collector.
func (c *UsageCollector) Describe(ch chan<- *prometheus.Desc) {
	for _, m := range usageMetrics {
		ch <- m.desc
	}
	ch <- usageMeasuredDesc
	ch <- usageSampledDesc
}

// Collect implements prometheus.Collector with the last sample, unless that is
// older than maxAge: a sampler that hangs must not keep its last values alive.
func (c *UsageCollector) Collect(ch chan<- prometheus.Metric) {
	c.mu.Lock()
	last, ok, at := c.last, c.ok, c.at
	c.mu.Unlock()
	if !ok || c.now().Sub(at) > c.maxAge() {
		ch <- prometheus.MustNewConstMetric(usageSampledDesc, prometheus.GaugeValue, 0)
		return
	}
	ch <- prometheus.MustNewConstMetric(usageSampledDesc, prometheus.GaugeValue, 1)
	for i := range last {
		u := &last[i]
		for _, m := range usageMetrics {
			if v := m.value(u); v != nil {
				ch <- prometheus.MustNewConstMetric(m.desc, m.typ, *v, u.name)
			}
		}
		for part, ok := range u.measured {
			v := 0.0
			if ok {
				v = 1
			}
			ch <- prometheus.MustNewConstMetric(usageMeasuredDesc, prometheus.GaugeValue, v, u.name, part)
		}
	}
}
