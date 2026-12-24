package workload

import (
	"context"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	criapi "github.com/on-keyday/kscale/protobuf/proto/cri"
)

// CPU, memory and pids limits. They are not part of the spec hash: a changed limit is
// written to the running container with CRI UpdateContainerResources, so a
// long-running process (a CI runner, an inference server) survives a resize.

const (
	// cpuPeriodUS is the CFS period every CPU limit is expressed over (the
	// kernel's default, and Kubernetes').
	cpuPeriodUS = 100_000
	// MinCPULimitMillicores is the smallest CPU limit: 10 millicores is a 1ms
	// quota per 100ms period, the kernel's floor for cpu.max.
	MinCPULimitMillicores = 10
	// MinMemoryLimitBytes is the smallest memory limit. Below a few MiB the
	// container's first process is OOM-killed before it does anything; a limit
	// that small is a typo for a larger unit.
	MinMemoryLimitBytes = 16 << 20
	// MinPidsLimit is the smallest pids limit. The OCI runtime's own threads count
	// while it sets the container up inside its cgroup, more of them on a node with
	// more CPUs: with a limit of a few, the container does not start.
	MinPidsLimit = 64
	// noPidsLimit is the largest number pids.max takes, and as many as the kernel has
	// pids (PID_MAX_LIMIT on 64 bit): with it a container has no limit of its own. A
	// limit is lifted with the number and not with "max", which youki does not parse
	// when it sets the limit through systemd. An update cannot take the entry away:
	// containerd adds to the ones that the container has.
	noPidsLimit = 4 << 20
	// pidsMaxFile is the cgroup v2 file with the limit, and so its key in CRI's
	// unified resources. CRI has no field for it.
	pidsMaxFile = "pids.max"
	// pidsReadAgain is the time between two reads of a pids limit that is not, or not
	// yet, as it should be, and pidsReads how many there are after an update.
	pidsReadAgain = 100 * time.Millisecond
	pidsReads     = 5
)

// ValidateLimits checks a spec's CPU, memory and pids limits; zero means no limit.
func ValidateLimits(cpuMillicores uint32, memoryBytes uint64, pids uint32) error {
	if cpuMillicores != 0 && cpuMillicores < MinCPULimitMillicores {
		return fmt.Errorf("cpu_limit_millicores %d: below the %d millicore floor (a 1ms quota per 100ms)", cpuMillicores, MinCPULimitMillicores)
	}
	if memoryBytes != 0 && memoryBytes < MinMemoryLimitBytes {
		return fmt.Errorf("memory_limit_bytes %d: below the %d byte (16 MiB) floor", memoryBytes, MinMemoryLimitBytes)
	}
	if memoryBytes > math.MaxInt64 {
		return fmt.Errorf("memory_limit_bytes %d: larger than CRI can carry", memoryBytes)
	}
	if pids != 0 && (pids < MinPidsLimit || pids >= noPidsLimit) {
		return fmt.Errorf("pids_limit %d: want %d to %d, or 0 for none", pids, MinPidsLimit, noPidsLimit-1)
	}
	return nil
}

// Limits is a CPU, memory and pids ceiling in CRI's terms. A zero field is no limit.
type Limits struct {
	CPUQuota  int64 // µs per CPUPeriod
	CPUPeriod int64 // µs
	Memory    int64 // bytes
	Pids      int64 // processes and threads
	// swapNotHeld is set on what a runtime records if its memory+swap value is not the
	// one that this package sends with Memory. A declaration never has it, so such a
	// container differs from its spec and is updated.
	swapNotHeld bool
}

// LimitsOf converts a declaration (validated) into CRI's terms.
func LimitsOf(cpuMillicores uint32, memoryBytes uint64, pids uint32) Limits {
	var l Limits
	if cpuMillicores > 0 {
		l.CPUPeriod = cpuPeriodUS
		l.CPUQuota = int64(cpuMillicores) * cpuPeriodUS / 1000
	}
	l.Memory, l.Pids = int64(memoryBytes), int64(pids)
	return l
}

// Limits is the spec's ceiling in CRI's terms.
func (s Spec) Limits() Limits { return LimitsOf(s.CPULimitMillicores, s.MemoryLimitBytes, s.PidsLimit) }

// limitsFromCRI reads the limits a runtime reports. CRI's 0 means "not set" and
// -1 is how this package lifts a limit, so anything not positive is no limit.
func limitsFromCRI(r *criapi.LinuxContainerResources) Limits {
	if r == nil {
		return Limits{}
	}
	var l Limits
	if r.CpuQuota > 0 {
		l.CPUQuota, l.CPUPeriod = r.CpuQuota, r.CpuPeriod
	}
	if r.MemoryLimitInBytes > 0 {
		l.Memory = r.MemoryLimitInBytes
		// 0 is no difference: containerd drops the value if its own cgroup has no
		// memory.swap.max, as on a kernel without swap accounting, and would drop it again.
		l.swapNotHeld = r.MemorySwapLimitInBytes != 0 && r.MemorySwapLimitInBytes != memoryAndSwap(l.Memory)
	}
	l.Pids, _ = parsePidsMax(r.Unified[pidsMaxFile])
	return l
}

// parsePidsMax is the limit that a pids.max of s sets (0 = none). ok is false if s is
// not what the file can have in it.
func parsePidsMax(s string) (limit int64, ok bool) {
	s = strings.TrimSpace(s)
	if s == "max" {
		return 0, true
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 0 {
		return 0, false
	}
	if n >= noPidsLimit {
		return 0, true
	}
	return n, true
}

// IsZero reports whether no limit is set.
func (l Limits) IsZero() bool { return l == Limits{} }

// String renders the limits for diff: "cpu=500m memory=67108864 pids=512", "none"
// when unlimited.
func (l Limits) String() string {
	if l.IsZero() {
		return "none"
	}
	cpu, mem, pids := "none", "none", "none"
	if l.CPUQuota > 0 && l.CPUPeriod > 0 {
		cpu = fmt.Sprintf("%dm", l.CPUQuota*1000/l.CPUPeriod)
	}
	if l.Memory > 0 {
		mem = fmt.Sprint(l.Memory)
		if l.swapNotHeld {
			mem += "(swap may not be held at 0)"
		}
	}
	if l.Pids > 0 {
		pids = fmt.Sprint(l.Pids)
	}
	return "cpu=" + cpu + " memory=" + mem + " pids=" + pids
}

// oomScoreAdj is the oom_score_adj of every container: the kernel's maximum. When
// the node runs out of memory, the kernel then kills a process of a container, the
// largest first, before any process at 0 however large, as kscale's agents are.
// Within a container's own memory limit its processes are equal, and the largest
// goes first. A program that ranks its own children (a CI runner that gives its jobs
// a higher score than itself) cannot: there is none above, and to go below what the
// runtime set takes CAP_SYS_RESOURCE.
//
// The runtime sets it when it creates the container; UpdateContainerResources does
// not change it. It is not in the spec hash, so a container from an agent that did
// not send it runs on with the score it has until it is recreated.
const oomScoreAdj = 1000

// createResources is what CreateContainer carries. It is never nil: containerd
// takes the OOM score from it, and leaves a container without it at the score of its
// runtime shim, which is as protected as the runtime is. A limit that is not declared
// is CRI's zero, not set.
func createResources(l Limits) *criapi.LinuxContainerResources {
	return &criapi.LinuxContainerResources{
		Unified:   pidsMax(l.Pids),
		CpuPeriod: l.CPUPeriod, CpuQuota: l.CPUQuota,
		MemoryLimitInBytes: l.Memory, MemorySwapLimitInBytes: memoryAndSwap(l.Memory),
		OomScoreAdj: oomScoreAdj,
	}
}

// memoryAndSwap is CRI's memory+swap value for a memory limit (0 = none) that leaves
// no swap: the limit and one byte. The runtime writes the difference to
// memory.swap.max, and the kernel rounds that down to whole pages, so the file reads 0.
// With the limit itself the difference is 0, which youki before 0.8.0 takes for "not
// set", and the container then has all of the node's swap. Do not send memory.swap.max
// as a unified resource instead: under the systemd cgroup driver youki before 0.8.0
// ignores that one too, and where the kernel has no such file the container does not start.
func memoryAndSwap(limit int64) int64 {
	if limit <= 0 || limit == math.MaxInt64 {
		return limit
	}
	return limit + 1
}

// pidsMax is a pids limit as the runtime takes it: the OCI runtimes set it as the
// scope's TasksMax under the systemd cgroup driver, so that systemd does not undo it.
// Nil without a limit.
func pidsMax(limit int64) map[string]string {
	if limit <= 0 {
		return nil
	}
	return map[string]string{pidsMaxFile: strconv.FormatInt(limit, 10)}
}

// updateResources is what UpdateContainerResources carries to bring a container
// from recorded, what the runtime has on record, to l. The runtime starts
// from the container's current values and ignores CRI's zeros, so an absent
// limit is sent as -1 (unlimited), or a lifted limit would stay in force. An absent
// pids limit is sent only if there is one to lift: systemd has a default for a
// container that declares none, and a new CPU limit must not take that away.
func updateResources(l, recorded Limits) *criapi.LinuxContainerResources {
	r := &criapi.LinuxContainerResources{CpuQuota: -1, MemoryLimitInBytes: -1, MemorySwapLimitInBytes: -1}
	if l.CPUQuota > 0 {
		r.CpuPeriod, r.CpuQuota = l.CPUPeriod, l.CPUQuota
	}
	if l.Memory > 0 {
		r.MemoryLimitInBytes, r.MemorySwapLimitInBytes = l.Memory, memoryAndSwap(l.Memory)
	}
	r.Unified = pidsMax(l.Pids)
	if l.Pids == 0 && recorded.Pids > 0 {
		r.Unified = pidsMax(noPidsLimit)
	}
	return r
}

// syncLimits brings a running container's limits to its spec's, in place. The
// runtime's own record (ContainerStatus.resources) is the observed side, so a
// container created before limits existed, or by an agent that ignored them,
// is corrected too. A refused update leaves the container running with its old
// limits and returns the error (converge retries; List reports it): recreating
// it instead would kill what the in-place path exists to keep alive.
//
// Lowering memory below what the container uses is not guarded: the kernel
// reclaims, then OOM-kills inside the container if it cannot. The declaration
// is the ceiling the node is protected by, so it is applied as written. A pids
// limit below what the container has kills nothing: it only gets no new ones.
//
// The runtime's record says what it was asked for. The pids limit goes there as an
// entry that a runtime may pass on or not, so that one is also read from the kernel,
// before and after an update (limitsInForce).
func (e *Engine) syncLimits(ctx context.Context, spec Spec, ctrID string) error {
	want := spec.Limits()
	from, err := e.updateLimits(ctx, ctrID, want)
	if err != nil {
		e.limitErrs[spec.Name] = err.Error()
		return failedStep(reasonLimits, err)
	}
	delete(e.limitErrs, spec.Name)
	if from != want {
		e.logger.Info("workload: limits updated in place", "name", spec.Name, "container_id", ctrID, "from", from, "to", want)
	}
	return nil
}

// updateLimits is syncLimits for one container; from is what was in force before.
// Without an error, want is now.
func (e *Engine) updateLimits(ctx context.Context, ctrID string, want Limits) (from Limits, err error) {
	recorded, err := e.recordedLimits(ctx, ctrID)
	if err != nil {
		return Limits{}, err
	}
	from, readErr := e.limitsInForce(ctx, ctrID, recorded, want)
	if recorded == want && from == want {
		return from, readErr
	}
	if _, err := e.rt.UpdateContainerResources(ctx, &criapi.UpdateContainerResourcesRequest{
		ContainerId: ctrID, Linux: updateResources(want, recorded),
	}); err != nil {
		return from, fmt.Errorf("update limits to %s: %w", want, err)
	}
	// systemd may write the cgroup's file after it has answered, and youki does not
	// write it itself.
	var now Limits
	for i := range pidsReads {
		if i > 0 {
			time.Sleep(pidsReadAgain)
		}
		if now, err = e.limitsInForce(ctx, ctrID, want, want); err != nil {
			return from, err
		}
		if now == want {
			break
		}
	}
	if now != want {
		return from, fmt.Errorf("the runtime accepted the limits %s, but the kernel has %s", want, now)
	}
	return from, nil
}

// recordedLimits reads the limits the runtime records for a container. A
// runtime that reports no resources reads as unlimited, which makes syncLimits
// re-send a declared limit on every converge — harmless (the write is
// idempotent) and the diff still shows a CPU or memory limit as unconfirmed.
func (e *Engine) recordedLimits(ctx context.Context, ctrID string) (Limits, error) {
	st, err := e.containerStatus(ctx, ctrID)
	if err != nil {
		return Limits{}, err
	}
	return limitsOf(st), nil
}

// limitsOf reads the limits out of a container's CRI status.
func limitsOf(st *criapi.ContainerStatus) Limits {
	if st.Resources == nil {
		return Limits{}
	}
	return limitsFromCRI(st.Resources.Linux)
}

// limitsInForce is recorded with the pids limit that the kernel has, if want declares
// one. Without one the kernel is not asked: what it has then is the runtime's or
// systemd's default, which is not a difference from the declaration. With an error it
// is recorded as it is.
func (e *Engine) limitsInForce(ctx context.Context, ctrID string, recorded, want Limits) (Limits, error) {
	if want.Pids == 0 {
		return recorded, nil
	}
	pids, running, err := e.pidsInForce(ctx, ctrID)
	if err != nil {
		return recorded, fmt.Errorf("the pids limit in force could not be read: %w", err)
	}
	if running {
		recorded.Pids = pids
	}
	return recorded, nil
}

// pidsInForce reads pids.max of a container's cgroup (0 = no limit). running is false
// if the container does not run, and so has no cgroup to read.
func (e *Engine) pidsInForce(ctx context.Context, ctrID string) (pids int64, running bool, err error) {
	// Twice: a container that exits after its status was read fails the read, and
	// its next status says so, once the runtime has noticed.
	for i := range 2 {
		if i > 0 {
			time.Sleep(pidsReadAgain)
		}
		resp, serr := e.rt.ContainerStatus(ctx, &criapi.ContainerStatusRequest{ContainerId: ctrID, Verbose: true})
		if serr != nil {
			return 0, false, fmt.Errorf("container status: %w", serr)
		}
		if resp.Status == nil || resp.Status.State != criapi.ContainerState_CONTAINER_RUNNING {
			return 0, false, nil
		}
		if pids, err = e.readPidsMax(resp, ctrID); err == nil {
			return pids, true, nil
		}
	}
	return 0, true, err
}

func (e *Engine) readPidsMax(resp *criapi.ContainerStatusResponse, ctrID string) (int64, error) {
	pid, err := firstPid(resp)
	if err != nil {
		return 0, err
	}
	dir, err := cgroupOf(e.procRoot, e.cgroupRoot, pid, ctrID)
	if err != nil {
		return 0, err
	}
	return readPidsMax(dir)
}

// readPidsMax reads the pids limit of the cgroup in dir (0 = none).
func readPidsMax(dir string) (int64, error) {
	file := filepath.Join(dir, pidsMaxFile)
	data, err := os.ReadFile(file)
	if err != nil {
		return 0, err
	}
	n, ok := parsePidsMax(string(data))
	if !ok {
		return 0, fmt.Errorf("%s: %q is not a limit", file, strings.TrimSpace(string(data)))
	}
	return n, nil
}
