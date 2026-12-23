package workload

import (
	"context"
	"fmt"
	"math"

	criapi "github.com/on-keyday/kscale/protobuf/proto/cri"
)

// CPU and memory limits. They are not part of the spec hash: a changed limit is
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
)

// ValidateLimits checks a spec's CPU and memory limits; zero means no limit.
func ValidateLimits(cpuMillicores uint32, memoryBytes uint64) error {
	if cpuMillicores != 0 && cpuMillicores < MinCPULimitMillicores {
		return fmt.Errorf("cpu_limit_millicores %d: below the %d millicore floor (a 1ms quota per 100ms)", cpuMillicores, MinCPULimitMillicores)
	}
	if memoryBytes != 0 && memoryBytes < MinMemoryLimitBytes {
		return fmt.Errorf("memory_limit_bytes %d: below the %d byte (16 MiB) floor", memoryBytes, MinMemoryLimitBytes)
	}
	if memoryBytes > math.MaxInt64 {
		return fmt.Errorf("memory_limit_bytes %d: larger than CRI can carry", memoryBytes)
	}
	return nil
}

// Limits is a CPU and memory ceiling in CRI's terms. A zero field is no limit.
type Limits struct {
	CPUQuota  int64 // µs per CPUPeriod
	CPUPeriod int64 // µs
	Memory    int64 // bytes
}

// LimitsOf converts a declaration (validated) into CRI's terms.
func LimitsOf(cpuMillicores uint32, memoryBytes uint64) Limits {
	var l Limits
	if cpuMillicores > 0 {
		l.CPUPeriod = cpuPeriodUS
		l.CPUQuota = int64(cpuMillicores) * cpuPeriodUS / 1000
	}
	l.Memory = int64(memoryBytes)
	return l
}

// Limits is the spec's ceiling in CRI's terms.
func (s Spec) Limits() Limits { return LimitsOf(s.CPULimitMillicores, s.MemoryLimitBytes) }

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
	}
	return l
}

// IsZero reports whether no limit is set.
func (l Limits) IsZero() bool { return l == Limits{} }

// String renders the limits for diff: "cpu=500m memory=67108864", "none" when
// unlimited.
func (l Limits) String() string {
	if l.IsZero() {
		return "none"
	}
	cpu, mem := "none", "none"
	if l.CPUQuota > 0 && l.CPUPeriod > 0 {
		cpu = fmt.Sprintf("%dm", l.CPUQuota*1000/l.CPUPeriod)
	}
	if l.Memory > 0 {
		mem = fmt.Sprint(l.Memory)
	}
	return "cpu=" + cpu + " memory=" + mem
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
// is CRI's zero, not set. Swap is pinned to the memory limit: CRI's swap value is
// memory+swap, so equal means no swap on top, whether or not the node has swap.
func createResources(l Limits) *criapi.LinuxContainerResources {
	return &criapi.LinuxContainerResources{
		CpuPeriod: l.CPUPeriod, CpuQuota: l.CPUQuota,
		MemoryLimitInBytes: l.Memory, MemorySwapLimitInBytes: l.Memory,
		OomScoreAdj: oomScoreAdj,
	}
}

// updateResources is what UpdateContainerResources carries. The runtime starts
// from the container's current values and ignores CRI's zeros, so an absent
// limit is sent as -1 (unlimited), or a lifted limit would stay in force.
func updateResources(l Limits) *criapi.LinuxContainerResources {
	r := &criapi.LinuxContainerResources{CpuQuota: -1, MemoryLimitInBytes: -1, MemorySwapLimitInBytes: -1}
	if l.CPUQuota > 0 {
		r.CpuPeriod, r.CpuQuota = l.CPUPeriod, l.CPUQuota
	}
	if l.Memory > 0 {
		r.MemoryLimitInBytes, r.MemorySwapLimitInBytes = l.Memory, l.Memory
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
// is the ceiling the node is protected by, so it is applied as written.
func (e *Engine) syncLimits(ctx context.Context, spec Spec, ctrID string) error {
	want := spec.Limits()
	have, err := e.observedLimits(ctx, ctrID)
	if err != nil {
		e.limitErrs[spec.Name] = err.Error()
		return failedStep(reasonLimits, err)
	}
	if have == want {
		delete(e.limitErrs, spec.Name)
		return nil
	}
	if _, uerr := e.rt.UpdateContainerResources(ctx, &criapi.UpdateContainerResourcesRequest{
		ContainerId: ctrID, Linux: updateResources(want),
	}); uerr != nil {
		uerr = fmt.Errorf("update limits to %s: %w", want, uerr)
		e.limitErrs[spec.Name] = uerr.Error()
		return failedStep(reasonLimits, uerr)
	}
	delete(e.limitErrs, spec.Name)
	e.logger.Info("workload: limits updated in place", "name", spec.Name, "container_id", ctrID, "from", have, "to", want)
	return nil
}

// observedLimits reads the limits the runtime records for a container. A
// runtime that reports no resources reads as unlimited, which makes syncLimits
// re-send a declared limit on every converge — harmless (the write is
// idempotent) and the diff still shows the limit as unconfirmed.
func (e *Engine) observedLimits(ctx context.Context, ctrID string) (Limits, error) {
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
