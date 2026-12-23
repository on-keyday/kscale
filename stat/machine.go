package stat

import (
	"errors"
	"fmt"
	"runtime"

	pbstat "github.com/on-keyday/kscale/protobuf/proto/stat"
	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/load"
	"github.com/shirou/gopsutil/v4/mem"
)

// GetMachineStat samples this host's realtime CPU / memory / disk (/) / load / pressure and returns them as the
// proto HostRealtimeStat (ported from ksdk's GetMachineStat). CPU is sampled non-blocking
// — usage since the previous call — so it fits a periodic reporting loop without stalling
// it; the first sample after process start reads ~0. ServerUptime is the dp's own uptime.
func GetMachineStat() (*pbstat.HostRealtimeStat, error) {
	out := &pbstat.HostRealtimeStat{ServerUptime: int64(ServerUptime())}

	cpus, err := cpu.Percent(0, true)
	if err != nil {
		return nil, fmt.Errorf("cpu usage: %w", err)
	}
	out.CpuUsages = cpus

	vmem, err := mem.VirtualMemory()
	if err != nil {
		return nil, fmt.Errorf("virtual memory: %w", err)
	}
	out.MemoryUsage = vmem.Used

	// Best-effort as well. DiskAvailable is not the total less the usage: a filesystem may
	// keep a part for root.
	if du, err := disk.Usage("/"); err == nil {
		out.DiskUsage, out.DiskAvailable = du.Used, du.Free
	}

	// LoadAvg is best-effort (unsupported on some platforms) — don't fail the whole sample.
	if la, err := load.Avg(); err == nil {
		out.LoadAvg = []float64{la.Load1, la.Load5, la.Load15}
	}

	// Best-effort: without it the control plane judges the CPU by its usage and the load.
	ps, _ := ReadPressure()
	for i := range ps {
		out.Pressure = append(out.Pressure, ps[i].ToProto())
	}
	return out, nil
}

// GetHostCapacity returns the logical CPU count, the memory, the size of the root filesystem
// and the CPU architecture of this host, and nothing else of its spec: every reader of the
// stats sees it. A part that could not be read is 0 and in the error.
func GetHostCapacity() (*pbstat.HostSpecStat, error) {
	out := &pbstat.HostSpecStat{Arch: runtime.GOARCH}
	var errs []error
	if n, err := cpu.Counts(true); err != nil {
		errs = append(errs, fmt.Errorf("cpu count: %w", err))
	} else {
		out.CpuCount = uint32(n)
	}
	if vmem, err := mem.VirtualMemory(); err != nil {
		errs = append(errs, fmt.Errorf("virtual memory: %w", err))
	} else {
		out.MemoryTotal = vmem.Total
	}
	if du, err := disk.Usage("/"); err != nil {
		errs = append(errs, fmt.Errorf("disk usage: %w", err))
	} else {
		out.DiskTotal = du.Total
	}
	return out, errors.Join(errs...)
}
