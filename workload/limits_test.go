package workload

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	criapi "github.com/on-keyday/kscale/protobuf/proto/cri"
)

const mib = 1 << 20

func limited(cpu uint32, mem uint64) Spec {
	s := nginx()
	s.CPULimitMillicores, s.MemoryLimitBytes = cpu, mem
	return s
}

// A spec without limits creates its container with none in the request (only the
// OOM score), the hash from before limits existed, and no update calls.
func TestNoLimitsInRequest(t *testing.T) {
	f := newFake()
	e := NewEngine(f, nil, WithVolumeRoot(t.TempDir()))
	defer e.Close()
	ctx := context.Background()
	if err := applySettled(ctx, e, []Spec{nginx()}); err != nil {
		t.Fatal(err)
	}
	if got, want := f.linux[f.byName("web").Id].Resources, (&criapi.LinuxContainerResources{OomScoreAdj: 1000}); !reflect.DeepEqual(got, want) {
		t.Fatalf("resources without limits = %+v, want %+v", got, want)
	}
	if err := e.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	if len(f.updates) != 0 {
		t.Fatalf("UpdateContainerResources called for a container without limits: %d", len(f.updates))
	}
	if specHash(nginx()) != specHash(limited(500, 64*mib)) {
		t.Fatal("limits must not be part of the spec hash")
	}
}

func TestLimitsPassedToCRI(t *testing.T) {
	f := newFake()
	e := NewEngine(f, nil, WithVolumeRoot(t.TempDir()))
	defer e.Close()
	s := limited(1500, 64*mib)
	s.Capabilities = []string{"IPC_LOCK"}
	if err := applySettled(context.Background(), e, []Spec{s}); err != nil {
		t.Fatal(err)
	}
	lc := f.linux[f.byName("web").Id]
	if lc == nil || lc.Resources == nil {
		t.Fatalf("no resources in the CRI request: %+v", lc)
	}
	r := lc.Resources
	if r.CpuPeriod != 100_000 || r.CpuQuota != 150_000 {
		t.Fatalf("cpu = quota %d / period %d, want 150000 / 100000", r.CpuQuota, r.CpuPeriod)
	}
	if r.MemoryLimitInBytes != 64*mib || r.MemorySwapLimitInBytes != 64*mib+1 {
		t.Fatalf("memory = %d memory+swap = %d, want %d and one byte more", r.MemoryLimitInBytes, r.MemorySwapLimitInBytes, 64*mib)
	}
	if r.OomScoreAdj != 1000 {
		t.Fatalf("oom_score_adj = %d alongside limits, want 1000", r.OomScoreAdj)
	}
	if r.CpuShares != 0 || r.Unified != nil {
		t.Fatalf("unexpected resource fields: %+v", r)
	}
	if lc.SecurityContext == nil || len(lc.SecurityContext.Capabilities.AddCapabilities) != 1 {
		t.Fatalf("capabilities lost alongside limits: %+v", lc.SecurityContext)
	}
}

// One dimension alone leaves the other at the runtime's default (CRI zero).
func TestMemoryOnlyLimit(t *testing.T) {
	r := createResources(limited(0, 32*mib).Limits())
	if r.CpuQuota != 0 || r.CpuPeriod != 0 || r.MemoryLimitInBytes != 32*mib || r.MemorySwapLimitInBytes != 32*mib+1 {
		t.Fatalf("memory-only resources = %+v", r)
	}
}

// A running container that an older agent created without the OOM score is left
// alone; the one that replaces it has the score.
func TestOOMScoreAdjOnlyAtCreate(t *testing.T) {
	f := newFake()
	e := NewEngine(f, nil, WithVolumeRoot(t.TempDir()))
	defer e.Close()
	ctx := context.Background()
	if err := applySettled(ctx, e, []Spec{nginx()}); err != nil {
		t.Fatal(err)
	}
	old := f.byName("web").Id
	f.linux[old].Resources, f.res[old] = nil, &criapi.LinuxContainerResources{}
	if err := applySettled(ctx, e, []Spec{nginx()}); err != nil {
		t.Fatal(err)
	}
	if c := f.byName("web"); c.Id != old || f.creates != 1 || len(f.updates) != 0 {
		t.Fatalf("container without the score: id %s -> %s, %d creates, %d updates; want it left alone", old, c.Id, f.creates, len(f.updates))
	}
	changed := nginx()
	changed.Env = []string{"A=1"}
	if err := applySettled(ctx, e, []Spec{changed}); err != nil {
		t.Fatal(err)
	}
	if c := f.byName("web"); c.Id == old || f.linux[c.Id].Resources.OomScoreAdj != 1000 {
		t.Fatalf("replacement: id %s (old %s), resources %+v", c.Id, old, f.linux[c.Id].Resources)
	}
}

func TestValidateLimits(t *testing.T) {
	for _, c := range []struct {
		cpu uint32
		mem uint64
	}{{1, 0}, {9, 0}, {0, 1}, {0, 16*mib - 1}, {0, math.MaxInt64 + 1}, {0, math.MaxUint64}} {
		if err := limited(c.cpu, c.mem).Validate(); err == nil {
			t.Errorf("cpu=%d memory=%d accepted", c.cpu, c.mem)
		}
	}
	for _, c := range []struct {
		cpu uint32
		mem uint64
	}{{0, 0}, {10, 0}, {0, 16 * mib}, {math.MaxUint32, math.MaxInt64}} {
		if err := limited(c.cpu, c.mem).Validate(); err != nil {
			t.Errorf("cpu=%d memory=%d refused: %v", c.cpu, c.mem, err)
		}
	}
}

// Changing only a limit updates the running container in place: no recreate,
// one UpdateContainerResources with the new values, and none once it holds.
func TestLimitChangeUpdatesInPlace(t *testing.T) {
	f := newFake()
	e := NewEngine(f, nil, WithVolumeRoot(t.TempDir()))
	defer e.Close()
	ctx := context.Background()
	if err := applySettled(ctx, e, []Spec{limited(500, 64*mib)}); err != nil {
		t.Fatal(err)
	}
	id, creates := f.byName("web").Id, f.creates
	if err := applySettled(ctx, e, []Spec{limited(2000, 128*mib)}); err != nil {
		t.Fatal(err)
	}
	if c := f.byName("web"); c.Id != id || f.creates != creates || f.removes != 0 {
		t.Fatalf("container recreated on a limit change (id %s -> %s, creates %d -> %d)", id, c.Id, creates, f.creates)
	}
	if len(f.updates) != 1 {
		t.Fatalf("UpdateContainerResources calls = %d, want 1", len(f.updates))
	}
	u := f.updates[0]
	if u.ContainerId != id || u.Linux.CpuQuota != 200_000 || u.Linux.CpuPeriod != 100_000 ||
		u.Linux.MemoryLimitInBytes != 128*mib || u.Linux.MemorySwapLimitInBytes != 128*mib+1 {
		t.Fatalf("update request = %+v", u)
	}
	if err := e.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	if len(f.updates) != 1 {
		t.Fatalf("limits in force were re-sent: %d updates", len(f.updates))
	}
}

// A container running without limits (created before they existed) gets them
// in place when they are declared.
func TestLimitAddedToRunningContainer(t *testing.T) {
	f := newFake()
	e := NewEngine(f, nil, WithVolumeRoot(t.TempDir()))
	defer e.Close()
	ctx := context.Background()
	if err := applySettled(ctx, e, []Spec{nginx()}); err != nil {
		t.Fatal(err)
	}
	id := f.byName("web").Id
	if err := applySettled(ctx, e, []Spec{limited(0, 64*mib)}); err != nil {
		t.Fatal(err)
	}
	if f.byName("web").Id != id || len(f.updates) != 1 {
		t.Fatalf("want an in-place update of %s, got id %s and %d updates", id, f.byName("web").Id, len(f.updates))
	}
	// CPU is not declared: sent as unlimited, not as CRI's "keep" zero.
	if u := f.updates[0].Linux; u.CpuQuota != -1 || u.MemoryLimitInBytes != 64*mib {
		t.Fatalf("update = %+v", u)
	}
}

// The largest limit that is accepted has no byte above it.
func TestLargestMemoryLimitDoesNotOverflow(t *testing.T) {
	l := limited(0, math.MaxInt64).Limits()
	if r := createResources(l); r.MemorySwapLimitInBytes != math.MaxInt64 {
		t.Errorf("create: memory+swap = %d", r.MemorySwapLimitInBytes)
	} else if got := limitsFromCRI(r); got != l {
		t.Errorf("read back as %s, want %s", got, l)
	}
	if r := updateResources(l, Limits{}); r.MemorySwapLimitInBytes != math.MaxInt64 {
		t.Errorf("update: memory+swap = %d", r.MemorySwapLimitInBytes)
	}
}

// A container from an agent that sent the memory limit itself as memory+swap may have
// all of the node's swap (youki before 0.8.0): it gets the new value in place, once.
func TestSwapOfOlderAgentsContainerCorrectedInPlace(t *testing.T) {
	f := newFake()
	e := NewEngine(f, nil, WithVolumeRoot(t.TempDir()))
	defer e.Close()
	ctx := context.Background()
	if err := applySettled(ctx, e, []Spec{limited(0, 64*mib)}); err != nil {
		t.Fatal(err)
	}
	id := f.byName("web").Id
	f.res[id].MemorySwapLimitInBytes = 64 * mib
	for range 2 {
		if err := e.Converge(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if f.byName("web").Id != id || len(f.updates) != 1 {
		t.Fatalf("want one in-place update of %s, got id %s and %d updates", id, f.byName("web").Id, len(f.updates))
	}
	if u := f.updates[0].Linux; u.MemoryLimitInBytes != 64*mib || u.MemorySwapLimitInBytes != 64*mib+1 {
		t.Fatalf("update = %+v", u)
	}
}

// containerd drops the swap value if its own cgroup has no memory.swap.max, as on a
// kernel without swap accounting. It would drop it again: no update on every converge.
func TestNoSwapRecordedIsNoDifference(t *testing.T) {
	f := newFake()
	e := NewEngine(f, nil, WithVolumeRoot(t.TempDir()))
	defer e.Close()
	ctx := context.Background()
	if err := applySettled(ctx, e, []Spec{limited(0, 64*mib)}); err != nil {
		t.Fatal(err)
	}
	f.res[f.byName("web").Id].MemorySwapLimitInBytes = 0
	if err := e.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	if len(f.updates) != 0 {
		t.Fatalf("%d updates for a node without swap accounting", len(f.updates))
	}
}

// Lifting a limit sends -1: the runtime keeps its current value for a zero.
func TestLimitRemovedSendsUnlimited(t *testing.T) {
	f := newFake()
	e := NewEngine(f, nil, WithVolumeRoot(t.TempDir()))
	defer e.Close()
	ctx := context.Background()
	if err := applySettled(ctx, e, []Spec{limited(500, 64*mib)}); err != nil {
		t.Fatal(err)
	}
	if err := applySettled(ctx, e, []Spec{nginx()}); err != nil {
		t.Fatal(err)
	}
	if len(f.updates) != 1 {
		t.Fatalf("updates = %d, want 1", len(f.updates))
	}
	if u := f.updates[0].Linux; u.CpuQuota != -1 || u.MemoryLimitInBytes != -1 || u.MemorySwapLimitInBytes != -1 {
		t.Fatalf("lift request = %+v, want -1 for quota, memory and swap", u)
	}
	st, err := e.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !st[0].Limits.IsZero() || st[0].LimitsError != "" {
		t.Fatalf("after lifting, List = %+v", st[0])
	}
	if err := e.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	if len(f.updates) != 1 {
		t.Fatalf("lifted limits re-sent: %d updates", len(f.updates))
	}
}

// A runtime that refuses the update leaves the container running with its old
// limits; the error is returned and listed, and clears once an update lands.
func TestLimitUpdateRefusedKeepsContainer(t *testing.T) {
	f := newFake()
	e := NewEngine(f, nil, WithVolumeRoot(t.TempDir()))
	defer e.Close()
	ctx := context.Background()
	if err := applySettled(ctx, e, []Spec{limited(500, 64*mib)}); err != nil {
		t.Fatal(err)
	}
	id := f.byName("web").Id
	f.updateErr = errors.New("not supported")
	if err := applySettled(ctx, e, []Spec{limited(500, 32*mib)}); err == nil || !strings.Contains(err.Error(), "not supported") {
		t.Fatalf("refused update not reported: %v", err)
	}
	if c := f.byName("web"); c.Id != id || c.State != criapi.ContainerState_CONTAINER_RUNNING {
		t.Fatalf("container replaced or stopped after a refused update: %+v", c)
	}
	st, err := e.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st[0].Limits.Memory != 64*mib || !strings.Contains(st[0].LimitsError, "not supported") {
		t.Fatalf("List after refusal = %+v", st[0])
	}
	f.updateErr = nil
	if err := e.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	if st, _ := e.List(ctx); st[0].Limits.Memory != 32*mib || st[0].LimitsError != "" {
		t.Fatalf("List after the retry landed = %+v", st[0])
	}
}

// A failed status read is reported, and no update is sent blind.
func TestLimitStatusErrorReported(t *testing.T) {
	f := newFake()
	e := NewEngine(f, nil, WithVolumeRoot(t.TempDir()))
	defer e.Close()
	ctx := context.Background()
	if err := applySettled(ctx, e, []Spec{nginx()}); err != nil {
		t.Fatal(err)
	}
	f.statusErr = errors.New("status down")
	if err := e.Converge(ctx); err == nil || !strings.Contains(err.Error(), "status down") {
		t.Fatalf("status error not returned: %v", err)
	}
	if len(f.updates) != 0 {
		t.Fatalf("update sent without knowing the current limits: %d", len(f.updates))
	}
	st, err := e.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(st[0].LimitsError, "status down") {
		t.Fatalf("List = %+v", st[0])
	}
}

func TestLimitsString(t *testing.T) {
	for _, c := range []struct {
		l    Limits
		want string
	}{
		{Limits{}, "none"},
		{LimitsOf(500, 0, 0), "cpu=500m memory=none pids=none"},
		{LimitsOf(0, 64*mib, 0), "cpu=none memory=67108864 pids=none"},
		{LimitsOf(2000, 64*mib, 512), "cpu=2000m memory=67108864 pids=512"},
	} {
		if got := c.l.String(); got != c.want {
			t.Errorf("%+v = %q, want %q", c.l, got, c.want)
		}
	}
}

// A limit lowered together with an image change reaches the old container
// while the new image is still pulling.
func TestLimitAppliedWhileReplacementPulls(t *testing.T) {
	f := newFake()
	e := NewEngine(f, nil, WithVolumeRoot(t.TempDir()))
	defer e.Close()
	ctx := context.Background()
	if err := applySettled(ctx, e, []Spec{limited(0, 128*mib)}); err != nil {
		t.Fatal(err)
	}
	oldID := f.byName("web").Id
	f.imu.Lock()
	f.pullGate = make(chan struct{})
	f.imu.Unlock()
	changed := limited(0, 64*mib)
	changed.Image = "nginx:2"
	if err := e.Apply(ctx, []Spec{changed}); err != nil {
		t.Fatal(err)
	}
	if c := f.byName("web"); c.Id != oldID {
		t.Fatalf("old container replaced before the pull landed: %+v", c)
	}
	if len(f.updates) != 1 || f.updates[0].ContainerId != oldID || f.updates[0].Linux.MemoryLimitInBytes != 64*mib {
		t.Fatalf("old container not limited while the new image pulls: %+v", f.updates)
	}
	close(f.pullGate)
	e.pullWG.Wait()
	if err := e.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	c := f.byName("web")
	if c.Id == oldID || f.linux[c.Id].Resources.MemoryLimitInBytes != 64*mib {
		t.Fatalf("replacement not created with the limit: %+v", f.linux[c.Id])
	}
}

// A runtime that reports no resources reads as unlimited: nothing is sent for
// a container without limits, and a declared limit is re-sent each converge.
func TestRuntimeWithoutResourcesInStatus(t *testing.T) {
	f := newFake()
	f.noRes = true
	e := NewEngine(f, nil, WithVolumeRoot(t.TempDir()))
	defer e.Close()
	ctx := context.Background()
	if err := applySettled(ctx, e, []Spec{nginx(), {Name: "lim", Image: "nginx:1", Restart: "always", MemoryLimitBytes: 64 * mib}}); err != nil {
		t.Fatal(err)
	}
	n := len(f.updates)
	if err := e.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	if len(f.updates) != n+1 {
		t.Fatalf("updates %d -> %d, want one per converge for the limited container only", n, len(f.updates))
	}
	for _, u := range f.updates {
		if u.ContainerId != f.byName("lim").Id {
			t.Fatalf("update sent to the unlimited container: %+v", u)
		}
	}
}

// pidsFake is fakeRuntime with the kernel's side of the pids limit: the files of each
// container's cgroup and of its first process.
type pidsFake struct {
	*fakeRuntime
	t          *testing.T
	proc, root string
	ignores    bool // if set, the runtime records a pids limit and does not set it
	noPid      bool // if set, the runtime does not say which the first process is
}

func newPidsEngine(t *testing.T) (*pidsFake, *Engine) {
	f := &pidsFake{fakeRuntime: newFake(), t: t, proc: t.TempDir(), root: t.TempDir()}
	e := NewEngine(f, nil, WithVolumeRoot(t.TempDir()))
	e.procRoot, e.cgroupRoot = f.proc, f.root
	t.Cleanup(e.Close)
	return f, e
}

func (f *pidsFake) pidsMax(id string) string { return filepath.Join(f.root, "kscale", id, "pids.max") }

// set is what the kernel has for container id.
func (f *pidsFake) set(id, limit string) {
	f.t.Helper()
	for file, content := range map[string]string{f.pidsMax(id): limit + "\n", filepath.Join(f.proc, "100", "cgroup"): "0::/kscale/" + id + "\n"} {
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			f.t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(content), 0o644); err != nil {
			f.t.Fatal(err)
		}
	}
}

func (f *pidsFake) get(id string) string {
	b, err := os.ReadFile(f.pidsMax(id))
	if err != nil {
		f.t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}

func (f *pidsFake) CreateContainer(ctx context.Context, r *criapi.CreateContainerRequest) (*criapi.CreateContainerResponse, error) {
	resp, err := f.fakeRuntime.CreateContainer(ctx, r)
	if err == nil {
		f.set(resp.ContainerId, "9000") // systemd's default, say
		if v := r.Config.Linux.Resources.Unified["pids.max"]; v != "" && !f.ignores {
			f.set(resp.ContainerId, v)
		}
	}
	return resp, err
}

func (f *pidsFake) UpdateContainerResources(ctx context.Context, r *criapi.UpdateContainerResourcesRequest) (*criapi.UpdateContainerResourcesResponse, error) {
	resp, err := f.fakeRuntime.UpdateContainerResources(ctx, r)
	if v := r.Linux.Unified["pids.max"]; err == nil && v != "" && !f.ignores {
		f.set(r.ContainerId, v)
	}
	return resp, err
}

func (f *pidsFake) ContainerStatus(ctx context.Context, r *criapi.ContainerStatusRequest) (*criapi.ContainerStatusResponse, error) {
	resp, err := f.fakeRuntime.ContainerStatus(ctx, r)
	if err == nil {
		resp.Status.State = f.ctrs[r.ContainerId].State
		if r.Verbose && !f.noPid {
			resp.Info = map[string]string{"info": fmt.Sprintf(`{"pid":%d}`, 100)}
		}
	}
	return resp, err
}

func pidsLimited(n uint32) Spec {
	s := nginx()
	s.PidsLimit = n
	return s
}

func TestValidatePidsLimit(t *testing.T) {
	for n, ok := range map[uint32]bool{0: true, 1: false, 63: false, 64: true, 4<<20 - 1: true, 4 << 20: false, math.MaxUint32: false} {
		if err := pidsLimited(n).Validate(); (err == nil) != ok {
			t.Errorf("pids_limit %d: %v", n, err)
		}
	}
}

// The limit goes along when the container is created, a change of it and lifting it
// go to the running one, and nothing is sent while it is in force.
func TestPidsLimitInPlace(t *testing.T) {
	f, e := newPidsEngine(t)
	ctx := context.Background()
	if err := applySettled(ctx, e, []Spec{pidsLimited(512)}); err != nil {
		t.Fatal(err)
	}
	id := f.byName("web").Id
	if got := f.linux[id].Resources.Unified; !reflect.DeepEqual(got, map[string]string{"pids.max": "512"}) {
		t.Fatalf("created with unified %v", got)
	}
	for i, c := range []struct {
		limit   uint32
		kernel  string
		updates int
	}{{512, "512", 0}, {1024, "1024", 1}, {100, "100", 2}, {0, "4194304", 3}, {0, "4194304", 3}, {64, "64", 4}} {
		if err := applySettled(ctx, e, []Spec{pidsLimited(c.limit)}); err != nil {
			t.Fatal(err)
		}
		if err := e.Converge(ctx); err != nil {
			t.Fatal(err)
		}
		if f.byName("web").Id != id || f.creates != 1 {
			t.Fatalf("step %d: recreated", i)
		}
		if got := f.get(id); got != c.kernel || len(f.updates) != c.updates {
			t.Fatalf("step %d: pids.max %s after %d updates, want %s after %d", i, got, len(f.updates), c.kernel, c.updates)
		}
		st, err := e.List(ctx)
		if err != nil || st[0].Limits != (Limits{Pids: int64(c.limit)}) || st[0].LimitsError != "" {
			t.Fatalf("step %d: List = %+v, %v", i, st, err)
		}
	}
	if specHash(nginx()) != specHash(pidsLimited(512)) {
		t.Fatal("the pids limit must not be part of the spec hash")
	}
}

// Another limit's change leaves the node's default for the pids of a container that
// declares none, and does not lose a declared one.
func TestPidsLimitWithOtherLimits(t *testing.T) {
	f, e := newPidsEngine(t)
	ctx := context.Background()
	for i, c := range []struct {
		pids, cpu uint32
		kernel    string
	}{{0, 0, "9000"}, {0, 500, "9000"}, {512, 500, "512"}, {512, 0, "512"}} {
		s := pidsLimited(c.pids)
		s.CPULimitMillicores = c.cpu
		if err := applySettled(ctx, e, []Spec{s}); err != nil {
			t.Fatal(err)
		}
		if got := f.get(f.byName("web").Id); got != c.kernel || f.creates != 1 {
			t.Fatalf("step %d: pids.max %s, %d creates, want %s in the first container", i, got, f.creates, c.kernel)
		}
	}
}

// A runtime that takes the limit and does not set it is found, and the container
// runs on; once the limit is in force the error goes.
func TestPidsLimitIgnoredByRuntime(t *testing.T) {
	f, e := newPidsEngine(t)
	ctx := context.Background()
	f.ignores = true
	if err := applySettled(ctx, e, []Spec{pidsLimited(512)}); err != nil {
		t.Fatal(err)
	}
	id := f.byName("web").Id
	if err := e.Converge(ctx); err == nil || !strings.Contains(err.Error(), "the kernel has cpu=none memory=none pids=9000") {
		t.Fatalf("Converge = %v", err)
	}
	st, err := e.List(ctx)
	if err != nil || st[0].Limits.Pids != 9000 || !strings.Contains(st[0].LimitsError, "pids=9000") || st[0].State != "RUNNING" {
		t.Fatalf("List = %+v, %v", st, err)
	}
	f.ignores = false
	if err := e.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	// Changed behind the runtime's back: put back.
	f.set(id, "max")
	if st, _ := e.List(ctx); st[0].Limits.Pids != 0 {
		t.Fatalf("List = %+v, want what the kernel has", st)
	}
	if err := e.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	if st, _ := e.List(ctx); st[0].Limits.Pids != 512 || st[0].LimitsError != "" || f.byName("web").Id != id {
		t.Fatalf("List = %+v", st)
	}
}

// A limit that cannot be read back is reported as that, and is not sent again and
// again. A container that has exited meanwhile has none to read.
func TestPidsLimitNotReadable(t *testing.T) {
	f, e := newPidsEngine(t)
	ctx := context.Background()
	if err := applySettled(ctx, e, []Spec{pidsLimited(512)}); err != nil {
		t.Fatal(err)
	}
	f.noPid = true
	if err := e.Converge(ctx); err == nil || !strings.Contains(err.Error(), "could not be read") {
		t.Fatalf("Converge = %v", err)
	}
	if st, _ := e.List(ctx); st[0].Limits.Pids != 512 || !strings.Contains(st[0].LimitsError, "could not be read") || len(f.updates) != 0 {
		t.Fatalf("List = %+v after %d updates", st, len(f.updates))
	}
	c := f.byName("web")
	c.State = criapi.ContainerState_CONTAINER_EXITED
	if _, running, err := e.pidsInForce(ctx, c.Id); running || err != nil {
		t.Fatalf("exited container: running %v, %v", running, err)
	}
}

// A limits error read just before a restart=never container exits goes with the container:
// it is left as it is, and nothing reads its limits again, so the error must not stay on
// the list for as long as the stopped container is desired.
func TestPidsLimitErrorGoesWithExitedContainer(t *testing.T) {
	f, e := newPidsEngine(t)
	ctx := context.Background()
	job := pidsLimited(512)
	job.Restart = "never"
	if err := applySettled(ctx, e, []Spec{job}); err != nil {
		t.Fatal(err)
	}
	f.noPid = true
	if err := e.Converge(ctx); err == nil || !strings.Contains(err.Error(), "could not be read") {
		t.Fatalf("Converge = %v", err)
	}
	st, err := e.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(st[0].LimitsError, "could not be read") {
		t.Fatalf("List while it runs = %+v", st[0])
	}
	f.byName("web").State = criapi.ContainerState_CONTAINER_EXITED
	if err := e.Converge(ctx); err != nil {
		t.Fatalf("Converge after the exit: %v", err)
	}
	st, err = e.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st[0].LimitsError != "" {
		t.Fatalf("List after the exit = %+v; want no limits error", st[0])
	}
}
