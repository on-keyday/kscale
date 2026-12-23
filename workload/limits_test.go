package workload

import (
	"context"
	"errors"
	"math"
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
	if r.MemoryLimitInBytes != 64*mib || r.MemorySwapLimitInBytes != 64*mib {
		t.Fatalf("memory = %d swap = %d, want both %d (no swap on top)", r.MemoryLimitInBytes, r.MemorySwapLimitInBytes, 64*mib)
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
	if r.CpuQuota != 0 || r.CpuPeriod != 0 || r.MemoryLimitInBytes != 32*mib || r.MemorySwapLimitInBytes != 32*mib {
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
		u.Linux.MemoryLimitInBytes != 128*mib || u.Linux.MemorySwapLimitInBytes != 128*mib {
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
		{LimitsOf(500, 0), "cpu=500m memory=none"},
		{LimitsOf(0, 64*mib), "cpu=none memory=67108864"},
		{LimitsOf(2000, 64*mib), "cpu=2000m memory=67108864"},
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
