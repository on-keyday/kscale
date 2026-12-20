package workload

import (
	"context"
	"fmt"
	"testing"
	"time"

	criapi "github.com/on-keyday/kscale/protobuf/proto/cri"
)

// crashLoopEngine is an engine with a settable clock and "web" running.
func crashLoopEngine(t *testing.T) (*fakeRuntime, *Engine, *time.Time) {
	t.Helper()
	f := newFake()
	e := NewEngine(f, nil)
	t.Cleanup(e.Close)
	clock := time.Unix(1_000_000, 0)
	e.now = func() time.Time { return clock }
	if err := applySettled(context.Background(), e, []Spec{nginx()}); err != nil {
		t.Fatal(err)
	}
	return f, e, &clock
}

// TestCrashLoopBacksOff: each consecutive exit waits twice as long as the one
// before, up to the cap; within the wait no sandbox or container is created.
func TestCrashLoopBacksOff(t *testing.T) {
	f, e, clock := crashLoopEngine(t)
	ctx := context.Background()
	want := []time.Duration{10 * time.Second, 20 * time.Second, 40 * time.Second, 80 * time.Second,
		160 * time.Second, 300 * time.Second, 300 * time.Second}
	for i, delay := range want {
		crashed := f.crash("web", 3, "Error", clock.Add(-time.Second), *clock)
		creates, pods := f.creates, f.nextID
		*clock = clock.Add(delay - time.Millisecond)
		if err := e.Converge(ctx); err != nil {
			t.Fatal(err)
		}
		if f.creates != creates || f.nextID != pods || f.byName("web").Id != crashed.Id {
			t.Fatalf("crash %d: recreated within its %s backoff", i+1, delay)
		}
		*clock = clock.Add(time.Millisecond)
		if err := e.Converge(ctx); err != nil {
			t.Fatal(err)
		}
		c := f.byName("web")
		if c.Id == crashed.Id || c.State != criapi.ContainerState_CONTAINER_RUNNING {
			t.Fatalf("crash %d: not recreated once its %s backoff ended: %+v", i+1, delay, c)
		}
		if l := lineageOf(c.Annotations); l.restarts != i+1 || l.last.Code != 3 || l.last.Reason != "Error" {
			t.Fatalf("crash %d: lineage %+v", i+1, l)
		}
	}
}

// TestCrashLoopResetsAfterLongRun: an exit after restartBackoffReset of running
// waits only the initial delay again.
func TestCrashLoopResetsAfterLongRun(t *testing.T) {
	f, e, clock := crashLoopEngine(t)
	ctx := context.Background()
	for range 4 { // climb to 80s
		f.crash("web", 1, "Error", clock.Add(-time.Second), *clock)
		*clock = clock.Add(restartBackoffMax)
		if err := e.Converge(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if l := lineageOf(f.byName("web").Annotations); l.crashes != 4 {
		t.Fatalf("crashes = %d, want 4", l.crashes)
	}
	crashed := f.crash("web", 137, "OOMKilled", clock.Add(-restartBackoffReset), *clock)
	*clock = clock.Add(restartBackoffBase)
	if err := e.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	c := f.byName("web")
	if c.Id == crashed.Id {
		t.Fatal("not recreated after the initial delay following a long run")
	}
	if l := lineageOf(c.Annotations); l.crashes != 1 || l.restarts != 5 {
		t.Fatalf("after reset lineage = %+v, want crashes 1, restarts 5", l)
	}
}

// TestSpecChangeSkipsBackoff: a changed spec is applied at once, even during a
// backoff, and starts a new lineage.
func TestSpecChangeSkipsBackoff(t *testing.T) {
	f, e, clock := crashLoopEngine(t)
	ctx := context.Background()
	crashed := f.crash("web", 3, "Error", clock.Add(-time.Second), *clock)
	if err := e.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	if f.byName("web").Id != crashed.Id {
		t.Fatal("recreated within the backoff")
	}
	fixed := nginx()
	fixed.Env = []string{"TZ=UTC", "FIXED=1"}
	if err := e.Apply(ctx, []Spec{fixed}); err != nil {
		t.Fatal(err)
	}
	c := f.byName("web")
	if c.Id == crashed.Id || c.State != criapi.ContainerState_CONTAINER_RUNNING {
		t.Fatalf("spec change waited for the backoff: %+v", c)
	}
	if c.Annotations != nil {
		t.Fatalf("spec change carried the old lineage: %v", c.Annotations)
	}
}

// TestListReportsRestarts: the exit, the count and the backoff end are listed
// while the container waits, and the count and exit after it is recreated.
func TestListReportsRestarts(t *testing.T) {
	f, e, clock := crashLoopEngine(t)
	ctx := context.Background()
	finished := *clock
	f.crash("web", 3, "Error", clock.Add(-time.Second), finished)
	if err := e.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	list, err := e.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	st := list[0]
	wantExit := Exit{Code: 3, Reason: "Error", FinishedAt: time.Unix(0, finished.UnixNano())}
	if st.State != "EXITED" || st.Restarts != 0 || st.LastExit != wantExit || !st.RestartAt.Equal(finished.Add(restartBackoffBase)) {
		t.Fatalf("waiting container listed as %+v", st)
	}

	*clock = clock.Add(restartBackoffBase)
	if err := e.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	list, _ = e.List(ctx)
	st = list[0]
	if st.State != "RUNNING" || st.Restarts != 1 || st.LastExit != wantExit || !st.RestartAt.IsZero() {
		t.Fatalf("restarted container listed as %+v", st)
	}

	// restart=never: its exit is listed, no backoff.
	job := Spec{Name: "job", Image: "nginx:1", Restart: "never"}
	if err := e.Apply(ctx, []Spec{nginx(), job}); err != nil {
		t.Fatal(err)
	}
	f.crash("job", 0, "Completed", clock.Add(-time.Second), *clock)
	list, _ = e.List(ctx)
	if st := list[0]; st.Name != "job" || st.LastExit.Reason != "Completed" || !st.RestartAt.IsZero() {
		t.Fatalf("exited restart=never container listed as %+v", st)
	}
}

// TestRestartWithoutStatusWaits: an exit that cannot be read is not recreated
// blind (a crash loop would run unthrottled).
func TestRestartWithoutStatusWaits(t *testing.T) {
	f, e, clock := crashLoopEngine(t)
	crashed := f.crash("web", 3, "Error", clock.Add(-time.Second), *clock)
	f.statusErr = fmt.Errorf("runtime busy")
	*clock = clock.Add(restartBackoffMax)
	if err := e.Converge(context.Background()); err == nil {
		t.Fatal("status failure not reported")
	}
	if f.byName("web").Id != crashed.Id {
		t.Fatal("recreated without reading the exit")
	}
}

// TestCrashLoopFutureExitTime: an exit time the agent's clock cannot believe —
// containerd marking a task it lost as exited after a reboot, then the clock
// being corrected backwards — does not stretch the wait. The container is
// recreated on the first converge instead of staying stopped for the size of the
// clock step, and the exits recorded after it get the normal ladder.
func TestCrashLoopFutureExitTime(t *testing.T) {
	f, e, clock := crashLoopEngine(t)
	ctx := context.Background()
	skew := 40 * time.Minute
	crashed := f.crash("web", 0, "Unknown", clock.Add(-time.Second), clock.Add(skew))
	if err := e.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	if c := f.byName("web"); c.Id == crashed.Id {
		t.Fatalf("left stopped, waiting %s of clock skew beyond its backoff", skew)
	}
	if l := lineageOf(f.byName("web").Annotations); l.restarts != 1 || l.crashes != 1 || l.last.Reason != "Unknown" {
		t.Fatalf("lineage after the recreate = %+v, want restarts 1, crashes 1", l)
	}
	// Not waiting, and not listed as waiting either: there is no deadline to show.
	list, err := e.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !list[0].RestartAt.IsZero() {
		t.Fatalf("skewed exit listed with restart_at %v, want not waiting", list[0].RestartAt)
	}

	// The clock is believable again: the next exit is a consecutive one, so it
	// waits 10s<<1, capped nothing and extended by nothing.
	backoff := 2 * restartBackoffBase
	crashed = f.crash("web", 137, "OOMKilled", clock.Add(-time.Second), *clock)
	*clock = clock.Add(backoff - time.Millisecond)
	if err := e.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	if c := f.byName("web"); c.Id != crashed.Id {
		t.Fatalf("recreated within the %s backoff its second exit earns", backoff)
	}
	*clock = clock.Add(time.Millisecond)
	if err := e.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	if c := f.byName("web"); c.Id == crashed.Id {
		t.Fatalf("not recreated once its %s backoff ended", backoff)
	}
	if l := lineageOf(f.byName("web").Annotations); l.restarts != 2 || l.crashes != 2 {
		t.Fatalf("lineage after the second exit = %+v, want restarts 2, crashes 2", l)
	}
}

// TestNextRestartTrustsOnlyTheCurrentClock pins which exit timestamps a backoff
// is measured from, including an exit time that is after now.
func TestNextRestartTrustsOnlyTheCurrentClock(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	st := func(started, finished time.Time) *criapi.ContainerStatus {
		c := &criapi.ContainerStatus{Reason: "Error"}
		if !started.IsZero() {
			c.StartedAt = started.UnixNano()
		}
		if !finished.IsZero() {
			c.FinishedAt = finished.UnixNano()
		}
		return c
	}
	past := now.Add(-time.Second)
	for _, c := range []struct {
		name   string
		st     *criapi.ContainerStatus
		wantAt time.Time
	}{
		{"exit in the past", st(past, past), past.Add(restartBackoffBase)},
		{"exit at now", st(past, now), now.Add(restartBackoffBase)},
		{"exit 40m in the future", st(past, now.Add(40*time.Minute)), time.Time{}},
		{"exit 1s in the future", st(past, now.Add(time.Second)), time.Time{}},
		{"no finish time, started in the past", st(past, time.Time{}), past.Add(restartBackoffBase)},
		{"no finish time, started in the future", st(now.Add(time.Second), time.Time{}), time.Time{}},
		{"no times at all", st(time.Time{}, time.Time{}), time.Time{}},
	} {
		_, at := nextRestart(lineage{}, c.st, now)
		if !at.Equal(c.wantAt) {
			t.Errorf("%s: at = %v, want %v", c.name, at, c.wantAt)
		}
	}
}

// TestRestartStatusFailureResumes: while an exit cannot be read the container is
// left stopped — a recreate of it starts by stopping that same container, so it
// recovers nothing a status read could not. Once the read works, the same exit
// is counted: the ladder did not restart from zero because reading failed.
func TestRestartStatusFailureResumes(t *testing.T) {
	f, e, clock := crashLoopEngine(t)
	ctx := context.Background()
	finished := *clock
	crashed := f.crash("web", 3, "Error", clock.Add(-time.Second), finished)
	f.statusErr = fmt.Errorf("runtime busy")
	for range 3 { // the periodic converges while the runtime cannot read it
		if err := e.Converge(ctx); err == nil {
			t.Fatal("status failure not reported")
		}
		if c := f.byName("web"); c.Id != crashed.Id {
			t.Fatalf("converge recreated a container whose exit is unreadable: %+v", c)
		}
		*clock = clock.Add(time.Minute)
	}
	f.statusErr = nil
	if err := e.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	c := f.byName("web")
	if c.Id == crashed.Id {
		t.Fatal("not recreated once the exit could be read")
	}
	if l := lineageOf(c.Annotations); l.restarts != 1 || l.crashes != 1 || l.last.Code != 3 {
		t.Fatalf("lineage after an unreadable exit = %+v, want restarts 1, crashes 1", l)
	}
	// The exit the failed reads hid is still the one the count came from: the
	// next consecutive exit earns the doubled wait, not the initial one.
	*clock = clock.Add(time.Minute)
	crashed = f.crash("web", 3, "Error", clock.Add(-time.Second), *clock)
	*clock = clock.Add(2*restartBackoffBase - time.Millisecond)
	if err := e.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	if c := f.byName("web"); c.Id != crashed.Id {
		t.Fatal("recreated within the 20s backoff the second exit earns")
	}
}

// TestBackoffWakes: the engine wakes its owner when a backoff ends, not only on
// the periodic tick.
func TestBackoffWakes(t *testing.T) {
	f, e, clock := crashLoopEngine(t)
	// Exited long enough ago that 20ms of the 10s backoff remain.
	f.crash("web", 3, "Error", clock.Add(-restartBackoffBase), clock.Add(-restartBackoffBase+20*time.Millisecond))
	select {
	case <-e.Wake(): // drain a kick left by the initial pull
	default:
	}
	if err := e.Converge(context.Background()); err != nil {
		t.Fatal(err)
	}
	select {
	case <-e.Wake():
	case <-time.After(5 * time.Second):
		t.Fatal("Wake did not fire when the backoff ended")
	}
}

// TestFailedRecreateKeepsLineage: a restart whose sandbox cannot be created
// after the exited container was torn down keeps its count on the retry.
func TestFailedRecreateKeepsLineage(t *testing.T) {
	f, e, clock := crashLoopEngine(t)
	ctx := context.Background()
	f.crash("web", 3, "Error", clock.Add(-time.Second), *clock)
	*clock = clock.Add(restartBackoffBase)
	f.runErr = fmt.Errorf("sandbox refused")
	if err := e.Converge(ctx); err == nil {
		t.Fatal("sandbox failure not reported")
	}
	if c := f.byName("web"); c != nil {
		t.Fatalf("exited container not torn down: %+v", c)
	}
	if err := e.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	if l := lineageOf(f.byName("web").Annotations); l.restarts != 1 || l.crashes != 1 || l.last.Code != 3 {
		t.Fatalf("lineage after a failed recreate = %+v", l)
	}
	if len(e.pending) != 0 {
		t.Fatalf("pending lineage left after the recreate: %v", e.pending)
	}
}

func TestLineageRoundTrip(t *testing.T) {
	if l := lineageOf(map[string]string{annoCrashes: "-3", annoRestarts: "-1"}); l != (lineage{}) {
		t.Fatalf("negative annotations read as %+v", l)
	}
	if a := (lineage{}).annotations(); a != nil {
		t.Fatalf("fresh lineage annotated: %v", a)
	}
	l := lineage{restarts: 7, crashes: 2, last: Exit{Code: -1, Reason: "Error", FinishedAt: time.Unix(5, 6)}}
	if got := lineageOf(l.annotations()); got != l {
		t.Fatalf("round trip = %+v, want %+v", got, l)
	}
}
