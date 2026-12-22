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

// TestListTakesTheClockAfterEachStatus: a container that exits while the listing
// is running — after the listing took its clock reading, before the runtime
// answered for that container — is listed with its backoff. One clock reading for
// the whole listing made such an exit a stamp from the future, which measures
// nothing, so the one listing that should have shown the deadline showed none.
func TestListTakesTheClockAfterEachStatus(t *testing.T) {
	f, e, clock := crashLoopEngine(t)
	ctx := context.Background()
	started, finished := clock.Add(-time.Second), clock.Add(2*time.Second)
	f.crash("web", 3, "Error", started, finished)
	f.statusHook = func(string) { *clock = finished } // the status read takes until the exit happens
	list, err := e.List(ctx)
	f.statusHook = nil
	if err != nil {
		t.Fatal(err)
	}
	want := finished.Add(restartBackoffBase)
	if st := list[0]; !st.RestartAt.Equal(want) {
		t.Fatalf("container that exited during the listing listed as %+v, want restart_at %v", st, want)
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
// being corrected backwards — does not stretch the wait. The wait is measured
// from the start of the run that ended, so the container leaves it on the
// ladder's own deadline rather than a size-of-the-step later, and the exits
// recorded after it get the normal ladder.
func TestCrashLoopFutureExitTime(t *testing.T) {
	f, e, clock := crashLoopEngine(t)
	ctx := context.Background()
	skew := 40 * time.Minute
	started := clock.Add(-time.Second)
	crashed := f.crash("web", 0, "Unknown", started, clock.Add(skew))
	if err := e.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	// Counted from the finished_at it would have been a wait of skew + 10s, a
	// wait no cap bounds. Counted from started_at it is the ladder's 10s.
	deadline := started.Add(restartBackoffBase)
	if c := f.byName("web"); c.Id != crashed.Id {
		t.Fatalf("recreated without waiting for the backoff its start gives it: %+v", c)
	}
	list, err := e.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !list[0].RestartAt.Equal(deadline) {
		t.Fatalf("skewed exit listed with restart_at %v, want %v: the ladder's deadline, not the step's", list[0].RestartAt, deadline)
	}

	*clock = deadline.Add(-time.Millisecond)
	if err := e.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	if c := f.byName("web"); c.Id != crashed.Id {
		t.Fatalf("recreated before its %s backoff ended", restartBackoffBase)
	}
	*clock = deadline
	if err := e.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	if c := f.byName("web"); c.Id == crashed.Id {
		t.Fatal("not recreated once its backoff ended")
	}
	if l := lineageOf(f.byName("web").Annotations); l.restarts != 1 || l.crashes != 1 || l.last.Reason != "Unknown" {
		t.Fatalf("lineage after the recreate = %+v, want restarts 1, crashes 1", l)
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

// TestClockStepsBackWhileWaiting: the clock is corrected backwards while a
// container is already in a crash-loop backoff. The wait is measured from the
// start of the run that ended, a stamp this clock does believe, so the step
// cancels nothing and slides nothing, and the wake stays armed for the same
// deadline.
func TestClockStepsBackWhileWaiting(t *testing.T) {
	f, e, clock := crashLoopEngine(t)
	ctx := context.Background()
	started := clock.Add(-5 * time.Second)
	crashed := f.crash("web", 3, "Error", started, clock.Add(20*time.Minute)) // stamped on a clock 20m ahead
	if err := e.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	deadline := started.Add(restartBackoffBase) // 5s from now, not 20m+10s from it
	if c := f.byName("web"); c.Id != crashed.Id {
		t.Fatal("recreated before its backoff ended")
	}
	if !e.wakeAtT.Equal(deadline) {
		t.Fatalf("wake armed for %v, want the backoff deadline %v", e.wakeAtT, deadline)
	}

	*clock = clock.Add(-2 * time.Second) // NTP pulls it back; the exit is now even further ahead
	if err := e.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	if c := f.byName("web"); c.Id != crashed.Id {
		t.Fatal("recreated at once because its finished_at moved into the future")
	}
	if !e.wakeAtT.Equal(deadline) {
		t.Fatalf("wake moved to %v, want %v: measured from started_at, the deadline does not slide", e.wakeAtT, deadline)
	}
	list, err := e.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !list[0].RestartAt.Equal(deadline) {
		t.Fatalf("waiting container listed with restart_at %v, want %v", list[0].RestartAt, deadline)
	}

	*clock = deadline.Add(-time.Millisecond)
	if err := e.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	if c := f.byName("web"); c.Id != crashed.Id {
		t.Fatal("recreated before its backoff ended")
	}
	*clock = deadline
	if err := e.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	if c := f.byName("web"); c.Id == crashed.Id {
		t.Fatal("not recreated once its backoff ended")
	}
	if l := lineageOf(f.byName("web").Annotations); l.restarts != 1 || l.crashes != 1 {
		t.Fatalf("lineage after the recreate = %+v, want restarts 1, crashes 1", l)
	}
}

// TestCrashLoopRebootExitKeepsTheLadder: a reboot-shaped exit — a started_at from
// before the reboot and a finished_at stamped on the too-far-ahead clock
// afterwards — does not start the ladder over. Those two stamps say the container
// ran for the size of the clock step, which is not how long it ran: it may have
// been looping when the node went down.
func TestCrashLoopRebootExitKeepsTheLadder(t *testing.T) {
	f, e, clock := crashLoopEngine(t)
	ctx := context.Background()
	for range 3 { // climb to 10s<<3
		f.crash("web", 1, "Error", clock.Add(-time.Second), *clock)
		*clock = clock.Add(restartBackoffMax)
		if err := e.Converge(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if l := lineageOf(f.byName("web").Annotations); l.crashes != 3 || l.restarts != 3 {
		t.Fatalf("lineage before the reboot = %+v, want crashes 3, restarts 3", l)
	}

	started := clock.Add(-30 * time.Minute) // as containerd recorded it, before the reboot
	crashed := f.crash("web", 0, "Unknown", started, clock.Add(time.Minute))
	if err := e.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	// The deadline is started_at + 80s, which has long since passed: the wait is
	// bounded by the ladder, and this container started before that much of it,
	// so the exit is recreated on the spot.
	if c := f.byName("web"); c.Id == crashed.Id {
		t.Fatal("left stopped by a deadline made of clock skew")
	}
	if l := lineageOf(f.byName("web").Annotations); l.crashes != 4 || l.restarts != 4 {
		t.Fatalf("the reboot-shaped exit left the ladder at %+v, want crashes 4, restarts 4", l)
	}

	// The next exit, recorded under the corrected clock, is consecutive: 10s<<4.
	*clock = clock.Add(time.Minute)
	crashed = f.crash("web", 137, "OOMKilled", clock.Add(-time.Second), *clock)
	*clock = clock.Add(160*time.Second - time.Millisecond)
	if err := e.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	if c := f.byName("web"); c.Id != crashed.Id {
		t.Fatal("recreated within the 160s backoff the ladder reached")
	}
	*clock = clock.Add(time.Millisecond)
	if err := e.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	if c := f.byName("web"); c.Id == crashed.Id {
		t.Fatal("not recreated once its 160s backoff ended")
	}
	if l := lineageOf(f.byName("web").Annotations); l.crashes != 5 || l.restarts != 5 {
		t.Fatalf("lineage after it = %+v, want crashes 5, restarts 5", l)
	}
}

// crashLoopTo exits "web" n times on a clock the agent believes, each wait run
// out to its end, so the container stands at crashes n. That is 10s<<n of
// backoff the tests below restart from.
func crashLoopTo(t *testing.T, f *fakeRuntime, e *Engine, clock *time.Time, n int) {
	t.Helper()
	ctx := context.Background()
	for range n {
		f.crash("web", 1, "Error", clock.Add(-time.Second), *clock)
		*clock = clock.Add(restartBackoffMax)
		if err := e.Converge(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if l := lineageOf(f.byName("web").Annotations); l.crashes != n || l.restarts != n {
		t.Fatalf("lineage before the exit = %+v, want crashes and restarts %d", l, n)
	}
}

// listedRestartAt is the deadline a waiting container is listed with.
func listedRestartAt(t *testing.T, e *Engine) time.Time {
	t.Helper()
	list, err := e.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return list[0].RestartAt
}

// TestBackoffHeldUntilTheStartedAtDeadline: while finished_at is ahead of the
// clock the wait is measured from started_at, and that deadline is held to the
// second: the container is still stopped just before it and recreated exactly at
// it. Its run began only 30s ago, and its finished_at is a minute from now, so
// this is the case TestCrashLoopRebootExitKeepsTheLadder cannot tell the designs
// apart in: there the exit started 30 minutes back, so its started_at + delay
// deadline had long since passed and a rule that recreated such an exit at once
// would pass too. Here the deadline is 50s ahead, and only a wait measured from
// started_at reaches it.
func TestBackoffHeldUntilTheStartedAtDeadline(t *testing.T) {
	f, e, clock := crashLoopEngine(t)
	ctx := context.Background()
	crashLoopTo(t, f, e, clock, 3) // 10s<<3
	now := *clock
	started, finished := now.Add(-30*time.Second), now.Add(time.Minute)
	crashed := f.crash("web", 0, "Unknown", started, finished)
	if err := e.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	deadline := started.Add(80 * time.Second)
	if c := f.byName("web"); c.Id != crashed.Id {
		t.Fatalf("recreated at once because its finished_at could not be believed: %+v", c)
	}
	if at := listedRestartAt(t, e); !at.Equal(deadline) {
		t.Fatalf("listed restart_at = %v, want %v: started_at + 80s", at, deadline)
	}

	*clock = deadline.Add(-time.Millisecond)
	if err := e.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	if c := f.byName("web"); c.Id != crashed.Id {
		t.Fatalf("recreated before its %v backoff deadline: %+v", deadline, c)
	}
	*clock = deadline // finished_at is still ahead of the clock here
	if err := e.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	c := f.byName("web")
	if c.Id == crashed.Id {
		t.Fatalf("not recreated at its backoff deadline: %+v", c)
	}
	if c.State != criapi.ContainerState_CONTAINER_RUNNING {
		t.Fatalf("recreated as %+v", c)
	}
	if l := lineageOf(c.Annotations); l.crashes != 4 || l.restarts != 4 {
		t.Fatalf("lineage after the recreate = %+v, want crashes 4, restarts 4", l)
	}
}

// TestBackoffDeadlineMovesOnceWhenTheStampBecomesBelievable: a finished_at that
// starts the wait ahead of the clock leaves it measured from started_at; when
// the clock catches up with that stamp the deadline moves later, once, by
// finished_at - started_at — less than the delay — and then stands, because it
// is a fixed stamp and not a time taken from each converge's clock.
func TestBackoffDeadlineMovesOnceWhenTheStampBecomesBelievable(t *testing.T) {
	f, e, clock := crashLoopEngine(t)
	ctx := context.Background()
	crashLoopTo(t, f, e, clock, 3) // 10s<<3
	now := *clock
	started, finished := now.Add(-10*time.Second), now.Add(5*time.Second)
	crashed := f.crash("web", 0, "Unknown", started, finished)
	if err := e.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	fromStart := started.Add(80 * time.Second)
	if c := f.byName("web"); c.Id != crashed.Id {
		t.Fatalf("recreated within its backoff: %+v", c)
	}
	if at := listedRestartAt(t, e); !at.Equal(fromStart) {
		t.Fatalf("listed restart_at = %v, want %v: the stamp is ahead of the clock, so started_at measures it", at, fromStart)
	}

	*clock = finished.Add(time.Millisecond) // the clock passes the stamp: it is a time to count from now on
	if err := e.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	fromFinished := finished.Add(80 * time.Second)
	if c := f.byName("web"); c.Id != crashed.Id {
		t.Fatal("recreated when its finished_at became believable")
	}
	if at := listedRestartAt(t, e); !at.Equal(fromFinished) {
		t.Fatalf("listed restart_at = %v, want %v: the deadline moved to the stamp it now measures from", at, fromFinished)
	}

	// It moves no further: every converge measures from the same finished_at.
	for _, later := range []time.Duration{20 * time.Second, 40 * time.Second} {
		*clock = finished.Add(later)
		if err := e.Converge(ctx); err != nil {
			t.Fatal(err)
		}
		if c := f.byName("web"); c.Id != crashed.Id {
			t.Fatalf("recreated %v after its stamp, before %v: %+v", later, fromFinished, c)
		}
		if at := listedRestartAt(t, e); !at.Equal(fromFinished) {
			t.Fatalf("listed restart_at = %v, want the unchanged deadline %v", at, fromFinished)
		}
	}

	*clock = fromFinished.Add(-time.Millisecond)
	if err := e.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	if c := f.byName("web"); c.Id != crashed.Id {
		t.Fatalf("recreated before its %v backoff deadline: %+v", fromFinished, c)
	}
	*clock = fromFinished
	if err := e.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	c := f.byName("web")
	if c.Id == crashed.Id {
		t.Fatalf("not recreated at its backoff deadline: %+v", c)
	}
	if l := lineageOf(c.Annotations); l.crashes != 4 || l.restarts != 4 {
		t.Fatalf("lineage after the recreate = %+v, want crashes 4, restarts 4", l)
	}
}

// TestClockStaysSkewed: a runtime whose clock stays ahead of the agent's stamps
// both halves of every exit after now, so neither is a time to count from. Each
// such exit is recreated on the next converge: there is no wait there for
// restartBackoffMax to bound, and bounding that is finding 1 of the issue, left
// alone here. What survives is the ladder, so the exits a believed clock does
// record resume at its rung.
func TestClockStaysSkewed(t *testing.T) {
	f, e, clock := crashLoopEngine(t)
	ctx := context.Background()
	for i := range 4 {
		skew := time.Duration(i+1) * time.Hour
		crashed := f.crash("web", 3, "Error", clock.Add(skew-time.Second), clock.Add(skew))
		if err := e.Converge(ctx); err != nil {
			t.Fatal(err)
		}
		c := f.byName("web")
		if c.Id == crashed.Id {
			t.Fatalf("skewed exit %d left stopped: no stamp was believable, so nothing was waiting", i+1)
		}
		if l := lineageOf(c.Annotations); l.restarts != i+1 || l.crashes != i+1 {
			t.Fatalf("skewed exit %d: lineage = %+v, want restarts and crashes %d", i+1, l, i+1)
		}
		list, err := e.List(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if !list[0].RestartAt.IsZero() {
			t.Fatalf("skewed exit %d listed as waiting until %v", i+1, list[0].RestartAt)
		}
	}
	// The clock is believed again, and the ladder is where the skewed exits left
	// it: this exit waits 10s<<4.
	*clock = clock.Add(time.Second)
	crashed := f.crash("web", 137, "OOMKilled", clock.Add(-time.Second), *clock)
	*clock = clock.Add(160*time.Second - time.Millisecond)
	if err := e.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	if c := f.byName("web"); c.Id != crashed.Id {
		t.Fatal("recreated within the 160s backoff the ladder reached")
	}
	*clock = clock.Add(time.Millisecond)
	if err := e.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	if c := f.byName("web"); c.Id == crashed.Id {
		t.Fatal("not recreated once its 160s backoff ended")
	}
}

// TestNextRestartTrustsOnlyTheCurrentClock pins which exit timestamps a backoff
// is measured from, which of them may start the ladder over, and which leave
// nothing to measure at all.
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
	longAgo := now.Add(-30 * time.Minute)
	looping := lineage{restarts: 3, crashes: 3}
	for _, c := range []struct {
		name        string
		prev        lineage
		st          *criapi.ContainerStatus
		wantAt      time.Time
		wantCrashes int
	}{
		{"exit in the past", lineage{}, st(past, past), past.Add(restartBackoffBase), 1},
		{"exit at now", lineage{}, st(past, now), now.Add(restartBackoffBase), 1},
		{"exit 40m in the future", lineage{}, st(past, now.Add(40*time.Minute)), past.Add(restartBackoffBase), 1},
		{"exit 1s in the future", lineage{}, st(past, now.Add(time.Second)), past.Add(restartBackoffBase), 1},
		{"future exit, started far enough back that its wait has passed", lineage{}, st(longAgo, now.Add(40*time.Minute)), longAgo.Add(restartBackoffBase), 1},
		{"no finish time, started in the past", lineage{}, st(past, time.Time{}), past.Add(restartBackoffBase), 1},
		{"no finish time, started in the future", lineage{}, st(now.Add(time.Second), time.Time{}), time.Time{}, 1},
		{"no times at all", lineage{}, st(time.Time{}, time.Time{}), time.Time{}, 1},
		{"a believable long run starts the ladder over", looping, st(longAgo, past), past.Add(restartBackoffBase), 1},
		{"a future finished_at does not", looping, st(longAgo, now.Add(40*time.Minute)), longAgo.Add(80 * time.Second), 4},
	} {
		next, at := nextRestart(c.prev, c.st, now)
		if !at.Equal(c.wantAt) {
			t.Errorf("%s: at = %v, want %v", c.name, at, c.wantAt)
		}
		if next.crashes != c.wantCrashes {
			t.Errorf("%s: crashes = %d, want %d", c.name, next.crashes, c.wantCrashes)
		}
	}
}

// TestNextRestartBelievesASlightSkewForTheReset: now is read after the runtime
// answers for a container, so an exit that has just happened is reported a little
// after the reading. That is not a clock step, and whether the run that ended
// reached restartBackoffReset is the one thing a hair of skew cannot distort: a
// container that ran for hours gets its count started over even when its
// finished_at is 0.5s — or exactly restartStampSkew — ahead of now. A stamp
// further ahead than the tolerance was left by a step and measures nothing, and
// either way the wait is still measured from started_at, not from the stamp.
func TestNextRestartBelievesASlightSkewForTheReset(t *testing.T) {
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
	longAgo := now.Add(-40 * time.Minute)
	looping := lineage{restarts: 3, crashes: 3}
	for _, c := range []struct {
		name        string
		prev        lineage
		st          *criapi.ContainerStatus
		wantAt      time.Time
		wantCrashes int
	}{
		{"a 40m run, finished 0.5s after the reading", looping, st(longAgo, now.Add(500*time.Millisecond)), longAgo.Add(restartBackoffBase), 1},
		{"a 40m run, finished restartStampSkew after the reading", looping, st(longAgo, now.Add(restartStampSkew)), longAgo.Add(restartBackoffBase), 1},
		{"a 40m run, finished 2s after the reading", looping, st(longAgo, now.Add(2*time.Second)), longAgo.Add(80 * time.Second), 4},
		{"the tolerance does not invent a long run", looping, st(now.Add(-9*time.Minute), now.Add(500*time.Millisecond)), now.Add(-9*time.Minute + 80*time.Second), 4},
		{"started_at too far ahead to measure from", looping, st(now.Add(200*time.Millisecond), now.Add(500*time.Millisecond)), time.Time{}, 4},
	} {
		next, at := nextRestart(c.prev, c.st, now)
		if !at.Equal(c.wantAt) {
			t.Errorf("%s: at = %v, want %v", c.name, at, c.wantAt)
		}
		if next.crashes != c.wantCrashes {
			t.Errorf("%s: crashes = %d, want %d", c.name, next.crashes, c.wantCrashes)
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
