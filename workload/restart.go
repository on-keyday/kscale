package workload

import (
	"context"
	"fmt"
	"strconv"
	"time"

	criapi "github.com/on-keyday/kscale/protobuf/proto/cri"
)

// Crash-loop backoff for restart=always. A container that keeps exiting is
// recreated after restartBackoffBase, doubling per consecutive exit up to
// restartBackoffMax, counted from when it exited. An exit after at least
// restartBackoffReset of running starts the ladder over. The values are
// Kubernetes' defaults (kubelet: 10s doubling, 300s cap, reset after 10 minutes).
//
// The state lives in the runtime, not the agent: each recreated container
// carries its lineage (how many times this name was recreated, the consecutive
// short-lived exits, the exit it replaces) in CRI annotations, and the timing
// comes from the exited container's CRI status (started_at / finished_at). A
// restarted agent therefore neither forgets a crash loop (no burst of immediate
// recreates after an agent upgrade) nor has state of its own to prune.
//
// A spec change (another spec hash) recreates at once and starts a new lineage:
// the backoff protects the node from the same container failing again, not a
// new declaration from being applied. An exit time the agent's clock cannot
// believe (a finished_at after now, left by a clock step) measures nothing: the
// wait is then measured from the start of the run that ended, and only when the
// runtime reports no believable time at all is that exit recreated without
// waiting (see nextRestart). A finished_at a hair after the reading (the clock
// was set back a little since) still says how long the container ran
// (restartStampSkew).
const (
	restartBackoffBase  = 10 * time.Second
	restartBackoffMax   = 5 * time.Minute
	restartBackoffReset = 10 * time.Minute
	// restartStampSkew is how far after the agent's clock reading a finished_at
	// may be and still say how long the container ran. The agent reads the clock
	// after the runtime answers for the container, so on a steady clock no
	// finished_at is ahead of the reading. One this little ahead comes from a small
	// correction of the clock, which changes a run length by no more than itself.
	restartStampSkew = time.Second
)

// Annotation keys of a container's lineage. Annotations, not labels: they are
// not selectors, and like kubelet's restart count they are free-form values.
const (
	annoRestarts       = "kscale-restarts"
	annoCrashes        = "kscale-crashes"
	annoLastExitCode   = "kscale-last-exit-code"
	annoLastExitReason = "kscale-last-exit-reason"
	annoLastFinishedAt = "kscale-last-finished-at" // unix nanoseconds
)

// Exit is a container's termination as CRI reports it.
type Exit struct {
	Code       int32
	Reason     string    // CRI reason: "Completed", "Error", "OOMKilled", "StartError", ...
	FinishedAt time.Time // zero = no exit known
}

// lineage is what one container inherits from the containers this name ran
// before it under the same spec hash.
type lineage struct {
	restarts int  // times the agent recreated this name after an exit
	crashes  int  // consecutive exits that each ran less than restartBackoffReset
	last     Exit // the exit the container replaced
}

func lineageOf(annotations map[string]string) lineage {
	num := func(k string) int64 {
		n, _ := strconv.ParseInt(annotations[k], 10, 64)
		return n
	}
	// A negative count (not written by us) would make a negative shift.
	l := lineage{restarts: int(max(num(annoRestarts), 0)), crashes: int(max(num(annoCrashes), 0))}
	if ns := num(annoLastFinishedAt); ns > 0 {
		l.last = Exit{Code: int32(num(annoLastExitCode)), Reason: annotations[annoLastExitReason], FinishedAt: time.Unix(0, ns)}
	}
	return l
}

// annotations encodes l; nil for a fresh lineage, so a container that never
// restarted is created exactly as before restarts were counted.
func (l lineage) annotations() map[string]string {
	if l == (lineage{}) {
		return nil
	}
	a := map[string]string{
		annoRestarts: strconv.Itoa(l.restarts),
		annoCrashes:  strconv.Itoa(l.crashes),
	}
	if !l.last.FinishedAt.IsZero() {
		a[annoLastExitCode] = strconv.Itoa(int(l.last.Code))
		a[annoLastExitReason] = l.last.Reason
		a[annoLastFinishedAt] = strconv.FormatInt(l.last.FinishedAt.UnixNano(), 10)
	}
	return a
}

func unixNano(ns int64) time.Time {
	if ns <= 0 {
		return time.Time{}
	}
	return time.Unix(0, ns)
}

func exitOf(st *criapi.ContainerStatus) Exit {
	return Exit{Code: st.ExitCode, Reason: st.Reason, FinishedAt: unixNano(st.FinishedAt)}
}

// nextRestart is the lineage the replacement of an exited container gets and the
// earliest time it may be created. at is zero when no backoff can be measured:
// the runtime reports no time the current clock can believe (see below).
func nextRestart(prev lineage, st *criapi.ContainerStatus, now time.Time) (next lineage, at time.Time) {
	exit := exitOf(st)
	started := unixNano(st.StartedAt)
	// A stamp after now was written by a clock the agent's clock has since moved
	// away from, so it is not a time to count from (see below). What is left is
	// always at or before now — except how long the run lasted, which a stamp up
	// to restartStampSkew after the reading still reports (see below).
	stamp := func(t time.Time, slack time.Duration) time.Time {
		if t.IsZero() || t.After(now.Add(slack)) {
			return time.Time{}
		}
		return t
	}
	finished, began := stamp(exit.FinishedAt, 0), stamp(started, 0)
	crashes := prev.crashes
	// It ran long enough: this exit is not part of a loop. Only a believable
	// finished_at says how long it ran, and the run length an unbelievable one
	// reports is a clock step, not the container's (see below). For this decision
	// alone the stamp is believed within restartStampSkew of the reading: when the
	// clock was set back a little right after the exit, a container that ran for
	// hours would otherwise keep its count. So small a correction hardly changes
	// whether the run reached restartBackoffReset. The wait is not measured from
	// such a stamp (see below).
	ran := stamp(exit.FinishedAt, restartStampSkew)
	if !ran.IsZero() && !began.IsZero() && ran.Sub(began) >= restartBackoffReset {
		crashes = 0
	}
	// The shift is capped so it can't overflow; 10s<<5 already exceeds the max.
	delay := min(restartBackoffBase<<min(crashes, 5), restartBackoffMax)
	// Only a timestamp the current clock can believe is a time to count from. A
	// finished_at after now means the wall clock moved after the runtime wrote
	// it: the usual case is a node reboot where containerd marks the tasks it
	// lost as exited at the too-far-ahead RTC, and NTP pulls the clock back
	// afterwards. Measuring a delay from such a stamp leaves every
	// restart=always container stopped for the size of the step, a wait no
	// backoff cap bounds. Clamping the stamp to now is worse: nextRestart runs
	// again on every converge, so the deadline would slide forward every time
	// and the container would never be recreated. So the unbelievable finished_at
	// is dropped and the wait is measured from started_at instead: it was written
	// when the container started, which for the reboot case is before the step,
	// so the current clock does believe it, and it is the start of the very run
	// this exit ended. started_at + delay is a deadline that does not move
	// between converges and, being at or before now + delay, is one the cap
	// bounds. A started_at after now was written under the same clock as the
	// finished_at just dropped, so it is dropped too: with neither stamp usable
	// there is no time to measure, at is zero, and that exit is recreated as it
	// was before backoffs existed. A container that started far enough back that
	// started_at + delay has already passed is recreated on the spot as well;
	// neither costs the ladder, which lives in the annotations, and the next
	// exit measures its wait from its own finished_at.
	//
	// While the finished_at stays ahead of the clock, started_at + delay is the
	// time it is recreated at. Once the clock catches up with that stamp the stamp
	// is a time to measure from again, so the deadline moves to finished_at +
	// delay: once, by finished_at - started_at, which is less than the delay, and
	// not again, because both are fixed stamps, not times taken from each
	// converge's clock.
	from := finished
	if from.IsZero() {
		from = began
	}
	if !from.IsZero() {
		at = from.Add(delay)
	}
	return lineage{restarts: prev.restarts + 1, crashes: crashes + 1, last: exit}, at
}

// containerStatus reads one container's CRI status.
func (e *Engine) containerStatus(ctx context.Context, id string) (*criapi.ContainerStatus, error) {
	resp, err := e.rt.ContainerStatus(ctx, &criapi.ContainerStatusRequest{ContainerId: id})
	if err != nil {
		return nil, fmt.Errorf("container status: %w", err)
	}
	if resp.Status == nil {
		return &criapi.ContainerStatus{Id: id}, nil
	}
	return resp.Status, nil
}

// restartOf decides the replacement of ctr, an exited restart=always container of
// the current spec: its lineage, and whether it must still wait (until at).
func (e *Engine) restartOf(ctx context.Context, ctr *criapi.Container) (next lineage, at time.Time, wait bool, err error) {
	st, err := e.containerStatus(ctx, ctr.Id)
	if err != nil {
		// Not recreated blind: without the exit time a crash loop would run
		// unthrottled. The container stays stopped and every converge reads
		// again; its count is not lost meanwhile, being in the container's own
		// annotations. If the runtime cannot read this container at all, only
		// removing it recovers — a recreate of it starts by stopping it, which
		// fails for the same reason the status read does.
		return lineage{}, time.Time{}, false, fmt.Errorf("not recreated: its exit cannot be read (%w)", err)
	}
	now := e.now()
	next, at = nextRestart(lineageOf(ctr.Annotations), st, now)
	return next, at, !at.IsZero() && now.Before(at), nil
}

// wakeAt makes Wake fire at t (or earlier, if already armed for an earlier
// time), so a container leaves its backoff on time instead of on the next
// periodic converge. Called with e.mu held.
func (e *Engine) wakeAt(t time.Time) {
	// Stop reports whether the timer was still pending: the timer's own
	// (monotonic) view, not a wall-clock comparison a clock step could fool.
	if e.wakeTimer != nil && e.wakeTimer.Stop() && e.wakeAtT.Before(t) {
		t = e.wakeAtT // keep the earlier pending wake
	}
	e.wakeAtT = t
	e.wakeTimer = time.AfterFunc(max(t.Sub(e.now()), 0), e.kick)
}

// pendingLineage is the lineage of a restart whose replacement has not been
// created yet: the exited container (which carried it) is gone once the
// teardown ran, so a failed RunPodSandbox / CreateContainer would otherwise
// restart the count and the backoff from zero.
type pendingLineage struct {
	hash string
	lin  lineage
}

// kick wakes the owner's converge loop. Non-blocking: one pending kick covers
// any number of reasons.
func (e *Engine) kick() {
	select {
	case e.wake <- struct{}{}:
	default:
	}
}

// Wake signals when the owner should Converge before its next periodic tick: a
// background pull landed, or a crash-loop backoff expired.
func (e *Engine) Wake() <-chan struct{} { return e.wake }
