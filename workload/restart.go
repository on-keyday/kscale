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
// new declaration from being applied.
const (
	restartBackoffBase  = 10 * time.Second
	restartBackoffMax   = 5 * time.Minute
	restartBackoffReset = 10 * time.Minute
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
// earliest time it may be created. at is zero when the runtime reports no time
// to count from (no backoff can be measured, so none is applied).
func nextRestart(prev lineage, st *criapi.ContainerStatus) (next lineage, at time.Time) {
	exit := exitOf(st)
	started := unixNano(st.StartedAt)
	crashes := prev.crashes
	if !started.IsZero() && !exit.FinishedAt.IsZero() && exit.FinishedAt.Sub(started) >= restartBackoffReset {
		crashes = 0 // it ran long enough: this exit is not part of a loop
	}
	// The shift is capped so it can't overflow; 10s<<5 already exceeds the max.
	delay := min(restartBackoffBase<<min(crashes, 5), restartBackoffMax)
	from := exit.FinishedAt
	if from.IsZero() {
		from = started // a runtime that records no finish time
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
		// unthrottled. The next converge reads again.
		return lineage{}, time.Time{}, false, err
	}
	next, at = nextRestart(lineageOf(ctr.Annotations), st)
	return next, at, !at.IsZero() && e.now().Before(at), nil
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
