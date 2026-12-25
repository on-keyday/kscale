package dataplane

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/on-keyday/kscale/access/audit"
	pb "github.com/on-keyday/kscale/protobuf/proto"
)

// fakeTimers stands in for time.AfterFunc: a test fires the armed timers by hand.
type fakeTimers struct {
	armed []*fakeTimer
}

type fakeTimer struct {
	d       time.Duration
	f       func()
	stopped bool
}

func (ft *fakeTimers) afterFunc(d time.Duration, f func()) func() bool {
	t := &fakeTimer{d: d, f: f}
	ft.armed = append(ft.armed, t)
	return func() bool {
		was := !t.stopped
		t.stopped = true
		return was
	}
}

// fire runs every timer armed and not stopped so far, as if its time had passed.
func (ft *fakeTimers) fire() {
	due := ft.armed
	ft.armed = nil
	for _, t := range due {
		if !t.stopped {
			t.stopped = true
			t.f()
		}
	}
}

// fireAll runs every timer armed so far, stopped ones too: a stop that lost the
// race against the timer firing.
func (ft *fakeTimers) fireAll() {
	due := ft.armed
	ft.armed = nil
	for _, t := range due {
		t.stopped = true
		t.f()
	}
}

// live returns the durations of the timers still armed.
func (ft *fakeTimers) live() []time.Duration {
	var ds []time.Duration
	for _, t := range ft.armed {
		if !t.stopped {
			ds = append(ds, t.d)
		}
	}
	return ds
}

// unloadFailSlot is a fakeSlot whose Unload can fail.
type unloadFailSlot struct {
	fakeSlot
	unloadErr error
}

func (s *unloadFailSlot) Unload() error {
	if s.unloadErr != nil {
		return s.unloadErr
	}
	return s.fakeSlot.Unload()
}

func newTrialManager(t *testing.T, slots map[string]ObjectSlot) (*ObjectManager, string, *fakeTimers) {
	t.Helper()
	m, dir := newTestManager(t, slots)
	ft := &fakeTimers{}
	m.afterFunc = ft.afterFunc
	return m, dir, ft
}

func trial(slot, id string) map[string]ObjectTrial {
	return map[string]ObjectTrial{slot: {ID: id, Within: time.Minute}}
}

func lastLoad(t *testing.T, s *fakeSlot) string {
	t.Helper()
	if len(s.loads) == 0 {
		t.Fatal("no load")
	}
	return s.loads[len(s.loads)-1]["main"]
}

func TestObjectTrialUnconfirmedRevertsToPreviousSet(t *testing.T) {
	lb := &fakeSlot{}
	m, dir, ft := newTrialManager(t, map[string]ObjectSlot{"balancer": lb})
	if err := m.Sync([]*pb.DesiredObject{obj("balancer", "main", "lb.o", "LB1")}); err != nil {
		t.Fatal(err)
	}
	if err := m.SyncTrials([]*pb.DesiredObject{obj("balancer", "main", "lb.o", "LB2")}, trial("balancer", "r2")); err != nil {
		t.Fatal(err)
	}
	if got := lastLoad(t, lb); got != "LB2" {
		t.Fatalf("last load = %q, want the trial set LB2", got)
	}
	if files := dirFiles(t, dir); len(files) != 2 {
		t.Fatalf("object dir = %v, want the trial set and the set to revert to", files)
	}
	if ds := ft.live(); len(ds) != 1 || ds[0] != time.Minute {
		t.Fatalf("armed timers = %v, want one for the trial's deadline", ds)
	}

	var changes bytes.Buffer
	m.changes = audit.NewLoggerAudit(&changes)
	ft.fire()
	if want := "resource=dp_object action=revert key=balancer/r2 outcome=allowed"; !strings.Contains(changes.String(), want) {
		t.Errorf("the revert is not recorded (%s): %s", want, changes.String())
	}

	// The slot is loaded again from the previous set's files (fakeSlot reads them).
	if len(lb.loads) != 3 || lastLoad(t, lb) != "LB1" {
		t.Fatalf("loads = %v, want LB1, LB2, then LB1 again", lb.loads)
	}
	if items := m.LoadedItems(); len(items) != 1 || items[0] != itemFor("balancer", "main", "lb.o", "LB1") {
		t.Fatalf("LoadedItems = %v, want LB1 back", items)
	}
	if tr := m.Trials(); len(tr) != 1 || tr[0].State != "reverted" || tr[0].ID != "r2" {
		t.Fatalf("Trials = %+v, want r2 reverted", tr)
	}
	if files := dirFiles(t, dir); len(files) != 1 {
		t.Fatalf("object dir = %v, want only the reverted-to set", files)
	}
	if err := m.Confirm("balancer", "r2"); err == nil {
		t.Fatal("Confirm after the revert succeeded, want an error")
	}

	// The control plane pushes the same attempt again (e.g. on reconnect): it is
	// not loaded again. The push is no failure; Trials goes on to report the revert.
	if err := m.SyncTrials([]*pb.DesiredObject{obj("balancer", "main", "lb.o", "LB2")}, trial("balancer", "r2")); err != nil {
		t.Fatalf("re-push of the reverted attempt: %v", err)
	}
	if len(lb.loads) != 3 {
		t.Fatalf("loads = %d, want no load for the reverted attempt", len(lb.loads))
	}
	if tr := m.Trials(); len(tr) != 1 || tr[0].State != "reverted" {
		t.Fatalf("Trials = %+v after the re-push, want r2 reverted", tr)
	}
	// A new attempt loads it again.
	if err := m.SyncTrials([]*pb.DesiredObject{obj("balancer", "main", "lb.o", "LB2")}, trial("balancer", "r3")); err != nil {
		t.Fatal(err)
	}
	if len(lb.loads) != 4 || lastLoad(t, lb) != "LB2" {
		t.Fatalf("loads = %v, want LB2 loaded for the new attempt", lb.loads)
	}
}

func TestObjectTrialConfirmedKeepsNewSetThenCollectsPrevious(t *testing.T) {
	lb := &fakeSlot{}
	m, dir, ft := newTrialManager(t, map[string]ObjectSlot{"balancer": lb})
	if err := m.Sync([]*pb.DesiredObject{obj("balancer", "main", "lb.o", "LB1")}); err != nil {
		t.Fatal(err)
	}
	set := []*pb.DesiredObject{obj("balancer", "main", "lb.o", "LB2")}
	if err := m.SyncTrials(set, trial("balancer", "r2")); err != nil {
		t.Fatal(err)
	}
	// Until the confirm, the previous set's file stays, across further pushes too,
	// and a re-push of the attempt does not restart its deadline.
	if err := m.SyncTrials(set, trial("balancer", "r2")); err != nil {
		t.Fatal(err)
	}
	if len(ft.armed) != 1 || ft.armed[0].stopped {
		t.Fatalf("timers = %+v, want the first deadline still armed and no new one", ft.armed)
	}
	if files := dirFiles(t, dir); len(files) != 2 {
		t.Fatalf("object dir = %v before the confirm, want both sets", files)
	}
	if err := m.Confirm("balancer", "r1"); err == nil {
		t.Fatal("Confirm of another trial ID succeeded, want an error")
	}
	if err := m.Confirm("balancer", "r2"); err != nil {
		t.Fatal(err)
	}
	files := dirFiles(t, dir)
	if len(files) != 1 {
		t.Fatalf("object dir = %v after the confirm, want only the confirmed set", files)
	}
	if want := itemFor("balancer", "main", "lb.o", "LB2"); !strings.HasPrefix(files[0], strings.TrimPrefix(want, "balancer/main=lb.o@sha256:")) {
		t.Fatalf("kept file %q, want the LB2 file", files[0])
	}

	ft.fire() // the deadline passing after the confirm changes nothing
	if len(lb.loads) != 2 || lastLoad(t, lb) != "LB2" {
		t.Fatalf("loads = %v, want only LB1 and LB2", lb.loads)
	}
	if tr := m.Trials(); len(tr) != 0 {
		t.Fatalf("Trials = %+v, want none after the confirm", tr)
	}
	if err := m.Confirm("balancer", "r2"); err != nil {
		t.Fatalf("repeated Confirm: %v, want nil", err)
	}
	// Also after a push of the same set without the trial.
	if err := m.Sync(set); err != nil {
		t.Fatal(err)
	}
	if err := m.Confirm("balancer", "r2"); err != nil {
		t.Fatalf("Confirm after a plain push of the running set: %v, want nil", err)
	}
	// The same attempt pushed again neither reloads nor starts a new trial.
	if err := m.SyncTrials(set, trial("balancer", "r2")); err != nil {
		t.Fatal(err)
	}
	if len(lb.loads) != 2 || len(ft.live()) != 0 || len(m.Trials()) != 0 {
		t.Fatalf("loads = %d, timers = %v, trials = %+v after a re-push, want nothing new", len(lb.loads), ft.live(), m.Trials())
	}
}

func TestObjectTrialRevertFailureIsReported(t *testing.T) {
	lb := &fakeSlot{}
	m, dir, ft := newTrialManager(t, map[string]ObjectSlot{"balancer": lb})
	if err := m.Sync([]*pb.DesiredObject{obj("balancer", "main", "lb.o", "LB1")}); err != nil {
		t.Fatal(err)
	}
	set := []*pb.DesiredObject{obj("balancer", "main", "lb.o", "LB2")}
	if err := m.SyncTrials(set, trial("balancer", "r2")); err != nil {
		t.Fatal(err)
	}
	lb.loadErr = errors.New("verifier rejected")
	var changes bytes.Buffer
	m.changes = audit.NewLoggerAudit(&changes)
	ft.fire()

	tr := m.Trials()
	if len(tr) != 1 || tr[0].State != "revert_failed" || tr[0].Err == nil || !strings.Contains(tr[0].Err.Error(), "verifier rejected") {
		t.Fatalf("Trials = %+v, want r2 revert_failed with the load error", tr)
	}
	if ds := ft.live(); len(ds) != 1 || ds[0] != m.revertRetry {
		t.Fatalf("armed timers = %v, want a retry after %v", ds, m.revertRetry)
	}
	// The next push of the attempt retries the revert and reports the failure.
	err := m.SyncTrials(set, trial("balancer", "r2"))
	if err == nil || !strings.Contains(err.Error(), "revert") || !strings.Contains(err.Error(), "verifier rejected") {
		t.Fatalf("push during a failed revert: err = %v, want the revert error", err)
	}
	if files := dirFiles(t, dir); len(files) != 2 {
		t.Fatalf("object dir = %v, want the set to revert to kept for the retry", files)
	}

	if n := strings.Count(changes.String(), "action=revert key=balancer/r2 outcome=failed"); n != 1 {
		t.Errorf("the failed revert is recorded %d times, want once:\n%s", n, changes.String())
	}
	lb.loadErr = nil
	ft.fire() // the retry timer
	if lastLoad(t, lb) != "LB1" {
		t.Fatalf("last load = %q, want LB1 after the retry", lastLoad(t, lb))
	}
	if tr := m.Trials(); len(tr) != 1 || tr[0].State != "reverted" || tr[0].Err != nil {
		t.Fatalf("Trials = %+v, want r2 reverted", tr)
	}
}

func TestObjectTrialOnAnEmptySlotRevertsByUnloading(t *testing.T) {
	lb := &unloadFailSlot{}
	m, dir, ft := newTrialManager(t, map[string]ObjectSlot{"balancer": lb})
	if err := m.SyncTrials([]*pb.DesiredObject{obj("balancer", "main", "lb.o", "LB1")}, trial("balancer", "r1")); err != nil {
		t.Fatal(err)
	}
	lb.unloadErr = errors.New("busy")
	ft.fire()
	if tr := m.Trials(); len(tr) != 1 || tr[0].State != "revert_failed" {
		t.Fatalf("Trials = %+v, want revert_failed while Unload fails", tr)
	}
	lb.unloadErr = nil
	ft.fire()
	if lb.unloads != 1 || len(m.LoadedItems()) != 0 {
		t.Fatalf("unloads = %d, loaded = %v, want the slot unloaded", lb.unloads, m.LoadedItems())
	}
	if files := dirFiles(t, dir); len(files) != 0 {
		t.Fatalf("object dir = %v, want empty", files)
	}
	// Dropping the declaration forgets the reverted trial.
	if err := m.Sync(nil); err != nil {
		t.Fatal(err)
	}
	if tr := m.Trials(); len(tr) != 0 {
		t.Fatalf("Trials = %+v, want none once the slot is not declared", tr)
	}
}

func TestObjectTrialSupersededRevertsToLastConfirmedSet(t *testing.T) {
	lb := &fakeSlot{}
	m, dir, ft := newTrialManager(t, map[string]ObjectSlot{"balancer": lb})
	if err := m.Sync([]*pb.DesiredObject{obj("balancer", "main", "lb.o", "LB1")}); err != nil {
		t.Fatal(err)
	}
	if err := m.SyncTrials([]*pb.DesiredObject{obj("balancer", "main", "lb.o", "LB2")}, trial("balancer", "r2")); err != nil {
		t.Fatal(err)
	}
	if err := m.SyncTrials([]*pb.DesiredObject{obj("balancer", "main", "lb.o", "LB3")}, trial("balancer", "r3")); err != nil {
		t.Fatal(err)
	}
	if files := dirFiles(t, dir); len(files) != 2 {
		t.Fatalf("object dir = %v, want LB3 and LB1 (LB2 is neither run nor reverted to)", files)
	}
	if err := m.Confirm("balancer", "r2"); err == nil {
		t.Fatal("Confirm of the superseded trial succeeded, want an error")
	}
	ft.fire()
	if lastLoad(t, lb) != "LB1" {
		t.Fatalf("last load = %q, want LB1, the last set nobody left unconfirmed", lastLoad(t, lb))
	}
}

// A push of the trial's set without a trial puts it in force, whatever became of the trial.
func TestObjectTrialPlainPushOfTheSetPutsItInForce(t *testing.T) {
	lb1, lb2 := []*pb.DesiredObject{obj("balancer", "main", "lb.o", "LB1")}, []*pb.DesiredObject{obj("balancer", "main", "lb.o", "LB2")}
	for _, c := range []struct {
		state string
		loads int // tried in all
	}{{"pending", 2}, {"revert_failed", 3}, {"reverted", 4}} {
		t.Run(c.state, func(t *testing.T) {
			lb := &fakeSlot{}
			m, _, ft := newTrialManager(t, map[string]ObjectSlot{"balancer": lb})
			if err := m.Sync(lb1); err != nil {
				t.Fatal(err)
			}
			if err := m.SyncTrials(lb2, trial("balancer", "r2")); err != nil {
				t.Fatal(err)
			}
			if c.state == "revert_failed" {
				lb.loadErr = errors.New("busy")
			}
			if c.state != "pending" {
				ft.fire()
			}
			lb.loadErr = nil
			if tr := m.Trials(); len(tr) != 1 || tr[0].State != c.state {
				t.Fatalf("Trials = %+v, want %s", tr, c.state)
			}
			if c.state == "reverted" {
				// The set's file is gone; the control plane is asked for it.
				left := obj("balancer", "main", "lb.o", "LB2")
				left.Files[0].Digest, left.Files[0].Content = "sha256:"+m.trials["balancer"].set["main"].sum, nil
				missing, err := m.SyncHeld([]*pb.DesiredObject{left}, nil)
				if err != nil || len(missing) != 1 {
					t.Fatalf("missing = %v, %v, want the set's content asked for", missing, err)
				}
			}
			if err := m.Sync(lb2); err != nil {
				t.Fatal(err)
			}
			ft.fireAll()
			if len(m.Trials()) != 0 || len(lb.loads) != c.loads || m.LoadedItems()[0] != itemFor("balancer", "main", "lb.o", "LB2") {
				t.Fatalf("loads = %v, runs %v, trials = %+v, want LB2 in force", lb.loads, m.LoadedItems(), m.Trials())
			}
			if r := m.Recorded(); len(r) != 1 || r[0].Files[0].SHA256 != m.loaded["balancer"]["main"].sum {
				t.Fatalf("Recorded = %+v, want LB2", r)
			}
		})
	}
}

// A slot whose trial was reverted does not fail the push of the others.
func TestObjectTrialRevertedDoesNotFailOtherSlots(t *testing.T) {
	lb, c := &fakeSlot{}, &fakeSlot{}
	m, _, ft := newTrialManager(t, map[string]ObjectSlot{"balancer": lb, "capture": c})
	onTrial := obj("balancer", "main", "lb.o", "LB1")
	if err := m.SyncTrials([]*pb.DesiredObject{onTrial}, trial("balancer", "r1")); err != nil {
		t.Fatal(err)
	}
	ft.fire()
	if err := m.SyncTrials([]*pb.DesiredObject{onTrial, obj("capture", "main", "c.o", "C1")}, trial("balancer", "r1")); err != nil {
		t.Fatal(err)
	}
	if len(lb.loads) != 1 || lastLoad(t, c) != "C1" {
		t.Fatalf("loads = %v and %v, want only capture loaded", lb.loads, c.loads)
	}
}

func TestObjectTrialPlainPushOfAnotherSetEndsTheTrial(t *testing.T) {
	lb := &fakeSlot{}
	m, dir, ft := newTrialManager(t, map[string]ObjectSlot{"balancer": lb})
	if err := m.Sync([]*pb.DesiredObject{obj("balancer", "main", "lb.o", "LB1")}); err != nil {
		t.Fatal(err)
	}
	if err := m.SyncTrials([]*pb.DesiredObject{obj("balancer", "main", "lb.o", "LB2")}, trial("balancer", "r2")); err != nil {
		t.Fatal(err)
	}
	if err := m.Sync([]*pb.DesiredObject{obj("balancer", "main", "lb.o", "LB3")}); err != nil {
		t.Fatal(err)
	}
	ft.fire()
	if len(lb.loads) != 3 || lastLoad(t, lb) != "LB3" || len(m.Trials()) != 0 {
		t.Fatalf("loads = %v, trials = %+v, want LB3 in force and no trial", lb.loads, m.Trials())
	}
	if files := dirFiles(t, dir); len(files) != 1 {
		t.Fatalf("object dir = %v, want only LB3", files)
	}
}

func TestObjectTrialRejectsBadTrials(t *testing.T) {
	lb := &fakeSlot{}
	m, _, _ := newTrialManager(t, map[string]ObjectSlot{"balancer": lb})
	set := []*pb.DesiredObject{obj("balancer", "main", "lb.o", "LB1")}
	if err := m.SyncTrials(set, map[string]ObjectTrial{"balancer": {ID: "r1"}}); err == nil {
		t.Fatal("a trial without a deadline succeeded, want an error")
	}
	if err := m.SyncTrials(set, map[string]ObjectTrial{"balancer": {Within: time.Minute}}); err == nil {
		t.Fatal("a trial without an ID succeeded, want an error")
	}
	if len(lb.loads) != 0 {
		t.Fatalf("loads = %d, want none for a malformed trial", len(lb.loads))
	}
	if err := m.SyncTrials(set, trial("capture", "r1")); err == nil {
		t.Fatal("a trial for an undeclared slot succeeded, want an error")
	}
}

// itemFor is the LoadedItems entry for one file.
func itemFor(slot, role, name, content string) string {
	m := &ObjectManager{dir: "x"}
	set, err := m.validateSet(&pb.DesiredObject{Slot: slot, Files: []*pb.ObjectFile{{Role: role, Name: name, Content: []byte(content)}}})
	if err != nil {
		panic(err)
	}
	f := set[role]
	return slot + "/" + role + "=" + f.name + "@sha256:" + f.sum[:12]
}

func TestObjectTrialStaleTimerDoesNothing(t *testing.T) {
	lb := &fakeSlot{}
	m, _, ft := newTrialManager(t, map[string]ObjectSlot{"balancer": lb})
	if err := m.Sync([]*pb.DesiredObject{obj("balancer", "main", "lb.o", "LB1")}); err != nil {
		t.Fatal(err)
	}
	if err := m.SyncTrials([]*pb.DesiredObject{obj("balancer", "main", "lb.o", "LB2")}, trial("balancer", "r2")); err != nil {
		t.Fatal(err)
	}
	if err := m.Confirm("balancer", "r2"); err != nil {
		t.Fatal(err)
	}
	ft.fireAll() // r2's timer fires although Confirm stopped it
	if len(lb.loads) != 2 || lastLoad(t, lb) != "LB2" {
		t.Fatalf("loads = %v, want the confirmed LB2 kept", lb.loads)
	}

	// A superseded trial's timer firing late does not revert the newer one early.
	if err := m.SyncTrials([]*pb.DesiredObject{obj("balancer", "main", "lb.o", "LB3")}, trial("balancer", "r3")); err != nil {
		t.Fatal(err)
	}
	stale := ft.armed
	if err := m.SyncTrials([]*pb.DesiredObject{obj("balancer", "main", "lb.o", "LB4")}, trial("balancer", "r4")); err != nil {
		t.Fatal(err)
	}
	for _, tm := range stale {
		tm.f()
	}
	if len(lb.loads) != 4 || lastLoad(t, lb) != "LB4" {
		t.Fatalf("loads = %v, want LB4 still on trial", lb.loads)
	}
	if tr := m.Trials(); len(tr) != 1 || tr[0].ID != "r4" || tr[0].State != "pending" {
		t.Fatalf("Trials = %+v, want r4 pending", tr)
	}
	ft.fire()
	if lastLoad(t, lb) != "LB2" {
		t.Fatalf("last load = %q, want LB2, the last confirmed set", lastLoad(t, lb))
	}
}
