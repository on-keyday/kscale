package workload

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	criapi "github.com/on-keyday/kscale/protobuf/proto/cri"
)

// stopSpec is web with a limit of 4 MiB that stops it, as revision rev.
func stopSpec(rev uint64) Spec {
	return Spec{Name: "web", Image: "web:1", Restart: "always", Volumes: []string{"data:/data", "cfg:/cfg:ro"},
		DiskLimitBytes: 4 * mib, DiskLimitAction: DiskActionStop, Revision: rev}
}

func (b *diskBed) applySpec(s Spec) {
	b.t.Helper()
	if err := b.e.Apply(context.Background(), []Spec{s}); err != nil {
		b.t.Fatal(err)
	}
}

// pass is a pass of the meter and the converge that follows it, long after any backoff.
func (b *diskBed) pass() Status {
	b.t.Helper()
	b.clock = b.clock.Add(time.Hour)
	b.m.Measure(context.Background())
	select {
	case <-b.e.Wake():
	default:
		b.t.Fatal("the pass did not wake the converge")
	}
	if err := b.e.Converge(context.Background()); err != nil {
		b.t.Fatal(err)
	}
	return b.status()
}

func (b *diskBed) wantRuns(st Status) {
	b.t.Helper()
	b.wantProblem(st, "", "")
	if st.State != "RUNNING" {
		b.t.Fatalf("status = %+v, want it to run", st)
	}
}

func (b *diskBed) wantHeld(st Status, id, message string) {
	b.t.Helper()
	b.wantProblem(st, ReasonStoppedForDisk, message)
	if st.ContainerID != id || st.State == "RUNNING" || !st.RestartAt.IsZero() {
		b.t.Fatalf("status = %+v, want %q stopped with no time to start again", st, id)
	}
}

func TestDiskStopForAVolume(t *testing.T) {
	b := newDiskBed(t)
	b.applySpec(stopSpec(1))
	b.write("data", "f", mib)
	b.write("cfg", "f", 8*mib) // read-only: does not count
	b.wantRuns(b.pass())
	id := b.status().ContainerID

	b.write("data", "g", 5*mib)
	b.wantHeld(b.pass(), id, "it starts again when its volumes are within the limit")
	creates := b.f.creates
	b.wantHeld(b.pass(), id, "volume data 6")
	// Another apply does not help: the volume is as large.
	b.applySpec(stopSpec(2))
	b.wantHeld(b.pass(), id, "its volumes")
	if b.f.creates != creates || len(b.f.stops) != 1 || b.f.removes != 0 {
		t.Fatalf("creates %d (%d before), stops %v, removes %d", b.f.creates, creates, b.f.stops, b.f.removes)
	}

	if err := os.Remove(filepath.Join(b.e.volumeRoot, "data", "g")); err != nil {
		t.Fatal(err)
	}
	st := b.pass()
	b.wantRuns(st)
	if st.ContainerID == id || len(b.e.diskHolds) != 0 {
		t.Fatalf("status = %+v, holds %v", st, b.e.diskHolds)
	}
}

func TestDiskStopForTheWritableLayer(t *testing.T) {
	b := newDiskBed(t)
	b.applySpec(stopSpec(1))
	b.layer(5 * mib)
	id := b.status().ContainerID
	b.f.stats[id].WritableLayer.Timestamp = b.clock.Add(time.Hour).UnixNano()
	b.wantHeld(b.pass(), id, "writable layer 5242880, volume data ")
	// The runtime says nothing of a container that does not run; its layer is there still.
	b.f.stats = map[string]*criapi.ContainerStats{}
	b.wantHeld(b.pass(), id, "apply it again to start it with an empty writable layer")
	b.applySpec(stopSpec(1)) // the control plane pushes the same set on every connect
	b.wantHeld(b.status(), id, "apply it again")
	b.applySpec(stopSpec(2))
	st := b.status()
	b.wantRuns(st)
	if st.ContainerID == id {
		t.Fatal("the same container")
	}
}

// A new declaration is a new container: the layer of the old one does not hold it.
func TestDiskStopOfAReplacedContainer(t *testing.T) {
	b := newDiskBed(t)
	b.applySpec(stopSpec(1))
	b.layer(5 * mib)
	id := b.status().ContainerID
	b.f.stats[id].WritableLayer.Timestamp = b.clock.Add(time.Hour).UnixNano()
	b.wantHeld(b.pass(), id, "")
	s := stopSpec(1)
	s.Env = []string{"A=b"}
	b.applySpec(s)
	b.wantRuns(b.status())
}

func TestDiskStopChangedByAnApply(t *testing.T) {
	for name, change := range map[string]func(*Spec){
		"higher limit": func(s *Spec) { s.DiskLimitBytes = 64 * mib },
		"report":       func(s *Spec) { s.DiskLimitAction = DiskActionReport },
		"no limit":     func(s *Spec) { s.DiskLimitBytes, s.DiskLimitAction = 0, "" },
	} {
		t.Run(name, func(t *testing.T) {
			b := newDiskBed(t)
			b.applySpec(stopSpec(1))
			id := b.status().ContainerID
			b.write("data", "f", 5*mib)
			b.wantHeld(b.pass(), id, "")
			s := stopSpec(2)
			change(&s)
			b.applySpec(s)
			b.clock = b.clock.Add(time.Hour)
			if err := b.e.Converge(context.Background()); err != nil {
				t.Fatal(err)
			}
			if st := b.status(); st.State != "RUNNING" || len(b.e.diskHolds) != 0 {
				t.Fatalf("status = %+v", st)
			}
		})
	}
}

// Without "stop" a container over its limit runs on.
func TestDiskReportStopsNothing(t *testing.T) {
	for _, action := range []string{"", DiskActionReport} {
		b := newDiskBed(t)
		s := stopSpec(1)
		s.DiskLimitAction = action
		b.applySpec(s)
		b.write("data", "f", 5*mib)
		st := b.measure()
		if err := b.e.Converge(context.Background()); err != nil {
			t.Fatal(err)
		}
		if b.wantProblem(b.status(), ReasonQuotaExceeded, ""); st.State != "RUNNING" || len(b.f.stops) != 0 {
			t.Errorf("%q: %+v", action, st)
		}
	}
}

// The next agent does not know the sizes yet, and must not start what was stopped.
func TestDiskHoldOutlivesTheAgent(t *testing.T) {
	record := filepath.Join(t.TempDir(), "holds.json")
	b := newDiskBed(t)
	WithDiskHoldRecord(record)(b.e)
	b.applySpec(stopSpec(1))
	b.layer(5 * mib)
	id := b.status().ContainerID
	b.f.stats[id].WritableLayer.Timestamp = b.clock.Add(time.Hour).UnixNano()
	b.wantHeld(b.pass(), id, "")

	b.f.stats = map[string]*criapi.ContainerStats{}
	next := NewEngine(b.f, nil, WithVolumeRoot(b.e.volumeRoot), WithDiskHoldRecord(record))
	t.Cleanup(next.Close)
	next.now = func() time.Time { return b.clock }
	b.e, b.m = next, NewDiskMeter(next, b.f, time.Minute, nil)
	b.applySpec(stopSpec(1))
	b.wantHeld(b.status(), id, "writable layer 5242880")
	b.applySpec(stopSpec(2)) // before the first pass: its volumes may be too large
	b.wantHeld(b.status(), id, "")
	b.wantRuns(b.pass())
	b.layer(5 * mib)
	b.f.stats[b.status().ContainerID].WritableLayer.Timestamp = b.clock.Add(time.Hour).UnixNano()
	b.wantHeld(b.pass(), b.status().ContainerID, "apply it again")

	if err := b.e.Apply(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if holds, err := readDiskHolds(record); err != nil || len(holds) != 0 {
		t.Errorf("the record after the container is gone: %v, %v", holds, err)
	}
}

// The record is there before the container is stopped.
func TestDiskHoldIsSavedBeforeTheStop(t *testing.T) {
	record := filepath.Join(t.TempDir(), "holds.json")
	b := newDiskBed(t)
	WithDiskHoldRecord(record)(b.e)
	b.applySpec(stopSpec(1))
	b.write("data", "f", 5*mib)
	saved := false
	b.f.stopHook = func() {
		holds, err := readDiskHolds(record)
		saved = err == nil && holds["web"] != nil
	}
	b.pass()
	if !saved {
		t.Error("stopped without a record of it")
	}
}

// The agent ends while it stops the container, which goes on for a while: the next agent has
// not measured anything yet, and must not take that for a container within its limit.
func TestDiskHoldOfAStopThatWasCutOff(t *testing.T) {
	record := filepath.Join(t.TempDir(), "holds.json")
	b := newDiskBed(t)
	WithDiskHoldRecord(record)(b.e)
	b.applySpec(stopSpec(1))
	b.layer(5 * mib)
	id := b.status().ContainerID
	b.f.stats[id].WritableLayer.Timestamp = b.clock.UnixNano()
	b.f.stopErr = errors.New("the agent ended")
	b.measure()
	if err := b.e.Converge(context.Background()); err == nil {
		t.Fatal("no error")
	}
	b.f.stopErr = nil

	next := NewEngine(b.f, nil, WithVolumeRoot(b.e.volumeRoot), WithDiskHoldRecord(record))
	t.Cleanup(next.Close)
	next.now = func() time.Time { return b.clock }
	b.e, b.m = next, NewDiskMeter(next, b.f, time.Minute, nil)
	b.applySpec(stopSpec(1))
	if st := b.status(); st.State != "RUNNING" || st.ContainerID != id {
		t.Fatalf("status = %+v, want it to run until it is measured", st)
	}
	if holds, err := readDiskHolds(record); err != nil || holds["web"] == nil {
		t.Fatalf("the record before the first pass: %v, %v", holds, err)
	}
	b.f.byName("web").State = criapi.ContainerState_CONTAINER_EXITED
	b.f.stats = map[string]*criapi.ContainerStats{}
	b.applySpec(stopSpec(1))
	b.wantHeld(b.status(), id, "")
	b.wantHeld(b.pass(), id, "apply it again")
}

func TestDiskStopThatFails(t *testing.T) {
	b := newDiskBed(t)
	b.applySpec(stopSpec(1))
	b.write("data", "f", 5*mib)
	b.f.stopErr = errors.New("no answer")
	b.measure()
	if err := b.e.Converge(context.Background()); err == nil {
		t.Fatal("no error")
	}
	st := b.status()
	if st.State != "RUNNING" || len(st.Problems) != 2 || st.Problems[0].Reason != ReasonStopFailed || st.Problems[1].Reason != ReasonQuotaExceeded {
		t.Fatalf("status = %+v", st)
	}
	b.f.stopErr = nil
	b.wantHeld(b.pass(), st.ContainerID, "")
}

// What can only be measured in part does not start a stopped container; an apply does.
func TestDiskHoldWithoutACompleteMeasurement(t *testing.T) {
	b := newDiskBed(t)
	b.applySpec(stopSpec(1))
	id := b.status().ContainerID
	b.write("data", "f", 5*mib)
	b.wantHeld(b.pass(), id, "")
	b.e.diskMu.Lock()
	s := *b.e.disk
	s.volumes = map[string]DiskReading{"data": {Bytes: mib, At: b.clock, Error: "E", Failed: diskFailures}}
	b.e.disk = &s
	b.e.diskMu.Unlock()
	if err := b.e.Converge(context.Background()); err != nil {
		t.Fatal(err)
	}
	b.wantHeld(b.status(), id, "not all of it could be measured: apply it again")
	b.applySpec(stopSpec(2))
	if st := b.status(); st.State != "RUNNING" {
		t.Fatalf("status = %+v", st)
	}
}

// A volume that somebody removed on the node uses nothing.
func TestDiskHoldOfAVolumeThatIsGone(t *testing.T) {
	b := newDiskBed(t)
	b.applySpec(stopSpec(1))
	b.write("data", "f", 5*mib)
	b.wantHeld(b.pass(), b.status().ContainerID, "")
	if err := os.RemoveAll(filepath.Join(b.e.volumeRoot, "data")); err != nil {
		t.Fatal(err)
	}
	if st := b.pass(); st.State != "RUNNING" {
		t.Fatalf("status = %+v", st)
	}
}

// Nothing is created on volumes that are too large already.
func TestDiskHoldBeforeTheFirstContainer(t *testing.T) {
	b := newDiskBed(t)
	b.write("data", "f", 5*mib)
	b.m.Measure(context.Background())
	b.applySpec(stopSpec(1))
	b.wantHeld(b.status(), "", "its volumes are within the limit")
	if b.f.creates != 0 {
		t.Errorf("%d created", b.f.creates)
	}
}

// restart "never": a container that was stopped is not started again, and one that ended by
// itself is not said to have been stopped.
func TestDiskStopOfAJob(t *testing.T) {
	b := newDiskBed(t)
	s := stopSpec(1)
	s.Restart = "never"
	b.applySpec(s)
	id := b.status().ContainerID
	b.write("data", "f", 5*mib)
	b.wantHeld(b.pass(), id, "not started again (restart never)")
	if err := os.Remove(filepath.Join(b.e.volumeRoot, "data", "f")); err != nil {
		t.Fatal(err)
	}
	st := b.pass()
	if b.wantProblem(st, "", ""); st.ContainerID != id || st.State != "EXITED" {
		t.Fatalf("status = %+v", st)
	}

	b.write("data", "f", 5*mib)
	b.wantProblem(b.pass(), ReasonQuotaExceeded, "")
	if b.e.diskHeadroom != ^uint64(0) {
		t.Errorf("the meter watches a job that has ended: %d", b.e.diskHeadroom)
	}
}

// Applied again while its volume is too large, a job is still not started again.
func TestDiskStopOfAJobAppliedAgain(t *testing.T) {
	b := newDiskBed(t)
	s := stopSpec(1)
	s.Restart = "never"
	b.applySpec(s)
	id := b.status().ContainerID
	b.write("data", "f", 5*mib)
	b.wantHeld(b.pass(), id, "")
	s.Revision = 2
	b.applySpec(s)
	b.wantHeld(b.status(), id, "not started again (restart never)")
}

// An old container over the limit of a new declaration is replaced if that can be done now;
// if not it is stopped, and says so until it is replaced.
func TestDiskStopOfAContainerToBeReplaced(t *testing.T) {
	for _, there := range []bool{true, false} {
		b := newDiskBed(t)
		b.f.images["web:2"] = there
		old := stopSpec(1)
		old.DiskLimitBytes, old.DiskLimitAction = 0, ""
		b.applySpec(old)
		id := b.status().ContainerID
		b.layer(5 * mib)
		b.measure()
		b.f.pullErr = errors.New("no such image")
		s := stopSpec(2)
		s.Image = "web:2"
		_ = b.e.Apply(context.Background(), []Spec{s})
		if there {
			if st := b.status(); st.ContainerID == id || st.State != "RUNNING" || len(b.e.diskHolds) != 0 {
				t.Errorf("not replaced: %+v, %v", st, b.e.diskHolds)
			}
			continue
		}
		b.e.pullWG.Wait()
		_ = b.e.Converge(context.Background())
		_ = b.e.Converge(context.Background())
		st := b.status()
		if i := slices.IndexFunc(st.Problems, func(p Problem) bool { return p.Reason == ReasonStoppedForDisk }); st.ContainerID != id || st.State != "EXITED" ||
			i < 0 || !strings.Contains(st.Problems[i].Message, "its replacement starts once") {
			t.Errorf("status = %+v", st)
		}
		b.f.images["web:2"] = true
		if err := b.e.Converge(context.Background()); err != nil {
			t.Fatal(err)
		}
		b.wantRuns(b.status())
	}
}

// The runtime may not know what became of a container: it is stopped to be sure.
func TestDiskStopOfAContainerInAnUnknownState(t *testing.T) {
	b := newDiskBed(t)
	b.applySpec(stopSpec(1))
	c := b.f.byName("web")
	c.State = criapi.ContainerState_CONTAINER_UNKNOWN
	b.write("data", "f", 5*mib)
	b.wantHeld(b.pass(), c.Id, "")
	if len(b.f.stops) != 1 {
		t.Errorf("stops = %v", b.f.stops)
	}
}

// A pod-network container that waits for its network is not started either.
func TestDiskHoldOfAContainerThatWaitsForItsNetwork(t *testing.T) {
	b := newDiskBed(t)
	ready := errors.New("not yet")
	WithNetworkGate(func(string, netip.Addr) error { return ready })(b.e)
	s := stopSpec(1)
	s.Network = NetworkPod
	b.applySpec(s)
	id := b.status().ContainerID
	b.write("data", "f", 5*mib)
	b.wantHeld(b.pass(), id, "")
	ready = nil
	if err := b.e.StartReady(context.Background()); err != nil {
		t.Fatal(err)
	}
	b.wantHeld(b.status(), id, "")
	if err := os.Remove(filepath.Join(b.e.volumeRoot, "data", "f")); err != nil {
		t.Fatal(err)
	}
	b.pass()
	if err := b.e.StartReady(context.Background()); err != nil {
		t.Fatal(err)
	}
	b.wantRuns(b.status())
}

func TestDiskPassBeginsEarly(t *testing.T) {
	b := newDiskBed(t)
	free := uint64(1000 * mib)
	b.m.free = func(string) (uint64, error) { return free, nil }
	b.applySpec(stopSpec(1))
	b.write("data", "f", mib)
	may := func(want bool, what string) {
		t.Helper()
		if got := b.m.mayBeOver(); got != want {
			t.Errorf("%s: %v", what, got)
		}
	}
	b.pass()
	may(false, "nothing was written")
	free -= diskWatchStep - 1
	may(false, "less than the step")
	free--
	may(true, "as much as the step, over the 4 MiB limit")
	began := time.Now()
	b.m.took = 0
	b.m.wait(context.Background(), time.Minute, time.Millisecond)
	if time.Since(began) > 30*time.Second {
		t.Error("waited for the whole rest")
	}
	b.m.took = time.Hour
	began = time.Now()
	if b.m.wait(context.Background(), 50*time.Millisecond, time.Millisecond); time.Since(began) < 50*time.Millisecond {
		t.Error("did not rest as long as the pass took")
	}

	s := stopSpec(2)
	s.DiskLimitBytes = 500 * mib
	b.applySpec(s)
	b.pass()
	free -= 400 * mib
	may(false, "less than it may still write")
	free -= 100 * mib
	may(true, "as much as it may still write")
	s.DiskLimitAction = DiskActionReport
	b.applySpec(s)
	may(false, "nothing would be stopped")
}

func TestLargestDiskUsers(t *testing.T) {
	b := newDiskBed(t)
	if st := b.e.LargestDiskUsers(); st != nil {
		t.Fatalf("before a pass: %+v", st)
	}
	gib := uint64(1 << 30)
	b.e.disk = &diskSample{at: b.clock, until: b.clock.Add(time.Hour),
		layers: map[string]layerSample{"1": {"web", DiskReading{Bytes: 2 * gib, At: b.clock}}, "2": {"tiny", DiskReading{Bytes: diskUserMin - 1, At: b.clock}}}}
	if st := b.e.LargestDiskUsers(); st == nil || !slices.Equal(st.DiskUsers, []string{"container web"}) || !slices.Equal(st.DiskUserBytes, []uint64{2 * gib}) {
		t.Errorf("got %+v", st)
	}
	b.e.volumeRoot = "/" // on the root filesystem
	b.e.disk.volumes = map[string]DiskReading{"a": {Bytes: gib}, "b": {Bytes: 3 * gib}, ".deleted-c.X": {Bytes: 4 * gib}}
	st := b.e.LargestDiskUsers()
	if want := "deleted volume c, volume b, container web"; strings.Join(st.DiskUsers, ", ") != want {
		t.Errorf("got %q, want %q", st.DiskUsers, want)
	}
	b.e.volumeRoot = "/proc" // on another one
	if st := b.e.LargestDiskUsers(); !slices.Equal(st.DiskUsers, []string{"container web"}) {
		t.Errorf("got %q", st.DiskUsers)
	}
}
