package workload

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	criapi "github.com/on-keyday/kscale/protobuf/proto/cri"
)

func withVolumes(name string, vols ...string) Spec {
	s := nginx()
	s.Name, s.Volumes = name, vols
	return s
}

func volumesOf(t *testing.T, e *Engine) map[string]VolumeStatus {
	t.Helper()
	list, err := e.Volumes(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]VolumeStatus{}
	for _, v := range list {
		out[v.Name] = v
	}
	return out
}

// deleteVolume asks for the permit and uses it at once.
func deleteVolume(ctx context.Context, e *Engine, name string) (finished bool, left string, err error) {
	return e.DeleteVolume(ctx, name, e.PermitVolumeDeletion(name))
}

// wantRefused: DeleteVolume fails with why, and the volume root keeps its entries.
func wantRefused(t *testing.T, e *Engine, root, name, why string) {
	t.Helper()
	list := func() []string {
		ents, err := os.ReadDir(root)
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, ent := range ents {
			names = append(names, ent.Name())
		}
		return names
	}
	before := list()
	if _, _, err := deleteVolume(context.Background(), e, name); err == nil || !strings.Contains(err.Error(), why) {
		t.Fatalf("delete %s: %v, want an error with %q", name, err, why)
	}
	if after := list(); !slices.Equal(before, after) {
		t.Fatalf("a refused delete changed the volume root: %q, was %q", after, before)
	}
}

// A volume is listed with its users, stays as an orphan when the last one is no longer
// declared, and goes with its files only when told to.
func TestVolumeLifecycle(t *testing.T) {
	ctx, root := context.Background(), t.TempDir()
	record := filepath.Join(t.TempDir(), "volumes.json")
	rt := newRolloutTest(t, WithVolumeRoot(root), WithVolumeRecord(record))
	given := rt.clock
	if err := applySettled(ctx, rt.e, []Spec{withVolumes("web", "data:/data", "own:/own"), withVolumes("db", "data:/d:ro")}); err != nil {
		t.Fatal(err)
	}
	vols := volumesOf(t, rt.e)
	if v := vols["data"]; !slices.Equal(v.UsedBy, []string{"db", "web"}) || !v.Created.Equal(given) || !v.LastGiven.Equal(given) || v.LastContainer == "" {
		t.Errorf("data = %+v", v)
	}
	if v := vols["own"]; !slices.Equal(v.UsedBy, []string{"web"}) || v.LastContainer != "web" {
		t.Errorf("own = %+v", v)
	}
	wantRefused(t, rt.e, root, "own", "in use by web")

	deep := filepath.Join(root, "own", "a", "b")
	outside := filepath.Join(t.TempDir(), "outside")
	for _, err := range []error{os.MkdirAll(deep, 0o755), os.WriteFile(filepath.Join(deep, "f"), []byte("x"), 0o600),
		os.WriteFile(outside, nil, 0o600), os.Symlink(filepath.Dir(outside), filepath.Join(root, "own", "link"))} {
		if err != nil {
			t.Fatal(err)
		}
	}
	rt.advance(time.Hour)
	if err := applySettled(ctx, rt.e, []Spec{withVolumes("db", "data:/d:ro")}); err != nil {
		t.Fatal(err)
	}

	// The record outlives the agent. A new agent does not know yet what is declared.
	rt.restartAgent(WithVolumeRoot(root), WithVolumeRecord(record))
	wantRefused(t, rt.e, root, "own", "has not sent")
	if err := applySettled(ctx, rt.e, []Spec{withVolumes("db", "data:/d:ro")}); err != nil {
		t.Fatal(err)
	}
	if v := volumesOf(t, rt.e)["own"]; len(v.UsedBy) != 0 || v.LastContainer != "web" || !v.LastGiven.Equal(given) || !v.Created.Equal(given) {
		t.Errorf("orphaned own = %+v", v)
	}

	if finished, left, err := deleteVolume(ctx, rt.e, "own"); !finished || left != "" || err != nil {
		t.Fatalf("delete own: %v, %q, %v", finished, left, err)
	}
	ents, _ := os.ReadDir(root)
	if len(ents) != 1 || ents[0].Name() != "data" {
		t.Errorf("volume root has %v, want data only", ents)
	}
	if _, err := os.Stat(outside); err != nil {
		t.Errorf("a symlink in the volume was followed: %v", err)
	}
	wantRefused(t, rt.e, root, "own", "no such volume")
	if uses, err := readVolumeUses(record); err != nil || len(uses) != 1 {
		t.Errorf("record after the delete: %v, %v", uses, err)
	}
}

func TestDeleteVolumeRefuses(t *testing.T) {
	ctx, root := context.Background(), t.TempDir()
	f := newFake()
	e := NewEngine(f, nil, WithVolumeRoot(root))
	defer e.Close()
	target := t.TempDir()
	for _, err := range []error{os.WriteFile(filepath.Join(target, "keep"), nil, 0o600), os.Symlink(target, filepath.Join(root, "link")),
		os.WriteFile(filepath.Join(root, "file"), nil, 0o600), os.Mkdir(filepath.Join(root, "conf"), 0o700),
		os.WriteFile(filepath.Join(root, "conf", "key"), []byte("v"), 0o600), os.Mkdir(filepath.Join(root, "foreign"), 0o700),
		os.Mkdir(filepath.Join(root, "lost+found"), 0o700)} {
		if err != nil {
			t.Fatal(err)
		}
	}
	s := withVolumes("web")
	s.EnvFiles = []string{"KEY=conf/key"} // read by the agent, mounted nowhere
	if err := applySettled(ctx, e, []Spec{s}); err != nil {
		t.Fatal(err)
	}
	// A container that is not the agent's.
	f.ctrs["x"] = &criapi.Container{Id: "x", Metadata: &criapi.ContainerMetadata{Name: "other"}}
	f.res["x"] = &criapi.LinuxContainerResources{}
	f.mounts["x"] = []*criapi.Mount{{HostPath: filepath.Join(root, "foreign", "sub")}}

	wantRefused(t, e, root, "link", "not a plain directory")
	wantRefused(t, e, root, "file", "not a plain directory")
	wantRefused(t, e, root, "conf", "in use by web")
	wantRefused(t, e, root, "foreign", "in use by other (has it mounted)")
	for _, name := range []string{"", ".", "..", "../x", "a/b", ".deleted-a", "lost+found"} {
		wantRefused(t, e, root, name, "name must match")
	}
	if _, err := os.Stat(filepath.Join(target, "keep")); err != nil {
		t.Error(err)
	}
	vols := volumesOf(t, e)
	if vols["link"].Problem == "" || vols["file"].Problem == "" || vols["conf"].Problem != "" || len(vols) != 4 {
		t.Errorf("volumes = %+v", vols)
	}

	f.statusErr = errors.New("runtime trouble") // then what is mounted is not known
	wantRefused(t, e, root, "foreign", "runtime trouble")
}

// An update may still go back to the declaration that has the volume.
func TestDeleteVolumeOfTheLastHealthyDeclaration(t *testing.T) {
	root := t.TempDir()
	rt := newRolloutTest(t, WithVolumeRoot(root))
	old := version("web:1", 1)
	old.Volumes = []string{"data:/data"}
	rt.apply(old)
	rt.after(healthyAfter)
	rt.apply(version("web:2", 2))
	wantRefused(t, rt.e, root, "data", "in use by web (its last healthy declaration)")
	rt.after(healthyAfter)
	if finished, _, err := deleteVolume(context.Background(), rt.e, "data"); !finished || err != nil {
		t.Fatalf("after the update was healthy: %v, %v", finished, err)
	}
}

// What could not be removed is listed, does not hold the name, and is tried again.
func TestDeleteVolumeLeftover(t *testing.T) {
	ctx, root := context.Background(), t.TempDir()
	e := NewEngine(newFake(), nil, WithVolumeRoot(root))
	defer e.Close()
	if err := applySettled(ctx, e, nil); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "a.b", "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	defer func(f func(string) error, d time.Duration) { removeAll, volumeDeleteWait = f, d }(removeAll, volumeDeleteWait)
	removeAll = func(string) error { return errors.New("not permitted") }
	// The volume is gone, so it is no error.
	if finished, left, err := deleteVolume(ctx, e, "a.b"); finished || err != nil || !strings.Contains(left, "not all of its files could be removed") || !strings.Contains(left, "not permitted") {
		t.Fatalf("delete a.b: %v, %q, %v", finished, left, err)
	}
	v := volumesOf(t, e)["a.b"]
	if v.Deleting || v.DeleteError != "not permitted" || filepath.Dir(v.Leftover) != root {
		t.Fatalf("leftover = %+v", v)
	}
	// A container gets a new volume of that name.
	if err := applySettled(ctx, e, []Spec{withVolumes("web", "a.b:/d")}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "a.b", "sub")); err == nil {
		t.Fatal("the new volume has the deleted one's files")
	}
	wantRefused(t, e, root, "a.b", "in use by web")
	if err := applySettled(ctx, e, nil); err != nil {
		t.Fatal(err)
	}
	left := filepath.Base(v.Leftover)
	wantRefused(t, e, root, left, "not all of its files could be removed") // tried again in vain
	for _, name := range []string{left + "x", left + "/sub", ".deleted-a.b./sub", ".deleted-a.b"} {
		if _, _, err := deleteVolume(ctx, e, name); err == nil {
			t.Errorf("%q accepted", name)
		}
	}

	gate, ended := make(chan struct{}), make(chan struct{}, 1)
	removeAll = func(d string) error { <-gate; err := os.RemoveAll(d); ended <- struct{}{}; return err }
	volumeDeleteWait = time.Millisecond
	if finished, why, err := deleteVolume(ctx, e, left); finished || why != "" || err != nil {
		t.Fatalf("while it is slow: %v, %q, %v", finished, why, err)
	}
	list, err := e.Volumes(ctx)
	if err != nil || !slices.ContainsFunc(list, func(v VolumeStatus) bool { return v.Leftover != "" && v.Deleting }) {
		t.Fatalf("while it is slow: %+v, %v", list, err)
	}
	wantRefused(t, e, root, left, "being removed")
	close(gate)
	<-ended
	// Only the leftover went, not the volume that has the name now.
	if ents, _ := os.ReadDir(root); len(ents) != 1 || ents[0].Name() != "a.b" {
		t.Errorf("left: %v", ents)
	}
}

// While the agent runs the set it recorded, the control plane may have declared more
// since: nothing is deleted, not even what the recorded set does not use.
func TestDeleteVolumeUnderARestoredSet(t *testing.T) {
	ctx, root, record := context.Background(), t.TempDir(), filepath.Join(t.TempDir(), "record.json")
	f := newFake()
	prev := NewEngine(f, nil, WithVolumeRoot(root), WithRecord(record))
	if err := applySettled(ctx, prev, []Spec{withVolumes("web")}); err != nil {
		t.Fatal(err)
	}
	prev.Close()
	if err := os.Mkdir(filepath.Join(root, "data"), 0o755); err != nil {
		t.Fatal(err)
	}
	e := NewEngine(f, nil, WithVolumeRoot(root), WithRecord(record))
	defer e.Close()
	if restored, err := e.Restore(ctx, time.Hour); !restored || err != nil {
		t.Fatalf("Restore = %v, %v", restored, err)
	}
	wantRefused(t, e, root, "data", "has not sent")
	if err := applySettled(ctx, e, []Spec{withVolumes("web")}); err != nil {
		t.Fatal(err)
	}
	if finished, _, err := deleteVolume(ctx, e, "data"); !finished || err != nil {
		t.Errorf("after the control plane's set: %v, %v", finished, err)
	}
}

// A delete that waited for a long converge deletes nothing: its caller has given up, and
// the volume may be declared again by now.
func TestDeleteVolumeTooLate(t *testing.T) {
	ctx, root := context.Background(), t.TempDir()
	e := NewEngine(newFake(), nil, WithVolumeRoot(root))
	defer e.Close()
	if err := applySettled(ctx, e, nil); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "data"), 0o755); err != nil {
		t.Fatal(err)
	}
	defer func(d time.Duration) { volumeDetachWait = d }(volumeDetachWait)
	volumeDetachWait = -1
	wantRefused(t, e, root, "data", "try again")
}

// A request that was held up on its way deletes nothing: the control plane has stopped
// waiting for it, and a container with the volume may be on its way behind it. That it is
// handled at once when it arrives does not help it.
func TestDeleteVolumeArrivesLate(t *testing.T) {
	ctx, root := context.Background(), t.TempDir()
	e := NewEngine(newFake(), nil, WithVolumeRoot(root))
	defer e.Close()
	if err := applySettled(ctx, e, nil); err != nil {
		t.Fatal(err)
	}
	kept := filepath.Join(root, "data", "f")
	for _, name := range []string{"data", "other"} {
		if err := os.Mkdir(filepath.Join(root, name), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(kept, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	refused := func(what, permit string) {
		t.Helper()
		if _, _, err := e.DeleteVolume(ctx, "data", permit); err == nil || !strings.Contains(err.Error(), "nothing was deleted") {
			t.Errorf("%s: %v", what, err)
		}
		if _, err := os.Stat(kept); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
	}
	defer func(d time.Duration) { volumeDetachWait = d }(volumeDetachWait)
	permit := e.PermitVolumeDeletion("data")
	volumeDetachWait = 20 * time.Millisecond
	time.Sleep(2 * volumeDetachWait)
	refused("late", permit)

	permit = e.PermitVolumeDeletion("data")
	time.Sleep(2 * volumeDetachWait)
	e.PermitVolumeDeletion("data") // forgets those that are too old
	if len(e.volumePermits) != 1 {
		t.Errorf("%d permits kept, want the new one", len(e.volumePermits))
	}
	refused("late, and forgotten", permit)

	volumeDetachWait = time.Minute
	refused("without a permit", "")
	if _, _, err := e.DeleteVolume(ctx, "data", ""); err == nil || !strings.Contains(err.Error(), "update the control plane") {
		t.Errorf("without a permit: %v", err)
	}
	refused("another volume's permit", e.PermitVolumeDeletion("other"))
	before := NewEngine(newFake(), nil, WithVolumeRoot(root))
	defer before.Close()
	refused("the permit of an agent that has ended", before.PermitVolumeDeletion("data"))

	permit = e.PermitVolumeDeletion("data")
	if finished, _, err := e.DeleteVolume(ctx, "data", permit); !finished || err != nil {
		t.Fatalf("in time: %v, %v", finished, err)
	}
	// The same request once more, after the volume was made again.
	for _, err := range []error{os.Mkdir(filepath.Dir(kept), 0o755), os.WriteFile(kept, nil, 0o600)} {
		if err != nil {
			t.Fatal(err)
		}
	}
	refused("a permit used before", permit)
}

// A deletion and a push that declares the volume, at the same time: the container never
// has a volume that is being deleted, whichever is first.
func TestDeleteVolumeWhileItIsDeclared(t *testing.T) {
	ctx, root := context.Background(), t.TempDir()
	f := newFake()
	e := NewEngine(f, nil, WithVolumeRoot(root))
	defer e.Close()
	old := filepath.Join(root, "data", "old")
	for range 50 {
		if err := applySettled(ctx, e, nil); err != nil {
			t.Fatal(err)
		}
		for _, err := range []error{os.MkdirAll(filepath.Dir(old), 0o755), os.WriteFile(old, nil, 0o600)} {
			if err != nil {
				t.Fatal(err)
			}
		}
		deleted := make(chan error, 1)
		go func() {
			_, _, err := deleteVolume(ctx, e, "data")
			deleted <- err
		}()
		if err := applySettled(ctx, e, []Spec{withVolumes("web", "data:/data")}); err != nil {
			t.Fatal(err)
		}
		err := <-deleted
		if err != nil && !strings.Contains(err.Error(), "in use by web") {
			t.Fatalf("delete: %v", err)
		}
		if _, serr := os.Stat(filepath.Dir(old)); serr != nil {
			t.Fatalf("the container has no volume (delete: %v): %v", err, serr)
		}
		if _, serr := os.Stat(old); (serr == nil) != (err != nil) {
			t.Fatalf("delete: %v, but the old file: %v", err, serr)
		}
	}
}

// An agent goes on with what the one before it left, and knows again why it cannot.
func TestResumeRemovals(t *testing.T) {
	ctx, root := context.Background(), t.TempDir()
	e := NewEngine(newFake(), nil, WithVolumeRoot(root))
	defer e.Close()
	e.ResumeRemovals(ctx)
	if st := e.Leftovers(); st != nil {
		t.Errorf("nothing was deleted: %+v", st)
	}
	random := strings.Repeat("A", deletedRandom)
	gone, stuck, panics, mounted := ".deleted-a."+random, ".deleted-b.c."+random, ".deleted-p."+random, ".deleted-m."+random
	byHand := []string{"data", ".deleted-mine.old", ".deleted-" + random, "lost+found"}
	for _, name := range append([]string{gone, stuck, panics, mounted}, byHand...) {
		if err := os.MkdirAll(filepath.Join(root, name, "sub"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	real, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}
	info := filepath.Join(t.TempDir(), "mountinfo")
	if err := os.WriteFile(info, []byte("2 1 8:2 / "+filepath.Join(real, mounted, "sub")+" rw - ext4 b rw\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	defer func(f func(string) error, p string) { removeAll, volumeMountinfo = f, p }(removeAll, volumeMountinfo)
	volumeMountinfo = info
	removeAll = func(dir string) error {
		if st := e.Leftovers(); st != nil && st.LeftoverCount > 3 {
			t.Error("what is still to be tried counts as left")
		}
		if filepath.Base(dir) == gone { // the first
			for _, name := range []string{stuck, panics, mounted} {
				if v := volumesOf(t, e)[strings.TrimSuffix(strings.TrimPrefix(name, deletedPrefix), "."+random)]; !v.Deleting {
					t.Errorf("%s is not listed as being removed while it waits: %+v", name, v)
				}
			}
		}
		switch filepath.Base(dir) {
		case stuck:
			return errors.New("not permitted")
		case panics:
			panic("test")
		}
		return os.RemoveAll(dir)
	}
	e.ResumeRemovals(ctx)
	if _, err := os.Stat(filepath.Join(root, gone)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("%s is still there: %v", gone, err)
	}
	for _, name := range append([]string{stuck, mounted}, byHand...) {
		if _, err := os.Stat(filepath.Join(root, name, "sub")); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	vols := volumesOf(t, e)
	for name, why := range map[string]string{"b.c": "not permitted", "p": "panic", "m": "a filesystem is mounted at"} {
		if v := vols[name]; v.Deleting || !strings.Contains(v.DeleteError, why) {
			t.Errorf("%s = %+v, want %q", name, v, why)
		}
	}
	st := e.Leftovers()
	if st == nil || st.LeftoverCount != 3 || st.LeftoverExample != filepath.Join(root, stuck) {
		t.Fatalf("leftovers = %+v", st)
	}
	// Removed on the node by hand.
	for _, name := range []string{stuck, panics, mounted} {
		if err := os.RemoveAll(filepath.Join(root, name)); err != nil {
			t.Fatal(err)
		}
	}
	if st := e.Leftovers(); st != nil || len(e.removals) != 0 {
		t.Errorf("after they were removed: %+v, %v", st, e.removals)
	}
}

// The same when it is the runtime that takes the time, after the lock was had.
func TestDeleteVolumeSlowRuntime(t *testing.T) {
	ctx, root := context.Background(), t.TempDir()
	f := newFake()
	e := NewEngine(f, nil, WithVolumeRoot(root))
	defer e.Close()
	if err := applySettled(ctx, e, []Spec{withVolumes("web")}); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "data"), 0o755); err != nil {
		t.Fatal(err)
	}
	defer func(d time.Duration) { volumeDetachWait = d }(volumeDetachWait)
	asked := false
	f.statusHook = func(string) { asked, volumeDetachWait = true, -1 } // the time is up now
	wantRefused(t, e, root, "data", "try again")
	if !asked {
		t.Error("refused before the runtime was asked")
	}
}

// What an operator mounted in a volume, or in what is left of one, is not emptied.
func TestDeleteVolumeWithAMountInIt(t *testing.T) {
	ctx, root := context.Background(), t.TempDir()
	e := NewEngine(newFake(), nil, WithVolumeRoot(root))
	defer e.Close()
	if err := applySettled(ctx, e, nil); err != nil {
		t.Fatal(err)
	}
	real, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}
	info := filepath.Join(t.TempDir(), "mountinfo")
	defer func(p string) { volumeMountinfo = p }(volumeMountinfo)
	volumeMountinfo = info
	for _, name := range []string{"data", ".deleted-data.X"} {
		if err := os.MkdirAll(filepath.Join(root, name, "disk"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(info, []byte("2 1 8:2 / "+filepath.Join(real, name, "disk")+" rw - ext4 b rw\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		wantRefused(t, e, root, name, "a filesystem is mounted at")
		if _, err := os.Stat(filepath.Join(root, name, "disk")); err != nil {
			t.Error(err)
		}
	}
}

// A container that is not the agent's has the volume mounted by another path to it.
func TestDeleteVolumeMountedThroughASymlink(t *testing.T) {
	ctx, dir := context.Background(), t.TempDir()
	root := filepath.Join(dir, "link", "volumes")
	for _, err := range []error{os.MkdirAll(filepath.Join(dir, "real", "volumes", "data"), 0o755), os.Symlink("real", filepath.Join(dir, "link"))} {
		if err != nil {
			t.Fatal(err)
		}
	}
	f := newFake()
	e := NewEngine(f, nil, WithVolumeRoot(root))
	defer e.Close()
	if err := applySettled(ctx, e, nil); err != nil {
		t.Fatal(err)
	}
	f.ctrs["x"] = &criapi.Container{Id: "x"}
	f.res["x"] = &criapi.LinuxContainerResources{}
	f.mounts["x"] = []*criapi.Mount{{HostPath: filepath.Join(dir, "real", "volumes", "data")}}
	wantRefused(t, e, root, "data", "in use by x (has it mounted)")
}

// A removal that panics is not listed as going on for ever, and can be tried again.
func TestDeleteVolumeRemovalPanics(t *testing.T) {
	ctx, root := context.Background(), t.TempDir()
	e := NewEngine(newFake(), nil, WithVolumeRoot(root))
	defer e.Close()
	if err := applySettled(ctx, e, nil); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "data"), 0o755); err != nil {
		t.Fatal(err)
	}
	defer func(f func(string) error) { removeAll = f }(removeAll)
	removeAll = func(string) error { panic("test") }
	if finished, left, err := deleteVolume(ctx, e, "data"); finished || err != nil || !strings.Contains(left, "panic") {
		t.Fatalf("delete data: %v, %q, %v", finished, left, err)
	}
	v := volumesOf(t, e)["data"]
	if v.Deleting || !strings.Contains(v.DeleteError, "panic") {
		t.Fatalf("after the panic: %+v", v)
	}
	removeAll = os.RemoveAll
	if finished, _, err := deleteVolume(ctx, e, filepath.Base(v.Leftover)); !finished || err != nil {
		t.Errorf("again: %v, %v", finished, err)
	}
}

// A container that another client removes meanwhile does not fail the listing, and a
// volume removed by hand loses its history.
func TestVolumesWhileThingsVanish(t *testing.T) {
	ctx, root := context.Background(), t.TempDir()
	f := newFake()
	e := NewEngine(f, nil, WithVolumeRoot(root))
	defer e.Close()
	if err := applySettled(ctx, e, []Spec{withVolumes("web", "data:/data")}); err != nil {
		t.Fatal(err)
	}
	f.ctrs["x"] = &criapi.Container{Id: "x"}
	f.statusHook = func(id string) {
		if id == "x" {
			delete(f.ctrs, "x") // f.res never had it: the status fails
		}
	}
	if v := volumesOf(t, e)["data"]; v.LastContainer != "web" {
		t.Errorf("data = %+v", v)
	}
	if err := applySettled(ctx, e, nil); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(root, "data")); err != nil {
		t.Fatal(err)
	}
	if err := e.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "data"), 0o755); err != nil {
		t.Fatal(err)
	}
	if v := volumesOf(t, e)["data"]; v.LastContainer != "" || !v.Created.IsZero() {
		t.Errorf("made anew by hand: %+v", v)
	}
}

func TestMountWithin(t *testing.T) {
	const info = "1 0 8:1 / / rw - ext4 a rw\n2 1 8:2 / /v/data/my\\040disk rw - ext4 b rw\n3 1 8:3 / /v/own rw - ext4 c rw\n"
	for dir, want := range map[string]string{"/v/data": "/v/data/my disk", "/v/own": "/v/own", "/v/dat": "", "/v/data/other": ""} {
		if got := mountWithin(info, dir); got != want {
			t.Errorf("%s: %q, want %q", dir, got, want)
		}
	}
}
