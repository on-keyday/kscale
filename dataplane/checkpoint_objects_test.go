package dataplane

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	pb "github.com/on-keyday/kscale/protobuf/proto"
)

// objHooks is a Restorable Hooks with one dp_object slot, "netdp".
type objHooks struct {
	restoreHooks
	slot  ObjectSlot
	omits RestoreOmits
}

func (h *objHooks) ObjectSlots() map[string]ObjectSlot { return map[string]ObjectSlot{"netdp": h.slot} }
func (h *objHooks) RestoreOmits() RestoreOmits         { return h.omits }

// objProcess is one agent process over f's directory, as Run builds it.
func (f *cpFixture) objProcess(h *objHooks) (*checkpoint, *dpService, *fakeTimers) {
	cp, s := f.process(h)
	s.objects = newAgentObjects(filepath.Join(f.dir, "objects"), h, slog.New(slog.DiscardHandler))
	s.objects.seed(cp.cur.Objects)
	ft := &fakeTimers{}
	s.objects.afterFunc = ft.afterFunc
	return cp, s, ft
}

func (f *cpFixture) restoreObjects(cp *checkpoint, s *dpService) bool {
	never := func() <-chan time.Time { return nil }
	ctx, cancel := context.WithTimeout(bg, 5*time.Second)
	defer cancel()
	return cp.waitAndRestore(ctx, fired(), never, week, func(ac *AppliedConfig) error {
		err := restoreOrder(bg, s.hooks, f.dir, s.objects, nil, ac)
		if err != nil {
			cancel() // one attempt: the test looks at what it did
		}
		return err
	})
}

func syncObjects(t *testing.T, s *dpService, objs ...*pb.DesiredObject) {
	t.Helper()
	if _, err := s.SyncObjects(bg, syncReq(objs...)); err != nil {
		t.Fatal(err)
	}
}

func mainObj(content string) *pb.DesiredObject { return obj("netdp", "main", "netdp.o", content) }

// recordedV1 leaves behind a process that ran v1 on a settled connection.
func (f *cpFixture) recordedV1(t *testing.T) {
	t.Helper()
	cp, s, _ := f.objProcess(&objHooks{slot: &fakeSlot{}})
	gen := cp.markConnected()
	bind(t, s, "eth1")
	syncObjects(t, s, mainObj("v1"))
	cp.settle(gen)
}

// loadedContents is what the slot loaded, in order.
func loadedContents(s *fakeSlot) []string {
	var out []string
	for _, l := range s.loads {
		out = append(out, l["main"])
	}
	return out
}

func wantLoads(t *testing.T, s *fakeSlot, want ...string) {
	t.Helper()
	if got := loadedContents(s); !reflect.DeepEqual(got, want) {
		t.Fatalf("loads = %q, want %q", got, want)
	}
}

// A node that restarts without the control plane loads the set it ran; what the
// control plane pushes later replaces it, and the same set again reloads nothing.
func TestRestoreLoadsTheRecordedObjects(t *testing.T) {
	f := newCPFixture(t)
	f.recordedV1(t)

	slot := &fakeSlot{}
	h := &objHooks{slot: slot}
	cp, s, _ := f.objProcess(h)
	if !f.restoreObjects(cp, s) {
		t.Fatal("not restored")
	}
	wantLoads(t, slot, "v1")
	if want := []string{"BindInterface eth1"}; !reflect.DeepEqual(h.calls, want) {
		t.Fatalf("hooks = %q, want %q", h.calls, want)
	}
	if items := s.objects.LoadedItems(); len(items) != 1 {
		t.Fatalf("reported %q", items)
	}

	gen := cp.markConnected()
	syncObjects(t, s, mainObj("v1"))
	wantLoads(t, slot, "v1")
	syncObjects(t, s, mainObj("v2"))
	wantLoads(t, slot, "v1", "v2")
	cp.settle(gen)

	slot = &fakeSlot{}
	cp, s, _ = f.objProcess(&objHooks{slot: slot})
	if !f.restoreObjects(cp, s) {
		t.Fatal("not restored")
	}
	wantLoads(t, slot, "v2")
}

// A slot the control plane stopped declaring is not restored, also when the
// declaration went before this process loaded anything.
func TestUndeclaredObjectsAreNotRestored(t *testing.T) {
	f := newCPFixture(t)
	f.recordedV1(t)
	cp, s, _ := f.objProcess(&objHooks{slot: &fakeSlot{}})
	cp.markConnected()
	syncObjects(t, s)
	if got := f.read(t).Objects; len(got) != 0 {
		t.Fatalf("recorded %+v after an empty sync", got)
	}
	if files := dirFiles(t, filepath.Join(f.dir, "objects")); len(files) != 0 {
		t.Fatalf("files left: %q", files)
	}
	slot := &fakeSlot{}
	cp, s, _ = f.objProcess(&objHooks{slot: slot})
	f.restoreObjects(cp, s)
	wantLoads(t, slot)
}

// A set on trial is recorded once it is confirmed, not before: until then a
// restart restores the last set that was in force. That holds for a trial that
// started after a restart too, when the slot had nothing loaded.
func TestTrialIsRecordedOnlyWhenConfirmed(t *testing.T) {
	f := newCPFixture(t)
	f.recordedV1(t)
	restored := func() []string {
		t.Helper()
		slot := &fakeSlot{}
		cp, s, _ := f.objProcess(&objHooks{slot: slot})
		if !f.restoreObjects(cp, s) {
			t.Fatal("not restored")
		}
		return loadedContents(slot)
	}

	slot := &fakeSlot{}
	cp, s, ft := f.objProcess(&objHooks{slot: slot})
	cp.markConnected()
	syncObjects(t, s, trialObj("netdp", "main", "netdp.o", "v2", "n@2", time.Minute))
	if got := restored(); !reflect.DeepEqual(got, []string{"v1"}) {
		t.Fatalf("restored %q during the trial, want v1", got)
	}
	ft.fire()
	// The slot had nothing loaded before the trial, but v1 was in force.
	wantLoads(t, slot, "v2", "v1")
	if slot.unloads != 0 {
		t.Fatal("the revert unloaded the slot")
	}
	if got := restored(); !reflect.DeepEqual(got, []string{"v1"}) {
		t.Fatalf("restored %q after the revert, want v1", got)
	}
	syncObjects(t, s, trialObj("netdp", "main", "netdp.o", "v2", "n@3", time.Minute))
	if _, err := s.ConfirmObject(bg, &pb.DataplaneServiceConfirmObjectRequest{Slot: "netdp", TrialId: "n@3"}); err != nil {
		t.Fatal(err)
	}
	if got := restored(); !reflect.DeepEqual(got, []string{"v2"}) {
		t.Fatalf("restored %q after the confirm, want v2", got)
	}
}

// A push the slot refuses, or no push at all on a connection that settles (the
// control plane could not build the set), keeps the record and its file.
func TestRecordedObjectsOutliveAFailedPush(t *testing.T) {
	f := newCPFixture(t)
	f.recordedV1(t)
	bad := &fakeSlot{loadErr: errors.New("verifier says no")}
	cp, s, _ := f.objProcess(&objHooks{slot: bad})
	gen := cp.markConnected()
	if _, err := s.SyncObjects(bg, syncReq(mainObj("bad"))); err == nil {
		t.Fatal("SyncObjects succeeded")
	}
	cp.settle(gen)

	cp, _, _ = f.objProcess(&objHooks{slot: &fakeSlot{}})
	cp.settle(cp.markConnected())

	slot := &fakeSlot{}
	cp, s, _ = f.objProcess(&objHooks{slot: slot})
	if !f.restoreObjects(cp, s) {
		t.Fatal("not restored")
	}
	wantLoads(t, slot, "v1")
}

// A file that is not what the control plane sent is not loaded.
func TestRestoreRefusesAChangedObjectFile(t *testing.T) {
	for name, damage := range map[string]func(string) error{
		"changed": func(p string) error { return os.WriteFile(p, []byte("other"), 0o644) },
		"empty":   func(p string) error { return os.Truncate(p, 0) },
		"missing": os.Remove,
	} {
		t.Run(name, func(t *testing.T) {
			f := newCPFixture(t)
			f.recordedV1(t)
			dir := filepath.Join(f.dir, "objects")
			files := dirFiles(t, dir)
			if len(files) != 1 {
				t.Fatalf("files = %q", files)
			}
			if err := damage(filepath.Join(dir, files[0])); err != nil {
				t.Fatal(err)
			}
			slot := &fakeSlot{}
			cp, s, _ := f.objProcess(&objHooks{slot: slot})
			if f.restoreObjects(cp, s) {
				t.Fatal("restored")
			}
			wantLoads(t, slot)
		})
	}
}

// A checkpoint whose object set names a path or lacks a digest is not used.
func TestCheckpointWithABadObjectSetIsRefused(t *testing.T) {
	for name, edit := range map[string][2]string{
		"path":      {`"name": "netdp.o"`, `"name": "../netdp.o"`},
		"no digest": {`"sha256": "`, `"sha256": "zz`},
		"no role":   {`"role": "main"`, `"role": ""`},
	} {
		t.Run(name, func(t *testing.T) {
			f := newCPFixture(t)
			f.recordedV1(t)
			data := f.raw(t)
			if !bytes.Contains(data, []byte(edit[0])) {
				t.Fatalf("%q not in the checkpoint", edit[0])
			}
			if err := os.WriteFile(f.path, bytes.Replace(data, []byte(edit[0]), []byte(edit[1]), 1), 0o600); err != nil {
				t.Fatal(err)
			}
			if ac, err := readCheckpoint(f.path, "test"); err == nil {
				t.Fatalf("accepted %+v", ac.Objects)
			}
		})
	}
}

// pinnedSlot runs what an earlier process left pinned.
type pinnedSlot struct{ fakeSlot }

func (*pinnedSlot) Adopted() bool { return true }

// Objects taken over from an earlier run never stopped: nothing is loaded over
// them.
func TestRestoreLeavesAnAdoptedSlotAlone(t *testing.T) {
	f := newCPFixture(t)
	f.recordedV1(t)
	slot := &pinnedSlot{}
	cp, s, _ := f.objProcess(&objHooks{slot: slot})
	if !f.restoreObjects(cp, s) {
		t.Fatal("not restored")
	}
	wantLoads(t, &slot.fakeSlot)
	if slot.unloads != 0 {
		t.Fatal("unloaded")
	}
}

// Pushes an agent has no use for reach its Hooks but not its checkpoint, and a
// Start does not keep it from restoring.
func TestRestoreOmits(t *testing.T) {
	f := newCPFixture(t)
	f.recordedV1(t)
	slot := &fakeSlot{}
	h := &objHooks{slot: slot, omits: RestoreOmits{Secret: true, Run: true}}
	cp, s, _ := f.objProcess(h)
	gen := cp.markConnected()
	if _, err := s.SyncSecret(bg, &pb.DataplaneServiceSyncSecretRequest{SharedSecret: []byte("s3cret")}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.StartDataplane(bg, nil); err != nil {
		t.Fatal(err)
	}
	bind(t, s, "eth2")
	cp.markDisconnected(gen)
	if got := strings.Join(h.calls, ","); got != "SyncSecret 0 s3cret false,Start,BindInterface eth2" {
		t.Fatalf("hooks = %q", got)
	}
	if got := f.read(t); len(got.Secrets) != 0 || got.Run != "" || *got.Interface != "eth2" {
		t.Fatalf("recorded %+v", got)
	}
	if !f.restoreObjects(cp, s) {
		t.Fatal("not restored after the connection dropped")
	}
	wantLoads(t, slot, "v1")
}

// Run's startup wiring: the recorded objects are known to the manager at once,
// loaded when the restore is due, and Restored is called after that.
func TestStartCheckpointRestoresObjects(t *testing.T) {
	f := newCPFixture(t)
	f.clock.t = time.Now()
	f.recordedV1(t)
	ctx, cancel := context.WithCancel(bg)
	defer cancel()
	slot := &fakeSlot{}
	h := &objHooks{slot: slot}
	logger := slog.New(slog.DiscardHandler)
	restored := make(chan struct{})
	objects := newAgentObjects(filepath.Join(f.dir, "objects"), h, logger)
	cfg := Config{DataDir: f.dir, App: "test", Hooks: h,
		Restore: RestoreConfig{After: time.Millisecond, MaxAge: time.Hour, Restored: func() { close(restored) }}}
	if startCheckpoint(ctx, cfg, f.dir, objects, logger) == nil {
		t.Fatal("no checkpoint")
	}
	if len(objects.Recorded()) != 1 {
		t.Fatal("the manager does not know the recorded set")
	}
	select {
	case <-restored:
	case <-time.After(10 * time.Second):
		t.Fatal("not restored")
	}
	wantLoads(t, slot, "v1")
}

// A control plane and an agent that both restarted: the confirmed set comes as a
// trial again, and needs no second confirm.
func TestTrialOfTheRecordedSetIsConfirmedAtOnce(t *testing.T) {
	f := newCPFixture(t)
	f.recordedV1(t)
	slot := &fakeSlot{}
	cp, s, ft := f.objProcess(&objHooks{slot: slot})
	cp.markConnected()
	syncObjects(t, s, trialObj("netdp", "main", "netdp.o", "v1", "n@1", time.Minute))
	ft.fire()
	wantLoads(t, slot, "v1")
	if slot.unloads != 0 || s.objects.ConfirmedTrials()["netdp"] != "n@1" {
		t.Fatalf("unloads %d, confirmed %v", slot.unloads, s.objects.ConfirmedTrials())
	}
}

// While the checkpoint on disk still names the old set (its write failed), the
// old set's file stays, so a restart can load it.
func TestObjectFilesStayWhileTheCheckpointNamesThem(t *testing.T) {
	f := newCPFixture(t)
	f.recordedV1(t)
	cp, s, _ := f.objProcess(&objHooks{slot: &fakeSlot{}})
	cp.markConnected()
	path := cp.path
	cp.path = filepath.Join(f.dir, "missing", "applied.json") // the write fails
	syncObjects(t, s, mainObj("v2"))

	slot := &fakeSlot{}
	cp2, s2, _ := f.objProcess(&objHooks{slot: slot})
	if !f.restoreObjects(cp2, s2) {
		t.Fatal("not restored")
	}
	wantLoads(t, slot, "v1")

	cp.path = path
	syncObjects(t, s, mainObj("v2")) // the write is tried again and works
	if files := dirFiles(t, filepath.Join(f.dir, "objects")); len(files) != 1 || f.read(t).Objects[0].Files[0].SHA256[:16] != files[0][:16] {
		t.Fatalf("files %q", files)
	}
}
