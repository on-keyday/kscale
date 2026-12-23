package dataplane

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	pb "github.com/on-keyday/kscale/protobuf/proto"
)

// bare is d with the digests of its contents instead of the contents.
func bare(d *pb.DesiredObject) *pb.DesiredObject {
	for _, f := range d.Files {
		f.Digest, f.Content = digestOf(string(f.Content)), nil
	}
	return d
}

func syncByDigest(t *testing.T, s *dpService, objs ...*pb.DesiredObject) []string {
	t.Helper()
	resp, err := s.SyncObjectsByDigest(t.Context(), &pb.DataplaneServiceSyncObjectsByDigestRequest{Objects: objs})
	if err != nil {
		t.Fatal(err)
	}
	return resp.Missing
}

// A set the node lacks a file of changes nothing: no slot is loaded or unloaded.
func TestSyncByDigestIsAllOrNothing(t *testing.T) {
	a, b := &fakeSlot{}, &fakeSlot{}
	s := newObjectService(t, &slotHooks{slots: map[string]ObjectSlot{"a": a, "b": b}})
	if missing := syncByDigest(t, s, obj("b", "main", "b.o", "B")); len(missing) != 0 {
		t.Fatalf("missing = %v", missing)
	}
	want := []string{digestOf("A"), digestOf("X")}
	slices.Sort(want)
	set := func() *pb.DesiredObject {
		return bare(obj("a", "main", "a.o", "A", "x", "x.o", "X", "y", "y.o", "X", "empty", "e.o", ""))
	}
	if missing := syncByDigest(t, s, set()); !slices.Equal(missing, want) {
		t.Fatalf("missing = %v, want %v", missing, want)
	}
	if len(a.loads) != 0 || b.unloads != 0 {
		t.Fatalf("a set with missing content was applied: %d loads, %d unloads", len(a.loads), b.unloads)
	}
	full := obj("a", "main", "a.o", "A", "x", "x.o", "X", "y", "y.o", "X", "empty", "e.o", "")
	if missing := syncByDigest(t, s, full); len(missing) != 0 {
		t.Fatalf("missing = %v", missing)
	}
	if missing := syncByDigest(t, s, set()); len(missing) != 0 || len(a.loads) != 1 || b.unloads != 1 {
		t.Fatalf("missing = %v, %d loads, %d unloads", missing, len(a.loads), b.unloads)
	}

	// SyncObjects has no way to answer what is missing: it refuses.
	if _, err := s.SyncObjects(t.Context(), syncReq(bare(obj("a", "main", "n.o", "N")))); err == nil || !strings.Contains(err.Error(), digestOf("N")) {
		t.Fatalf("SyncObjects without the content: %v", err)
	}
}

func TestSyncRefusesContentThatIsNotItsDigest(t *testing.T) {
	a := &fakeSlot{}
	s := newObjectService(t, &slotHooks{slots: map[string]ObjectSlot{"a": a}})
	for _, digest := range []string{digestOf("other"), "sha256:zz"} {
		d := obj("a", "main", "a.o", "A")
		d.Files[0].Digest = digest
		if _, err := s.SyncObjects(t.Context(), syncReq(d)); err == nil {
			t.Errorf("SyncObjects took content under the digest %s", digest)
		}
		if _, err := s.SyncObjectsByDigest(t.Context(), &pb.DataplaneServiceSyncObjectsByDigestRequest{Objects: []*pb.DesiredObject{d}}); err == nil {
			t.Errorf("SyncObjectsByDigest took content under the digest %s", digest)
		}
	}
	if len(a.loads) != 0 {
		t.Fatalf("%d loads", len(a.loads))
	}
}

// A file on disk whose content changed is as good as none.
func TestSyncByDigestDamagedFile(t *testing.T) {
	a := &fakeSlot{}
	s := newObjectService(t, &slotHooks{slots: map[string]ObjectSlot{"a": a}})
	syncByDigest(t, s, obj("a", "main", "a.o", "A"))
	path := filepath.Join(s.objects.dir, dirFiles(t, s.objects.dir)[0])
	if err := os.WriteFile(path, []byte("?"), 0o644); err != nil {
		t.Fatal(err)
	}
	if missing := syncByDigest(t, s, bare(obj("a", "main", "a.o", "A"))); !slices.Equal(missing, []string{digestOf("A")}) {
		t.Fatalf("missing = %v", missing)
	}
	syncByDigest(t, s, obj("a", "main", "a.o", "A"))
	if b, _ := os.ReadFile(path); string(b) != "A" || len(a.loads) != 1 {
		t.Fatalf("the file is %q after %d loads, want it repaired without a load", b, len(a.loads))
	}
}

// The trial starts when its set is loaded, not when the node says what it lacks. Once
// reverted, its files are gone, and a push of the attempt does not ask for them.
func TestSyncByDigestTrial(t *testing.T) {
	lb := &fakeSlot{}
	s, ft := newTrialService(t, map[string]ObjectSlot{"balancer": lb})
	syncByDigest(t, s, obj("balancer", "main", "lb.o", "LB1"))
	attempt := func() *pb.DesiredObject { return trialObj("balancer", "main", "lb.o", "LB2", "lb@2", time.Minute) }
	if missing := syncByDigest(t, s, bare(attempt())); len(missing) != 1 || len(ft.live()) != 0 || len(reportedTrials(t, s)) != 0 {
		t.Fatalf("missing = %v, timers %v, trials %v; want one missing and no trial", missing, ft.live(), reportedTrials(t, s))
	}
	if missing := syncByDigest(t, s, attempt()); len(missing) != 0 || len(ft.live()) != 1 {
		t.Fatalf("missing = %v, timers %v; want the trial armed", missing, ft.live())
	}
	if missing := syncByDigest(t, s, bare(attempt())); len(missing) != 0 || len(ft.live()) != 1 || len(lb.loads) != 2 {
		t.Fatalf("missing = %v, timers %v, %d loads after the same push again", missing, ft.live(), len(lb.loads))
	}
	ft.fire()
	if lastLoad(t, lb) != "LB1" || len(dirFiles(t, s.objects.dir)) != 1 {
		t.Fatalf("runs %q with files %v; want LB1 alone", lastLoad(t, lb), dirFiles(t, s.objects.dir))
	}
	_, err := s.SyncObjectsByDigest(t.Context(), &pb.DataplaneServiceSyncObjectsByDigestRequest{Objects: []*pb.DesiredObject{bare(attempt())}})
	if err == nil || !strings.Contains(err.Error(), "reverted") {
		t.Fatalf("the reverted attempt again: %v, want the revert reported", err)
	}
}

// Content for a slot the node does not have is not asked for: it would be on every push.
func TestSyncByDigestUnknownSlot(t *testing.T) {
	s := newObjectService(t, &nopHooks{})
	resp, err := s.SyncObjectsByDigest(t.Context(), &pb.DataplaneServiceSyncObjectsByDigestRequest{Objects: []*pb.DesiredObject{bare(obj("a", "main", "a.o", "A"))}})
	if err == nil || resp != nil {
		t.Fatalf("resp = %v, err = %v; want the slot refused", resp, err)
	}
}
