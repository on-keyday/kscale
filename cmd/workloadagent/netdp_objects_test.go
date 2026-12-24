package main

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/on-keyday/kscale/dataplane"
	"github.com/on-keyday/kscale/internal/ebpfobj"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	"github.com/on-keyday/kscale/workload/netdp"
)

// fakeLoader records what the datapath was asked to run; the content of each
// loaded file stands for the object.
type fakeLoader struct {
	loads   []string // content of each successfully loaded file, in order
	tries   int
	unloads int
	failOn  string // a load of this content fails
	failErr error  // with this (nil: a refusal that is the object's own)
	running string // content of what runs ("" = nothing; "fence" after Unload)

	embedded string // content of the embedded object ("" = none)
	path     string // of the loaded object
	undriven bool   // an earlier agent's datapath runs that this one cannot read
	unknown  []string
	noPods   bool  // the node's pods are not known yet
	embErr   error // LoadEmbedded fails with it
}

func (f *fakeLoader) UnknownMaps() []string {
	if !f.undriven {
		return nil
	}
	return f.unknown
}
func (f *fakeLoader) EndpointsKnown() bool { return !f.noPods }

func (f *fakeLoader) LoadEmbedded() error {
	if f.embedded == "" {
		return netdp.ErrNoEmbeddedObject
	}
	if f.embErr != nil {
		return f.embErr
	}
	f.running, f.path, f.undriven = f.embedded, "embedded:netdp.o", false
	return nil
}

func (f *fakeLoader) LoadedObject() (string, string) {
	if f.path == "" {
		return "", ""
	}
	return f.path, fmt.Sprintf("%x", sha256.Sum256([]byte(f.running)))
}

func (f *fakeLoader) Undriven() bool { return f.undriven }
func (f *fakeLoader) Adopted() bool  { return f.undriven || strings.HasPrefix(f.path, "pinned:") }

func (f *fakeLoader) LoadObject(path string) error {
	f.tries++
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if string(b) == f.failOn {
		if f.failErr != nil {
			return f.failErr
		}
		return &ebpfobj.Error{Err: errors.New("verifier says no")}
	}
	f.loads = append(f.loads, string(b))
	f.running, f.path, f.undriven = string(b), path, false
	return nil
}

func (f *fakeLoader) Unload() error {
	f.unloads++
	f.running, f.path, f.undriven = "fence", "", false
	return nil
}

type slotFixture struct {
	dp      *fakeLoader
	objects *netdpObjects
	mgr     *dataplane.ObjectManager
	objDir  string // the dp_object store
	fileDir string // the node_file store (workload_netdp_object)
}

func newSlotFixture(t *testing.T) *slotFixture {
	t.Helper()
	logger := slog.New(slog.DiscardHandler)
	f := &slotFixture{dp: &fakeLoader{}, objDir: filepath.Join(t.TempDir(), "dp_objects"), fileDir: t.TempDir()}
	f.objects = &netdpObjects{dp: f.dp, fileDir: f.fileDir, logger: logger}
	hooks := &workloadHooks{objects: f.objects}
	f.mgr = dataplane.NewObjectManager(f.objDir, hooks.ObjectSlots(), logger)
	return f
}

func netdpSet(name, content string) []*pb.DesiredObject {
	return []*pb.DesiredObject{{Slot: "netdp", Files: []*pb.ObjectFile{{Role: "main", Name: name, Content: []byte(content)}}}}
}

// nodeFile puts a workload_netdp_object file into the node file store, as
// node_file would.
func (f *slotFixture) nodeFile(t *testing.T, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(f.fileDir, name), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func (f *slotFixture) storeFiles(t *testing.T) []string {
	t.Helper()
	entries, err := os.ReadDir(f.objDir)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

func TestNetdpSlotLoadsOnlyChangedContent(t *testing.T) {
	f := newSlotFixture(t)
	if err := f.mgr.Sync(netdpSet("netdp.o", "v1")); err != nil {
		t.Fatal(err)
	}
	if err := f.mgr.Sync(netdpSet("netdp.o", "v1")); err != nil {
		t.Fatal(err)
	}
	if f.dp.tries != 1 {
		t.Fatalf("LoadObject called %d times for the same set twice, want 1", f.dp.tries)
	}
	if err := f.mgr.Sync(netdpSet("netdp-v2.o", "v2")); err != nil {
		t.Fatal(err)
	}
	if strings.Join(f.dp.loads, ",") != "v1,v2" || f.dp.running != "v2" {
		t.Fatalf("loads = %v, running %q; want v1,v2 / v2", f.dp.loads, f.dp.running)
	}
	// The replaced object's file is collected; the running one stays.
	if files := f.storeFiles(t); len(files) != 1 || !strings.HasSuffix(files[0], "-netdp-v2.o") {
		t.Fatalf("store = %v, want only the running netdp-v2.o", files)
	}
}

func TestNetdpSlotFailedLoadKeepsTheOldObject(t *testing.T) {
	f := newSlotFixture(t)
	if err := f.mgr.Sync(netdpSet("netdp.o", "v1")); err != nil {
		t.Fatal(err)
	}
	f.dp.failOn = "bad"
	if err := f.mgr.Sync(netdpSet("netdp-bad.o", "bad")); err == nil {
		t.Fatal("Sync of an object that fails to load: want an error")
	}
	if f.dp.running != "v1" || f.dp.unloads != 0 {
		t.Fatalf("running %q (unloads %d), want v1 still running", f.dp.running, f.dp.unloads)
	}
	if items := f.mgr.LoadedItems(); len(items) != 1 || !strings.HasPrefix(items[0], "netdp/main=netdp.o@") {
		t.Fatalf("reported %v, want the old netdp.o", items)
	}
	if files := f.storeFiles(t); len(files) != 1 || !strings.HasSuffix(files[0], "-netdp.o") {
		t.Fatalf("store = %v, want the running netdp.o kept and the failed file collected", files)
	}
}

func TestNetdpSlotTakesOnlyRoleMain(t *testing.T) {
	f := newSlotFixture(t)
	set := []*pb.DesiredObject{{Slot: "netdp", Files: []*pb.ObjectFile{{Role: "primary", Name: "netdp.o", Content: []byte("v1")}}}}
	if err := f.mgr.Sync(set); err == nil || !strings.Contains(err.Error(), `"main"`) {
		t.Fatalf("Sync with role primary = %v, want an error naming role main", err)
	}
	if f.dp.tries != 0 {
		t.Fatal("loaded a set without role main")
	}
}

// No dp_object declares slot netdp any more: the datapath is fenced (Unload),
// not left running the old object and not detached; the object's file goes.
func TestNetdpSlotUnloadFences(t *testing.T) {
	f := newSlotFixture(t)
	if err := f.mgr.Sync(netdpSet("netdp.o", "v1")); err != nil {
		t.Fatal(err)
	}
	if err := f.mgr.Sync(nil); err != nil {
		t.Fatal(err)
	}
	if f.dp.unloads != 1 || f.dp.running != "fence" {
		t.Fatalf("unloads %d, running %q; want 1 / fence", f.dp.unloads, f.dp.running)
	}
	if files := f.storeFiles(t); len(files) != 0 {
		t.Fatalf("store = %v, want empty after unload", files)
	}
	if items := f.mgr.LoadedItems(); len(items) != 0 {
		t.Fatalf("reported %v after unload", items)
	}
}

// Migration: with both declared for the node, dp_object wins whichever arrives
// first, and workload_netdp_object (also a late node_file delivery) is ignored.
func TestDpObjectWinsOverWorkloadNetdpObject(t *testing.T) {
	t.Run("workload_netdp_object first", func(t *testing.T) {
		f := newSlotFixture(t)
		f.nodeFile(t, "legacy.o", "legacy")
		if err := f.objects.set("legacy.o"); err != nil {
			t.Fatal(err)
		}
		if f.dp.running != "legacy" {
			t.Fatalf("running %q, want legacy before any dp_object", f.dp.running)
		}
		if err := f.mgr.Sync(netdpSet("netdp.o", "dp")); err != nil {
			t.Fatal(err)
		}
		if f.dp.running != "dp" {
			t.Fatalf("running %q, want the dp_object's", f.dp.running)
		}
		f.nodeFile(t, "legacy.o", "legacy2")
		f.objects.fileReceived("legacy.o")
		if err := f.objects.set("legacy.o"); err != nil {
			t.Fatal(err)
		}
		if f.dp.running != "dp" {
			t.Fatalf("running %q after workload_netdp_object re-sent, want dp", f.dp.running)
		}
	})
	t.Run("dp_object first", func(t *testing.T) {
		f := newSlotFixture(t)
		if err := f.mgr.Sync(netdpSet("netdp.o", "dp")); err != nil {
			t.Fatal(err)
		}
		f.nodeFile(t, "legacy.o", "legacy")
		if err := f.objects.set("legacy.o"); err != nil {
			t.Fatal(err)
		}
		f.objects.fileReceived("legacy.o")
		if f.dp.tries != 1 || f.dp.running != "dp" {
			t.Fatalf("tries %d, running %q; want workload_netdp_object ignored", f.dp.tries, f.dp.running)
		}
	})
}

// A file that arrives under the running name and fails to load is tried again by the
// next push of the selection: the control plane does not send an unchanged file again.
func TestWorkloadNetdpObjectRetriesAFailedArrival(t *testing.T) {
	f := newSlotFixture(t)
	f.nodeFile(t, "netdp.o", "v1")
	if err := f.objects.set("netdp.o"); err != nil {
		t.Fatal(err)
	}
	f.nodeFile(t, "netdp.o", "v2")
	f.dp.failOn = "v2"
	f.objects.fileReceived("netdp.o")
	if err := f.objects.set("netdp.o"); err == nil {
		t.Fatal("the push of a selection that does not load: want an error")
	}
	if f.dp.running != "v1" {
		t.Fatalf("running %q, want v1 kept", f.dp.running)
	}
	f.dp.failOn = ""
	if err := f.objects.set("netdp.o"); err != nil {
		t.Fatal(err)
	}
	if f.dp.running != "v2" {
		t.Fatalf("running %q, want v2", f.dp.running)
	}
}

// After dp_object stops declaring the slot the node is fenced; a
// workload_netdp_object push that arrives after that loads again (it is the
// lower-precedence source, not a forbidden one).
func TestWorkloadNetdpObjectLoadsAgainAfterUnload(t *testing.T) {
	f := newSlotFixture(t)
	f.nodeFile(t, "legacy.o", "legacy")
	if err := f.mgr.Sync(netdpSet("netdp.o", "dp")); err != nil {
		t.Fatal(err)
	}
	if err := f.objects.set("legacy.o"); err != nil {
		t.Fatal(err)
	}
	if err := f.mgr.Sync(nil); err != nil {
		t.Fatal(err)
	}
	if f.dp.running != "fence" {
		t.Fatalf("running %q, want fence (the remembered workload_netdp_object name is not reloaded)", f.dp.running)
	}
	if err := f.objects.set("legacy.o"); err != nil {
		t.Fatal(err)
	}
	if f.dp.running != "legacy" {
		t.Fatalf("running %q after the push, want legacy", f.dp.running)
	}
}

// --netdp-obj is the lowest precedence: the boot object runs until a
// control-plane source replaces it (workload_netdp_object, then dp_object).
func TestBootObjectIsReplacedByDpObject(t *testing.T) {
	f := newSlotFixture(t)
	boot := filepath.Join(t.TempDir(), "boot.o")
	if err := os.WriteFile(boot, []byte("boot"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := f.objects.boot(boot); err != nil {
		t.Fatal(err)
	}
	if f.dp.running != "boot" {
		t.Fatalf("running %q, want the boot object", f.dp.running)
	}
	f.nodeFile(t, "legacy.o", "legacy")
	if err := f.objects.set("legacy.o"); err != nil {
		t.Fatal(err)
	}
	if f.dp.running != "legacy" {
		t.Fatalf("running %q, want workload_netdp_object over the boot object", f.dp.running)
	}
	if err := f.mgr.Sync(netdpSet("netdp.o", "dp")); err != nil {
		t.Fatal(err)
	}
	if f.dp.running != "dp" {
		t.Fatalf("running %q, want the dp_object's", f.dp.running)
	}
}

// A node whose selected object cannot run gets the embedded one; the control plane still
// hears of the refusal, and the selection replaces the stand-in once it loads.
func TestEmbeddedStandsInForARefusedObject(t *testing.T) {
	for _, undriven := range []bool{false, true} { // true: a pinned datapath this agent cannot read
		f := newSlotFixture(t)
		f.dp.embedded, f.dp.failOn, f.dp.undriven = "own", "old", undriven
		if err := f.mgr.Sync(netdpSet("netdp.o", "old")); err == nil || !strings.Contains(err.Error(), "verifier says no") {
			t.Fatalf("Sync = %v, want the refusal", err)
		}
		if f.dp.running != "own" {
			t.Fatalf("running %q, want the embedded object", f.dp.running)
		}
		st := f.objects.localStatus()
		if st.AppStatus != "Running" || len(st.LoadedObjects) != 1 || !strings.HasPrefix(st.LoadedObjects[0], "netdp/main=embedded:netdp.o@sha256:") ||
			len(st.RefusedObjects) != 1 || !strings.HasPrefix(st.RefusedObjects[0], "netdp: netdp.o: ") ||
			!strings.HasSuffix(st.RefusedObjects[0], fmt.Sprintf(" (netdp.o@sha256:%x)", sha256.Sum256([]byte("old")))[:len(" (netdp.o@sha256:")+12]+")") || st.Error != "" {
			t.Fatalf("status %+v", st)
		}
		if e := f.objects.loadedStat(); e == nil || e.DpObject.LoadedObjects.Items[0] != st.LoadedObjects[0] {
			t.Fatalf("stat %+v, want the embedded object as loaded", e)
		}
		// Every push tries the selection again.
		tries := f.dp.tries
		if err := f.mgr.Sync(netdpSet("netdp.o", "old")); err == nil || f.dp.tries != tries+1 || f.dp.running != "own" {
			t.Fatalf("second push: %v, %d tries, running %q", err, f.dp.tries-tries, f.dp.running)
		}
		if err := f.mgr.Sync(netdpSet("netdp.o", "new")); err != nil {
			t.Fatal(err)
		}
		st = f.objects.localStatus()
		if f.dp.running != "new" || len(st.RefusedObjects) != 0 || !strings.HasPrefix(st.LoadedObjects[0], "netdp/main=netdp.o@sha256:") || f.objects.loadedStat() != nil {
			t.Fatalf("running %q, status %+v", f.dp.running, st)
		}
	}
}

// While the embedded object stands in, the error of every push whose object does not load
// ends with the words that release tooling looks for (standInError): of both sources, of a
// repeated push, and of one that fails for another reason than the object. While a selected
// object runs, it does not.
func TestEveryRefusalSaysWhatStandsIn(t *testing.T) {
	const ending = "(the object embedded in the agent runs instead)"
	f := newSlotFixture(t)
	f.dp.embedded, f.dp.failOn = "own", "old"
	f.nodeFile(t, "netdp.o", "old")
	slot := func() error { return f.mgr.Sync(netdpSet("netdp.o", "old")) }
	legacy := func() error { return f.objects.set("netdp.o") }
	for i, push := range []func() error{legacy, legacy, slot, slot, legacy} {
		if err := push(); err == nil || !strings.HasSuffix(err.Error(), ending) {
			t.Fatalf("push %d: %v", i, err)
		}
	}
	f.dp.failErr = errors.New("no memory")
	for i, push := range []func() error{legacy, slot} {
		if err := push(); err == nil || !strings.HasSuffix(err.Error(), ending) || !strings.Contains(err.Error(), "no memory") {
			t.Fatalf("passing failure %d: %v", i, err)
		}
	}

	f = newSlotFixture(t) // a selected object runs on
	f.dp.embedded, f.dp.failOn = "own", "old"
	if err := f.mgr.Sync(netdpSet("netdp.o", "good")); err != nil {
		t.Fatal(err)
	}
	if err := f.mgr.Sync(netdpSet("netdp.o", "old")); err == nil || strings.Contains(err.Error(), "runs instead") {
		t.Fatalf("while a selected object runs: %v", err)
	}
}

// The embedded object does not outlive the declaration it stands in for.
func TestStandInIsUnloadedWithTheSlot(t *testing.T) {
	f := newSlotFixture(t)
	f.dp.embedded, f.dp.failOn = "own", "old"
	if err := f.mgr.Sync(netdpSet("netdp.o", "old")); err == nil {
		t.Fatal("no error")
	}
	if err := f.mgr.Sync(nil); err != nil {
		t.Fatal(err)
	}
	if st := f.objects.localStatus(); f.dp.running != "fence" || st.AppStatus != "Stopped" || len(st.RefusedObjects) != 0 || st.Error != "" {
		t.Fatalf("running %q, status %+v; want fenced", f.dp.running, st)
	}
}

// One that stands in for a workload_netdp_object is not the slot's: the empty dp_object
// set, which every connect brings, leaves it.
func TestStandInForWorkloadNetdpObject(t *testing.T) {
	f := newSlotFixture(t)
	f.dp.embedded, f.dp.failOn = "own", "old"
	f.nodeFile(t, "netdp.o", "old")
	if err := f.objects.set("netdp.o"); err == nil {
		t.Fatal("no error")
	}
	if err := f.mgr.Sync(nil); err != nil {
		t.Fatal(err)
	}
	if f.dp.running != "own" {
		t.Fatalf("running %q, want the embedded object", f.dp.running)
	}
	if (netdpSlot{f.objects}).Adopted() {
		t.Fatal("reported as the slot's: a recorded dp_object would not be restored over it")
	}
}

// Nor does that set fence a node that runs what an earlier agent pinned while its
// workload_netdp_object is refused.
func TestPinnedStaysWhileWorkloadNetdpObjectIsRefused(t *testing.T) {
	f := newSlotFixture(t)
	f.dp.embedded, f.dp.failOn, f.dp.running, f.dp.path = "own", "old", "pinned", "pinned:/x"
	f.nodeFile(t, "netdp.o", "old")
	if err := f.objects.set("netdp.o"); err == nil {
		t.Fatal("no error")
	}
	if err := f.mgr.Sync(nil); err != nil {
		t.Fatal(err)
	}
	if st := f.objects.localStatus(); f.dp.running != "pinned" || len(st.RefusedObjects) != 1 {
		t.Fatalf("running %q, status %+v; want what was pinned", f.dp.running, st)
	}
	// A refused object of the slot itself does not keep it.
	if err := f.mgr.Sync(netdpSet("netdp.o", "old")); err == nil {
		t.Fatal("no error")
	}
	if err := f.mgr.Sync(nil); err != nil || f.dp.running != "fence" {
		t.Fatalf("%v, running %q; want fenced", err, f.dp.running)
	}
}

// An agent rolled back under a newer datapath: that one runs until the node's pods are
// known, and what ends with it is told, by every push.
func TestStandInForANewerDatapath(t *testing.T) {
	f := newSlotFixture(t)
	f.dp.embedded, f.dp.failOn, f.dp.undriven = "own", "new", true
	f.dp.running, f.dp.unknown, f.dp.noPods = "pinned", []string{"netdp_future"}, true
	f.objects.endpointsSet() // nothing waits yet
	if err := f.mgr.Sync(netdpSet("netdp.o", "new")); err == nil || !strings.Contains(err.Error(), "runs on") {
		t.Fatalf("Sync = %v", err)
	}
	f.objects.endpointsSet()
	if st := f.objects.localStatus(); f.dp.running != "pinned" || st.Degraded == "" || st.Error == "" {
		t.Fatalf("running %q, status %+v; want the pinned datapath kept", f.dp.running, st)
	}
	// A failure that may pass, of another push or of the embedded object, ends no wait.
	f.dp.failErr = errors.New("no memory")
	if err := f.mgr.Sync(netdpSet("netdp.o", "new")); err == nil {
		t.Fatal("no error")
	}
	f.dp.noPods, f.dp.embErr = false, errors.New("no memory")
	f.objects.endpointsSet()
	if f.dp.running != "pinned" {
		t.Fatalf("running %q", f.dp.running)
	}
	f.dp.failErr, f.dp.embErr = nil, nil
	f.objects.endpointsSet()
	if st := f.objects.localStatus(); f.dp.running != "own" || len(st.RefusedObjects) != 1 || !strings.Contains(st.RefusedObjects[0], "netdp_future") {
		t.Fatalf("running %q, status %+v", f.dp.running, st)
	}
	if err := f.mgr.Sync(netdpSet("netdp.o", "new")); err == nil || !strings.Contains(err.Error(), "netdp_future is not enforced") {
		t.Fatalf("the next push: %v", err)
	}
	if err := f.mgr.Sync(netdpSet("netdp.o", "fixed")); err != nil {
		t.Fatal(err)
	}
	if st := f.objects.localStatus(); f.dp.running != "fixed" || len(st.RefusedObjects) != 0 {
		t.Fatalf("running %q, status %+v", f.dp.running, st)
	}
}

// A selection that loads, or is withdrawn, while the embedded object waits leaves nothing
// for endpointsSet to do.
func TestStandInNoLongerDue(t *testing.T) {
	for _, next := range [][]*pb.DesiredObject{netdpSet("netdp.o", "good"), nil} {
		f := newSlotFixture(t)
		f.dp.embedded, f.dp.failOn, f.dp.undriven, f.dp.noPods = "own", "bad", true, true
		if err := f.mgr.Sync(netdpSet("netdp.o", "bad")); err == nil {
			t.Fatal("no error")
		}
		if err := f.mgr.Sync(next); err != nil {
			t.Fatal(err)
		}
		was := f.dp.running
		f.dp.noPods = false
		f.objects.endpointsSet()
		if f.dp.running != was || was == "own" {
			t.Fatalf("running %q, then %q", was, f.dp.running)
		}
	}
}

// The empty dp_object set does not mention a workload_netdp_object. One that overtakes its
// push must not fence what an earlier agent left running.
func TestEmptySetBeforeWorkloadNetdpObject(t *testing.T) {
	type fixture struct {
		*slotFixture
		expire  func() // runs the last wait out
		waits   int
		stopped int
	}
	start := func(t *testing.T) *fixture {
		f := &fixture{slotFixture: newSlotFixture(t)}
		f.dp.running, f.dp.path = "pinned", "pinned:/x"
		f.objects.afterFunc = func(d time.Duration, fn func()) func() bool {
			// 10 minutes is written rather than legacyGrace: an agent that waits no time at
			// all, and fences what an earlier agent left running at once, is a bug to catch.
			if d != 10*time.Minute {
				t.Errorf("the wait is for %v, want 10m", d)
			}
			f.waits++
			f.expire = fn
			return func() bool { f.stopped++; return true }
		}
		for range 2 { // the second begins no second wait
			if err := f.mgr.Sync(nil); err != nil {
				t.Fatal(err)
			}
		}
		if f.dp.running != "pinned" || f.waits != 1 {
			t.Fatalf("running %q, %d waits; want what was pinned, and one", f.dp.running, f.waits)
		}
		return f
	}
	want := func(t *testing.T, f *fixture, running string) {
		t.Helper()
		if f.dp.running != running {
			t.Fatalf("running %q, want %q", f.dp.running, running)
		}
	}
	t.Run("it arrives", func(t *testing.T) {
		f := start(t)
		f.nodeFile(t, "netdp.o", "v1")
		if err := f.objects.set("netdp.o"); err != nil {
			t.Fatal(err)
		}
		f.expire()
		want(t, f, "v1")
	})
	t.Run("it is refused", func(t *testing.T) {
		f := start(t)
		f.dp.failOn = "v1"
		f.nodeFile(t, "netdp.o", "v1")
		if err := f.objects.set("netdp.o"); err == nil {
			t.Fatal("no error")
		}
		f.expire()
		if err := f.mgr.Sync(nil); err != nil {
			t.Fatal(err)
		}
		want(t, f, "pinned")
	})
	t.Run("its file is still to come", func(t *testing.T) {
		f := start(t)
		if err := f.objects.set("netdp.o"); err != nil {
			t.Fatal(err)
		}
		f.expire()
		if err := f.mgr.Sync(nil); err != nil {
			t.Fatal(err)
		}
		want(t, f, "pinned")
		f.nodeFile(t, "netdp.o", "v1")
		f.objects.fileReceived("netdp.o")
		want(t, f, "v1")
	})
	t.Run("there is none", func(t *testing.T) {
		f := start(t)
		f.expire()
		want(t, f, "fence")
	})
	t.Run("a dp_object is declared", func(t *testing.T) {
		f := start(t)
		f.dp.failOn = "bad" // refused: what was pinned runs on, and is declared
		if err := f.mgr.Sync(netdpSet("netdp.o", "bad")); err == nil {
			t.Fatal("no error")
		}
		if f.stopped != 1 {
			t.Fatalf("%d waits stopped, want 1", f.stopped)
		}
		f.expire() // had fired already
		want(t, f, "pinned")
		if err := f.mgr.Sync(nil); err != nil {
			t.Fatal(err)
		}
		want(t, f, "fence")
	})
}

func TestNothingStandsIn(t *testing.T) {
	t.Run("while a selected object runs", func(t *testing.T) {
		f := newSlotFixture(t)
		f.dp.embedded, f.dp.failOn = "own", "bad"
		if err := f.mgr.Sync(netdpSet("netdp.o", "v1")); err != nil {
			t.Fatal(err)
		}
		if err := f.mgr.Sync(netdpSet("netdp.o", "bad")); err == nil {
			t.Fatal("no error")
		}
		// Declared as before again: dp_object does not load what it already runs.
		if err := f.mgr.Sync(netdpSet("netdp.o", "v1")); err != nil {
			t.Fatal(err)
		}
		if st := f.objects.localStatus(); f.dp.running != "v1" || len(st.RefusedObjects) != 0 {
			t.Fatalf("running %q, status %+v", f.dp.running, st)
		}
	})
	t.Run("for a failure that is not the object's", func(t *testing.T) {
		f := newSlotFixture(t)
		f.dp.embedded, f.dp.failOn, f.dp.failErr = "own", "v1", errors.New("no memory")
		if err := f.mgr.Sync(netdpSet("netdp.o", "v1")); err == nil {
			t.Fatal("no error")
		}
		if st := f.objects.localStatus(); f.dp.running != "" || st.AppStatus != "Stopped" || !strings.Contains(st.Error, "no memory") {
			t.Fatalf("running %q, status %+v", f.dp.running, st)
		}
	})
	t.Run("in a binary without one", func(t *testing.T) {
		f := newSlotFixture(t)
		f.dp.failOn, f.dp.undriven = "old", true
		if err := f.mgr.Sync(netdpSet("netdp.o", "old")); !errors.Is(err, netdp.ErrNoEmbeddedObject) || !strings.Contains(err.Error(), "verifier says no") {
			t.Fatalf("Sync = %v", err)
		}
		if st := f.objects.localStatus(); st.AppStatus != "Stopped" || st.Degraded == "" || st.Error == "" {
			t.Fatalf("status %+v", st)
		}
	})
}

// What another source than dp_object loaded is in the stats too, and the error of a refused
// replacement names the content that was refused while the old one runs on.
func TestStatsNameTheObjectOfEverySource(t *testing.T) {
	item := func(content string) string {
		return fmt.Sprintf("legacy.o@sha256:%x", sha256.Sum256([]byte(content)))[:len("legacy.o@sha256:")+12]
	}
	f := newSlotFixture(t)
	if st := f.objects.loadedStat(); st != nil {
		t.Fatalf("nothing runs: %+v", st)
	}
	f.nodeFile(t, "legacy.o", "v1")
	if err := f.objects.set("legacy.o"); err != nil {
		t.Fatal(err)
	}
	f.dp.failOn = "v2"
	if err := f.mgr.Sync(netdpSet("legacy.o", "v2")); err == nil || !strings.Contains(err.Error(), item("v2")) {
		t.Fatalf("Sync = %v, want an error that names %s", err, item("v2"))
	}
	if st := f.objects.loadedStat(); st == nil || st.DpObject.LoadedObjects.Items[0] != "netdp/main="+item("v1") {
		t.Fatalf("stat %+v, want %s", st, item("v1"))
	}
}
