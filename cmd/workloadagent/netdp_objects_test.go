package main

import (
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/on-keyday/kscale/dataplane"
	pb "github.com/on-keyday/kscale/protobuf/proto"
)

// fakeLoader records what the datapath was asked to run; the content of each
// loaded file stands for the object.
type fakeLoader struct {
	loads   []string // content of each successfully loaded file, in order
	tries   int
	unloads int
	failOn  string // a load of this content fails
	running string // content of what runs ("" = nothing; "fence" after Unload)
}

func (f *fakeLoader) LoadObject(path string) error {
	f.tries++
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if string(b) == f.failOn {
		return errors.New("verifier says no")
	}
	f.loads = append(f.loads, string(b))
	f.running = string(b)
	return nil
}

func (f *fakeLoader) Unload() error {
	f.unloads++
	f.running = "fence"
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
