package control

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/on-keyday/kscale/consts"

	"github.com/on-keyday/kscale/l4lb/l4lbdrv"
	pbstat "github.com/on-keyday/kscale/protobuf/proto/stat"
)

// countingFactory builds stub drivers and counts how many it built and how many
// of them were closed (detached) or released (handed over) — a build after start
// is an XDP program swap on a real host. A build whose object file starts with
// "bad" fails, as a verifier-rejected object does.
type countingFactory struct {
	builds, closes, releases int
	drivers                  []*countingDriver // every driver built, in order
	prevs                    []Driver          // the prev each build was given
}

type countingDriver struct {
	StubDriver
	f                  *countingFactory
	closed, released   int
	vipCalls, dstCalls int
}

func (d *countingDriver) Close() error   { d.f.closes++; d.closed++; return nil }
func (d *countingDriver) Release() error { d.f.releases++; d.released++; return nil }
func (d *countingDriver) UpdateVIP(vip netip.Addr, icmpEcho bool) error {
	d.vipCalls++
	return nil
}
func (d *countingDriver) UpdateDestinations(l4lbdrv.DestinationEntries) error {
	d.dstCalls++
	return nil
}

func (f *countingFactory) factory(fix *l4lbdrv.FixedConfig, _ *l4lbdrv.DynamicConfig, prev Driver) (Driver, error) {
	f.prevs = append(f.prevs, prev)
	if b, err := os.ReadFile(fix.BinPath); err == nil && strings.HasPrefix(string(b), "bad") {
		return nil, errors.New("verifier rejected the object")
	}
	f.builds++
	d := &countingDriver{StubDriver: StubDriver{logger: slog.New(slog.NewTextHandler(io.Discard, nil))}, f: f}
	f.drivers = append(f.drivers, d)
	return d, nil
}

func writeObj(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestSetBalancerObjectIdempotent: re-pushing the objects the driver already runs
// (what every reconnect does) must not rebuild it; a changed path or changed file
// content must.
func TestSetBalancerObjectIdempotent(t *testing.T) {
	dir := t.TempDir()
	lb, crypto := filepath.Join(dir, "lb.o"), filepath.Join(dir, "init_crypto.o")
	writeObj(t, lb, "lb-v1")
	writeObj(t, crypto, "crypto-v1")

	f := &countingFactory{}
	c := New(&l4lbdrv.FixedConfig{}, f.factory, nil)
	// The CP's push may arrive before StartDataplane: staged, no build yet.
	if err := c.SetBalancerObject(lb, crypto, "/pin"); err != nil {
		t.Fatal(err)
	}
	if f.builds != 0 {
		t.Fatalf("built before start: %d", f.builds)
	}
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}

	for i := 0; i < 3; i++ { // reconnects re-push the same desired object
		if err := c.SetBalancerObject(lb, crypto, "/pin"); err != nil {
			t.Fatal(err)
		}
	}
	if f.builds != 1 || f.closes != 0 || f.releases != 0 {
		t.Fatalf("identical re-push rebuilt the driver: builds=%d closes=%d releases=%d", f.builds, f.closes, f.releases)
	}

	writeObj(t, lb, "lb-v2") // new object shipped under the same name, then applied
	if err := c.SetBalancerObject(lb, crypto, "/pin"); err != nil {
		t.Fatal(err)
	}
	// The new driver takes over from the old one, which is released, not closed
	// (closing would detach XDP from under the new program).
	if f.builds != 2 || f.releases != 1 || f.closes != 0 {
		t.Fatalf("changed content not reloaded: builds=%d releases=%d closes=%d", f.builds, f.releases, f.closes)
	}
	if f.prevs[1] != Driver(f.drivers[0]) {
		t.Fatalf("reload was not given the running driver as prev: %v", f.prevs[1])
	}

	if err := c.SetBalancerObject(lb, crypto, "/pin2"); err != nil { // different pin dir
		t.Fatal(err)
	}
	if f.builds != 3 {
		t.Fatalf("changed pin dir not reloaded: builds=%d", f.builds)
	}
	if err := c.SetBalancerObject(lb, crypto, "/pin2"); err != nil {
		t.Fatal(err)
	}
	if f.builds != 3 {
		t.Fatalf("re-push after a reload rebuilt again: builds=%d", f.builds)
	}
}

// TestSetBalancerObjectAfterStopRestart: a stop clears what was loaded, so the
// next start builds and a following identical push stays a no-op.
func TestSetBalancerObjectAfterStopRestart(t *testing.T) {
	dir := t.TempDir()
	lb := filepath.Join(dir, "lb.o")
	writeObj(t, lb, "lb-v1")
	f := &countingFactory{}
	c := New(&l4lbdrv.FixedConfig{BinPath: lb}, f.factory, nil)
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := c.Stop(); err != nil {
		t.Fatal(err)
	}
	if err := c.SetBalancerObject(lb, "", ""); err != nil { // staged while stopped
		t.Fatal(err)
	}
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := c.SetBalancerObject(lb, "", ""); err != nil {
		t.Fatal(err)
	}
	if f.builds != 2 {
		t.Fatalf("builds = %d, want 2 (start, restart)", f.builds)
	}
}

// TestSetBalancerObjectUnreadableReloads: a file that cannot be hashed is not
// treated as unchanged — the reload runs and surfaces the real failure.
func TestSetBalancerObjectUnreadableReloads(t *testing.T) {
	dir := t.TempDir()
	lb := filepath.Join(dir, "lb.o")
	writeObj(t, lb, "lb-v1")
	f := &countingFactory{}
	c := New(&l4lbdrv.FixedConfig{BinPath: lb}, f.factory, nil)
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(lb); err != nil {
		t.Fatal(err)
	}
	if err := c.SetBalancerObject(lb, "", ""); err != nil {
		t.Fatal(err)
	}
	if f.builds != 2 {
		t.Fatalf("unreadable object treated as unchanged: builds=%d", f.builds)
	}
}

// TestSetBalancerObjectRejectedKeepsRunning: an object the driver cannot load
// leaves the running driver serving — not closed, still the one updates reach,
// lifecycle Running — and the next good object replaces it, releasing the old
// driver exactly once after the new one is built.
func TestSetBalancerObjectRejectedKeepsRunning(t *testing.T) {
	dir := t.TempDir()
	good, bad, good2 := filepath.Join(dir, "lb.o"), filepath.Join(dir, "lb-bad.o"), filepath.Join(dir, "lb-v2.o")
	writeObj(t, good, "lb-v1")
	writeObj(t, bad, "bad: truncated ELF")
	writeObj(t, good2, "lb-v2")

	f := &countingFactory{}
	c := New(&l4lbdrv.FixedConfig{BinPath: good}, f.factory, nil)
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	running := f.drivers[0]

	// (1) rejected object: error, old driver untouched and still in use.
	if err := c.SetBalancerObject(bad, "", ""); err == nil {
		t.Fatal("rejected object: no error returned")
	}
	if running.closed != 0 || running.released != 0 {
		t.Fatalf("running driver torn down by a failed reload: closed=%d released=%d", running.closed, running.released)
	}
	if c.drv != Driver(running) {
		t.Fatalf("c.drv changed by a failed reload: %v", c.drv)
	}
	if got := c.lc.Status(); got != consts.AppStatusRunning {
		t.Fatalf("lifecycle after a failed reload = %d, want Running", got)
	}
	if c.fix.BinPath != good {
		t.Fatalf("fixed config names %q after a failed reload, want the running %q", c.fix.BinPath, good)
	}
	if err := c.UpdateDestinations(nil); err != nil {
		t.Fatal(err)
	}
	if err := c.UpdateVip(netip.MustParseAddr("192.0.2.10"), false); err != nil {
		t.Fatal(err)
	}
	if running.dstCalls != 1 || running.vipCalls != 1 {
		t.Fatalf("updates after a failed reload did not reach the running driver: dests=%d vip=%d", running.dstCalls, running.vipCalls)
	}

	// The CP re-pushes the same (still rejected) object on reconnect: tried again,
	// still failing, still no harm.
	if err := c.SetBalancerObject(bad, "", ""); err == nil {
		t.Fatal("re-pushed rejected object: no error returned")
	}
	if running.closed != 0 || running.released != 0 || c.drv != Driver(running) {
		t.Fatal("re-pushed rejected object disturbed the running driver")
	}

	// (2) a good object replaces it; the old driver is released once, after the
	// new one was built (the factory saw it as prev, still live).
	if err := c.SetBalancerObject(good2, "", ""); err != nil {
		t.Fatal(err)
	}
	if f.builds != 2 || len(f.drivers) != 2 {
		t.Fatalf("builds=%d, want 2 (start, good reload)", f.builds)
	}
	next := f.drivers[1]
	if c.drv != Driver(next) || f.prevs[len(f.prevs)-1] != Driver(running) {
		t.Fatal("good reload did not take over from the running driver")
	}
	if running.released != 1 || running.closed != 0 || next.closed != 0 || next.released != 0 {
		t.Fatalf("after reload: old released=%d closed=%d, new released=%d closed=%d",
			running.released, running.closed, next.released, next.closed)
	}

	// (3) re-pushing the object now running is a no-op.
	if err := c.SetBalancerObject(good2, "", ""); err != nil {
		t.Fatal(err)
	}
	if f.builds != 2 || running.released != 1 || next.released != 0 {
		t.Fatalf("identical re-push rebuilt: builds=%d", f.builds)
	}
}

// TestReportedObjectIdentity: the stats name the content of the running object, before and
// after it is replaced. A refused one leaves that as it is and is reported next to it, with
// its own content and the reason.
func TestReportedObjectIdentity(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lb.o")
	id := func(content string) string {
		return fmt.Sprintf("lb.o@sha256:%x", sha256.Sum256([]byte(content)))[:len("lb.o@sha256:")+12]
	}
	f := &countingFactory{}
	c := New(&l4lbdrv.FixedConfig{BinPath: path}, f.factory, nil)
	check := func(step, loaded, refused string) {
		t.Helper()
		var st *pbstat.DpObjectStat
		for _, s := range c.Stats() {
			if s.DpObject != nil {
				st = s.DpObject
			}
		}
		if st == nil || st.LoadedObjects == nil || len(st.LoadedObjects.Items) != 1 || st.LoadedObjects.Items[0] != "balancer/lb="+loaded {
			t.Fatalf("%s: stats %+v, want %s loaded", step, st, loaded)
		}
		if refused == "" {
			if st.RefusedObjects != nil {
				t.Fatalf("%s: refused %v", step, st.RefusedObjects.Items)
			}
			return
		}
		if st.RefusedObjects == nil || len(st.RefusedObjects.Items) != 1 || !strings.Contains(st.RefusedObjects.Items[0], refused) ||
			!strings.Contains(st.RefusedObjects.Items[0], "verifier rejected the object") {
			t.Fatalf("%s: refused %+v, want %s and the reason", step, st.RefusedObjects, refused)
		}
	}

	writeObj(t, path, "lb-v1")
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	check("started", id("lb-v1"), "")
	writeObj(t, path, "lb-v2")
	if err := c.SetBalancerObject(path, "", ""); err != nil {
		t.Fatal(err)
	}
	check("replaced", id("lb-v2"), "")
	writeObj(t, path, "bad: truncated ELF")
	if err := c.SetBalancerObject(path, "", ""); err == nil || !strings.Contains(err.Error(), id("bad: truncated ELF")) {
		t.Fatalf("err = %v, want one that names the refused content", err)
	}
	check("refused", id("lb-v2"), id("bad: truncated ELF"))
	writeObj(t, path, "lb-v3")
	if err := c.SetBalancerObject(path, "", ""); err != nil {
		t.Fatal(err)
	}
	check("replaced after a refusal", id("lb-v3"), "")
}
