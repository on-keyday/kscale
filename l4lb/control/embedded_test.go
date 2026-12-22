package control

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/on-keyday/kscale/consts"
	"github.com/on-keyday/kscale/dataplane"
	"github.com/on-keyday/kscale/l4lb/l4lbdrv"
)

// pairFactory refuses files whose content starts with "other" as the driver does an
// object of another layout, and fails every build with err when that is set.
type pairFactory struct {
	countingFactory
	err error
	// refuse is a balancer path refused whatever its content.
	refuse string
	tried  []string // the balancer path of each attempt ("" = embedded)
}

func (f *pairFactory) build(fix *l4lbdrv.FixedConfig, dyn *l4lbdrv.DynamicConfig, prev Driver) (Driver, error) {
	f.tried = append(f.tried, fix.BinPath)
	if f.err != nil {
		return nil, f.err
	}
	if b, _ := os.ReadFile(fix.BinPath); f.refuse != "" && fix.BinPath == f.refuse || strings.HasPrefix(string(b), "other") {
		return nil, &l4lbdrv.ObjectError{Err: errors.New("stat_counters: size mismatch")}
	}
	return f.factory(fix, dyn, prev)
}

func newPairController(t *testing.T, embedded bool) (c *Controller, f *pairFactory, good, other string) {
	t.Helper()
	dir := t.TempDir()
	good, other = filepath.Join(dir, "lb-good.o"), filepath.Join(dir, "lb-other.o")
	writeObj(t, good, "lb")
	writeObj(t, other, "other layout")
	f = &pairFactory{}
	c = New(&l4lbdrv.FixedConfig{}, f.build, slog.New(slog.NewTextHandler(io.Discard, nil)))
	c.embedded = func() (*l4lbdrv.ObjectPair, error) {
		if !embedded {
			return nil, l4lbdrv.ErrNoEmbeddedObjects
		}
		return &l4lbdrv.ObjectPair{LB: l4lbdrv.Object{Data: []byte("elb")}, Crypto: l4lbdrv.Object{Data: []byte("ecrypto")}}, nil
	}
	return c, f, good, other
}

// TestStartFallsBackToEmbedded: an agent that meets objects of another layout
// accepts the push (an error would make the control plane hold the start), serves
// with its embedded pair, says what it refused, and moves to a matching selection
// without a stop.
func TestStartFallsBackToEmbedded(t *testing.T) {
	c, f, good, other := newPairController(t, true)
	if err := c.SetBalancerObject(other, good, "/pin"); err != nil {
		t.Fatalf("staging before start: %v", err)
	}
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	st := c.LocalStatus()
	if st.AppStatus != consts.AppStatusRunning.String() || st.Error != "" {
		t.Fatalf("status = %+v, want Running", st)
	}
	if len(st.LoadedObjects) != 2 || !strings.HasPrefix(st.LoadedObjects[1], "balancer/lb=embedded@sha256:") {
		t.Fatalf("loaded = %v", st.LoadedObjects)
	}
	if len(st.RefusedObjects) != 1 || !strings.Contains(st.RefusedObjects[0], "lb-other.o") || !strings.Contains(st.RefusedObjects[0], "size mismatch") {
		t.Fatalf("refused = %v", st.RefusedObjects)
	}
	reported := false
	for _, s := range c.Stats() {
		reported = reported || s.DpObject != nil && s.DpObject.RefusedObjects != nil
	}
	if !reported {
		t.Fatal("Stats does not report the refusal")
	}

	// A reconnect pushes the same selection: no error (it would hold back a start
	// after a stop), still reported, nothing replaced. Other refused files are one.
	running := c.drv
	if err := c.SetBalancerObject(other, good, "/pin"); err != nil || c.drv != running || len(c.LocalStatus().RefusedObjects) != 1 {
		t.Fatalf("refused re-push: err=%v, driver replaced=%v, status %+v", err, c.drv != running, c.LocalStatus())
	}
	if err := c.SetBalancerObject(other, other, "/pin"); err == nil || c.drv != running {
		t.Fatalf("another refused selection: err=%v, driver replaced=%v", err, c.drv != running)
	}
	// Back to the first one: the report names it, not the one refused in between.
	if err := c.SetBalancerObject(other, good, "/pin"); err != nil || c.drv != running {
		t.Fatalf("first selection again: err=%v, driver replaced=%v", err, c.drv != running)
	}
	if r := c.LocalStatus().RefusedObjects; len(r) != 1 || !strings.Contains(r[0], "lb-other.o + lb-good.o") {
		t.Fatalf("refused = %v, want the selection pushed last", r)
	}
	if err := c.SetBalancerObject(good, good, "/pin"); err != nil {
		t.Fatal(err)
	}
	if st := c.LocalStatus(); len(st.RefusedObjects) != 0 || !strings.Contains(st.LoadedObjects[1], "lb-good.o") {
		t.Fatalf("after a matching selection: %+v", st)
	}
	if f.closes != 0 {
		t.Fatal("moving off the embedded pair detached the program")
	}
}

// TestStartFallbackKeepsSelection: the embedded pair stands in for one run; the next
// Start tries the selection again.
func TestStartFallbackKeepsSelection(t *testing.T) {
	c, f, good, other := newPairController(t, true)
	_ = c.SetBalancerObject(other, good, "/pin")
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := c.Stop(); err != nil {
		t.Fatal(err)
	}
	writeObj(t, other, "lb of this layout now")
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := f.tried[len(f.tried)-1]; got != other {
		t.Fatalf("restart built %q, want the selection %q", got, other)
	}
	if st := c.LocalStatus(); len(st.RefusedObjects) != 0 {
		t.Fatalf("refused = %v after the selection ran", st.RefusedObjects)
	}
}

// TestFallbackEndsWhenTheFileArrives: Start met a selection whose file was not the
// right one yet; when it is delivered, the selection runs without another push.
func TestFallbackEndsWhenTheFileArrives(t *testing.T) {
	c, f, good, other := newPairController(t, true)
	_ = c.SetBalancerObject(other, good, "/pin")
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	running, tried := c.drv, len(f.tried)
	c.OnFileReceived(filepath.Base(other)) // re-shipped unchanged
	c.OnFileReceived("unrelated")
	if c.drv != running || len(f.tried) != tried {
		t.Fatal("an unchanged or unrelated file rebuilt the driver")
	}
	writeObj(t, other, "lb of this layout now")
	c.OnFileReceived(filepath.Base(other))
	if st := c.LocalStatus(); len(st.RefusedObjects) != 0 || c.drv == running {
		t.Fatalf("still on the embedded pair: %+v", st)
	}
}

// TestTransientFailureKeepsTheSelection: a failure that is not the objects' does not
// move the node to the embedded pair; the control plane's next start runs the
// selection.
func TestTransientFailureKeepsTheSelection(t *testing.T) {
	c, f, good, _ := newPairController(t, true)
	_ = c.SetBalancerObject(good, good, "/pin")
	f.err = fmt.Errorf("create map: %w", syscall.ENOMEM)
	if err := c.Start(context.Background()); !errors.Is(err, syscall.ENOMEM) || c.drv != nil {
		t.Fatalf("err=%v, driver %v; want a failed start", err, c.drv)
	}
	f.err = nil
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if st := c.LocalStatus(); st.Error != "" || len(st.RefusedObjects) != 0 || !strings.Contains(st.LoadedObjects[1], "lb-good.o") {
		t.Fatalf("status = %+v, want the selection running", st)
	}
}

// TestRepushEndsTheFallback: the selection was refused at Start but would load now
// (its files unchanged). The next push of it takes over from the embedded pair without
// a detach; until then a failing one is no error.
func TestRepushEndsTheFallback(t *testing.T) {
	c, f, good, _ := newPairController(t, true)
	_ = c.SetBalancerObject(good, good, "/pin")
	f.refuse = good
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	running := c.drv
	for _, err := range []error{&l4lbdrv.ObjectError{Err: errors.New("refused")}, syscall.ENOMEM} {
		f.refuse, f.err = "", err
		if err := c.SetBalancerObject(good, good, "/pin"); err != nil || c.drv != running {
			t.Fatalf("failing re-push: err=%v, driver replaced=%v", err, c.drv != running)
		}
		if r := c.LocalStatus().RefusedObjects; len(r) != 1 || !strings.Contains(r[0], err.Error()) {
			t.Fatalf("refused = %v, want the last reason %q", r, err)
		}
	}
	f.err = nil
	if err := c.SetBalancerObject(good, good, "/pin"); err != nil {
		t.Fatal(err)
	}
	if st := c.LocalStatus(); len(st.RefusedObjects) != 0 || !strings.Contains(st.LoadedObjects[1], "lb-good.o") {
		t.Fatalf("status = %+v, want the selection running", st)
	}
	if f.closes != 0 || f.prevs[len(f.prevs)-1] != running {
		t.Fatalf("closes=%d: the selection did not take over from the running pair", f.closes)
	}
}

// TestSelectingEmbeddedEndsTheStandIn: once the embedded pair is the selection, a file
// of the old one does not bring that back.
func TestSelectingEmbeddedEndsTheStandIn(t *testing.T) {
	c, _, good, other := newPairController(t, true)
	_ = c.SetBalancerObject(other, good, "/pin")
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	running := c.drv
	if err := c.SetBalancerObject("", "", "/pin"); err != nil {
		t.Fatal(err)
	}
	writeObj(t, other, "lb of this layout now")
	c.OnFileReceived(filepath.Base(other))
	if c.drv != running || len(c.LocalStatus().RefusedObjects) != 0 {
		t.Fatalf("driver replaced=%v, status %+v", c.drv != running, c.LocalStatus())
	}
}

// TestWithoutEmbeddedObjects: a binary built without objects behaves as one from
// before they existed: a refused selection fails the start, the start is retried with
// it, and a refused live reload is an error that keeps the running objects.
func TestWithoutEmbeddedObjects(t *testing.T) {
	c, f, good, other := newPairController(t, false)
	_ = c.SetBalancerObject(other, good, "/pin")
	for range 2 {
		if err := c.Start(context.Background()); err == nil || c.drv != nil {
			t.Fatalf("err=%v, driver %v; want a failed start", err, c.drv)
		}
	}
	content, _ := os.ReadFile(other)
	writeObj(t, other, "lb of this layout now")
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	running := c.drv
	writeObj(t, other, string(content))
	for range 2 {
		if err := c.SetBalancerObject(other, good, "/pin"); err == nil || c.drv != running {
			t.Fatalf("refused reload: err=%v, driver replaced=%v", err, c.drv != running)
		}
	}
	for _, p := range f.tried {
		if p != other {
			t.Fatalf("tried %v, want only the selection", f.tried)
		}
	}
}

// TestStagingClearsRefusal: a refusal is about the selection it names, not the one
// staged after it.
func TestStagingClearsRefusal(t *testing.T) {
	c, _, good, other := newPairController(t, false)
	_ = c.SetBalancerObject(other, good, "/pin")
	if err := c.Start(context.Background()); err == nil || len(c.LocalStatus().RefusedObjects) != 1 {
		t.Fatalf("err=%v, status %+v", err, c.LocalStatus())
	}
	_ = c.SetBalancerObject(good, good, "/pin")
	if st := c.LocalStatus(); len(st.RefusedObjects) != 0 {
		t.Fatalf("refused = %v", st.RefusedObjects)
	}
}

// TestStartNoFallback: what is not the objects' fault is not retried with others,
// and a binary without objects fails as before, saying both reasons.
func TestStartNoFallback(t *testing.T) {
	c, f, good, _ := newPairController(t, true)
	_ = c.SetBalancerObject(good, good, "/pin")
	f.err = errors.New("no such interface")
	if err := c.Start(context.Background()); err == nil || len(f.tried) != 1 {
		t.Fatalf("err=%v, tried %v; want one failed attempt", err, f.tried)
	}
	if st := c.LocalStatus(); st.AppStatus != consts.AppStatusError.String() || !strings.Contains(st.Error, "no such interface") {
		t.Fatalf("status = %+v", st)
	}

	c, _, good, other := newPairController(t, false)
	_ = c.SetBalancerObject(other, good, "/pin")
	err := c.Start(context.Background())
	if !errors.Is(err, l4lbdrv.ErrNoEmbeddedObjects) || !strings.Contains(err.Error(), "size mismatch") {
		t.Fatalf("err = %v, want the mismatch and the missing embedded pair", err)
	}
}

// TestRestoreFallsBackToEmbedded: the case with nobody connected. A reverted agent
// restores a checkpoint that selects the other release's objects, and serves.
func TestRestoreFallsBackToEmbedded(t *testing.T) {
	c, _, _, other := newPairController(t, true)
	ac := &dataplane.AppliedConfig{Run: "running",
		BalancerObject: &dataplane.AppliedObject{Object: filepath.Base(other), CryptoObject: "init_crypto.o", PinDir: "/pin"}}
	if err := dataplane.RestoreCheckpoint(context.Background(), c, filepath.Dir(other), nil, ac); err != nil {
		t.Fatal(err)
	}
	if st := c.LocalStatus(); st.AppStatus != consts.AppStatusRunning.String() || len(st.RefusedObjects) != 1 {
		t.Fatalf("status = %+v", st)
	}
}
