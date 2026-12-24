package workload

import (
	"context"
	"strings"
	"testing"

	criapi "github.com/on-keyday/kscale/protobuf/proto/cri"
)

// nodeHandlers is what containerd reports with runc as the default and gVisor besides:
// features only for handlers of the runc shim.
func nodeHandlers() []*criapi.RuntimeHandler {
	return []*criapi.RuntimeHandler{handler("", true), handler("runc", true), {Name: "runsc"}}
}

func underHandler(name string) Spec {
	s := nginx()
	s.RuntimeHandler = name
	return s
}

func TestRuntimeHandlerPassedToCRI(t *testing.T) {
	for _, name := range []string{"", "runc", "runsc"} {
		f := newFake()
		f.handlers = nodeHandlers()
		e := NewEngine(f, nil, WithVolumeRoot(t.TempDir()))
		defer e.Close()
		if err := applySettled(context.Background(), e, []Spec{underHandler(name)}); err != nil {
			t.Fatal(err)
		}
		if got := f.sandboxes[f.podOf("web")].RuntimeHandler; got != name {
			t.Errorf("handler %q, want %q", got, name)
		}
	}
}

// A container that declares none is created whatever the runtime reports, and keeps the
// hash from before the field existed.
func TestNoRuntimeHandlerUnlessDeclared(t *testing.T) {
	f := newFake() // reports no handlers
	e := NewEngine(f, nil, WithVolumeRoot(t.TempDir()))
	defer e.Close()
	if err := applySettled(context.Background(), e, []Spec{nginx()}); err != nil {
		t.Fatal(err)
	}
	if got := f.sandboxes[f.podOf("web")].RuntimeHandler; got != "" {
		t.Fatalf("handler %q", got)
	}
	if got := specHash(nginx()); got != "c4458603a076274d3595873055114d66" { // TestSeccompHash's
		t.Fatalf("hash %s: running containers would be recreated", got)
	}
	if specHash(underHandler("runc")) == specHash(nginx()) || specHash(underHandler("runc")) == specHash(underHandler("runsc")) {
		t.Fatal("changing the handler must recreate the container")
	}
}

// A node without the handler keeps the container that runs, says why in the apply's error
// and in the container's problems, and creates the new one once it has the handler.
func TestMissingRuntimeHandlerKeepsTheRunningContainer(t *testing.T) {
	ctx := context.Background()
	f := newFake()
	e := NewEngine(f, nil, WithVolumeRoot(t.TempDir()))
	defer e.Close()
	if err := applySettled(ctx, e, []Spec{nginx()}); err != nil {
		t.Fatal(err)
	}
	id := f.byName("web").Id
	for _, c := range []struct {
		handlers []*criapi.RuntimeHandler
		why      string
	}{
		{nil, "does not say which handlers"},
		{[]*criapi.RuntimeHandler{handler("", true), handler("runc", true), handler("youki", false)}, "which has runc, youki"},
	} {
		f.handlers = c.handlers
		err := e.Apply(ctx, []Spec{underHandler("runsc")})
		if err == nil || !strings.Contains(err.Error(), `"runsc"`) || !strings.Contains(err.Error(), c.why) {
			t.Fatalf("err = %v, want %q", err, c.why)
		}
		if w := f.byName("web"); w == nil || w.Id != id || w.State != criapi.ContainerState_CONTAINER_RUNNING {
			t.Fatalf("the running container is now %+v", w)
		}
		list, err := e.List(ctx)
		if err != nil || len(list) != 1 || len(list[0].Problems) != 1 {
			t.Fatalf("list %+v, %v", list, err)
		}
		if p := list[0].Problems[0]; p.Area != AreaContainer || p.Reason != ReasonRuntimeHandlerFailed || !strings.Contains(p.Message, c.why) {
			t.Fatalf("problem %+v", p)
		}
	}
	f.handlers = nodeHandlers()
	if err := e.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	if got := f.sandboxes[f.podOf("web")].RuntimeHandler; got != "runsc" || f.byName("web").Id == id {
		t.Fatalf("handler %q after the node got it", got)
	}
	if list, err := e.List(ctx); err != nil || len(list) != 1 || len(list[0].Problems) != 0 {
		t.Fatalf("list %+v, %v", list, err)
	}
}

// With a user namespace the declared handler is used or the container refused: another
// handler that could do it is not taken in its place.
func TestRuntimeHandlerWithUserns(t *testing.T) {
	ctx := context.Background()
	f := newFake()
	f.handlers = append(nodeHandlers(), handler("crun", true))
	e := NewEngine(f, nil, WithVolumeRoot(t.TempDir()))
	defer e.Close()
	s := inUserns("web")
	s.RuntimeHandler = "runsc"
	if err := applySettled(ctx, e, []Spec{s}); err == nil || !strings.Contains(err.Error(), `handler "runsc" does not support user namespaces`) || len(f.pods) != 0 {
		t.Fatalf("err %v, %d sandboxes", err, len(f.pods))
	}
	s.RuntimeHandler = "runc" // not crun, the first by name, nor the default
	if err := applySettled(ctx, e, []Spec{s}); err != nil {
		t.Fatal(err)
	}
	if got := f.sandboxes[f.podOf("web")].RuntimeHandler; got != "runc" {
		t.Fatalf("handler %q, want runc", got)
	}
	wantBase(t, f, "web", usernsFirst)
}

// An update to a handler that the node does not have has not begun.
func TestUpdateWithMissingRuntimeHandlerHasNotBegun(t *testing.T) {
	rt := newRolloutTest(t)
	rt.f.handlers = nodeHandlers()
	rt.apply(version("web:1", 1))
	rt.after(healthyAfter)
	s := version("web:2", 2)
	s.RuntimeHandler = "kata"
	rt.f.images["web:2"] = true
	_ = rt.e.Apply(context.Background(), []Spec{s})
	rt.wantRuns("web:1")
	rt.wantUpdate(UpdatePending, `runtime handler "kata"`)
}

func TestValidateRuntimeHandler(t *testing.T) {
	for _, h := range []string{"/usr/bin/runsc", "Runsc", "run sc", "-runsc", "runsc-", "io.containerd.runsc.v1", strings.Repeat("a", 64)} {
		if underHandler(h).Validate() == nil {
			t.Errorf("%q accepted", h)
		}
	}
	for _, h := range []string{"", "runc", "runsc", "runc-cgroup-writable", "a"} {
		if err := underHandler(h).Validate(); err != nil {
			t.Errorf("%q: %v", h, err)
		}
	}
}
