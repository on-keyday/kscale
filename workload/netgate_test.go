package workload

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"

	criapi "github.com/on-keyday/kscale/protobuf/proto/cri"
)

// fakeGate is a pod network readiness check the test opens and closes.
type fakeGate struct {
	ready bool
	calls []string // "sandboxID podIP", per call
}

func (g *fakeGate) check(sandboxID string, podIP netip.Addr) error {
	g.calls = append(g.calls, sandboxID+" "+podIP.String())
	if !g.ready {
		return errors.New("netdp: egress not attached yet")
	}
	return nil
}

func podSpec() Spec {
	return Spec{Name: "web", Image: "a:1", Network: NetworkPod, Ports: []string{"tcp:8080"}, Restart: "always"}
}

func statusOf(t *testing.T, e *Engine, name string) Status {
	t.Helper()
	list, err := e.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, st := range list {
		if st.Name == name {
			return st
		}
	}
	t.Fatalf("no status for %q in %+v", name, list)
	return Status{}
}

// A pod-network container is created but not started until the readiness check
// passes; converges in between leave it (and its sandbox) alone; once ready it
// is started exactly once, in the sandbox the check was asked about.
func TestNetworkGateHoldsStartUntilReady(t *testing.T) {
	f := newFake()
	g := &fakeGate{}
	e := NewEngine(f, nil, WithNetworkGate(g.check))
	ctx := context.Background()
	if err := applySettled(ctx, e, []Spec{podSpec()}); err != nil {
		t.Fatal(err)
	}
	c := f.byName("web")
	if c == nil || c.State != criapi.ContainerState_CONTAINER_CREATED || len(f.starts) != 0 {
		t.Fatalf("after converge: %+v, starts %v; want created, not started", c, f.starts)
	}
	if st := statusOf(t, e, "web"); st.State != "CREATED" || problemOf(st, AreaPodNetwork) == nil {
		t.Fatalf("status %+v: want CREATED with a network wait reason", st)
	}
	pod, ctrID, creates := c.PodSandboxId, c.Id, f.creates

	for range 3 {
		if err := e.StartReady(ctx); err != nil {
			t.Fatal(err)
		}
		if err := e.Converge(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if len(f.starts) != 0 {
		t.Fatalf("started %v while the pod network was not ready", f.starts)
	}
	if c := f.byName("web"); c.Id != ctrID || c.PodSandboxId != pod || f.creates != creates || len(f.pods) != 1 {
		t.Fatalf("held container recreated: %+v (was %s in %s), %d creates (was %d), %d sandboxes", c, ctrID, pod, f.creates, creates, len(f.pods))
	}
	if st := statusOf(t, e, "web"); !strings.Contains(problemOf(st, AreaPodNetwork).Message, "egress not attached") {
		t.Fatalf("problems %+v: want the readiness check's reason", st.Problems)
	}
	if want := pod + " " + f.podIPs[pod]; len(g.calls) == 0 || g.calls[0] != want {
		t.Fatalf("readiness asked %v, want %q", g.calls, want)
	}

	g.ready = true
	for range 2 {
		if err := e.StartReady(ctx); err != nil {
			t.Fatal(err)
		}
		if err := e.Converge(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if len(f.starts) != 1 || f.starts[0] != ctrID {
		t.Fatalf("starts %v, want exactly one of %s", f.starts, ctrID)
	}
	if st := statusOf(t, e, "web"); st.State != "RUNNING" || problemOf(st, AreaPodNetwork) != nil || f.creates != creates {
		t.Fatalf("status %+v, %d creates: want RUNNING, no wait, not recreated", st, f.creates)
	}
}

// Host-network containers are not held: created and started in one converge,
// and the readiness check is never asked about them.
func TestNetworkGateLeavesHostNetwork(t *testing.T) {
	f := newFake()
	g := &fakeGate{}
	e := NewEngine(f, nil, WithNetworkGate(g.check))
	ctx := context.Background()
	if err := applySettled(ctx, e, []Spec{nginx()}); err != nil {
		t.Fatal(err)
	}
	if err := e.StartReady(ctx); err != nil {
		t.Fatal(err)
	}
	if c := f.byName("web"); c == nil || c.State != criapi.ContainerState_CONTAINER_RUNNING || len(f.starts) != 1 {
		t.Fatalf("host-network container %+v, starts %v: want running after one start", c, f.starts)
	}
	if len(g.calls) != 0 {
		t.Fatalf("readiness asked about a host-network container: %v", g.calls)
	}
}

// Without the gate a pod-network container starts right after it is created,
// as before.
func TestNoNetworkGateStartsPodNetwork(t *testing.T) {
	f := newFake()
	e := NewEngine(f, nil)
	if err := applySettled(context.Background(), e, []Spec{podSpec()}); err != nil {
		t.Fatal(err)
	}
	if c := f.byName("web"); c == nil || c.State != criapi.ContainerState_CONTAINER_RUNNING {
		t.Fatalf("pod-network container %+v: want running", c)
	}
}

// A held container whose start fails is recreated by the next converge (as a
// CREATED container always was), and the new one is held again.
func TestNetworkGateFailedStartRecreates(t *testing.T) {
	f := newFake()
	g := &fakeGate{ready: true}
	e := NewEngine(f, nil, WithNetworkGate(g.check))
	ctx := context.Background()
	if err := applySettled(ctx, e, []Spec{podSpec()}); err != nil {
		t.Fatal(err)
	}
	old := f.byName("web").Id
	f.startErr = errors.New("boom")
	if err := e.StartReady(ctx); err == nil {
		t.Fatal("StartReady hid the failed start")
	}
	if err := e.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	c := f.byName("web")
	if c == nil || c.Id == old || c.State != criapi.ContainerState_CONTAINER_CREATED || len(f.ctrs) != 1 || len(f.pods) != 1 {
		t.Fatalf("after a failed start: %+v (old %s), %d ctrs %d pods; want one new held container", c, old, len(f.ctrs), len(f.pods))
	}
	if err := e.StartReady(ctx); err != nil {
		t.Fatal(err)
	}
	if c := f.byName("web"); c.State != criapi.ContainerState_CONTAINER_RUNNING {
		t.Fatalf("recreated container not started: %+v", c)
	}
}

// A held container whose sandbox is no longer ready cannot get a network: it
// is recreated, not waited on.
func TestNetworkGateRecreatesWhenSandboxGone(t *testing.T) {
	f := newFake()
	g := &fakeGate{}
	e := NewEngine(f, nil, WithNetworkGate(g.check))
	ctx := context.Background()
	if err := applySettled(ctx, e, []Spec{podSpec()}); err != nil {
		t.Fatal(err)
	}
	c := f.byName("web")
	f.pods[c.PodSandboxId].State = criapi.PodSandboxState_SANDBOX_NOTREADY
	if err := e.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	n := f.byName("web")
	if n.Id == c.Id || n.PodSandboxId == c.PodSandboxId || len(f.pods) != 1 {
		t.Fatalf("held container in a dead sandbox kept: %+v, %d sandboxes", n, len(f.pods))
	}
}

// Before the first Apply nothing is started, like Converge leaves the runtime
// alone: the desired spec is what says the container is still wanted.
func TestStartReadyWaitsForFirstApply(t *testing.T) {
	f := newFake()
	g := &fakeGate{ready: true}
	e := NewEngine(f, nil, WithNetworkGate(g.check))
	ctx := context.Background()
	if err := applySettled(ctx, e, []Spec{podSpec()}); err != nil {
		t.Fatal(err)
	}
	// A restarted agent: same runtime, an engine that has no desired set yet.
	e2 := NewEngine(f, nil, WithNetworkGate(g.check))
	if err := e2.StartReady(ctx); err != nil {
		t.Fatal(err)
	}
	if len(f.starts) != 0 {
		t.Fatalf("started %v before the first Apply", f.starts)
	}
	if err := applySettled(ctx, e2, []Spec{podSpec()}); err != nil {
		t.Fatal(err)
	}
	if err := e2.StartReady(ctx); err != nil {
		t.Fatal(err)
	}
	if len(f.starts) != 1 || f.creates != 1 {
		t.Fatalf("starts %v, %d creates: want the held container of the last agent started, not recreated", f.starts, f.creates)
	}
}

// A spec moved from pod to host network drops the old wait reason: a host
// container left CREATED by a failed start does not show it.
func TestNetworkWaitClearedOnRecreate(t *testing.T) {
	f := newFake()
	g := &fakeGate{}
	e := NewEngine(f, nil, WithNetworkGate(g.check))
	ctx := context.Background()
	if err := applySettled(ctx, e, []Spec{podSpec()}); err != nil {
		t.Fatal(err)
	}
	host := podSpec()
	host.Network, host.Ports = NetworkHost, nil
	f.startErr = errors.New("boom")
	if err := applySettled(ctx, e, []Spec{host}); err == nil {
		t.Fatal("want the failed start reported")
	}
	if st := statusOf(t, e, "web"); problemOf(st, AreaPodNetwork) != nil {
		t.Fatalf("host container shows network wait: %+v", st.Problems)
	}
}
