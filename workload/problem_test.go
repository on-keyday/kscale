package workload

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func problemOf(st Status, area string) *Problem {
	for _, p := range st.Problems {
		if p.Area == area {
			return &p
		}
	}
	return nil
}

func wantProblem(t *testing.T, e *Engine, name, area, reason, message string) Problem {
	t.Helper()
	st := statusOf(t, e, name)
	p := problemOf(st, area)
	if p == nil || p.Reason != reason || !strings.Contains(p.Message, message) {
		t.Fatalf("%s problems %+v: want %s/%s with %q", name, st.Problems, area, reason, message)
	}
	return *p
}

func wantNoProblems(t *testing.T, e *Engine, name string) {
	t.Helper()
	if st := statusOf(t, e, name); len(st.Problems) != 0 {
		t.Fatalf("%s problems %+v: want none", name, st.Problems)
	}
}

// A container that cannot be created is listed with the step and the reason,
// counted over the converges; another container shows nothing of it; and it is
// gone with the first converge that works, or with the declaration.
func TestCreateFailureIsAProblem(t *testing.T) {
	ctx := context.Background()
	f := newFake()
	f.createErr = map[string]error{"bad": errors.New("CDI device\n not found")}
	e := NewEngine(f, nil)
	now := time.Unix(1000, 0)
	e.now = func() time.Time { return now }
	bad := Spec{Name: "bad", Image: "nginx:1", Restart: "always"}
	if err := applySettled(ctx, e, []Spec{nginx(), bad}); err == nil {
		t.Fatal("want the failed create reported")
	}
	first := wantProblem(t, e, "bad", AreaContainer, ReasonCreateFailed, "create container: CDI device not found")
	now = now.Add(time.Minute)
	_ = e.Converge(ctx)
	p := wantProblem(t, e, "bad", AreaContainer, ReasonCreateFailed, "")
	if p.Failures != first.Failures+1 || !p.Since.Equal(first.Since) {
		t.Fatalf("after one more failure %+v, before %+v", p, first)
	}
	wantNoProblems(t, e, "web")

	delete(f.createErr, "bad")
	if err := e.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	wantNoProblems(t, e, "bad")

	f.createErr["bad"] = errors.New("boom")
	bad.Args = []string{"x"}
	_ = e.Apply(ctx, []Spec{nginx(), bad})
	wantProblem(t, e, "bad", AreaContainer, ReasonCreateFailed, "boom")
	if err := e.Apply(ctx, []Spec{nginx()}); err != nil {
		t.Fatal(err)
	}
	if len(e.problems) != 0 {
		t.Fatalf("problems of an undeclared container kept: %v", e.problems)
	}
}

// containerd marks a container whose start failed EXITED: the reason stays
// while it waits in its backoff, or for good under restart "never", and goes
// once a start works or the declaration is another.
func TestStartFailureStaysUntilStarted(t *testing.T) {
	ctx := context.Background()
	for _, restart := range []string{"always", "never"} {
		f := newFake()
		f.images["nginx:1"], f.images["nginx:2"] = true, true
		e := NewEngine(f, nil)
		now := time.Now()
		e.now = func() time.Time { return now }
		spec := nginx()
		spec.Restart = restart
		f.startErr = errors.New(`exec: "nosuch": not found`)
		if err := e.Apply(ctx, []Spec{spec}); err == nil {
			t.Fatal("want the failed start reported")
		}
		f.crash("web", 128, "StartError", time.Time{}, now)
		for range 2 {
			if err := e.Converge(ctx); err != nil {
				t.Fatal(err)
			}
			wantProblem(t, e, "web", AreaContainer, ReasonStartFailed, `"nosuch": not found`)
		}
		if restart == "always" { // the runtime does not answer for once
			f.statusErr = errors.New("busy")
			_ = e.Converge(ctx)
			f.statusErr = nil
			wantProblem(t, e, "web", AreaContainer, ReasonStartFailed, `"nosuch": not found`)
		}
		if restart == "always" {
			now = now.Add(time.Hour) // past the backoff
		} else {
			spec.Image = "nginx:2"
		}
		if err := e.Apply(ctx, []Spec{spec}); err != nil {
			t.Fatal(err)
		}
		if st := statusOf(t, e, "web"); st.State != "RUNNING" {
			t.Fatalf("restart=%s: %+v, want it running", restart, st)
		}
		wantNoProblems(t, e, "web")
	}
}

// With the network gate a start fails outside of converge; the replacement
// that waits for its network still shows why the last one did not start.
func TestGatedStartFailureIsAProblem(t *testing.T) {
	ctx := context.Background()
	f := newFake()
	g := &fakeGate{ready: true}
	e := NewEngine(f, nil, WithNetworkGate(g.check))
	if err := applySettled(ctx, e, []Spec{podSpec()}); err != nil {
		t.Fatal(err)
	}
	f.startErr = errors.New("boom")
	if err := e.StartReady(ctx); err == nil {
		t.Fatal("want the failed start reported")
	}
	if err := e.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	wantProblem(t, e, "web", AreaContainer, ReasonStartFailed, "start container: boom")
	if err := e.StartReady(ctx); err != nil {
		t.Fatal(err)
	}
	wantNoProblems(t, e, "web")

	// It runs, and the datapath loses its place.
	g.ready = false
	if err := e.StartReady(ctx); err != nil {
		t.Fatal(err)
	}
	if st := statusOf(t, e, "web"); st.State != "RUNNING" {
		t.Fatalf("status %+v: want it left running", st)
	}
	wantProblem(t, e, "web", AreaPodNetwork, ReasonNotInDatapath, "egress not attached")
	g.ready = true
	if err := e.StartReady(ctx); err != nil {
		t.Fatal(err)
	}
	wantNoProblems(t, e, "web")
}

// What fails before the old container is taken down is reported on that one.
func TestProblemOnTheContainerThatStays(t *testing.T) {
	ctx := context.Background()
	f := newFake()
	root := t.TempDir()
	e := NewEngine(f, nil, WithVolumeRoot(root))
	if err := applySettled(ctx, e, []Spec{nginx()}); err != nil {
		t.Fatal(err)
	}
	spec := nginx()
	spec.SecretEnv = []string{"K=gone"}
	_ = e.Apply(ctx, []Spec{spec})
	if st := statusOf(t, e, "web"); st.State != "RUNNING" {
		t.Fatalf("status %+v: want the old container running", st)
	}
	wantProblem(t, e, "web", AreaContainer, ReasonSecretMissing, `"gone" does not exist`)

	// Back to what runs: nothing is wrong any more.
	if err := e.Apply(ctx, []Spec{nginx()}); err != nil {
		t.Fatal(err)
	}
	wantNoProblems(t, e, "web")

	// Refused limits have a field of their own.
	f.updateErr = errors.New("not supported")
	limited := nginx()
	limited.MemoryLimitBytes = 64 * mib
	_ = e.Apply(ctx, []Spec{limited})
	if st := statusOf(t, e, "web"); st.LimitsError == "" || len(st.Problems) != 0 {
		t.Fatalf("status %+v: want the limits error alone", st)
	}
}

func TestRemoveFailureOfUndeclared(t *testing.T) {
	ctx := context.Background()
	f := newFake()
	e := NewEngine(f, nil)
	if err := applySettled(ctx, e, []Spec{nginx()}); err != nil {
		t.Fatal(err)
	}
	f.stopErr = errors.New("shim gone")
	_ = e.Apply(ctx, nil)
	wantProblem(t, e, "web", AreaContainer, ReasonRemoveFailed, "shim gone")
	f.stopErr = nil
	if err := e.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	if len(e.problems) != 0 {
		t.Fatalf("problems kept after the removal: %v", e.problems)
	}
}

func TestReportLocalPorts(t *testing.T) {
	ctx := context.Background()
	e := NewEngine(newFake(), nil)
	other := nginx()
	other.Name = "other"
	if err := applySettled(ctx, e, []Spec{nginx(), other}); err != nil {
		t.Fatal(err)
	}
	e.ReportLocalPorts(map[string]Problem{
		"web":  {Reason: ReasonPodNotFenced, Message: "M"},
		"gone": {Reason: ReasonPodNotFenced, Message: "M"},
	})
	if err := e.Converge(ctx); err != nil { // a converge that works leaves it
		t.Fatal(err)
	}
	wantProblem(t, e, "web", AreaLocalPorts, ReasonPodNotFenced, "M")
	wantNoProblems(t, e, "other")
	if e.problems["gone"] != nil {
		t.Fatal("problem kept for an undeclared container")
	}
	e.ReportLocalPorts(nil)
	wantNoProblems(t, e, "web")
}

// No value of an env file or a workload_secret is in a problem, or in the error
// that is logged and returned to the control plane: not when the file is refused,
// and not when the runtime puts its input into the error.
func TestProblemsHideSecretValues(t *testing.T) {
	ctx := context.Background()
	const fileValue, secretValue = "file-\"value\"-1", "secret-value-2"
	root := t.TempDir()
	writeSecret(t, root, "sec", "key", fileValue+"\n")
	writeSecret(t, root, "sec", "big", strings.Repeat(fileValue, maxEnvFileBytes))
	f := newFake()
	f.images["nginx:1"] = true
	spec := nginx()
	spec.EnvFiles = []string{"A=sec/key"}
	spec.SecretEnv = []string{"B=s"}
	spec.Secrets = map[string]Secret{"s": {Value: secretValue, Tag: "t"}}
	leak := errors.New(`invalid environment A=` + fileValue + ` ("file-\"value\"-1") B=` + secretValue)

	check := func(e *Engine, err error, reason string) {
		t.Helper()
		p := wantProblem(t, e, "web", AreaContainer, reason, "")
		for _, s := range []string{p.Message, err.Error()} {
			for _, v := range []string{"value", "secret-"} {
				if strings.Contains(s, v) {
					t.Fatalf("%s: %q is in %q", reason, v, s)
				}
			}
		}
	}
	f.createErr = map[string]error{"web": leak}
	e := NewEngine(f, nil, WithVolumeRoot(root))
	check(e, e.Apply(ctx, []Spec{spec}), ReasonCreateFailed)
	f.createErr = nil
	f.startErr = leak
	check(e, e.Converge(ctx), ReasonStartFailed)

	f.startErr = leak
	pod := spec
	pod.Network = NetworkPod
	e = NewEngine(newFakeWith(f), nil, WithVolumeRoot(root), WithNetworkGate((&fakeGate{ready: true}).check))
	if err := e.Apply(ctx, []Spec{pod}); err != nil {
		t.Fatal(err)
	}
	check(e, e.StartReady(ctx), ReasonStartFailed)

	spec.EnvFiles = []string{"A=sec/big"}
	e = NewEngine(newFakeWith(f), nil, WithVolumeRoot(root))
	check(e, e.Apply(ctx, []Spec{spec}), ReasonEnvFileFailed)
}

// newFakeWith is an empty runtime with f's images and its error of the next start.
func newFakeWith(f *fakeRuntime) *fakeRuntime {
	n := newFake()
	n.images, n.startErr = f.images, f.startErr
	return n
}

func TestProblemMessageIsCapped(t *testing.T) {
	got := oneLine(strings.Repeat("あ", maxProblemMessage) + "\n")
	if len(got) > maxProblemMessage+3 || !strings.HasSuffix(got, "あ...") {
		t.Fatalf("%d bytes, end %q", len(got), got[len(got)-8:])
	}
	if got := oneLine("a\n\tb\xff"); got != "a b?" {
		t.Fatalf("got %q", got)
	}
}

// A host-network container kept while its pod-network replacement pulls has no
// pod network to miss.
func TestKeptHostContainerHasNoPodNetworkProblem(t *testing.T) {
	ctx := context.Background()
	f := newFake()
	e := NewEngine(f, nil, WithNetworkGate((&fakeGate{}).check))
	defer e.Close()
	host := podSpec()
	host.Network, host.Ports = NetworkHost, nil
	if err := applySettled(ctx, e, []Spec{host}); err != nil {
		t.Fatal(err)
	}
	f.pullGate = make(chan struct{})
	next := podSpec()
	next.Image = "a:2"
	if err := e.Apply(ctx, []Spec{next}); err != nil {
		t.Fatal(err)
	}
	if err := e.StartReady(ctx); err != nil {
		t.Fatal(err)
	}
	if st := statusOf(t, e, "web"); st.State != "RUNNING" || st.Pull.State != PullStatePulling {
		t.Fatalf("status %+v: want the host container running while the image pulls", st)
	}
	wantNoProblems(t, e, "web")
}

// A pod whose IP cannot be read is no endpoint, so its owner cannot report on
// its local_ports: the engine does, until the IP is back.
func TestNoPodIPIsALocalPortsProblem(t *testing.T) {
	ctx := context.Background()
	f := newFake()
	e := NewEngine(f, nil)
	spec := podSpec()
	spec.LocalPorts = []string{"tcp:8090:9090"}
	if err := applySettled(ctx, e, []Spec{spec}); err != nil {
		t.Fatal(err)
	}
	id := f.podOf("web")
	ip := f.podIPs[id]
	delete(f.podIPs, id)
	if eps, err := e.Endpoints(ctx); err == nil || len(eps) != 0 {
		t.Fatalf("endpoints %v, %v: want none and an error", eps, err)
	}
	e.ReportLocalPorts(nil)
	wantProblem(t, e, "web", AreaLocalPorts, ReasonNoPodIP, "no IPv4 pod IP")
	f.podIPs[id] = ip
	if _, err := e.Endpoints(ctx); err != nil {
		t.Fatal(err)
	}
	wantNoProblems(t, e, "web")
}
