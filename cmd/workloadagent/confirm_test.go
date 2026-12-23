package main

import (
	"context"
	"errors"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	pb "github.com/on-keyday/kscale/protobuf/proto"
	criapi "github.com/on-keyday/kscale/protobuf/proto/cri"
	"github.com/on-keyday/kscale/workload"
)

// failingRuntime is a gateRuntime whose lists can fail, as with the runtime down.
type failingRuntime struct {
	*gateRuntime
	down bool
}

func (r *failingRuntime) ListPodSandbox(ctx context.Context, req *criapi.ListPodSandboxRequest) (*criapi.ListPodSandboxResponse, error) {
	if r.down {
		return nil, errors.New("runtime down")
	}
	return r.gateRuntime.ListPodSandbox(ctx, req)
}

// The datapath gets a confirmation only for the push whose set it was synced with, on
// the connection that push came on.
func TestConfirmOnlyWhatTheDatapathRuns(t *testing.T) {
	rt := &failingRuntime{gateRuntime: &gateRuntime{pods: map[string]*criapi.PodSandbox{}, ctrs: map[string]*criapi.Container{}}}
	dp := &gateDatapath{attached: true}
	engine := newEngine(rt, dp, nil)
	defer engine.Close()
	logger := slog.New(slog.DiscardHandler)
	sync := &endpointSync{engine: engine, dp: dp, logger: logger}
	onConn := func(conn uint64) *workloadService {
		return &workloadService{engine: engine, sync: sync, conn: conn, logger: logger}
	}
	ctx := context.Background()
	confirm := func(conn, gen uint64) {
		t.Helper()
		if _, err := onConn(conn).ConfirmContainers(ctx, &pb.WorkloadServiceConfirmContainersRequest{Generation: gen}); err != nil {
			t.Fatal(err)
		}
	}
	want := func(n int, what string) {
		t.Helper()
		if len(dp.confirmed) != n {
			t.Fatalf("%s: %d confirmations in the datapath, want %d", what, len(dp.confirmed), n)
		}
	}

	confirm(1, 100)
	want(0, "before any push")
	req := containersReq(100, "a")
	req.Containers[0].Network = workload.NetworkPod
	if _, err := onConn(1).ApplyContainers(ctx, req); err != nil {
		t.Fatal(err)
	}
	want(1, "the push itself")
	if dp.asked == 0 || dp.early {
		t.Fatalf("readiness asked %d times, before the confirmation: %v", dp.asked, dp.early)
	}
	confirm(1, 100)
	want(2, "the set still current")
	if dp.confirmed[1] <= dp.confirmed[0] {
		t.Fatalf("times %v do not move on", dp.confirmed)
	}
	confirm(1, 101)
	want(2, "a set this node has not got")
	sync.run(ctx)
	want(2, "a sync of the older set")

	// The runtime does not answer. The same set in a new push (something changed for
	// another node) is what the datapath has; another set is not.
	rt.down = true
	req.Generation = 101
	if _, err := onConn(1).ApplyContainers(ctx, req); err == nil {
		t.Fatal("no error from a runtime that is down")
	}
	want(3, "the same set in a new push")
	confirm(1, 101)
	want(4, "the same set still current")
	req.Generation = 102
	req.Containers = append(req.Containers, containersReq(0, "b").Containers...)
	if _, err := onConn(1).ApplyContainers(ctx, req); err == nil {
		t.Fatal("no error from a runtime that is down")
	}
	confirm(1, 102)
	want(4, "a push that is not in the datapath")
	rt.down = false
	sync.run(ctx)
	want(5, "once it is")

	// A new control plane process may use the same generation for another set.
	confirm(2, 101)
	want(5, "a push of another connection")
	req.Generation = 101
	if _, err := onConn(2).ApplyContainers(ctx, req); err != nil {
		t.Fatal(err)
	}
	want(7, "the push on the new connection, before and after its converge")
	last := dp.confirmed[6]
	confirm(1, 101)
	confirm(2, 100)
	want(7+2, "late words of the past do not hide the last one, nor renew it")
	if dp.confirmed[8] != last {
		t.Fatalf("a word about an earlier push moved the time: %v", dp.confirmed)
	}
}

// A set restored from the node's record is nobody's confirmation.
func TestRestoredSetIsNotConfirmed(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), recordFile)
	rt := &gateRuntime{pods: map[string]*criapi.PodSandbox{}, ctrs: map[string]*criapi.Container{}}
	before := newEngine(rt, &gateDatapath{}, nil, workload.WithRecord(path))
	if err := before.Apply(ctx, []workload.Spec{{Name: "a", Image: "a:1"}}); err != nil {
		t.Fatal(err)
	}
	before.Close()
	dp := &gateDatapath{}
	engine := newEngine(rt, dp, nil, workload.WithRecord(path))
	defer engine.Close()
	if ok, err := engine.Restore(ctx, 0); !ok || err != nil {
		t.Fatalf("Restore = %v, %v", ok, err)
	}
	(&endpointSync{engine: engine, dp: dp, logger: slog.New(slog.DiscardHandler)}).run(ctx)
	if len(dp.confirmed) != 0 {
		t.Fatal("the restored set was taken as confirmed")
	}
}

// blockingRuntime does not answer a list while the test holds it.
type blockingRuntime struct {
	*gateRuntime
	hold    chan struct{} // closed: answers
	blocked chan struct{} // gets one value per list that waits
}

func (r *blockingRuntime) ListPodSandbox(ctx context.Context, req *criapi.ListPodSandboxRequest) (*criapi.ListPodSandboxResponse, error) {
	select {
	case <-r.hold:
	default:
		r.blocked <- struct{}{}
		<-r.hold
	}
	return r.gateRuntime.ListPodSandbox(ctx, req)
}

// The engine calls these one at a time.
func (r *blockingRuntime) StopContainer(context.Context, *criapi.StopContainerRequest) (*criapi.StopContainerResponse, error) {
	return &criapi.StopContainerResponse{}, nil
}

func (r *blockingRuntime) RemoveContainer(_ context.Context, req *criapi.RemoveContainerRequest) (*criapi.RemoveContainerResponse, error) {
	delete(r.ctrs, req.ContainerId)
	return &criapi.RemoveContainerResponse{}, nil
}

func (r *blockingRuntime) StopPodSandbox(context.Context, *criapi.StopPodSandboxRequest) (*criapi.StopPodSandboxResponse, error) {
	return &criapi.StopPodSandboxResponse{}, nil
}

func (r *blockingRuntime) RemovePodSandbox(_ context.Context, req *criapi.RemovePodSandboxRequest) (*criapi.RemovePodSandboxResponse, error) {
	delete(r.pods, req.PodSandboxId)
	return &criapi.RemovePodSandboxResponse{}, nil
}

type chanDatapath struct {
	*gateDatapath
	confirms chan uint64
}

func (d *chanDatapath) Confirm(at uint64) error { d.confirms <- at; return nil }

// The runtime does not answer, and a converge holds the engine for as long. The pushes
// that bring the set the datapath has are confirmed all the same; another set is not.
func TestConfirmedWhileConvergeHangs(t *testing.T) {
	rt := &blockingRuntime{gateRuntime: &gateRuntime{pods: map[string]*criapi.PodSandbox{}, ctrs: map[string]*criapi.Container{}},
		hold: make(chan struct{}), blocked: make(chan struct{}, 10)}
	close(rt.hold)
	dp := &chanDatapath{&gateDatapath{attached: true}, make(chan uint64, 100)}
	engine := newEngine(rt, dp, nil)
	defer engine.Close()
	logger := slog.New(slog.DiscardHandler)
	svc := &workloadService{engine: engine, sync: &endpointSync{engine: engine, dp: dp, logger: logger}, conn: 1, logger: logger}
	ctx := context.Background()
	push := func(gen uint64, names ...string) error {
		_, err := svc.ApplyContainers(ctx, containersReq(gen, names...))
		return err
	}
	confirm := func(gen uint64) {
		t.Helper()
		if _, err := svc.ConfirmContainers(ctx, &pb.WorkloadServiceConfirmContainersRequest{Generation: gen}); err != nil {
			t.Fatal(err)
		}
	}
	want := func(what string) {
		t.Helper()
		select {
		case <-dp.confirms:
		case <-time.After(10 * time.Second):
			t.Fatalf("%s: not confirmed", what)
		}
	}
	none := func(what string) {
		t.Helper()
		select {
		case <-dp.confirms:
			t.Fatalf("%s: confirmed", what)
		case <-time.After(50 * time.Millisecond):
		}
	}
	if err := push(100, "a"); err != nil {
		t.Fatal(err)
	}
	want("the push")

	rt.hold = make(chan struct{})
	done := make(chan error, 10)
	go func() { done <- engine.Converge(ctx) }()
	<-rt.blocked // the engine is held from here on
	go func() { done <- push(101, "a") }()
	want("the same set in a new push")
	confirm(101)
	want("the same set still current")
	go func() { done <- push(102, "a", "b") }()
	none("another set, on its way")
	confirm(102)
	none("another set, not in the datapath")
	go func() { done <- push(103, "a") }() // taken back before the engine took it
	want("the set the datapath has all along")
	confirm(103)
	want("that set still current")

	close(rt.hold)
	for range 4 {
		if err := <-done; err != nil && !errors.Is(err, workload.ErrStalePush) {
			t.Fatal(err)
		}
	}
	for len(dp.confirms) > 0 {
		<-dp.confirms
	}
	confirm(103)
	want("after the runtime answers")
}

// While another set goes into the datapath, what is said about the last one is not
// passed on, and once it is there, only what is said about it.
func TestConfirmationsWhileSyncing(t *testing.T) {
	a, b := []workload.Spec{{Name: "a"}}, []workload.Spec{{Name: "b"}}
	set := func(specs []workload.Spec) map[string]workload.Spec {
		return map[string]workload.Spec{specs[0].Name: specs[0]}
	}
	var c confirmations
	confirmed := func() (ok bool) {
		_ = c.apply(func(uint64) error { ok = true; return nil })
		return ok
	}
	first, second := workload.PushOrder{Conn: 1, Gen: 1}, workload.PushOrder{Conn: 1, Gen: 2}
	c.arrived(first, a)
	c.heard(first, 1)
	c.syncing(set(a))
	c.synced(set(a))
	if !confirmed() {
		t.Fatal("the set in the datapath is not confirmed")
	}
	c.syncing(set(a))
	if !confirmed() {
		t.Fatal("not confirmed while the same set is synced again")
	}
	c.syncing(set(b))
	if confirmed() {
		t.Fatal("confirmed while another set goes in")
	}
	c.synced(set(b))
	if confirmed() {
		t.Fatal("another set confirmed")
	}
	c.arrived(second, b)
	c.heard(second, 2)
	c.arrived(first, a) // late
	if !confirmed() {
		t.Fatal("a late push hides the last one")
	}
}
