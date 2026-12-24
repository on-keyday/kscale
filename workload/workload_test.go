package workload

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	criapi "github.com/on-keyday/kscale/protobuf/proto/cri"
)

// fakeRuntime models a containerd-ish CRI: sandboxes and containers as maps,
// mutated by the lifecycle calls and filtered by label on the List calls. It
// records call counts so tests can assert idempotency (no needless recreate).
// The image side (images/pulled/pullGate/pullErr) is guarded by imu because
// pulls run on the engine's background goroutines.
type fakeRuntime struct {
	nextID   int
	pods     map[string]*criapi.PodSandbox
	ctrs     map[string]*criapi.Container
	imu      sync.Mutex
	images   map[string]bool // present in the runtime
	pulled   []string
	pullGate chan struct{} // if set, PullImage blocks until it is closed
	pullErr  error         // if set, PullImage fails with it
	creates  int
	removes  int
	starts   []string // StartContainer calls that started a container, by id
	startErr error    // if set, StartContainer fails once
	runErr   error    // if set, RunPodSandbox fails once
	// createErr, by container name, fails every CreateContainer of it.
	createErr map[string]error
	modes     map[string]criapi.NamespaceMode         // sandbox id -> requested network mode
	mounts    map[string][]*criapi.Mount              // container id -> requested mounts
	cdi       map[string][]*criapi.CDIDevice          // container id -> requested CDI devices
	podIPs    map[string]string                       // sandbox id -> IP PodSandboxStatus reports
	podIP6s   map[string]string                       // sandbox id -> its additional IP
	cgroups   map[string]string                       // sandbox or container id -> CgroupParent its request carried
	linux     map[string]*criapi.LinuxContainerConfig // container id -> requested Linux config
	envs      map[string][]*criapi.KeyValue           // container id -> requested env
	stops     []int64                                 // StopContainer timeouts, in call order
	// res is each container's resources as the runtime records them (what
	// ContainerStatus reports); updates are the UpdateContainerResources calls.
	res       map[string]*criapi.LinuxContainerResources
	updates   []*criapi.UpdateContainerResourcesRequest
	updateErr error // if set, UpdateContainerResources fails with it
	statusErr error // if set, ContainerStatus fails with it
	// statusHook, if set, runs before ContainerStatus answers: a runtime read
	// that takes wall-clock time, or one during which a container exits.
	statusHook func(id string)
	// imageID and imageDigest are the image_ref of a listed container and of a
	// container's status, as containerd fills them.
	imageID, imageDigest string
	noRes                bool // if set, ContainerStatus reports no resources (an older runtime)
	// exits are the exit details ContainerStatus reports, by container id (set by
	// crash).
	exits map[string]*criapi.ContainerStatus
	// logDirs / logPaths are the LogDirectory of each sandbox and the LogPath of
	// each container, by id; reopens the ReopenContainerLog calls, by container
	// id; reopenErr, if set, fails them.
	logDirs   map[string]string
	logPaths  map[string]string
	reopens   []string
	reopenErr error
	// logFiles are the log files the runtime holds open, by container id.
	// asRuntime, if set, runs fn as the runtime's user (see openLog).
	logFiles  map[string]*os.File
	asRuntime func(fn func())
	stopErr   error  // if set, StopContainer fails with it
	stopHook  func() // if set, runs in StopContainer: a stop that takes time
	// handlers is what Status reports; sandboxes are the RunPodSandbox requests, by
	// sandbox id.
	handlers  []*criapi.RuntimeHandler
	sandboxes map[string]*criapi.RunPodSandboxRequest
}

// ReopenContainerLog does what the runtime does for a running container:
// opens the log file again by path (creating it), and refuses any other.
func (f *fakeRuntime) ReopenContainerLog(_ context.Context, r *criapi.ReopenContainerLogRequest) (*criapi.ReopenContainerLogResponse, error) {
	f.reopens = append(f.reopens, r.ContainerId)
	if f.reopenErr != nil {
		return nil, f.reopenErr
	}
	c, ok := f.ctrs[r.ContainerId]
	if !ok || c.State != criapi.ContainerState_CONTAINER_RUNNING {
		return nil, errors.New("container is not running")
	}
	if err := f.openLog(r.ContainerId); err != nil {
		return nil, err
	}
	return &criapi.ReopenContainerLogResponse{}, nil
}

// openLog opens a container's log file as the runtime does at every start and
// reopen (append, created if missing) and holds it open: what the container
// prints goes to that file, renamed or not, until the next open. A file the
// runtime had to create is its own user's, not the agent's. Unless asRuntime
// makes that so, mode 0 stands in for it: the agent cannot open the file
// (except as root, which can open any).
func (f *fakeRuntime) openLog(id string) error {
	f.closeLog(id)
	p := f.logPaths[id]
	if p == "" {
		return nil
	}
	path := filepath.Join(f.logDirs[f.ctrs[id].PodSandboxId], p)
	open := func() error {
		_, statErr := os.Lstat(path)
		lf, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
		if err != nil {
			return err
		}
		f.logFiles[id] = lf
		if statErr != nil && f.asRuntime == nil {
			return lf.Chmod(0)
		}
		return nil
	}
	if f.asRuntime == nil {
		return open()
	}
	var err error
	f.asRuntime(func() { err = open() })
	return err
}

func (f *fakeRuntime) closeLog(id string) {
	if lf := f.logFiles[id]; lf != nil {
		lf.Close()
		delete(f.logFiles, id)
	}
}

func newFake() *fakeRuntime {
	return &fakeRuntime{pods: map[string]*criapi.PodSandbox{}, ctrs: map[string]*criapi.Container{},
		images: map[string]bool{}, modes: map[string]criapi.NamespaceMode{}, podIPs: map[string]string{},
		mounts: map[string][]*criapi.Mount{}, cdi: map[string][]*criapi.CDIDevice{}, cgroups: map[string]string{},
		linux: map[string]*criapi.LinuxContainerConfig{}, envs: map[string][]*criapi.KeyValue{},
		res: map[string]*criapi.LinuxContainerResources{}, exits: map[string]*criapi.ContainerStatus{},
		logDirs: map[string]string{}, logPaths: map[string]string{}, logFiles: map[string]*os.File{},
		sandboxes: map[string]*criapi.RunPodSandboxRequest{}}
}

// crash makes the named container exit with code/reason after running from
// started to finished, as the runtime would report it.
func (f *fakeRuntime) crash(name string, code int32, reason string, started, finished time.Time) *criapi.Container {
	c := f.byName(name)
	c.State = criapi.ContainerState_CONTAINER_EXITED
	f.closeLog(c.Id)
	f.exits[c.Id] = &criapi.ContainerStatus{StartedAt: started.UnixNano(), FinishedAt: finished.UnixNano(), ExitCode: code, Reason: reason}
	return c
}

func (f *fakeRuntime) id(prefix string) string {
	f.nextID++
	return fmt.Sprintf("%s-%d", prefix, f.nextID)
}

func labelMatch(have map[string]string, want map[string]string) bool {
	for k, v := range want {
		if have[k] != v {
			return false
		}
	}
	return true
}

func (f *fakeRuntime) PullImage(ctx context.Context, r *criapi.PullImageRequest) (*criapi.PullImageResponse, error) {
	f.imu.Lock()
	f.pulled = append(f.pulled, r.Image.Image)
	gate, perr := f.pullGate, f.pullErr
	f.imu.Unlock()
	if gate != nil {
		select {
		case <-gate:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if perr != nil {
		return nil, perr
	}
	f.imu.Lock()
	f.images[r.Image.Image] = true
	f.imu.Unlock()
	return &criapi.PullImageResponse{ImageRef: r.Image.Image}, nil
}

func (f *fakeRuntime) ImageStatus(_ context.Context, r *criapi.ImageStatusRequest) (*criapi.ImageStatusResponse, error) {
	f.imu.Lock()
	defer f.imu.Unlock()
	if !f.images[r.Image.Image] {
		return &criapi.ImageStatusResponse{}, nil // containerd: absent = nil image, no error
	}
	return &criapi.ImageStatusResponse{Image: &criapi.Image{Id: r.Image.Image}}, nil
}

func (f *fakeRuntime) pullCount() int {
	f.imu.Lock()
	defer f.imu.Unlock()
	return len(f.pulled)
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !cond(); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("condition not reached within 5s")
		}
	}
}

// applySettled applies specs, lets the background pulls it started land, and
// converges once more — the synchronous outcome the lifecycle tests assert on.
func applySettled(ctx context.Context, e *Engine, specs []Spec) error {
	if err := e.Apply(ctx, specs); err != nil {
		return err
	}
	e.pullWG.Wait()
	return e.Converge(ctx)
}

func (f *fakeRuntime) RunPodSandbox(_ context.Context, r *criapi.RunPodSandboxRequest) (*criapi.RunPodSandboxResponse, error) {
	if f.runErr != nil {
		err := f.runErr
		f.runErr = nil
		return nil, err
	}
	id := f.id("pod")
	f.pods[id] = &criapi.PodSandbox{Id: id, Metadata: &criapi.PodSandboxMetadata{Name: r.Config.Metadata.Name}, Labels: r.Config.Labels, State: criapi.PodSandboxState_SANDBOX_READY}
	f.modes[id] = r.Config.Linux.SecurityContext.NamespaceOptions.Network
	f.cgroups[id] = r.Config.Linux.CgroupParent
	f.logDirs[id] = r.Config.LogDirectory
	f.sandboxes[id] = r
	if f.modes[id] == criapi.NamespaceMode_POD {
		f.podIPs[id] = fmt.Sprintf("10.200.0.%d", f.nextID)
	}
	return &criapi.RunPodSandboxResponse{PodSandboxId: id}, nil
}

func (f *fakeRuntime) Status(context.Context, *criapi.StatusRequest) (*criapi.StatusResponse, error) {
	return &criapi.StatusResponse{RuntimeHandlers: f.handlers}, nil
}

func (f *fakeRuntime) PodSandboxStatus(_ context.Context, r *criapi.PodSandboxStatusRequest) (*criapi.PodSandboxStatusResponse, error) {
	st := &criapi.PodSandboxStatus{Id: r.PodSandboxId}
	if ip, ok := f.podIPs[r.PodSandboxId]; ok {
		st.Network = &criapi.PodSandboxNetworkStatus{Ip: ip}
		if ip6, ok := f.podIP6s[r.PodSandboxId]; ok {
			st.Network.AdditionalIps = []*criapi.PodIP{{Ip: ip6}}
		}
	}
	return &criapi.PodSandboxStatusResponse{Status: st}, nil
}

// podOf returns the sandbox a named container runs in.
func (f *fakeRuntime) podOf(name string) string {
	if c := f.byName(name); c != nil {
		return c.PodSandboxId
	}
	return ""
}

func (f *fakeRuntime) StopPodSandbox(_ context.Context, r *criapi.StopPodSandboxRequest) (*criapi.StopPodSandboxResponse, error) {
	if p, ok := f.pods[r.PodSandboxId]; ok {
		p.State = criapi.PodSandboxState_SANDBOX_NOTREADY
	}
	return &criapi.StopPodSandboxResponse{}, nil
}

func (f *fakeRuntime) RemovePodSandbox(_ context.Context, r *criapi.RemovePodSandboxRequest) (*criapi.RemovePodSandboxResponse, error) {
	delete(f.pods, r.PodSandboxId)
	return &criapi.RemovePodSandboxResponse{}, nil
}

func (f *fakeRuntime) ListPodSandbox(_ context.Context, r *criapi.ListPodSandboxRequest) (*criapi.ListPodSandboxResponse, error) {
	var out []*criapi.PodSandbox
	for _, p := range f.pods {
		if r.Filter == nil || labelMatch(p.Labels, r.Filter.LabelSelector) {
			out = append(out, p)
		}
	}
	return &criapi.ListPodSandboxResponse{Items: out}, nil
}

func (f *fakeRuntime) CreateContainer(_ context.Context, r *criapi.CreateContainerRequest) (*criapi.CreateContainerResponse, error) {
	if err := f.createErr[r.Config.Metadata.Name]; err != nil {
		return nil, err
	}
	f.creates++
	id := f.id("ctr")
	f.mounts[id] = r.Config.Mounts
	f.cdi[id] = r.Config.CDIDevices
	f.linux[id] = r.Config.Linux
	f.envs[id] = r.Config.Envs
	f.logPaths[id] = r.Config.LogPath
	rec := &criapi.LinuxContainerResources{}
	if r.Config.Linux != nil && r.Config.Linux.Resources != nil {
		mergeResources(rec, r.Config.Linux.Resources)
	}
	f.res[id] = rec
	f.cgroups[id] = r.SandboxConfig.Linux.CgroupParent
	f.ctrs[id] = &criapi.Container{
		Id:           id,
		PodSandboxId: r.PodSandboxId,
		Metadata:     &criapi.ContainerMetadata{Name: r.Config.Metadata.Name},
		Image:        r.Config.Image,
		ImageRef:     f.imageID,
		Labels:       r.Config.Labels,
		Annotations:  r.Config.Annotations,
		State:        criapi.ContainerState_CONTAINER_CREATED,
	}
	return &criapi.CreateContainerResponse{ContainerId: id}, nil
}

func (f *fakeRuntime) StartContainer(_ context.Context, r *criapi.StartContainerRequest) (*criapi.StartContainerResponse, error) {
	if f.startErr != nil {
		err := f.startErr
		f.startErr = nil
		return nil, err
	}
	if c, ok := f.ctrs[r.ContainerId]; ok {
		if err := f.openLog(r.ContainerId); err != nil {
			return nil, err
		}
		c.State = criapi.ContainerState_CONTAINER_RUNNING
		f.starts = append(f.starts, r.ContainerId)
	}
	return &criapi.StartContainerResponse{}, nil
}

func (f *fakeRuntime) StopContainer(_ context.Context, r *criapi.StopContainerRequest) (*criapi.StopContainerResponse, error) {
	f.stops = append(f.stops, r.Timeout)
	if f.stopHook != nil {
		f.stopHook()
	}
	if f.stopErr != nil {
		return nil, f.stopErr
	}
	if c, ok := f.ctrs[r.ContainerId]; ok {
		c.State = criapi.ContainerState_CONTAINER_EXITED
		f.closeLog(r.ContainerId)
	}
	return &criapi.StopContainerResponse{}, nil
}

func (f *fakeRuntime) RemoveContainer(_ context.Context, r *criapi.RemoveContainerRequest) (*criapi.RemoveContainerResponse, error) {
	f.removes++
	delete(f.ctrs, r.ContainerId)
	return &criapi.RemoveContainerResponse{}, nil
}

func (f *fakeRuntime) ListContainers(_ context.Context, r *criapi.ListContainersRequest) (*criapi.ListContainersResponse, error) {
	var out []*criapi.Container
	for _, c := range f.ctrs {
		if r.Filter == nil || labelMatch(c.Labels, r.Filter.LabelSelector) {
			out = append(out, c)
		}
	}
	return &criapi.ListContainersResponse{Containers: out}, nil
}

// mergeResources applies r onto rec the way containerd does: a zero field keeps
// the recorded value.
func mergeResources(rec, r *criapi.LinuxContainerResources) {
	if r.CpuPeriod != 0 {
		rec.CpuPeriod = r.CpuPeriod
	}
	if r.CpuQuota != 0 {
		rec.CpuQuota = r.CpuQuota
	}
	if r.MemoryLimitInBytes != 0 {
		rec.MemoryLimitInBytes = r.MemoryLimitInBytes
	}
	if r.MemorySwapLimitInBytes != 0 {
		rec.MemorySwapLimitInBytes = r.MemorySwapLimitInBytes
	}
	if len(r.Unified) > 0 {
		merged := maps.Clone(rec.Unified)
		if merged == nil {
			merged = map[string]string{}
		}
		maps.Copy(merged, r.Unified)
		rec.Unified = merged
	}
}

func (f *fakeRuntime) ContainerStatus(_ context.Context, r *criapi.ContainerStatusRequest) (*criapi.ContainerStatusResponse, error) {
	if f.statusHook != nil {
		f.statusHook(r.ContainerId)
	}
	if f.statusErr != nil {
		return nil, f.statusErr
	}
	rec, ok := f.res[r.ContainerId]
	if !ok {
		return nil, fmt.Errorf("container %q not found", r.ContainerId)
	}
	if f.noRes {
		return &criapi.ContainerStatusResponse{Status: &criapi.ContainerStatus{Id: r.ContainerId, ImageRef: f.imageDigest, Mounts: f.mounts[r.ContainerId]}}, nil
	}
	cp := *rec
	st := &criapi.ContainerStatus{Id: r.ContainerId, ImageRef: f.imageDigest, Mounts: f.mounts[r.ContainerId], Resources: &criapi.ContainerResources{Linux: &cp}}
	if x := f.exits[r.ContainerId]; x != nil {
		st.StartedAt, st.FinishedAt, st.ExitCode, st.Reason = x.StartedAt, x.FinishedAt, x.ExitCode, x.Reason
	}
	return &criapi.ContainerStatusResponse{Status: st}, nil
}

func (f *fakeRuntime) UpdateContainerResources(_ context.Context, r *criapi.UpdateContainerResourcesRequest) (*criapi.UpdateContainerResourcesResponse, error) {
	f.updates = append(f.updates, r)
	if f.updateErr != nil {
		return nil, f.updateErr
	}
	rec, ok := f.res[r.ContainerId]
	if !ok {
		return nil, fmt.Errorf("container %q not found", r.ContainerId)
	}
	mergeResources(rec, r.Linux)
	return &criapi.UpdateContainerResourcesResponse{}, nil
}

// byName returns the single managed container with metadata.name == name.
func (f *fakeRuntime) byName(name string) *criapi.Container {
	for _, c := range f.ctrs {
		if c.Metadata.Name == name {
			return c
		}
	}
	return nil
}

func nginx() Spec {
	return Spec{Name: "web", Image: "nginx:1", Args: []string{"-g", "daemon off;"}, Env: []string{"TZ=UTC"}, Restart: "always"}
}

func TestApplyCreatesAndRuns(t *testing.T) {
	f := newFake()
	e := NewEngine(f, nil)
	if err := applySettled(context.Background(), e, []Spec{nginx()}); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	c := f.byName("web")
	if c == nil || c.State != criapi.ContainerState_CONTAINER_RUNNING {
		t.Fatalf("web not running: %+v", c)
	}
	if len(f.pods) != 1 {
		t.Fatalf("expected 1 sandbox, got %d", len(f.pods))
	}
	if len(f.pulled) != 1 || f.pulled[0] != "nginx:1" {
		t.Fatalf("image not pulled: %v", f.pulled)
	}
}

func TestReapplySameSpecIsNoop(t *testing.T) {
	f := newFake()
	e := NewEngine(f, nil)
	ctx := context.Background()
	if err := applySettled(ctx, e, []Spec{nginx()}); err != nil {
		t.Fatal(err)
	}
	createsAfterFirst := f.creates
	// Re-apply identical spec several times; nothing should be recreated.
	for i := 0; i < 3; i++ {
		if err := applySettled(ctx, e, []Spec{nginx()}); err != nil {
			t.Fatal(err)
		}
	}
	if f.creates != createsAfterFirst {
		t.Fatalf("idempotency broken: %d creates after first, %d after re-applies", createsAfterFirst, f.creates)
	}
	if err := e.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	if f.creates != createsAfterFirst {
		t.Fatalf("Converge recreated a matching running container")
	}
}

func TestChangedSpecRecreates(t *testing.T) {
	f := newFake()
	e := NewEngine(f, nil)
	ctx := context.Background()
	if err := applySettled(ctx, e, []Spec{nginx()}); err != nil {
		t.Fatal(err)
	}
	oldID := f.byName("web").Id

	changed := nginx()
	changed.Image = "nginx:2"
	if err := applySettled(ctx, e, []Spec{changed}); err != nil {
		t.Fatal(err)
	}
	c := f.byName("web")
	if c == nil || c.Id == oldID {
		t.Fatalf("container not recreated on image change (id %q)", c.Id)
	}
	if c.Image.Image != "nginx:2" || c.State != criapi.ContainerState_CONTAINER_RUNNING {
		t.Fatalf("recreated container wrong: %+v", c)
	}
	if len(f.ctrs) != 1 || len(f.pods) != 1 {
		t.Fatalf("stale container/sandbox left behind: %d ctrs %d pods", len(f.ctrs), len(f.pods))
	}
}

func TestUndesiredIsRemoved(t *testing.T) {
	f := newFake()
	e := NewEngine(f, nil)
	ctx := context.Background()
	two := []Spec{nginx(), {Name: "api", Image: "api:1", Restart: "never"}}
	if err := applySettled(ctx, e, two); err != nil {
		t.Fatal(err)
	}
	if len(f.ctrs) != 2 {
		t.Fatalf("expected 2 containers, got %d", len(f.ctrs))
	}
	// Drop "api" from the desired set.
	if err := applySettled(ctx, e, []Spec{nginx()}); err != nil {
		t.Fatal(err)
	}
	if f.byName("api") != nil {
		t.Fatalf("api should have been removed")
	}
	if f.byName("web") == nil || len(f.ctrs) != 1 || len(f.pods) != 1 {
		t.Fatalf("web should remain alone: %d ctrs %d pods", len(f.ctrs), len(f.pods))
	}
}

// A restarted agent's engine has not been told the desired set yet: its periodic
// converge must not take the empty set as "remove everything". Only an Apply —
// the control plane's set, empty included — may remove what the last process ran.
func TestConvergeBeforeApplyKeepsManaged(t *testing.T) {
	f := newFake()
	ctx := context.Background()
	// The previous agent process ran these.
	prev := NewEngine(f, nil)
	if err := applySettled(ctx, prev, []Spec{nginx(), {Name: "api", Image: "api:1", Restart: "never", Network: NetworkPod}}); err != nil {
		t.Fatal(err)
	}
	prev.Close()
	stops, removes, creates := len(f.stops), f.removes, f.creates

	e := NewEngine(f, nil)
	defer e.Close()
	for i := 0; i < 2; i++ {
		if err := e.Converge(ctx); err != nil {
			t.Fatalf("Converge: %v", err)
		}
	}
	if len(f.stops) != stops || f.removes != removes || f.creates != creates {
		t.Fatalf("converge before any Apply touched the runtime: stops %d->%d removes %d->%d creates %d->%d",
			stops, len(f.stops), removes, f.removes, creates, f.creates)
	}
	for _, name := range []string{"web", "api"} {
		c := f.byName(name)
		if c == nil || c.State != criapi.ContainerState_CONTAINER_RUNNING {
			t.Fatalf("%s not left running: %+v", name, c)
		}
	}
	for id, p := range f.pods {
		if p.State != criapi.PodSandboxState_SANDBOX_READY {
			t.Fatalf("sandbox %s stopped before any Apply", id)
		}
	}

	// The control plane's empty set is authoritative: everything goes.
	if err := e.Apply(ctx, nil); err != nil {
		t.Fatalf("Apply(nil): %v", err)
	}
	if len(f.ctrs) != 0 || len(f.pods) != 0 {
		t.Fatalf("Apply(nil) left %d containers, %d sandboxes", len(f.ctrs), len(f.pods))
	}
}

func TestRestartAlwaysRecreatesExited(t *testing.T) {
	f := newFake()
	e := NewEngine(f, nil)
	ctx := context.Background()
	if err := applySettled(ctx, e, []Spec{nginx()}); err != nil {
		t.Fatal(err)
	}
	// Simulate a crash: the container exits out from under us.
	f.byName("web").State = criapi.ContainerState_CONTAINER_EXITED
	oldID := f.byName("web").Id

	if err := e.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	c := f.byName("web")
	if c == nil || c.State != criapi.ContainerState_CONTAINER_RUNNING || c.Id == oldID {
		t.Fatalf("restart=always did not recreate exited container: %+v", c)
	}
}

func TestRestartNeverLeavesExited(t *testing.T) {
	f := newFake()
	e := NewEngine(f, nil)
	ctx := context.Background()
	spec := Spec{Name: "job", Image: "job:1", Restart: "never"}
	if err := applySettled(ctx, e, []Spec{spec}); err != nil {
		t.Fatal(err)
	}
	f.byName("job").State = criapi.ContainerState_CONTAINER_EXITED
	oldID := f.byName("job").Id

	if err := e.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	c := f.byName("job")
	if c == nil || c.Id != oldID || c.State != criapi.ContainerState_CONTAINER_EXITED {
		t.Fatalf("restart=never should leave the exited container alone: %+v", c)
	}
}

func TestListReportsState(t *testing.T) {
	f := newFake()
	e := NewEngine(f, nil)
	ctx := context.Background()
	if err := applySettled(ctx, e, []Spec{nginx(), {Name: "api", Image: "api:1"}}); err != nil {
		t.Fatal(err)
	}
	list, err := e.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 || list[0].Name != "api" || list[1].Name != "web" {
		t.Fatalf("unexpected list (want sorted api,web): %+v", list)
	}
	if list[1].State != "RUNNING" || list[1].Image != "nginx:1" {
		t.Fatalf("web status wrong: %+v", list[1])
	}
}

func TestCreateFailureRollsBackSandbox(t *testing.T) {
	f := newFake()
	e := NewEngine(f, nil)
	ctx := context.Background()
	// Make the first StartContainer fail; the container is created but never runs,
	// so Apply returns an error and the next converge must heal it.
	f.startErr = fmt.Errorf("boom")
	err := applySettled(ctx, e, []Spec{nginx()})
	if err == nil {
		t.Fatal("expected Apply to surface the start failure")
	}
	// Healing converge: the created-but-not-running container is recreated and started.
	if err := e.Converge(ctx); err != nil {
		t.Fatalf("healing converge: %v", err)
	}
	c := f.byName("web")
	if c == nil || c.State != criapi.ContainerState_CONTAINER_RUNNING {
		t.Fatalf("web not healed to running: %+v", c)
	}
	if len(f.pods) != 1 || len(f.ctrs) != 1 {
		t.Fatalf("leaked sandbox/container: %d pods %d ctrs", len(f.pods), len(f.ctrs))
	}
}

func TestNetworkModeSelectsNamespace(t *testing.T) {
	f := newFake()
	e := NewEngine(f, nil)
	pod := Spec{Name: "pod", Image: "a:1", Network: NetworkPod, Ports: []string{"tcp:8080"}}
	host := Spec{Name: "host", Image: "a:1"}
	if err := applySettled(context.Background(), e, []Spec{pod, host}); err != nil {
		t.Fatal(err)
	}
	if m := f.modes[f.podOf("pod")]; m != criapi.NamespaceMode_POD {
		t.Fatalf("network pod -> %v, want POD", m)
	}
	if m := f.modes[f.podOf("host")]; m != criapi.NamespaceMode_NODE {
		t.Fatalf("network \"\" -> %v, want NODE", m)
	}
}

// The cgroup parent reaches the runtime on both the sandbox and the container's
// SandboxConfig (containerd derives each one's cgroup path from it), and is unset
// unless asked for, so a cgroupfs-driven runtime keeps working.
func TestCgroupParent(t *testing.T) {
	for _, tc := range []struct {
		opts []Option
		want string
	}{
		{nil, ""},
		{[]Option{WithCgroupParent("kscale.slice")}, "kscale.slice"},
	} {
		f := newFake()
		e := NewEngine(f, nil, tc.opts...)
		if err := applySettled(context.Background(), e, []Spec{{Name: "a", Image: "a:1"}}); err != nil {
			t.Fatal(err)
		}
		if got := f.cgroups[f.podOf("a")]; got != tc.want {
			t.Fatalf("sandbox CgroupParent = %q, want %q", got, tc.want)
		}
		var ctrID string
		for id, c := range f.ctrs {
			if c.Metadata.Name == "a" {
				ctrID = id
			}
		}
		if got := f.cgroups[ctrID]; got != tc.want {
			t.Fatalf("container SandboxConfig CgroupParent = %q, want %q", got, tc.want)
		}
	}
}

func TestInvalidNetworkSpecRejected(t *testing.T) {
	for _, s := range []Spec{
		{Name: "a", Image: "a:1", Network: "bridge"},
		{Name: "b", Image: "a:1", Ports: []string{"tcp:80"}}, // ports without pod network
		{Name: "c", Image: "a:1", Network: NetworkPod, Ports: []string{"sctp:53"}},
		{Name: "f", Image: "a:1", Ports: []string{"udp:4433"}}, // udp ports without pod network
		{Name: "d", Image: "a:1", Network: NetworkPod, Ports: []string{"tcp:0"}},
		{Name: "e", Image: "a:1", Network: NetworkPod, Ports: []string{"8080"}},
	} {
		f := newFake()
		if err := NewEngine(f, nil).Apply(context.Background(), []Spec{s}); err == nil {
			t.Errorf("%+v: expected rejection", s)
		}
		if len(f.pods) != 0 {
			t.Errorf("%+v: rejected spec still created a sandbox", s)
		}
	}
}

func TestParsePortsAcceptsTCPAndUDP(t *testing.T) {
	got, err := ParsePorts([]string{"tcp:8080", "udp:4433"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != (Port{"tcp", 8080}) || got[1] != (Port{"udp", 4433}) {
		t.Fatalf("ParsePorts = %+v", got)
	}
	if _, err := ParsePorts([]string{"sctp:1"}); err == nil {
		t.Fatal("sctp accepted")
	}
}

func TestEndpointsReportPodNetworkOnly(t *testing.T) {
	f := newFake()
	e := NewEngine(f, nil)
	ctx := context.Background()
	pod := Spec{Name: "web", Image: "a:1", Network: NetworkPod, Ports: []string{"tcp:8080", "tcp:9090"}}
	if err := applySettled(ctx, e, []Spec{pod, {Name: "host", Image: "a:1"}}); err != nil {
		t.Fatal(err)
	}
	eps, err := e.Endpoints(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(eps) != 1 || eps[0].Name != "web" || eps[0].SandboxID != f.podOf("web") {
		t.Fatalf("want only web's endpoint, got %+v", eps)
	}
	if want := f.podIPs[f.podOf("web")]; eps[0].PodIP.String() != want {
		t.Fatalf("pod IP %v, want %s", eps[0].PodIP, want)
	}
	if eps[0].PodIP6.IsValid() {
		t.Fatalf("pod IPv6 %v, but the runtime reports none", eps[0].PodIP6)
	}
	f.podIP6s = map[string]string{f.podOf("web"): "2001:db8::2"}
	if eps, err = e.Endpoints(ctx); err != nil || len(eps) != 1 || eps[0].PodIP6.String() != "2001:db8::2" {
		t.Fatalf("with an additional IPv6 address: %+v, %v", eps, err)
	}
	f.podIPs[f.podOf("web")], f.podIP6s[f.podOf("web")] = "2001:db8::2", "198.51.100.2"
	if eps, err = e.Endpoints(ctx); err != nil || len(eps) != 1 || eps[0].PodIP.String() != "198.51.100.2" || eps[0].PodIP6.String() != "2001:db8::2" {
		t.Fatalf("with the IPv6 address first: %+v, %v", eps, err)
	}
	if len(eps[0].Ports) != 2 || eps[0].Ports[0] != (Port{"tcp", 8080}) || eps[0].Ports[1] != (Port{"tcp", 9090}) {
		t.Fatalf("ports %+v", eps[0].Ports)
	}
}

func TestHashStableWithoutNetworkFields(t *testing.T) {
	// A spec that never sets Network/Ports must hash as before the fields existed,
	// or an agent upgrade would recreate every running host-network container.
	preNetworkHash := func(s Spec) string { // specHash as it was before Network/Ports
		h := sha256.New()
		write := func(parts ...string) {
			for _, p := range parts {
				h.Write([]byte(p))
				h.Write([]byte{0})
			}
			h.Write([]byte{1})
		}
		write(s.Image)
		write(s.Command...)
		write(s.Args...)
		write(s.Env...)
		write(s.Mounts...)
		write(s.Restart)
		return hex.EncodeToString(h.Sum(nil))[:32]
	}
	s := nginx()
	if specHash(s) != preNetworkHash(s) {
		t.Fatal("a spec without network fields no longer hashes as before")
	}
	withPod := s
	withPod.Network = NetworkPod
	if specHash(s) == specHash(withPod) {
		t.Fatal("network change must change the hash")
	}
}

// TestApplyDoesNotWaitForPull: Apply returns while the image is still downloading,
// List shows the pull, and the container starts once it lands.
func TestApplyDoesNotWaitForPull(t *testing.T) {
	f := newFake()
	f.pullGate = make(chan struct{})
	e := NewEngine(f, nil)
	defer e.Close()
	ctx := context.Background()
	if err := e.Apply(ctx, []Spec{nginx()}); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if len(f.ctrs) != 0 || len(f.pods) != 0 {
		t.Fatalf("created before the image arrived: %d ctrs %d pods", len(f.ctrs), len(f.pods))
	}
	list, err := e.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := Status{Name: "web", Image: "nginx:1", Pull: PullInfo{State: PullStatePulling, Image: "nginx:1"}}
	if len(list) != 1 || !reflect.DeepEqual(list[0], want) {
		t.Fatalf("list while pulling = %+v, want %+v", list, want)
	}
	// A converge during the pull must neither start a second pull nor create anything.
	waitFor(t, func() bool { return f.pullCount() == 1 })
	if err := e.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	if n := f.pullCount(); n != 1 {
		t.Fatalf("pulls = %d, want 1 (deduplicated)", n)
	}
	close(f.pullGate)
	select {
	case <-e.Wake():
	case <-time.After(5 * time.Second):
		t.Fatal("Wake never fired")
	}
	if err := e.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	if c := f.byName("web"); c == nil || c.State != criapi.ContainerState_CONTAINER_RUNNING {
		t.Fatalf("web not running after the pull: %+v", c)
	}
}

// TestImageChangeKeepsOldRunning: the old container serves until the new image is
// present — no teardown for the length of the download.
func TestImageChangeKeepsOldRunning(t *testing.T) {
	f := newFake()
	e := NewEngine(f, nil)
	defer e.Close()
	ctx := context.Background()
	if err := applySettled(ctx, e, []Spec{nginx()}); err != nil {
		t.Fatal(err)
	}
	oldID := f.byName("web").Id

	f.imu.Lock()
	f.pullGate = make(chan struct{})
	f.imu.Unlock()
	changed := nginx()
	changed.Image = "nginx:2"
	if err := e.Apply(ctx, []Spec{changed}); err != nil {
		t.Fatal(err)
	}
	if c := f.byName("web"); c == nil || c.Id != oldID || c.State != criapi.ContainerState_CONTAINER_RUNNING {
		t.Fatalf("old container disturbed while the new image pulls: %+v", c)
	}
	list, _ := e.List(ctx)
	if len(list) != 1 || list[0].Image != "nginx:1" || list[0].State != "RUNNING" ||
		list[0].Pull != (PullInfo{State: PullStatePulling, Image: "nginx:2"}) {
		t.Fatalf("list during image change = %+v", list)
	}
	close(f.pullGate)
	e.pullWG.Wait()
	if err := e.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	if c := f.byName("web"); c == nil || c.Id == oldID || c.Image.Image != "nginx:2" {
		t.Fatalf("not replaced after the pull: %+v", c)
	}
}

// TestPresentImageNotPulled: IfNotPresent — an image the runtime has is used as is.
func TestPresentImageNotPulled(t *testing.T) {
	f := newFake()
	f.images["nginx:1"] = true
	e := NewEngine(f, nil)
	defer e.Close()
	if err := e.Apply(context.Background(), []Spec{nginx()}); err != nil {
		t.Fatal(err)
	}
	if n := f.pullCount(); n != 0 {
		t.Fatalf("pulled a present image (%d pulls)", n)
	}
	if c := f.byName("web"); c == nil || c.State != criapi.ContainerState_CONTAINER_RUNNING {
		t.Fatalf("web not started synchronously with a present image: %+v", c)
	}
}

// TestPullFailureBacksOff: a failed pull is reported, not retried before its
// backoff expires, and retried after.
func TestPullFailureBacksOff(t *testing.T) {
	f := newFake()
	f.pullErr = fmt.Errorf("registry down")
	e := NewEngine(f, nil)
	defer e.Close()
	clock := time.Unix(1_000_000, 0)
	e.now = func() time.Time { return clock }
	ctx := context.Background()
	if err := applySettled(ctx, e, []Spec{nginx()}); err != nil {
		t.Fatal(err)
	}
	list, _ := e.List(ctx)
	if p := list[0].Pull; len(list) != 1 || list[0].State != "" || p.State != PullStateFailed ||
		p.Error != "registry down" || !p.RetryAt.Equal(clock.Add(pullBackoffBase)) {
		t.Fatalf("failed pull not reported: %+v", list)
	}
	if err := e.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	e.pullWG.Wait()
	if n := f.pullCount(); n != 1 {
		t.Fatalf("retried within the backoff: %d pulls", n)
	}

	f.imu.Lock()
	f.pullErr = nil
	f.imu.Unlock()
	clock = clock.Add(pullBackoffBase + time.Second)
	if err := applySettled(ctx, e, []Spec{nginx()}); err != nil {
		t.Fatal(err)
	}
	if n := f.pullCount(); n != 2 {
		t.Fatalf("pulls after backoff = %d, want 2", n)
	}
	if c := f.byName("web"); c == nil || c.State != criapi.ContainerState_CONTAINER_RUNNING {
		t.Fatalf("web not running after the retried pull: %+v", c)
	}
}

// TestCloseCancelsPull: Close aborts an in-flight pull instead of waiting it out.
func TestCloseCancelsPull(t *testing.T) {
	f := newFake()
	f.pullGate = make(chan struct{}) // never released
	e := NewEngine(f, nil)
	if err := e.Apply(context.Background(), []Spec{nginx()}); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { e.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Close blocked on an in-flight pull")
	}
}

// TestHostMountsRejected: a raw hostPath mount never reaches the runtime.
func TestHostMountsRejected(t *testing.T) {
	f := newFake()
	e := NewEngine(f, nil, WithVolumeRoot(t.TempDir()))
	defer e.Close()
	s := nginx()
	s.Mounts = []string{"/:/host"}
	if err := applySettled(context.Background(), e, []Spec{s}); err == nil {
		t.Fatal("hostPath mount accepted")
	}
	if len(f.pods) != 0 || len(f.ctrs) != 0 || f.pullCount() != 0 {
		t.Fatalf("rejected spec touched the runtime: %d pods %d ctrs %d pulls", len(f.pods), len(f.ctrs), f.pullCount())
	}
}

// TestVolumesMapToAgentDirs: each volume becomes a directory the engine creates
// under its root, bind-mounted at the container path (ro honoured).
func TestVolumesMapToAgentDirs(t *testing.T) {
	root := t.TempDir()
	f := newFake()
	e := NewEngine(f, nil, WithVolumeRoot(root))
	defer e.Close()
	s := nginx()
	s.Volumes = []string{"models:/models", "cfg:/etc/app:ro"}
	if err := applySettled(context.Background(), e, []Spec{s}); err != nil {
		t.Fatal(err)
	}
	c := f.byName("web")
	if c == nil {
		t.Fatal("web not created")
	}
	got := f.mounts[c.Id]
	want := []*criapi.Mount{
		{HostPath: filepath.Join(root, "models"), ContainerPath: "/models"},
		{HostPath: filepath.Join(root, "cfg"), ContainerPath: "/etc/app", Readonly: true},
	}
	if len(got) != len(want) {
		t.Fatalf("mounts = %+v", got)
	}
	for i := range want {
		if g := got[i]; g.HostPath != want[i].HostPath || g.ContainerPath != want[i].ContainerPath || g.Readonly != want[i].Readonly {
			t.Fatalf("mount %d = %+v, want %+v", i, got[i], want[i])
		}
		if fi, err := os.Lstat(want[i].HostPath); err != nil || !fi.IsDir() {
			t.Fatalf("volume dir %s not created: %v", want[i].HostPath, err)
		}
	}
}

// TestVolumeSymlinkRefused: a volume entry that is a symlink (pointing out of the
// root) is refused, not followed.
func TestVolumeSymlinkRefused(t *testing.T) {
	root := t.TempDir()
	if err := os.Symlink("/", filepath.Join(root, "evil")); err != nil {
		t.Fatal(err)
	}
	f := newFake()
	e := NewEngine(f, nil, WithVolumeRoot(root))
	defer e.Close()
	s := nginx()
	s.Volumes = []string{"evil:/host"}
	err := applySettled(context.Background(), e, []Spec{s})
	if err == nil || !strings.Contains(err.Error(), "not a plain directory") {
		t.Fatalf("symlinked volume not refused (err=%v)", err)
	}
	if len(f.ctrs) != 0 {
		t.Fatalf("container created on a symlinked volume")
	}
}

func TestParseVolumesRejects(t *testing.T) {
	for _, v := range []string{
		"x", "../x:/a", "a/b:/c", "A:/c", ".:/a", "..:/a", "a..b:/a",
		"x:relative", "x:/", "x:/a/../b", "x:/a/", "x:/a:rw", "x:/a:ro:extra", ":/a",
	} {
		if _, err := ParseVolumes([]string{v}); err == nil {
			t.Errorf("%q accepted", v)
		}
	}
	got, err := ParseVolumes([]string{"llm-models:/models", "a.b_c:/x/y:ro"})
	if err != nil || len(got) != 2 || got[1] != (Volume{Name: "a.b_c", ContainerPath: "/x/y", ReadOnly: true}) {
		t.Fatalf("valid volumes: %+v, %v", got, err)
	}
}

func TestParseLocalPorts(t *testing.T) {
	got, err := ParseLocalPorts([]string{"tcp:8090:8080", "tcp:9000:9000"})
	if err != nil || len(got) != 2 || !reflect.DeepEqual(got, []LocalPort{{HostPort: 8090, ContainerPort: 8080}, {HostPort: 9000, ContainerPort: 9000}}) {
		t.Fatalf("got %v, %v", got, err)
	}
	for _, bad := range []string{"8090:8080", "udp:8090:8080", "tcp:0:80", "tcp:80:0", "tcp:70000:80", "tcp:80", "tcp:a:80",
		"tcp:80:80:", "tcp:80:80:1000", "tcp:80:80:uid=", "tcp:80:80:uid=alice", "tcp:80:80:uid=-1", "tcp:80:80:uid=4294967295",
		"tcp:80:80:uid=1,2", "tcp:80:80:uid=1:uid=1", "tcp:80:80:gid=1", "tcp:80:80:uid=1:"} {
		if _, err := ParseLocalPorts([]string{bad}); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// The callers of a local port. No uid= must stay nil: nil is what opens the port to
// everybody, so an entry that names somebody may never come out as nil.
func TestParseLocalPortCallers(t *testing.T) {
	got, err := ParseLocalPorts([]string{"tcp:8090:8080:uid=0:uid=1000", "tcp:9000:9000"})
	want := []LocalPort{{HostPort: 8090, ContainerPort: 8080, Callers: []uint32{0, 1000}}, {HostPort: 9000, ContainerPort: 9000}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, %v, want %+v", got, err, want)
	}
	many := "tcp:80:80"
	for i := range maxLocalPortCallers {
		many += fmt.Sprintf(":uid=%d", i)
	}
	if _, err := ParseLocalPorts([]string{many}); err != nil {
		t.Errorf("%d callers refused: %v", maxLocalPortCallers, err)
	}
	if _, err := ParseLocalPorts([]string{many + ":uid=5000"}); err == nil {
		t.Errorf("%d callers accepted", maxLocalPortCallers+1)
	}
}

func TestValidateLocalPorts(t *testing.T) {
	pod := Spec{Name: "x", Image: "i", Network: NetworkPod}
	ok := pod
	ok.LocalPorts = []string{"tcp:8090:8080"}
	if err := ok.Validate(); err != nil {
		t.Fatalf("valid spec refused: %v", err)
	}
	host := Spec{Name: "x", Image: "i", LocalPorts: []string{"tcp:8090:8080"}}
	if err := host.Validate(); err == nil {
		t.Error("local_ports on host network accepted")
	}
	dupHost := pod
	dupHost.LocalPorts = []string{"tcp:8090:8080", "tcp:8090:9000"}
	if err := dupHost.Validate(); err == nil {
		t.Error("duplicate host port accepted")
	}
	both := pod
	both.Ports = []string{"tcp:8080"}
	both.LocalPorts = []string{"tcp:8090:8080"}
	if err := both.Validate(); err == nil {
		t.Error("container port in both ports and local_ports accepted")
	}
	udpVIP := pod
	udpVIP.Ports = []string{"udp:8080"}
	udpVIP.LocalPorts = []string{"tcp:8090:8080"}
	if err := udpVIP.Validate(); err != nil {
		t.Errorf("udp VIP port and tcp local port on the same number refused: %v", err)
	}
}

func TestSpecHashIgnoresLocalPorts(t *testing.T) {
	a := Spec{Name: "x", Image: "i", Network: NetworkPod}
	b := a
	b.LocalPorts = []string{"tcp:8090:8080"}
	if specHash(a) != specHash(b) {
		t.Fatal("local_ports changed the spec hash (would recreate the container)")
	}
}

func TestEndpointsCarryLocalPorts(t *testing.T) {
	f := newFake()
	e := NewEngine(f, nil)
	ctx := context.Background()
	pod := Spec{Name: "llm", Image: "a:1", Network: NetworkPod, LocalPorts: []string{"tcp:8090:8080:uid=1000"}}
	if err := applySettled(ctx, e, []Spec{pod}); err != nil {
		t.Fatal(err)
	}
	eps, err := e.Endpoints(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(eps) != 1 || eps[0].Name != "llm" {
		t.Fatalf("want llm's endpoint, got %+v", eps)
	}
	if len(eps[0].Ports) != 0 {
		t.Errorf("VIP ports %+v, want none", eps[0].Ports)
	}
	if len(eps[0].LocalPorts) != 1 || !reflect.DeepEqual(eps[0].LocalPorts[0], LocalPort{HostPort: 8090, ContainerPort: 8080, Callers: []uint32{1000}}) {
		t.Fatalf("local ports %+v", eps[0].LocalPorts)
	}
}
