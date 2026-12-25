package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"testing"

	criapi "github.com/on-keyday/kscale/protobuf/proto/cri"
	"github.com/on-keyday/kscale/workload"
	"github.com/on-keyday/kscale/workload/netdp"
)

// gateRuntime is the part of a CRI runtime one create-then-start needs. Any
// other call panics on the nil embedded Runtime: the test would show it.
type gateRuntime struct {
	workload.Runtime
	pods   map[string]*criapi.PodSandbox
	ctrs   map[string]*criapi.Container
	starts []string
	n      int
	// The image_ref of a listed container and of a container's status.
	imageID, imageDigest string
}

func (r *gateRuntime) ImageStatus(context.Context, *criapi.ImageStatusRequest) (*criapi.ImageStatusResponse, error) {
	return &criapi.ImageStatusResponse{Image: &criapi.Image{Id: "img"}}, nil
}

func (r *gateRuntime) ListPodSandbox(context.Context, *criapi.ListPodSandboxRequest) (*criapi.ListPodSandboxResponse, error) {
	out := &criapi.ListPodSandboxResponse{}
	for _, p := range r.pods {
		out.Items = append(out.Items, p)
	}
	return out, nil
}

func (r *gateRuntime) ListContainers(context.Context, *criapi.ListContainersRequest) (*criapi.ListContainersResponse, error) {
	out := &criapi.ListContainersResponse{}
	for _, c := range r.ctrs {
		out.Containers = append(out.Containers, c)
	}
	return out, nil
}

func (r *gateRuntime) RunPodSandbox(_ context.Context, req *criapi.RunPodSandboxRequest) (*criapi.RunPodSandboxResponse, error) {
	r.n++
	id := fmt.Sprintf("%064x", r.n) // the CNI derives the host veth name from it
	r.pods[id] = &criapi.PodSandbox{Id: id, Metadata: &criapi.PodSandboxMetadata{Name: req.Config.Metadata.Name},
		Labels: req.Config.Labels, State: criapi.PodSandboxState_SANDBOX_READY}
	return &criapi.RunPodSandboxResponse{PodSandboxId: id}, nil
}

func (r *gateRuntime) PodSandboxStatus(_ context.Context, req *criapi.PodSandboxStatusRequest) (*criapi.PodSandboxStatusResponse, error) {
	return &criapi.PodSandboxStatusResponse{Status: &criapi.PodSandboxStatus{Id: req.PodSandboxId,
		Network: &criapi.PodSandboxNetworkStatus{Ip: "198.51.100.7"}}}, nil
}

func (r *gateRuntime) CreateContainer(_ context.Context, req *criapi.CreateContainerRequest) (*criapi.CreateContainerResponse, error) {
	r.n++
	id := fmt.Sprintf("ctr-%d", r.n)
	r.ctrs[id] = &criapi.Container{Id: id, PodSandboxId: req.PodSandboxId, Metadata: &criapi.ContainerMetadata{Name: req.Config.Metadata.Name},
		Labels: req.Config.Labels, Annotations: req.Config.Annotations, State: criapi.ContainerState_CONTAINER_CREATED,
		Image: req.Config.Image, ImageRef: r.imageID}
	return &criapi.CreateContainerResponse{ContainerId: id}, nil
}

func (r *gateRuntime) StartContainer(_ context.Context, req *criapi.StartContainerRequest) (*criapi.StartContainerResponse, error) {
	r.ctrs[req.ContainerId].State = criapi.ContainerState_CONTAINER_RUNNING
	r.starts = append(r.starts, req.ContainerId)
	return &criapi.StartContainerResponse{}, nil
}

// gateDatapath stands in for netdp.Datapath: a pod is ready once a SetEndpoints
// carried it and the test says its programs are attached.
type gateDatapath struct {
	attached bool
	synced   map[string]netip.Addr // sandbox ID -> pod IP, from the last SetEndpoints
	asked    int
	dropped  int // DropAdoptedRemote calls
	// confirmed are the times Confirm got; early: a pod was asked for before any.
	confirmed []uint64
	early     bool
	node6     int   // SetLocal6 calls
	node6Err  error // what it returns
	node4     int   // SetLocalAddrs calls
}

func (d *gateDatapath) Confirm(at uint64) error {
	d.confirmed = append(d.confirmed, at)
	return nil
}

func (d *gateDatapath) SetLocalAddrs([]netip.Addr) error {
	d.node4++
	return nil
}
func (d *gateDatapath) SetLocal6([]netip.Addr, []netip.Prefix) error {
	d.node6++
	return d.node6Err
}
func (d *gateDatapath) DropAdoptedRemote() { d.dropped++ }
func (d *gateDatapath) SetEndpoints(eps []workload.Endpoint) error {
	d.synced = map[string]netip.Addr{}
	for _, ep := range eps {
		d.synced[ep.SandboxID] = ep.PodIP
	}
	return nil
}
func (d *gateDatapath) SweepSNAT() (netdp.SweepStats, error) { return netdp.SweepStats{}, nil }
func (d *gateDatapath) LocalReady(string) error              { return errors.New("not used") }
func (d *gateDatapath) Ports() ([]string, error)             { return nil, nil }
func (d *gateDatapath) PodReady(sandboxID string, podIP netip.Addr) error {
	d.asked++
	d.early = d.early || len(d.confirmed) == 0
	if ip, ok := d.synced[sandboxID]; !ok || ip != podIP {
		return errors.New("pod not in the datapath")
	}
	if !d.attached {
		return errors.New("egress not attached")
	}
	return nil
}

// The agent's engine holds a pod-network container until the datapath it syncs
// reports the pod ready, and endpointSync.run starts it after that sync.
func TestAgentStartsPodOnlyWhenDatapathReady(t *testing.T) {
	rt := &gateRuntime{pods: map[string]*criapi.PodSandbox{}, ctrs: map[string]*criapi.Container{}}
	dp := &gateDatapath{}
	engine := newEngine(rt, dp, nil)
	defer engine.Close()
	sync := &endpointSync{engine: engine, dp: dp, logger: slog.New(slog.DiscardHandler)}
	ctx := context.Background()
	spec := workload.Spec{Name: "web", Image: "a:1", Network: workload.NetworkPod, Ports: []string{"tcp:8080"}}
	if err := engine.Apply(ctx, []workload.Spec{spec}); err != nil {
		t.Fatal(err)
	}
	sync.run(ctx)
	if len(rt.ctrs) != 1 || len(rt.starts) != 0 || dp.asked == 0 {
		t.Fatalf("%d containers, starts %v, readiness asked %d times: want one created, not started, after asking", len(rt.ctrs), rt.starts, dp.asked)
	}
	if err := engine.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	sync.run(ctx)
	if len(rt.starts) != 0 {
		t.Fatalf("started %v while the datapath was not ready", rt.starts)
	}
	dp.attached = true
	sync.run(ctx)
	sync.run(ctx)
	if len(rt.starts) != 1 || len(rt.ctrs) != 1 {
		t.Fatalf("starts %v, %d containers: want the held container started once", rt.starts, len(rt.ctrs))
	}
}

// The start comes after the datapath sync of the same run: with the datapath
// otherwise ready, one run after the create both syncs the pod and starts it
// (a start tried before SetEndpoints would find the pod not in the datapath).
func TestAgentStartsAfterSyncInOneRun(t *testing.T) {
	rt := &gateRuntime{pods: map[string]*criapi.PodSandbox{}, ctrs: map[string]*criapi.Container{}}
	dp := &gateDatapath{attached: true}
	engine := newEngine(rt, dp, nil)
	defer engine.Close()
	sync := &endpointSync{engine: engine, dp: dp, logger: slog.New(slog.DiscardHandler)}
	ctx := context.Background()
	spec := workload.Spec{Name: "web", Image: "a:1", Network: workload.NetworkPod}
	if err := engine.Apply(ctx, []workload.Spec{spec}); err != nil {
		t.Fatal(err)
	}
	if len(rt.starts) != 0 {
		t.Fatalf("started %v by Apply, before any datapath sync", rt.starts)
	}
	sync.run(ctx)
	if len(rt.starts) != 1 {
		t.Fatalf("starts %v after one run: want the container started right after its sync", rt.starts)
	}
}

// Before the first Apply the engine reports no endpoint only because nothing
// has arrived: the sync leaves the datapath alone (it may run what the
// previous agent pinned), and syncs from the first Apply on.
func TestEndpointSyncWaitsForFirstApply(t *testing.T) {
	rt := &gateRuntime{pods: map[string]*criapi.PodSandbox{}, ctrs: map[string]*criapi.Container{}}
	dp := &gateDatapath{attached: true}
	engine := newEngine(rt, dp, nil)
	defer engine.Close()
	sync := &endpointSync{engine: engine, dp: dp, logger: slog.New(slog.DiscardHandler)}
	ctx := context.Background()
	sync.run(ctx)
	if dp.synced != nil {
		t.Fatalf("SetEndpoints(%v) before the first Apply", dp.synced)
	}
	if err := engine.Apply(ctx, nil); err != nil {
		t.Fatal(err)
	}
	sync.run(ctx)
	if dp.synced == nil {
		t.Fatal("no SetEndpoints after the first Apply")
	}
}

// local_ports that are not published show in ListContainers with the reason,
// on that container alone, although it runs.
func TestUnpublishedLocalPortIsListed(t *testing.T) {
	rt := &gateRuntime{pods: map[string]*criapi.PodSandbox{}, ctrs: map[string]*criapi.Container{}}
	dp := &gateDatapath{attached: true} // its LocalReady always fails
	logger := slog.New(slog.DiscardHandler)
	engine := newEngine(rt, dp, nil)
	defer engine.Close()
	local := newLocalSync(logger)
	local.ensureRoute = func(netip.Addr, string) error { return nil }
	local.pruneRoutes = func(map[netip.Addr]bool) error { return nil }
	defer local.close()
	sync := &endpointSync{engine: engine, dp: dp, local: local, logger: logger}
	ctx := context.Background()
	if err := engine.Apply(ctx, []workload.Spec{
		{Name: "lp", Image: "a:1", Network: workload.NetworkPod, LocalPorts: []string{"tcp:18099:8080"}},
		{Name: "plain", Image: "a:1", Network: workload.NetworkPod},
	}); err != nil {
		t.Fatal(err)
	}
	sync.run(ctx)
	resp, err := (&workloadService{engine: engine, logger: logger}).ListContainers(ctx, nil)
	if err != nil || len(resp.Containers) != 2 {
		t.Fatalf("%+v, %v: want two containers", resp, err)
	}
	lp, plain := resp.Containers[0], resp.Containers[1]
	if lp.State != "RUNNING" || len(lp.Problems) != 1 || len(plain.Problems) != 0 {
		t.Fatalf("lp %+v, plain %+v: want lp running with one problem, plain with none", lp, plain)
	}
	if p := lp.Problems[0]; p.Area != workload.AreaLocalPorts || p.Reason != workload.ReasonPodNotFenced ||
		p.Message != "local_ports not published: not used" || p.Failures != 1 || p.SinceUnixMs == 0 {
		t.Fatalf("problem %+v", p)
	}
}
