package main

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/on-keyday/kscale/dataplane"
	criapi "github.com/on-keyday/kscale/protobuf/proto/cri"
	"github.com/on-keyday/kscale/workload"
	"github.com/on-keyday/kscale/workload/netdp"
)

// rebootDatapath is a gateDatapath whose pods get their programs once an object
// is loaded, as in netdp. It keeps the egress rules it was synced with.
type rebootDatapath struct {
	gateDatapath
	loads  []string
	egress []workload.EgressRule
}

func (d *rebootDatapath) LoadObject(path string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	d.loads = append(d.loads, string(b))
	d.attached = true
	return nil
}

func (d *rebootDatapath) LoadEmbedded() error   { return netdp.ErrNoEmbeddedObject }
func (d *rebootDatapath) Undriven() bool        { return false }
func (d *rebootDatapath) Adopted() bool         { return false }
func (d *rebootDatapath) UnknownMaps() []string { return nil }
func (d *rebootDatapath) EndpointsKnown() bool  { return true }
func (d *rebootDatapath) LoadedObject() (string, string) {
	if !d.attached {
		return "", ""
	}
	return "test", ""
}

func (d *rebootDatapath) Unload() error {
	d.attached = false
	return nil
}

func (d *rebootDatapath) SetEndpoints(eps []workload.Endpoint) error {
	d.egress = nil
	for _, ep := range eps {
		d.egress = append(d.egress, ep.Egress...)
	}
	return d.gateDatapath.SetEndpoints(eps)
}

// A stand-in that waits for the node's pods hears of them from the endpoint sync, and not
// before there is a container set.
func TestEndpointSyncTellsOfTheEndpoints(t *testing.T) {
	ctx := context.Background()
	dp := &rebootDatapath{}
	engine := newEngine(&gateRuntime{pods: map[string]*criapi.PodSandbox{}, ctrs: map[string]*criapi.Container{}}, dp, nil)
	defer engine.Close()
	told := 0
	epSync := &endpointSync{engine: engine, dp: dp, logger: slog.New(slog.DiscardHandler), endpointsSet: func() { told++ }}
	epSync.run(ctx)
	if told != 0 {
		t.Fatal("told of endpoints before the container set is known")
	}
	if err := engine.Apply(ctx, []workload.Spec{{Name: "web", Image: "a:1", Network: workload.NetworkPod}}); err != nil {
		t.Fatal(err)
	}
	epSync.run(ctx)
	if told != 1 {
		t.Fatalf("told %d times, want once", told)
	}
}

// A node that reboots while the control plane is out of reach: from the two
// records, the datapath's object is loaded and the held pod-network
// container of the restored set starts, with its egress allows in the datapath.
func TestRebootWithoutControlPlaneStartsPodContainers(t *testing.T) {
	ctx := context.Background()
	logger := slog.New(slog.DiscardHandler)
	dir := t.TempDir()
	recordPath := filepath.Join(dir, recordFile)

	// Before the reboot: the control plane's container set, and its dp_object,
	// interface, VIP and l4lb front as the substrate records them.
	spec := workload.Spec{Name: "web", Image: "a:1", Network: workload.NetworkPod, Egress: []string{"tcp:203.0.113.0/24:443"}}
	before := newEngine(&gateRuntime{pods: map[string]*criapi.PodSandbox{}, ctrs: map[string]*criapi.Container{}}, &gateDatapath{}, nil, workload.WithRecord(recordPath))
	if err := before.Apply(ctx, []workload.Spec{spec}); err != nil {
		t.Fatal(err)
	}
	before.Close()
	objDir := filepath.Join(dir, "objects")
	old := &netdpObjects{dp: &fakeLoader{}, logger: logger}
	mgr := dataplane.NewObjectManager(objDir, (&workloadHooks{objects: old}).ObjectSlots(), logger)
	if err := mgr.Sync(netdpSet("netdp.o", "v1")); err != nil {
		t.Fatal(err)
	}
	iface := "lo"
	ac := &dataplane.AppliedConfig{Version: 1, DpType: "workload", SavedAt: time.Now(), Interface: &iface,
		Vips:    []dataplane.AppliedVip{{Vip: netip.MustParseAddr("203.0.113.10")}},
		Remotes: &[]dataplane.AppliedDest{{ServerID: 1, IPAddr: netip.MustParseAddr("198.51.100.1")}},
		Objects: mgr.Recorded()}

	// After it: nothing runs, no datapath, no control plane.
	rt := &gateRuntime{pods: map[string]*criapi.PodSandbox{}, ctrs: map[string]*criapi.Container{}}
	dp := &rebootDatapath{}
	engine := newEngine(rt, dp, nil, workload.WithRecord(recordPath))
	defer engine.Close()
	epSync := &endpointSync{engine: engine, dp: dp, logger: logger}
	due := make(chan time.Time, 1)
	due <- time.Time{}
	restoreWhenDue(ctx, engine, due, time.Hour, epSync.run, logger)
	if len(rt.ctrs) != 1 || len(rt.starts) != 0 {
		t.Fatalf("%d containers, starts %v: want the pod-network container created and held", len(rt.ctrs), rt.starts)
	}

	hooks := &workloadHooks{logger: logger, dp: netdp.New(logger), objects: &netdpObjects{dp: dp, logger: logger}}
	objects := dataplane.NewObjectManager(objDir, hooks.ObjectSlots(), logger)
	// The recorded interface reaches the datapath before the object loads: with
	// one the node does not have (yet), nothing is loaded and the restore retries.
	missing := "kscale-none"
	early := *ac
	early.Interface = &missing
	if err := dataplane.RestoreCheckpoint(ctx, hooks, dir, objects, &early); err == nil || len(dp.loads) != 0 {
		t.Fatalf("restore with a missing interface = %v, loads %q", err, dp.loads)
	}
	if err := dataplane.RestoreCheckpoint(ctx, hooks, dir, objects, ac); err != nil {
		t.Fatal(err)
	}
	epSync.run(ctx) // RestoreConfig.Restored
	loads, egress := dp.loads, dp.egress
	if len(loads) != 1 || loads[0] != "v1" {
		t.Fatalf("loaded %q, want v1", loads)
	}
	if len(rt.starts) != 1 {
		t.Fatalf("starts %v, want the held container started", rt.starts)
	}
	if len(egress) != 1 || egress[0].Prefix != netip.MustParsePrefix("203.0.113.0/24") || egress[0].Port != 443 {
		t.Fatalf("egress in the datapath = %v, want the recorded allow", egress)
	}

	// The control plane's set replaces the restored one: the allow is withdrawn.
	spec.Egress = nil
	if err := engine.Apply(ctx, []workload.Spec{spec}); err != nil {
		t.Fatal(err)
	}
	epSync.run(ctx)
	if len(dp.egress) != 0 {
		t.Fatalf("egress %v after the control plane withdrew it", dp.egress)
	}
	if len(rt.starts) != 1 {
		t.Fatalf("starts %v: the container was restarted for an egress change", rt.starts)
	}
}

// slotDatapath is the object fixture's datapath (netdp_objects_test.go) as the endpoint sync
// sees it: a pod is ready once a SetEndpoints carried it, and SetEndpoints is what makes the
// datapath know the node's pods, as it is in netdp.
type slotDatapath struct {
	*fakeLoader
	synced map[string]netip.Addr // sandbox ID -> pod IP, from the last SetEndpoints
}

func (d *slotDatapath) SetLocalAddrs([]netip.Addr) error             { return nil }
func (d *slotDatapath) SetLocal6([]netip.Addr, []netip.Prefix) error { return nil }
func (d *slotDatapath) DropAdoptedRemote()                           {}
func (d *slotDatapath) SweepSNAT() (netdp.SweepStats, error)         { return netdp.SweepStats{}, nil }
func (d *slotDatapath) Confirm(uint64) error                         { return nil }
func (d *slotDatapath) LocalReady(string) error                      { return nil }
func (d *slotDatapath) Ports() ([]string, error)                     { return nil, nil }

func (d *slotDatapath) SetEndpoints(eps []workload.Endpoint) error {
	d.synced = map[string]netip.Addr{}
	for _, ep := range eps {
		d.synced[ep.SandboxID] = ep.PodIP
	}
	d.noPods = false // the datapath knows the node's pods from here on
	return nil
}

func (d *slotDatapath) PodReady(sandboxID string, podIP netip.Addr) error {
	if ip, ok := d.synced[sandboxID]; !ok || ip != podIP {
		return errors.New("pod not in the datapath")
	}
	return nil
}

// An embedded object standing in for a refused one waits for the node's pods, and it is the
// agent's endpoint sync that tells the datapath about them: newEndpointSync wires
// netdpObjects.endpointsSet into it, so what an earlier agent pinned is replaced at the first
// sync of a restored agent, not left running until somebody restarts it.
func TestEndpointSyncReplacesAPinnedDatapath(t *testing.T) {
	ctx := context.Background()
	logger := slog.New(slog.DiscardHandler)
	// The stand-in is due, and waits: the selected object is refused, an earlier agent's
	// datapath runs, and this process does not know the node's pods (the state
	// TestStandInForANewerDatapath opens with).
	f := newSlotFixture(t)
	f.dp.embedded, f.dp.failOn, f.dp.undriven = "own", "new", true
	f.dp.running, f.dp.unknown, f.dp.noPods = "pinned", []string{"netdp_future"}, true
	if err := f.mgr.Sync(netdpSet("netdp.o", "new")); err == nil || !strings.Contains(err.Error(), "runs on") {
		t.Fatalf("Sync = %v; want the pinned datapath kept while the pods are unknown", err)
	}

	dp := &slotDatapath{fakeLoader: f.dp}
	rt := &gateRuntime{pods: map[string]*criapi.PodSandbox{}, ctrs: map[string]*criapi.Container{}}
	engine := newEngine(rt, dp, nil)
	defer engine.Close()
	if err := engine.Apply(ctx, []workload.Spec{{Name: "web", Image: "a:1", Network: workload.NetworkPod}}); err != nil {
		t.Fatal(err)
	}
	newEndpointSync(engine, dp, nil, f.objects, logger).run(ctx)
	if f.dp.running != "own" {
		t.Fatalf("running %q: want the embedded object to stand in for the refused one", f.dp.running)
	}
	if len(rt.starts) != 1 {
		t.Fatalf("starts %v: want the pod-network container started on the object that stands in", rt.starts)
	}
}

// deafRuntime is a gateRuntime that answers with err, if set.
type deafRuntime struct {
	*gateRuntime
	err error
}

func (r *deafRuntime) ListPodSandbox(ctx context.Context, req *criapi.ListPodSandboxRequest) (*criapi.ListPodSandboxResponse, error) {
	if r.err != nil {
		return nil, r.err
	}
	return r.gateRuntime.ListPodSandbox(ctx, req)
}

// The sync tells the datapath of the node's IPv4 addresses once the container set is known and
// the runtime answers.
func TestEndpointSyncTellsOfTheNode(t *testing.T) {
	ctx := context.Background()
	dp := &rebootDatapath{}
	rt := &gateRuntime{pods: map[string]*criapi.PodSandbox{}, ctrs: map[string]*criapi.Container{}}
	deaf := &deafRuntime{gateRuntime: rt}
	engine := newEngine(deaf, dp, nil)
	defer engine.Close()
	s := &endpointSync{engine: engine, dp: dp, logger: slog.New(slog.DiscardHandler)}
	told := func(when string, want int) {
		t.Helper()
		dp.node4 = 0
		s.run(ctx)
		if dp.node4 != want {
			t.Errorf("%s: told %d times of the IPv4 addresses, want %d", when, dp.node4, want)
		}
	}
	told("container set not known", 0)
	if err := engine.Apply(ctx, []workload.Spec{{Name: "web", Image: "a:1", Network: workload.NetworkPod}}); err != nil {
		t.Fatal(err)
	}
	told("container set known", 1)
	deaf.err = errors.New("no runtime")
	told("the runtime does not answer", 0)
}

// Networks that cannot be listed leave the datapath with those it has.
func TestNodeNetworksNotListed(t *testing.T) {
	dp := &rebootDatapath{}
	var listErr error
	s := &endpointSync{dp: dp, logger: slog.New(slog.DiscardHandler),
		nodeIPv6: func() ([]netip.Addr, []netip.Prefix, error) { return nil, nil, listErr }}
	s.node6()
	if dp.node6 != 1 {
		t.Fatalf("told %d times of the networks, want 1", dp.node6)
	}
	listErr = errors.New("interrupted")
	s.node6()
	if dp.node6 != 1 {
		t.Error("told of networks that could not be listed")
	}
}

// netsDatapath notes the node's IPv6 networks that it knew when a SetEndpoints brought pods.
type netsDatapath struct {
	gateDatapath
	nets, atSync []netip.Prefix
}

func (d *netsDatapath) SetLocal6(_ []netip.Addr, nets []netip.Prefix) error {
	d.nets = nets
	return nil
}

func (d *netsDatapath) SetEndpoints(eps []workload.Endpoint) error {
	if len(eps) > 0 {
		d.atSync = d.nets
	}
	return d.gateDatapath.SetEndpoints(eps)
}

// slowRuntime is a gateRuntime that calls asked before it says what address a pod has.
type slowRuntime struct {
	*gateRuntime
	asked func()
}

func (r *slowRuntime) PodSandboxStatus(ctx context.Context, req *criapi.PodSandboxStatusRequest) (*criapi.PodSandboxStatusResponse, error) {
	r.asked()
	return r.gateRuntime.PodSandboxStatus(ctx, req)
}

// A pushed pod gets its egress, and starts, only after the networks were read that the node
// has joined since the last look, also those it joined while the runtime was asked about the pod.
func TestNodeNetworksReadBeforeAPushedPod(t *testing.T) {
	home, joined := netip.MustParsePrefix("2001:db8:a::/64"), netip.MustParsePrefix("2001:db8:b::/64")
	nets := []netip.Prefix{home}
	rt := &slowRuntime{gateRuntime: &gateRuntime{pods: map[string]*criapi.PodSandbox{}, ctrs: map[string]*criapi.Container{}}}
	rt.asked = func() {
		if len(rt.ctrs) > 0 { // the sync asks: the container is there
			nets = []netip.Prefix{home, joined}
		}
	}
	dp := &netsDatapath{gateDatapath: gateDatapath{attached: true}}
	engine := newEngine(rt, dp, nil)
	defer engine.Close()
	logger := slog.New(slog.DiscardHandler)
	s := &endpointSync{engine: engine, dp: dp, logger: logger,
		nodeIPv6: func() ([]netip.Addr, []netip.Prefix, error) { return nil, nets, nil }}
	s.node6() // as at the start
	req := containersReq(100, "a")
	req.Containers[0].Network = workload.NetworkPod
	if _, err := (&workloadService{engine: engine, sync: s, conn: 1, logger: logger}).ApplyContainers(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	if len(rt.starts) != 1 {
		t.Fatalf("started %v, want the pushed container", rt.starts)
	}
	if !slices.Contains(dp.atSync, joined) {
		t.Errorf("the pod got its egress while the datapath knew the networks %v, without %v", dp.atSync, joined)
	}
}

// Of two that read the networks at once, the one with the older list does not have the last word.
func TestNodeNetworksOlderListDoesNotWin(t *testing.T) {
	older, newer := netip.MustParsePrefix("2001:db8:a::/64"), netip.MustParsePrefix("2001:db8:b::/64")
	dp := &netsDatapath{}
	listed, goOn := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	s := &endpointSync{dp: dp, logger: slog.New(slog.DiscardHandler),
		nodeIPv6: func() ([]netip.Addr, []netip.Prefix, error) {
			if calls.Add(1) == 1 {
				close(listed)
				<-goOn // held up between the list and the datapath
				return nil, []netip.Prefix{older}, nil
			}
			return nil, []netip.Prefix{newer}, nil
		}}
	first, second := make(chan struct{}), make(chan struct{})
	go func() { defer close(first); s.node6() }()
	<-listed
	go func() { defer close(second); s.node6() }()
	select {
	case <-second:
	case <-time.After(100 * time.Millisecond): // it waits for the first
	}
	close(goOn)
	<-first
	<-second
	if !slices.Equal(dp.nets, []netip.Prefix{newer}) {
		t.Errorf("the datapath has %v, want %v", dp.nets, newer)
	}
}

// hungRuntime is a gateRuntime that does not answer until its context ends.
type hungRuntime struct {
	*gateRuntime
	called chan struct{}
}

func (r *hungRuntime) ListPodSandbox(ctx context.Context, _ *criapi.ListPodSandboxRequest) (*criapi.ListPodSandboxResponse, error) {
	select {
	case r.called <- struct{}{}:
	default:
	}
	<-ctx.Done()
	return nil, ctx.Err()
}

// A runtime that hangs holds up the converge, for minutes with each call. The datapath hears
// of the node's IPv6 networks all the same.
func TestNodeNetworksWhileTheRuntimeHangs(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	rt := &hungRuntime{gateRuntime: &gateRuntime{pods: map[string]*criapi.PodSandbox{}, ctrs: map[string]*criapi.Container{}}, called: make(chan struct{}, 1)}
	dp := &rebootDatapath{}
	engine := newEngine(rt, dp, nil)
	defer engine.Close()
	defer cancel() // before Close, which waits for the converge
	gone, stop := context.WithCancel(ctx)
	stop()
	_ = engine.Apply(gone, nil) // now there is a set, which the converge asks the runtime about
	<-rt.called
	listed := make(chan struct{})
	s := &endpointSync{engine: engine, dp: dp, logger: slog.New(slog.DiscardHandler),
		nodeIPv6: func() ([]netip.Addr, []netip.Prefix, error) {
			select {
			case listed <- struct{}{}:
			case <-ctx.Done():
			}
			return nil, nil, nil
		}}
	go s.start(ctx, time.Millisecond)
	next := func(when string) {
		t.Helper()
		select {
		case <-listed:
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: the networks are not read", when)
		}
	}
	next("at the start")
	select {
	case <-rt.called:
	case <-time.After(5 * time.Second):
		t.Fatal("no converge")
	}
	for range 3 {
		next("while the converge hangs")
	}
}
