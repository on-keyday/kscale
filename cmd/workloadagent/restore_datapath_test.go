package main

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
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

// The node's IPv6 networks reach the datapath also while the container set is not known or
// the runtime does not answer, and trouble with them does not hold up the IPv4 addresses.
func TestEndpointSyncTellsOfTheNode(t *testing.T) {
	ctx := context.Background()
	dp := &rebootDatapath{}
	rt := &gateRuntime{pods: map[string]*criapi.PodSandbox{}, ctrs: map[string]*criapi.Container{}}
	deaf := &deafRuntime{gateRuntime: rt}
	engine := newEngine(deaf, dp, nil)
	defer engine.Close()
	var listErr error
	s := &endpointSync{engine: engine, dp: dp, logger: slog.New(slog.DiscardHandler),
		nodeIPv6: func() ([]netip.Addr, []netip.Prefix, error) { return nil, nil, listErr }}
	told := func(when string, node4, node6 int) {
		t.Helper()
		dp.node4, dp.node6 = 0, 0
		s.run(ctx)
		if dp.node4 != node4 || dp.node6 != node6 {
			t.Errorf("%s: told %d times of the IPv4 addresses, %d of the IPv6 networks; want %d, %d", when, dp.node4, dp.node6, node4, node6)
		}
	}
	told("container set not known", 0, 1)
	if err := engine.Apply(ctx, []workload.Spec{{Name: "web", Image: "a:1", Network: workload.NetworkPod}}); err != nil {
		t.Fatal(err)
	}
	told("container set known", 1, 1)
	dp.node6Err = errors.New("no room")
	told("the IPv6 networks do not go in", 1, 1)
	listErr = errors.New("interrupted")
	told("the IPv6 addresses cannot be listed", 1, 0)
	listErr, deaf.err = nil, errors.New("no runtime")
	told("the runtime does not answer", 0, 1)
}
