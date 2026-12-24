package main

import (
	"context"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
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
