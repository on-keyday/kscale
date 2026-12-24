package main

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"reflect"
	"testing"

	pb "github.com/on-keyday/kscale/protobuf/proto"
	criapi "github.com/on-keyday/kscale/protobuf/proto/cri"
	wkt "github.com/on-keyday/kscale/protobuf/wkt"
	"github.com/on-keyday/kscale/workload"
)

// remoteRecorder stands in for netdp.Datapath: the sets it was given.
type remoteRecorder struct {
	sets [][]workload.RemoteEndpoint
	err  error
}

func (r *remoteRecorder) SetRemoteEndpoints(rs []workload.RemoteEndpoint) error {
	r.sets = append(r.sets, rs)
	return r.err
}

// The agent hands a pushed set to the datapath as workload.RemoteEndpoint
// (name, node address, pod IP, parsed peer ports); an empty set is handed on
// too (it removes the remote endpoints).
func TestSetRemoteEndpointsReachesDatapath(t *testing.T) {
	dp := &remoteRecorder{}
	svc := &workloadService{conn: 1, remote: &remoteSync{dp: dp, logger: slog.New(slog.DiscardHandler)}}
	ctx := context.Background()
	_, err := svc.SetRemoteEndpoints(ctx, &pb.WorkloadServiceSetRemoteEndpointsRequest{Endpoints: []*pb.WorkloadServiceRemoteEndpoint{
		{Name: "llm", NodeAddr: "198.51.100.1", PodIp: "172.16.1.2", PeerPorts: []string{"tcp:8000:app"}},
		{Name: "db", NodeAddr: "198.51.100.3", PodIp: "172.16.3.2"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	want := []workload.RemoteEndpoint{
		{Name: "llm", Node: netip.MustParseAddr("198.51.100.1"), PodIP: netip.MustParseAddr("172.16.1.2"),
			PeerPorts: []workload.PeerPort{{Proto: "tcp", Port: 8000, From: "app"}}},
		{Name: "db", Node: netip.MustParseAddr("198.51.100.3"), PodIP: netip.MustParseAddr("172.16.3.2"), PeerPorts: []workload.PeerPort{}},
	}
	if len(dp.sets) != 1 || !reflect.DeepEqual(dp.sets[0], want) {
		t.Fatalf("datapath got %+v, want %+v", dp.sets, want)
	}
	if _, err := svc.SetRemoteEndpoints(ctx, &pb.WorkloadServiceSetRemoteEndpointsRequest{}); err != nil {
		t.Fatal(err)
	}
	if len(dp.sets) != 2 || len(dp.sets[1]) != 0 {
		t.Fatalf("the empty set did not reach the datapath: %+v", dp.sets)
	}
}

// A set with an entry that does not parse is refused whole and the datapath
// keeps what it has. What the datapath reports about single endpoints (left
// out, the rest applied) is not the push's error.
func TestSetRemoteEndpointsRefusesBadSet(t *testing.T) {
	dp := &remoteRecorder{}
	r := &remoteSync{dp: dp, logger: slog.New(slog.DiscardHandler)}
	good := &pb.WorkloadServiceRemoteEndpoint{Name: "llm", NodeAddr: "198.51.100.1", PodIp: "172.16.1.2"}
	for name, bad := range map[string]*pb.WorkloadServiceRemoteEndpoint{
		"no name":       {NodeAddr: "198.51.100.1", PodIp: "172.16.1.2"},
		"node not IPv4": {Name: "x", NodeAddr: "2001:db8::1", PodIp: "172.16.1.2"},
		"bad pod IP":    {Name: "x", NodeAddr: "198.51.100.1", PodIp: "nope"},
		"bad peer port": {Name: "x", NodeAddr: "198.51.100.1", PodIp: "172.16.1.2", PeerPorts: []string{"sctp:1:app"}},
	} {
		if err := r.set(1, []*pb.WorkloadServiceRemoteEndpoint{good, bad}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if len(dp.sets) != 0 {
		t.Fatalf("a refused set reached the datapath: %+v", dp.sets)
	}
	dp.err = errors.New("llm: reported 2 times: left out")
	if err := r.set(1, []*pb.WorkloadServiceRemoteEndpoint{good}); err != nil {
		t.Fatalf("the datapath's report failed the push: %v", err)
	}
}

// A push from an earlier connection than the last applied one is refused: it
// would put an older set back.
func TestSetRemoteEndpointsRefusesEarlierConnection(t *testing.T) {
	dp := &remoteRecorder{}
	r := &remoteSync{dp: dp, logger: slog.New(slog.DiscardHandler)}
	ep := []*pb.WorkloadServiceRemoteEndpoint{{Name: "llm", NodeAddr: "198.51.100.1", PodIp: "172.16.1.2"}}
	if err := r.set(2, ep); err != nil {
		t.Fatal(err)
	}
	if err := r.set(1, nil); err == nil {
		t.Fatal("a push from connection 1 was applied after connection 2's")
	}
	if err := r.set(2, nil); err != nil {
		t.Fatal(err)
	}
	if len(dp.sets) != 2 {
		t.Fatalf("datapath got %d sets, want 2", len(dp.sets))
	}
}

// ListPodEndpoints answers with an error until the datapath was synced once
// (an empty list would say no pod runs here), then with the pods of the last
// sync.
func TestListPodEndpoints(t *testing.T) {
	rt := &gateRuntime{pods: map[string]*criapi.PodSandbox{}, ctrs: map[string]*criapi.Container{}}
	dp := &gateDatapath{attached: true}
	engine := newEngine(rt, dp, nil)
	defer engine.Close()
	sync := &endpointSync{engine: engine, dp: dp, logger: slog.New(slog.DiscardHandler)}
	svc := &workloadService{engine: engine, sync: sync}
	ctx := context.Background()
	sync.run(ctx) // before the first Apply: nothing is synced
	if resp, err := svc.ListPodEndpoints(ctx, &wkt.Empty{}); err == nil {
		t.Fatalf("answered %v before the first sync", resp.Endpoints)
	}
	specs := []workload.Spec{
		{Name: "web", Image: "a:1", Network: workload.NetworkPod},
		{Name: "host", Image: "a:1"},
	}
	if err := engine.Apply(ctx, specs); err != nil {
		t.Fatal(err)
	}
	sync.run(ctx)
	resp, err := svc.ListPodEndpoints(ctx, &wkt.Empty{})
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Endpoints) != 1 || resp.Endpoints[0].Name != "web" || resp.Endpoints[0].PodIp != "198.51.100.7" {
		t.Fatalf("endpoints = %v, want web at 198.51.100.7", resp.Endpoints)
	}
	if !resp.RemotePeerGroups {
		t.Error("the agent does not say that it reads peer groups")
	}
}

// The groups of a remote endpoint reach the datapath as entries for their members, and
// the agent tells the control plane that it reads them.
func TestSetRemoteEndpointsExpandsGroups(t *testing.T) {
	dp := &remoteRecorder{}
	r := &remoteSync{dp: dp, logger: slog.New(slog.DiscardHandler)}
	if err := r.set(1, []*pb.WorkloadServiceRemoteEndpoint{{Name: "llm", NodeAddr: "198.51.100.1", PodIp: "172.16.1.2",
		PeerPorts: []string{"tcp:1:app"}, PeerGroupPorts: []string{"tcp:2:group:workers"}, PeerGroupMembers: []string{"workers:w1", "workers:w2"}}}); err != nil {
		t.Fatal(err)
	}
	want := []workload.PeerPort{{Proto: "tcp", Port: 1, From: "app"}, {Proto: "tcp", Port: 2}, {Proto: "tcp", Port: 2, From: "w1"}, {Proto: "tcp", Port: 2, From: "w2"}}
	if got := dp.sets[0][0].PeerPorts; !reflect.DeepEqual(got, want) {
		t.Errorf("peer ports = %v, want %v", got, want)
	}
}
