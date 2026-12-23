package main

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"testing"

	pb "github.com/on-keyday/kscale/protobuf/proto"
	criapi "github.com/on-keyday/kscale/protobuf/proto/cri"
	"github.com/on-keyday/kscale/workload"
)

func containersReq(gen uint64, names ...string) *pb.WorkloadServiceApplyContainersRequest {
	req := &pb.WorkloadServiceApplyContainersRequest{Generation: gen}
	for _, n := range names {
		req.Containers = append(req.Containers, &pb.WorkloadServiceContainerSpec{Name: n, Image: n + ":1", Restart: "always"})
	}
	return req
}

// ContainerStatus reports no limits: a running container that a later push keeps
// has its (unset) limits checked against it.
func (r *gateRuntime) ContainerStatus(_ context.Context, req *criapi.ContainerStatusRequest) (*criapi.ContainerStatusResponse, error) {
	return &criapi.ContainerStatusResponse{Status: &criapi.ContainerStatus{Id: req.ContainerId, ImageRef: r.imageDigest}}, nil
}

func (r *gateRuntime) names() []string {
	var out []string
	for _, c := range r.ctrs {
		out = append(out, c.Metadata.Name)
	}
	slices.Sort(out)
	return out
}

// The handler places each push by the connection it came on and the generation it
// carries. A push from a connection that has since been replaced is refused once a
// push on the new one went through, and changes nothing on the node. A control
// plane that predates the generation sends 0, which applies as before. The sets
// only grow here: gateRuntime cannot remove a container.
func TestApplyContainersRefusesAnOlderPush(t *testing.T) {
	rt := &gateRuntime{pods: map[string]*criapi.PodSandbox{}, ctrs: map[string]*criapi.Container{}}
	dp := &gateDatapath{attached: true}
	engine := newEngine(rt, dp, nil)
	defer engine.Close()
	logger := slog.New(slog.DiscardHandler)
	sync := &endpointSync{engine: engine, dp: dp, logger: logger}
	onConn := func(conn uint64) *workloadService {
		return &workloadService{engine: engine, sync: sync, conn: conn, logger: logger}
	}
	ctx := context.Background()

	if _, err := onConn(1).ApplyContainers(ctx, containersReq(100, "c")); err != nil {
		t.Fatal(err)
	}
	if _, err := onConn(2).ApplyContainers(ctx, containersReq(300, "b", "c")); err != nil {
		t.Fatal(err)
	}
	// The first connection's handler, processed after the newer push, with a set
	// read before it.
	_, err := onConn(1).ApplyContainers(ctx, containersReq(200, "a", "b", "c"))
	if !errors.Is(err, workload.ErrStalePush) {
		t.Fatalf("older push returned %v, want ErrStalePush", err)
	}
	if got := rt.names(); !slices.Equal(got, []string{"b", "c"}) {
		t.Fatalf("node runs %v after the older push, want [b c]", got)
	}

	if _, err := onConn(3).ApplyContainers(ctx, containersReq(0, "b", "c", "d")); err != nil {
		t.Fatalf("push without a generation: %v", err)
	}
	if got := rt.names(); !slices.Equal(got, []string{"b", "c", "d"}) {
		t.Fatalf("node runs %v, want [b c d]", got)
	}
}
