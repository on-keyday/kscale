package reconcile

import (
	"context"
	"log/slog"

	"github.com/on-keyday/kscale/peer"
	pb "github.com/on-keyday/kscale/protobuf/proto"
)

// ContainerLoopForTest runs the container reconcile against nodes, with send
// standing in for each node's agent (it knows every spec field), for tests
// outside the package that wire the real container store.
func ContainerLoopForTest(ctx context.Context, store ContainerDesired, nodes containerNodes, status *Status, send func(context.Context, *peer.Peer, *pb.WorkloadServiceApplyContainersRequest) error) *ContainerDeliveries {
	_, _, deliveries := containerLoop(ctx, store, nil, nodes, status, slog.Default(), fakeAgent{send: send})
	return deliveries
}

// PushDpObjectsForTest is one push of items to a node's agent.
var PushDpObjectsForTest = pushDpObjects

// AnyFilesForTest has the cplane_files the dp_object tests name.
var AnyFilesForTest NodeFileContent = readAny
