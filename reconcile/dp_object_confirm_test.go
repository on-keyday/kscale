package reconcile_test

import (
	"context"
	"log/slog"
	"testing"

	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/protobuf/wkt"
	"github.com/on-keyday/kscale/reconcile"
	"github.com/on-keyday/kscale/service/dpobject"
)

// forgetfulNode takes every confirm and push, and reports no trials, as after a restart.
type forgetfulNode struct{ pushed []*pb.DesiredObject }

func (*forgetfulNode) ConfirmObject(context.Context, *pb.DataplaneServiceConfirmObjectRequest) (*wkt.Empty, error) {
	return &wkt.Empty{}, nil
}

func (*forgetfulNode) ObjectTrials(context.Context, *wkt.Empty) (*pb.DataplaneServiceObjectTrialsResponse, error) {
	return &pb.DataplaneServiceObjectTrialsResponse{}, nil
}

func (*forgetfulNode) SyncObjects(context.Context, *pb.DataplaneServiceSyncObjectsRequest) (*wkt.Empty, error) {
	panic("not an old agent")
}

func (n *forgetfulNode) SyncObjectsByDigest(_ context.Context, req *pb.DataplaneServiceSyncObjectsByDigestRequest) (*pb.DataplaneServiceSyncObjectsByDigestResponse, error) {
	n.pushed = req.Objects
	return &pb.DataplaneServiceSyncObjectsByDigestResponse{}, nil
}

// What the confirm action confirmed is no longer pushed on trial.
func TestConfirmedDpObjectIsNotPushedOnTrial(t *testing.T) {
	const cn = "w1.workload.dp.system.kscale.local"
	node, trials := &forgetfulNode{}, reconcile.NewDpObjectTrials()
	s := &dpobject.Service{Handlers: dpobject.New(), Trials: trials, Logger: slog.New(slog.DiscardHandler),
		Nodes: func() []dpobject.Node { return []dpobject.Node{{CommonName: cn, DpType: "workload", Client: node}} }}
	resp, err := s.Apply(t.Context(), &pbaccess.ResourceDpObjectActionApplyArgsDTO{Name: "netdp", Node: "*", Slot: "netdp", Files: []string{"main=n.o"}, ConfirmWithin: 60})
	if err != nil {
		t.Fatal(err)
	}
	onTrial := func() bool {
		t.Helper()
		if err := reconcile.PushDpObjectsForTest(t.Context(), s.Desired(), "workload", cn, trials, reconcile.AnyFilesForTest, node); err != nil {
			t.Fatal(err)
		}
		return node.pushed[0].Trial != nil
	}
	if !onTrial() {
		t.Fatal("pushed without a trial before the confirm")
	}
	if _, err := s.Confirm(t.Context(), &pbaccess.ResourceDpObjectActionConfirmArgsDTO{Name: "netdp", Node: "*", Revision: resp.Revision}); err != nil {
		t.Fatal(err)
	}
	if onTrial() {
		t.Fatal("pushed on trial after the confirm")
	}
}
