package reconcile

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"

	"github.com/on-keyday/kscale/dpbroker"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/protobuf/wkt"
	"github.com/on-keyday/kscale/rpc"
	"github.com/on-keyday/kscale/service/routerconfig"
)

// refusingRouter refuses the hostname bad.
type refusingRouter struct {
	pb.UnimplementedRouterServiceServer
	bad  string
	mu   sync.Mutex
	last string
}

func (r *refusingRouter) ApplyConfig(_ context.Context, req *pb.RouterServiceApplyConfigRequest) (*wkt.Empty, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.last = req.Hostname
	if req.Hostname == r.bad {
		return nil, errors.New("refused")
	}
	return &wkt.Empty{}, nil
}

func (r *refusingRouter) got() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.last
}

// The error of a failed push goes with the entry it was about: left behind, it would keep
// node_run from starting the node. With a wider entry the node gets that one instead.
func TestDeletedPerNodeEntryLeavesNoError(t *testing.T) {
	const cn = "r1.router.dp.system.example"
	b, store, status := dpbroker.New(), routerconfig.New(), NewStatus()
	RouterConfig(t.Context(), store, b, status, slog.New(slog.DiscardHandler))
	r := &refusingRouter{bad: "203.0.113.9"}
	servePeer(t, b, "router", cn, func(mgr *rpc.RPCManager) { pb.RegisterRouterServiceServer(mgr, r) })
	apply := func(node, host string) {
		t.Helper()
		if _, err := store.Apply(t.Context(), &pbaccess.ResourceRouterConfigActionApplyArgsDTO{Node: node, Hostname: host}); err != nil {
			t.Fatal(err)
		}
	}
	del := func(node string) {
		t.Helper()
		if _, err := store.Delete(t.Context(), &pbaccess.ResourceRouterConfigActionDeleteArgsDTO{Node: node}); err != nil {
			t.Fatal(err)
		}
	}
	failed := func() {
		t.Helper()
		if errs := status.ErrorsForNode(cn); len(errs) != 1 || !strings.Contains(errs[0], "refused") {
			t.Fatalf("errors %q, want the refused push", errs)
		}
	}

	apply("r1", r.bad)
	failed()
	del("r1")
	if errs := status.ErrorsForNode(cn); len(errs) != 0 {
		t.Fatalf("after the delete: %q", errs)
	}

	apply("router/*", "198.51.100.1")
	apply("r1", r.bad)
	failed()
	del("r1")
	if errs := status.ErrorsForNode(cn); len(errs) != 0 || r.got() != "198.51.100.1" {
		t.Fatalf("after the delete with a wider entry: %q, host %s", errs, r.got())
	}
}
