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
	"github.com/on-keyday/kscale/service/vip"
)

// vipAgent records the VIP pushes in the order they arrive.
type vipAgent struct {
	pb.UnimplementedDataplaneServiceServer
	mu    sync.Mutex
	calls []string
	err   error // the answer to RemoveVips
}

func (a *vipAgent) UpdateVip(_ context.Context, req *pb.DataplaneServiceUpdateVipRequest) (*wkt.Empty, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.calls = append(a.calls, "+"+req.Vip)
	return &wkt.Empty{}, nil
}

func (a *vipAgent) RemoveVips(_ context.Context, req *pb.DataplaneServiceRemoveVipsRequest) (*wkt.Empty, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.calls = append(a.calls, "-"+strings.Join(req.Vips, ","))
	return &wkt.Empty{}, a.err
}

func (a *vipAgent) take() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	s := strings.Join(a.calls, " ")
	a.calls = nil
	return s
}

// A deletion reaches the nodes that are connected and, after a restart of the control
// plane too, those that come later. A VIP that is merely not declared is not removed.
func TestVipDeletionReachesTheNodes(t *testing.T) {
	ctx, logger := t.Context(), slog.New(slog.DiscardHandler)
	const cn, late = "n1.l4lb.dp.system.example", "n2.net.dp.system.example"
	serve := func(b *dpbroker.Broker, cn string, impl pb.DataplaneServiceServer) {
		t.Helper()
		servePeer(t, b, strings.Split(cn, ".")[1], cn, func(mgr *rpc.RPCManager) { pb.RegisterDataplaneServiceServer(mgr, impl) })
	}
	want := func(when string, a *vipAgent, calls string) {
		t.Helper()
		if got := a.take(); got != calls {
			t.Fatalf("%s: pushed %q, want %q", when, got, calls)
		}
	}

	b, store, status, a := dpbroker.New(), vip.NewStore(), NewStatus(), &vipAgent{}
	h := &vip.Handlers{Store: store}
	Vip(ctx, store, b, status, logger)
	serve(b, cn, a)
	for _, v := range []string{"192.0.2.1", "192.0.2.2"} {
		if _, err := h.Apply(ctx, &pbaccess.ResourceVipActionApplyArgsDTO{Vip: v}); err != nil {
			t.Fatal(err)
		}
	}
	want("applied", a, "+192.0.2.1 +192.0.2.1 +192.0.2.2")
	del := func(v string) {
		t.Helper()
		if _, err := h.Delete(ctx, &pbaccess.ResourceVipActionDeleteArgsDTO{Vip: v}); err != nil {
			t.Fatal(err)
		}
	}
	// The one that is left first: a node with one VIP a family moves to it.
	del("192.0.2.2")
	want("deleted", a, "+192.0.2.1 -192.0.2.2")
	a.err = errors.New("the kernel refused")
	del("192.0.2.1")
	want("the last one", a, "-192.0.2.1,192.0.2.2")
	if err := status.NodeError("vip", cn); err == nil || !strings.Contains(err.Error(), "the kernel refused") {
		t.Fatalf("status %v, want the node's error", err)
	}

	raw, err := vip.DeletedPersist{Store: store}.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ name, deleted, want string }{
		{"restarted", string(raw), "+192.0.2.3 -192.0.2.1,192.0.2.2"},
		{"lost its state", "[]", "+192.0.2.3"},
	} {
		b, store, a := dpbroker.New(), vip.NewStore(), &vipAgent{}
		if err := errors.Join(store.Restore([]byte(`{"192.0.2.3":false}`)), vip.DeletedPersist{Store: store}.Restore([]byte(c.deleted))); err != nil {
			t.Fatal(err)
		}
		Vip(ctx, store, b, NewStatus(), logger)
		serve(b, late, a)
		want(c.name, a, c.want)
	}
}

// An agent that does not know RemoveVips has no error for it: one would keep the node
// from being started because of any VIP ever deleted.
func TestVipDeletionOldAgent(t *testing.T) {
	b, store, status := dpbroker.New(), vip.NewStore(), NewStatus()
	if err := (vip.DeletedPersist{Store: store}).Restore([]byte(`["192.0.2.1"]`)); err != nil {
		t.Fatal(err)
	}
	Vip(t.Context(), store, b, status, slog.New(slog.DiscardHandler))
	const cn = "old.l4lb.dp.system.kscale.local"
	serveOldL4lb(t, b, cn)
	if _, ok := status.Get("vip", cn); !ok {
		t.Fatal("nothing was pushed")
	}
	if err := status.NodeError("vip", cn); err != nil {
		t.Fatal(err)
	}
}
