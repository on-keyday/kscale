package client

import (
	"context"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/on-keyday/kscale/dpbroker"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbstat "github.com/on-keyday/kscale/protobuf/proto/stat"
	"github.com/on-keyday/kscale/rpc"
	"github.com/on-keyday/kscale/service/applyset"
	"github.com/on-keyday/kscale/service/l4route"
	"github.com/on-keyday/kscale/service/mtu"
	"github.com/on-keyday/objtrsf/trsf/mock"
)

type noStats struct{}

func (noStats) Get(string) *pbstat.StatBatch { return nil }

// An l4-route whose node has not reported its interface yet is stored: the entries
// after it are applied too, by ApplyConfig and ApplySetConfig, and the result warns.
func TestApplyGoesOnPastAnUnprogrammedRoute(t *testing.T) {
	logger := slog.New(slog.DiscardHandler)
	clientT, serverT := mock.SetupClientServerEx(t, slog.LevelWarn)
	mock.BackgroundIO(t, clientT, serverT)
	routes, mtus := l4route.New(), mtu.New()
	mgr := rpc.NewRPCManager()
	pb.RegisterL4RouteServiceServer(mgr, &l4route.Service{Handlers: routes, Broker: dpbroker.New(), Cache: noStats{}, Logger: logger})
	pb.RegisterMtuServiceServer(mgr, mtus)
	pb.RegisterApplySetServiceServer(mgr, applyset.New())
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	go func() {
		for {
			conn, err := serverT.AcceptBidirectionalStream(ctx)
			if err != nil {
				return
			}
			go func() {
				if magic, err := rpc.DecodeMagic(ctx, conn); err != nil || magic != rpc.StreamMagicRPCS {
					conn.CloseBoth()
					return
				}
				mgr.HandleService(ctx, logger, conn)
			}()
		}
	}()
	src := rpc.NewTrsfStreamSource(clientT, logger)
	doc := func(name, port, node string) []byte {
		return []byte(ApplyEntryYAML("l4-route", map[string]string{"name": name, "port": port, "node": "workload/n1"}) +
			mtuDoc(node, "1500"))
	}
	check := func(what string, results []ApplyResult, err error) {
		t.Helper()
		if err != nil || len(results) != 2 {
			t.Fatalf("%s: %d results, %v", what, len(results), err)
		}
		if w := results[0].Warnings(); len(w) != 1 || !strings.Contains(w[0], "not programmed yet") || !strings.Contains(w[0], "workload/n1") {
			t.Errorf("%s: route warnings = %q", what, w)
		}
		if w := results[1].Warnings(); len(w) != 0 {
			t.Errorf("%s: mtu warnings = %q", what, w)
		}
	}

	results, err := ApplyConfig(ctx, src, doc("a", "tcp:8443", "l4lb-1"))
	check("ApplyConfig", results, err)
	set, err := ApplySetConfig(ctx, src, "s", doc("b", "tcp:8444", "l4lb-2"))
	if set == nil {
		t.Fatal(err)
	}
	check("ApplySetConfig", set.Applied, err)
	// The deletes of a set wait for the route: what it drops may still be in use.
	next := []byte(ApplyEntryYAML("l4-route", map[string]string{"name": "b", "port": "tcp:8444", "node": "workload/n2"}))
	set, err = ApplySetConfig(ctx, src, "s", next)
	if err == nil || !strings.Contains(err.Error(), "nothing deleted") || !strings.Contains(err.Error(), "workload/n2") {
		t.Errorf("a set with a delete and a warning: %v", err)
	}
	if set == nil || len(set.Deleted) != 0 || !slices.Contains(set.Members, "mtu/l4lb-2") || !slices.Contains(set.Members, "l4-route/b") {
		t.Errorf("held back: %+v", set)
	}
	if len(routes.Desired()) != 2 || len(mtus.Desired()) != 2 {
		t.Errorf("stored %d routes and %d mtus, want 2 and 2", len(routes.Desired()), len(mtus.Desired()))
	}
	// Applied again, the route is unchanged, and the member goes.
	if set, err = ApplySetConfig(ctx, src, "s", next); err != nil || len(set.Deleted) != 1 || len(mtus.Desired()) != 1 {
		t.Errorf("applied again: %+v, %v", set, err)
	}
}
