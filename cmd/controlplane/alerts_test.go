package main

import (
	"context"
	"maps"
	"slices"
	"testing"

	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/service/cplanefile"
	"github.com/on-keyday/kscale/service/vip"
)

// The alerts compare the eBPF objects of the nodes with what the stores declare.
func TestAlertsKnowTheDeclaredObjects(t *testing.T) {
	files, err := cplanefile.NewStore(t.TempDir(), cplanefile.Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"lb-v1.o", "netdp-v1.o", "slot.o"} {
		if _, err := files.Put(name, []byte(name), "test", cplanefile.PutCondition{}, nil); err != nil {
			t.Fatal(err)
		}
	}
	s, ctx := newDesiredStores(), context.Background()
	apply := func(_ any, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	apply(s.nodeFile.Apply(ctx, &pbaccess.ResourceNodeFileActionApplyArgsDTO{Name: "lb", Node: "l4lb/*", SaveAs: "lb.o", CplaneFile: "lb-v1.o"}))
	apply(s.nodeFile.Apply(ctx, &pbaccess.ResourceNodeFileActionApplyArgsDTO{Name: "netdp", Node: "workload/*", SaveAs: "netdp.o", CplaneFile: "netdp-v1.o"}))
	apply(s.l4lbObject.Apply(ctx, &pbaccess.ResourceL4LbObjectActionApplyArgsDTO{Node: "l4lb/*", Object: "lb.o"}))
	apply(s.netdpObject.Apply(ctx, &pbaccess.ResourceWorkloadNetdpObjectActionApplyArgsDTO{Node: "workload/*", Object: "netdp.o"}))
	apply(s.dpObject.Apply(ctx, &pbaccess.ResourceDpObjectActionApplyArgsDTO{Name: "slot", Node: "s2.workload", Slot: "netdp", Files: []string{"main=slot.o"}}))

	e := newAlertEvaluator(s, files)
	if e.DeclaredObjects == nil {
		t.Fatal("the evaluator does not know what is declared")
	}
	for _, c := range []struct{ dpType, cn, object, content string }{
		{"l4lb", "s1.l4lb", "balancer/lb=lb.o", "lb-v1.o"},
		{"workload", "s1.workload", "netdp/main=netdp.o", "netdp-v1.o"},
		{"workload", "s2.workload", "netdp/main=slot.o", "slot.o"},
	} {
		want := map[string]string{c.object: cplanefile.Digest([]byte(c.content))}
		if got := e.DeclaredObjects(c.dpType, c.cn); !maps.Equal(got, want) {
			t.Errorf("%s: %v, want %v", c.cn, got, want)
		}
	}
}

// The alerts compare the VIPs that the net nodes take with the declared ones.
func TestAlertsKnowTheDeclaredVIPs(t *testing.T) {
	s := newDesiredStores()
	e := newAlertEvaluator(s, nil)
	h := &vip.Handlers{Store: s.vip}
	if _, err := h.Apply(t.Context(), &pbaccess.ResourceVipActionApplyArgsDTO{Vip: "192.0.2.10"}); err != nil {
		t.Fatal(err)
	}
	if got := e.DeclaredVIPs(); !slices.Equal(got, []string{"192.0.2.10"}) {
		t.Fatalf("declared VIPs %v", got)
	}
}
