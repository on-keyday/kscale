package main

import (
	"slices"
	"testing"

	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/service/vip"
)

// A deleted VIP stays a deleted VIP across a control plane restart, because
// desired_stores.go registers vip.DeletedPersist as its own desired-state entry: the
// boot that reads desired.dat back knows the address was taken off, not merely that it
// is missing, and so still tells a node that was away through the deletion. Only
// applying the address again ends it.
func TestDeletedVipSurvivesARestart(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()

	apply := func(c *bootedCP, addr string) {
		t.Helper()
		h := &vip.Handlers{Store: c.stores.vip}
		if _, err := h.Apply(ctx, &pbaccess.ResourceVipActionApplyArgsDTO{Vip: addr}); err != nil {
			t.Fatalf("apply %s: %v", addr, err)
		}
	}
	before := bootCP(t, dir)
	apply(before, "203.0.113.7")
	apply(before, "203.0.113.8")
	h := &vip.Handlers{Store: before.stores.vip}
	if _, err := h.Delete(ctx, &pbaccess.ResourceVipActionDeleteArgsDTO{Vip: "203.0.113.7"}); err != nil {
		t.Fatalf("delete 203.0.113.7: %v", err)
	}
	before.save(t)

	// A control plane starting again on the same data directory: the deletion is in what
	// it reads back, beside the VIP that is still desired.
	after := bootCP(t, dir)
	if got := after.stores.vip.Deleted(); !slices.Equal(got, []string{"203.0.113.7"}) {
		t.Fatalf("the restarted control plane reports deleted %v, want [203.0.113.7]", got)
	}
	if got := after.stores.vip.Desired(); len(got) != 1 || got[0].Vip != "203.0.113.8" {
		t.Fatalf("the restarted control plane desires %+v, want 203.0.113.8 only", got)
	}

	// The address declared again: the deletion is over, and the next boot says nothing
	// about it.
	apply(after, "203.0.113.7")
	after.save(t)
	third := bootCP(t, dir)
	if got := third.stores.vip.Deleted(); len(got) != 0 {
		t.Fatalf("a reapplied VIP is still reported deleted: %v", got)
	}
	if got := third.stores.vip.Desired(); len(got) != 2 {
		t.Fatalf("after re-applying: desired %+v, want both VIPs", got)
	}
}

// The nodes keep the VIP they hold when the control plane restarts: the order in which the
// VIPs were declared is its own desired-state entry (vip.OrderPersist).
func TestVipInUseSurvivesARestart(t *testing.T) {
	dir := t.TempDir()
	cp := bootCP(t, dir)
	for _, v := range []string{"203.0.113.7", "203.0.113.8"} {
		if _, err := (&vip.Handlers{Store: cp.stores.vip}).Apply(t.Context(), &pbaccess.ResourceVipActionApplyArgsDTO{Vip: v}); err != nil {
			t.Fatal(err)
		}
	}
	cp.save(t)
	after := bootCP(t, dir)
	if got, _ := (vip.Assigned{Store: after.stores.vip}).Sets(); len(got) != 1 || got[0].Vip != "203.0.113.7" {
		t.Fatalf("the restarted control plane gives the nodes %+v, want 203.0.113.7", got)
	}
	// The alerts do not expect the other one on a node.
	if got := newAlertEvaluator(after.stores, nil).DeclaredVIPs(); !slices.Equal(got, []string{"203.0.113.7"}) {
		t.Fatalf("the alerts expect %v on the nodes, want 203.0.113.7", got)
	}
}
