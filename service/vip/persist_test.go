package vip

import (
	"context"
	"testing"

	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
)

// TestPortFilterPersist: port_filter survives a snapshot/restore through its own
// entry, and the "vip" entry keeps the map vip -> icmp_echo form an older
// control plane restores.
func TestPortFilterPersist(t *testing.T) {
	ctx := context.Background()
	s := NewStore()
	h := &Handlers{Store: s}
	if _, err := h.Apply(ctx, &pbaccess.ResourceVipActionApplyArgsDTO{Vip: "192.0.2.10", IcmpEcho: true, PortFilter: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Apply(ctx, &pbaccess.ResourceVipActionApplyArgsDTO{Vip: "2001:db8::10"}); err != nil {
		t.Fatal(err)
	}
	vipRaw, err := s.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if string(vipRaw) != `{"192.0.2.10":true,"2001:db8::10":false}` {
		t.Fatalf("vip snapshot changed form: %s", vipRaw)
	}
	pfRaw, err := PortFilterPersist{Store: s}.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if string(pfRaw) != `["192.0.2.10"]` {
		t.Fatalf("port filter snapshot: %s", pfRaw)
	}

	r := NewStore()
	if err := r.Restore(vipRaw); err != nil {
		t.Fatal(err)
	}
	if err := (PortFilterPersist{Store: r}).Restore(pfRaw); err != nil {
		t.Fatal(err)
	}
	got, err := (&Handlers{Store: r}).Get(ctx, &pbaccess.ResourceVipActionGetArgsDTO{Vip: "192.0.2.10"})
	if err != nil || !got.IcmpEcho || !got.PortFilter {
		t.Fatalf("restored 192.0.2.10 = %+v, %v", got, err)
	}
	// Re-applying without port_filter turns it off; delete forgets it.
	if _, err := (&Handlers{Store: r}).Apply(ctx, &pbaccess.ResourceVipActionApplyArgsDTO{Vip: "192.0.2.10"}); err != nil {
		t.Fatal(err)
	}
	if d := r.Desired(); d[0].PortFilter {
		t.Fatalf("still filtered after apply without port_filter: %+v", d[0])
	}
	if _, err := (&Handlers{Store: r}).Apply(ctx, &pbaccess.ResourceVipActionApplyArgsDTO{Vip: "192.0.2.10", PortFilter: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := (&Handlers{Store: r}).Delete(ctx, &pbaccess.ResourceVipActionDeleteArgsDTO{Vip: "192.0.2.10"}); err != nil {
		t.Fatal(err)
	}
	if raw, _ := (PortFilterPersist{Store: r}).Snapshot(); string(raw) != `[]` {
		t.Fatalf("after delete: %s", raw)
	}

	// The entry as an older control plane wrote it back after deleting the VIP it
	// did not know was filtered: port_filter does not outlive the VIP.
	gone := NewStore()
	if err := gone.Restore([]byte(`{"2001:db8::10":false}`)); err != nil {
		t.Fatal(err)
	}
	if err := (PortFilterPersist{Store: gone}).Restore(pfRaw); err != nil {
		t.Fatal(err)
	}
	if raw, _ := (PortFilterPersist{Store: gone}).Snapshot(); string(raw) != `[]` {
		t.Fatalf("port_filter kept for a VIP that is gone: %s", raw)
	}
}
