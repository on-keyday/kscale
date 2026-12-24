package vip

import (
	"context"
	"slices"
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

// The deletion of a VIP outlives a restart of the control plane, until the VIP is
// applied again, also by an older control plane that keeps the entry unread.
func TestDeletedPersist(t *testing.T) {
	ctx := context.Background()
	s := NewStore()
	h := &Handlers{Store: s}
	apply := func(v string) {
		t.Helper()
		if _, err := h.Apply(ctx, &pbaccess.ResourceVipActionApplyArgsDTO{Vip: v}); err != nil {
			t.Fatal(err)
		}
	}
	del := func(v string) {
		t.Helper()
		if _, err := h.Delete(ctx, &pbaccess.ResourceVipActionDeleteArgsDTO{Vip: v}); err != nil {
			t.Fatal(err)
		}
	}
	if raw, err := (DeletedPersist{Store: s}).Snapshot(); err != nil || string(raw) != `[]` {
		t.Fatalf("nothing deleted: %s, %v", raw, err)
	}
	for _, v := range []string{"192.0.2.10", "192.0.2.11", "2001:db8::10", "2001:db8:0::10", "::ffff:192.0.2.11", "not-an-address"} {
		apply(v)
	}
	del("192.0.2.10")
	del("192.0.2.11")
	del("192.0.2.99") // never declared
	del("not-an-address")
	del("2001:db8:0::10") // the address is still declared, in another spelling
	del("::ffff:192.0.2.11")
	apply("192.0.2.11")
	if got := s.Deleted(); !slices.Equal(got, []string{"192.0.2.10"}) {
		t.Fatalf("deleted %v, want 192.0.2.10 only", got)
	}
	raw, err := DeletedPersist{Store: s}.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		vips string
		want []string
	}{
		{`{"192.0.2.11":false}`, []string{"192.0.2.10", "2001:db8:0::10"}},
		{`{"192.0.2.10":true,"192.0.2.11":false,"2001:db8::10":false}`, nil},
	} {
		r := NewStore()
		if err := r.Restore([]byte(c.vips)); err != nil {
			t.Fatal(err)
		}
		if err := (DeletedPersist{Store: r}).Restore(raw); err != nil {
			t.Fatal(err)
		}
		if got := r.Deleted(); !slices.Equal(got, c.want) {
			t.Fatalf("with %s: deleted %v, want %v", c.vips, got, c.want)
		}
	}
}
