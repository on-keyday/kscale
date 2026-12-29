package vip

import (
	"errors"
	"slices"
	"strings"
	"testing"

	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
)

// The nodes are given the first declared VIP of each family, also after a restart of the
// control plane, and the next one when it is deleted.
func TestStandby(t *testing.T) {
	ctx := t.Context()
	s := NewStore()
	apply := func(vips ...string) {
		t.Helper()
		for _, v := range vips {
			if _, err := (&Handlers{Store: s}).Apply(ctx, &pbaccess.ResourceVipActionApplyArgsDTO{Vip: v}); err != nil {
				t.Fatal(err)
			}
		}
	}
	del := func(v string) {
		t.Helper()
		if _, err := (&Handlers{Store: s}).Delete(ctx, &pbaccess.ResourceVipActionDeleteArgsDTO{Vip: v}); err != nil {
			t.Fatal(err)
		}
	}
	want := func(when, assigned, off string) {
		t.Helper()
		var got []string
		desired, deleted := Assigned{s}.Sets()
		for _, v := range desired {
			got = append(got, v.Vip)
		}
		if a, d := strings.Join(got, " "), strings.Join(deleted, " "); a != assigned || d != off {
			t.Fatalf("%s: given %q and taken off %q, want %q and %q", when, a, d, assigned, off)
		}
	}
	// restart restores the entries as they were saved, without vip_order if older.
	restart := func(older bool) {
		t.Helper()
		vips, err1 := s.Snapshot()
		deleted, err2 := DeletedPersist{s}.Snapshot()
		order, err3 := OrderPersist{s}.Snapshot()
		s = NewStore()
		err := errors.Join(err1, err2, err3, s.Restore(vips), DeletedPersist{s}.Restore(deleted))
		if !older {
			err = errors.Join(err, OrderPersist{s}.Restore(order))
		}
		if err != nil {
			t.Fatal(err)
		}
	}

	apply("192.0.2.5", "2001:db8::5", "192.0.2.9", "192.0.2.1", "2001:db8::1", "not-an-address", "::ffff:192.0.2.5")
	const first, rest = "192.0.2.5 2001:db8::5 ::ffff:192.0.2.5 not-an-address", "192.0.2.1 192.0.2.9 2001:db8::1"
	want("applied", first, rest)
	apply("192.0.2.5") // again: it keeps its place
	want("applied again", first, rest)
	restart(false)
	want("restarted", first, rest)

	for v, standby := range map[string]bool{"192.0.2.5": false, "192.0.2.9": true, "2001:db8::1": true, "192.0.2.77": false} {
		got, err := (&Handlers{Store: s}).Get(ctx, &pbaccess.ResourceVipActionGetArgsDTO{Vip: v})
		if err != nil || (got.DnsWithheld != "") != standby {
			t.Errorf("get %s: dns_withheld %q, %v; want it on standby: %v", v, got.DnsWithheld, err, standby)
		}
	}
	list, err := (&Handlers{Store: s}).List(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	var standby []string
	for _, v := range list.Items {
		if v.DnsWithheld != "" {
			standby = append(standby, v.Vip)
		}
	}
	if !slices.Equal(standby, strings.Fields(rest)) {
		t.Errorf("list says %v is on standby, want %s", standby, rest)
	}

	del("::ffff:192.0.2.5")
	del("not-an-address")
	del("192.0.2.5")
	want("the one in use deleted", "192.0.2.9 2001:db8::5", "192.0.2.1 192.0.2.5 2001:db8::1 ::ffff:192.0.2.5")
	apply("192.0.2.5")
	want("and applied again", "192.0.2.9 2001:db8::5", "192.0.2.1 192.0.2.5 2001:db8::1")
	del("192.0.2.9")
	restart(false)
	want("a deletion and a restart", "192.0.2.1 2001:db8::5", "192.0.2.5 192.0.2.9 2001:db8::1")

	// An older control plane did not save the order; the nodes hold the VIP that it sent last.
	restart(true)
	want("saved by an older one", "192.0.2.5 2001:db8::5", "192.0.2.1 192.0.2.9 2001:db8::1")

	// The IPv6 spelling of an IPv4 address puts none on standby.
	s = NewStore()
	if err := s.Restore([]byte(`{"192.0.2.9":false,"::ffff:192.0.2.5":false}`)); err != nil {
		t.Fatal(err)
	}
	want("an IPv4 VIP in its IPv6 spelling", "192.0.2.9 ::ffff:192.0.2.5", "")

	// One that kept the entry unread, and was given and took away VIPs meanwhile.
	s = NewStore()
	if err := errors.Join(s.Restore([]byte(`{"192.0.2.1":false,"192.0.2.3":false,"192.0.2.8":false}`)),
		OrderPersist{s}.Restore([]byte(`["192.0.2.7","192.0.2.3","192.0.2.1"]`))); err != nil {
		t.Fatal(err)
	}
	want("back from an older one", "192.0.2.3", "192.0.2.1 192.0.2.8")
}

// The delete that gives the nodes another VIP says if that failed; any other does not.
func TestDeleteReportsTheTakeover(t *testing.T) {
	var asked []uint64
	s := NewStore()
	h := &Handlers{Store: s, ConfirmPush: func(gen uint64) error {
		asked = append(asked, gen)
		return errors.New("the node refused it")
	}, Withheld: func(v string) []string { return []string{"n1: too old for " + v} }}
	for _, v := range []string{"192.0.2.1", "192.0.2.2", "192.0.2.3", "2001:db8::1"} {
		s.apply(v, false, false)
	}
	for _, c := range []struct{ vip, next string }{{"192.0.2.3", ""}, {"192.0.2.1", "192.0.2.2"}, {"192.0.2.2", ""}, {"2001:db8::1", ""}} {
		asked = nil
		_, err := h.Delete(t.Context(), &pbaccess.ResourceVipActionDeleteArgsDTO{Vip: c.vip})
		if c.next == "" {
			if err != nil || asked != nil {
				t.Errorf("delete %s: %v", c.vip, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), "the node refused it") || !strings.Contains(err.Error(), "too old for "+c.next) ||
			!slices.Equal(asked, []uint64{s.Generation()}) {
			t.Errorf("delete %s: %v, asked for generation %v", c.vip, err, asked)
		}
	}
}
