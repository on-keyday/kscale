package control

import (
	"log/slog"
	"net/netip"
	"slices"
	"testing"
)

// The node reports the VIP its ACLs are for, which an IPv6 VIP is not.
func TestIPv6VipIsNotApplied(t *testing.T) {
	c := New(slog.New(slog.DiscardHandler))
	for _, v := range []string{"192.0.2.10", "2001:db8::10"} {
		if err := c.UpdateVip(netip.MustParseAddr(v), false); err != nil {
			t.Fatal(err)
		}
	}
	if got := c.Client().VIP; !slices.Equal(got, []netip.Addr{netip.MustParseAddr("192.0.2.10")}) {
		t.Errorf("the ACLs are for %v", got)
	}
	var got []string
	for _, s := range c.Stats() {
		if s.CdnAppRealtime != nil && s.CdnAppRealtime.Vip != nil {
			got = append(got, s.CdnAppRealtime.Vip.Items...)
		}
	}
	if !slices.Equal(got, []string{"192.0.2.10"}) {
		t.Errorf("reported %v", got)
	}
}
