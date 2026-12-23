package control

import (
	"errors"
	"log/slog"
	"net/netip"
	"strings"
	"testing"

	"github.com/on-keyday/kscale/l4lb/l4lbdrv"
)

// refusingDriver refuses one VIP.
type refusingDriver struct {
	StubDriver
	refuse netip.Addr
}

func (d *refusingDriver) UpdateVIP(vip netip.Addr, icmpEcho bool) error {
	if vip == d.refuse {
		return errors.New("refused")
	}
	return d.StubDriver.UpdateVIP(vip, icmpEcho)
}

// The node reports the VIPs its balancer has, not every one it was told: the dns
// nodes answer by it (reconcile.VipHealth).
func TestStatsReportTheProgrammedVips(t *testing.T) {
	logger := slog.New(slog.DiscardHandler)
	drv := &refusingDriver{StubDriver: StubDriver{logger: logger}, refuse: netip.MustParseAddr("192.0.2.3")}
	c := New(&l4lbdrv.FixedConfig{}, func(*l4lbdrv.FixedConfig, *l4lbdrv.DynamicConfig, Driver) (Driver, error) { return drv, nil }, logger)
	want := func(when, vips string) {
		t.Helper()
		var got []string
		for _, s := range c.Stats() {
			if s.CdnAppRealtime != nil && s.CdnAppRealtime.Vip != nil {
				got = append(got, s.CdnAppRealtime.Vip.Items...)
			}
		}
		if g := strings.Join(got, " "); g != vips {
			t.Fatalf("%s: reported %q, want %q", when, g, vips)
		}
	}
	update := func(vip string) error { return c.UpdateVip(netip.MustParseAddr(vip), false) }
	for _, v := range []string{"192.0.2.1", "192.0.2.2", "2001:db8::1"} {
		if err := update(v); err != nil {
			t.Fatal(err)
		}
	}
	want("before the start", "192.0.2.2 2001:db8::1")
	if err := c.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	want("started", "192.0.2.2 2001:db8::1")
	if err := update("192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	want("another IPv4 VIP", "192.0.2.1 2001:db8::1")
	if err := update("192.0.2.3"); err == nil {
		t.Fatal("no error for the refused VIP")
	}
	want("a refused one", "2001:db8::1")
}

// Each family's VIP keeps its own icmp_echo, whichever VIP is applied last.
func TestIcmpEchoIsPerFamily(t *testing.T) {
	logger := slog.New(slog.DiscardHandler)
	c := New(&l4lbdrv.FixedConfig{}, func(*l4lbdrv.FixedConfig, *l4lbdrv.DynamicConfig, Driver) (Driver, error) {
		return &StubDriver{logger: logger}, nil
	}, logger)
	v4, v6 := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")
	apply := func(vip netip.Addr, echo, wantV4, wantV6 bool) {
		t.Helper()
		if err := c.UpdateVip(vip, echo); err != nil {
			t.Fatal(err)
		}
		if c.dyn.IcmpEcho != wantV4 || c.dyn.IcmpEchoV6 != wantV6 {
			t.Fatalf("%v icmp_echo=%v: IPv4 %v, IPv6 %v; want %v, %v", vip, echo, c.dyn.IcmpEcho, c.dyn.IcmpEchoV6, wantV4, wantV6)
		}
	}
	apply(v4, true, true, false)
	apply(v6, false, true, false)
	if err := c.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	apply(v6, true, true, true)
	apply(v4, false, false, true)
}
