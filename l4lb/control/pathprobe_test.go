package control

import (
	"context"
	"net"
	"net/netip"
	"testing"

	"github.com/on-keyday/kscale/l4lb/l4lbdrv"
	"github.com/on-keyday/kscale/stat"
)

// TestProbeTargets: what is probed is what the running balancer sends to.
func TestProbeTargets(t *testing.T) {
	var tag l4lbdrv.PathProbeTag // the driver's
	stub := StubFactory(quietLogger())
	c := New(&l4lbdrv.FixedConfig{}, func(fix *l4lbdrv.FixedConfig, dyn *l4lbdrv.DynamicConfig, prev Driver) (Driver, error) {
		tag = dyn.PathProbeTag
		return stub(fix, dyn, prev)
	}, quietLogger())
	entry := func(ip string, last byte) stat.DestEntry {
		return stat.DestEntry{ServerID: uint32(last), IPAddr: netip.MustParseAddr(ip), HardwareAddr: net.HardwareAddr{2, 0, 0, 0, 0, last}}
	}
	must(t, c.BindInterface("eth0"))
	must(t, c.UpdateMtu(1400))
	must(t, c.UpdateDestinations([]stat.DestEntry{entry("198.51.100.254", 0xfe), entry("198.51.100.11", 0x11)}))
	if got, err := c.probeTargets(); got != nil || err != nil {
		t.Fatalf("before the start: %+v, %v", got, err)
	}
	must(t, c.Start(context.Background()))
	if tag != c.probes.Tag() || tag == (l4lbdrv.PathProbeTag{}) {
		t.Fatalf("the driver has the tag %x, the probes %x", tag, c.probes.Tag())
	}
	if got, err := c.probeTargets(); got != nil || err == nil {
		t.Fatalf("without an IPv4 VIP: %+v, %v", got, err)
	}
	vip := netip.MustParseAddr("192.0.2.10")
	must(t, c.UpdateVip(vip, false))
	got, err := c.probeTargets()
	must(t, err)
	if got == nil || got.Interface != "eth0" || got.MTU != 1400 || got.VIP != vip || got.Self.Addr.String() != "198.51.100.254" ||
		len(got.Dests) != 1 || got.Dests[0].Addr.String() != "198.51.100.11" || got.Dests[0].MAC[5] != 0x11 {
		t.Fatalf("%+v", got)
	}
	must(t, c.Stop())
	if got, err := c.probeTargets(); got != nil || err != nil {
		t.Fatalf("after the stop: %+v, %v", got, err)
	}
}
