package control

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"

	"github.com/on-keyday/kscale/dataplane"
	"github.com/on-keyday/kscale/l4lb/l4lbdrv"
	"github.com/on-keyday/kscale/stat"
)

// recordingDriver keeps what the controller built it from and what it was
// told live.
type recordingDriver struct {
	StubDriver
	built l4lbdrv.DynamicConfig
	vip   netip.Addr
	dests l4lbdrv.DestinationEntries
}

func (d *recordingDriver) UpdateVIP(vip netip.Addr, _ bool) error { d.vip = vip; return nil }
func (d *recordingDriver) Close() error                           { return nil }
func (d *recordingDriver) UpdateDestinations(dests l4lbdrv.DestinationEntries) error {
	d.dests = dests
	return nil
}

// TestRestoredL4lbYieldsToTheControlPlane: a controller started from a
// checkpoint (the control plane unreachable at boot) builds the driver from the
// restored values, then takes the control plane's pushes once it connects — new
// destinations and VIP replace the restored ones live — while a different
// interface is refused, since XDP cannot move once attached.
func TestRestoredL4lbYieldsToTheControlPlane(t *testing.T) {
	var drv *recordingDriver
	c := New(&l4lbdrv.FixedConfig{}, func(_ *l4lbdrv.FixedConfig, dyn *l4lbdrv.DynamicConfig, _ Driver) (Driver, error) {
		drv = &recordingDriver{built: *dyn}
		return drv, nil
	}, nil)

	iface, mtu, secret := "eth1", uint16(1400), []byte("0123456789abcdef")
	restoredDests := []dataplane.AppliedDest{{ServerID: 7, IPAddr: netip.MustParseAddr("198.51.100.7"), HardwareAddr: []byte{2, 0, 0, 0, 0, 7}}}
	ac := &dataplane.AppliedConfig{
		Interface: &iface,
		MTU:       &mtu,
		// The l4lb holds one key: it ends on the active config's, not the
		// accept-only one listed after it.
		Secrets: []dataplane.AppliedSecret{
			{ConfigID: 3, Key: secret},
			{ConfigID: 1, Key: []byte("fedcba9876543210"), AcceptOnly: true},
		},
		Vips:  []dataplane.AppliedVip{{Vip: netip.MustParseAddr("203.0.113.10")}},
		Dests: &restoredDests,
		Run:   "running",
	}
	if err := dataplane.RestoreCheckpoint(context.Background(), c, t.TempDir(), nil, ac); err != nil {
		t.Fatal(err)
	}
	if drv == nil {
		t.Fatal("restore did not start the driver")
	}
	b := drv.built
	if b.InterfaceName != "eth1" || b.MTU != 1400 || string(b.SharedKey) != string(secret) ||
		b.VIP != netip.MustParseAddr("203.0.113.10") || len(b.Dests) != 1 || b.Dests[0].ServerID != 7 {
		t.Fatalf("driver built from %+v, want the restored values", b)
	}

	// The control plane connects and pushes its current state.
	pushed := []stat.DestEntry{{ServerID: 9, IPAddr: netip.MustParseAddr("198.51.100.9"), HardwareAddr: net.HardwareAddr{2, 0, 0, 0, 0, 9}}}
	if err := c.UpdateDestinations(pushed); err != nil {
		t.Fatal(err)
	}
	if len(drv.dests) != 1 || drv.dests[0].ServerID != 9 {
		t.Fatalf("dests after the push = %v, want server 9 only", drv.dests)
	}
	if err := c.UpdateVip(netip.MustParseAddr("203.0.113.20"), false); err != nil {
		t.Fatal(err)
	}
	if drv.vip != netip.MustParseAddr("203.0.113.20") {
		t.Fatalf("vip after the push = %v, want 203.0.113.20", drv.vip)
	}

	if err := c.BindInterface("eth1"); err != nil {
		t.Fatalf("re-push of the restored interface: %v", err)
	}
	if err := c.BindInterface("eth2"); err == nil {
		t.Fatal("binding a different interface after the restored start succeeded, want an error")
	}
}

// errCloseDriver fails Close, as a driver whose detach reports an error.
type errCloseDriver struct{ *StubDriver }

func (errCloseDriver) Close() error { return errors.New("detach failed") }

// TestStopSucceedsOnceTornDown: Stop reports success when the driver is gone even
// if its Close errored, so the caller does not keep believing it runs.
func TestStopSucceedsOnceTornDown(t *testing.T) {
	c := New(&l4lbdrv.FixedConfig{}, func(*l4lbdrv.FixedConfig, *l4lbdrv.DynamicConfig, Driver) (Driver, error) {
		return errCloseDriver{&StubDriver{}}, nil
	}, nil)
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := c.Stop(); err != nil {
		t.Fatalf("Stop = %v, want nil once the driver is torn down", err)
	}
	if err := c.Start(context.Background()); err != nil {
		t.Fatalf("Start after Stop: %v", err)
	}
}

// TestAcceptOnlyConfigLeavesTheKey: the l4lb holds one key, so an accept-only config
// (pushed before the active one, or after it on a later round) must not replace it.
func TestAcceptOnlyConfigLeavesTheKey(t *testing.T) {
	c := New(&l4lbdrv.FixedConfig{}, nil, nil)
	active := []byte("0123456789abcdef")
	if err := c.SyncSecret(dataplane.SecretConfig{ConfigID: 2, Key: active}); err != nil {
		t.Fatal(err)
	}
	if err := c.SyncSecret(dataplane.SecretConfig{ConfigID: 1, Key: []byte("fedcba9876543210"), AcceptOnly: true}); err != nil {
		t.Fatal(err)
	}
	if string(c.dyn.SharedKey) != string(active) {
		t.Fatalf("staged key %q, want the active config's", c.dyn.SharedKey)
	}
}
