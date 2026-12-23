package control

import (
	"context"
	"log/slog"
	"net/netip"
	"os"
	"testing"

	"github.com/vishvananda/netlink"

	"github.com/on-keyday/kscale/dataplane"
	"github.com/on-keyday/kscale/l4lb/l4lbdrv"
	"github.com/on-keyday/kscale/stat"
)

// TestEmbeddedFallbackReal: the real driver, told to load objects of another layout
// (the two files swapped), attaches the embedded pair, and a secret rotated after
// that still finds the crypto object of the running pair. Gated like
// l4lbdrv.TestL4LB; needs `make -C l4lb/c embed`.
func TestEmbeddedFallbackReal(t *testing.T) {
	if os.Getenv("KSCALE_BPF_TEST") != "1" {
		t.Skip("set KSCALE_BPF_TEST=1 on a BPF/XDP-capable host (needs CAP_BPF/CAP_NET_ADMIN/CAP_SYS_ADMIN + `make -C l4lb/c embed`)")
	}
	const ifname = "kslbemb0"
	if err := netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: ifname}, PeerName: ifname + "p"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if l, err := netlink.LinkByName(ifname); err == nil {
			_ = netlink.LinkDel(l)
		}
	})
	pinDir, err := os.MkdirTemp("/sys/fs/bpf", "kscale-control-test-")
	if err != nil {
		t.Fatalf("pin dir on bpffs: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(pinDir) })

	c := New(&l4lbdrv.FixedConfig{}, L4lbdrvFactory(slog.Default()), slog.Default())
	key := []byte("0123456789abcdef")
	for _, err := range []error{
		c.BindInterface(ifname),
		c.UpdateVip(netip.MustParseAddr("192.0.2.10"), false),
		c.SyncSecret(dataplane.SecretConfig{Key: key}),
		c.UpdateDestinations([]stat.DestEntry{{IPAddr: netip.MustParseAddr("198.51.100.1"), HardwareAddr: []byte{0, 0, 0x5e, 0, 0x53, 1}}}),
		c.SetBalancerObject("../c/init_crypto.o", "../c/lb.o", pinDir),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer c.Stop()
	if on, err := l4lbdrv.XDPAttached(ifname, pinDir); err != nil || !on {
		t.Fatalf("XDP attached = %v, %v", on, err)
	}
	if st := c.LocalStatus(); len(st.RefusedObjects) != 1 {
		t.Fatalf("status = %+v", st)
	}
	if err := c.SyncSecret(dataplane.SecretConfig{ConfigID: 1, Key: []byte("fedcba9876543210")}); err != nil {
		t.Fatalf("secret rotation on the embedded pair: %v", err)
	}
	// Selecting the matching files takes over from the embedded pair.
	if err := c.SetBalancerObject("../c/lb.o", "../c/init_crypto.o", pinDir); err != nil {
		t.Fatal(err)
	}
	if st := c.LocalStatus(); len(st.RefusedObjects) != 0 {
		t.Fatalf("status = %+v", st)
	}
}
