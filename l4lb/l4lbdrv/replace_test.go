package l4lbdrv

import (
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/vishvananda/netlink"
)

// TestReplaceKeepsXDPOnFailure swaps the balancer on a veth. Failures at three
// stages — a truncated object, a map sync error after the new object loaded, a
// swap the kernel refuses — each leave the running program attached (same prog
// id) and its driver usable; a good object replaces it (new prog id) with no
// detach in between; Close detaches.
func TestReplaceKeepsXDPOnFailure(t *testing.T) {
	if os.Getenv("KSCALE_BPF_TEST") != "1" {
		t.Skip("set KSCALE_BPF_TEST=1 on a BPF/XDP-capable host (needs CAP_BPF/CAP_NET_ADMIN/CAP_SYS_ADMIN + `make -C l4lb/c`)")
	}
	const ifname = "kslbrepl0"
	veth := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: ifname}, PeerName: ifname + "p"}
	if err := netlink.LinkAdd(veth); err != nil {
		t.Fatalf("add veth: %v", err)
	}
	t.Cleanup(func() { _ = netlink.LinkDel(veth) })

	progID := func() uint32 {
		t.Helper()
		l, err := netlink.LinkByName(ifname)
		if err != nil {
			t.Fatal(err)
		}
		if x := l.Attrs().Xdp; x != nil && x.Attached {
			return x.ProgId
		}
		return 0
	}

	// A private pin dir on bpffs: the host's /sys/fs/bpf/__crypto_ctx_map may be a
	// running l4lb's, and the test writes its own key.
	pinDir, err := os.MkdirTemp("/sys/fs/bpf", "kscale-l4lbdrv-test-")
	if err != nil {
		t.Fatalf("pin dir on bpffs: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(pinDir) })
	cfg := &DynamicConfig{
		InterfaceName: ifname,
		VIP:           netip.MustParseAddr("192.0.2.10"),
		SharedKey:     []byte("0123456789abcdef"),
		MTU:           1500,
		Dests: DestinationEntries{
			{IPAddr: netip.MustParseAddr("198.51.100.1"), HardwareAddr: []byte{0x00, 0x00, 0x5e, 0x00, 0x53, 0x01}},
		},
	}
	fix := func(bin string) *FixedConfig {
		return &FixedConfig{BinPath: bin, CryptoBin: "../c/init_crypto.o", EBPFPinDir: pinDir}
	}

	lb, err := New(slog.Default(), fix("../c/lb.o"), cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	first := progID()
	if first == 0 {
		t.Fatal("no XDP program attached after New")
	}

	good, err := os.ReadFile("../c/lb.o")
	if err != nil {
		t.Fatal(err)
	}
	bad := filepath.Join(t.TempDir(), "lb-truncated.o")
	if err := os.WriteFile(bad, good[:len(good)/4], 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Replace(slog.Default(), fix(bad), cfg, lb); err == nil {
		t.Fatal("Replace with a truncated object succeeded")
	}
	if got := progID(); got != first {
		t.Fatalf("failed Replace changed the attached program: %d -> %d", first, got)
	}

	// Loads, but the initial map sync fails (an IPv4 VIP that is none).
	badVIP := *cfg
	badVIP.VIP = netip.MustParseAddr("2001:db8::10")
	if _, err := Replace(slog.Default(), fix("../c/lb.o"), &badVIP, lb); err == nil {
		t.Fatal("Replace with an unsyncable config succeeded")
	}
	if got := progID(); got != first {
		t.Fatalf("Replace failing in Sync changed the attached program: %d -> %d", first, got)
	}

	// The kernel refuses the swap (not an XDP program): the old program stays
	// and its monitor runs again.
	notXDP, err := ebpf.NewProgram(&ebpf.ProgramSpec{Type: ebpf.SocketFilter, License: "GPL",
		Instructions: asm.Instructions{asm.Mov.Imm(asm.R0, 0), asm.Return()}})
	if err != nil {
		t.Fatal(err)
	}
	defer notXDP.Close()
	if _, err := lb.linkAttacher.Replace(notXDP, pinDir); err == nil {
		t.Fatal("swap to a program that is not XDP succeeded")
	}
	if got := progID(); got != first {
		t.Fatalf("refused swap changed the attached program: %d -> %d", first, got)
	}
	if lb.linkAttacher.stopMonitor == nil {
		t.Fatal("monitor not resumed after a refused swap")
	}

	// The old driver is still usable after the failed replaces.
	if err := lb.UpdateVIP(netip.MustParseAddr("192.0.2.11"), false); err != nil {
		t.Fatalf("UpdateVIP on the kept driver: %v", err)
	}

	next, err := Replace(slog.Default(), fix("../c/lb.o"), cfg, lb)
	if err != nil {
		t.Fatalf("Replace: %v", err)
	}
	if err := lb.Release(); err != nil {
		t.Fatalf("Release: %v", err)
	}
	second := progID()
	if second == 0 || second == first {
		t.Fatalf("Replace did not swap the program: %d -> %d", first, second)
	}
	if err := next.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if got := progID(); got != 0 {
		t.Fatalf("Close left program %d attached", got)
	}
}
