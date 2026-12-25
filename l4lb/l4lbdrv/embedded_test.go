package l4lbdrv

import (
	"errors"
	"log/slog"
	"net/netip"
	"os"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"

	"github.com/on-keyday/kscale/internal/ebpfobj"
)

// TestEmbeddedPairMatches: objects left in objects/ by an older checkout must not
// go into a binary with newer bindings unnoticed.
func TestEmbeddedPairMatches(t *testing.T) {
	p, err := EmbeddedObjects()
	if errors.Is(err, ErrNoEmbeddedObjects) {
		t.Skip(err)
	}
	if err := p.Check(); err != nil {
		t.Fatalf("run `make -C l4lb/c embed`: %v", err)
	}
}

func TestCheckRefusesOtherObjects(t *testing.T) {
	fix := &FixedConfig{BinPath: "../c/lb.o", CryptoBin: "../c/init_crypto.o"}
	p, err := fix.Objects()
	if errors.Is(err, os.ErrNotExist) {
		t.Skipf("run `make -C l4lb/c`: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Check(); err != nil {
		t.Fatalf("the current objects: %v", err)
	}
	if err := (&ObjectPair{LB: p.Crypto, Crypto: p.LB}).Check(); err == nil {
		t.Fatal("swapped objects pass")
	}
	for _, name := range []string{"port_route_map", "source_block_map", "source_block_dropped_map"} {
		shape := writtenMaps[name]
		writtenMaps[name] = mapShape{shape.key, shape.value + 14, shape.entries}
		err := p.LB.CheckBalancer()
		writtenMaps[name] = shape
		if err == nil || !strings.Contains(err.Error(), name) {
			t.Fatalf("another %s value size: %v", name, err)
		}
	}
	cut := Object{Name: "cut.o", Data: p.LB.Data[:len(p.LB.Data)/2]}
	if err := cut.CheckBalancer(); err == nil || !strings.Contains(err.Error(), "cut.o") {
		t.Fatalf("truncated object: %v", err)
	}
}

// TestKernelErrorClasses is ebpfobj's TestLoadErrorClasses with the kernel's own errors: a
// program the verifier refuses, and a pin dir that is not on bpffs.
func TestKernelErrorClasses(t *testing.T) {
	if os.Getenv("KSCALE_BPF_TEST") != "1" {
		t.Skip("set KSCALE_BPF_TEST=1 on a BPF/XDP-capable host (needs CAP_BPF/CAP_NET_ADMIN/CAP_SYS_ADMIN + `make -C l4lb/c`)")
	}
	var oe *ObjectError
	_, err := ebpf.NewProgram(&ebpf.ProgramSpec{Type: ebpf.XDP, License: "GPL", Instructions: asm.Instructions{asm.Return()}}) // R0 unset
	if err == nil || !errors.As(ebpfobj.LoadError(err), &oe) {
		t.Errorf("verifier refusal: %v is no ObjectError", err)
	}
	fix := &FixedConfig{BinPath: "../c/lb.o", CryptoBin: "../c/init_crypto.o", EBPFPinDir: t.TempDir()}
	named := *fix
	_, err = New(slog.Default(), fix, &DynamicConfig{VIP: netip.MustParseAddr("192.0.2.10"), SharedKey: []byte("0123456789abcdef")})
	if err == nil || errors.As(err, &oe) {
		t.Errorf("pin dir not on bpffs: %v, want an error that is no ObjectError", err)
	}
	if *fix != named {
		t.Errorf("New changed the caller's config: %+v", fix)
	}
}

func TestObjectsAreAPair(t *testing.T) {
	for _, f := range []*FixedConfig{{BinPath: "lb.o"}, {CryptoBin: "init_crypto.o"}} {
		if _, err := f.Objects(); err == nil || !strings.Contains(err.Error(), "pair") {
			t.Fatalf("%+v: err = %v", f, err)
		}
	}
	f := &FixedConfig{BinPath: "a", CryptoBin: "b", EBPFPinDir: "/pin"}
	if e := f.WithEmbedded(); !e.UsesEmbedded() || e.EBPFPinDir != "/pin" || f.UsesEmbedded() {
		t.Fatalf("WithEmbedded = %+v (from %+v)", e, f)
	}
}
