package l4lbdrv

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"golang.org/x/sys/unix"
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
	shape := writtenMaps["port_route_map"]
	defer func() { writtenMaps["port_route_map"] = shape }()
	writtenMaps["port_route_map"] = mapShape{shape.key, shape.value + 14, shape.entries}
	if err := p.LB.CheckBalancer(); err == nil || !strings.Contains(err.Error(), "port_route_map") {
		t.Fatalf("another port route value size: %v", err)
	}
	cut := Object{Name: "cut.o", Data: p.LB.Data[:len(p.LB.Data)/2]}
	if err := cut.CheckBalancer(); err == nil || !strings.Contains(err.Error(), "cut.o") {
		t.Fatalf("truncated object: %v", err)
	}
}

// TestLoadErrorClasses: only what the same objects would meet again is their fault.
func TestLoadErrorClasses(t *testing.T) {
	log := []string{"R1 type=ctx expected=fp"}
	for _, c := range []struct {
		name    string
		err     error
		objects bool
	}{
		{"verifier refusal", &ebpf.VerifierError{Cause: unix.EACCES, Log: log}, true},
		{"verifier refusal, EINVAL", &ebpf.VerifierError{Cause: unix.EINVAL, Log: log}, true},
		{"pinned map of another size", fmt.Errorf("map: %w", ebpf.ErrMapIncompatible), true},
		{"no memory for the program", &ebpf.VerifierError{Cause: unix.ENOMEM, Log: log}, false},
		{"no privilege", &ebpf.VerifierError{Cause: unix.EPERM, Log: log}, false},
		{"refused without a word from the verifier", &ebpf.VerifierError{Cause: unix.EINVAL}, false},
		{"no memory for a map", fmt.Errorf("map create: %w", unix.ENOMEM), false},
		{"pin failure", fmt.Errorf("pin map: %w", unix.EINVAL), false},
	} {
		var oe *ObjectError
		got := loadError(fmt.Errorf("load: %w", c.err))
		if errors.As(got, &oe) != c.objects || !errors.Is(got, c.err) {
			t.Errorf("%s: %v (ObjectError %v), want ObjectError %v", c.name, got, oe != nil, c.objects)
		}
	}
}

// TestReadErrorClasses: a missing file is the selection's fault, one that cannot be
// read now is not.
func TestReadErrorClasses(t *testing.T) {
	var oe *ObjectError
	dir := t.TempDir()
	if _, err := ReadObject(dir + "/missing.o"); !errors.As(err, &oe) {
		t.Errorf("missing file: %v is no ObjectError", err)
	}
	if _, err := ReadObject(dir); err == nil || errors.As(err, &oe) {
		t.Errorf("unreadable path: %v, want an error that is no ObjectError", err)
	}
}

// TestKernelErrorClasses is TestLoadErrorClasses with the kernel's own errors: a
// program the verifier refuses, and a pin dir that is not on bpffs.
func TestKernelErrorClasses(t *testing.T) {
	if os.Getenv("KSCALE_BPF_TEST") != "1" {
		t.Skip("set KSCALE_BPF_TEST=1 on a BPF/XDP-capable host (needs CAP_BPF/CAP_NET_ADMIN/CAP_SYS_ADMIN + `make -C l4lb/c`)")
	}
	var oe *ObjectError
	_, err := ebpf.NewProgram(&ebpf.ProgramSpec{Type: ebpf.XDP, License: "GPL", Instructions: asm.Instructions{asm.Return()}}) // R0 unset
	if err == nil || !errors.As(loadError(err), &oe) {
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
