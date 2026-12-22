package edge

import (
	"context"
	"crypto/sha256"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/tetratelabs/wazero"
)

// minWasm builds a hand-written wasm module small enough to write out here: one
// function of type ()->(), exported as "on_request" (the hook edge requires),
// and a trailing custom section whose single byte is payload. Two calls with
// different payloads produce modules that differ in exactly one byte and are
// therefore the same size.
func minWasm(payload byte) []byte {
	b := []byte{0x00, 'a', 's', 'm', 0x01, 0x00, 0x00, 0x00} // magic + version
	section := func(id byte, content []byte) {
		b = append(b, id, byte(len(content))) // every section here is < 128 bytes
		b = append(b, content...)
	}
	section(1, []byte{0x01, 0x60, 0x00, 0x00}) // type: one func type ()->()
	section(3, []byte{0x01, 0x00})             // func: func 0 has type 0
	export := append([]byte{0x01, 0x0a}, []byte("on_request")...)
	export = append(export, 0x00, 0x00)         // kind func, index 0
	section(7, export)                          // export: "on_request" = func 0
	section(10, []byte{0x01, 0x02, 0x00, 0x0B}) // code: func 0 = no locals, end
	section(0, []byte{0x01, 't', payload})      // custom: the byte the modules differ in
	return b
}

func digestTestComputing(t *testing.T) (context.Context, *edgeComputing) {
	t.Helper()
	ctx := context.Background()
	rt := wazero.NewRuntime(ctx)
	t.Cleanup(func() { rt.Close(ctx) })
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	ec, err := NewEdgeComputing(rt, 5*time.Second, logger, fakeGeoLocator{})
	if err != nil {
		t.Fatalf("NewEdgeComputing: %v", err)
	}
	return ctx, ec.(*edgeComputing)
}

// TestRegisterDetectsChangedModuleByContent: a re-pushed module that changed
// content while keeping its size must be recompiled and take the new content's
// digest. The two modules below are the same size on purpose: if the no-op
// check compared FileSize again, the second Register would be skipped and the
// digest would stay the first module's, failing this test.
func TestRegisterDetectsChangedModuleByContent(t *testing.T) {
	ctx, ec := digestTestComputing(t)
	spec := ModuleSpec{ID: 1, Method: "GET", Path: "/digest", MatchType: MatchTypeExact, FilePath: "min.wasm"}

	a, b := minWasm(0x01), minWasm(0x02)
	if len(a) != len(b) {
		t.Fatalf("test setup: modules of %d and %d bytes, want the same size", len(a), len(b))
	}

	if err := ec.Register(ctx, spec, a); err != nil {
		t.Fatalf("Register(a): %v", err)
	}
	if info, ok := ec.routing.Current(spec.ID); !ok || info.Digest != sha256.Sum256(a) {
		t.Fatalf("after Register(a): Current(1) = %+v (ok=%v), want Digest %x", info, ok, sha256.Sum256(a))
	}

	if err := ec.Register(ctx, spec, b); err != nil {
		t.Fatalf("Register(b): %v", err)
	}
	info, ok := ec.routing.Current(spec.ID)
	if !ok {
		t.Fatal("after Register(b): Current(1) reports no module")
	}
	if info.Digest != sha256.Sum256(b) {
		t.Fatalf("same-size rewrite: Current(1).Digest = %x, want %x (the rewrite was not picked up)",
			info.Digest, sha256.Sum256(b))
	}
	if info.FileSize != int64(len(b)) {
		t.Fatalf("Current(1).FileSize = %d, want %d", info.FileSize, len(b))
	}

	// The unchanged re-push is still the no-op it was: re-registering the very
	// same bytes keeps the compiled instance instead of recompiling it.
	before, _, ok := ec.routing.LookupByMethodPath("GET", "/digest")
	if !ok {
		t.Fatal("LookupByMethodPath after Register(b): no module")
	}
	if err := ec.Register(ctx, spec, b); err != nil {
		t.Fatalf("re-Register(b): %v", err)
	}
	after, _, _ := ec.routing.LookupByMethodPath("GET", "/digest")
	if before != after {
		t.Fatal("re-pushing identical bytes recompiled the module: the digest no-op is not firing")
	}
}

// TestRegisterRecompilesSameSizeDifferentBytes: a same-size re-push whose bytes
// are not a module at all must be recompiled, and fail, instead of being taken
// for the registered module. A FileSize comparison would return nil here and
// leave the node serving a module the desired state no longer describes.
func TestRegisterRecompilesSameSizeDifferentBytes(t *testing.T) {
	ctx, ec := digestTestComputing(t)
	spec := ModuleSpec{ID: 1, Method: "GET", Path: "/digest", MatchType: MatchTypeExact, FilePath: "min.wasm"}

	good := minWasm(0x01)
	if err := ec.Register(ctx, spec, good); err != nil {
		t.Fatalf("Register: %v", err)
	}

	broken := make([]byte, len(good))
	copy(broken, good)
	broken[1] = 'x' // same size, broken magic
	if err := ec.Register(ctx, spec, broken); err == nil {
		t.Fatal("Register accepted bytes that are not wasm: the re-push was skipped on size alone")
	}
	if info, ok := ec.routing.Current(spec.ID); !ok || info.Digest != sha256.Sum256(good) {
		t.Fatalf("after a failed re-register: Current(1) = %+v (ok=%v), want the module registered before it", info, ok)
	}
}
