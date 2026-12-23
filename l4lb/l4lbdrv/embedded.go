package l4lbdrv

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"reflect"
	"unsafe"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// The Go bindings (bindings_generated.go) and the objects are generated from the
// same C: a binary runs only objects of its own layout. Embedding the pair the
// binary was built with means a release can build a balancer whatever object the
// node was told to load, and a revert of the binary reverts the pair. One thing on
// the node is still shared between releases: the pinned __crypto_ctx_map, which an
// object that declares it with another size cannot use.
//
// The directory, not the files, is embedded: the objects are not committed, and
// the module must build without them (objects/README.md).
//
//go:embed objects
var embeddedFS embed.FS

// EmbeddedName is how the embedded pair is named where an object's name goes.
const EmbeddedName = "embedded"

// ErrNoEmbeddedObjects: this binary was built without `make -C l4lb/c embed`.
var ErrNoEmbeddedObjects = errors.New("no eBPF objects embedded in this binary (built without `make -C l4lb/c embed`)")

// Object is one eBPF object file. Name is for messages: its path, or
// "embedded:<file>".
type Object struct {
	Name string
	Data []byte
}

// Sum is the hex SHA-256 of the object.
func (o Object) Sum() string {
	s := sha256.Sum256(o.Data)
	return hex.EncodeToString(s[:])
}

// ObjectPair is the balancer (lb.o) and the crypto init (init_crypto.o) that
// share the crypto context map.
type ObjectPair struct {
	LB, Crypto Object
}

// ObjectError wraps a failure that is the objects' own: missing files, another
// layout, a verifier refusal, a declaration that does not fit the pinned crypto map.
// The same objects fail the same way again, and another pair may load. Every other
// failure (memory, privilege, the pin dir, the key, map sync, attach) is returned
// without it: trying the same objects again may succeed.
type ObjectError struct{ Err error }

func (e *ObjectError) Error() string { return e.Err.Error() }
func (e *ObjectError) Unwrap() error { return e.Err }

// notTheObjects are the causes of a refused program load that say nothing about the
// program, even when the verifier had already written to its log.
var notTheObjects = []error{unix.ENOMEM, unix.EPERM, unix.EAGAIN, unix.EINTR, unix.ENOSPC, unix.EMFILE, unix.ENFILE, unix.EBUSY}

// loadError classifies a failure to load a collection: an ObjectError when the
// kernel's verifier refused a program (it says why in its log) or a map does not fit
// the pinned one, else err. What it cannot tell counts as not the objects' fault: the
// start fails and is retried with them, as without an embedded pair.
func loadError(err error) error {
	if errors.Is(err, ebpf.ErrMapIncompatible) {
		return &ObjectError{Err: err}
	}
	var ve *ebpf.VerifierError
	if !errors.As(err, &ve) || len(ve.Log) == 0 {
		return err
	}
	for _, cause := range notTheObjects {
		if errors.Is(ve.Cause, cause) {
			return err
		}
	}
	return &ObjectError{Err: err}
}

// EmbeddedObjects returns the pair embedded in this binary, or
// ErrNoEmbeddedObjects.
func EmbeddedObjects() (*ObjectPair, error) {
	read := func(name string) (Object, error) {
		b, err := embeddedFS.ReadFile("objects/" + name)
		if err != nil {
			return Object{}, ErrNoEmbeddedObjects
		}
		return Object{Name: EmbeddedName + ":" + name, Data: b}, nil
	}
	lb, err := read("lb.o")
	if err != nil {
		return nil, err
	}
	crypto, err := read("init_crypto.o")
	if err != nil {
		return nil, err
	}
	return &ObjectPair{LB: lb, Crypto: crypto}, nil
}

// UsesEmbedded reports whether f names no object files, which selects the
// embedded pair.
func (f *FixedConfig) UsesEmbedded() bool { return f.BinPath == "" && f.CryptoBin == "" }

// WithEmbedded is f with the embedded pair in place of the files it names.
func (f *FixedConfig) WithEmbedded() *FixedConfig {
	out := *f
	out.BinPath, out.CryptoBin = "", ""
	return &out
}

// Objects reads the pair f names. The two are never mixed: naming only one is an
// error, not a file paired with an embedded object. That and a missing file are an
// ObjectError; a file that is there but cannot be read is not.
func (f *FixedConfig) Objects() (*ObjectPair, error) {
	if f.UsesEmbedded() {
		return EmbeddedObjects()
	}
	if f.BinPath == "" || f.CryptoBin == "" {
		return nil, &ObjectError{Err: fmt.Errorf("the balancer object (%q) and the crypto object (%q) are a pair: name both, or neither for the embedded pair", f.BinPath, f.CryptoBin)}
	}
	lb, err := ReadObject(f.BinPath)
	if err != nil {
		return nil, err
	}
	crypto, err := ReadObject(f.CryptoBin)
	if err != nil {
		return nil, err
	}
	return &ObjectPair{LB: lb, Crypto: crypto}, nil
}

// ReadObject reads the object file at path.
func ReadObject(path string) (Object, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		err = fmt.Errorf("read eBPF object: %w", err)
		if errors.Is(err, os.ErrNotExist) {
			err = &ObjectError{Err: err}
		}
		return Object{}, err
	}
	return Object{Name: path, Data: b}, nil
}

// Check reports whether this binary can drive the pair, from the files alone (no
// kernel, no privilege): the struct layouts match the Go bindings and the programs
// and maps the bindings need are there. The kernel's verifier can still refuse a
// pair that passes.
func (p *ObjectPair) Check() error {
	return errors.Join(p.LB.CheckBalancer(), p.Crypto.CheckCrypto())
}

// CheckBalancer is Check for lb.o alone.
func (o Object) CheckBalancer() error {
	m, err := ReadDWARFStructs(bytes.NewReader(o.Data))
	if err != nil {
		return fmt.Errorf("%s: %w", o.Name, err)
	}
	if err := LbAssertLayout(m); err != nil {
		return fmt.Errorf("%s: layout differs from this binary's bindings: %w", o.Name, err)
	}
	_, err = o.balancerSpec()
	return err
}

// CheckCrypto is Check for init_crypto.o alone.
func (o Object) CheckCrypto() error {
	m, err := ReadDWARFStructs(bytes.NewReader(o.Data))
	if err != nil {
		return fmt.Errorf("%s: %w", o.Name, err)
	}
	if err := Init_cryptoAssertLayout(m); err != nil {
		return fmt.Errorf("%s: layout differs from this binary's bindings: %w", o.Name, err)
	}
	_, err = o.cryptoSpec()
	return err
}

// mapShape is what the driver assumes of a map it writes: the key and value sizes it
// marshals and the entries it may use (the object may have more).
type mapShape struct{ key, value, entries uint32 }

// writtenMaps are the maps whose writes fail when the object declares them otherwise.
// LbAssertLayout does not cover them all: destination_entry and port_route_value are
// marshalled by hand (no go: annotation in lb.c), and it does not look at map sizes.
var writtenMaps = map[string]mapShape{
	"destinations_map":         {4, DestinationEntrySize, DESTINATIONS_SIZE + 1},
	"port_route_map":           {uint32(unsafe.Sizeof(PortRouteKey{})), PORT_ROUTE_VALUE_SIZE, PORT_ROUTE_MAP_SIZE},
	"source_block_map":         {uint32(unsafe.Sizeof(SourceBlockKey{})), uint32(unsafe.Sizeof(SourceBlockValue{})), SOURCE_BLOCK_MAP_SIZE},
	"source_block_dropped_map": {4, 8, SOURCE_BLOCK_MAP_SIZE},
}

// balancerSpec parses lb.o. The maps the bindings stand in for when an older
// object lacks them (BindBalancer) are not required.
func (o Object) balancerSpec() (*ebpf.CollectionSpec, error) {
	spec, err := o.spec(reflect.TypeFor[coreBindings](), portFilterDropMapName, quicLongCountersMapName, fragNeededMapName, bfdConfigMapName, bfdStateMapName,
		sourcePolicyMapName, sourcePolicyPortsMapName, sourcePolicyDropMapName)
	if err != nil {
		return nil, err
	}
	for name, want := range writtenMaps {
		m := spec.Maps[name]
		if m.KeySize != want.key || m.ValueSize != want.value || m.MaxEntries < want.entries {
			return nil, fmt.Errorf("%s: map %s has key %d, value %d bytes and %d entries; this binary writes %d, %d and up to %d",
				o.Name, name, m.KeySize, m.ValueSize, m.MaxEntries, want.key, want.value, want.entries)
		}
	}
	if m := spec.Maps[sourcePolicyMapName]; m != nil && (m.KeySize != sourcePolicyKeySize || m.ValueSize != 4 || m.MaxEntries < SOURCE_POLICY_MAP_SIZE) {
		return nil, fmt.Errorf("%s: map %s has key %d, value %d bytes and %d entries; this binary writes %d, 4 and up to %d",
			o.Name, sourcePolicyMapName, m.KeySize, m.ValueSize, m.MaxEntries, sourcePolicyKeySize, SOURCE_POLICY_MAP_SIZE)
	}
	if m := spec.Maps[sourcePolicyPortsMapName]; m != nil && (m.KeySize != 4 || m.ValueSize != 4 || m.MaxEntries != SOURCE_POLICY_PORTS_MAP_SIZE) {
		return nil, fmt.Errorf("%s: map %s has key %d, value %d bytes and %d entries; this binary writes 4, 4 and %d",
			o.Name, sourcePolicyPortsMapName, m.KeySize, m.ValueSize, m.MaxEntries, SOURCE_POLICY_PORTS_MAP_SIZE)
	}
	return spec, nil
}

func (o Object) cryptoSpec() (*ebpf.CollectionSpec, error) {
	return o.spec(reflect.TypeFor[CryptoInitBinding]())
}

// spec parses the object and requires every program and map that the `ebpf` tags
// of bindings name, except optional.
func (o Object) spec(bindings reflect.Type, optional ...string) (*ebpf.CollectionSpec, error) {
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(o.Data))
	if err != nil {
		return nil, fmt.Errorf("%s: read spec: %w", o.Name, err)
	}
	skip := map[string]bool{}
	for _, n := range optional {
		skip[n] = true
	}
	for i := range bindings.NumField() {
		f := bindings.Field(i)
		name := f.Tag.Get("ebpf")
		if name == "" || skip[name] {
			continue
		}
		switch f.Type {
		case reflect.TypeFor[*ebpf.Program]():
			if spec.Programs[name] == nil {
				return nil, fmt.Errorf("%s: no program %s", o.Name, name)
			}
		case reflect.TypeFor[*ebpf.Map]():
			if spec.Maps[name] == nil {
				return nil, fmt.Errorf("%s: no map %s", o.Name, name)
			}
		}
	}
	return spec, nil
}
