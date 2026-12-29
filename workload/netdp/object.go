package netdp

import (
	"bytes"
	"embed"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"reflect"
	"slices"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"

	"github.com/on-keyday/kscale/internal/ebpfobj"
)

// This package mirrors the C map types by hand, and the object it drives arrives on its
// own (dp_object), so the two may come from different sources. CheckObject tells, before
// anything is loaded, whether this binary can drive an object; the object this binary was
// built with is embedded in it, for a node where the selected one cannot run.
//
// The directory, not the file, is embedded: the object is not committed, and the module
// must build without it (objects/README.md).
//
//go:embed objects
var embeddedFS embed.FS

var embedded fs.FS = embeddedFS // a test sets its own

// EmbeddedName is how the embedded object is named where an object's name goes.
const EmbeddedName = "embedded"

// ErrNoEmbeddedObject: this binary was built without `make -C workload/netdp/c embed`.
var ErrNoEmbeddedObject = errors.New("no eBPF object embedded in this binary (built without `make -C workload/netdp/c embed`)")

// EmbeddedObject returns the object embedded in this binary, or ErrNoEmbeddedObject.
func EmbeddedObject() (ebpfobj.Object, error) {
	b, err := fs.ReadFile(embedded, "objects/netdp.o")
	if err != nil {
		return ebpfobj.Object{}, ErrNoEmbeddedObject
	}
	return ebpfobj.Object{Name: EmbeddedName + ":netdp.o", Data: b}, nil
}

// CheckEmbedded returns the embedded object if it was built from this binary's source, as
// far as its maps tell: CheckObject passes one from before a feature, and this does not.
func CheckEmbedded() (ebpfobj.Object, error) {
	o, err := EmbeddedObject()
	if err != nil {
		return o, err
	}
	spec, err := objectSpec(o)
	if err == nil {
		err = checkWhole(spec)
	}
	if err != nil {
		return o, fmt.Errorf("%w (run `make -C workload/netdp/c embed`, then go build)", err)
	}
	return o, nil
}

// CheckObject reports whether this binary can drive o, from the file alone (no kernel, no
// privilege). The kernel's verifier can still refuse an object that passes.
func CheckObject(o ebpfobj.Object) error {
	_, err := objectSpec(o)
	return err
}

// objectSpec parses and checks o. Its errors are the object's own (ebpfobj.Error).
func objectSpec(o ebpfobj.Object) (*ebpf.CollectionSpec, error) {
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(o.Data))
	if err == nil {
		err = checkSpec(spec)
	}
	if err != nil {
		return nil, &ebpfobj.Error{Err: fmt.Errorf("%s: %w", o.Name, err)}
	}
	return spec, nil
}

// requiredProgs and requiredMaps are what every object has had since the first one, and
// what this package uses without asking. Everything else may be missing: an object built
// before a feature runs without it.
var (
	requiredProgs = []string{"netdp_ingress", "netdp_egress"}
	requiredMaps  = []string{"netdp_config", "netdp_lb_srcs", "netdp_ports_in", "netdp_ports_out", "netdp_counters"}
)

// mapTypes are the Go types that a map's key and value are read and written as.
type mapTypes struct{ key, value reflect.Type }

func typesOf[K, V any]() mapTypes { return mapTypes{reflect.TypeFor[K](), reflect.TypeFor[V]()} }

// drivenMaps are the maps this package reads or writes. The other flow tables
// (flowTables) are only handed from one object to the next.
var drivenMaps = map[string]mapTypes{
	"netdp_config":        typesOf[uint32, config](),
	"netdp_lb_srcs":       typesOf[[4]byte, uint8](),
	"netdp_ports_in":      typesOf[portKey, podDest](),
	"netdp_ports_out":     typesOf[outKey, uint8](),
	"netdp_local_out":     typesOf[outKey, uint8](),
	"netdp_local_addrs":   typesOf[[4]byte, uint8](),
	"netdp_pod_veth":      typesOf[[4]byte, uint32](),
	"netdp_vip6":          typesOf[uint32, [16]byte](),
	"netdp_pod_ip6":       typesOf[[4]byte, [16]byte](),
	"netdp_flow_cfg":      typesOf[uint32, flowCfg](),
	"netdp_egress_allow":  typesOf[egressAllowKey, uint8](),
	"netdp_egress_except": typesOf[egressExceptKey, egressExcept](),
	mapAllow6:             typesOf[egressAllow6Key, uint8](),
	mapExcept6:            typesOf[egressExcept6Key, egressExcept](),
	mapLocalAddrs6:        typesOf[[16]byte, uint8](),
	mapSNATCfg6:           typesOf[uint32, snat6Cfg](),
	mapRemote6:            typesOf[[16]byte, remote6](),
	mapRemote6Addr:        typesOf[[4]byte, [16]byte](),
	mapMaxAge:             typesOf[[4]byte, uint64](),
	mapConfirmed:          typesOf[uint32, uint64](),
	"netdp_snat_cfg":      typesOf[uint32, snatCfg](),
	"netdp_snat":          typesOf[snatKey, snatVal](),
	"netdp_snat_rev":      typesOf[snatRevKey, snatRev](),
	"netdp_snat_over":     typesOf[[4]byte, uint8](),
	mapSNATLimit:          typesOf[[4]byte, snatLimit](),
	mapSNATOpened:         typesOf[[4]byte, uint64](),
	mapSNATShared:         typesOf[uint32, uint64](),
	mapSNATPorts:          typesOf[[4]byte, snatPorts](),
	mapNames:              typesOf[egressNameKey, egressName](),
	mapDNS:                typesOf[egressDNSKey, uint8](),
	mapDNSCfg:             typesOf[uint32, dnsCfg](),
	mapLearned:            typesOf[learnedKey, learnedVal](),
	mapLearnedN:           typesOf[[4]byte, uint32](),
	mapLearned6:           typesOf[learned6Key, learnedVal](),
	mapLearned6N:          typesOf[[4]byte, uint32](),
	"netdp_peer_ports":    typesOf[portKey, podDest](),
	"netdp_peer_allow":    typesOf[peerAllowKey, uint8](),
	"netdp_xpeer_ports":   typesOf[portKey, [4]byte](),
	"netdp_xpeer_pods":    typesOf[[4]byte, [4]byte](),
	xpeerCfg:              typesOf[uint32, xpeerConfig](),
	"netdp_counters":      typesOf[uint32, uint64](),
	mapDrops:              typesOf[dropKey, dropVal](),
	mapDropsN:             typesOf[uint32, uint32](),
}

// checkSpec reports whether this package can drive an object of spec: it has the programs
// and maps that every object has, and each map that this package drives holds the types it
// is read and written with. It names every difference.
func checkSpec(spec *ebpf.CollectionSpec) error { return compareSpec(spec, false) }

// checkWhole is checkSpec for an object of this source: nothing may be missing.
func checkWhole(spec *ebpf.CollectionSpec) error { return compareSpec(spec, true) }

// knownMap reports whether an object of this source has the map.
func knownMap(name string) bool {
	_, driven := drivenMaps[name]
	return driven || slices.Contains(flowTables, name) || name == "netdp_dns_scratch"
}

func compareSpec(spec *ebpf.CollectionSpec, whole bool) error {
	requiredProgs, requiredMaps := requiredProgs, requiredMaps
	if whole {
		requiredProgs = append(slices.Clone(requiredProgs), wgProg)
		requiredMaps = append(slices.Collect(maps.Keys(drivenMaps)), flowTables...)
		slices.Sort(requiredMaps)
		requiredMaps = slices.Compact(requiredMaps)
	}
	var errs []error
	for _, p := range requiredProgs {
		if spec.Programs[p] == nil {
			errs = append(errs, fmt.Errorf("no program %s", p))
		}
	}
	for _, m := range requiredMaps {
		if spec.Maps[m] == nil {
			errs = append(errs, fmt.Errorf("no map %s", m))
		}
	}
	names := make([]string, 0, len(drivenMaps))
	for name := range drivenMaps {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		m, want := spec.Maps[name], drivenMaps[name]
		if m == nil {
			continue
		}
		if err := checkType(m.KeySize, m.Key, want.key, whole); err != nil {
			errs = append(errs, fmt.Errorf("map %s: key: %w", name, err))
		}
		if err := checkType(m.ValueSize, m.Value, want.value, whole); err != nil {
			errs = append(errs, fmt.Errorf("map %s: value: %w", name, err))
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("this binary cannot drive the object: %w", errors.Join(errs...))
	}
	return nil
}

// checkType compares a key or value of the object, size bytes of the C type c (nil: the
// object does not say), with the Go type it is marshalled as. whole: c must have every
// member of g.
func checkType(size uint32, c btf.Type, g reflect.Type, whole bool) error {
	if want := goSize(g); int(size) != want {
		return fmt.Errorf("%d bytes, this binary has %d", size, want)
	}
	if c == nil {
		return nil
	}
	return checkMembers(c, g, whole)
}

// goSize is the size of g as cilium/ebpf marshals it.
func goSize(g reflect.Type) int { return binary.Size(reflect.Zero(g).Interface()) }

// span is one struct member: its bytes and its type on either side.
type span struct {
	name    string // as declared
	off, sz int
	c       btf.Type
	g       reflect.Type
}

func (s span) overlaps(o span) bool { return s.off < o.off+o.sz && o.off < s.off+s.sz }

// checkMembers compares the members of c and g, which have the same size. A member that
// both have (memberName) must be in the same place. One that only one side has must lie in
// what is padding on the other: that is how a struct grows without its map being renamed,
// and 0 there means "not known" (snat_val.created). Types that are not structs on both
// sides are plain bytes, of which only the size is compared: netdp.c declares network and
// host order alike (__u16), so the object does not tell them apart.
func checkMembers(c btf.Type, g reflect.Type, whole bool) error {
	if arr, ok := btf.As[*btf.Array](c); ok && g.Kind() == reflect.Array && g.Elem().Kind() == reflect.Struct {
		if int(arr.Nelems) != g.Len() {
			return fmt.Errorf("%d elements, this binary has %d", arr.Nelems, g.Len())
		}
		return checkMembers(arr.Type, g.Elem(), whole)
	}
	cs, ok := btf.As[*btf.Struct](c)
	if !ok || g.Kind() != reflect.Struct {
		return nil
	}
	theirs, err := cSpans(cs)
	if err != nil {
		return err
	}
	ours := goSpans(g)
	var errs []error
	for _, o := range ours {
		if whole && !slices.ContainsFunc(theirs, func(t span) bool { return memberName(t.name) == memberName(o.name) }) {
			errs = append(errs, fmt.Errorf("struct %s: no member for this binary's %s", cs.Name, o.name))
		}
		for _, t := range theirs {
			switch same := memberName(o.name) == memberName(t.name); {
			case same && (o.off != t.off || o.sz != t.sz):
				errs = append(errs, fmt.Errorf("struct %s: %s is %d bytes at offset %d, this binary has %d at %d", cs.Name, t.name, t.sz, t.off, o.sz, o.off))
			case same:
				if err := checkMembers(t.c, o.g, whole); err != nil {
					errs = append(errs, fmt.Errorf("struct %s: %s: %w", cs.Name, t.name, err))
				}
			case o.overlaps(t):
				errs = append(errs, fmt.Errorf("struct %s: %s is at offset %d, where this binary has %s", cs.Name, t.name, t.off, o.name))
			}
		}
	}
	return errors.Join(errs...)
}

// cSpans are the members of s, without padding. Those of an unnamed struct count as s's
// own, as in C; an unnamed union is one member, which no Go field has.
func cSpans(s *btf.Struct) ([]span, error) {
	var out []span
	for _, m := range s.Members {
		if inner, ok := btf.As[*btf.Struct](m.Type); ok && m.Name == "" {
			spans, err := cSpans(inner)
			if err != nil {
				return nil, err
			}
			for _, sp := range spans {
				sp.off += int(m.Offset.Bytes())
				out = append(out, sp)
			}
			continue
		}
		if _, ok := btf.As[*btf.Union](m.Type); ok && m.Name == "" {
			m.Name = "(unnamed union)"
		}
		if isPad(m.Name) {
			continue
		}
		sz, err := btf.Sizeof(m.Type)
		if err != nil {
			return nil, fmt.Errorf("struct %s: %s: %w", s.Name, m.Name, err)
		}
		out = append(out, span{name: m.Name, off: int(m.Offset.Bytes()), sz: sz, c: m.Type})
	}
	return out, nil
}

// goSpans are the fields of g, without padding, where cilium/ebpf marshals them: one after
// the other (the mirrors spell the padding out).
func goSpans(g reflect.Type) []span {
	var out []span
	off := 0
	for i := range g.NumField() {
		f := g.Field(i)
		sz := goSize(f.Type)
		if !isPad(f.Name) {
			out = append(out, span{name: f.Name, off: off, sz: sz, g: f.Type})
		}
		off += sz
	}
	return out
}

// memberName is a member's name without what the two languages spell differently
// (nic_ifindex, NICIfindex).
func memberName(s string) string { return strings.ToLower(strings.ReplaceAll(s, "_", "")) }

func isPad(name string) bool { return name == "" || memberName(name) == "pad" }
