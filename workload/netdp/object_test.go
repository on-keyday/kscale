package netdp

import (
	"errors"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"

	"github.com/on-keyday/kscale/internal/ebpfobj"
)

// TestEmbeddedObjectMatches: an object left in objects/ by an older checkout must not go
// into a binary with newer mirrors unnoticed.
func TestEmbeddedObjectMatches(t *testing.T) {
	o, err := EmbeddedObject()
	if errors.Is(err, ErrNoEmbeddedObject) {
		t.Skip(err)
	}
	if _, err := CheckEmbedded(); err != nil {
		t.Fatalf("%s: %v", o.Name, err)
	}
}

// TestCheckWhole: an object from before a feature can be driven, but is not this source's.
func TestCheckWhole(t *testing.T) {
	if err := checkWhole(currentSpec(t)); err != nil {
		t.Fatalf("this source's object: %v", err)
	}
	for _, c := range []struct {
		name   string
		change func(*ebpf.CollectionSpec)
		want   string
	}{
		{"map", func(s *ebpf.CollectionSpec) { delete(s.Maps, mapSNATShared) }, "no map " + mapSNATShared},
		{"flow table", func(s *ebpf.CollectionSpec) { delete(s.Maps, "netdp_xpeer_flows") }, "no map netdp_xpeer_flows"},
		{"program", func(s *ebpf.CollectionSpec) { delete(s.Programs, wgProg) }, "no program " + wgProg},
		{"member", func(s *ebpf.CollectionSpec) {
			v, _ := btf.As[*btf.Struct](s.Maps["netdp_snat"].Value)
			for i := range v.Members {
				if v.Members[i].Name == "created" {
					v.Members[i].Name = "pad"
				}
			}
		}, "no member for this binary's Created"},
	} {
		t.Run(c.name, func(t *testing.T) {
			spec := currentSpec(t).Copy()
			c.change(spec)
			if err := checkSpec(spec); err != nil {
				t.Errorf("checkSpec = %v, want it to pass", err)
			}
			if err := checkWhole(spec); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("checkWhole = %v, want %q", err, c.want)
			}
		})
	}
}

// currentSpec is the spec of this source's object.
func currentSpec(t *testing.T) *ebpf.CollectionSpec {
	t.Helper()
	o, err := ebpfobj.Read(objPath)
	if errors.Is(err, os.ErrNotExist) {
		cannotRun(t, "%s not built (make -C workload/netdp/c)", objPath)
	}
	if err != nil {
		t.Fatal(err)
	}
	spec, err := objectSpec(o)
	if err != nil {
		t.Fatalf("this source's object: %v", err)
	}
	return spec
}

// notDriven are the maps whose contents this package never touches.
var notDriven = []string{"netdp_flows", "netdp_flows_syn", "netdp_flows6", "netdp_flows6_syn", "netdp_peer_flows", "netdp_peer_flows_syn",
	"netdp_xpeer_flows", "netdp_xpeer_flows_syn", "netdp_dns_scratch"}

// A map this package drives without being in drivenMaps would go unchecked, and so would
// a member that is spelled differently in C and in Go.
func TestDrivenMapsCoverTheObject(t *testing.T) {
	spec := currentSpec(t)
	for name, m := range spec.Maps {
		if strings.HasPrefix(name, ".") {
			continue // .rodata and the like
		}
		want, driven := drivenMaps[name]
		if driven == slices.Contains(notDriven, name) {
			t.Errorf("map %s: want it in one of drivenMaps and notDriven", name)
		}
		if !knownMap(name) {
			t.Errorf("map %s: knownMap does not know it", name)
		}
		if !driven {
			continue
		}
		if m.Key == nil || m.Value == nil {
			t.Errorf("map %s: no BTF types", name)
			continue
		}
		sameMembers(t, name, m.Key, want.key)
		sameMembers(t, name, m.Value, want.value)
	}
	for name := range drivenMaps {
		if spec.Maps[name] == nil {
			t.Errorf("map %s is not in the object", name)
		}
	}
}

func sameMembers(t *testing.T, where string, c btf.Type, g reflect.Type) {
	t.Helper()
	cs, ok := btf.As[*btf.Struct](c)
	if !ok || g.Kind() != reflect.Struct {
		if ok != (g.Kind() == reflect.Struct) && g != reflect.TypeFor[[16]byte]() { // in6_addr
			t.Errorf("%s: %v in C, %v in Go", where, c, g)
		}
		return
	}
	theirs, err := cSpans(cs)
	if err != nil {
		t.Fatal(err)
	}
	names := func(ss []span) (out []string) {
		for _, s := range ss {
			out = append(out, memberName(s.name))
		}
		return out
	}
	if a, b := names(theirs), names(goSpans(g)); !slices.Equal(a, b) {
		t.Errorf("%s: struct %s has %v in C, %v in Go", where, cs.Name, a, b)
	}
}

func TestCheckSpecNamesTheDifference(t *testing.T) {
	members := func(m *ebpf.MapSpec) []btf.Member {
		s, ok := btf.As[*btf.Struct](m.Value)
		if !ok {
			t.Fatalf("%v is no struct", m.Value)
		}
		return s.Members
	}
	for _, c := range []struct {
		name   string
		change func(*ebpf.CollectionSpec)
		want   []string // in the error; nil: passes
	}{
		{"as built", func(*ebpf.CollectionSpec) {}, nil},
		{"built before peer ports", func(s *ebpf.CollectionSpec) { delete(s.Maps, "netdp_peer_ports") }, nil},
		{"no program", func(s *ebpf.CollectionSpec) { delete(s.Programs, "netdp_egress") }, []string{"no program netdp_egress"}},
		{"no maps", func(s *ebpf.CollectionSpec) {
			delete(s.Maps, "netdp_config")
			delete(s.Maps, "netdp_lb_srcs")
		}, []string{"no map netdp_config", "no map netdp_lb_srcs"}},
		{"value of another size", func(s *ebpf.CollectionSpec) { s.Maps["netdp_snat_cfg"].ValueSize = 32 }, []string{"map netdp_snat_cfg: value: 32 bytes, this binary has 24"}},
		{"key of another size", func(s *ebpf.CollectionSpec) { s.Maps["netdp_ports_in"].KeySize = 8 }, []string{"map netdp_ports_in: key: 8 bytes, this binary has 4"}},
		{"members swapped", func(s *ebpf.CollectionSpec) {
			m := members(s.Maps["netdp_ports_in"])
			m[2].Name, m[3].Name = m[3].Name, m[2].Name
		}, []string{"map netdp_ports_in", "struct pod_dest", "pod_mac is 6 bytes at offset 14, this binary has 6 at 8"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			spec := currentSpec(t).Copy()
			c.change(spec)
			err := checkSpec(spec)
			if c.want == nil {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			for _, w := range c.want {
				if err == nil || !strings.Contains(err.Error(), w) {
					t.Errorf("err = %v, want %q in it", err, w)
				}
			}
		})
	}
}

// TestCheckMembers needs no object.
func TestCheckMembers(t *testing.T) {
	u8 := &btf.Int{Name: "__u8", Size: 1}
	u16 := &btf.Typedef{Name: "__u16", Type: &btf.Int{Name: "unsigned short", Size: 2}}
	u32 := &btf.Int{Name: "__u32", Size: 4}
	u64 := &btf.Int{Name: "__u64", Size: 8}
	arr := func(e btf.Type, n uint32) btf.Type { return &btf.Array{Index: u32, Type: e, Nelems: n} }
	st := func(size uint32, ms ...btf.Member) btf.Type { return &btf.Struct{Name: "s", Size: size, Members: ms} }
	m := func(name string, off uint32, ty btf.Type) btf.Member {
		return btf.Member{Name: name, Offset: btf.Bits(off * 8), Type: ty}
	}
	rules := func(portOff, protoOff uint32) btf.Type {
		return st(48, m("owner", 0, u64), m("n", 8, u32), m("pad", 12, u32),
			m("r", 16, arr(st(4, m("port", portOff, u16), m("proto", protoOff, u8)), 8)))
	}
	for _, c := range []struct {
		name string
		c    btf.Type
		g    reflect.Type
		want string // "" = passes
	}{
		{"same", st(16, m("seen", 0, u64), m("snat_port", 8, u16), m("state", 10, u8), m("moved", 11, u8), m("created", 12, u32)), reflect.TypeFor[snatVal](), ""},
		{"built before moved and created", st(16, m("seen", 0, u64), m("snat_port", 8, u16), m("state", 10, u8), m("pad", 11, arr(u8, 5))), reflect.TypeFor[snatVal](), ""},
		{"a newer member in what is padding here", st(4, m("proto", 0, u8), m("flags", 1, u8), m("port", 2, u16)), reflect.TypeFor[portKey](), ""},
		{"moved", st(16, m("created", 0, u32), m("snat_port", 4, u16), m("state", 6, u8), m("moved", 7, u8), m("seen", 8, u64)), reflect.TypeFor[snatVal](), "seen is 8 bytes at offset 8, this binary has 8 at 0"},
		{"another member in its place", st(8, m("vip", 0, u32), m("mtu", 4, u32)), reflect.TypeFor[config](), "mtu is at offset 4, where this binary has NICIfindex"},
		{"another size", st(4, m("proto", 0, u16), m("port", 2, u16)), reflect.TypeFor[portKey](), "proto is 2 bytes"},
		{"in an unnamed struct, same", st(8, m("", 0, st(8, m("vip", 0, u32), m("nic_ifindex", 4, u32)))), reflect.TypeFor[config](), ""},
		{"in an unnamed struct, another member", st(8, m("vip", 0, u32), m("", 4, st(4, m("mtu", 0, u32)))), reflect.TypeFor[config](), "mtu is at offset 4, where this binary has NICIfindex"},
		{"an unnamed union in a member's place", st(8, m("vip", 0, u32), m("", 4, &btf.Union{Size: 4, Members: []btf.Member{m("mtu", 0, u32)}})), reflect.TypeFor[config](), "(unnamed union) is at offset 4"},
		{"nested, same", rules(0, 2), reflect.TypeFor[egressName](), ""},
		{"nested, moved", rules(2, 0), reflect.TypeFor[egressName](), "struct s: r: struct s: port"},
	} {
		t.Run(c.name, func(t *testing.T) {
			err := checkType(uint32(goSize(c.g)), c.c, c.g, false)
			if (err == nil) != (c.want == "") || err != nil && !strings.Contains(err.Error(), c.want) {
				t.Errorf("err = %v, want %q", err, c.want)
			}
		})
	}
}

// What LoadObject returns for a refused object is told as the object's own, and nothing
// is left loaded.
func TestLoadObjectToldAsTheObjects(t *testing.T) {
	d := New(nil)
	bad := t.TempDir() + "/bad.o"
	if err := os.WriteFile(bad, []byte("not an object"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{bad, bad + ".missing"} {
		var own *ebpfobj.Error
		if err := d.LoadObject(path); !errors.As(err, &own) {
			t.Errorf("%s: %v is no ebpfobj.Error", path, err)
		}
	}
	if name, _ := d.LoadedObject(); name != "" {
		t.Errorf("%s is loaded", name)
	}
}

// The same with the kernel's verifier (needs CAP_BPF).
func TestVerifierRefusalIsTheObjects(t *testing.T) {
	d := loadForTest(t)
	running := d.coll
	spec := currentSpec(t)
	spec.Programs["netdp_egress"].Instructions = asm.Instructions{asm.Return()} // R0 unset
	var own *ebpfobj.Error
	if err := d.loadSpec(spec, "bad.o", ""); !errors.As(err, &own) || d.coll != running {
		t.Fatalf("loadSpec = %v; want an ebpfobj.Error, and the running object kept", err)
	}
	if err := d.LoadObject(objPath); err != nil {
		t.Fatal(err)
	}
	if name, sum := d.LoadedObject(); name != objPath || len(sum) != 64 {
		t.Errorf("LoadedObject = %q, %q", name, sum)
	}
}
