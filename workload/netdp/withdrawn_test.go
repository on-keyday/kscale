package netdp

import (
	"errors"
	"strings"
	"testing"

	"github.com/cilium/ebpf"

	"github.com/on-keyday/kscale/workload"
)

// What a pod declares and does not get is an error without ErrNotWithdrawn, however long
// it stays: an object from before DNS names, a veth that is not there, a port that
// another pod has.
func TestErrorAboutDeclarationsAlone(t *testing.T) {
	d := loadPinned(t, newPinEnv(t), nil)
	t.Cleanup(func() { d.Close() })
	names := d.coll.Maps[mapNames]
	t.Cleanup(func() { names.Close() })
	delete(d.coll.Maps, mapNames)
	ep := pinEndpoint(t)
	ep.Egress = egressRules(t, "dns:198.51.100.53", "tcp:api.example.com:443")
	gone := workload.Endpoint{Name: "gone", SandboxID: strings.Repeat("f", 64), PodIP: podIP2}
	twice := pinEndpoint(t)
	twice.Name = "twice"
	for what, eps := range map[string][]workload.Endpoint{
		"by name": {ep}, "host veth": {gone}, "already belongs": {pinEndpoint(t), twice},
	} {
		err := d.SetEndpoints(eps)
		if err == nil || !strings.Contains(err.Error(), what) || errors.Is(err, ErrNotWithdrawn) {
			t.Errorf("SetEndpoints = %v, want an error about %q without ErrNotWithdrawn", err, what)
		}
	}
}

// A map that entries cannot be taken out of is an error with ErrNotWithdrawn.
func TestErrorAboutWhatIsLeft(t *testing.T) {
	d := loadPinned(t, newPinEnv(t), nil)
	t.Cleanup(func() { d.Close() })
	for _, m := range []string{"netdp_peer_allow", "netdp_xpeer_ports", "netdp_xpeer_pods", "netdp_egress_allow", mapNames, mapDNS,
		mapLearned, mapMaxAge, "netdp_ports_in", "netdp_ports_out", "netdp_local_out", "netdp_pod_veth"} {
		restore := breakMap(t, d, m)
		if err := d.SetEndpoints(nil); !errors.Is(err, ErrNotWithdrawn) {
			t.Errorf("%s: SetEndpoints = %v, want ErrNotWithdrawn", m, err)
		}
		restore()
		if err := d.SetEndpoints(nil); err != nil {
			t.Fatalf("%s: the next sync: %v", m, err)
		}
	}
}

// A map that is full says only that something did not go in; a value that could not be
// replaced stays, and with it what it allowed.
func TestErrorOfAFailedWrite(t *testing.T) {
	d := loadPinned(t, newPinEnv(t), nil)
	t.Cleanup(func() { d.Close() })
	m, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.Hash, KeySize: 4, ValueSize: 4, MaxEntries: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	if err := syncMap(m, map[uint32]uint32{1: 1, 2: 2}); err == nil || errors.Is(err, ErrNotWithdrawn) {
		t.Errorf("full: %v, want an error without ErrNotWithdrawn", err)
	}
	var k, v uint32
	if it := m.Iterate(); !it.Next(&k, &v) {
		t.Fatal("empty")
	}
	if err := m.Freeze(); err != nil { // the program that reads it still may, we may not write
		t.Fatal(err)
	}
	if err := syncMap(m, map[uint32]uint32{k: 9}); !errors.Is(err, ErrNotWithdrawn) {
		t.Errorf("not replaced: %v, want ErrNotWithdrawn", err)
	}
}
