package netdp

import (
	"fmt"
	"maps"
	"net/netip"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"

	"github.com/on-keyday/kscale/workload"
	"github.com/on-keyday/kscale/workload/podnet"
)

func podSet(ids ...byte) map[[4]byte]bool {
	pods := map[[4]byte]bool{}
	for _, i := range ids {
		pods[[4]byte{10, 200, 0, i}] = true
	}
	return pods
}

func TestSNATBlockSizes(t *testing.T) {
	for _, c := range []struct{ pods, own, shared int }{
		{1, 1024, 3512}, {2, 1024, 2488}, {3, 567, 2835}, {5, 283, 3121}, {8, 283, 2272}, {100, 17, 2836}, {250, 8, 2536},
	} {
		pods := map[[4]byte]bool{}
		for i := range c.pods {
			pods[[4]byte{10, 200, 0, byte(i)}] = true
		}
		blocks := snatBlocks(61000, 65535, pods, nil)
		if len(blocks) != c.pods {
			t.Fatalf("%d pods: %d blocks", c.pods, len(blocks))
		}
		owner := map[int]string{}
		take := func(who string, lo, n uint16) {
			for p := int(lo); p < int(lo)+int(n); p++ {
				if o, ok := owner[p]; ok && o != who {
					t.Fatalf("%d pods: port %d is %s's and %s's", c.pods, p, o, who)
				}
				owner[p] = who
			}
		}
		for ip, b := range blocks {
			if int(b.OwnN) != c.own || int(b.SharedN) != c.shared {
				t.Fatalf("%d pods: %+v, want %d own and %d shared", c.pods, b, c.own, c.shared)
			}
			take(fmt.Sprint(ip), b.OwnLo, b.OwnN)
			take("all", b.SharedLo, b.SharedN)
		}
		for p := 61000; p <= 65535; p++ {
			if _, ok := owner[p]; !ok {
				t.Fatalf("%d pods: nobody has port %d", c.pods, p)
			}
		}
		if len(owner) != 4536 {
			t.Fatalf("%d pods: %d ports, want 4536", c.pods, len(owner))
		}
	}
	// More pods than ports to give: all draw from all.
	if b := snatBlocks(61000, 61003, podSet(1, 2, 3), nil)[[4]byte{10, 200, 0, 1}]; b != (snatPorts{OwnLo: 61000, SharedLo: 61000, SharedN: 4}) {
		t.Errorf("3 pods, 4 ports: %+v", b)
	}
	if b := snatBlocks(61000, 65535, nil, nil); len(b) != 0 {
		t.Errorf("no pods: %v", b)
	}
}

// A pod that comes or goes moves no other pod's block, but the last one's into the gap.
func TestSNATBlocksStay(t *testing.T) {
	place := func(blocks map[[4]byte]snatPorts) map[byte]int {
		out := map[byte]int{}
		for ip, b := range blocks {
			out[ip[3]] = int(b.OwnLo-61000) / int(b.OwnN)
		}
		return out
	}
	b := snatBlocks(61000, 65535, podSet(5, 6, 7, 8, 9, 10), nil)
	for _, c := range []struct {
		pods map[[4]byte]bool
		want map[byte]int
	}{
		{podSet(5, 6, 7, 8, 9, 10), map[byte]int{5: 0, 6: 1, 7: 2, 8: 3, 9: 4, 10: 5}},
		{podSet(1, 5, 6, 7, 8, 9, 10), map[byte]int{5: 0, 6: 1, 7: 2, 8: 3, 9: 4, 10: 5, 1: 6}},
		{podSet(1, 2, 5, 7, 8, 9, 10), map[byte]int{5: 0, 2: 1, 7: 2, 8: 3, 9: 4, 10: 5, 1: 6}},
		{podSet(1, 2, 7, 8, 9, 10), map[byte]int{1: 0, 2: 1, 7: 2, 8: 3, 9: 4, 10: 5}},
	} {
		b = snatBlocks(61000, 65535, c.pods, b)
		if got := place(b); !maps.Equal(got, c.want) {
			t.Errorf("places %v, want %v", got, c.want)
		}
	}
}

// loadManyPorts is loadEgressForTest with 64 SNAT ports: 16 for each of the two pods
// with egress and 32 for both.
func loadManyPorts(t *testing.T) *Datapath {
	t.Helper()
	d := loadEgressForTest(t)
	d.mu.Lock()
	defer d.mu.Unlock()
	d.snat.PortLo, d.snat.PortHi = 61000, 61063
	if err := d.fillMaps(d.coll); err != nil {
		t.Fatal(err)
	}
	return d
}

// openTo opens sessions of the pod to one endpoint until none of many tries finds a port,
// and returns the ports.
func openTo(t *testing.T, d *Datapath, pod, remote netip.Addr, proto byte, dport uint16) []uint16 {
	t.Helper()
	var ports []uint16
	sport, failed := uint16(40000), 0
	for failed < 200 {
		_, p := sendOut(t, d, podSend(pod, remote, proto, sport, dport, 0x02, false))
		if p == 0 {
			failed++
			continue
		}
		ports, sport, failed = append(ports, p), sport+1, 0
	}
	return ports
}

// One pod opens all it can to one endpoint, with no sweep at all: another one still gets
// its own ports toward it.
func TestSNATPortsOfAnotherPodStay(t *testing.T) {
	d := loadManyPorts(t)
	first, second := d.snatBlocks[podIP.As4()], d.snatBlocks[podIP3.As4()]
	in := func(p, lo, n uint16) bool { return p >= lo && p < lo+n }
	got := openTo(t, d, podIP, remoteWeb, 6, 443)
	if len(got) != 48 {
		t.Fatalf("the first pod got %d ports, want its own 16 and the 32 for all", len(got))
	}
	for _, p := range got {
		if in(p, second.OwnLo, second.OwnN) {
			t.Errorf("the first pod got port %d of the second", p)
		}
	}
	if !in(got[0], first.OwnLo, first.OwnN) {
		t.Errorf("TCP began on port %d, not on one of its own (%+v)", got[0], first)
	}
	got = openTo(t, d, podIP3, remoteWeb, 6, 443)
	if len(got) != 16 {
		t.Fatalf("the second pod got %d ports, want its own 16", len(got))
	}
	for _, p := range got {
		if !in(p, second.OwnLo, second.OwnN) {
			t.Errorf("the second pod got port %d, not one of its own (%+v)", p, second)
		}
	}
	if _, err := d.SweepSNAT(); err != nil {
		t.Fatal(err)
	}
	if use, _ := d.SNATUse(); use.RemotePorts != 32 || use.RemotePortsMax != 32 {
		t.Errorf("%d of %d ports for all in use, want 32 of 32", use.RemotePorts, use.RemotePortsMax)
	}
}

// UDP begins on the ports for all, which are harder to guess, and gets its own as well.
func TestSNATPortsUDP(t *testing.T) {
	d := loadManyPorts(t)
	b := d.snatBlocks[podIP.As4()]
	got := openTo(t, d, podIP, remoteDNS, 17, 53)
	if len(got) != 48 {
		t.Fatalf("%d ports, want 48", len(got))
	}
	if got[0] < b.SharedLo {
		t.Errorf("UDP began on port %d, before the ones for all (%+v)", got[0], b)
	}
}

// drawFromAllPorts takes the blocks away, until the next sync.
func drawFromAllPorts(t *testing.T, d *Datapath) {
	t.Helper()
	if err := syncMap(d.coll.Maps[mapSNATPorts], map[[4]byte]snatPorts{}); err != nil {
		t.Fatal(err)
	}
}

// Under an agent that knows no blocks a pod draws from all ports.
func TestSNATPortsWithoutBlocks(t *testing.T) {
	d := loadManyPorts(t)
	drawFromAllPorts(t, d)
	if got := openTo(t, d, podIP, remoteWeb, 6, 443); len(got) != 64 {
		t.Errorf("%d ports, want all 64", len(got))
	}
}

// With an object running, SetEndpoints gives a pod that comes its own ports and takes
// back those of one that goes.
func TestSNATPortsFollowTheEndpoints(t *testing.T) {
	d := loadPinned(t, newPinEnv(t), nil)
	t.Cleanup(func() { d.Close() })
	other := pinEndpoint(t)
	other.Name, other.SandboxID, other.PodIP, other.PodIP6 = "other", strings.Repeat("b7", 8), podIP3, netip.Addr{}
	other.Ports = nil
	veth, err := podnet.HostVethName(other.SandboxID)
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: veth}, PeerName: "pod1"}); err != nil {
		t.Fatal(err)
	}
	web, second := podIP.As4(), podIP3.As4()
	for i, c := range []struct {
		eps  []workload.Endpoint
		want map[[4]byte]snatPorts
	}{
		{[]workload.Endpoint{pinEndpoint(t)}, map[[4]byte]snatPorts{web: {61000, 1024, 62024, 3512}}},
		{[]workload.Endpoint{pinEndpoint(t), other}, map[[4]byte]snatPorts{web: {61000, 1024, 63048, 2488}, second: {62024, 1024, 63048, 2488}}},
		{[]workload.Endpoint{other}, map[[4]byte]snatPorts{second: {61000, 1024, 62024, 3512}}},
		{nil, map[[4]byte]snatPorts{}},
	} {
		if err := d.SetEndpoints(c.eps); err != nil {
			t.Fatal(err)
		}
		var got map[[4]byte]snatPorts
		var errs []error
		readHash(d.coll, mapSNATPorts, &got, &errs)
		if len(errs) > 0 || !maps.Equal(got, c.want) {
			t.Errorf("step %d: %+v %v, want %+v", i, got, errs, c.want)
		}
	}
}
