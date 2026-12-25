package netdp

import (
	"encoding/binary"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"

	"github.com/on-keyday/kscale/workload"
)

// What the datapath dropped, through BPF_PROG_TEST_RUN: the entry a dropped packet
// leaves, the packets that leave none, and the verdict, which never depends on it.

func dropsOf(t *testing.T, d *Datapath) []Drop {
	t.Helper()
	got, _, err := d.Drops()
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// wantDrop checks that the only entry is want, but for its times.
func wantDrop(t *testing.T, d *Datapath, want Drop) {
	t.Helper()
	got := dropsOf(t, d)
	if len(got) != 1 {
		t.Fatalf("%d entries, want 1: %+v", len(got), got)
	}
	g := got[0]
	if age := time.Since(g.Last); age < -time.Second || age > time.Minute || g.First.After(g.Last) {
		t.Errorf("first %v, last %v: want just now", g.First, g.Last)
	}
	g.First, g.Last = time.Time{}, time.Time{}
	if g != want {
		t.Errorf("got  %+v\nwant %+v", g, want)
	}
}

func clearDrops(t *testing.T, d *Datapath) {
	t.Helper()
	for _, err := range []error{
		syncMap(d.coll.Maps[mapDrops], map[dropKey]dropVal{}),
		syncMap(d.coll.Maps[mapDropsN], map[uint32]uint32{}),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestDropRecordsEgress(t *testing.T) {
	d := loadEgressForTest(t)
	d.vethPod[loIfindex] = vethPod{Name: "web"}
	arp := append(eth(hostMAC, podMAC), make([]byte, 60)...)
	binary.BigEndian.PutUint16(arp[12:], 0x88cc) // neither IP nor ARP
	icmp := append(eth(hostMAC, podMAC), append(ipHeader(podIP, remoteWeb, 1, 8), make([]byte, 8)...)...)
	later := podSend(podIP, remoteWeb, 6, 40001, 443, 0x02, false)
	later[14+7] = 5 // fragment offset
	cases := []struct {
		name string
		in   []byte
		want Drop
	}{
		{"tcp", podSend(podIP, remoteWeb, 6, 40001, 80, 0x02, false),
			Drop{Reason: "out_denied", Src: podIP, Dst: remoteWeb, Proto: 6, SrcPort: 40001, DstPort: 80, TCPFlags: 0x02}},
		{"udp", podSend(podIP, remoteWeb, 17, 40001, 443, 0, false),
			Drop{Reason: "out_denied", Src: podIP, Dst: remoteWeb, Proto: 17, SrcPort: 40001, DstPort: 443}},
		{"icmp", icmp, Drop{Reason: "out_denied", Src: podIP, Dst: remoteWeb, Proto: 1}},
		{"later fragment", later, Drop{Reason: "out_denied", Src: podIP, Dst: remoteWeb, Proto: 6}},
		{"forged source", podSend(lanAddr, remoteWeb, 6, 40001, 443, 0x02, false),
			Drop{Reason: "out_denied", Src: lanAddr, Dst: remoteWeb, Proto: 6, SrcPort: 40001, DstPort: 443, TCPFlags: 0x02}},
		{"VIP port, no flow", podReply(clientIP, 6, 8080, 40000, 0x12),
			Drop{Reason: "out_no_flow", Src: podIP, Dst: clientIP, Proto: 6, SrcPort: 8080, DstPort: 40000, TCPFlags: 0x12}},
		{"IPv6", pod6(podIP6, client6, 6, 40001, 443, 0x02),
			Drop{Reason: "out_denied", Src: podIP6, Dst: client6, Proto: 6, SrcPort: 40001, DstPort: 443, TCPFlags: 0x02}},
		{"not IP", arp, Drop{Reason: "out_denied"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			clearDrops(t, d)
			for range 3 {
				if ret := egress(t, d, c.in); ret != tcActShot {
					t.Fatalf("verdict %d, want TC_ACT_SHOT", ret)
				}
			}
			c.want.Endpoint, c.want.Packets = "web", 3
			wantDrop(t, d, c.want)
		})
	}

	// Every other source port of one destination is the same entry.
	clearDrops(t, d)
	for sport := uint16(40000); sport < 40010; sport++ {
		egress(t, d, podSend(podIP, remoteWeb, 6, sport, 80, 0x02, false))
	}
	wantDrop(t, d, Drop{Endpoint: "web", Reason: "out_denied", Src: podIP, Dst: remoteWeb, Proto: 6, SrcPort: 40009, DstPort: 80, TCPFlags: 0x02, Packets: 10})
}

func TestDropRecordsSessionLimit(t *testing.T) {
	d := loadEgressForTest(t)
	if err := d.coll.Maps["netdp_snat_over"].Put(podIP.As4(), uint8(1)); err != nil {
		t.Fatal(err)
	}
	if ret, _ := sendOut(t, d, podSend(podIP, remoteWeb, 6, 40001, 443, 0x02, false)); ret != tcActShot {
		t.Fatalf("verdict %d, want TC_ACT_SHOT", ret)
	}
	wantDrop(t, d, Drop{Reason: "out_egress_full", Src: podIP, Dst: remoteWeb, Proto: 6, SrcPort: 40001, DstPort: 443, TCPFlags: 0x02, Packets: 1})
}

// On the ingress the entry is about the packet in the tunnel, and names the pod
// it was for.
func TestDropRecordsIngress(t *testing.T) {
	d := loadXPeerForTest(t)
	nic := otherIfindex(t)
	d.vethPod[loIfindex] = vethPod{Name: "b"}
	in := fromNode(otherNode, podSend(podR, podB, 6, 41000, 8080, 0x02, false)) // R is not on otherNode
	want := Drop{Endpoint: "b", Reason: "xpeer_in_denied", Src: podR, Dst: podB, Proto: 6, SrcPort: 41000, DstPort: 8080, TCPFlags: 0x02, Packets: 1}
	if ret := runOn(t, d.coll.Programs["netdp_ingress"], nic, in); ret != tcActShot {
		t.Fatalf("verdict %d, want TC_ACT_SHOT", ret)
	}
	wantDrop(t, d, want)
}

func TestPassedPacketsLeaveNoDrop(t *testing.T) {
	d := loadEgressForTest(t)
	ret, snatPort := sendOut(t, d, podSend(podIP, remoteWeb, 6, 40001, 443, 0x02, false))
	if ret != tcActRedirect {
		t.Fatalf("egress: verdict %d", ret)
	}
	if ret, _ := run(t, d.coll.Programs["netdp_ingress"], remoteSend(remoteWeb, 6, 443, snatPort, 0x12)); ret != tcActRedirect {
		t.Fatalf("reply: verdict %d", ret)
	}
	if ret, _ := run(t, d.coll.Programs["netdp_ingress"], remoteSend(remoteWeb, 6, 443, 22, 0x02)); ret != tcActOK {
		t.Fatalf("the node's own traffic: verdict %d", ret)
	}
	steer(t, d, clientIP, 6, 40000, 8080)
	if got, un, err := d.Drops(); err != nil || len(got) != 0 || un != 0 {
		t.Fatalf("drops %+v, unrecorded %d, err %v; want none", got, un, err)
	}
}

// scan sends a SYN to n destinations that ifindex's pod may not reach.
func scan(t *testing.T, d *Datapath, ifindex uint32, from, n int) {
	t.Helper()
	for i := from; i < from+n; i++ {
		dst := netip.AddrFrom4([4]byte{198, 18, byte(i >> 8), byte(i)})
		if ret := runOn(t, d.coll.Programs["netdp_egress"], ifindex, podSend(podIP, dst, 6, 40001, 80, 0x02, false)); ret != tcActShot {
			t.Fatalf("destination %d: verdict %d, want TC_ACT_SHOT", i, ret)
		}
	}
}

// Past its quota an interface leaves no more entries: the packets are dropped as
// before, counted as unrecorded, and another pod's still get an entry. The sweep
// makes room again.
func TestDropQuota(t *testing.T) {
	d := loadEgressForTest(t)
	other := otherIfindex(t)
	scan(t, d, loIfindex, 0, dropsPerIf+10)
	got, un, err := d.Drops()
	if err != nil || len(got) != dropsPerIf || un != 10 {
		t.Fatalf("%d entries, %d unrecorded, err %v; want %d and 10", len(got), un, err, dropsPerIf)
	}
	if n := counter(t, d, "out_denied"); n != dropsPerIf+10 {
		t.Errorf("out_denied = %d, want every packet", n)
	}
	scan(t, d, other, 0, 1)
	if n := len(dropsOf(t, d)); n != dropsPerIf+1 {
		t.Errorf("%d entries, want the other interface's too", n)
	}

	if _, err := d.SweepSNAT(); err != nil {
		t.Fatal(err)
	}
	if n := len(dropsOf(t, d)); n != dropsPerIf/2+1 {
		t.Errorf("%d entries after the sweep, want half the quota and the other interface's", n)
	}
	if _, un, _ := d.Drops(); un != 10+dropsPerIf/2 {
		t.Errorf("%d unrecorded after the sweep, want what it removed too", un)
	}
	scan(t, d, loIfindex, 1000, dropsPerIf/2+1)
	if got, un, _ := d.Drops(); len(got) != dropsPerIf+1 || un != 11+dropsPerIf/2 {
		t.Errorf("%d entries, %d unrecorded after the sweep and more drops; want %d and %d", len(got), un, dropsPerIf+1, 11+dropsPerIf/2)
	}
}

// Whatever keeps a drop from being recorded, the packet is dropped and counted.
func TestDropVerdictWithoutRecord(t *testing.T) {
	d := loadEgressForTest(t)
	in := podSend(podIP, remoteWeb, 6, 40001, 80, 0x02, false)
	n := d.coll.Maps[mapDropsN]
	for i := uint32(1000); ; i++ { // no room to count another interface
		if n.Put(i, uint32(0)) != nil {
			break
		}
	}
	if ret := egress(t, d, in); ret != tcActShot {
		t.Fatalf("verdict %d, want TC_ACT_SHOT", ret)
	}
	if got, un, err := d.Drops(); err != nil || len(got) != 0 || un != 1 {
		t.Fatalf("drops %+v, unrecorded %d, err %v; want none, 1", got, un, err)
	}
	if c := counter(t, d, "out_denied"); c != 1 {
		t.Errorf("out_denied = %d", c)
	}
}

func TestSweepDropsOldAndGone(t *testing.T) {
	d := loadEgressForTest(t)
	d.veths["ksc0"] = loIfindex
	d.vethPod[loIfindex], d.vethPod[900], d.vethPod[901] = vethPod{Name: "web"}, vethPod{Name: "crashed"}, vethPod{Name: "gone"}
	scan(t, d, loIfindex, 0, 1)
	now, err := ktimeCoarse()
	if err != nil {
		t.Fatal(err)
	}
	m := d.coll.Maps[mapDrops]
	put := func(idx uint32, last uint64) {
		if err := m.Put(dropKey{Ifindex: idx, Reason: 7}, dropVal{First: last, Last: last, Packets: 1}); err != nil {
			t.Fatal(err)
		}
	}
	put(900, now)
	put(901, now-uint64(dropKeep))
	if _, err := d.SweepSNAT(); err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, g := range dropsOf(t, d) {
		names[g.Endpoint] = true
	}
	if len(names) != 2 || !names["web"] || !names["crashed"] {
		t.Errorf("entries of %v, want web and the pod that is gone but dropped lately", names)
	}
	if _, ok := d.vethPod[901]; ok || len(d.vethPod) != 2 {
		t.Errorf("names kept: %v", d.vethPod)
	}
	var held uint32
	if err := d.coll.Maps[mapDropsN].Lookup(uint32(900), &held); err != nil || held != 1 {
		t.Errorf("recount of 900: %d, %v; want 1", held, err)
	}
}

func TestReloadKeepsDrops(t *testing.T) {
	d := loadEgressForTest(t)
	scan(t, d, loIfindex, 0, 2)
	if err := d.LoadObject(objPath); err != nil {
		t.Fatal(err)
	}
	if n := len(dropsOf(t, d)); n != 2 {
		t.Errorf("%d entries after a new object, want 2", n)
	}
}

// An object without the maps runs as before, and Drops says that it records none.
func TestDropsOnOldObject(t *testing.T) {
	d := loadEgressForTest(t)
	for _, name := range []string{mapDrops, mapDropsN} {
		m := d.coll.Maps[name]
		delete(d.coll.Maps, name)
		t.Cleanup(func() { m.Close() })
	}
	if _, _, err := d.Drops(); err == nil {
		t.Error("Drops: no error")
	}
	if _, err := d.SweepSNAT(); err != nil {
		t.Errorf("sweep: %v", err)
	}
}

func TestDropsWithoutObject(t *testing.T) {
	if _, _, err := New(nil).Drops(); err == nil {
		t.Error("no error")
	}
}

func TestDropEndpointOnTheNIC(t *testing.T) {
	d := New(nil)
	d.vethPod = map[uint32]vethPod{7: {Name: "web", Since: 100}}
	d.cfg.VIP, d.vip6 = vip.As4(), vip6.As16()
	d.podVeth = map[[4]byte]uint32{podIP.As4(): 7}
	d.in = map[portKey]podDest{{Proto: ipprotoTCP, Port: be16(8080)}: {Ifindex: 7}}
	for _, c := range []struct {
		idx  uint32
		dst  netip.Addr
		port uint16
		want string
	}{
		{7, remoteWeb, 1, "web"},
		{2, podIP, 1, "web"},
		{2, podIP6, 1, "web"},
		{2, vip, 8080, "web"},
		{2, vip6, 8080, "web"},
		{2, vip, 8081, ""},
		{2, remoteWeb, 8080, ""},
		{2, netip.Addr{}, 0, ""},
	} {
		k := dropKey{Ifindex: c.idx, Proto: ipprotoTCP, DPort: be16(c.port)}
		if c.dst.IsValid() {
			k.Dst = c.dst.As16()
		}
		if got := d.dropEndpointLocked(k, 100); got != c.want {
			t.Errorf("ifindex %d dst %v:%d = %q, want %q", c.idx, c.dst, c.port, got, c.want)
		}
	}
	// The address was another pod's when the packet came.
	if got := d.dropEndpointLocked(dropKey{Ifindex: 2, Dst: podIP.As16()}, 99); got != "" {
		t.Errorf("a packet from before the pod is %q's", got)
	}
	if got := reasonName(250); got != "reason_250" {
		t.Errorf("unknown reason = %q", got)
	}
}

// The mirrored types and the names of the reasons are the C side's.
func TestDropsMatchTheObject(t *testing.T) {
	spec, err := ebpf.LoadCollectionSpec(objPath)
	if err != nil {
		cannotRun(t, "%s not built: %v", objPath, err)
	}
	if n := spec.Maps["netdp_counters"].MaxEntries; int(n) != len(counterNames) {
		t.Errorf("%d counters in the object, %d names", n, len(counterNames))
	}
	k, v := spec.Maps[mapDrops].KeySize, spec.Maps[mapDrops].ValueSize
	if int(k) != binary.Size(dropKey{}) || int(v) != binary.Size(dropVal{}) {
		t.Errorf("key/value %d/%d bytes, mirrored as %d/%d", k, v, binary.Size(dropKey{}), binary.Size(dropVal{}))
	}
	src, err := os.ReadFile("c/netdp.c")
	if err != nil {
		t.Skipf("c/netdp.c not here (the test binary runs apart from the source)")
	}
	_, enum, _ := strings.Cut(string(src), "\nenum counter {")
	enum, _, _ = strings.Cut(enum, "\n}")
	var names []string
	for _, m := range regexp.MustCompile(`(?m)^\s*C_(\w+)`).FindAllStringSubmatch(enum, -1) {
		names = append(names, strings.ToLower(m[1]))
	}
	if want := append(slices.Clone(counterNames[:]), "max"); !slices.Equal(names, want) {
		t.Errorf("enum counter  %v\ncounterNames %v", names, want)
	}
}

// A container that was started again has a new veth but goes on in one line, and
// an unspecified source is an address.
func TestDropsMergeVeths(t *testing.T) {
	d := loadEgressForTest(t)
	d.vethPod[900], d.vethPod[901] = vethPod{Name: "web"}, vethPod{Name: "web"}
	now, err := ktimeCoarse()
	if err != nil {
		t.Fatal(err)
	}
	for i, idx := range []uint32{900, 901, 902, 903} { // 902 and 903: nobody's
		k := dropKey{Ifindex: idx, Dst: podIP6.As16(), Proto: 58, Reason: 7}
		if err := d.coll.Maps[mapDrops].Put(k, dropVal{First: now, Last: now + uint64(i), Packets: 2, TCPFlags: uint8(i)}); err != nil {
			t.Fatal(err)
		}
	}
	got := dropsOf(t, d)
	if len(got) != 3 {
		t.Fatalf("%d lines, want web's and one for each unknown interface: %+v", len(got), got)
	}
	for _, g := range got {
		if g.Src != netip.IPv6Unspecified() || g.Dst != podIP6 {
			t.Errorf("%v -> %v", g.Src, g.Dst)
		}
		if g.Endpoint == "web" && (g.Packets != 4 || g.TCPFlags != 1) {
			t.Errorf("web: %+v, want both veths' packets and the last one's flags", g)
		}
	}
}

// SetEndpoints learns which pod a veth is.
func TestSetEndpointsNamesVeths(t *testing.T) {
	ep := workload.Endpoint{Name: "web", SandboxID: "0123456789abcdef", PodIP: podIP}
	stubLinks(t, map[string]int{"0123456789abcdef": 7})
	d := New(nil)
	if err := d.SetEndpoints([]workload.Endpoint{ep}); err != nil {
		t.Fatal(err)
	}
	if d.vethPod[7].Name != "web" {
		t.Errorf("vethPod = %v", d.vethPod)
	}
}
