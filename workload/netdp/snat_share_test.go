package netdp

import (
	"maps"
	"net/netip"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/cilium/ebpf"
)

func TestSNATShares(t *testing.T) {
	for _, c := range []struct{ size, pods, own, shared int }{
		{65536, 0, 0, 64512},
		{65536, 1, 4096, 60416},
		{65536, 100, 322, 32312},
		{64, 2, 15, 33},
	} {
		if own, shared := snatShares(c.size, c.pods); own != c.own || shared != c.shared {
			t.Errorf("%d sessions, %d pods: own %d shared %d, want %d and %d", c.size, c.pods, own, shared, c.own, c.shared)
		}
	}
}

// loadSmallTable is loadEgressForTest on an object whose session table holds 64: with
// the two pods that have egress, 15 for each and 33 for both.
func loadSmallTable(t *testing.T) *Datapath {
	t.Helper()
	d := loadEgressForTest(t)
	if err := d.loadSpec(smallTable(t), objPath, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := d.SweepSNAT(); err != nil {
		t.Fatal(err)
	}
	return d
}

func smallTable(t *testing.T) *ebpf.CollectionSpec {
	t.Helper()
	spec, err := ebpf.LoadCollectionSpec(objPath)
	if err != nil {
		t.Fatal(err)
	}
	spec.Maps["netdp_snat"].MaxEntries, spec.Maps["netdp_snat_rev"].MaxEntries = 64, 64
	return spec
}

// openMany tries n new sessions of the pod, each to a remote of its own, and returns
// how many it got.
func openMany(t *testing.T, d *Datapath, pod netip.Addr, sport uint16, n int) int {
	t.Helper()
	got := 0
	for i := range n {
		remote := netip.AddrFrom4([4]byte{203, 0, 113, byte(1 + i)})
		if ret, _ := sendOut(t, d, podSend(pod, remote, 6, sport, 443, 0x02, false)); ret == tcActRedirect {
			got++
		}
	}
	return got
}

func TestSNATUse(t *testing.T) {
	d := loadSmallTable(t)
	// podIP3 sends nothing here, so it may be on a veth that does not exist.
	d.podVeth[podIP3.As4()] = 9999
	d.veths["a"], d.veths["b"] = loIfindex, 9999
	d.vethPod[loIfindex], d.vethPod[9999] = vethPod{Name: "web"}, vethPod{Name: "other"}
	if n := openMany(t, d, podIP, 40000, 7); n != 7 {
		t.Fatalf("opened %d of 7", n)
	}
	for i := range 2 { // 3 ports toward 203.0.113.1:443: the pod's own one and the 2 for all
		if ret, _ := sendOut(t, d, podSend(podIP, netip.MustParseAddr("203.0.113.1"), 6, uint16(41000+i), 443, 0x02, false)); ret != tcActRedirect {
			t.Fatalf("verdict %d", ret)
		}
	}
	if _, err := d.SweepSNAT(); err != nil {
		t.Fatal(err)
	}
	m, err := d.Metrics()
	if err != nil {
		t.Fatal(err)
	}
	if m.EgressSessions != 9 || m.EgressSessionsCapacity != 64 || m.EgressShared != 0 || m.EgressSharedCapacity != 33 ||
		m.EgressRemotePorts != 2 || m.EgressRemotePortsCapacity != 2 {
		t.Errorf("metrics %+v", m)
	}
	if use, ok := d.SNATUse(); !ok || !maps.Equal(use.PerContainer, map[string]int{"web": 9, "other": 0}) {
		t.Errorf("use %+v %v", use, ok)
	}
}

// One pod opens all it can, with no sweep in between: another one still gets its own
// room and some of the part for all, and what the first is refused does not use up anything.
func TestSNATRoomOfAnotherPodStays(t *testing.T) {
	d := loadSmallTable(t)
	if err := d.setSNATTimeouts(300*time.Millisecond, time.Hour); err != nil {
		t.Fatal(err)
	}
	if n := openMany(t, d, podIP, 40000, 200); n != 32 {
		t.Fatalf("the first pod opened %d, want its own 15 and 17 of the 33 for all", n)
	}
	if n := openMany(t, d, podIP3, 40000, 30); n != 23 {
		t.Fatalf("the second pod opened %d, want its own 15 and 8 of the 16 left", n)
	}
	time.Sleep(400 * time.Millisecond)
	if _, err := d.SweepSNAT(); err != nil {
		t.Fatal(err)
	}
	// All are over: now the second one may have what is for all.
	if n := openMany(t, d, podIP3, 42000, 60); n != 32 {
		t.Fatalf("the second pod opened %d after the first was done, want 32", n)
	}
	if n := openMany(t, d, podIP, 42000, 60); n != 23 {
		t.Fatalf("the first pod opened %d, want 23", n)
	}
	// Sweeps that free nothing give less and less, until all is used.
	if err := d.setSNATTimeouts(time.Hour, time.Hour); err != nil {
		t.Fatal(err)
	}
	more := []int{}
	for i := range 5 {
		if _, err := d.SweepSNAT(); err != nil {
			t.Fatal(err)
		}
		more = append(more, openMany(t, d, podIP3, uint16(43000+i), 10)+openMany(t, d, podIP, uint16(43000+i), 10))
	}
	if !slices.Equal(more, []int{6, 2, 0, 0, 0}) {
		t.Fatalf("%v more sessions after sweeps that freed none", more)
	}
	if use, _ := d.SNATUse(); use.Sessions != 63 || use.Shared != 33 {
		t.Errorf("use %+v, want 63 sessions, 33 of them in the shared part", use)
	}
}

// Sessions that come and go do not count against the quota of a pod, with the sweeps
// that see how many are live and also when there is none for long.
func TestSNATSessionsComeAndGo(t *testing.T) {
	for _, c := range []struct {
		name   string
		rounds int // between two sweeps
	}{{"between two sweeps", 3}, {"without a sweep", 7}} {
		t.Run(c.name, func(t *testing.T) {
			old := snatQuotaPod
			snatQuotaPod = 20
			t.Cleanup(func() { snatQuotaPod = old })
			d := loadSmallTable(t)
			// 17 are answered and stay.
			for i := range 17 {
				remote := netip.AddrFrom4([4]byte{203, 0, 113, byte(1 + i)})
				_, p := sendOut(t, d, podSend(podIP, remote, 6, 40000, 443, 0x02, false))
				if ret, _ := run(t, d.coll.Programs["netdp_ingress"], remoteSend(remote, 6, 443, p, 0x12)); p == 0 || ret != tcActRedirect {
					t.Fatalf("session %d: port %d, answer's verdict %d", i, p, ret)
				}
			}
			if err := d.setSNATTimeouts(50*time.Millisecond, time.Hour); err != nil {
				t.Fatal(err)
			}
			for range 2 {
				if st, err := d.SweepSNAT(); err != nil || st.Live != 17 || st.OverQuota != 0 {
					t.Fatalf("sweep %+v, %v: want 17 live, none over the quota", st, err)
				}
				for i := range c.rounds { // 2 more at a time: 19 live
					if n := openMany(t, d, podIP, uint16(41000+i), 2); n != 2 {
						t.Fatalf("round %d: opened %d of 2 with 17 live and a quota of 20", i, n)
					}
					time.Sleep(70 * time.Millisecond)
				}
			}
		})
	}
}

// The sweep holds the quota of a pod, by the sessions that are live. An open one goes on.
func TestSNATQuotaHeldBySweep(t *testing.T) {
	old := snatQuotaPod
	snatQuotaPod = 5
	t.Cleanup(func() { snatQuotaPod = old })
	d := loadSmallTable(t)
	if n := openMany(t, d, podIP, 40000, 20); n != 20 {
		t.Fatalf("opened %d of 20 before a sweep", n)
	}
	if st, err := d.SweepSNAT(); err != nil || st.OverQuota != 1 {
		t.Fatalf("sweep %+v, %v: want 1 pod over its quota", st, err)
	}
	if n := openMany(t, d, podIP, 41000, 5); n != 0 {
		t.Errorf("%d more sessions over the quota", n)
	}
	if n := openMany(t, d, podIP3, 40000, 5); n != 5 {
		t.Errorf("the other pod opened %d of 5", n)
	}
	if ret, _ := sendOut(t, d, podSend(podIP, netip.MustParseAddr("203.0.113.1"), 6, 40000, 443, 0x10, false)); ret != tcActRedirect {
		t.Errorf("open session: verdict %d", ret)
	}
}

// A session that is over and begins again before the sweep keeps its place in the
// table and its port, also when the pod has no room for another one.
func TestSNATExpiredSessionBeginsAgainWithoutRoom(t *testing.T) {
	d := loadSmallTable(t)
	if err := d.setSNATTimeouts(200*time.Millisecond, time.Hour); err != nil {
		t.Fatal(err)
	}
	syn := podSend(podIP, remoteWeb, 6, 39000, 443, 0x02, false)
	_, port := sendOut(t, d, syn)
	if n := openMany(t, d, podIP, 40000, 60); port == 0 || n != 31 {
		t.Fatalf("port %d, opened %d more, want 31", port, n)
	}
	time.Sleep(300 * time.Millisecond)
	if n := openMany(t, d, podIP, 41000, 5); n != 0 {
		t.Fatalf("%d new sessions without room", n)
	}
	before, err := readOpened(d.coll)
	if err != nil {
		t.Fatal(err)
	}
	if ret, p := sendOut(t, d, syn); ret != tcActRedirect || p != port {
		t.Errorf("the expired session: verdict %d port %d, want TC_ACT_REDIRECT from %d", ret, p, port)
	}
	if after, err := readOpened(d.coll); err != nil || !reflect.DeepEqual(after, before) {
		t.Errorf("it took room: counts %+v, before %+v (%v)", after, before, err)
	}
}

// A new object goes on with the counts and limits of the one before.
func TestSNATRoomAcrossReload(t *testing.T) {
	d := loadSmallTable(t)
	if n := openMany(t, d, podIP, 40000, 200); n != 32 {
		t.Fatalf("opened %d, want 32", n)
	}
	if err := d.loadSpec(smallTable(t), objPath, ""); err != nil {
		t.Fatal(err)
	}
	if n := openMany(t, d, podIP, 41000, 10); n != 0 {
		t.Errorf("%d more sessions through the new object", n)
	}
	if n := openMany(t, d, podIP3, 40000, 30); n != 23 {
		t.Errorf("the second pod opened %d, want 23", n)
	}
}

// Without another sweep, as while the agent is down, a limit lapses: else a pod would
// open no session any more once it has opened so many in all.
func TestSNATLimitLapses(t *testing.T) {
	old := snatLimitFor
	snatLimitFor = 300 * time.Millisecond
	t.Cleanup(func() { snatLimitFor = old })
	d := loadSmallTable(t)
	time.Sleep(400 * time.Millisecond)
	if n := openMany(t, d, podIP, 40000, 60); n != 60 {
		t.Errorf("opened %d of 60 after the limit lapsed", n)
	}
	if _, err := d.SweepSNAT(); err != nil {
		t.Fatal(err)
	}
	if n := openMany(t, d, podIP, 41000, 10); n != 0 {
		t.Errorf("%d more sessions after the next sweep", n)
	}
}

// An object with another session table starts without the limits for the old one; one
// without the shares reports no shared part.
func TestSNATLimitsStayWithTheirTable(t *testing.T) {
	d := loadSmallTable(t)
	if n := openMany(t, d, podIP, 40000, 200); n != 32 {
		t.Fatalf("opened %d, want 32", n)
	}
	if err := d.LoadObject(objPath); err != nil {
		t.Fatal(err)
	}
	if n := openMany(t, d, podIP, 40000, 60); n != 60 {
		t.Errorf("opened %d of 60 in an empty table", n)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.shareSNATLocked(map[[4]byte]int{podIP.As4(): 60}, 1, 4, nil); err != nil {
		t.Fatal(err)
	}
	if d.snatUse.Sessions != 60 || d.snatUse.SharedMax != 0 {
		t.Errorf("use without the shares: %+v", d.snatUse)
	}
}

// Under an agent that sets no limits a pod is not held back.
func TestSNATWithoutLimits(t *testing.T) {
	d := loadEgressForTest(t)
	if n := openMany(t, d, podIP, 40000, 100); n != 100 {
		t.Errorf("opened %d of 100", n)
	}
}

// A pod that has no egress any more leaves no limit behind.
func TestSNATLimitOfGonePod(t *testing.T) {
	d := loadSmallTable(t)
	if n := countEntries(t, d, mapSNATLimit); n != 2 {
		t.Fatalf("%d limits, want 2", n)
	}
	d.mu.Lock()
	delete(d.podVeth, podIP3.As4())
	d.mu.Unlock()
	if _, err := d.SweepSNAT(); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{mapSNATLimit, mapSNATOpened} {
		if n := countEntries(t, d, name); n != 1 {
			t.Errorf("%s holds %d, want 1", name, n)
		}
	}
	if n := openMany(t, d, podIP, 40000, 200); n != 63 {
		t.Errorf("the only pod opened %d, want all 63", n)
	}
}

// A pod over its quota is stopped before the sweep hands out more room: if that cannot
// be written, there is none.
func TestSNATQuotaBeforeMoreRoom(t *testing.T) {
	old := snatQuotaPod
	snatQuotaPod = 5
	t.Cleanup(func() { snatQuotaPod = old })
	d := loadSmallTable(t)
	if n := openMany(t, d, podIP, 40000, 200); n <= 5 {
		t.Fatalf("opened %d, want more than the quota", n)
	}
	if err := d.coll.Maps["netdp_snat_over"].Freeze(); err != nil {
		t.Fatal(err)
	}
	if _, err := d.SweepSNAT(); err == nil {
		t.Fatal("the sweep wrote a frozen map")
	}
	if n := openMany(t, d, podIP, 41000, 20); n != 0 {
		t.Errorf("%d more sessions over the quota", n)
	}
}
