package netdp

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cilium/ebpf"

	"github.com/on-keyday/kscale/workload"
)

// Egress with a limit on the age of the declarations (max_age.go).

func confirmNow(t *testing.T, d *Datapath) {
	t.Helper()
	at, err := BootTime()
	if err == nil {
		err = d.Confirm(at)
	}
	if err != nil {
		t.Fatal(err)
	}
}

// limitAge gives podIP the limit age.
func limitAge(t *testing.T, d *Datapath, age time.Duration) {
	t.Helper()
	d.mu.Lock()
	defer d.mu.Unlock()
	d.maxAge = map[[4]byte]uint64{podIP.As4(): uint64(age.Nanoseconds())}
	if err := d.fillMaps(d.coll); err != nil {
		t.Fatal(err)
	}
}

func TestEgressMaxAge(t *testing.T) {
	d := loadEgressForTest(t)
	const syn, ack = 0x02, 0x10
	in := d.coll.Programs["netdp_ingress"]
	limitAge(t, d, time.Hour)
	if ret, _ := sendOut(t, d, podSend(podIP, remoteWeb, 6, 40001, 443, syn, false)); ret != tcActShot {
		t.Fatalf("never confirmed: verdict %d, want TC_ACT_SHOT", ret)
	}
	if n := counter(t, d, "out_egress_lapsed"); n != 1 {
		t.Fatalf("out_egress_lapsed = %d, want 1", n)
	}

	// In time.
	confirmNow(t, d)
	ret, port := sendOut(t, d, podSend(podIP, remoteWeb, 6, 40001, 443, syn, false))
	if ret != tcActRedirect {
		t.Fatalf("confirmed: verdict %d, want TC_ACT_REDIRECT", ret)
	}
	icmp := icmpError(pathRouter, 3, 4, 1400, 6, remoteWeb, port, 443, nil, 8)
	if ret, _ := run(t, in, icmp); ret != tcActRedirect {
		t.Fatalf("confirmed: ICMP error verdict %d, want TC_ACT_REDIRECT", ret)
	}
	if ret, _ := run(t, in, remoteSend(remoteWeb, 6, 443, port, 0x12)); ret != tcActRedirect {
		t.Fatalf("confirmed: reply verdict %d, want TC_ACT_REDIRECT", ret)
	}

	// Too old: nothing new, and nothing on the open connection, either way.
	limitAge(t, d, 10*time.Millisecond)
	time.Sleep(20 * time.Millisecond)
	for name, p := range map[string][]byte{
		"new session":  podSend(podIP, remoteWeb, 6, 40002, 443, syn, false),
		"open session": podSend(podIP, remoteWeb, 6, 40001, 443, ack, false),
	} {
		if ret, _ := sendOut(t, d, p); ret != tcActShot {
			t.Errorf("too old, %s: verdict %d, want TC_ACT_SHOT", name, ret)
		}
	}
	if ret, _ := run(t, in, remoteSend(remoteWeb, 6, 443, port, ack)); ret != tcActOK {
		t.Errorf("too old, reply: verdict %d, want TC_ACT_OK (left to the node)", ret)
	}
	if ret, _ := run(t, in, icmp); ret != tcActOK {
		t.Errorf("too old, ICMP error: verdict %d, want TC_ACT_OK (left to the node)", ret)
	}
	if n := counter(t, d, "out_egress_lapsed"); n != 3 {
		t.Errorf("out_egress_lapsed = %d, want 3", n)
	}
	// What is not allowed at all is counted as that.
	denied := counter(t, d, "out_denied")
	if ret, _ := sendOut(t, d, podSend(podIP, remoteWeb, 6, 40003, 80, syn, false)); ret != tcActShot || counter(t, d, "out_denied") != denied+1 {
		t.Errorf("a port that is not allowed: verdict %d, out_denied %d -> %d", ret, denied, counter(t, d, "out_denied"))
	}
	// A pod without a limit goes on, and so do the pod's VIP ports.
	if ret, _ := sendOut(t, d, podSend(podIP3, remoteWeb, 6, 40001, 443, syn, false)); ret != tcActRedirect {
		t.Errorf("a pod without a limit: verdict %d, want TC_ACT_REDIRECT", ret)
	}
	if ret, _ := run(t, in, ipipFrame(lbIP, 8080)); ret != tcActRedirect {
		t.Errorf("a VIP port of the pod: verdict %d, want TC_ACT_REDIRECT", ret)
	}

	// Confirmed again: both work, the open session on its port.
	limitAge(t, d, time.Hour)
	confirmNow(t, d)
	if ret, p := sendOut(t, d, podSend(podIP, remoteWeb, 6, 40001, 443, ack, false)); ret != tcActRedirect || p != port {
		t.Errorf("confirmed again, open session: verdict %d port %d, want TC_ACT_REDIRECT from %d", ret, p, port)
	}
	if ret, _ := sendOut(t, d, podSend(podIP, remoteWeb, 6, 40002, 443, syn, false)); ret != tcActRedirect {
		t.Errorf("confirmed again, new session: verdict %d, want TC_ACT_REDIRECT", ret)
	}

	// The time and the limit go into the next object.
	if err := d.LoadObject(objPath); err != nil {
		t.Fatal(err)
	}
	if ret, _ := sendOut(t, d, podSend(podIP, remoteWeb, 6, 40001, 443, ack, false)); ret != tcActRedirect {
		t.Errorf("after a reload: verdict %d, want TC_ACT_REDIRECT", ret)
	}
	limitAge(t, d, time.Nanosecond)
	if ret, _ := sendOut(t, d, podSend(podIP, remoteWeb, 6, 40001, 443, ack, false)); ret != tcActShot {
		t.Errorf("too old after a reload: verdict %d, want TC_ACT_SHOT", ret)
	}
}

// An address learned from a DNS answer is under the same limit.
func TestEgressMaxAgeOfLearnedAddress(t *testing.T) {
	d := loadNamesForTest(t)
	limitAge(t, d, time.Hour)
	confirmNow(t, d)
	answer(t, d, podIP, remoteDNS, 53, dnsMsg(t, "api.example.com", rec{name: "api.example.com", ttl: 300, addr: namedAddr}))
	if !dials(t, d, podIP, namedAddr, 6, 443) {
		t.Fatal("not reached while confirmed")
	}
	limitAge(t, d, time.Nanosecond)
	if dials(t, d, podIP, namedAddr, 6, 443) {
		t.Fatal("reached although the declarations are too old")
	}
}

func TestConfirm(t *testing.T) {
	d := New(nil)
	if _, ok, err := d.Confirmed(); ok || err != nil {
		t.Fatalf("a new datapath is confirmed (%v)", err)
	}
	at, err := BootTime()
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(d.Confirm(at), d.Confirm(at-1)); err != nil || d.confirmed != at {
		t.Fatalf("confirmed %d (%v), want %d: never back", d.confirmed, err, at)
	}
	if got, ok, err := d.Confirmed(); !ok || err != nil || time.Since(got).Abs() > time.Minute {
		t.Fatalf("Confirmed = %v %v %v, want now", got, ok, err)
	}
	d.coll, d.mapsErr = &ebpf.Collection{}, errors.New("map write failed")
	if d.Confirm(at+1) == nil || d.confirmed != at {
		t.Fatal("confirmed although the datapath may hold other declarations")
	}
}

// An object from before the limit would ignore it: a pod that has one gets no egress
// from it, whether the object or the limit comes first.
func TestOldObjectWithoutMaxAge(t *testing.T) {
	e := newPinEnv(t)
	d := loadPinned(t, e, nil)
	t.Cleanup(func() { d.Close() })
	limit := d.coll.Maps[mapMaxAge]
	t.Cleanup(func() { limit.Close() })
	delete(d.coll.Maps, mapMaxAge)

	ep := pinEndpoint(t)
	if err := d.SetEndpoints([]workload.Endpoint{ep}); err != nil {
		t.Fatalf("no limit declared: %v", err)
	}
	ep.EgressMaxAge = time.Hour
	if err := d.SetEndpoints([]workload.Endpoint{ep}); !errors.Is(err, errNoMaxAge) {
		t.Fatalf("SetEndpoints = %v, want errNoMaxAge", err)
	}
	if n := countEntries(t, d, "netdp_egress_allow"); n != 0 {
		t.Fatalf("%d allows in an object that ignores the limit", n)
	}
	if err := d.PodReady(pinSandbox, podIP); !errors.Is(err, errNoMaxAge) {
		t.Fatalf("PodReady = %v, want errNoMaxAge", err)
	}

	// The limit first: the egress is in the state an older object is filled from.
	d.coll.Maps[mapMaxAge] = limit
	if err := d.SetEndpoints([]workload.Endpoint{ep}); err != nil {
		t.Fatal(err)
	}
	if countEntries(t, d, "netdp_egress_allow") == 0 {
		t.Fatal("no allows with a newer object")
	}
	delete(d.coll.Maps, mapMaxAge)
	if err := d.fillMaps(d.coll); err != nil {
		t.Fatalf("an older object is not loaded: %v", err)
	}
	if n := countEntries(t, d, "netdp_egress_allow"); n != 0 {
		t.Fatalf("%d allows in an older object loaded after the limit", n)
	}
	if err := d.PodReady(pinSandbox, podIP); !errors.Is(err, errNoMaxAge) {
		t.Fatalf("PodReady = %v, want errNoMaxAge", err)
	}
}

// An allow does not go in when its limit does not.
func TestNoAllowWithoutItsLimit(t *testing.T) {
	d := loadPinned(t, newPinEnv(t), nil)
	t.Cleanup(func() { d.Close() })
	limits := d.coll.Maps[mapMaxAge]
	t.Cleanup(func() { limits.Close() })
	ep := pinEndpoint(t)
	bare := ep
	bare.Egress = nil
	if err := d.SetEndpoints([]workload.Endpoint{bare}); err != nil {
		t.Fatal(err)
	}
	broken, err := limits.Clone()
	if err != nil {
		t.Fatal(err)
	}
	broken.Close() // every write fails
	d.coll.Maps[mapMaxAge] = broken
	ep.EgressMaxAge = time.Hour
	if err := d.SetEndpoints([]workload.Endpoint{ep}); !errors.Is(err, ErrNotWithdrawn) {
		t.Fatalf("SetEndpoints = %v for a limit that was not written, want ErrNotWithdrawn", err)
	}
	if n := countEntries(t, d, "netdp_egress_allow"); n != 0 {
		t.Fatalf("%d allows without their limit", n)
	}
	d.coll.Maps[mapMaxAge] = limits
	if err := d.SetEndpoints([]workload.Endpoint{ep}); err != nil {
		t.Fatal(err)
	}
	if countEntries(t, d, "netdp_egress_allow") == 0 {
		t.Fatal("the next sync does not bring the egress")
	}
}

// The agent is gone, its pinned datapath runs: the egress stops when the last
// confirmation is too old, with no process to stop it. The next agent takes over the
// limit and the time, and its first confirmation opens the egress again.
func TestEgressMaxAgeWithoutAgent(t *testing.T) {
	e := newPinEnv(t)
	port := runPinChild(t, e, pinChildMaxAgeEnv+"=5s")
	prog, err := ebpf.LoadPinnedProgram(filepath.Join(e.dir, "prog_netdp_ingress"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer prog.Close()
	egress, err := ebpf.LoadPinnedProgram(filepath.Join(e.dir, "prog_netdp_egress"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer egress.Close()
	// send is the verdict on a packet from the pod.
	send := func(sport uint16, flags byte) uint32 {
		t.Helper()
		in := podSend(podIP, remoteWeb, 6, sport, 443, flags, false)
		ret, err := egress.Run(&ebpf.RunOptions{Data: in, DataOut: make([]byte, len(in)+64),
			Context: skbCtx{IngressIfindex: e.vethIdx, Ifindex: e.vethIdx}})
		if err != nil {
			t.Fatal(err)
		}
		return ret
	}
	if !replyReturns(t, prog, port) || send(40001, 0x10) != tcActRedirect || send(40002, 0x02) != tcActRedirect {
		t.Fatal("the open session or a new one does not pass within the limit")
	}
	for deadline := time.Now().Add(20 * time.Second); replyReturns(t, prog, port); time.Sleep(100 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the egress goes on although the declarations are too old")
		}
	}
	if open, fresh := send(40001, 0x10), send(40003, 0x02); open != tcActShot || fresh != tcActShot {
		t.Fatalf("too old: verdict %d on the open session, %d on a new one, want TC_ACT_SHOT", open, fresh)
	}

	d, err := NewPinned(nil, e.dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	if ok, _ := d.Loaded(); !ok || d.maxAge[podIP.As4()] != uint64(5*time.Second) || d.confirmed == 0 {
		t.Fatalf("taken over: loaded %v, limits %v, confirmed %d", ok, d.maxAge, d.confirmed)
	}
	ep := pinEndpoint(t)
	ep.EgressMaxAge = 5 * time.Second
	if err := d.SetEndpoints([]workload.Endpoint{ep}); err != nil {
		t.Fatal(err)
	}
	if replyReturns(t, prog, port) {
		t.Fatal("open again without a confirmation")
	}
	confirmNow(t, d)
	if !replyReturns(t, prog, port) {
		t.Fatal("reply not returned after a new confirmation")
	}
	if send(40003, 0x02) != tcActRedirect {
		t.Fatal("no new session after a new confirmation")
	}
}

// breakMap makes every use of the map name fail until the returned func puts it back.
func breakMap(t *testing.T, d *Datapath, name string) (restore func()) {
	t.Helper()
	m := d.coll.Maps[name]
	broken, err := m.Clone()
	if err != nil {
		t.Fatal(err)
	}
	broken.Close()
	d.coll.Maps[name] = broken
	restore = func() { d.coll.Maps[name] = m }
	t.Cleanup(restore) // before d is closed
	return restore
}

// A failure to take old allows out does not keep the new ones of the pods out, by
// address or by name; a pod with a limit gets its limit with them.
func TestAllowsGoInWhenAPruneFails(t *testing.T) {
	for _, broken := range []string{"netdp_peer_allow", mapLearned} {
		for _, age := range []time.Duration{0, time.Hour} {
			t.Run(broken+" "+age.String(), func(t *testing.T) {
				d := loadPinned(t, newPinEnv(t), nil)
				t.Cleanup(func() { d.Close() })
				ep := pinEndpoint(t)
				bare := ep
				bare.Egress = nil
				if err := d.SetEndpoints([]workload.Endpoint{bare}); err != nil {
					t.Fatal(err)
				}
				ep.Egress = egressRules(t, "tcp:203.0.113.0/24:443", "dns:203.0.113.53", "tcp:api.example.com:443")
				ep.EgressMaxAge = age
				breakMap(t, d, broken)
				if err := d.SetEndpoints([]workload.Endpoint{ep}); err == nil {
					t.Fatal("no error from a map that cannot be read")
				}
				if countEntries(t, d, "netdp_egress_allow") == 0 || countEntries(t, d, mapNames) == 0 {
					t.Fatal("the new allows are not in the datapath")
				}
				if n, want := countEntries(t, d, mapMaxAge), min(int(age), 1); n != want {
					t.Fatalf("%d limits, want %d", n, want)
				}
			})
		}
	}
}

// A limit stays while the allows it was for may still be there.
func TestLimitStaysWhenAPruneFails(t *testing.T) {
	d := loadPinned(t, newPinEnv(t), nil)
	t.Cleanup(func() { d.Close() })
	ep := pinEndpoint(t)
	ep.EgressMaxAge = time.Hour
	if err := d.SetEndpoints([]workload.Endpoint{ep}); err != nil {
		t.Fatal(err)
	}
	restore := breakMap(t, d, "netdp_peer_allow")
	if err := d.SetEndpoints(nil); err == nil {
		t.Fatal("no error from a map that cannot be read")
	}
	if n := countEntries(t, d, mapMaxAge); n != 1 {
		t.Fatalf("%d limits after a failed prune, want 1", n)
	}
	restore()
	if err := d.SetEndpoints(nil); err != nil {
		t.Fatal(err)
	}
	if n := countEntries(t, d, mapMaxAge); n != 0 {
		t.Fatalf("%d limits after the next sync, want 0", n)
	}
}

// An agent takes over the pins of a datapath from before the limit, which lack its two
// maps: what runs goes on, a pod that declares a limit gets no egress from it, and the
// next object brings both.
func TestPinnedWithoutMaxAgeTakenOver(t *testing.T) {
	e := newPinEnv(t)
	d1 := loadPinned(t, e, nil)
	port := openSession(t, d1, e)
	d1.Close()
	for _, m := range []string{mapMaxAge, mapConfirmed} {
		if err := os.Remove(filepath.Join(e.dir, pinMapPfx+m)); err != nil {
			t.Fatal(err)
		}
	}
	d, err := NewPinned(nil, e.dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	if ok, _ := d.Loaded(); !ok || hasMaxAge(d.coll) {
		t.Fatalf("loaded %v, with the limit's maps %v: want taken over without them", ok, hasMaxAge(d.coll))
	}
	ep := pinEndpoint(t)
	if err := d.SetEndpoints([]workload.Endpoint{ep}); err != nil {
		t.Fatal(err)
	}
	confirmNow(t, d)
	if _, ok, err := d.Confirmed(); !ok || err != nil {
		t.Fatalf("Confirmed = %v, %v", ok, err)
	}
	if !replyReturns(t, d.coll.Programs["netdp_ingress"], port) {
		t.Fatal("the open session of a pod without a limit stopped")
	}
	ep.EgressMaxAge = time.Hour
	if err := d.SetEndpoints([]workload.Endpoint{ep}); !errors.Is(err, errNoMaxAge) {
		t.Fatalf("SetEndpoints = %v, want errNoMaxAge", err)
	}
	if replyReturns(t, d.coll.Programs["netdp_ingress"], port) {
		t.Fatal("egress goes on although its limit cannot be kept")
	}

	if err := d.LoadObject(objPath); err != nil {
		t.Fatal(err)
	}
	if err := d.SetEndpoints([]workload.Endpoint{ep}); err != nil {
		t.Fatal(err)
	}
	if !replyReturns(t, d.coll.Programs["netdp_ingress"], port) {
		t.Fatal("the confirmation before the new object is not in it")
	}
	limitAge(t, d, time.Nanosecond)
	if replyReturns(t, d.coll.Programs["netdp_ingress"], port) {
		t.Fatal("the new object does not keep the limit")
	}
}
