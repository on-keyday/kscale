package netdp

import (
	"context"
	"encoding/binary"
	"log/slog"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/vishvananda/netlink"

	"github.com/on-keyday/kscale/workload"
	"github.com/on-keyday/kscale/workload/egresslog"
	"github.com/on-keyday/kscale/workload/podnet"
)

func openLog(t *testing.T, dir string) *egresslog.Log {
	t.Helper()
	return openLogFor(t, dir, nil)
}

// openLogFor is openLog with a logger. The test does not end before the log's writer: the
// test's directory cannot be removed while that writes.
func openLogFor(t *testing.T, dir string, logger *slog.Logger) *egresslog.Log {
	t.Helper()
	l, warn, err := egresslog.Open(dir, egresslog.Options{MaxBytes: 1 << 20, Keep: time.Hour, Logger: logger}, time.Now())
	if err != nil || warn != nil {
		t.Fatal(err, warn)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := l.Flush(ctx); ctx.Err() != nil {
			t.Error("the log's writer does not end:", err)
		}
	})
	return l
}

// whoSent asks d who sent from nodeIP:port at the time at, and returns the containers
// ("+" after the name: not over) and what is not known.
func whoSent(t *testing.T, d *Datapath, port uint16, at time.Time) (string, []string) {
	t.Helper()
	r, err := d.EgressSessions(context.Background(), egresslog.Query{Addr: netip.AddrPortFrom(nodeIP, port), From: at, To: at})
	if err != nil {
		t.Fatal(err)
	}
	if !r.KnownAddr {
		t.Errorf("the node does not know its address %v", nodeIP)
	}
	var names []string
	for _, s := range r.Sessions {
		n := s.Owner.Container + "/" + s.Owner.Sandbox
		if s.Open {
			n += "+"
		}
		names = append(names, n)
	}
	return strings.Join(names, " "), r.Unknown
}

// saved waits until the log has written what it can and recordMark is back, if it may be.
func saved(t *testing.T, d *Datapath) {
	t.Helper()
	for range 1000 {
		_ = d.egressLog.Flush(context.Background())
		d.mu.Lock()
		awaiting := d.awaiting
		d.mu.Unlock()
		if !awaiting {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("the log does not come to rest")
}

// settle passes more than a tick of snatVal.Created and flowRefresh, so that the times
// before and after it are told apart.
func settle() { time.Sleep(flowRefresh + 200*time.Millisecond) }

// A pod opens a session, which ends; its address goes to another container, which
// opens the same 4-tuple. Each is found by the SNAT port and the time, also by the
// next agent. When the table is lost, that is said.
func TestEgressOwnerAcrossPodIPReuse(t *testing.T) {
	for _, expire := range []bool{true, false} {
		name := map[bool]string{true: "session over", false: "session still in the table"}[expire]
		t.Run(name, func(t *testing.T) {
			e := newPinEnv(t)
			logDir := t.TempDir()
			d := loadPinned(t, e, nil, WithEgressLog(openLog(t, logDir)))
			settle() // the record begins before the first question

			portA := openSession(t, d, e)
			atA := time.Now()
			if got, unknown := whoSent(t, d, portA, atA); got != "web/"+pinSandbox+"+" || len(unknown) != 0 {
				t.Fatalf("while it is open: %q, unknown %q", got, unknown)
			}
			settle()
			if expire {
				if err := d.setSNATTimeouts(20*time.Millisecond, 20*time.Millisecond); err != nil {
					t.Fatal(err)
				}
				if st, err := d.SweepSNAT(); err != nil || st.Expired != 1 {
					t.Fatalf("sweep: %+v, %v", st, err)
				}
				if err := d.setSNATTimeouts(time.Minute, time.Minute); err != nil {
					t.Fatal(err)
				}
			}

			// The pod goes, and another container's gets its address.
			const sandboxB = "b0b0b0b0b0b0b0b0"
			vethB, err := podnet.HostVethName(sandboxB)
			if err != nil {
				t.Fatal(err)
			}
			old, err := netlink.LinkByName(e.veth)
			if err != nil {
				t.Fatal(err)
			}
			if err := netlink.LinkDel(old); err != nil {
				t.Fatal(err)
			}
			if err := netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: vethB, HardwareAddr: hostMAC}, PeerName: "podb"}); err != nil {
				t.Fatal(err)
			}
			l, err := netlink.LinkByName(vethB)
			if err != nil {
				t.Fatal(err)
			}
			e.vethIdx = uint32(l.Attrs().Index)
			ep := pinEndpoint(t)
			ep.Name, ep.SandboxID = "db", sandboxB
			if err := d.SetEndpoints([]workload.Endpoint{ep}); err != nil {
				t.Fatal(err)
			}
			saved(t, d)
			if n := countEntries(t, d, "netdp_snat"); n != 1 { // recordMark
				t.Errorf("%d entries left, want the mark alone", n)
			}
			settle()
			portB := openSession(t, d, e)
			atB := time.Now()
			if _, err := d.SweepSNAT(); err != nil {
				t.Fatal(err)
			}

			check := func(when, wantB string, d *Datapath) {
				t.Helper()
				if got, unknown := whoSent(t, d, portA, atA); got != "web/"+pinSandbox || len(unknown) != 0 {
					t.Errorf("%s: port and time of the first: %q, unknown %q", when, got, unknown)
				}
				if got, unknown := whoSent(t, d, portB, atB); got != wantB || len(unknown) != 0 {
					t.Errorf("%s: port and time of the second: %q, unknown %q; want %q", when, got, unknown, wantB)
				}
			}
			check("same agent", "db/"+sandboxB+"+", d)

			// The next agent takes the table over.
			if err := d.Close(); err != nil {
				t.Fatal(err)
			}
			d, err = NewPinned(nil, e.dir, WithEgressLog(openLog(t, logDir)))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := d.SweepSNAT(); err != nil {
				t.Fatal(err)
			}
			check("next agent", "db/"+sandboxB+"+", d)

			// The table goes without a word, as in a reboot.
			if err := d.Close(); err != nil {
				t.Fatal(err)
			}
			if err := os.RemoveAll(e.dir); err != nil {
				t.Fatal(err)
			}
			log := openLog(t, logDir)
			d, err = NewPinned(nil, e.dir, WithEgressLog(log))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { d.Close() })
			if err := d.BindInterface("nic0"); err != nil {
				t.Fatal(err)
			}
			if got, unknown := whoSent(t, d, portB, atB); got != "" || len(unknown) != 1 || !strings.Contains(unknown[0], "(1 known to be)") {
				t.Errorf("before an object is loaded: %q, unknown %q", got, unknown)
			}
			if err := d.LoadObject(objPath); err != nil {
				t.Fatal(err)
			}
			if got, unknown := whoSent(t, d, portB, atB); got != "" || len(unknown) != 1 || !strings.Contains(unknown[0], "(1 known to be)") {
				t.Errorf("a session lost with the table: %q, unknown %q", got, unknown)
			}
			if log.Lost() != 1 {
				t.Errorf("Lost = %d, want 1", log.Lost())
			}
			if got, unknown := whoSent(t, d, portA, atA); got != "web/"+pinSandbox || len(unknown) != 0 {
				t.Errorf("one recorded before that: %q, unknown %q", got, unknown)
			}
		})
	}
}

// loadLoggedForTest is loadEgressForTest with a record, in dir.
func loadLoggedForTest(t *testing.T) (d *Datapath, dir string) {
	t.Helper()
	d = loadEgressForTest(t)
	dir = t.TempDir()
	d.egressLog = openLog(t, dir)
	d.egressLog.SetOwners([]egresslog.Owner{
		{Container: "web", Sandbox: "a", PodIP: podIP, Ifindex: loIfindex, Boot: bootID()},
		{Container: "other", Sandbox: "c", PodIP: podIP3, Ifindex: loIfindex, Boot: bootID()},
	})
	if _, err := d.SweepSNAT(); err != nil {
		t.Fatal(err)
	}
	saved(t, d)
	settle()
	return d, dir
}

// The table's entry is replaced before a sweep saw that the session was over: the
// session goes on on its port, as one.
func TestExpiredSessionBeginsAgainOnItsPort(t *testing.T) {
	d, _ := loadLoggedForTest(t)
	if err := d.setSNATTimeouts(20*time.Millisecond, 20*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	in := podSend(podIP, remoteDNS, 17, 5000, 53, 0, false)
	_, first := sendOut(t, d, in)
	at := time.Now()
	settle()
	if ret, again := sendOut(t, d, in); ret != tcActRedirect || again != first {
		t.Fatalf("verdict %d, port %d; want the port it had, %d", ret, again, first)
	}
	settle()
	if st, err := d.SweepSNAT(); err != nil || st.Expired != 1 || st.Orphans != 1 {
		t.Fatalf("sweep: %+v, %v", st, err)
	}
	if got, unknown := whoSent(t, d, first, at); got != "web/a" || len(unknown) != 0 {
		t.Errorf("%q, unknown %q", got, unknown)
	}
}

// Its port was taken over by another pod in between: the port it had before is
// lost, which is said and counted.
func TestMovedSessionIsUnknownBefore(t *testing.T) {
	d, _ := loadLoggedForTest(t)
	drawFromAllPorts(t, d)
	if err := d.setSNATTimeouts(20*time.Millisecond, 20*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	in := podSend(podIP, remoteWeb, 6, 40001, 443, 0x02, false)
	_, first := sendOut(t, d, in)
	at := time.Now()
	settle()
	// The other pod takes every port there is.
	if err := d.setSNATTimeouts(time.Minute, time.Minute); err != nil {
		t.Fatal(err)
	}
	k := snatKey{PodIP: podIP.As4(), RemoteIP: remoteWeb.As4(), PodPort: be16(40001), RemotePort: be16(443), Proto: 6}
	m := d.coll.Maps["netdp_snat"]
	var v snatVal
	if err := m.Lookup(k, &v); err != nil {
		t.Fatal(err)
	}
	if v.Created == 0 {
		t.Fatal("the object did not note when the session began")
	}
	v.Seen -= uint64(time.Hour)
	if err := m.Put(k, v); err != nil {
		t.Fatal(err)
	}
	taken := uint16(0)
	for sport := uint16(41000); sport < 41400 && taken != first; sport++ {
		if _, p := sendOut(t, d, podSend(podIP3, remoteWeb, 6, sport, 443, 0x02, false)); p == first {
			taken = p
		}
	}
	if taken != first {
		t.Fatalf("no other session took port %d", first)
	}
	// Free the other ports, so that the first pod can have one.
	if err := d.setSNATTimeouts(20*time.Millisecond, 20*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	settle()
	for i := 0; ; i++ {
		_, p := sendOut(t, d, in)
		if p != 0 {
			break
		}
		if i == 100 {
			t.Fatal("no port for the session")
		}
	}
	settle()
	if _, err := d.SweepSNAT(); err != nil {
		t.Fatal(err)
	}
	if _, unknown := whoSent(t, d, first, at); len(unknown) != 1 || !strings.HasPrefix(unknown[0], "web: ") {
		t.Errorf("unknown %q, want one about web", unknown)
	}
	if n := d.egressLog.Lost(); n != 1 {
		t.Errorf("Lost = %d, want 1", n)
	}
}

// Sessions that cannot be written still leave the table, and are said to be missing.
func TestEgressSessionNotWritten(t *testing.T) {
	d, dir := loadLoggedForTest(t)
	_, p := sendOut(t, d, podSend(podIP, remoteWeb, 6, 40001, 443, 0x02, false))
	at := time.Now()
	if err := d.setSNATTimeouts(20*time.Millisecond, 20*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	settle()
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if st, err := d.SweepSNAT(); err != nil || st.Expired != 1 {
		t.Fatalf("sweep: %+v, %v", st, err)
	}
	saved(t, d)
	if got, unknown := whoSent(t, d, p, at); got != "" || len(unknown) != 1 || !strings.Contains(unknown[0], "web could not be written") {
		t.Errorf("%q, unknown %q", got, unknown)
	}
	if got, unknown := whoSent(t, d, p, time.Now()); got != "" || len(unknown) != 0 {
		t.Errorf("after the gap: %q, unknown %q", got, unknown)
	}
}

// A session that an object without the field began: its start is not known, so it
// answers for every time before its end.
func TestSessionOfOlderObject(t *testing.T) {
	d, _ := loadLoggedForTest(t)
	_, p := sendOut(t, d, podSend(podIP, remoteWeb, 6, 40001, 443, 0x02, false))
	k := snatKey{PodIP: podIP.As4(), RemoteIP: remoteWeb.As4(), PodPort: be16(40001), RemotePort: be16(443), Proto: 6}
	var v snatVal
	m := d.coll.Maps["netdp_snat"]
	if err := m.Lookup(k, &v); err != nil {
		t.Fatal(err)
	}
	v.Created = 0
	if err := m.Put(k, v); err != nil {
		t.Fatal(err)
	}
	if got, _ := whoSent(t, d, p, time.Now().Add(-time.Second)); got != "web/a+" {
		t.Errorf("%q", got)
	}
}

// When the node's address changes, and when the object is unloaded, the sessions
// are recorded before they go.
func TestEgressSessionsRecordedBeforeTheyGo(t *testing.T) {
	for name, end := range map[string]func(*testing.T, *Datapath){
		"address change": func(t *testing.T, d *Datapath) {
			nic, err := netlink.LinkByName("nic0")
			if err != nil {
				t.Fatal(err)
			}
			for _, a := range []struct {
				do func(netlink.Link, *netlink.Addr) error
				ip string
			}{{netlink.AddrDel, nodeIP.String()}, {netlink.AddrAdd, "192.0.2.77"}} {
				addr, err := netlink.ParseAddr(a.ip + "/24")
				if err != nil {
					t.Fatal(err)
				}
				if err := a.do(nic, addr); err != nil {
					t.Fatal(err)
				}
			}
			if err := d.SetLocalAddrs(nil); err != nil { // as every sync does
				t.Fatal(err)
			}
			if d.snat.SNATIP != [4]byte{192, 0, 2, 77} {
				t.Fatalf("the SNAT address is %v", d.snat.SNATIP)
			}
			saved(t, d)
			if n := countEntries(t, d, "netdp_snat"); n != 1 { // recordMark
				t.Errorf("%d entries left, want the mark alone", n)
			}
		},
		"unload": func(t *testing.T, d *Datapath) {
			if err := d.Unload(); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newPinEnv(t)
			d := loadPinned(t, e, nil, WithEgressLog(openLog(t, t.TempDir())))
			t.Cleanup(func() { d.Close() })
			settle()
			p := openSession(t, d, e)
			at := time.Now()
			settle()
			end(t, d)
			if got, unknown := whoSent(t, d, p, at); got != "web/"+pinSandbox || len(unknown) != 0 {
				t.Errorf("%q, unknown %q", got, unknown)
			}
		})
	}
}

// A new object leaves from another address than the one before it, and has begun a
// session by the time the previous address's are ended: that one goes on.
func TestFirstSessionOfNewAddressStays(t *testing.T) {
	d, _ := loadLoggedForTest(t)
	if got := d.egressLog.Addr(); got != nodeIP {
		t.Fatalf("the log has the address %v, want %v", got, nodeIP)
	}
	sendFrom(t, d, loIfindex, podIP, 40001)
	d.snat.SNATIP = [4]byte{192, 0, 2, 77}
	if err := writeSNATCfg(d.coll, d.snat); err != nil {
		t.Fatal(err)
	}
	p := sendFrom(t, d, loIfindex, podIP3, 40002)
	d.recordSNATIPLocked()
	saved(t, d)
	if n := countEntries(t, d, "netdp_snat"); n != 2 { // and recordMark
		t.Errorf("%d entries left, want the new address's session and the mark", n)
	}
	if again := sendFrom(t, d, loIfindex, podIP3, 40002); again != p {
		t.Errorf("the session went from port %d to %d", p, again)
	}
}

// An agent that keeps no record runs in between on the same table.
func TestSweptWithoutRecord(t *testing.T) {
	d, _ := loadLoggedForTest(t)
	_, p := sendOut(t, d, podSend(podIP, remoteWeb, 6, 40001, 443, 0x02, false))
	at := time.Now()
	log := d.egressLog
	d.egressLog = nil
	if err := d.setSNATTimeouts(20*time.Millisecond, 20*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	settle()
	if st, err := d.SweepSNAT(); err != nil || st.Expired != 2 { // and recordMark
		t.Fatalf("sweep: %+v, %v", st, err)
	}
	d.egressLog = log
	if got, unknown := whoSent(t, d, p, at); got != "" || len(unknown) != 1 || !strings.Contains(unknown[0], "an agent ran that did not record them") {
		t.Errorf("%q, unknown %q", got, unknown)
	}
	settle()
	if got, unknown := whoSent(t, d, p, time.Now()); got != "" || len(unknown) != 0 {
		t.Errorf("after it: %q, unknown %q", got, unknown)
	}
}

// sendFrom sends the pod's SYN from sport to 203.0.113.7:443 through the veth
// ifindex, and returns the SNAT port.
func sendFrom(t *testing.T, d *Datapath, ifindex uint32, src netip.Addr, sport uint16) uint16 {
	t.Helper()
	in := podSend(src, remoteWeb, 6, sport, 443, 0x02, false)
	out := make([]byte, len(in)+64)
	ret, err := d.coll.Programs["netdp_egress"].Run(&ebpf.RunOptions{Data: in, DataOut: out,
		Context: skbCtx{IngressIfindex: ifindex, Ifindex: ifindex}})
	if err != nil {
		t.Fatal(err)
	}
	if ret != tcActRedirect {
		t.Fatalf("SYN of %v:%d: verdict %d, want TC_ACT_REDIRECT", src, sport, ret)
	}
	return binary.BigEndian.Uint16(out[34:36])
}

// The pod IP passed from pod to pod under an agent that keeps no record (an older
// one, or --egress-log-dir none), so the log still names the first. The agent
// that records again keeps the sessions of the pod that has the address now, and
// those of the other pods; the others end, under no wrong name.
func TestPodReplacedWhileNotRecorded(t *testing.T) {
	for _, lostState := range []bool{false, true} {
		t.Run(map[bool]string{false: "the log names an earlier pod", true: "the log names none"}[lostState], func(t *testing.T) {
			e := newPinEnv(t)
			logDir := t.TempDir()
			const sandboxB, sandboxC, sandboxO = "b0b0b0b0b0b0b0b0", "c0c0c0c0c0c0c0c0", "e0e0e0e0e0e0e0e0"
			addVeth := func(sandbox, peer string) uint32 {
				t.Helper()
				name, err := podnet.HostVethName(sandbox)
				if err != nil {
					t.Fatal(err)
				}
				if err := netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: name, HardwareAddr: hostMAC}, PeerName: peer}); err != nil {
					t.Fatal(err)
				}
				l, err := netlink.LinkByName(name)
				if err != nil {
					t.Fatal(err)
				}
				return uint32(l.Attrs().Index)
			}
			delVeth := func(name string) {
				t.Helper()
				l, err := netlink.LinkByName(name)
				if err != nil {
					t.Fatal(err)
				}
				if err := netlink.LinkDel(l); err != nil {
					t.Fatal(err)
				}
			}
			endpoint := func(name, sandbox string, ip netip.Addr) workload.Endpoint {
				return workload.Endpoint{Name: name, SandboxID: sandbox, PodIP: ip, Egress: egressRules(t, "tcp:203.0.113.0/24:443")}
			}
			set := func(d *Datapath, eps ...workload.Endpoint) {
				t.Helper()
				if err := d.SetEndpoints(eps); err != nil {
					t.Fatal(err)
				}
			}

			other := endpoint("other", sandboxO, podIP3)
			idxO := addVeth(sandboxO, "podo")
			d := loadPinned(t, e, nil, WithEgressLog(openLog(t, logDir)))
			set(d, pinEndpoint(t), other)
			if _, err := d.SweepSNAT(); err != nil {
				t.Fatal(err)
			}
			settle()
			portA := sendFrom(t, d, e.vethIdx, podIP, 40001)
			portO := sendFrom(t, d, idxO, podIP3, 40009)
			if err := d.Close(); err != nil {
				t.Fatal(err)
			}

			// The agent without a record: the address goes to pod C, then to pod B.
			d = loadPinned(t, e, nil)
			delVeth(e.veth)
			idxC := addVeth(sandboxC, "podc")
			set(d, endpoint("middle", sandboxC, podIP), other)
			portC := sendFrom(t, d, idxC, podIP, 40002)
			nameC, _ := podnet.HostVethName(sandboxC)
			delVeth(nameC)
			idxB := addVeth(sandboxB, "podb")
			epB := endpoint("db", sandboxB, podIP)
			set(d, epB, other)
			portB := sendFrom(t, d, idxB, podIP, 40003)
			portLost := sendFrom(t, d, idxB, podIP, 40004)
			if err := d.coll.Maps["netdp_snat_rev"].Delete(snatRevKey{RemoteIP: remoteWeb.As4(), SNATIP: nodeIP.As4(),
				RemotePort: be16(443), SNATPort: be16(portLost), Proto: 6}); err != nil {
				t.Fatal(err)
			}
			if _, err := d.SweepSNAT(); err != nil {
				t.Fatal(err)
			}
			at := time.Now()
			if err := d.Close(); err != nil {
				t.Fatal(err)
			}

			if lostState {
				logDir = t.TempDir()
			}
			d, err := NewPinned(nil, e.dir, WithEgressLog(openLog(t, logDir)))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { d.Close() })
			if err := d.BindInterface("nic0"); err != nil {
				t.Fatal(err)
			}
			set(d, epB, other)
			if err := d.LoadObject(objPath); err != nil {
				t.Fatal(err)
			}
			set(d, epB, other)
			saved(t, d)
			if n := countEntries(t, d, "netdp_snat"); n != 3 { // B's, the other pod's, recordMark
				t.Errorf("%d entries, want 3", n)
			}
			// It is the same session: the next packet, which opens none, leaves from its port.
			in := podSend(podIP, remoteWeb, 6, 40003, 443, 0x10, false)
			out := make([]byte, len(in)+64)
			ret, err := d.coll.Programs["netdp_egress"].Run(&ebpf.RunOptions{Data: in, DataOut: out,
				Context: skbCtx{IngressIfindex: idxB, Ifindex: idxB}})
			if err != nil {
				t.Fatal(err)
			}
			if p := binary.BigEndian.Uint16(out[34:36]); ret != tcActRedirect || p != portB {
				t.Errorf("the pod's connection: verdict %d, port %d; want it to go on on %d", ret, p, portB)
			}
			nameA := "web/" + pinSandbox
			if lostState {
				nameA = "/"
			}
			for _, c := range []struct {
				what string
				port uint16
				want string
			}{
				{"the pod that has the address", portB, "db/" + sandboxB + "+"},
				{"another pod", portO, "other/" + sandboxO + "+"},
				{"the first pod", portA, nameA},
				{"the pod in between", portC, "/"},
				{"no reservation", portLost, "/"},
			} {
				got, unknown := whoSent(t, d, c.port, at)
				if got != c.want {
					t.Errorf("%s: %q, want %q", c.what, got, c.want)
				}
				want := "an agent ran that did not record them"
				if lostState {
					want = "the record begins at"
				}
				if len(unknown) != 1 || !strings.Contains(unknown[0], want) {
					t.Errorf("%s: unknown %q, want %q", c.what, unknown, want)
				}
			}
		})
	}
}

// Neither the sessions nor that they are missing could be written, and the agent
// ends: the next one still says that some may be missing.
func TestGapNotSavedBeforeRestart(t *testing.T) {
	d, dir := loadLoggedForTest(t)
	_, p := sendOut(t, d, podSend(podIP, remoteWeb, 6, 40001, 443, 0x02, false))
	at := time.Now()
	if err := d.setSNATTimeouts(20*time.Millisecond, 20*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	settle()
	if err := os.Rename(dir, dir+".away"); err != nil {
		t.Fatal(err)
	}
	for range 2 { // the second finds the mark gone, by this agent
		if _, err := d.SweepSNAT(); err != nil {
			t.Fatal(err)
		}
		saved(t, d)
	}
	if n := d.egressLog.Lost(); n != 1 {
		t.Errorf("Lost = %d, want 1", n)
	}
	if err := os.Rename(dir+".away", dir); err != nil {
		t.Fatal(err)
	}
	d.egressLog, d.unmarked = openLog(t, dir), "" // the next agent
	for range 2 {
		if got, unknown := whoSent(t, d, p, at); got != "" || len(unknown) != 1 || !strings.Contains(unknown[0], "could not save") {
			t.Errorf("%q, unknown %q", got, unknown)
		}
		if _, err := d.SweepSNAT(); err != nil {
			t.Fatal(err)
		}
	}
	settle()
	if got, unknown := whoSent(t, d, p, time.Now()); got != "" || len(unknown) != 0 {
		t.Errorf("after it: %q, unknown %q", got, unknown)
	}
}

// The state cannot be saved while a new table comes into use: one gap, not one for
// each sweep.
func TestNewTableWithoutState(t *testing.T) {
	d, dir := loadLoggedForTest(t)
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	d.egressLog.UseTable("another table", false, false, time.Now()) // d's is new after it
	if err := d.coll.Maps["netdp_snat"].Delete(recordMark); err != nil {
		t.Fatal(err)
	}
	at := time.Now()
	settle()
	for range 3 {
		if _, err := d.SweepSNAT(); err != nil {
			t.Fatal(err)
		}
	}
	if _, unknown := whoSent(t, d, 61000, at); len(unknown) != 1 || !strings.Contains(unknown[0], "lost with the datapath") {
		t.Errorf("unknown %q, want one", unknown)
	}
	settle()
	if _, err := d.SweepSNAT(); err != nil {
		t.Fatal(err)
	}
	if _, unknown := whoSent(t, d, 61000, time.Now()); len(unknown) != 0 {
		t.Errorf("after it: unknown %q", unknown)
	}
}

// An ifindex of another boot names no pod of this one.
func TestOwnerOfAnotherBoot(t *testing.T) {
	d, _ := loadLoggedForTest(t)
	d.egressLog.SetOwners([]egresslog.Owner{{Container: "old", Sandbox: "z", PodIP: podIP, Ifindex: loIfindex, Boot: "another"}})
	_, p := sendOut(t, d, podSend(podIP, remoteWeb, 6, 40001, 443, 0x02, false))
	if got, _ := whoSent(t, d, p, time.Now()); got != "/+" {
		t.Errorf("%q, want nobody's", got)
	}
}

// A session does not begin after the packet that opened it, wherever in a tick that
// was: 70 of them are spread over more than one.
func TestSessionBeginsNotAfterItsPacket(t *testing.T) {
	d, _ := loadLoggedForTest(t)
	for i := range uint16(70) {
		// The tests' port range is small: a destination each.
		remote := netip.AddrFrom4([4]byte{203, 0, 113, byte(10 + i)})
		_, p := sendOut(t, d, podSend(podIP, remote, 6, 42000+i, 443, 0x02, false))
		at := time.Now()
		if p == 0 {
			t.Fatalf("session %d: no SNAT", i)
		}
		time.Sleep(time.Millisecond)
		r, err := d.EgressSessions(context.Background(), egresslog.Query{Addr: netip.AddrPortFrom(nodeIP, p), From: at, To: at,
			Remote: netip.AddrPortFrom(remote, 443)})
		if err != nil {
			t.Fatal(err)
		}
		if len(r.Sessions) != 1 {
			t.Errorf("session %d: %d found at the time it was opened, want 1", i, len(r.Sessions))
		}
	}
}

func TestSessionAge(t *testing.T) {
	const tick = uint64(1) << snatTickShift
	now := 5*tick + 7
	for _, c := range []struct {
		created uint32
		want    time.Duration
		ok      bool
	}{
		{0, 0, false},
		{5, 7, true},
		{3, time.Duration(2*tick + 7), true},
		{6, 7, true}, // stamped after now
		{^uint32(0), time.Duration(6*tick + 7), true}, // the ticks wrapped
	} {
		if got, ok := sessionAge(snatVal{Created: c.created}, now); ok != c.ok || ok && got != c.want+clockLag {
			t.Errorf("created %d: %v, %v; want %v, %v", c.created, got, ok, c.want, c.ok)
		}
	}
}

// stopped is a writer of a log's messages that does not return until it is closed.
type stopped struct {
	reached chan struct{}
	resume  chan struct{}
}

func (s *stopped) Write(b []byte) (int, error) {
	select {
	case s.reached <- struct{}{}:
	default:
	}
	<-s.resume
	return len(b), nil
}

// The disk stands still: the sweep and the sync go on, whose the sessions were is still
// known, and an agent that dies then leaves a gap, not a wrong answer.
func TestDatapathDoesNotWaitForTheDisk(t *testing.T) {
	d, _ := loadLoggedForTest(t)
	st := &stopped{reached: make(chan struct{}, 1), resume: make(chan struct{})}
	dir := t.TempDir()
	log := openLogFor(t, dir, slog.New(slog.NewTextHandler(st, nil)))
	web := egresslog.Owner{Container: "web", Sandbox: "a", PodIP: podIP, Ifindex: loIfindex, Boot: bootID()}
	d.egressLog = log
	log.SetOwners([]egresslog.Owner{web})
	if _, err := d.SweepSNAT(); err != nil {
		t.Fatal(err)
	}
	saved(t, d)
	marked := func() bool {
		var v snatVal
		return d.coll.Maps["netdp_snat"].Lookup(recordMark, &v) == nil
	}
	if !marked() {
		t.Fatal("no mark although all is written")
	}
	settle()
	p := sendFrom(t, d, loIfindex, podIP, 40001)
	at := time.Now()
	settle()

	// The writer fails once, and does not come back from saying so.
	if err := os.Rename(dir, dir+".away"); err != nil {
		t.Fatal(err)
	}
	log.Checkpoint(time.Now(), 1, at.Add(-time.Second))
	<-st.reached
	if err := os.Rename(dir+".away", dir); err != nil {
		t.Fatal(err)
	}

	done := make(chan error, 1)
	go func() {
		d.mu.Lock()
		err := d.recordOwnersLocked([]egresslog.Owner{{Container: "db", Sandbox: "b", PodIP: podIP, Ifindex: 9999, Boot: bootID()}})
		d.mu.Unlock()
		if _, sweepErr := d.SweepSNAT(); err == nil {
			err = sweepErr
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the datapath waits for the disk")
	}
	if marked() {
		t.Error("the mark is there although a session is not written")
	}
	if got, unknown := whoSent(t, d, p, at); got != "web/a" || len(unknown) != 0 {
		t.Errorf("not written yet: %q, unknown %q", got, unknown)
	}

	// The next agent, if this one died now.
	died := t.TempDir()
	if err := os.CopyFS(died, os.DirFS(dir)); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(died+"/state.json", 0o600); err != nil {
		t.Fatal(err)
	}
	next := New(nil, WithEgressLog(openLog(t, died)))
	next.coll = d.coll
	next.mu.Lock()
	next.useTableLocked(next.coll, true)
	next.mu.Unlock()
	if got, unknown := whoSent(t, next, p, at); got != "" || len(unknown) != 1 || !strings.Contains(unknown[0], "could not save") {
		t.Errorf("the next agent: %q, unknown %q", got, unknown)
	}
	saved(t, next)
	if err := d.coll.Maps["netdp_snat"].Delete(recordMark); err != nil { // it put the mark back
		t.Fatal(err)
	}

	close(st.resume)
	saved(t, d)
	if !marked() {
		t.Error("no mark after all is written")
	}
	if got, unknown := whoSent(t, d, p, at); got != "web/a" || len(unknown) != 0 {
		t.Errorf("written: %q, unknown %q", got, unknown)
	}
}

// A pinned object of another layout runs on: the pod's sessions stay, and are given to
// nobody by name, as it cannot be told whether they are of an earlier pod.
func TestReservationsOfAnotherLayout(t *testing.T) {
	d, _ := loadLoggedForTest(t)
	p := sendFrom(t, d, loIfindex, podIP, 40001)
	other, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.Hash, KeySize: 16, ValueSize: 32, MaxEntries: 16})
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	coll := d.coll
	defer func() { // the log's mark comes back in a goroutine that reads them
		d.mu.Lock()
		defer d.mu.Unlock()
		d.coll, d.frozen = coll, nil
	}()
	set := func(sandbox string, ifindex uint32) {
		t.Helper()
		d.mu.Lock()
		defer d.mu.Unlock()
		if err := d.recordOwnersLocked([]egresslog.Owner{{Container: "web", Sandbox: sandbox, PodIP: podIP, Ifindex: ifindex, Boot: bootID()}}); err != nil {
			t.Fatal(err)
		}
	}
	for name, rev := range map[string]*ebpf.Map{"another size": other, "no pin": nil} {
		pinned := &ebpf.Collection{Maps: map[string]*ebpf.Map{"netdp_snat": coll.Maps["netdp_snat"]}}
		if rev != nil {
			pinned.Maps["netdp_snat_rev"] = rev
		}
		d.mu.Lock()
		d.coll, d.frozen = nil, pinned
		d.mu.Unlock()
		for range 2 { // each sync
			set("new", loIfindex)
			if got, _ := whoSent(t, d, p, time.Now()); got != "/+" {
				t.Errorf("%s: %q, want the session, nobody's", name, got)
			}
		}
	}
	// This agent's object: the reservation says that it is the pod's.
	d.mu.Lock()
	d.coll, d.frozen = coll, nil
	d.mu.Unlock()
	set("new", loIfindex)
	if got, _ := whoSent(t, d, p, time.Now()); got != "web/new+" {
		t.Errorf("%q, want the pod's", got)
	}
}
