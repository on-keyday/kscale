package netdp

import (
	"encoding/binary"
	"net/netip"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
)

// takePortWhen gives the reservation rk to rv, in place like snat_take, the next time that
// this process runs the kernel's or prog's function fn: at its start (AttachTraceFEntry) or
// end (AttachTraceFExit). It is what another CPU does between two steps of the datapath.
// The function returned reports whether that has happened. prog is nil for the kernel's.
func takePortWhen(t *testing.T, d *Datapath, prog *ebpf.Program, fn string, at ebpf.AttachType, rk snatRevKey, rv snatRev) func() bool {
	t.Helper()
	armed, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.Array, KeySize: 4, ValueSize: 4, MaxEntries: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { armed.Close() })
	if err := armed.Put(uint32(0), uint32(1)); err != nil {
		t.Fatal(err)
	}
	var ns syscall.Stat_t // a container's process has another id outside
	if err := syscall.Stat("/proc/self/ns/pid", &ns); err != nil {
		t.Fatal(err)
	}
	words := func(v any) []byte {
		b, err := binary.Append(nil, binary.NativeEndian, v)
		if err != nil {
			t.Fatal(err)
		}
		for len(b)%4 != 0 {
			b = append(b, 0)
		}
		return b
	}
	in := asm.Instructions{
		asm.LoadImm(asm.R1, int64(ns.Dev), asm.DWord),
		asm.LoadImm(asm.R2, int64(ns.Ino), asm.DWord),
		asm.Mov.Reg(asm.R3, asm.RFP),
		asm.Add.Imm(asm.R3, -8),
		asm.Mov.Imm(asm.R4, 8),
		asm.FnGetNsCurrentPidTgid.Call(),
		asm.JNE.Imm(asm.R0, 0, "exit"),
		asm.LoadMem(asm.R1, asm.RFP, -4, asm.Word),
		asm.JNE.Imm(asm.R1, int32(os.Getpid()), "exit"),
		asm.StoreImm(asm.RFP, -4, 0, asm.Word),
		asm.LoadMapPtr(asm.R1, armed.FD()),
		asm.Mov.Reg(asm.R2, asm.RFP),
		asm.Add.Imm(asm.R2, -4),
		asm.FnMapLookupElem.Call(),
		asm.JEq.Imm(asm.R0, 0, "exit"),
		asm.LoadMem(asm.R1, asm.R0, 0, asm.Word),
		asm.JEq.Imm(asm.R1, 0, "exit"),
		asm.StoreImm(asm.R0, 0, 0, asm.Word),
	}
	key := words(rk)
	for i := 0; i < len(key); i += 4 {
		in = append(in, asm.StoreImm(asm.RFP, int16(i-len(key)), int64(int32(binary.NativeEndian.Uint32(key[i:]))), asm.Word))
	}
	in = append(in,
		asm.LoadMapPtr(asm.R1, d.coll.Maps["netdp_snat_rev"].FD()),
		asm.Mov.Reg(asm.R2, asm.RFP),
		asm.Add.Imm(asm.R2, int32(-len(key))),
		asm.FnMapLookupElem.Call(),
		asm.JEq.Imm(asm.R0, 0, "exit"),
	)
	val := words(rv)
	for i := 0; i < len(val); i += 4 {
		in = append(in, asm.StoreImm(asm.R0, int16(i), int64(int32(binary.NativeEndian.Uint32(val[i:]))), asm.Word))
	}
	in = append(in, asm.Mov.Imm(asm.R0, 0).WithSymbol("exit"), asm.Return())
	p, err := ebpf.NewProgram(&ebpf.ProgramSpec{Type: ebpf.Tracing, AttachType: at, AttachTo: fn, AttachTarget: prog, Instructions: in, License: "GPL"})
	if err != nil {
		cannotRun(t, "a program at %s: %v", fn, err)
	}
	t.Cleanup(func() { p.Close() })
	l, err := link.AttachTracing(link.TracingOptions{Program: p})
	if err != nil {
		cannotRun(t, "attach a program at %s: %v", fn, err)
	}
	t.Cleanup(func() { l.Close() })
	return func() bool {
		var left uint32
		if err := armed.Lookup(uint32(0), &left); err != nil {
			t.Fatal(err)
		}
		return left == 0
	}
}

// portOf is the key of the reservation of the SNAT port toward remote:443, TCP.
func portOf(remote netip.Addr, port uint16) snatRevKey {
	return snatRevKey{RemoteIP: remote.As4(), SNATIP: nodeIP.As4(), RemotePort: be16(443), SNATPort: be16(port), Proto: 6}
}

// lastSent makes the TCP session of podIP:40001 with remote:443 one that sent ago.
func lastSent(t *testing.T, d *Datapath, remote netip.Addr, ago time.Duration) {
	t.Helper()
	k := snatKey{PodIP: podIP.As4(), RemoteIP: remote.As4(), PodPort: be16(40001), RemotePort: be16(443), Proto: 6}
	var v snatVal
	if err := d.coll.Maps["netdp_snat"].Lookup(k, &v); err != nil {
		t.Fatal(err)
	}
	now, err := ktimeCoarse()
	if err != nil {
		t.Fatal(err)
	}
	v.Seen = now - uint64(ago)
	if err := d.coll.Maps["netdp_snat"].Put(k, v); err != nil {
		t.Fatal(err)
	}
}

// The port goes to another pod after the session's packet found it its own: the packet
// does not leave from it.
func TestSNATPortTakenWhileItsPodSends(t *testing.T) {
	for _, c := range []struct {
		name  string
		ago   time.Duration
		flags byte
	}{
		{"a session that is refreshed", 2 * time.Second, 0x10},
		{"a session that begins again", time.Hour, 0x02},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := loadEgressForTest(t)
			_, port := sendOut(t, d, podSend(podIP, remoteWeb, 6, 40001, 443, 0x02, false))
			if port == 0 {
				t.Fatal("no session")
			}
			lastSent(t, d, remoteWeb, c.ago)
			taken := takePortWhen(t, d, d.coll.Programs["netdp_egress"], "snat_reserved", ebpf.AttachTraceFExit, portOf(remoteWeb, port),
				snatRev{PodIP: podIP3.As4(), Ifindex: otherIfindex(t), PodPort: be16(40002)})
			ret, p := sendOut(t, d, podSend(podIP, remoteWeb, 6, 40001, 443, c.flags, false))
			if !taken() {
				t.Fatal("the port was not taken")
			}
			if ret != tcActShot {
				t.Errorf("verdict %d from port %d, want TC_ACT_SHOT: port %d is another pod's", ret, p, port)
			}
			if n := counter(t, d, "out_egress_full"); n != 1 {
				t.Errorf("out_egress_full = %d, want 1", n)
			}
		})
	}
}

// While another CPU decides whether the port goes to another pod, the session neither sends
// from it nor moves to another one: moved, it would look over to that CPU.
func TestSNATPortBeingTaken(t *testing.T) {
	d := loadEgressForTest(t)
	in := podSend(podIP, remoteWeb, 6, 40001, 443, 0x02, false)
	_, port := sendOut(t, d, in)
	if port == 0 {
		t.Fatal("no session")
	}
	rev, rk := d.coll.Maps["netdp_snat_rev"], portOf(remoteWeb, port)
	for _, ago := range []time.Duration{0, time.Hour} {
		lastSent(t, d, remoteWeb, ago)
		if err := rev.Put(rk, snatRev{PodIP: podIP.As4(), PodPort: be16(40001)}); err != nil {
			t.Fatal(err)
		}
		if ret, p := sendOut(t, d, in); ret != tcActShot {
			t.Errorf("%v after its last packet: verdict %d from port %d, want TC_ACT_SHOT", ago, ret, p)
		}
		// It is given back.
		if err := rev.Put(rk, snatRev{PodIP: podIP.As4(), Ifindex: loIfindex, PodPort: be16(40001)}); err != nil {
			t.Fatal(err)
		}
		if ret, p := sendOut(t, d, in); ret != tcActRedirect || p != port {
			t.Errorf("%v after its last packet, the port given back: verdict %d from port %d, want TC_ACT_REDIRECT from %d", ago, ret, p, port)
		}
	}
}

// The port goes to another pod after a reply, or an ICMP error, passed the checks as the
// first pod's: it goes to the pod that was checked.
func TestSNATPortTakenWhileAReplyArrives(t *testing.T) {
	for _, c := range []struct {
		name string
		in   func(port uint16) []byte
	}{
		{"reply", func(port uint16) []byte { return remoteSend(remoteWeb, 6, 443, port, 0x12) }},
		{"icmp error", func(port uint16) []byte {
			return icmpError(pathRouter, 3, 4, 1400, 6, remoteWeb, port, 443, nil, 20)
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := loadEgressForTest(t)
			_, port := sendOut(t, d, podSend(podIP, remoteWeb, 6, 40001, 443, 0x02, false))
			if port == 0 {
				t.Fatal("no session")
			}
			// With a max age the last check asks the kernel for the time: the moment to take the port.
			if err := d.coll.Maps[mapMaxAge].Put(podIP.As4(), uint64(1)<<62); err != nil {
				t.Fatal(err)
			}
			if err := d.coll.Maps[mapConfirmed].Put(uint32(0), uint64(1)); err != nil {
				t.Fatal(err)
			}
			taken := takePortWhen(t, d, nil, "bpf_ktime_get_boot_ns", ebpf.AttachTraceFEntry, portOf(remoteWeb, port),
				snatRev{PodIP: podIP3.As4(), Ifindex: otherIfindex(t), PodPort: be16(40002), PodMAC: [6]byte{2, 0, 0, 0, 0, 3}, HostMAC: [6]byte{2, 0, 0, 0, 0, 4}})
			ret, out := run(t, d.coll.Programs["netdp_ingress"], c.in(port))
			if !taken() {
				t.Fatal("the port was not taken")
			}
			if ret != tcActRedirect {
				t.Fatalf("verdict %d, want TC_ACT_REDIRECT", ret)
			}
			if got := netip.AddrFrom4([4]byte(out[30:34])); got != podIP {
				t.Errorf("delivered to %v, want %v", got, podIP)
			}
			if string(out[:6]) != string(podMAC) {
				t.Errorf("to the MAC % x, want % x", out[:6], []byte(podMAC))
			}
		})
	}
}

// A session that is not refreshed (nobody answered, and the TTL of its address passed)
// ends for its pod before another pod can take its port.
func TestSNATSessionEndsBeforeItsPortIsTaken(t *testing.T) {
	d := loadNamesForTest(t)
	answer(t, d, podIP, remoteDNS, 53, dnsMsg(t, "a.cdn.example.com", rec{name: "a.cdn.example.com", ttl: 300, addr: namedAddr}))
	syn := podSend(podIP, namedAddr, 6, 40001, 443, 0x02, false)
	_, port := sendOut(t, d, syn)
	if port == 0 {
		t.Fatal("no session")
	}
	expireLearned(t, d, podIP, namedAddr, time.Second)
	timeout := time.Duration(d.snat.TCPTransitoryNs)
	lastSent(t, d, namedAddr, timeout-5*time.Second)
	if ret, p := sendOut(t, d, syn); ret != tcActRedirect || p != port {
		t.Errorf("5 s before the end: verdict %d from port %d, want TC_ACT_REDIRECT from %d", ret, p, port)
	}
	lastSent(t, d, namedAddr, timeout-50*time.Millisecond)
	if ret, _ := sendOut(t, d, syn); ret != tcActShot {
		t.Errorf("50 ms before the end: verdict %d, want TC_ACT_SHOT", ret)
	}
	if n := counter(t, d, "out_egress_expired"); n != 1 {
		t.Errorf("out_egress_expired = %d, want 1", n)
	}
}

// Two CPUs want the one SNAT port there is, whose session is over, at the same moment:
// at most one packet leaves.
func TestSNATPortTakenByOneOnly(t *testing.T) {
	if runtime.GOMAXPROCS(0) < 3 {
		t.Skip("needs a CPU for each of three goroutines that spin")
	}
	const rounds = 60000
	type sender struct {
		pod   netip.Addr
		sport uint16
	}
	holder := sender{podIP, 40001}
	for _, c := range []struct {
		name string
		a, b sender
	}{
		{"the session begins again, another pod takes the port", holder, sender{podIP3, 40002}},
		{"two others take the port", sender{podIP, 40003}, sender{podIP3, 40002}},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := loadEgressForTest(t)
			drawFromAllPorts(t, d)
			d.snat.PortHi = d.snat.PortLo
			if err := writeSNATCfg(d.coll, d.snat); err != nil {
				t.Fatal(err)
			}
			fwd, rev := d.coll.Maps["netdp_snat"], d.coll.Maps["netdp_snat_rev"]
			key := func(s sender) snatKey {
				return snatKey{PodIP: s.pod.As4(), RemoteIP: remoteWeb.As4(), PodPort: be16(s.sport), RemotePort: be16(443), Proto: 6}
			}
			rk := snatRevKey{RemoteIP: remoteWeb.As4(), SNATIP: nodeIP.As4(), RemotePort: be16(443), SNATPort: be16(d.snat.PortLo), Proto: 6}
			prog := d.coll.Programs["netdp_egress"]

			// Each sender spins until the round begins, so that the two overlap.
			var round, done atomic.Int64
			var left [2]atomic.Bool
			var failed atomic.Pointer[error]
			var wg sync.WaitGroup
			for i, s := range []sender{c.a, c.b} {
				in := podSend(s.pod, remoteWeb, 6, s.sport, 443, 0x02, false)
				wg.Go(func() {
					runtime.LockOSThread() // ends with the goroutine
					opts := &ebpf.RunOptions{Data: in, DataOut: make([]byte, len(in)+64)}
					for n := int64(1); n <= rounds; n++ {
						for round.Load() < n {
						}
						opts.DataOut = opts.DataOut[:cap(opts.DataOut)]
						ret, err := prog.Run(opts)
						if err != nil {
							failed.Store(&err)
						}
						left[i].Store(ret == tcActRedirect)
						done.Add(1)
					}
				})
			}
			both, none := 0, 0
			var setup error
			for n := int64(1); n <= rounds; n++ {
				now, err := ktimeCoarse()
				if err != nil {
					setup = err
				}
				for _, s := range []sender{c.a, c.b} {
					_ = fwd.Delete(key(s))
				}
				if err := fwd.Put(key(holder), snatVal{Seen: now - uint64(time.Hour), SNATPort: rk.SNATPort, Created: 1}); err != nil {
					setup = err
				}
				if err := rev.Put(rk, snatRev{PodIP: holder.pod.As4(), Ifindex: loIfindex, PodPort: be16(holder.sport)}); err != nil {
					setup = err
				}
				round.Store(n)
				for done.Load() < 2*n {
				}
				switch a, b := left[0].Load(), left[1].Load(); {
				case a && b:
					both++
				case !a && !b:
					none++
				}
			}
			wg.Wait()
			if err := failed.Load(); err != nil {
				t.Fatal(*err)
			}
			if setup != nil {
				t.Fatal(setup)
			}
			t.Logf("%d rounds: both left in %d, none in %d", rounds, both, none)
			if both > 0 {
				t.Errorf("two pods sent from one port in %d of %d rounds", both, rounds)
			}
			if none > rounds/2 {
				t.Errorf("no packet left in %d of %d rounds: the port is hardly ever taken", none, rounds)
			}
		})
	}
}
