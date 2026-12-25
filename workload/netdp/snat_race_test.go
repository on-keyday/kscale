package netdp

import (
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cilium/ebpf"
)

// Two CPUs want the one SNAT port there is, whose session is over, at the same moment:
// at most one packet leaves.
func TestSNATPortTakenByOneOnly(t *testing.T) {
	if runtime.NumCPU() < 3 {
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
