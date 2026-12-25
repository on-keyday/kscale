package netdp

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"

	"github.com/on-keyday/kscale/workload"
	"github.com/on-keyday/kscale/workload/podnet"
	"github.com/on-keyday/kscale/workload/podreach"
)

// reachDrops is Drops as podreach takes it.
func reachDrops(d *Datapath) func() (podreach.Drops, error) {
	return func() (podreach.Drops, error) {
		drops, unrecorded, err := d.Drops()
		out := podreach.Drops{Packets: map[podreach.Path]uint64{}, Reason: map[podreach.Path]string{}, Unrecorded: unrecorded}
		for _, dr := range drops { // the latest first
			proto := map[uint8]string{ipprotoTCP: "tcp", ipprotoUDP: "udp"}[dr.Proto]
			if proto == "" {
				continue
			}
			if dr.Endpoint == "" { // perhaps a pod's on a path that is measured
				out.Unrecorded += dr.Packets
				continue
			}
			p := podreach.Path{From: dr.Endpoint, To: podreach.Dest{Proto: proto, Addr: netip.AddrPortFrom(dr.Dst, dr.DstPort)}}
			out.Packets[p] += dr.Packets
			if out.Reason[p] == "" {
				out.Reason[p] = dr.Reason
			}
		}
		return out, err
	}
}

// TestReachRealVeths measures, with real sockets, every path between three pods and to
// a host outside the node, and compares them with the declarations. The matrix agrees
// when the datapath has the declarations, and names the paths that differ when it has
// others. It needs what TestPeerRealVeths needs, and skips without.
func TestReachRealVeths(t *testing.T) {
	if _, err := os.Stat(objPath); err != nil {
		cannotRun(t, "%s not built", objPath)
	}
	if _, err := os.Stat(podnet.BPFFSRoot); err != nil {
		cannotRun(t, "no %s: %v", podnet.BPFFSRoot, err)
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	runtime.LockOSThread()
	orig, err := netns.Get()
	must(err)
	node, err := netns.New() // the thread is in it from here
	if err != nil {
		runtime.UnlockOSThread()
		orig.Close()
		cannotRun(t, "needs CAP_SYS_ADMIN for a netns: %v", err)
	}
	pinDir := podnet.GuardPinDir
	podnet.GuardPinDir = filepath.Join(podnet.BPFFSRoot, "kscale-cni-test", t.Name())
	t.Cleanup(func() {
		_ = os.RemoveAll(podnet.GuardPinDir)
		_ = os.Remove(filepath.Dir(podnet.GuardPinDir))
		podnet.GuardPinDir = pinDir
		_ = netns.Set(orig)
		node.Close()
		orig.Close()
		runtime.UnlockOSThread()
	})
	newNS := func() netns.NsHandle {
		t.Helper()
		ns, err := netns.New()
		must(err)
		t.Cleanup(func() { ns.Close() })
		must(netns.Set(node))
		return ns
	}

	// The node's NIC, and a host at its other end.
	nodeAddr, hostAddr, nobody := netip.MustParseAddr("203.0.113.1"), netip.MustParseAddr("203.0.113.7"), netip.MustParseAddr("203.0.113.99")
	host := newNS()
	must(netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "nic0"}, PeerName: "nic0", PeerNamespace: netlink.NsFd(int(host))}))
	for ns, addr := range map[netns.NsHandle]netip.Addr{node: nodeAddr, host: hostAddr} {
		must(podnet.InNetns(ns, func() error {
			nic, err := netlink.LinkByName("nic0")
			if err != nil {
				return err
			}
			if err := netlink.AddrAdd(nic, &netlink.Addr{IPNet: &net.IPNet{IP: addr.AsSlice(), Mask: net.CIDRMask(24, 32)}}); err != nil {
				return err
			}
			return netlink.LinkSetUp(nic)
		}))
	}

	pods := []podreach.Pod{
		{Spec: workload.Spec{Name: "a", Egress: []string{"tcp:203.0.113.7:443", "udp:203.0.113.7:53"}}, IP: netip.MustParseAddr("10.200.0.11")},
		{Spec: workload.Spec{Name: "b", PeerPorts: []string{"tcp:8080:a", "udp:5353:a", "tcp:8090:a", "tcp:8080:c"}}, IP: netip.MustParseAddr("10.200.0.12")},
		{Spec: workload.Spec{Name: "c"}, IP: netip.MustParseAddr("10.200.0.13")},
	}
	sandbox := map[string]string{"a": "a3a3a3a3a3a3a3a3", "b": "b3b3b3b3b3b3b3b3", "c": "c3c3c3c3c3c3c3c3"}
	nss := map[string]netns.NsHandle{}
	for i := range pods {
		s := &pods[i].Spec
		s.Network = workload.NetworkPod
		nss[s.Name] = newNS()
		_, err := podnet.Setup(sandbox[s.Name], fmt.Sprintf("/proc/self/fd/%d", int(nss[s.Name])), "eth0", pods[i].IP, 1500)
		must(err)
	}

	d := New(nil)
	if err := d.LoadObject(objPath); err != nil {
		if ve := new(ebpf.VerifierError); errors.Is(err, os.ErrPermission) && !errors.As(err, &ve) {
			cannotRun(t, "needs CAP_BPF: %v", err)
		}
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	must(d.BindInterface("nic0"))
	must(d.SetLocalAddrs([]netip.Addr{nodeAddr}))

	// B serves its peer ports but for 8090, and 8081, which it declares for nobody.
	// The host outside serves 80 besides what A declares.
	serve := func(ns netns.NsHandle, udp int, tcp ...int) {
		t.Helper()
		var pc net.PacketConn
		var lns []net.Listener
		must(podnet.InNetns(ns, func() (err error) {
			for _, port := range tcp {
				ln, err := net.Listen("tcp4", fmt.Sprintf(":%d", port))
				if err != nil {
					return err
				}
				lns = append(lns, ln)
			}
			pc, err = net.ListenPacket("udp4", fmt.Sprintf(":%d", udp))
			return err
		}))
		for _, ln := range lns {
			t.Cleanup(func() { ln.Close() })
			go func() {
				for {
					c, err := ln.Accept()
					if err != nil {
						return
					}
					go func() { defer c.Close(); _, _ = io.Copy(io.Discard, c) }()
				}
			}()
		}
		t.Cleanup(func() { pc.Close() })
		go func() {
			buf := make([]byte, 64)
			for {
				n, from, err := pc.ReadFrom(buf)
				if err != nil {
					return
				}
				_, _ = pc.WriteTo(buf[:n], from)
			}
		}()
	}
	serve(nss["b"], 5353, 8080, 8081)
	serve(host, 53, 80, 443)

	// apply gives the datapath the declarations. In the agent the engine's Endpoints
	// does this: that conversion is not what is tested here.
	apply := func(pods []podreach.Pod) {
		t.Helper()
		var eps []workload.Endpoint
		for _, p := range pods {
			egress, err := workload.ParseEgress(p.Spec.Egress)
			must(err)
			peers, err := workload.PeerPortsWithGroups(p.Spec.Name, p.Spec.PeerPorts, nil, nil)
			must(err)
			eps = append(eps, workload.Endpoint{Name: p.Spec.Name, SandboxID: sandbox[p.Spec.Name], PodIP: p.IP, Egress: egress, PeerPorts: peers})
		}
		must(d.SetEndpoints(eps))
	}
	policyOf := func(pods []podreach.Pod) *podreach.Policy {
		t.Helper()
		p, err := podreach.NewPolicy(podreach.Node{Pods: pods, NoEgress: []netip.Addr{nodeAddr}})
		must(err)
		return p
	}
	// with is pods with container i's declaration changed.
	with := func(i int, f func(*workload.Spec)) []podreach.Pod {
		out := slices.Clone(pods)
		f(&out[i].Spec)
		return out
	}
	to := func(proto string, ip netip.Addr, port uint16) podreach.Dest {
		return podreach.Dest{Proto: proto, Addr: netip.AddrPortFrom(ip, port)}
	}
	gw := podnet.GatewayIP
	full := policyOf(pods)
	// Every matrix below is of these paths, whatever was taken from a declaration.
	paths := full.Paths(to("tcp", gw, 8081), to("tcp", hostAddr, 443), to("udp", hostAddr, 53), to("tcp", hostAddr, 80),
		to("tcp", nobody, 443), to("tcp", nodeAddr, 443))
	prober := &podreach.Prober{Netns: nss, Timeout: 2500 * time.Millisecond, Drops: reachDrops(d)}
	measure := func(p *podreach.Policy) podreach.Matrix {
		t.Helper()
		got, err := prober.Measure(paths)
		must(err)
		return p.Check(paths, got)
	}
	// differs checks that m disagrees on exactly the given paths.
	type diff struct {
		path podreach.Path
		want podreach.Verdict
		got  podreach.Result
	}
	differs := func(what string, m podreach.Matrix, want ...diff) {
		t.Helper()
		var got []diff
		for _, e := range m.With(podreach.Mismatch) {
			got = append(got, diff{e.Path, e.Want.Verdict, e.Got.Result})
		}
		if !slices.Equal(got, want) || len(m.With(podreach.Undecided)) > 0 {
			t.Errorf("%s: want exactly the mismatches %v:\n%v", what, want, m)
		}
	}

	apply(pods)
	m := measure(full)
	t.Logf("as declared:\n%v", m)
	differs("as declared", m)
	// What passed, exactly: with b the only pod that listens, Open is b's answer.
	passed := map[podreach.Path]podreach.Result{}
	for _, e := range m {
		if e.Got.Result != podreach.Dropped {
			passed[e.Path] = e.Got.Result
		}
	}
	if want := map[podreach.Path]podreach.Result{
		{From: "a", To: to("tcp", gw, 8080)}:      podreach.Open,
		{From: "c", To: to("tcp", gw, 8080)}:      podreach.Open,
		{From: "a", To: to("udp", gw, 5353)}:      podreach.Open,
		{From: "a", To: to("tcp", gw, 8090)}:      podreach.Refused, // let through, nobody listens
		{From: "a", To: to("tcp", hostAddr, 443)}: podreach.Open,
		{From: "a", To: to("udp", hostAddr, 53)}:  podreach.Open,
	}; !maps.Equal(passed, want) {
		t.Errorf("passed: %v, want %v", passed, want)
	}
	// Without the datapath's record of drops, a timeout does not say that much.
	blind := &podreach.Prober{Netns: nss, Timeout: 300 * time.Millisecond}
	denied := podreach.Path{From: "c", To: to("tcp", hostAddr, 443)}
	if got, err := blind.Measure([]podreach.Path{denied}); err != nil || got[denied].Result != podreach.Timeout {
		t.Errorf("%v without drops: %v, %v, want a timeout", denied, got, err)
	}

	// The datapath lets through what is no longer declared.
	noPeer := with(1, func(s *workload.Spec) { s.PeerPorts = s.PeerPorts[1:] })
	m = measure(policyOf(noPeer))
	t.Logf("tcp:8080:a taken from the declaration only:\n%v", m)
	differs("tcp:8080:a taken from the declaration only", m,
		diff{podreach.Path{From: "a", To: to("tcp", gw, 8080)}, podreach.Blocked, podreach.Open})
	// The datapath lacks what is declared.
	apply(noPeer)
	differs("tcp:8080:a taken from the datapath only", measure(full),
		diff{podreach.Path{From: "a", To: to("tcp", gw, 8080)}, podreach.Allowed, podreach.Dropped})
	differs("tcp:8080:a taken from both", measure(policyOf(noPeer)))

	// Egress that is too wide shows also where nobody answers.
	apply(with(2, func(s *workload.Spec) { s.Egress = []string{"tcp:203.0.113.0/24:443"} }))
	differs("c's egress in the datapath only", measure(full),
		diff{podreach.Path{From: "c", To: to("tcp", hostAddr, 443)}, podreach.Blocked, podreach.Open},
		diff{podreach.Path{From: "c", To: to("tcp", nobody, 443)}, podreach.Blocked, podreach.Silent})
}
