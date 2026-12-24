package netdp

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/on-keyday/kscale/workload"
	"github.com/on-keyday/kscale/workload/podnet"
)

// The IPv6 VIP: protocol 41 from an l4lb front, steered to the pod's IPv6
// address, and the pod's replies.

var (
	vip6    = netip.MustParseAddr("2001:db8::10")
	client6 = netip.MustParseAddr("2001:db8:5::9")
	podIP6  = podnet.PodIPv6(podIP)
)

func loadVIP6ForTest(t *testing.T) *Datapath {
	t.Helper()
	d := loadForTest(t)
	if err := d.SetVIP(vip6); err != nil {
		t.Fatal(err)
	}
	d.podIP6 = map[[4]byte][16]byte{podIP.As4(): podIP6.As16()}
	if err := syncPodIP6(d.coll, d.podIP6); err != nil {
		t.Fatal(err)
	}
	return d
}

func pseudoSum6(src, dst netip.Addr, proto byte, l4len int) uint32 {
	s, d := src.As16(), dst.As16()
	sum := uint32(proto) + uint32(l4len)
	for i := 0; i < 16; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(s[i:])) + uint32(binary.BigEndian.Uint16(d[i:]))
	}
	return sum
}

// ip6Packet is an IPv6 packet with a TCP segment (flags) or a UDP datagram.
func ip6Packet(src, dst netip.Addr, proto byte, sport, dport uint16, flags byte) []byte {
	l4, at := make([]byte, 20, 25), 16
	if proto == ipprotoUDP {
		l4, at = make([]byte, 8, 13), 6
	} else {
		l4[12], l4[13] = 5<<4, flags
	}
	l4 = append(l4, "hello"...)
	binary.BigEndian.PutUint16(l4[0:], sport)
	binary.BigEndian.PutUint16(l4[2:], dport)
	if proto == ipprotoUDP {
		binary.BigEndian.PutUint16(l4[4:], uint16(len(l4)))
	}
	binary.BigEndian.PutUint16(l4[at:], csum(l4, pseudoSum6(src, dst, proto, len(l4))))
	h := make([]byte, 40)
	h[0] = 0x60
	binary.BigEndian.PutUint16(h[4:], uint16(len(l4)))
	h[6], h[7] = proto, 64
	s, d := src.As16(), dst.As16()
	copy(h[8:], s[:])
	copy(h[24:], d[:])
	return append(h, l4...)
}

// lb6 is inner as the l4lb front outerSrc sends it to the node.
func lb6(outerSrc netip.Addr, inner []byte) []byte {
	return append(eth(nicMAC, hostMAC), append(ipHeader(outerSrc, nodeIP, 41, len(inner)), inner...)...)
}

// pod6 is an IPv6 packet as the pod sends it.
func pod6(src, dst netip.Addr, proto byte, sport, dport uint16, flags byte) []byte {
	return append(ethType(hostMAC, podMAC, 0x86dd), ip6Packet(src, dst, proto, sport, dport, flags)...)
}

func steer6(t *testing.T, d *Datapath, proto byte, cport, dport uint16, flags byte) {
	t.Helper()
	if ret, _ := run(t, d.coll.Programs["netdp_ingress"], lb6(lbIP, ip6Packet(client6, vip6, proto, cport, dport, flags))); ret != tcActRedirect {
		t.Fatalf("steer: verdict %d, want TC_ACT_REDIRECT", ret)
	}
}

// verify6 checks an Ethernet + IPv6 frame's addresses and L4 checksum.
func verify6(t *testing.T, pkt []byte, src, dst netip.Addr) {
	t.Helper()
	if typ := binary.BigEndian.Uint16(pkt[12:]); typ != 0x86dd || pkt[14]>>4 != 6 {
		t.Fatalf("EtherType %#x, IP version %d; want IPv6", typ, pkt[14]>>4)
	}
	ip := pkt[14:]
	if got := netip.AddrFrom16([16]byte(ip[8:24])); got != src {
		t.Errorf("src = %v, want %v", got, src)
	}
	if got := netip.AddrFrom16([16]byte(ip[24:40])); got != dst {
		t.Errorf("dst = %v, want %v", got, dst)
	}
	l4 := ip[40 : 40+int(binary.BigEndian.Uint16(ip[4:]))]
	if c := csum(l4, pseudoSum6(src, dst, ip[6], len(l4))); c != 0 {
		t.Errorf("L4 checksum invalid (residue %#x)", c)
	}
	if string(l4[len(l4)-5:]) != "hello" {
		t.Errorf("payload corrupted: %q", l4[len(l4)-5:])
	}
}

func TestVIP6SteersToPodAndBack(t *testing.T) {
	for _, c := range []struct {
		name  string
		proto byte
		port  uint16
	}{{"tcp", ipprotoTCP, 8080}, {"udp", ipprotoUDP, 4433}} {
		t.Run(c.name, func(t *testing.T) {
			d := loadVIP6ForTest(t)
			in := lb6(lbIP, ip6Packet(client6, vip6, c.proto, 40000, c.port, 0x02))
			ret, out := run(t, d.coll.Programs["netdp_ingress"], in)
			if ret != tcActRedirect {
				t.Fatalf("ingress: verdict %d, want TC_ACT_REDIRECT", ret)
			}
			if got := net.HardwareAddr(out[0:6]).String() + " " + net.HardwareAddr(out[6:12]).String(); got != podMAC.String()+" "+hostMAC.String() {
				t.Errorf("MACs = %s, want the pod's and its host veth's", got)
			}
			verify6(t, out[:len(in)-20], client6, podIP6)

			in = pod6(podIP6, client6, c.proto, c.port, 40000, 0x12)
			ret, out = run(t, d.coll.Programs["netdp_egress"], in)
			if ret != tcActRedirect {
				t.Fatalf("egress: verdict %d, want TC_ACT_REDIRECT", ret)
			}
			verify6(t, out[:len(in)], vip6, client6)
			if a, b := counter(t, d, "in_steered"), counter(t, d, "out_snat"); a != 1 || b != 1 {
				t.Errorf("in_steered = %d, out_snat = %d; want 1, 1", a, b)
			}
		})
	}
}

// The kernel compares skb->csum with the frame after the program
// (BPF_F_TEST_SKB_CHECKSUM_COMPLETE): a NIC that sums received packets leaves
// them in that state.
func TestVIP6KeepsChecksumComplete(t *testing.T) {
	const checksumComplete = 1 << 2
	d := loadVIP6ForTest(t)
	steer6(t, d, ipprotoTCP, 40000, 8080, 0x10)
	steer6(t, d, ipprotoUDP, 40000, 4433, 0)
	for _, c := range []struct {
		name, prog string
		in         []byte
	}{
		{"tcp in", "netdp_ingress", lb6(lbIP, ip6Packet(client6, vip6, ipprotoTCP, 40000, 8080, 0x10))},
		{"udp in", "netdp_ingress", lb6(lbIP, ip6Packet(client6, vip6, ipprotoUDP, 40000, 4433, 0))},
		{"tcp out", "netdp_egress", pod6(podIP6, client6, ipprotoTCP, 8080, 40000, 0x10)},
		{"udp out", "netdp_egress", pod6(podIP6, client6, ipprotoUDP, 4433, 40000, 0)},
	} {
		ret, err := d.coll.Programs[c.prog].Run(&ebpf.RunOptions{Data: c.in, DataOut: make([]byte, len(c.in)+64), Flags: checksumComplete})
		if errors.Is(err, unix.EINVAL) {
			t.Skip("this kernel's BPF_PROG_TEST_RUN has no BPF_F_TEST_SKB_CHECKSUM_COMPLETE")
		}
		if err != nil || ret != tcActRedirect {
			t.Errorf("%s: verdict %d, error %v; want TC_ACT_REDIRECT and a correct skb->csum", c.name, ret, err)
		}
	}
}

func TestVIP6IngressLeavesTheRestAlone(t *testing.T) {
	d := loadVIP6ForTest(t)
	good := func() []byte { return ip6Packet(client6, vip6, ipprotoTCP, 40000, 8080, 0x02) }
	edit := func(f func(p []byte)) []byte { p := good(); f(p); return p }
	cases := []struct {
		name  string
		in    []byte
		count string
	}{
		{"not from an l4lb front", lb6(remoteWeb, good()), "in_not_lb_src"},
		{"a port no pod owns", lb6(lbIP, ip6Packet(client6, vip6, ipprotoTCP, 40000, 80, 0x02)), "in_no_port"},
		{"udp to a tcp port", lb6(lbIP, ip6Packet(client6, vip6, ipprotoUDP, 40000, 8080, 0)), "in_no_port"},
		{"not to the VIP", lb6(lbIP, ip6Packet(client6, podIP6, ipprotoTCP, 40000, 8080, 0x02)), ""},
		{"extension header", lb6(lbIP, edit(func(p []byte) { p[6] = 44 })), ""},
		{"ICMPv6", lb6(lbIP, edit(func(p []byte) { p[6] = 58 })), ""},
		{"not IPv6 inside", lb6(lbIP, edit(func(p []byte) { p[0] = 0x45 })), ""},
		{"payload length below a TCP header", lb6(lbIP, edit(func(p []byte) { p[5] = 19 })), ""},
		{"cut short", lb6(lbIP, good()[:50]), ""},
	}
	check := func(name string, in []byte, count string) {
		t.Helper()
		before := map[string]uint64{}
		names := []string{"in_steered", "in_not_lb_src", "in_no_port", "in_no_pod_ip6", "in_err"}
		for _, n := range names {
			before[n] = counter(t, d, n)
		}
		ret, out := run(t, d.coll.Programs["netdp_ingress"], in)
		if ret != tcActOK || string(out[:len(in)]) != string(in) {
			t.Errorf("%s: verdict %d (want TC_ACT_OK), or the packet was modified", name, ret)
		}
		for _, n := range names {
			want := before[n]
			if n == count {
				want++
			}
			if got := counter(t, d, n); got != want {
				t.Errorf("%s: %s = %d, want %d", name, n, got, want)
			}
		}
	}
	for _, c := range cases {
		check(c.name, c.in, c.count)
	}
	if err := syncPodIP6(d.coll, nil); err != nil {
		t.Fatal(err)
	}
	check("a pod without an IPv6 address", lb6(lbIP, good()), "in_no_pod_ip6")
	if err := writeVIP6(d.coll, [16]byte{}); err != nil {
		t.Fatal(err)
	}
	check("no IPv6 VIP", lb6(lbIP, good()), "")
}

// A pod sends nothing over IPv6 but replies on live flows from its own address.
func TestVIP6EgressDropsTheRest(t *testing.T) {
	d := loadVIP6ForTest(t)
	steer6(t, d, ipprotoTCP, 40000, 8080, 0x10)
	reply := func() []byte { return pod6(podIP6, client6, ipprotoTCP, 8080, 40000, 0x10) }
	if ret := egress(t, d, reply()); ret != tcActRedirect {
		t.Fatalf("reply: verdict %d, want TC_ACT_REDIRECT", ret)
	}
	otherPrefix := podIP6.As16()
	otherPrefix[0] = 0x20
	otherPod := podnet.PodIPv6(netip.MustParseAddr("10.200.0.3"))
	ext := reply()
	ext[14+6] = 0
	ns := reply()
	ns[14+6] = 58
	for _, c := range []struct {
		name  string
		in    []byte
		count string
	}{
		{"pure SYN from the VIP port", pod6(podIP6, client6, ipprotoTCP, 8080, 40000, 0x02), "out_denied"},
		{"undeclared port", pod6(podIP6, client6, ipprotoTCP, 5555, 40000, 0x10), "out_denied"},
		{"local_ports port", pod6(podIP6, client6, ipprotoTCP, 9090, 40000, 0x10), "out_denied"},
		{"another source with the pod's last 4 bytes", pod6(netip.AddrFrom16(otherPrefix), client6, ipprotoTCP, 8080, 40000, 0x10), "out_denied"},
		{"another pod's source", pod6(otherPod, client6, ipprotoTCP, 8080, 40000, 0x10), "out_denied"},
		{"extension header", ext, "out_denied"},
		{"ICMPv6", ns, "out_denied"},
		{"no flow: other client port", pod6(podIP6, client6, ipprotoTCP, 8080, 40001, 0x10), "out_no_flow"},
		{"no flow: other client", pod6(podIP6, vip6, ipprotoTCP, 8080, 40000, 0x10), "out_no_flow"},
		{"no flow: udp", pod6(podIP6, client6, ipprotoUDP, 4433, 40000, 0), "out_no_flow"},
	} {
		before := counter(t, d, c.count)
		if ret := egress(t, d, c.in); ret != tcActShot {
			t.Errorf("%s: verdict %d, want TC_ACT_SHOT", c.name, ret)
		}
		if got := counter(t, d, c.count); got != before+1 {
			t.Errorf("%s: %s = %d, want %d", c.name, c.count, got, before+1)
		}
	}
	if ret := runOn(t, d.coll.Programs["netdp_egress"], otherIfindex(t), reply()); ret != tcActShot {
		t.Errorf("from another veth: verdict %d, want TC_ACT_SHOT", ret)
	}
	if err := d.setFlowTimeouts(time.Nanosecond, time.Nanosecond); err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond) // past a tick of the coarse clock
	if ret := egress(t, d, reply()); ret != tcActShot {
		t.Errorf("expired flow: verdict %d, want TC_ACT_SHOT", ret)
	}
}

func TestVIP6HandshakeUsesHalfOpenTable(t *testing.T) {
	d := loadVIP6ForTest(t)
	steer6(t, d, ipprotoTCP, 40000, 8080, 0x02)
	if a, b := countEntries(t, d, "netdp_flows6_syn"), countEntries(t, d, "netdp_flows6"); a != 1 || b != 0 {
		t.Fatalf("after a SYN: %d half-open, %d established; want 1, 0", a, b)
	}
	if ret := egress(t, d, pod6(podIP6, client6, ipprotoTCP, 8080, 40000, 0x12)); ret != tcActRedirect {
		t.Errorf("SYN-ACK: verdict %d, want TC_ACT_REDIRECT", ret)
	}
	steer6(t, d, ipprotoTCP, 40000, 8080, 0x10)
	if n := countEntries(t, d, "netdp_flows6"); n != 1 {
		t.Errorf("after the ACK: %d established, want 1", n)
	}
}

func TestVIP6SurvivesReload(t *testing.T) {
	d := loadVIP6ForTest(t)
	steer6(t, d, ipprotoTCP, 40000, 8080, 0x10)
	if err := d.LoadObject(objPath); err != nil {
		t.Fatal(err)
	}
	if ret := egress(t, d, pod6(podIP6, client6, ipprotoTCP, 8080, 40000, 0x10)); ret != tcActRedirect {
		t.Errorf("reply on a flow from before the reload: verdict %d, want TC_ACT_REDIRECT", ret)
	}
	steer6(t, d, ipprotoUDP, 40000, 4433, 0)
}

// The two VIPs are set apart: neither push takes the other's address away.
func TestSetVIPPerFamily(t *testing.T) {
	d := New(nil)
	for _, v := range []netip.Addr{vip6, vip, vip6} {
		if err := d.SetVIP(v); err != nil {
			t.Fatalf("SetVIP(%v): %v", v, err)
		}
	}
	if d.cfg.VIP != vip.As4() || d.vip6 != vip6.As16() {
		t.Errorf("VIPs = %v, %v", d.cfg.VIP, d.vip6)
	}
	if err := d.SetVIP(netip.Addr{}); err == nil {
		t.Error("no error for no address")
	}
}

// A deleted VIP goes; one that another has replaced takes nothing with it.
func TestRemoveVIP(t *testing.T) {
	d := New(nil)
	other, other6 := netip.MustParseAddr("192.0.2.77"), netip.MustParseAddr("2001:db8::77")
	if err := errors.Join(d.SetVIP(vip), d.SetVIP(vip6), d.RemoveVIP(other), d.RemoveVIP(other6)); err != nil {
		t.Fatal(err)
	}
	if d.cfg.VIP != vip.As4() || d.vip6 != vip6.As16() {
		t.Fatalf("others removed: VIPs = %v, %v", d.cfg.VIP, d.vip6)
	}
	if err := d.RemoveVIP(vip6); err != nil || d.cfg.VIP != vip.As4() || d.vip6 != [16]byte{} {
		t.Fatalf("IPv6 removed: %v, VIPs = %v, %v", err, d.cfg.VIP, d.vip6)
	}
	if err := d.RemoveVIP(vip); err != nil || d.cfg.VIP != [4]byte{} {
		t.Fatalf("IPv4 removed: %v, VIP = %v", err, d.cfg.VIP)
	}
}

// The programs steer nothing to a removed VIP, and let no reply out from it.
func TestRemovedVIPIsNotSteered(t *testing.T) {
	d := loadVIP6ForTest(t)
	steer6(t, d, ipprotoTCP, 40000, 8080, 0x10)
	if err := errors.Join(d.RemoveVIP(vip6), d.RemoveVIP(vip)); err != nil {
		t.Fatal(err)
	}
	if ret := egress(t, d, pod6(podIP6, client6, ipprotoTCP, 8080, 40000, 0x10)); ret == tcActRedirect {
		t.Error("a reply from the removed IPv6 VIP was sent")
	}
	var cfg config
	var v6 [16]byte
	if err := errors.Join(d.coll.Maps["netdp_config"].Lookup(uint32(0), &cfg), d.coll.Maps["netdp_vip6"].Lookup(uint32(0), &v6)); err != nil {
		t.Fatal(err)
	}
	if cfg.VIP != [4]byte{} || v6 != [16]byte{} {
		t.Errorf("the programs still have %v, %v", cfg.VIP, v6)
	}
	// Applied again, it is steered again.
	if err := d.SetVIP(vip6); err != nil {
		t.Fatal(err)
	}
	steer6(t, d, ipprotoTCP, 40001, 8080, 0x10)
}

// An IPv6 address the datapath could not trace back to the pod is reported and
// left out; the pod keeps its IPv4 ports.
func TestSetEndpointsRefusesForeignPodIPv6(t *testing.T) {
	byName := linkByName
	defer func() { linkByName = byName }()
	linkByName = func(name string) (netlink.Link, error) {
		return &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name, Index: 7, HardwareAddr: hostMAC}}, nil
	}
	d := New(nil)
	ep := workload.Endpoint{Name: "web", SandboxID: "e6e6e6e6e6e6e6e6", PodIP: podIP, PodIP6: client6,
		Ports: []workload.Port{{Proto: "tcp", Port: 8080}}}
	if err := d.SetEndpoints([]workload.Endpoint{ep}); err == nil || !strings.Contains(err.Error(), client6.String()) {
		t.Errorf("SetEndpoints = %v, want an error about %v", err, client6)
	}
	if len(d.podIP6) != 0 || len(d.in) != 1 {
		t.Errorf("podIP6 = %v, in = %v; want none, and the IPv4 port", d.podIP6, d.in)
	}
	ep.PodIP6 = podIP6
	_ = d.SetEndpoints([]workload.Endpoint{ep})
	if d.podIP6[podIP.As4()] != podIP6.As16() {
		t.Errorf("podIP6 = %v, want %v", d.podIP6, podIP6)
	}
}

// An object from before the IPv6 VIP takes the push (its IPv4 half works on).
func TestVIP6OnOldObject(t *testing.T) {
	d := loadForTest(t)
	for _, m := range []string{"netdp_vip6", "netdp_pod_ip6"} {
		d.coll.Maps[m].Close()
		delete(d.coll.Maps, m)
	}
	if err := d.SetVIP(vip6); err != nil {
		t.Errorf("SetVIP: %v", err)
	}
	if err := d.fillMaps(d.coll); err != nil {
		t.Errorf("fillMaps: %v", err)
	}
}
