package netdp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/vishvananda/netlink"

	"github.com/on-keyday/kscale/workload"
	"github.com/on-keyday/kscale/workload/podnet"
)

// These tests drive the real programs through BPF_PROG_TEST_RUN: craft a frame,
// run it, check the verdict and every rewritten byte + checksum. Loading needs
// CAP_BPF/CAP_NET_ADMIN, so they skip when unprivileged (run the compiled test
// binary in a privileged container: see e2e/compose/phase6_workload_pod.sh).

const objPath = "c/netdp.o"

const (
	tcActOK       = 0
	tcActRedirect = 7
)

var (
	lbIP     = netip.MustParseAddr("10.5.0.3")
	nodeIP   = netip.MustParseAddr("10.5.0.4")
	clientIP = netip.MustParseAddr("10.5.0.5")
	vip      = netip.MustParseAddr("192.0.2.10")
	podIP    = netip.MustParseAddr("10.200.0.2")
	podMAC   = net.HardwareAddr{0x02, 0x01, 0x23, 0x45, 0x67, 0x89}
	hostMAC  = net.HardwareAddr{0x0a, 0xbb, 0xcc, 0xdd, 0xee, 0xff}
	nicMAC   = net.HardwareAddr{0x0a, 0x11, 0x22, 0x33, 0x44, 0x55}
)

func loadForTest(t *testing.T) *Datapath {
	t.Helper()
	if _, err := os.Stat(objPath); err != nil {
		cannotRun(t, "%s not built (make -C workload/netdp/c)", objPath)
	}
	// State first (as the agent may learn it before any object arrives), then load:
	// LoadObject must fill the maps from it.
	d := New(nil)
	d.cfg = config{VIP: vip.As4(), NICIfindex: 42}
	d.lbSrcs = map[[4]byte]bool{lbIP.As4(): true}
	dest := podDest{Ifindex: 7, PodIP: podIP.As4()}
	copy(dest.PodMAC[:], podMAC)
	copy(dest.HostMAC[:], hostMAC)
	d.in = map[portKey]podDest{
		{Proto: ipprotoTCP, Port: be16(8080)}: dest,
		{Proto: ipprotoUDP, Port: be16(4433)}: dest,
	}
	d.out = map[outKey]bool{
		{PodIP: podIP.As4(), Proto: ipprotoTCP, Port: be16(8080)}: true,
		{PodIP: podIP.As4(), Proto: ipprotoUDP, Port: be16(4433)}: true,
	}
	// A local_ports relay target: the pod answers the node's relay from 9090.
	d.local = map[outKey]bool{
		{PodIP: podIP.As4(), Proto: ipprotoTCP, Port: be16(9090)}: true,
	}
	// The node's own addresses: local_ports replies may only go there.
	d.localAddrs = map[[4]byte]bool{nodeIP.As4(): true}
	// The pod's veth is the loopback device: BPF_PROG_TEST_RUN runs a frame on
	// it unless the context names another (runOn).
	d.podVeth = map[[4]byte]uint32{podIP.As4(): loIfindex}
	if err := d.LoadObject(objPath); err != nil {
		if errors.Is(err, os.ErrPermission) {
			cannotRun(t, "needs CAP_BPF: %v", err)
		}
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

func csum(b []byte, initial uint32) uint16 {
	sum := initial
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

func ipHeader(src, dst netip.Addr, proto byte, payloadLen int) []byte {
	h := make([]byte, 20)
	h[0] = 0x45
	binary.BigEndian.PutUint16(h[2:], uint16(20+payloadLen))
	h[8] = 64
	h[9] = proto
	s, d := src.As4(), dst.As4()
	copy(h[12:], s[:])
	copy(h[16:], d[:])
	binary.BigEndian.PutUint16(h[10:], csum(h, 0))
	return h
}

func pseudoSum(src, dst netip.Addr, l4len int) uint32 {
	return pseudoSumProto(src, dst, 6, l4len)
}

func pseudoSumProto(src, dst netip.Addr, proto byte, l4len int) uint32 {
	s, d := src.As4(), dst.As4()
	var sum uint32
	for _, b := range [][]byte{s[:], d[:]} {
		sum += uint32(binary.BigEndian.Uint16(b[0:])) + uint32(binary.BigEndian.Uint16(b[2:]))
	}
	return sum + uint32(proto) + uint32(l4len)
}

// udpDatagram builds a UDP header + payload. zeroCsum leaves the checksum 0
// ("not computed", legal for UDP over IPv4).
func udpDatagram(src, dst netip.Addr, sport, dport uint16, payload []byte, zeroCsum bool) []byte {
	u := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(u[0:], sport)
	binary.BigEndian.PutUint16(u[2:], dport)
	binary.BigEndian.PutUint16(u[4:], uint16(len(u)))
	copy(u[8:], payload)
	if !zeroCsum {
		c := csum(u, pseudoSumProto(src, dst, 17, len(u)))
		if c == 0 {
			c = 0xffff
		}
		binary.BigEndian.PutUint16(u[6:], c)
	}
	return u
}

func tcpSegment(src, dst netip.Addr, sport, dport uint16, payload []byte) []byte {
	return tcpSegmentFlags(src, dst, sport, dport, 0x02, payload) // SYN
}

func tcpSegmentFlags(src, dst netip.Addr, sport, dport uint16, flags byte, payload []byte) []byte {
	t := make([]byte, 20+len(payload))
	binary.BigEndian.PutUint16(t[0:], sport)
	binary.BigEndian.PutUint16(t[2:], dport)
	t[12] = 5 << 4
	t[13] = flags
	binary.BigEndian.PutUint16(t[14:], 65535)
	copy(t[20:], payload)
	binary.BigEndian.PutUint16(t[16:], csum(t, pseudoSum(src, dst, len(t))))
	return t
}

func eth(dst, src net.HardwareAddr) []byte {
	e := make([]byte, 14)
	copy(e[0:], dst)
	copy(e[6:], src)
	binary.BigEndian.PutUint16(e[12:], 0x0800)
	return e
}

// ipipFrame is what l4lb puts on the wire: outer IPv4 (lb -> node, proto 4)
// around the client's TCP segment to VIP:dport.
func ipipFrame(outerSrc netip.Addr, dport uint16) []byte {
	seg := tcpSegment(clientIP, vip, 40000, dport, []byte("hello"))
	inner := append(ipHeader(clientIP, vip, 6, len(seg)), seg...)
	outer := append(ipHeader(outerSrc, nodeIP, 4, len(inner)), inner...)
	// padded past the ETH_ZLEN minimum a real NIC would deliver
	return append(eth(nicMAC, hostMAC), outer...)
}

// ipipUDPFrame is ipipFrame with the client's UDP datagram to VIP:dport inside.
func ipipUDPFrame(outerSrc netip.Addr, dport uint16, zeroCsum bool) []byte {
	dg := udpDatagram(clientIP, vip, 40000, dport, []byte("hello"), zeroCsum)
	inner := append(ipHeader(clientIP, vip, 17, len(dg)), dg...)
	outer := append(ipHeader(outerSrc, nodeIP, 4, len(inner)), inner...)
	return append(eth(nicMAC, hostMAC), outer...)
}

// ipipFrameFrom is what l4lb sends for a client segment (TCP, flags) or datagram
// (UDP) from client:cport to VIP:dport.
func ipipFrameFrom(client netip.Addr, proto byte, cport, dport uint16, flags byte) []byte {
	var l4 []byte
	if proto == 17 {
		l4 = udpDatagram(client, vip, cport, dport, []byte("hello"), false)
	} else {
		l4 = tcpSegmentFlags(client, vip, cport, dport, flags, []byte("hello"))
	}
	inner := append(ipHeader(client, vip, proto, len(l4)), l4...)
	outer := append(ipHeader(lbIP, nodeIP, 4, len(inner)), inner...)
	return append(eth(nicMAC, hostMAC), outer...)
}

// steer runs a client packet through the ingress, which records its flow.
func steer(t *testing.T, d *Datapath, client netip.Addr, proto byte, cport, dport uint16) {
	t.Helper()
	if ret, _ := run(t, d.coll.Programs["netdp_ingress"], ipipFrameFrom(client, proto, cport, dport, 0x02)); ret != tcActRedirect {
		t.Fatalf("steer %v:%d -> VIP:%d: verdict %d, want TC_ACT_REDIRECT", client, cport, dport, ret)
	}
}

// podReply is what the pod sends from sport to dst:dport (TCP with flags, or UDP).
func podReply(dst netip.Addr, proto byte, sport, dport uint16, flags byte) []byte {
	var l4 []byte
	if proto == 17 {
		l4 = udpDatagram(podIP, dst, sport, dport, []byte("world"), false)
	} else {
		l4 = tcpSegmentFlags(podIP, dst, sport, dport, flags, []byte("world"))
	}
	return append(eth(hostMAC, podMAC), append(ipHeader(podIP, dst, proto, len(l4)), l4...)...)
}

func egress(t *testing.T, d *Datapath, in []byte) uint32 {
	t.Helper()
	ret, _ := run(t, d.coll.Programs["netdp_egress"], in)
	return ret
}

func run(t *testing.T, prog *ebpf.Program, in []byte) (uint32, []byte) {
	t.Helper()
	out := make([]byte, len(in)+64)
	ret, err := prog.Run(&ebpf.RunOptions{Data: in, DataOut: out})
	if err != nil {
		t.Fatalf("test run: %v", err)
	}
	return ret, out
}

// loIfindex is the loopback device, where BPF_PROG_TEST_RUN runs a frame by
// default.
const loIfindex = 1

// skbCtx is the head of struct __sk_buff up to ifindex, the ctx_in of
// BPF_PROG_TEST_RUN (the kernel zero-fills the rest). The kernel runs the frame
// on the device ifindex names (it must exist), so skb->ifindex reads it.
type skbCtx struct {
	Len, PktType, Mark, QueueMapping, Protocol uint32
	VlanPresent, VlanTCI, VlanProto, Priority  uint32
	IngressIfindex, Ifindex                    uint32
}

// runOn runs prog on in as if it arrived on the device ifindex.
func runOn(t *testing.T, prog *ebpf.Program, ifindex uint32, in []byte) uint32 {
	t.Helper()
	out := make([]byte, len(in)+64)
	ret, err := prog.Run(&ebpf.RunOptions{Data: in, DataOut: out, Context: skbCtx{IngressIfindex: ifindex, Ifindex: ifindex}})
	if err != nil {
		t.Fatalf("test run on ifindex %d: %v", ifindex, err)
	}
	return ret
}

// otherIfindex returns a device of this netns other than the loopback (the
// test container's eth0, say), standing for another pod's veth.
func otherIfindex(t *testing.T) uint32 {
	t.Helper()
	links, err := netlink.LinkList()
	if err != nil {
		cannotRun(t, "list links: %v", err)
	}
	for _, l := range links {
		if idx := l.Attrs().Index; idx != loIfindex {
			return uint32(idx)
		}
	}
	cannotRun(t, "no device but the loopback in this netns")
	return 0
}

func verifyIPv4AndTCP(t *testing.T, pkt []byte, wantSrc, wantDst netip.Addr) {
	t.Helper()
	ip := pkt[14:34]
	if got := netip.AddrFrom4([4]byte(ip[12:16])); got != wantSrc {
		t.Errorf("ip src = %v, want %v", got, wantSrc)
	}
	if got := netip.AddrFrom4([4]byte(ip[16:20])); got != wantDst {
		t.Errorf("ip dst = %v, want %v", got, wantDst)
	}
	if c := csum(ip, 0); c != 0 {
		t.Errorf("ipv4 checksum invalid (residue %#x)", c)
	}
	totalLen := int(binary.BigEndian.Uint16(ip[2:]))
	seg := pkt[34 : 14+totalLen]
	if c := csum(seg, pseudoSum(wantSrc, wantDst, len(seg))); c != 0 {
		t.Errorf("tcp checksum invalid (residue %#x)", c)
	}
}

func verifyIPv4AndUDP(t *testing.T, pkt []byte, wantSrc, wantDst netip.Addr, wantZeroCsum bool) {
	t.Helper()
	ip := pkt[14:34]
	if ip[9] != 17 {
		t.Fatalf("ip protocol = %d, want 17", ip[9])
	}
	if got := netip.AddrFrom4([4]byte(ip[12:16])); got != wantSrc {
		t.Errorf("ip src = %v, want %v", got, wantSrc)
	}
	if got := netip.AddrFrom4([4]byte(ip[16:20])); got != wantDst {
		t.Errorf("ip dst = %v, want %v", got, wantDst)
	}
	if c := csum(ip, 0); c != 0 {
		t.Errorf("ipv4 checksum invalid (residue %#x)", c)
	}
	totalLen := int(binary.BigEndian.Uint16(ip[2:]))
	dg := pkt[34 : 14+totalLen]
	if got := int(binary.BigEndian.Uint16(dg[4:])); got != len(dg) {
		t.Errorf("udp length = %d, want %d", got, len(dg))
	}
	field := binary.BigEndian.Uint16(dg[6:])
	if wantZeroCsum {
		if field != 0 {
			t.Errorf("udp checksum = %#x, want 0 (left uncomputed)", field)
		}
		return
	}
	if field == 0 {
		t.Error("udp checksum became 0 (would mean uncomputed)")
	}
	if c := csum(dg, pseudoSumProto(wantSrc, wantDst, 17, len(dg))); c != 0 {
		t.Errorf("udp checksum invalid (residue %#x)", c)
	}
}

func counter(t *testing.T, d *Datapath, name string) uint64 {
	t.Helper()
	c, err := d.Counters()
	if err != nil {
		t.Fatal(err)
	}
	return c[name]
}

func TestIngressDecapsAndSteers(t *testing.T) {
	d := loadForTest(t)
	in := ipipFrame(lbIP, 8080)
	ret, out := run(t, d.coll.Programs["netdp_ingress"], in)
	if ret != tcActRedirect {
		t.Fatalf("verdict %d, want TC_ACT_REDIRECT", ret)
	}
	pkt := out[:len(in)-20]
	if got := net.HardwareAddr(pkt[0:6]); got.String() != podMAC.String() {
		t.Errorf("eth dst = %v, want pod MAC %v", got, podMAC)
	}
	if got := net.HardwareAddr(pkt[6:12]); got.String() != hostMAC.String() {
		t.Errorf("eth src = %v, want host veth MAC %v", got, hostMAC)
	}
	if pkt[14+9] != 6 {
		t.Fatalf("outer header not stripped: protocol %d at the IP slot", pkt[14+9])
	}
	verifyIPv4AndTCP(t, pkt, clientIP, podIP)
	if string(pkt[len(pkt)-5:]) != "hello" {
		t.Errorf("payload corrupted: %q", pkt[len(pkt)-5:])
	}
	if n := counter(t, d, "in_steered"); n != 1 {
		t.Errorf("in_steered = %d", n)
	}
}

func TestIngressLeavesForeignIPIPAlone(t *testing.T) {
	d := loadForTest(t)
	in := ipipFrame(netip.MustParseAddr("10.5.0.99"), 8080) // not an l4lb front
	ret, out := run(t, d.coll.Programs["netdp_ingress"], in)
	if ret != tcActOK {
		t.Fatalf("verdict %d, want TC_ACT_OK", ret)
	}
	if string(out[:len(in)]) != string(in) {
		t.Error("packet modified although it was passed through")
	}
	if n := counter(t, d, "in_not_lb_src"); n != 1 {
		t.Errorf("in_not_lb_src = %d", n)
	}
}

func TestIngressPassesUnownedPort(t *testing.T) {
	d := loadForTest(t)
	ret, _ := run(t, d.coll.Programs["netdp_ingress"], ipipFrame(lbIP, 80)) // popcache's port
	if ret != tcActOK {
		t.Fatalf("verdict %d, want TC_ACT_OK (left to popcache's kernel decap)", ret)
	}
	if n := counter(t, d, "in_no_port"); n != 1 {
		t.Errorf("in_no_port = %d", n)
	}
}

func TestEgressSNATsReply(t *testing.T) {
	d := loadForTest(t)
	steer(t, d, clientIP, 6, 40000, 8080)
	in := podReply(clientIP, 6, 8080, 40000, 0x12) // SYN-ACK
	ret, out := run(t, d.coll.Programs["netdp_egress"], in)
	if ret != tcActRedirect {
		t.Fatalf("verdict %d, want TC_ACT_REDIRECT", ret)
	}
	verifyIPv4AndTCP(t, out[:len(in)], vip, clientIP)
	if n := counter(t, d, "out_snat"); n != 1 {
		t.Errorf("out_snat = %d", n)
	}
}

func TestEgressDropsUndeclaredSourcePort(t *testing.T) {
	d := loadForTest(t)
	seg := tcpSegment(podIP, clientIP, 5555, 40000, nil) // not a declared port
	in := append(eth(hostMAC, podMAC), append(ipHeader(podIP, clientIP, 6, len(seg)), seg...)...)
	if ret, _ := run(t, d.coll.Programs["netdp_egress"], in); ret != tcActShot {
		t.Fatalf("verdict %d, want TC_ACT_SHOT (a pod starts nothing on its own)", ret)
	}
	if n := counter(t, d, "out_denied"); n != 1 {
		t.Errorf("out_denied = %d", n)
	}
}

func TestReloadRefillsMapsAndResetsCounters(t *testing.T) {
	d := loadForTest(t)
	if ret, _ := run(t, d.coll.Programs["netdp_ingress"], ipipFrame(lbIP, 8080)); ret != tcActRedirect {
		t.Fatalf("before reload: verdict %d", ret)
	}
	first := d.coll
	if err := d.LoadObject(objPath); err != nil {
		t.Fatal(err)
	}
	if d.coll == first {
		t.Fatal("LoadObject did not replace the collection")
	}
	if ok, obj := d.Loaded(); !ok || obj != objPath {
		t.Fatalf("Loaded() = %v, %q", ok, obj)
	}
	// The new object's maps came from the kept state: steering still works.
	ret, out := run(t, d.coll.Programs["netdp_ingress"], ipipFrame(lbIP, 8080))
	if ret != tcActRedirect {
		t.Fatalf("after reload: verdict %d, want TC_ACT_REDIRECT", ret)
	}
	verifyIPv4AndTCP(t, out[:len(ipipFrame(lbIP, 8080))-20], clientIP, podIP)
	if n := counter(t, d, "in_steered"); n != 1 {
		t.Errorf("in_steered after reload = %d, want 1 (counters restart with the object)", n)
	}
}

func TestStateBeforeLoadIsKept(t *testing.T) {
	d := New(nil)
	if err := d.SetVIP(vip); err != nil {
		t.Fatal(err)
	}
	if err := d.SetLBSources([]netip.Addr{lbIP}); err != nil {
		t.Fatal(err)
	}
	if ok, _ := d.Loaded(); ok {
		t.Fatal("nothing loaded yet")
	}
	c, err := d.Counters()
	if err != nil || c["in_steered"] != 0 {
		t.Fatalf("counters without an object = %v, %v", c, err)
	}
	if d.cfg.VIP != vip.As4() || !d.lbSrcs[lbIP.As4()] {
		t.Fatal("state set before load was not recorded")
	}
}

func TestProtoNumber(t *testing.T) {
	for p, want := range map[string]uint8{"tcp": 6, "udp": 17} {
		if got, err := protoNumber(p); err != nil || got != want {
			t.Errorf("protoNumber(%q) = %d, %v; want %d", p, got, err, want)
		}
	}
	if _, err := protoNumber("sctp"); err == nil {
		t.Error("protoNumber(sctp) accepted")
	}
}

// Same number, different protocol: two ports, so two pods may own them.
// Same number and protocol twice: the second claim is refused.
func TestClaimPortsKeysByProto(t *testing.T) {
	podA, podB := netip.MustParseAddr("10.200.0.2"), netip.MustParseAddr("10.200.0.3")
	in := map[portKey]podDest{}
	out := map[outKey]bool{}
	owner := map[portKey]string{}
	if errs := claimPorts(in, out, owner, "a", podDest{PodIP: podA.As4()}, []workload.Port{{Proto: "tcp", Port: 8080}}); len(errs) != 0 {
		t.Fatal(errs)
	}
	if errs := claimPorts(in, out, owner, "b", podDest{PodIP: podB.As4()}, []workload.Port{{Proto: "udp", Port: 8080}}); len(errs) != 0 {
		t.Fatalf("udp:8080 refused while tcp:8080 is owned: %v", errs)
	}
	if errs := claimPorts(in, out, owner, "c", podDest{PodIP: podB.As4()}, []workload.Port{{Proto: "tcp", Port: 8080}}); len(errs) != 1 {
		t.Fatalf("second tcp:8080 claim: errs %v, want 1", errs)
	}
	if in[portKey{Proto: ipprotoTCP, Port: be16(8080)}].PodIP != podA.As4() ||
		in[portKey{Proto: ipprotoUDP, Port: be16(8080)}].PodIP != podB.As4() {
		t.Fatalf("in = %+v", in)
	}
	if !out[outKey{PodIP: podA.As4(), Proto: ipprotoTCP, Port: be16(8080)}] ||
		!out[outKey{PodIP: podB.As4(), Proto: ipprotoUDP, Port: be16(8080)}] || len(out) != 2 {
		t.Fatalf("out = %+v", out)
	}

	d := New(nil)
	d.in = in
	ports, _ := d.Ports()
	if len(ports) != 2 || ports[0] != "tcp:8080->10.200.0.2" || ports[1] != "udp:8080->10.200.0.3" {
		t.Fatalf("Ports() = %q", ports)
	}
}

func TestIngressSteersUDP(t *testing.T) {
	d := loadForTest(t)
	in := ipipUDPFrame(lbIP, 4433, false)
	ret, out := run(t, d.coll.Programs["netdp_ingress"], in)
	if ret != tcActRedirect {
		t.Fatalf("verdict %d, want TC_ACT_REDIRECT", ret)
	}
	pkt := out[:len(in)-20]
	if got := net.HardwareAddr(pkt[0:6]); got.String() != podMAC.String() {
		t.Errorf("eth dst = %v, want pod MAC %v", got, podMAC)
	}
	if got := net.HardwareAddr(pkt[6:12]); got.String() != hostMAC.String() {
		t.Errorf("eth src = %v, want host veth MAC %v", got, hostMAC)
	}
	verifyIPv4AndUDP(t, pkt, clientIP, podIP, false)
	if string(pkt[len(pkt)-5:]) != "hello" {
		t.Errorf("payload corrupted: %q", pkt[len(pkt)-5:])
	}
	if n := counter(t, d, "in_steered"); n != 1 {
		t.Errorf("in_steered = %d", n)
	}
}

func TestIngressUDPZeroChecksumStaysZero(t *testing.T) {
	d := loadForTest(t)
	in := ipipUDPFrame(lbIP, 4433, true)
	ret, out := run(t, d.coll.Programs["netdp_ingress"], in)
	if ret != tcActRedirect {
		t.Fatalf("verdict %d, want TC_ACT_REDIRECT", ret)
	}
	verifyIPv4AndUDP(t, out[:len(in)-20], clientIP, podIP, true)
}

func TestIngressUDPNotMatchedByTCPEntry(t *testing.T) {
	d := loadForTest(t)
	in := ipipUDPFrame(lbIP, 8080, false) // 8080 is owned as tcp only
	ret, out := run(t, d.coll.Programs["netdp_ingress"], in)
	if ret != tcActOK {
		t.Fatalf("verdict %d, want TC_ACT_OK", ret)
	}
	if string(out[:len(in)]) != string(in) {
		t.Error("packet modified although it was passed through")
	}
	if n := counter(t, d, "in_no_port"); n != 1 {
		t.Errorf("in_no_port = %d", n)
	}
}

func TestEgressSNATsUDPReply(t *testing.T) {
	d := loadForTest(t)
	steer(t, d, clientIP, 17, 40000, 4433)
	dg := udpDatagram(podIP, clientIP, 4433, 40000, []byte("world"), false)
	in := append(eth(hostMAC, podMAC), append(ipHeader(podIP, clientIP, 17, len(dg)), dg...)...)
	ret, out := run(t, d.coll.Programs["netdp_egress"], in)
	if ret != tcActRedirect {
		t.Fatalf("verdict %d, want TC_ACT_REDIRECT", ret)
	}
	verifyIPv4AndUDP(t, out[:len(in)], vip, clientIP, false)
	if n := counter(t, d, "out_snat"); n != 1 {
		t.Errorf("out_snat = %d", n)
	}
}

func TestEgressUDPZeroChecksumStaysZero(t *testing.T) {
	d := loadForTest(t)
	steer(t, d, clientIP, 17, 40000, 4433)
	dg := udpDatagram(podIP, clientIP, 4433, 40000, []byte("world"), true)
	in := append(eth(hostMAC, podMAC), append(ipHeader(podIP, clientIP, 17, len(dg)), dg...)...)
	ret, out := run(t, d.coll.Programs["netdp_egress"], in)
	if ret != tcActRedirect {
		t.Fatalf("verdict %d, want TC_ACT_REDIRECT", ret)
	}
	verifyIPv4AndUDP(t, out[:len(in)], vip, clientIP, true)
}

func TestEgressDropsUDPUndeclaredPort(t *testing.T) {
	d := loadForTest(t)
	dg := udpDatagram(podIP, clientIP, 5555, 40000, nil, false)
	in := append(eth(hostMAC, podMAC), append(ipHeader(podIP, clientIP, 17, len(dg)), dg...)...)
	if ret, _ := run(t, d.coll.Programs["netdp_egress"], in); ret != tcActShot {
		t.Fatalf("verdict %d, want TC_ACT_SHOT", ret)
	}
}

const tcActShot = 2

// ethType is an Ethernet header with an arbitrary EtherType.
func ethType(dst, src net.HardwareAddr, typ uint16) []byte {
	e := eth(dst, src)
	binary.BigEndian.PutUint16(e[12:], typ)
	return e
}

func TestEgressPassesLocalReply(t *testing.T) {
	d := loadForTest(t)
	seg := tcpSegmentFlags(podIP, nodeIP, 9090, 41000, 0x12, []byte("hi")) // SYN-ACK
	in := append(eth(hostMAC, podMAC), append(ipHeader(podIP, nodeIP, 6, len(seg)), seg...)...)
	ret, out := run(t, d.coll.Programs["netdp_egress"], in)
	if ret != tcActOK {
		t.Fatalf("verdict %d, want TC_ACT_OK", ret)
	}
	if !bytes.Equal(out[:len(in)], in) {
		t.Fatal("local reply was rewritten")
	}
	if n := counter(t, d, "out_local"); n != 1 {
		t.Errorf("out_local = %d", n)
	}
}

func TestEgressDropsUDPToLocalPort(t *testing.T) {
	d := loadForTest(t)
	dg := udpDatagram(podIP, nodeIP, 9090, 41000, []byte("hi"), false)
	in := append(eth(hostMAC, podMAC), append(ipHeader(podIP, nodeIP, 17, len(dg)), dg...)...)
	if ret, _ := run(t, d.coll.Programs["netdp_egress"], in); ret != tcActShot {
		t.Fatalf("verdict %d, want TC_ACT_SHOT (local_ports are tcp only)", ret)
	}
}

func TestEgressDropsICMP(t *testing.T) {
	d := loadForTest(t)
	icmp := []byte{8, 0, 0xf7, 0xff, 0, 0, 0, 0} // echo request
	in := append(eth(hostMAC, podMAC), append(ipHeader(podIP, nodeIP, 1, len(icmp)), icmp...)...)
	if ret, _ := run(t, d.coll.Programs["netdp_egress"], in); ret != tcActShot {
		t.Fatalf("verdict %d, want TC_ACT_SHOT", ret)
	}
	if n := counter(t, d, "out_denied"); n != 1 {
		t.Errorf("out_denied = %d", n)
	}
}

func TestEgressDropsIPv6(t *testing.T) {
	d := loadForTest(t)
	in := append(ethType(hostMAC, podMAC, 0x86dd), make([]byte, 60)...)
	in[14] = 0x60 // version 6
	if ret, _ := run(t, d.coll.Programs["netdp_egress"], in); ret != tcActShot {
		t.Fatalf("verdict %d, want TC_ACT_SHOT", ret)
	}
}

func TestEgressPassesARP(t *testing.T) {
	d := loadForTest(t)
	in := append(ethType(hostMAC, podMAC, 0x0806), make([]byte, 28)...)
	if ret, _ := run(t, d.coll.Programs["netdp_egress"], in); ret != tcActOK {
		t.Fatalf("verdict %d, want TC_ACT_OK (the node resolves the pod's MAC)", ret)
	}
}

func TestReloadRefillsLocalOut(t *testing.T) {
	d := loadForTest(t)
	if err := d.LoadObject(objPath); err != nil {
		t.Fatal(err)
	}
	seg := tcpSegmentFlags(podIP, nodeIP, 9090, 41000, 0x10, nil) // ACK
	in := append(eth(hostMAC, podMAC), append(ipHeader(podIP, nodeIP, 6, len(seg)), seg...)...)
	if ret, _ := run(t, d.coll.Programs["netdp_egress"], in); ret != tcActOK {
		t.Fatalf("after reload: verdict %d, want TC_ACT_OK", ret)
	}
}

func TestSetEndpointsFillsLocalOut(t *testing.T) {
	d := New(nil)
	err := d.SetEndpoints([]workload.Endpoint{{
		Name: "llm", SandboxID: strings.Repeat("ab", 32), PodIP: podIP,
		LocalPorts: []workload.LocalPort{{HostPort: 8090, ContainerPort: 8080}},
	}})
	if err == nil {
		t.Fatal("want an error: the sandbox's host veth does not exist here")
	}
	// The veth is missing, so the endpoint is skipped as a whole (as for VIP ports).
	if len(d.local) != 0 {
		t.Fatalf("local = %v, want empty for a skipped endpoint", d.local)
	}
}

func TestLocalReadyNeedsObjectAndVeth(t *testing.T) {
	sb := strings.Repeat("cd", 32)
	if err := New(nil).LocalReady(sb); err == nil {
		t.Fatal("ready without an object")
	}
	d := loadForTest(t)
	if err := d.LocalReady(sb); err == nil {
		t.Fatal("ready although the sandbox's veth has no egress attached")
	}
}

func TestOldObjectWithoutLocalOut(t *testing.T) {
	d := loadForTest(t)
	delete(d.coll.Maps, "netdp_local_out") // an object built before local_ports
	if err := d.LocalReady(strings.Repeat("cd", 32)); err == nil || !strings.Contains(err.Error(), "netdp_local_out") {
		t.Fatalf("LocalReady = %v, want an error naming netdp_local_out", err)
	}
	if ret, _ := run(t, d.coll.Programs["netdp_ingress"], ipipFrame(lbIP, 8080)); ret != tcActRedirect {
		t.Fatalf("VIP steering broke on an old object: verdict %d", ret)
	}
	if err := d.SetEndpoints(nil); err != nil {
		t.Fatalf("SetEndpoints on an old object: %v", err)
	}
}

func TestCountersOnOldObject(t *testing.T) {
	d := loadForTest(t)
	// An object built before out_local/out_denied has a 6-entry counter array.
	old, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.PerCPUArray, KeySize: 4, ValueSize: 8, MaxEntries: 6})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { old.Close() })
	d.coll.Maps["netdp_counters"] = old
	c, err := d.Counters()
	if err != nil {
		t.Fatalf("Counters on an old object: %v", err)
	}
	if c["out_local"] != 0 || c["out_denied"] != 0 {
		t.Fatalf("counters the object lacks = %v, want 0", c)
	}
	if _, err := d.Metrics(); err != nil {
		t.Fatalf("Metrics on an old object: %v", err)
	}
}

func TestEgressDropsSYNFromLocalPort(t *testing.T) {
	d := loadForTest(t)
	// A pure SYN is never a reply: a pod process bound to the declared port must
	// not open connections from it.
	seg := tcpSegmentFlags(podIP, nodeIP, 9090, 22, 0x02, nil)
	in := append(eth(hostMAC, podMAC), append(ipHeader(podIP, nodeIP, 6, len(seg)), seg...)...)
	if ret, _ := run(t, d.coll.Programs["netdp_egress"], in); ret != tcActShot {
		t.Fatalf("verdict %d, want TC_ACT_SHOT", ret)
	}
	if n := counter(t, d, "out_denied"); n != 1 {
		t.Errorf("out_denied = %d", n)
	}
}

func TestFencedVethsIncludeEveryPodVeth(t *testing.T) {
	links := []netlink.Link{
		&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "ksc0123456789ab", Index: 11}},
		&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "kscba9876543210", Index: 12}},
		&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "veth1234", Index: 13}},
		&netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: "eth0", Index: 2}},
	}
	// The engine only knows one pod right now (say a status read failed for the
	// other): the other pod's veth must stay fenced all the same.
	got := fencedVeths(map[string]int{"ksc0123456789ab": 11}, links)
	want := map[string]int{"ksc0123456789ab": 11, "kscba9876543210": 12}
	if len(got) != len(want) || got["ksc0123456789ab"] != 11 || got["kscba9876543210"] != 12 {
		t.Fatalf("fenced %v, want %v", got, want)
	}
}

func TestEgressDropsLocalReplyToForeignAddress(t *testing.T) {
	d := loadForTest(t)
	// A SYN-ACK from the declared port to an address that is not the node's: a
	// LAN client reaching the pod through the node's forwarding. Must not leave.
	seg := tcpSegmentFlags(podIP, clientIP, 9090, 41000, 0x12, nil)
	in := append(eth(hostMAC, podMAC), append(ipHeader(podIP, clientIP, 6, len(seg)), seg...)...)
	if ret, _ := run(t, d.coll.Programs["netdp_egress"], in); ret != tcActShot {
		t.Fatalf("verdict %d, want TC_ACT_SHOT", ret)
	}
}

func TestSetLocalAddrsIPv4Only(t *testing.T) {
	d := New(nil)
	if err := d.SetLocalAddrs([]netip.Addr{nodeIP, netip.MustParseAddr("fe80::1"), netip.MustParseAddr("127.0.0.1")}); err != nil {
		t.Fatal(err)
	}
	if len(d.localAddrs) != 2 || !d.localAddrs[nodeIP.As4()] || !d.localAddrs[netip.MustParseAddr("127.0.0.1").As4()] {
		t.Fatalf("localAddrs = %v", d.localAddrs)
	}
	if d.localAddrs6 != nil {
		t.Fatalf("localAddrs6 = %v", d.localAddrs6)
	}
}

// A pure SYN from a VIP port is never a reply, even to a client that has a flow:
// a process bound to the port must not open connections from the VIP.
func TestEgressDropsSYNFromVIPPort(t *testing.T) {
	d := loadForTest(t)
	steer(t, d, clientIP, 6, 40000, 8080)
	if ret := egress(t, d, podReply(clientIP, 6, 8080, 40000, 0x02)); ret != tcActShot {
		t.Fatalf("verdict %d, want TC_ACT_SHOT", ret)
	}
	if ret := egress(t, d, podReply(netip.MustParseAddr("198.51.100.7"), 6, 8080, 443, 0x02)); ret != tcActShot {
		t.Fatalf("SYN to an arbitrary address: verdict %d, want TC_ACT_SHOT", ret)
	}
	if n := counter(t, d, "out_denied"); n != 2 {
		t.Errorf("out_denied = %d, want 2", n)
	}
	if n := counter(t, d, "out_snat"); n != 0 {
		t.Errorf("out_snat = %d, want 0", n)
	}
}

// From a declared port, to a destination the ingress never steered in: dropped,
// for TCP (not a SYN) and for UDP alike.
func TestEgressDropsVIPPortTrafficWithoutFlow(t *testing.T) {
	d := loadForTest(t)
	other := netip.MustParseAddr("198.51.100.7")
	for _, tc := range []struct {
		name  string
		proto byte
		sport uint16
	}{{"tcp ack", 6, 8080}, {"udp", 17, 4433}} {
		if ret := egress(t, d, podReply(other, tc.proto, tc.sport, 53, 0x10)); ret != tcActShot {
			t.Errorf("%s: verdict %d, want TC_ACT_SHOT", tc.name, ret)
		}
	}
	if n := counter(t, d, "out_no_flow"); n != 2 {
		t.Errorf("out_no_flow = %d, want 2", n)
	}
	if n := counter(t, d, "out_snat"); n != 0 {
		t.Errorf("out_snat = %d, want 0", n)
	}
}

// The flow is the client's exact address and port, and the protocol: a steered
// client does not open the pod's way to its other ports, nor UDP to it.
func TestEgressFlowIsExact(t *testing.T) {
	d := loadForTest(t)
	steer(t, d, clientIP, 6, 40000, 8080)
	steer(t, d, clientIP, 17, 40000, 4433)
	if ret := egress(t, d, podReply(clientIP, 6, 8080, 40001, 0x10)); ret != tcActShot {
		t.Errorf("tcp to another client port: verdict %d, want TC_ACT_SHOT", ret)
	}
	if ret := egress(t, d, podReply(netip.MustParseAddr("10.5.0.6"), 6, 8080, 40000, 0x10)); ret != tcActShot {
		t.Errorf("tcp to another address: verdict %d, want TC_ACT_SHOT", ret)
	}
	if ret := egress(t, d, podReply(clientIP, 17, 4433, 40001, 0)); ret != tcActShot {
		t.Errorf("udp to another client port: verdict %d, want TC_ACT_SHOT", ret)
	}
	if n := counter(t, d, "out_no_flow"); n != 3 {
		t.Errorf("out_no_flow = %d, want 3", n)
	}
	// The steered flows themselves still pass.
	if ret := egress(t, d, podReply(clientIP, 6, 8080, 40000, 0x10)); ret != tcActRedirect {
		t.Errorf("tcp reply: verdict %d, want TC_ACT_REDIRECT", ret)
	}
	if ret := egress(t, d, podReply(clientIP, 17, 4433, 40000, 0)); ret != tcActRedirect {
		t.Errorf("udp reply: verdict %d, want TC_ACT_REDIRECT", ret)
	}
}

// flowKey mirrors struct flow_key.
type flowKey struct {
	ClientIP   [4]byte
	PodIP      [4]byte
	ClientPort [2]byte
	Port       [2]byte
	Proto      uint8
	Pad        [3]byte
}

func flowOf(client netip.Addr, proto uint8, cport, port uint16) flowKey {
	return flowKey{ClientIP: client.As4(), PodIP: podIP.As4(), ClientPort: be16(cport), Port: be16(port), Proto: proto}
}

// An expired flow passes nothing until the client sends again.
func TestEgressDropsExpiredFlow(t *testing.T) {
	d := loadForTest(t)
	if err := d.setFlowTimeouts(20*time.Millisecond, 20*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	steer(t, d, clientIP, 6, 40000, 8080)
	steer(t, d, clientIP, 17, 40000, 4433)
	time.Sleep(100 * time.Millisecond)
	if ret := egress(t, d, podReply(clientIP, 6, 8080, 40000, 0x10)); ret != tcActShot {
		t.Errorf("tcp after expiry: verdict %d, want TC_ACT_SHOT", ret)
	}
	if ret := egress(t, d, podReply(clientIP, 17, 4433, 40000, 0)); ret != tcActShot {
		t.Errorf("udp after expiry: verdict %d, want TC_ACT_SHOT", ret)
	}
	if n := counter(t, d, "out_no_flow"); n != 2 {
		t.Errorf("out_no_flow = %d, want 2", n)
	}
}

// The client's next packet refreshes a stale entry in place (not a new insert),
// with the timeout unchanged.
func TestIngressRefreshesStaleFlow(t *testing.T) {
	d := loadForTest(t)
	if err := d.setFlowTimeouts(time.Minute, time.Minute); err != nil {
		t.Fatal(err)
	}
	flows := d.coll.Maps["netdp_flows"]
	for _, k := range []flowKey{flowOf(clientIP, 6, 40000, 8080), flowOf(clientIP, 17, 40000, 4433)} {
		if err := flows.Put(k, uint64(1)); err != nil { // last seen: just after boot
			t.Fatal(err)
		}
	}
	if ret := egress(t, d, podReply(clientIP, 6, 8080, 40000, 0x10)); ret != tcActShot {
		t.Fatalf("tcp with a stale flow: verdict %d, want TC_ACT_SHOT", ret)
	}
	// An ACK, not steer's SYN: a SYN would go to the half-open table instead.
	if ret, _ := run(t, d.coll.Programs["netdp_ingress"], ipipFrameFrom(clientIP, 6, 40000, 8080, 0x10)); ret != tcActRedirect {
		t.Fatalf("client ACK: verdict %d", ret)
	}
	steer(t, d, clientIP, 17, 40000, 4433)
	var seen uint64
	if err := flows.Lookup(flowOf(clientIP, 6, 40000, 8080), &seen); err != nil || seen == 1 {
		t.Fatalf("tcp flow not refreshed in place: %d, %v", seen, err)
	}
	if ret := egress(t, d, podReply(clientIP, 6, 8080, 40000, 0x10)); ret != tcActRedirect {
		t.Errorf("tcp after the client sent again: verdict %d, want TC_ACT_REDIRECT", ret)
	}
	if ret := egress(t, d, podReply(clientIP, 17, 4433, 40000, 0)); ret != tcActRedirect {
		t.Errorf("udp after the client sent again: verdict %d, want TC_ACT_REDIRECT", ret)
	}
}

// What the pod sends does not keep its flow alive: only the client does.
func TestEgressDoesNotRefreshFlow(t *testing.T) {
	d := loadForTest(t)
	if err := d.setFlowTimeouts(time.Second, time.Second); err != nil {
		t.Fatal(err)
	}
	steer(t, d, clientIP, 17, 40000, 4433)
	time.Sleep(200 * time.Millisecond)
	if ret := egress(t, d, podReply(clientIP, 17, 4433, 40000, 0)); ret != tcActRedirect {
		t.Fatalf("within the timeout: verdict %d, want TC_ACT_REDIRECT", ret)
	}
	time.Sleep(1200 * time.Millisecond)
	if ret := egress(t, d, podReply(clientIP, 17, 4433, 40000, 0)); ret != tcActShot {
		t.Fatalf("past the timeout since the client's packet: verdict %d, want TC_ACT_SHOT", ret)
	}
}

// QUIC connection migration (and NAT rebinding): the client's packet from its
// new address reaches the ingress before the server answers there, so the new
// path has a flow; the old path keeps its own until it expires.
func TestEgressFollowsMigratedClient(t *testing.T) {
	d := loadForTest(t)
	moved := netip.MustParseAddr("198.51.100.20")
	steer(t, d, clientIP, 17, 40000, 4433)
	if ret := egress(t, d, podReply(moved, 17, 4433, 50000, 0)); ret != tcActShot {
		t.Fatalf("new path before the client used it: verdict %d, want TC_ACT_SHOT", ret)
	}
	steer(t, d, moved, 17, 50000, 4433)
	if ret := egress(t, d, podReply(moved, 17, 4433, 50000, 0)); ret != tcActRedirect {
		t.Errorf("new path: verdict %d, want TC_ACT_REDIRECT", ret)
	}
	if ret := egress(t, d, podReply(clientIP, 17, 4433, 40000, 0)); ret != tcActRedirect {
		t.Errorf("old path: verdict %d, want TC_ACT_REDIRECT", ret)
	}
}

// A swap to a new object keeps the flow table: a server that answers after the
// swap without hearing from the client first still gets through.
func TestReloadKeepsFlows(t *testing.T) {
	d := loadForTest(t)
	steer(t, d, clientIP, 6, 40000, 8080) // SYN: half-open table
	if ret, _ := run(t, d.coll.Programs["netdp_ingress"], ipipFrameFrom(clientIP, 6, 40001, 8080, 0x10)); ret != tcActRedirect {
		t.Fatalf("steer ACK: verdict %d", ret) // ACK: main table
	}
	if err := d.LoadObject(objPath); err != nil {
		t.Fatal(err)
	}
	if ret := egress(t, d, podReply(clientIP, 6, 8080, 40000, 0x12)); ret != tcActRedirect {
		t.Fatalf("SYN-ACK after reload: verdict %d, want TC_ACT_REDIRECT (half-open table carried over)", ret)
	}
	if ret := egress(t, d, podReply(clientIP, 6, 8080, 40001, 0x10)); ret != tcActRedirect {
		t.Fatalf("after reload: verdict %d, want TC_ACT_REDIRECT (flow carried over)", ret)
	}
}

// An unfilled timeout (0) passes no reply: the agent writes the defaults at load.
func TestFlowTimeoutsWrittenAtLoad(t *testing.T) {
	d := loadForTest(t)
	var fc flowCfg
	if err := d.coll.Maps["netdp_flow_cfg"].Lookup(uint32(0), &fc); err != nil {
		t.Fatal(err)
	}
	if fc != defaultFlowCfg {
		t.Fatalf("netdp_flow_cfg = %+v, want %+v", fc, defaultFlowCfg)
	}
	if err := d.coll.Maps["netdp_flow_cfg"].Put(uint32(0), flowCfg{}); err != nil {
		t.Fatal(err)
	}
	steer(t, d, clientIP, 6, 40000, 8080)
	if ret := egress(t, d, podReply(clientIP, 6, 8080, 40000, 0x10)); ret != tcActShot {
		t.Fatalf("with a zero timeout: verdict %d, want TC_ACT_SHOT", ret)
	}
}

// A pure SYN goes to the half-open table, which answers the handshake; the
// client's ACK moves the flow to the main table. A SYN flood thus evicts only
// half-open entries.
func TestHandshakeUsesHalfOpenTable(t *testing.T) {
	d := loadForTest(t)
	k := flowOf(clientIP, 6, 40000, 8080)
	var seen uint64
	steer(t, d, clientIP, 6, 40000, 8080) // SYN
	if err := d.coll.Maps["netdp_flows_syn"].Lookup(k, &seen); err != nil {
		t.Fatalf("SYN not in netdp_flows_syn: %v", err)
	}
	if err := d.coll.Maps["netdp_flows"].Lookup(k, &seen); err == nil {
		t.Fatal("SYN recorded in netdp_flows")
	}
	if ret := egress(t, d, podReply(clientIP, 6, 8080, 40000, 0x12)); ret != tcActRedirect {
		t.Fatalf("SYN-ACK: verdict %d, want TC_ACT_REDIRECT", ret)
	}
	if ret, _ := run(t, d.coll.Programs["netdp_ingress"], ipipFrameFrom(clientIP, 6, 40000, 8080, 0x10)); ret != tcActRedirect {
		t.Fatalf("client ACK: verdict %d", ret)
	}
	if err := d.coll.Maps["netdp_flows"].Lookup(k, &seen); err != nil {
		t.Fatalf("ACK not in netdp_flows: %v", err)
	}
	// Evicting the half-open entry (as a SYN flood would) leaves the flow open.
	if err := d.coll.Maps["netdp_flows_syn"].Delete(k); err != nil {
		t.Fatal(err)
	}
	if ret := egress(t, d, podReply(clientIP, 6, 8080, 40000, 0x10)); ret != tcActRedirect {
		t.Fatalf("established reply: verdict %d, want TC_ACT_REDIRECT", ret)
	}
	// UDP never uses the half-open table.
	steer(t, d, clientIP, 17, 40000, 4433)
	if err := d.coll.Maps["netdp_flows_syn"].Lookup(flowOf(clientIP, 17, 40000, 4433), &seen); err == nil {
		t.Fatal("UDP recorded in netdp_flows_syn")
	}
}

// Unload (no dp_object declares slot netdp any more) must not open the pods'
// egress: the fence that replaces the object drops a reply the object would have
// sent, a local_ports reply and everything else but ARP, and nothing is steered.
func TestUnloadFencesEgress(t *testing.T) {
	d := loadForTest(t)
	steer(t, d, clientIP, 6, 40000, 8080)
	reply := podReply(clientIP, 6, 8080, 40000, 0x10)
	if ret := egress(t, d, reply); ret != tcActRedirect {
		t.Fatalf("before unload: verdict %d, want TC_ACT_REDIRECT", ret)
	}
	if err := d.Unload(); err != nil {
		t.Fatal(err)
	}
	if ok, obj := d.Loaded(); ok || obj != "" {
		t.Fatalf("Loaded() = %v, %q after Unload, want false", ok, obj)
	}
	if !d.Fenced() || d.fence == nil {
		t.Fatal("no fence after Unload")
	}
	seg := tcpSegmentFlags(podIP, nodeIP, 9090, 41000, 0x10, nil)
	local := append(eth(hostMAC, podMAC), append(ipHeader(podIP, nodeIP, 6, len(seg)), seg...)...)
	for name, in := range map[string][]byte{
		"VIP reply":         reply,
		"UDP VIP reply":     podReply(clientIP, 17, 4433, 40000, 0),
		"local_ports reply": local,
		"IPv6":              append(ethType(hostMAC, podMAC, 0x86dd), make([]byte, 60)...),
	} {
		if ret, _ := run(t, d.fence, in); ret != tcActShot {
			t.Errorf("%s through the fence: verdict %d, want TC_ACT_SHOT", name, ret)
		}
	}
	if ret, _ := run(t, d.fence, append(ethType(hostMAC, podMAC, 0x0806), make([]byte, 28)...)); ret != tcActOK {
		t.Errorf("ARP through the fence: verdict %d, want TC_ACT_OK", ret)
	}
	if err := d.LocalReady(strings.Repeat("cd", 32)); err == nil {
		t.Error("LocalReady after Unload: want an error (no local_ports without an object)")
	}
	if err := d.Unload(); err != nil {
		t.Fatalf("second Unload: %v", err)
	}
}

// Loading an object after Unload replaces the fence and refills the maps from
// the kept state.
func TestLoadAfterUnload(t *testing.T) {
	d := loadForTest(t)
	if err := d.Unload(); err != nil {
		t.Fatal(err)
	}
	if err := d.LoadObject(objPath); err != nil {
		t.Fatal(err)
	}
	if d.Fenced() {
		t.Fatal("fence still set after LoadObject")
	}
	steer(t, d, clientIP, 6, 40000, 8080)
	if ret := egress(t, d, podReply(clientIP, 6, 8080, 40000, 0x10)); ret != tcActRedirect {
		t.Fatalf("after reload: verdict %d, want TC_ACT_REDIRECT", ret)
	}
}

// A pod that puts another pod's IP in the source (CAP_NET_RAW) must not pass
// that pod's checks: the same reply that leaves from the pod's own veth is
// dropped when it comes from another veth, on the VIP path and the local_ports
// path alike.
func TestEgressDropsSourceFromAnotherVeth(t *testing.T) {
	d := loadForTest(t)
	other := otherIfindex(t)
	steer(t, d, clientIP, 6, 40000, 8080)
	steer(t, d, clientIP, 17, 40000, 4433)
	seg := tcpSegmentFlags(podIP, nodeIP, 9090, 41000, 0x10, nil)
	local := append(eth(hostMAC, podMAC), append(ipHeader(podIP, nodeIP, 6, len(seg)), seg...)...)
	for _, c := range []struct {
		name string
		in   []byte
		own  uint32 // verdict on the pod's own veth
	}{
		{"TCP VIP reply", podReply(clientIP, 6, 8080, 40000, 0x10), tcActRedirect},
		{"UDP VIP reply", podReply(clientIP, 17, 4433, 40000, 0), tcActRedirect},
		{"local_ports reply", local, tcActOK},
	} {
		// Own veth first: shows the context's ifindex is what the program sees.
		if ret := runOn(t, d.coll.Programs["netdp_egress"], loIfindex, c.in); ret != c.own {
			t.Fatalf("%s from the pod's veth: verdict %d, want %d", c.name, ret, c.own)
		}
		if ret := runOn(t, d.coll.Programs["netdp_egress"], other, c.in); ret != tcActShot {
			t.Errorf("%s from another veth (ifindex %d): verdict %d, want TC_ACT_SHOT", c.name, other, ret)
		}
	}
	if n := counter(t, d, "out_denied"); n != 3 {
		t.Errorf("out_denied = %d, want 3", n)
	}
}

// An IP bound to no veth sends nothing, even from a declared port to a steered
// client: an agent that leaves netdp_pod_veth empty opens no pod.
func TestEgressDropsSourceBoundToNoVeth(t *testing.T) {
	d := loadForTest(t)
	steer(t, d, clientIP, 6, 40000, 8080)
	if err := d.coll.Maps["netdp_pod_veth"].Delete(podIP.As4()); err != nil {
		t.Fatal(err)
	}
	if ret := egress(t, d, podReply(clientIP, 6, 8080, 40000, 0x10)); ret != tcActShot {
		t.Fatalf("verdict %d, want TC_ACT_SHOT", ret)
	}
	if n := counter(t, d, "out_snat"); n != 0 {
		t.Errorf("out_snat = %d, want 0", n)
	}
}

// The binding is desired state: a reload refills it.
func TestReloadRefillsPodVeth(t *testing.T) {
	d := loadForTest(t)
	if err := d.LoadObject(objPath); err != nil {
		t.Fatal(err)
	}
	var idx uint32
	if err := d.coll.Maps["netdp_pod_veth"].Lookup(podIP.As4(), &idx); err != nil || idx != loIfindex {
		t.Fatalf("netdp_pod_veth[%v] = %d, %v after reload; want %d", podIP, idx, err, loIfindex)
	}
}

// An object built before netdp_pod_veth: the agent skips the map instead of
// failing every sync. (What such an object's programs do is the old object's
// business; this only covers the agent side.)
func TestOldObjectWithoutPodVeth(t *testing.T) {
	d := loadForTest(t)
	delete(d.coll.Maps, "netdp_pod_veth")
	if err := d.SetEndpoints(nil); err != nil {
		t.Fatalf("SetEndpoints on an old object: %v", err)
	}
}

func TestClaimPodIPFirstWins(t *testing.T) {
	podVeth := map[[4]byte]uint32{}
	owner := map[[4]byte]string{}
	a := podDest{Ifindex: 11, PodIP: podIP.As4()}
	b := podDest{Ifindex: 12, PodIP: podIP.As4()}
	if err := claimPodIP(podVeth, owner, "a", a); err != nil {
		t.Fatal(err)
	}
	if err := claimPodIP(podVeth, owner, "b", b); err == nil || !strings.Contains(err.Error(), "already belongs to a") {
		t.Fatalf("second claim of one IP: %v, want an error naming a", err)
	}
	if podVeth[podIP.As4()] != 11 {
		t.Fatalf("pod IP bound to ifindex %d, want 11 (the first claimant's veth)", podVeth[podIP.As4()])
	}
}

// PodReady holds a pod-network container until its pod is in the datapath: an
// object, the egress program on the pod's veth, the pod IP bound to that veth
// in netdp_pod_veth, its egress allows and a clean map write.
func TestPodReadyNeedsObjectVethAndBinding(t *testing.T) {
	sb := strings.Repeat("cd", 32)
	if err := New(nil).PodReady(sb, podIP); err == nil || !strings.Contains(err.Error(), "no datapath object") {
		t.Fatalf("PodReady without an object = %v, want an error naming the missing object", err)
	}
	d := loadForTest(t)
	if err := d.PodReady(sb, podIP); err == nil {
		t.Fatal("ready although the sandbox's veth has no egress attached")
	}
	// Stand in for an attached veth: loadForTest binds podIP to the loopback.
	name, err := podnet.HostVethName(sb)
	if err != nil {
		t.Fatal(err)
	}
	d.mu.Lock()
	d.veths[name], d.vethIdx[name], d.vethLinks[name] = loIfindex, loIfindex, nil
	d.mu.Unlock()
	t.Cleanup(func() { delete(d.vethLinks, name) }) // before Close (runs first: LIFO)
	if err := d.PodReady(sb, podIP); err != nil {
		t.Fatalf("PodReady with the veth attached and the IP bound: %v", err)
	}
	if err := d.PodReady(sb, netip.MustParseAddr("10.200.0.99")); err == nil {
		t.Error("ready for an IP not bound to the pod's veth")
	}
	d.egressErr[name] = errors.New("egress rules do not fit")
	if err := d.PodReady(sb, podIP); err == nil {
		t.Error("ready although the pod's egress allows were left out")
	}
	delete(d.egressErr, name)
	d.mapsErr = errors.New("map write failed")
	if err := d.PodReady(sb, podIP); err == nil {
		t.Error("ready although the last map write failed")
	}
	d.mapsErr = nil
	if err := d.coll.Maps["netdp_pod_veth"].Delete(podIP.As4()); err != nil {
		t.Fatal(err)
	}
	if err := d.PodReady(sb, podIP); err == nil {
		t.Error("ready although netdp_pod_veth has no entry for the pod IP in the kernel")
	}
}
