package netdp

import (
	"encoding/binary"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/on-keyday/kscale/workload"
)

// Egress SNAT: a pod's own outbound TCP/UDP to a destination its declaration
// allows leaves from the node's address; the reply comes back to the pod.

var (
	// podIP2 is a second pod of the node, with no egress declaration.
	podIP2 = netip.MustParseAddr("10.200.0.3")
	// podIP3 is a third pod, allowed to 203.0.113.0/24:443 like podIP.
	podIP3     = netip.MustParseAddr("10.200.0.4")
	remoteWeb  = netip.MustParseAddr("203.0.113.7")
	remoteDNS  = netip.MustParseAddr("198.51.100.53")
	routerMAC  = net.HardwareAddr{0x0a, 0x99, 0x88, 0x77, 0x66, 0x55}
	lanAddr    = netip.MustParseAddr("192.168.10.20")
	lanNodeIP  = netip.MustParseAddr("192.168.10.1") // one of the node's addresses
	snatPortLo = uint16(61000)
	snatPortHi = uint16(61003) // small, so the port-exhaustion test is cheap
)

func egressRules(t *testing.T, rules ...string) []workload.EgressRule {
	t.Helper()
	r, err := workload.ParseEgress(rules)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// loadEgressForTest is loadForTest with the egress SNAT configured and podIP
// allowed: TCP to 203.0.113.0/24:443, UDP to 198.51.100.53:53, TCP to any
// address on 8443 (the built-in except ranges still apply), TCP to every port
// of 192.168.10.0/24, of the pod subnet and of 10.5.0.0/24 (where the node, a
// client and the l4lb front live). podIP2 has no declaration; podIP3 may reach
// 203.0.113.0/24:443.
func loadEgressForTest(t *testing.T) *Datapath {
	t.Helper()
	d := loadForTest(t)
	d.mu.Lock()
	defer d.mu.Unlock()
	d.snat.SNATIP, d.snat.PortLo, d.snat.PortHi = nodeIP.As4(), snatPortLo, snatPortHi
	d.podVeth[podIP2.As4()] = loIfindex
	d.podVeth[podIP3.As4()] = loIfindex
	d.localAddrs[lanNodeIP.As4()] = true
	egress := map[egressAllowKey]uint8{}
	if err := claimEgress(egress, "web", podIP.As4(), egressRules(t,
		"tcp:203.0.113.0/24:443", "udp:198.51.100.53:53", "tcp:0.0.0.0/0:8443",
		"tcp:192.168.10.0/24", "tcp:10.200.0.0/24", "tcp:10.5.0.0/24")); err != nil {
		t.Fatal(err)
	}
	if err := claimEgress(egress, "other", podIP3.As4(), egressRules(t, "tcp:203.0.113.0/24:443")); err != nil {
		t.Fatal(err)
	}
	d.egress = egress
	if err := d.fillMaps(d.coll); err != nil {
		t.Fatal(err)
	}
	return d
}

// podSend is what a pod at src sends to dst:dport from sport.
func podSend(src, dst netip.Addr, proto byte, sport, dport uint16, flags byte, zeroCsum bool) []byte {
	var l4 []byte
	if proto == 17 {
		l4 = udpDatagram(src, dst, sport, dport, []byte("query"), zeroCsum)
	} else {
		l4 = tcpSegmentFlags(src, dst, sport, dport, flags, []byte("query"))
	}
	return append(eth(hostMAC, podMAC), append(ipHeader(src, dst, proto, len(l4)), l4...)...)
}

// remoteSend is what arrives on the NIC from remote:sport to the node at dport.
func remoteSend(remote netip.Addr, proto byte, sport, dport uint16, flags byte) []byte {
	var l4 []byte
	if proto == 17 {
		l4 = udpDatagram(remote, nodeIP, sport, dport, []byte("answer"), false)
	} else {
		l4 = tcpSegmentFlags(remote, nodeIP, sport, dport, flags, []byte("answer"))
	}
	return append(eth(nicMAC, routerMAC), append(ipHeader(remote, nodeIP, proto, len(l4)), l4...)...)
}

// sendOut runs a pod packet through the egress and, when it is SNATed, returns
// the SNAT port (0 for any other verdict).
func sendOut(t *testing.T, d *Datapath, in []byte) (uint32, uint16) {
	t.Helper()
	ret, out := run(t, d.coll.Programs["netdp_egress"], in)
	if ret != tcActRedirect {
		return ret, 0
	}
	return ret, binary.BigEndian.Uint16(out[34:36])
}

func TestEgressSNATsAllowedTCP(t *testing.T) {
	d := loadEgressForTest(t)
	in := podSend(podIP, remoteWeb, 6, 40001, 443, 0x02, false)
	ret, out := run(t, d.coll.Programs["netdp_egress"], in)
	if ret != tcActRedirect {
		t.Fatalf("verdict %d, want TC_ACT_REDIRECT", ret)
	}
	pkt := out[:len(in)]
	verifyIPv4AndTCP(t, pkt, nodeIP, remoteWeb)
	sport := binary.BigEndian.Uint16(pkt[34:36])
	if sport < snatPortLo || sport > snatPortHi {
		t.Errorf("source port %d, want one of %d-%d", sport, snatPortLo, snatPortHi)
	}
	if dport := binary.BigEndian.Uint16(pkt[36:38]); dport != 443 {
		t.Errorf("destination port %d, want 443", dport)
	}
	if string(pkt[len(pkt)-5:]) != "query" {
		t.Errorf("payload corrupted: %q", pkt[len(pkt)-5:])
	}
	if n := counter(t, d, "out_egress"); n != 1 {
		t.Errorf("out_egress = %d", n)
	}
	// The rest of the connection keeps the port.
	for _, flags := range []byte{0x10, 0x18, 0x11} {
		if ret, p := sendOut(t, d, podSend(podIP, remoteWeb, 6, 40001, 443, flags, false)); ret != tcActRedirect || p != sport {
			t.Fatalf("flags %#x: verdict %d port %d, want TC_ACT_REDIRECT from %d", flags, ret, p, sport)
		}
	}
}

func TestEgressSNATsAllowedUDP(t *testing.T) {
	d := loadEgressForTest(t)
	for _, zero := range []bool{false, true} {
		sport := uint16(50000)
		if zero {
			sport = 50001
		}
		in := podSend(podIP, remoteDNS, 17, sport, 53, 0, zero)
		ret, out := run(t, d.coll.Programs["netdp_egress"], in)
		if ret != tcActRedirect {
			t.Fatalf("zero checksum %v: verdict %d, want TC_ACT_REDIRECT", zero, ret)
		}
		verifyIPv4AndUDP(t, out[:len(in)], nodeIP, remoteDNS, zero)
		if p := binary.BigEndian.Uint16(out[34:36]); p < snatPortLo || p > snatPortHi {
			t.Errorf("source port %d, want one of %d-%d", p, snatPortLo, snatPortHi)
		}
	}
}

func TestEgressReplyReturnsToPod(t *testing.T) {
	d := loadEgressForTest(t)
	cases := []struct {
		name   string
		remote netip.Addr
		proto  byte
		sport  uint16
		rport  uint16
	}{
		{"tcp", remoteWeb, 6, 40001, 443},
		{"udp", remoteDNS, 17, 50000, 53},
	}
	for _, c := range cases {
		ret, snatPort := sendOut(t, d, podSend(podIP, c.remote, c.proto, c.sport, c.rport, 0x02, false))
		if ret != tcActRedirect {
			t.Fatalf("%s: out verdict %d", c.name, ret)
		}
		in := remoteSend(c.remote, c.proto, c.rport, snatPort, 0x12)
		ret, out := run(t, d.coll.Programs["netdp_ingress"], in)
		if ret != tcActRedirect {
			t.Fatalf("%s: reply verdict %d, want TC_ACT_REDIRECT", c.name, ret)
		}
		pkt := out[:len(in)]
		if got := net.HardwareAddr(pkt[0:6]); got.String() != podMAC.String() {
			t.Errorf("%s: eth dst = %v, want pod MAC", c.name, got)
		}
		if got := net.HardwareAddr(pkt[6:12]); got.String() != hostMAC.String() {
			t.Errorf("%s: eth src = %v, want host veth MAC", c.name, got)
		}
		if c.proto == 6 {
			verifyIPv4AndTCP(t, pkt, c.remote, podIP)
		} else {
			verifyIPv4AndUDP(t, pkt, c.remote, podIP, false)
		}
		if p := binary.BigEndian.Uint16(pkt[36:38]); p != c.sport {
			t.Errorf("%s: destination port %d, want the pod's %d", c.name, p, c.sport)
		}
		if p := binary.BigEndian.Uint16(pkt[34:36]); p != c.rport {
			t.Errorf("%s: source port %d, want %d", c.name, p, c.rport)
		}
	}
	if n := counter(t, d, "in_egress"); n != 2 {
		t.Errorf("in_egress = %d", n)
	}
}

func TestEgressDropsUnallowed(t *testing.T) {
	d := loadEgressForTest(t)
	cases := []struct {
		name string
		in   []byte
	}{
		{"port not allowed", podSend(podIP, remoteWeb, 6, 40001, 80, 0x02, false)},
		{"proto not allowed", podSend(podIP, remoteWeb, 17, 40001, 443, 0, false)},
		{"outside the CIDR", podSend(podIP, netip.MustParseAddr("203.0.114.1"), 6, 40001, 443, 0x02, false)},
		{"udp to another address", podSend(podIP, netip.MustParseAddr("198.51.100.54"), 17, 50000, 53, 0, false)},
		{"pod without a declaration", podSend(podIP2, remoteWeb, 6, 40001, 443, 0x02, false)},
		{"tcp without a session, not a SYN", podSend(podIP, remoteWeb, 6, 40009, 443, 0x10, false)},
		{"tcp SYN-ACK without a session", podSend(podIP, remoteWeb, 6, 40009, 443, 0x12, false)},
	}
	for _, c := range cases {
		if ret, _ := sendOut(t, d, c.in); ret != tcActShot {
			t.Errorf("%s: verdict %d, want TC_ACT_SHOT", c.name, ret)
		}
	}
	if n := counter(t, d, "out_denied"); n != uint64(len(cases)) {
		t.Errorf("out_denied = %d, want %d", n, len(cases))
	}
	if n := counter(t, d, "out_egress"); n != 0 {
		t.Errorf("out_egress = %d, want 0", n)
	}
}

// The built-in except ranges, the node's own addresses and the node's pods are
// carved out of a broad allow.
func TestEgressExcepts(t *testing.T) {
	d := loadEgressForTest(t)
	cases := []struct {
		dst   string
		dport uint16
		want  uint32
	}{
		{"198.51.100.9", 8443, tcActRedirect},  // the internet, on the 0.0.0.0/0 rule
		{"192.168.11.1", 8443, tcActShot},      // soft 192.168/16 beats a /0 allow
		{"10.1.2.3", 8443, tcActShot},          // soft 10/8
		{"172.16.0.1", 8443, tcActShot},        // soft 172.16/12
		{"100.64.0.1", 8443, tcActShot},        // soft 100.64/10
		{"192.168.10.20", 5432, tcActRedirect}, // a /24 allow inside soft 192.168/16
		{"127.0.0.1", 8443, tcActShot},         // hard
		{"169.254.169.254", 8443, tcActShot},   // hard
		{"224.0.0.1", 8443, tcActShot},         // hard
		{"255.255.255.255", 8443, tcActShot},   // hard
		{"0.1.2.3", 8443, tcActShot},           // hard
		{"192.168.10.1", 22, tcActShot},        // a node address, although the /24 allows it
		{"10.200.0.3", 80, tcActShot},          // another pod of the node, although the pod subnet is allowed
		{"10.200.0.50", 80, tcActRedirect},     // not a pod of the node
		{"10.5.0.3", 80, tcActShot},            // an l4lb front, although 10.5.0.0/24 is allowed
		{"10.5.0.4", 80, tcActShot},            // the node itself
		{"10.5.0.5", 80, tcActRedirect},        // another host of that subnet
	}
	for i, c := range cases {
		dst := netip.MustParseAddr(c.dst)
		if ret, _ := sendOut(t, d, podSend(podIP, dst, 6, uint16(41000+i), c.dport, 0x02, false)); ret != c.want {
			t.Errorf("%s:%d: verdict %d, want %d", c.dst, c.dport, ret, c.want)
		}
	}
}

func TestEgressReplyLeftAloneUnlessItsSession(t *testing.T) {
	d := loadEgressForTest(t)
	_, snatPort := sendOut(t, d, podSend(podIP, remoteWeb, 6, 40001, 443, 0x02, false))
	if snatPort == 0 {
		t.Fatal("no session")
	}
	free := snatPortLo
	if free == snatPort {
		free++
	}
	cases := []struct {
		name string
		in   []byte
	}{
		{"port with no reservation", remoteSend(remoteWeb, 6, 443, free, 0x12)},
		{"other remote port", remoteSend(remoteWeb, 6, 444, snatPort, 0x12)},
		{"other remote address", remoteSend(netip.MustParseAddr("203.0.113.8"), 6, 443, snatPort, 0x12)},
		{"other proto", remoteSend(remoteWeb, 17, 443, snatPort, 0)},
		{"port outside the range (the node's own)", remoteSend(remoteWeb, 6, 443, 22, 0x12)},
	}
	for _, c := range cases {
		ret, out := run(t, d.coll.Programs["netdp_ingress"], c.in)
		if ret != tcActOK {
			t.Errorf("%s: verdict %d, want TC_ACT_OK", c.name, ret)
		}
		if string(out[:len(c.in)]) != string(c.in) {
			t.Errorf("%s: packet modified although it was passed through", c.name)
		}
	}
	if n := counter(t, d, "in_egress"); n != 0 {
		t.Errorf("in_egress = %d, want 0", n)
	}
}

func TestEgressSessionExpires(t *testing.T) {
	d := loadEgressForTest(t)
	_, snatPort := sendOut(t, d, podSend(podIP, remoteWeb, 6, 40001, 443, 0x02, false))
	if snatPort == 0 {
		t.Fatal("no session")
	}
	// Unanswered: the transitory timeout applies.
	if err := d.setSNATTimeouts(20*time.Millisecond, 20*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	time.Sleep(60 * time.Millisecond)
	if ret, _ := run(t, d.coll.Programs["netdp_ingress"], remoteSend(remoteWeb, 6, 443, snatPort, 0x10)); ret != tcActOK {
		t.Fatalf("reply after expiry: verdict %d, want TC_ACT_OK (left to the kernel)", ret)
	}
	if n := counter(t, d, "in_egress_stale"); n != 1 {
		t.Errorf("in_egress_stale = %d", n)
	}
	// An expired TCP session is not revived by a non-SYN segment.
	if ret, _ := sendOut(t, d, podSend(podIP, remoteWeb, 6, 40001, 443, 0x10, false)); ret != tcActShot {
		t.Fatalf("ACK after expiry: verdict %d, want TC_ACT_SHOT", ret)
	}
}

// A port whose session expired is reused for a new session; while every port
// of the range is held by a live session to the same remote endpoint, a new
// session is dropped.
func TestEgressPortExhaustionAndReuse(t *testing.T) {
	d := loadEgressForTest(t)
	n := int(snatPortHi-snatPortLo) + 1
	used := map[uint16]bool{}
	for i := 0; i < n; i++ {
		// SNAT_TRIES consecutive ports from a random start cover this
		// range; the retry only guards a smaller SNAT_TRIES.
		var p uint16
		for try := 0; try < 64 && p == 0; try++ {
			_, p = sendOut(t, d, podSend(podIP, remoteDNS, 17, uint16(50000+i), 53, 0, false))
		}
		if p == 0 || used[p] {
			t.Fatalf("session %d: port %d (used %v)", i, p, used)
		}
		used[p] = true
	}
	full := counter(t, d, "out_egress_full")
	if ret, _ := sendOut(t, d, podSend(podIP, remoteDNS, 17, 50100, 53, 0, false)); ret != tcActShot {
		t.Fatalf("with every port held: verdict %d, want TC_ACT_SHOT", ret)
	}
	if c := counter(t, d, "out_egress_full"); c != full+1 {
		t.Errorf("out_egress_full = %d, want %d", c, full+1)
	}
	// Another remote endpoint has its own ports.
	if ret, _ := sendOut(t, d, podSend(podIP, remoteWeb, 6, 50100, 443, 0x02, false)); ret != tcActRedirect {
		t.Fatalf("to another remote: verdict %d, want TC_ACT_REDIRECT", ret)
	}
	if err := d.setSNATTimeouts(20*time.Millisecond, 20*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	time.Sleep(60 * time.Millisecond)
	// Every session (none was answered) is now older than its timeout: its
	// port may be taken over.
	var p uint16
	for try := 0; try < 64 && p == 0; try++ {
		_, p = sendOut(t, d, podSend(podIP, remoteDNS, 17, 50100, 53, 0, false))
	}
	if p == 0 {
		t.Fatal("expired ports were not reused")
	}
}

// Removing the declaration cuts a live session too: the policy is checked on
// every packet.
func TestEgressRemovedAllowCutsSession(t *testing.T) {
	d := loadEgressForTest(t)
	if ret, _ := sendOut(t, d, podSend(podIP, remoteWeb, 6, 40001, 443, 0x02, false)); ret != tcActRedirect {
		t.Fatalf("SYN: verdict %d", ret)
	}
	d.mu.Lock()
	d.egress = map[egressAllowKey]uint8{}
	err := syncEgress(d.coll, d.egress)
	d.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if ret, _ := sendOut(t, d, podSend(podIP, remoteWeb, 6, 40001, 443, 0x10, false)); ret != tcActShot {
		t.Fatalf("ACK after the allow was removed: verdict %d, want TC_ACT_SHOT", ret)
	}
}

// LoadObject carries the sessions: a reply to a session opened before the swap
// still returns to the pod.
func TestReloadKeepsEgressSessions(t *testing.T) {
	d := loadEgressForTest(t)
	_, snatPort := sendOut(t, d, podSend(podIP, remoteWeb, 6, 40001, 443, 0x02, false))
	if snatPort == 0 {
		t.Fatal("no session")
	}
	if err := d.LoadObject(objPath); err != nil {
		t.Fatal(err)
	}
	if ret, _ := run(t, d.coll.Programs["netdp_ingress"], remoteSend(remoteWeb, 6, 443, snatPort, 0x12)); ret != tcActRedirect {
		t.Fatalf("reply after reload: verdict %d, want TC_ACT_REDIRECT", ret)
	}
	if ret, p := sendOut(t, d, podSend(podIP, remoteWeb, 6, 40001, 443, 0x10, false)); ret != tcActRedirect || p != snatPort {
		t.Fatalf("after reload: verdict %d port %d, want TC_ACT_REDIRECT from %d", ret, p, snatPort)
	}
}

// Without a SNAT source (no bound NIC address yet) nothing leaves.
func TestEgressNeedsSNATSource(t *testing.T) {
	d := loadEgressForTest(t)
	d.mu.Lock()
	d.snat.SNATIP = [4]byte{}
	err := writeSNATCfg(d.coll, d.snat)
	d.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if ret, _ := sendOut(t, d, podSend(podIP, remoteWeb, 6, 40001, 443, 0x02, false)); ret != tcActShot {
		t.Fatalf("verdict %d, want TC_ACT_SHOT", ret)
	}
}

func TestEgressExceptMapMarksNestedHard(t *testing.T) {
	m := egressExceptMap()
	if len(m) != len(workload.EgressExcepts) {
		t.Fatalf("%d entries, want %d", len(m), len(workload.EgressExcepts))
	}
	k := egressExceptKey{Prefixlen: 8, Dst: netip.MustParseAddr("10.0.0.0").As4()}
	if e := m[k]; e.Hard != 0 || e.Bits != 8 {
		t.Errorf("10/8 = %+v, want soft /8", e)
	}
	k = egressExceptKey{Prefixlen: 8, Dst: netip.MustParseAddr("127.0.0.0").As4()}
	if e := m[k]; e.Hard != 1 {
		t.Errorf("127/8 = %+v, want hard", e)
	}
}

func TestClaimEgressAllOrNothing(t *testing.T) {
	egress := map[egressAllowKey]uint8{}
	rules := egressRules(t, "tcp:203.0.113.0/24:443", "udp:198.51.100.53:53", "tcp:0.0.0.0/0")
	if err := claimEgress(egress, "a", podIP.As4(), rules); err != nil {
		t.Fatal(err)
	}
	if len(egress) != 3 {
		t.Fatalf("%d keys, want 3", len(egress))
	}
	k := egressAllowKey{Prefixlen: egressAllowFixedBits + 24, PodIP: podIP.As4(), Proto: ipprotoTCP, Port: be16(443),
		Dst: netip.MustParseAddr("203.0.113.0").As4()}
	if b, ok := egress[k]; !ok || b != 24 {
		t.Fatalf("key %+v = %d, %v; want 24", k, b, ok)
	}
	for i := 0; len(egress) < egressAllowMax-1; i++ {
		egress[egressAllowKey{Prefixlen: 96, Dst: [4]byte{byte(i >> 16), byte(i >> 8), byte(i), 1}}] = 32
	}
	if err := claimEgress(egress, "b", podIP2.As4(), rules); err == nil || !strings.Contains(err.Error(), "do not fit") {
		t.Fatalf("overflow: %v, want a do-not-fit error", err)
	}
	if len(egress) != egressAllowMax-1 {
		t.Fatalf("a partial claim was added: %d keys", len(egress))
	}
}

// A reply moves a session to established (the long timeout); a FIN or RST in
// either direction moves it to closing (the transitory timeout again).
func TestEgressSessionStates(t *testing.T) {
	d := loadEgressForTest(t)
	if err := d.setSNATTimeouts(30*time.Millisecond, 30*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	_, p1 := sendOut(t, d, podSend(podIP, remoteWeb, 6, 40001, 443, 0x02, false))
	_, p2 := sendOut(t, d, podSend(podIP, remoteWeb, 6, 40002, 443, 0x02, false))
	_, p3 := sendOut(t, d, podSend(podIP, remoteWeb, 6, 40003, 443, 0x02, false))
	if p1 == 0 || p2 == 0 || p3 == 0 {
		t.Fatal("no session")
	}
	for _, p := range []uint16{p1, p2, p3} {
		if ret, _ := run(t, d.coll.Programs["netdp_ingress"], remoteSend(remoteWeb, 6, 443, p, 0x12)); ret != tcActRedirect {
			t.Fatalf("SYN-ACK to %d: verdict %d", p, ret)
		}
	}
	// 40002 closes from the pod, 40003 is reset by the remote.
	if ret, _ := sendOut(t, d, podSend(podIP, remoteWeb, 6, 40002, 443, 0x11, false)); ret != tcActRedirect {
		t.Fatalf("FIN: verdict %d", ret)
	}
	if ret, _ := run(t, d.coll.Programs["netdp_ingress"], remoteSend(remoteWeb, 6, 443, p3, 0x14)); ret != tcActRedirect {
		t.Fatalf("RST: verdict %d", ret)
	}
	time.Sleep(90 * time.Millisecond)
	if ret, _ := run(t, d.coll.Programs["netdp_ingress"], remoteSend(remoteWeb, 6, 443, p1, 0x10)); ret != tcActRedirect {
		t.Errorf("established session: verdict %d, want TC_ACT_REDIRECT (long timeout)", ret)
	}
	for _, p := range []uint16{p2, p3} {
		if ret, _ := run(t, d.coll.Programs["netdp_ingress"], remoteSend(remoteWeb, 6, 443, p, 0x10)); ret != tcActOK {
			t.Errorf("closing session on %d: verdict %d, want TC_ACT_OK (expired)", p, ret)
		}
	}
	// UDP: an answered session outlives the unreplied timeout.
	_, pu := sendOut(t, d, podSend(podIP, remoteDNS, 17, 50000, 53, 0, false))
	if ret, _ := run(t, d.coll.Programs["netdp_ingress"], remoteSend(remoteDNS, 17, 53, pu, 0)); ret != tcActRedirect {
		t.Fatalf("udp answer: verdict %d", ret)
	}
	time.Sleep(90 * time.Millisecond)
	if ret, _ := run(t, d.coll.Programs["netdp_ingress"], remoteSend(remoteDNS, 17, 53, pu, 0)); ret != tcActRedirect {
		t.Errorf("answered udp session: verdict %d, want TC_ACT_REDIRECT", ret)
	}
}

// Removing the declaration also stops what the remote sends into the pod.
func TestEgressRemovedAllowStopsReplies(t *testing.T) {
	d := loadEgressForTest(t)
	_, p := sendOut(t, d, podSend(podIP, remoteWeb, 6, 40001, 443, 0x02, false))
	if p == 0 {
		t.Fatal("no session")
	}
	d.mu.Lock()
	d.egress = map[egressAllowKey]uint8{}
	err := syncEgress(d.coll, d.egress)
	d.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if ret, _ := run(t, d.coll.Programs["netdp_ingress"], remoteSend(remoteWeb, 6, 443, p, 0x12)); ret != tcActOK {
		t.Fatalf("reply after the allow was removed: verdict %d, want TC_ACT_OK", ret)
	}
}

// Another pod allowed to the same remote endpoint never gets a port a live
// session holds, so it cannot receive that session's replies.
func TestEgressLivePortNotTakenByAnotherPod(t *testing.T) {
	d := loadEgressForTest(t)
	_, pa := sendOut(t, d, podSend(podIP, remoteWeb, 6, 40001, 443, 0x02, false))
	if pa == 0 {
		t.Fatal("no session")
	}
	n := int(snatPortHi - snatPortLo) // the ports left
	got := 0
	for i := 0; i < n+4; i++ {
		ret, p := sendOut(t, d, podSend(podIP3, remoteWeb, 6, uint16(42000+i), 443, 0x02, false))
		if ret == tcActRedirect {
			got++
			if p == pa {
				t.Fatalf("pod 3 got the live session's port %d", pa)
			}
		}
	}
	if got != n {
		t.Errorf("pod 3 opened %d sessions, want %d (every free port)", got, n)
	}
	in := remoteSend(remoteWeb, 6, 443, pa, 0x12)
	ret, out := run(t, d.coll.Programs["netdp_ingress"], in)
	if ret != tcActRedirect {
		t.Fatalf("reply: verdict %d", ret)
	}
	verifyIPv4AndTCP(t, out[:len(in)], remoteWeb, podIP)
	if p := binary.BigEndian.Uint16(out[36:38]); p != 40001 {
		t.Fatalf("reply went to port %d, want the first pod's 40001", p)
	}
}

func TestSweepSNAT(t *testing.T) {
	d := loadEgressForTest(t)
	if err := d.setSNATTimeouts(20*time.Millisecond, 20*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	_, p1 := sendOut(t, d, podSend(podIP, remoteDNS, 17, 50000, 53, 0, false))
	_, p2 := sendOut(t, d, podSend(podIP, remoteDNS, 17, 50001, 53, 0, false))
	if p1 == 0 || p2 == 0 {
		t.Fatal("no session")
	}
	// 50001 is answered (established, long timeout); 50000 is not.
	if ret, _ := run(t, d.coll.Programs["netdp_ingress"], remoteSend(remoteDNS, 17, 53, p2, 0)); ret != tcActRedirect {
		t.Fatalf("answer: verdict %d", ret)
	}
	// An orphan reservation: no session behind it.
	orphan := snatRevKey{RemoteIP: remoteWeb.As4(), SNATIP: nodeIP.As4(), RemotePort: be16(443), SNATPort: be16(snatPortHi), Proto: ipprotoTCP}
	if err := d.coll.Maps["netdp_snat_rev"].Put(orphan, snatRev{PodIP: podIP.As4(), Ifindex: loIfindex, PodPort: be16(40009)}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(60 * time.Millisecond)
	st, err := d.SweepSNAT()
	if err != nil {
		t.Fatal(err)
	}
	if st.Live != 1 || st.Expired != 1 || st.Orphans != 2 {
		t.Fatalf("sweep %+v, want 1 live, 1 expired, 2 orphans (the expired one's and the planted one)", st)
	}
	if n := countEntries(t, d, "netdp_snat"); n != 1 {
		t.Errorf("netdp_snat holds %d, want 1", n)
	}
	if n := countEntries(t, d, "netdp_snat_rev"); n != 1 {
		t.Errorf("netdp_snat_rev holds %d, want 1", n)
	}
	if ret, _ := run(t, d.coll.Programs["netdp_ingress"], remoteSend(remoteDNS, 17, 53, p2, 0)); ret != tcActRedirect {
		t.Fatalf("live session after the sweep: verdict %d", ret)
	}
}

func TestSweepSNATQuota(t *testing.T) {
	d := loadEgressForTest(t)
	old := snatQuotaEndpoint
	snatQuotaEndpoint = 2
	t.Cleanup(func() { snatQuotaEndpoint = old })
	for i := 0; i < 3; i++ {
		if ret, _ := sendOut(t, d, podSend(podIP, remoteDNS, 17, uint16(50000+i), 53, 0, false)); ret != tcActRedirect {
			t.Fatalf("session %d: verdict %d", i, ret)
		}
	}
	st, err := d.SweepSNAT()
	if err != nil {
		t.Fatal(err)
	}
	if st.OverQuota != 1 {
		t.Fatalf("sweep %+v, want 1 pod over quota", st)
	}
	full := counter(t, d, "out_egress_full")
	if ret, _ := sendOut(t, d, podSend(podIP, remoteWeb, 6, 40001, 443, 0x02, false)); ret != tcActShot {
		t.Fatalf("new session over quota: verdict %d, want TC_ACT_SHOT", ret)
	}
	if c := counter(t, d, "out_egress_full"); c != full+1 {
		t.Errorf("out_egress_full = %d, want %d", c, full+1)
	}
	if ret, _ := sendOut(t, d, podSend(podIP, remoteDNS, 17, 50000, 53, 0, false)); ret != tcActRedirect {
		t.Fatalf("existing session over quota: verdict %d, want TC_ACT_REDIRECT", ret)
	}
	if ret, _ := sendOut(t, d, podSend(podIP3, remoteWeb, 6, 40001, 443, 0x02, false)); ret != tcActRedirect {
		t.Fatalf("another pod: verdict %d, want TC_ACT_REDIRECT", ret)
	}
	snatQuotaEndpoint = old
	if st, err := d.SweepSNAT(); err != nil || st.OverQuota != 0 {
		t.Fatalf("sweep under quota: %+v, %v", st, err)
	}
	if ret, _ := sendOut(t, d, podSend(podIP, remoteWeb, 6, 40001, 443, 0x02, false)); ret != tcActRedirect {
		t.Fatalf("back under quota: verdict %d, want TC_ACT_REDIRECT", ret)
	}
}

func countEntries(t *testing.T, d *Datapath, name string) int {
	t.Helper()
	m := d.coll.Maps[name]
	k := make([]byte, m.KeySize())
	v := make([]byte, m.ValueSize())
	n := 0
	it := m.Iterate()
	for it.Next(&k, &v) {
		n++
	}
	if err := it.Err(); err != nil {
		t.Fatal(err)
	}
	return n
}
