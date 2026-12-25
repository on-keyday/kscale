package netdp

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/vishvananda/netlink"

	"github.com/on-keyday/kscale/workload"
	"github.com/on-keyday/kscale/workload/podnet"
)

// Peer ports across nodes: a pod reaches a peer port of a pod on another node
// at gateway:port, in IPIP between the two nodes; the receiving node delivers
// it only from the node that runs the sender, and only what the owner
// declared.
//
// This node (nodeIP) runs B (podIP, "b"), A (podIP2, "a") and C (podIP3, "c").
// remoteNode runs R ("r"), which declares tcp:7000 and udp:7001 for A, and X
// ("x"), which declares nothing. B declares tcp:8080 for R (and for A, on this
// node) and udp:5353 for R. otherNode is a node nothing declares.

var (
	remoteNode = netip.MustParseAddr("198.51.100.21")
	otherNode  = netip.MustParseAddr("198.51.100.22")
	podR       = netip.MustParseAddr("10.201.0.2")
	podX       = netip.MustParseAddr("10.201.0.3")
)

func remoteEndpoints(t *testing.T) []workload.RemoteEndpoint {
	t.Helper()
	return []workload.RemoteEndpoint{
		{Name: "r", Node: remoteNode, PodIP: podR, PeerPorts: peerRules(t, "r", "tcp:7000:a", "udp:7001:a", "tcp:7002:elsewhere")},
		{Name: "x", Node: remoteNode, PodIP: podX},
	}
}

// loadXPeerForTest is loadForTest with A and C bound as pods, the egress SNAT
// address (the outer source of this node's IPIP) set, and the declarations
// above in the maps.
func loadXPeerForTest(t *testing.T) *Datapath {
	t.Helper()
	d := loadForTest(t)
	d.mu.Lock()
	defer d.mu.Unlock()
	d.snat.SNATIP = nodeIP.As4()
	d.podVeth[podA.As4()] = loIfindex
	d.podVeth[podC.As4()] = loIfindex
	d.peerClaims = []peerClaim{{name: "b", dest: podBDest(), ports: peerRules(t, "b", "tcp:8080:r", "tcp:8080:a", "udp:5353:r")}}
	d.peerIPOf = map[string][4]byte{"a": podA.As4(), "b": podB.As4(), "c": podC.As4()}
	d.remote = remoteEndpoints(t)
	ps, errs := claimAllPeers(d.peerClaims, d.peerIPOf, d.remote)
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	d.peerIn, d.peerAllow, d.xpeerIn, d.xpeerPods = ps.in, ps.allow, ps.xin, ps.xpods
	if err := d.fillMaps(d.coll); err != nil {
		t.Fatal(err)
	}
	return d
}

// fromNode is what node sends to this node: frame's IPv4 packet in IPIP.
func fromNode(node netip.Addr, frame []byte) []byte {
	pkt := frame[14:]
	return append(eth(nicMAC, hostMAC), append(ipHeader(node, nodeIP, 4, len(pkt)), pkt...)...)
}

// withID sets the identification of the frame's IPv4 header (withDF fixes
// the checksum after it).
func withID(frame []byte, id uint16) []byte {
	binary.BigEndian.PutUint16(frame[18:20], id)
	return frame
}

// withDF sets the DF bit of the frame's IPv4 header.
func withDF(frame []byte) []byte {
	ip := frame[14:34]
	ip[6] |= 0x40
	binary.BigEndian.PutUint16(ip[10:], 0)
	binary.BigEndian.PutUint16(ip[10:], csum(ip, 0))
	return frame
}

// verifyEncap checks that out holds in's IPv4 packet in IPIP from this node to
// node, and returns the inner packet behind a 14-byte placeholder (so the
// verify helpers read it at their usual offsets).
func verifyEncap(t *testing.T, name string, out, in []byte, node netip.Addr) []byte {
	t.Helper()
	pkt := out[:len(in)+20]
	if et := binary.BigEndian.Uint16(pkt[12:14]); et != 0x0800 {
		t.Errorf("%s: ethertype %#x, want IPv4", name, et)
	}
	outer := pkt[14:34]
	if outer[0] != 0x45 || outer[9] != 4 || outer[8] != 64 {
		t.Errorf("%s: outer header version/ihl %#x protocol %d ttl %d, want 0x45, 4 (IPIP), 64", name, outer[0], outer[9], outer[8])
	}
	if got := netip.AddrFrom4([4]byte(outer[12:16])); got != nodeIP {
		t.Errorf("%s: outer src = %v, want this node %v", name, got, nodeIP)
	}
	if got := netip.AddrFrom4([4]byte(outer[16:20])); got != node {
		t.Errorf("%s: outer dst = %v, want %v", name, got, node)
	}
	if got := int(binary.BigEndian.Uint16(outer[2:])); got != len(in)-14+20 {
		t.Errorf("%s: outer total length %d, want %d", name, got, len(in)-14+20)
	}
	if c := csum(outer, 0); c != 0 {
		t.Errorf("%s: outer checksum invalid (residue %#x)", name, c)
	}
	inner := in[14:34]
	if outer[1] != inner[1] || outer[6]&0x40 != inner[6]&0x40 {
		t.Errorf("%s: outer TOS/DF %#x/%#x, want the inner's %#x/%#x", name, outer[1], outer[6]&0x40, inner[1], inner[6]&0x40)
	}
	// The ID is the inner one under DF, random otherwise.
	if inner[6]&0x40 != 0 && (outer[4] != inner[4] || outer[5] != inner[5]) {
		t.Errorf("%s: outer ID %#x%02x, want the inner's %#x%02x (DF set)", name, outer[4], outer[5], inner[4], inner[5])
	}
	return pkt[20:]
}

func TestXPeerRequestEncapsulatesToTheOwnersNode(t *testing.T) {
	d := loadXPeerForTest(t)
	for _, c := range []struct {
		name string
		in   []byte
		udp  bool
	}{
		{"tcp SYN", toPeer(podA, 6, 40001, 7000, 0x02, false), false},
		{"tcp SYN with DF", withDF(withID(toPeer(podA, 6, 40002, 7000, 0x02, false), 0x1234)), false},
		{"udp", toPeer(podA, 17, 40003, 7001, 0, false), true},
		{"udp without checksum", toPeer(podA, 17, 40004, 7001, 0, true), true},
	} {
		ret, out := run(t, d.coll.Programs["netdp_egress"], c.in)
		if ret != tcActRedirect {
			t.Fatalf("%s: verdict %d, want TC_ACT_REDIRECT", c.name, ret)
		}
		inner := verifyEncap(t, c.name, out, c.in, remoteNode)
		// DNAT gateway -> R; the sender's address stays.
		if c.udp {
			verifyIPv4AndUDP(t, inner, podA, podR, strings.Contains(c.name, "without"))
		} else {
			verifyIPv4AndTCP(t, inner, podA, podR)
		}
		if string(inner[len(inner)-5:]) != "query" {
			t.Errorf("%s: payload corrupted: %q", c.name, inner[len(inner)-5:])
		}
	}
	if n := counter(t, d, "xpeer_out"); n != 4 {
		t.Errorf("xpeer_out = %d, want 4", n)
	}
}

// R's request reaches B; B's answer goes back to R's node in IPIP.
func TestXPeerIngressDeliversToTheOwner(t *testing.T) {
	d := loadXPeerForTest(t)
	in := fromNode(remoteNode, podSend(podR, podB, 6, 40001, 8080, 0x02, false))
	ret, out := run(t, d.coll.Programs["netdp_ingress"], in)
	if ret != tcActRedirect {
		t.Fatalf("request: verdict %d, want TC_ACT_REDIRECT", ret)
	}
	pkt := out[:len(in)-20]
	if got := net.HardwareAddr(pkt[0:6]); got.String() != podBMAC.String() {
		t.Errorf("eth dst = %v, want B's pod MAC", got)
	}
	if got := net.HardwareAddr(pkt[6:12]); got.String() != hostBMAC.String() {
		t.Errorf("eth src = %v, want B's host veth MAC", got)
	}
	// B sees who dialled.
	verifyIPv4AndTCP(t, pkt, podR, podB)
	if string(pkt[len(pkt)-5:]) != "query" {
		t.Errorf("payload corrupted: %q", pkt[len(pkt)-5:])
	}

	// The answer: SYN-ACK from the half-open table, then data once R's ACK
	// arrived; UDP with and without a checksum.
	reply := func(name string, in []byte) []byte {
		t.Helper()
		ret, out := run(t, d.coll.Programs["netdp_egress"], in)
		if ret != tcActRedirect {
			t.Fatalf("%s: verdict %d, want TC_ACT_REDIRECT", name, ret)
		}
		return verifyEncap(t, name, out, in, remoteNode)
	}
	syn := podSend(podB, podR, 6, 8080, 40001, 0x12, false)
	verifyIPv4AndTCP(t, reply("SYN-ACK", syn), podB, podR)
	if ret, _ := run(t, d.coll.Programs["netdp_ingress"], fromNode(remoteNode, podSend(podR, podB, 6, 40001, 8080, 0x10, false))); ret != tcActRedirect {
		t.Fatalf("ACK: verdict %d", ret)
	}
	verifyIPv4AndTCP(t, reply("data", podSend(podB, podR, 6, 8080, 40001, 0x18, false)), podB, podR)
	for i, zero := range []bool{false, true} {
		sport := uint16(50000 + i)
		if ret, _ := run(t, d.coll.Programs["netdp_ingress"], fromNode(remoteNode, podSend(podR, podB, 17, sport, 5353, 0, zero))); ret != tcActRedirect {
			t.Fatalf("udp zero checksum %v: verdict %d", zero, ret)
		}
		verifyIPv4AndUDP(t, reply("udp", podSend(podB, podR, 17, 5353, sport, 0, zero)), podB, podR, zero)
	}
	if n := counter(t, d, "xpeer_in"); n != 4 {
		t.Errorf("xpeer_in = %d, want 4", n)
	}
	if n := counter(t, d, "xpeer_reply"); n != 4 {
		t.Errorf("xpeer_reply = %d, want 4", n)
	}
	// The VIP path did not take the reply from B's VIP port 8080.
	if n := counter(t, d, "out_snat"); n != 0 {
		t.Errorf("out_snat = %d, want 0", n)
	}
}

// R's answer to A comes back from the gateway, as from an owner on this node.
func TestXPeerIngressDeliversTheAnswerToTheDialler(t *testing.T) {
	d := loadXPeerForTest(t)
	if ret, _ := run(t, d.coll.Programs["netdp_egress"], toPeer(podA, 6, 40001, 7000, 0x02, false)); ret != tcActRedirect {
		t.Fatalf("SYN: verdict %d", ret)
	}
	check := func(name string, frame []byte, udp, zero bool) {
		t.Helper()
		in := fromNode(remoteNode, frame)
		ret, out := run(t, d.coll.Programs["netdp_ingress"], in)
		if ret != tcActRedirect {
			t.Fatalf("%s: verdict %d, want TC_ACT_REDIRECT", name, ret)
		}
		pkt := out[:len(in)-20]
		// A's MACs, as its own packet carried them.
		if got := net.HardwareAddr(pkt[0:6]); got.String() != podMAC.String() {
			t.Errorf("%s: eth dst = %v, want A's pod MAC", name, got)
		}
		if got := net.HardwareAddr(pkt[6:12]); got.String() != hostMAC.String() {
			t.Errorf("%s: eth src = %v, want A's host veth MAC", name, got)
		}
		if udp {
			verifyIPv4AndUDP(t, pkt, gwIP, podA, zero)
		} else {
			verifyIPv4AndTCP(t, pkt, gwIP, podA)
		}
	}
	check("SYN-ACK", podSend(podR, podA, 6, 7000, 40001, 0x12, false), false, false)
	if ret, _ := run(t, d.coll.Programs["netdp_egress"], toPeer(podA, 6, 40001, 7000, 0x10, false)); ret != tcActRedirect {
		t.Fatalf("ACK: verdict %d", ret)
	}
	check("data", podSend(podR, podA, 6, 7000, 40001, 0x18, false), false, false)
	for i, zero := range []bool{false, true} {
		sport := uint16(50000 + i)
		if ret, _ := run(t, d.coll.Programs["netdp_egress"], toPeer(podA, 17, sport, 7001, 0, zero)); ret != tcActRedirect {
			t.Fatalf("udp: verdict %d", ret)
		}
		check("udp", podSend(podR, podA, 17, 7001, sport, 0, zero), true, zero)
	}
	if n := counter(t, d, "xpeer_in_reply"); n != 4 {
		t.Errorf("xpeer_in_reply = %d, want 4", n)
	}
}

// IPIP to a pod of this node passes only as above: everything else is dropped,
// not left to the kernel.
func TestXPeerIngressDropsUndeclared(t *testing.T) {
	d := loadXPeerForTest(t)
	cases := []struct {
		name string
		in   []byte
	}{
		{"from a node nothing declares", fromNode(otherNode, podSend(podR, podB, 6, 40001, 8080, 0x02, false))},
		{"a pod of the node the declaration does not name", fromNode(remoteNode, podSend(podX, podB, 6, 40001, 8080, 0x02, false))},
		{"a source the node does not run", fromNode(remoteNode, podSend(netip.MustParseAddr("10.201.0.9"), podB, 6, 40001, 8080, 0x02, false))},
		{"a pod of this node as the source", fromNode(remoteNode, podSend(podA, podB, 6, 40001, 8080, 0x02, false))},
		{"to a pod that declared nothing", fromNode(remoteNode, podSend(podR, podC, 6, 40001, 8080, 0x02, false))},
		{"to a port not declared", fromNode(remoteNode, podSend(podR, podB, 6, 40001, 8081, 0x02, false))},
		{"proto not declared", fromNode(remoteNode, podSend(podR, podB, 17, 40001, 8080, 0, false))},
		{"an answer to a pod that dialled nothing", fromNode(remoteNode, podSend(podR, podA, 6, 7000, 40009, 0x12, false))},
		{"to the gateway", fromNode(remoteNode, podSend(podR, gwIP, 6, 40001, 8080, 0x02, false))},
	}
	for _, c := range cases {
		ret, _ := run(t, d.coll.Programs["netdp_ingress"], c.in)
		if c.name == "to the gateway" {
			// Not a pod of this node: left alone like any foreign IPIP.
			if ret != tcActOK {
				t.Errorf("%s: verdict %d, want TC_ACT_OK", c.name, ret)
			}
			continue
		}
		if ret != tcActShot {
			t.Errorf("%s: verdict %d, want TC_ACT_SHOT", c.name, ret)
		}
	}
	if n := counter(t, d, "xpeer_in_denied"); n != uint64(len(cases)-1) {
		t.Errorf("xpeer_in_denied = %d, want %d", n, len(cases)-1)
	}
	if n := counter(t, d, "xpeer_in") + counter(t, d, "xpeer_in_reply"); n != 0 {
		t.Errorf("xpeer_in + xpeer_in_reply = %d, want 0", n)
	}
}

// A pod reaches a pod of another node only on what that pod declared for it,
// and answers only on a connection it was asked on.
func TestXPeerEgressDropsUndeclared(t *testing.T) {
	d := loadXPeerForTest(t)
	cases := []struct {
		name string
		in   []byte
	}{
		{"pod the declaration does not name", toPeer(podC, 6, 40001, 7000, 0x02, false)},
		{"declared for a container not on the node", toPeer(podA, 6, 40001, 7002, 0x02, false)},
		{"proto not declared", toPeer(podA, 17, 40001, 7000, 0, false)},
		{"the remote pod's IP, not the gateway", podSend(podA, podR, 6, 40001, 7000, 0x02, false)},
		{"a remote pod that declared nothing", podSend(podA, podX, 6, 40001, 7000, 0x02, false)},
		{"owner answering a pod that dialled nothing", podSend(podB, podR, 6, 8080, 40001, 0x12, false)},
		{"owner from a port that is not a peer port", podSend(podB, podR, 6, 9090, 40001, 0x12, false)},
	}
	for _, c := range cases {
		if ret, _ := run(t, d.coll.Programs["netdp_egress"], c.in); ret != tcActShot {
			t.Errorf("%s: verdict %d, want TC_ACT_SHOT", c.name, ret)
		}
	}
	if n := counter(t, d, "xpeer_out") + counter(t, d, "xpeer_reply"); n != 0 {
		t.Errorf("xpeer counters = %d, want 0", n)
	}
}

// When R moves to another node, B's answers to the connection R opened from
// the old one stop, and the old node no longer speaks for R. When R's
// declaration goes, A no longer reaches it.
func TestXPeerFollowsTheDeclarations(t *testing.T) {
	d := loadXPeerForTest(t)
	if ret, _ := run(t, d.coll.Programs["netdp_ingress"], fromNode(remoteNode, podSend(podR, podB, 6, 40001, 8080, 0x02, false))); ret != tcActRedirect {
		t.Fatalf("request: verdict %d", ret)
	}
	rs := remoteEndpoints(t)
	rs[0].Node = otherNode
	if err := d.SetRemoteEndpoints(rs); err != nil {
		t.Fatal(err)
	}
	if ret, _ := run(t, d.coll.Programs["netdp_egress"], podSend(podB, podR, 6, 8080, 40001, 0x12, false)); ret != tcActShot {
		t.Errorf("answer to the connection from R's old node: verdict %d, want TC_ACT_SHOT", ret)
	}
	if ret, _ := run(t, d.coll.Programs["netdp_ingress"], fromNode(remoteNode, podSend(podR, podB, 6, 40002, 8080, 0x02, false))); ret != tcActShot {
		t.Errorf("R from its old node: verdict %d, want TC_ACT_SHOT", ret)
	}
	if ret, _ := run(t, d.coll.Programs["netdp_ingress"], fromNode(otherNode, podSend(podR, podB, 6, 40002, 8080, 0x02, false))); ret != tcActRedirect {
		t.Errorf("R from its new node: verdict %d, want TC_ACT_REDIRECT", ret)
	}
	if ret, _ := run(t, d.coll.Programs["netdp_egress"], toPeer(podA, 6, 40001, 7000, 0x02, false)); ret != tcActRedirect {
		t.Fatalf("A to R before its declaration goes: verdict %d", ret)
	}
	rs[0].PeerPorts = nil
	if err := d.SetRemoteEndpoints(rs); err != nil {
		t.Fatal(err)
	}
	if ret, _ := run(t, d.coll.Programs["netdp_egress"], toPeer(podA, 6, 40001, 7000, 0x10, false)); ret != tcActShot {
		t.Errorf("A to R after its declaration went: verdict %d, want TC_ACT_SHOT", ret)
	}
	if ret, _ := run(t, d.coll.Programs["netdp_ingress"], fromNode(otherNode, podSend(podR, podA, 6, 7000, 40001, 0x12, false))); ret != tcActShot {
		t.Errorf("R's answer after its declaration went: verdict %d, want TC_ACT_SHOT", ret)
	}
	// The same-node peer port of B is untouched.
	if ret, _ := run(t, d.coll.Programs["netdp_egress"], toPeer(podA, 6, 40005, 8080, 0x02, false)); ret != tcActRedirect {
		t.Errorf("A to B on this node: verdict %d, want TC_ACT_REDIRECT", ret)
	}
}

// LoadObject carries the connections from other nodes and fills the new maps.
func TestReloadKeepsXPeerFlows(t *testing.T) {
	d := loadXPeerForTest(t)
	if ret, _ := run(t, d.coll.Programs["netdp_ingress"], fromNode(remoteNode, podSend(podR, podB, 6, 40001, 8080, 0x02, false))); ret != tcActRedirect {
		t.Fatalf("request: verdict %d", ret)
	}
	if err := d.LoadObject(objPath); err != nil {
		t.Fatal(err)
	}
	if ret, _ := run(t, d.coll.Programs["netdp_egress"], podSend(podB, podR, 6, 8080, 40001, 0x12, false)); ret != tcActRedirect {
		t.Errorf("answer after reload: verdict %d, want TC_ACT_REDIRECT", ret)
	}
	if ret, _ := run(t, d.coll.Programs["netdp_egress"], toPeer(podA, 6, 40001, 7000, 0x02, false)); ret != tcActRedirect {
		t.Errorf("A to R after reload: verdict %d, want TC_ACT_REDIRECT", ret)
	}
}

func TestClaimAllPeers(t *testing.T) {
	ipOf := map[string][4]byte{"a": podA.As4(), "b": podB.As4()}
	claims := []peerClaim{{name: "b", dest: podBDest(), ports: peerRules(t, "b", "tcp:8080:r", "tcp:8080:a", "udp:53:a")}}
	remote := []workload.RemoteEndpoint{
		// Owner of tcp:7000 for a; tcp:9000 names only containers elsewhere.
		{Name: "r", Node: remoteNode, PodIP: podR, PeerPorts: peerRules(t, "r", "tcp:7000:a", "tcp:9000:s")},
		// Contests b's udp:53 for a: no one gets it.
		{Name: "s", Node: otherNode, PodIP: podX, PeerPorts: peerRules(t, "s", "udp:53:a")},
		// Left out: a pod of this node by name, by IP, or twice by IP.
		{Name: "a", Node: remoteNode, PodIP: netip.MustParseAddr("10.201.0.7")},
		{Name: "y", Node: remoteNode, PodIP: podB},
		{Name: "z1", Node: remoteNode, PodIP: netip.MustParseAddr("10.201.0.8"), PeerPorts: peerRules(t, "z1", "tcp:7100:a")},
		{Name: "z2", Node: otherNode, PodIP: netip.MustParseAddr("10.201.0.8")},
		{Name: "v6", Node: remoteNode, PodIP: netip.MustParseAddr("2001:db8::1")},
	}
	s, errs := claimAllPeers(claims, ipOf, remote)
	wantErrs := []string{"udp:53 declared by b, s: no one gets it", "a: reported on node", "y (node", "z1 (node", "z2 (node", "v6 (another node)"}
	if len(errs) != len(wantErrs) {
		t.Errorf("errs %v, want %d", errs, len(wantErrs))
	}
	for _, w := range wantErrs {
		found := false
		for _, e := range errs {
			found = found || strings.Contains(e.Error(), w)
		}
		if !found {
			t.Errorf("no error with %q in %v", w, errs)
		}
	}
	if len(s.in) != 1 {
		t.Errorf("local owners %v, want b's tcp:8080 only", s.in)
	}
	wantX := map[portKey][4]byte{{Proto: ipprotoTCP, Port: be16(7000)}: podR.As4()}
	if len(s.xin) != len(wantX) || s.xin[portKey{Proto: ipprotoTCP, Port: be16(7000)}] != podR.As4() {
		t.Errorf("remote owners %v, want %v", s.xin, wantX)
	}
	wantPods := map[[4]byte][4]byte{podR.As4(): remoteNode.As4(), podX.As4(): otherNode.As4()}
	if len(s.xpods) != len(wantPods) {
		t.Errorf("remote pods %v, want %v", s.xpods, wantPods)
	}
	for k, v := range wantPods {
		if s.xpods[k] != v {
			t.Errorf("remote pod %v on %v, want %v", netip.AddrFrom4(k), netip.AddrFrom4(s.xpods[k]), netip.AddrFrom4(v))
		}
	}
	wantAllow := map[peerAllowKey]bool{
		{SrcIP: podR.As4(), DstIP: podB.As4(), Proto: ipprotoTCP, Port: be16(8080)}: true,
		{SrcIP: podA.As4(), DstIP: podB.As4(), Proto: ipprotoTCP, Port: be16(8080)}: true,
		{SrcIP: podA.As4(), DstIP: podR.As4(), Proto: ipprotoTCP, Port: be16(7000)}: true,
	}
	if len(s.allow) != len(wantAllow) {
		t.Errorf("allows %v, want %v", s.allow, wantAllow)
	}
	for k := range wantAllow {
		if !s.allow[k] {
			t.Errorf("missing allow %+v", k)
		}
	}
}

// A port an owner here and an owner on another node both declare for pods
// here goes to neither.
func TestClaimAllPeersContestedAcrossNodes(t *testing.T) {
	ipOf := map[string][4]byte{"a": podA.As4(), "b": podB.As4()}
	claims := []peerClaim{{name: "b", dest: podBDest(), ports: peerRules(t, "b", "tcp:7000:a")}}
	remote := []workload.RemoteEndpoint{{Name: "r", Node: remoteNode, PodIP: podR, PeerPorts: peerRules(t, "r", "tcp:7000:a")}}
	s, errs := claimAllPeers(claims, ipOf, remote)
	if len(errs) != 1 || !strings.Contains(errs[0].Error(), "tcp:7000 declared by b, r: no one gets it") {
		t.Fatalf("errs %v, want one contested-port error", errs)
	}
	if len(s.in)+len(s.xin)+len(s.allow) != 0 {
		t.Errorf("in %v xin %v allow %v, want none", s.in, s.xin, s.allow)
	}
}

// Even if netdp_xpeer_pods placed a pod of this node on another node (the
// agent never writes that), IPIP from there does not speak for it.
func TestXPeerIngressRefusesALocalSource(t *testing.T) {
	d := loadXPeerForTest(t)
	if err := d.coll.Maps["netdp_xpeer_pods"].Put(podA.As4(), remoteNode.As4()); err != nil {
		t.Fatal(err)
	}
	// B allows A on tcp:8080 (on this node): only the IPIP path is refused.
	if ret, _ := run(t, d.coll.Programs["netdp_ingress"], fromNode(remoteNode, podSend(podA, podB, 6, 40001, 8080, 0x02, false))); ret != tcActShot {
		t.Fatalf("verdict %d, want TC_ACT_SHOT", ret)
	}
	if n := counter(t, d, "xpeer_in_denied"); n != 1 {
		t.Errorf("xpeer_in_denied = %d, want 1", n)
	}
}

// IPIP to a pod that netdp_ingress cannot read in place (outer options, a
// first fragment) is dropped; to anything else it is left to the kernel.
func TestXPeerIngressDropsUnreadableIPIPToAPod(t *testing.T) {
	d := loadXPeerForTest(t)
	withOuter := func(frame []byte, mutate func(ip []byte) []byte) []byte {
		ip := mutate(append([]byte(nil), frame[14:34]...))
		binary.BigEndian.PutUint16(ip[10:], 0)
		binary.BigEndian.PutUint16(ip[10:], csum(ip, 0))
		return append(append(append([]byte(nil), frame[:14]...), ip...), frame[34:]...)
	}
	options := func(ip []byte) []byte {
		ip[0] = 0x46 // a 4-byte option (NOP x4)
		binary.BigEndian.PutUint16(ip[2:], binary.BigEndian.Uint16(ip[2:])+4)
		return append(ip, 1, 1, 1, 1)
	}
	firstFragment := func(ip []byte) []byte {
		ip[6] |= 0x20 // MF
		return ip
	}
	toPod := fromNode(remoteNode, podSend(podR, podB, 6, 40001, 8080, 0x02, false))
	toOther := fromNode(remoteNode, podSend(podR, netip.MustParseAddr("10.200.9.9"), 6, 40001, 8080, 0x02, false))
	for _, c := range []struct {
		name string
		in   []byte
		want uint32
	}{
		{"options, to a pod", withOuter(toPod, options), tcActShot},
		{"first fragment, to a pod", withOuter(toPod, firstFragment), tcActShot},
		{"options, to no pod", withOuter(toOther, options), tcActOK},
		{"first fragment, to no pod", withOuter(toOther, firstFragment), tcActOK},
	} {
		if ret, _ := run(t, d.coll.Programs["netdp_ingress"], c.in); ret != c.want {
			t.Errorf("%s: verdict %d, want %d", c.name, ret, c.want)
		}
	}
	if n := counter(t, d, "xpeer_in"); n != 0 {
		t.Errorf("xpeer_in = %d, want 0", n)
	}
}

// bindTestNIC points d at an Ethernet device of this netns (the test
// container's eth0, say), so that the MTU check has a device whose
// link-layer header it counts, and returns that device's MTU.
func bindTestNIC(t *testing.T, d *Datapath) int {
	t.Helper()
	links, err := netlink.LinkList()
	if err != nil {
		cannotRun(t, "list links: %v", err)
	}
	var nic uint32
	mtu := 0
	for _, l := range links {
		a := l.Attrs()
		if a.EncapType == "ether" && len(a.HardwareAddr) == 6 && a.MTU >= 200 && a.MTU <= 9000 {
			nic, mtu = uint32(a.Index), a.MTU
			break
		}
	}
	if nic == 0 {
		cannotRun(t, "no Ethernet device in this netns")
	}
	d.mu.Lock()
	d.cfg.NICIfindex = nic
	err = d.writeConfig()
	d.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	return mtu
}

// sized is a frame from src to dst whose IPv4 packet is ipLen bytes long:
// a UDP datagram, or a TCP segment (flags) with DF set.
func sized(src, dst netip.Addr, proto byte, sport, dport uint16, flags byte, ipLen int) []byte {
	var l4 []byte
	if proto == 17 {
		l4 = udpDatagram(src, dst, sport, dport, make([]byte, ipLen-20-8), false)
	} else {
		l4 = tcpSegmentFlags(src, dst, sport, dport, flags, make([]byte, ipLen-20-20))
	}
	frame := append(eth(hostMAC, podMAC), append(ipHeader(src, dst, proto, len(l4)), l4...)...)
	if proto == 6 {
		frame = withDF(frame)
	}
	return frame
}

// verifyTooBig checks that out is the ICMP Fragmentation Needed the pod gets
// for in: from the gateway to in's source, back to the MAC in came from,
// carrying pmtu and quoting the head of in's IPv4 packet unchanged.
func verifyTooBig(t *testing.T, name string, out, in []byte, pmtu int) {
	t.Helper()
	if len(out) != 14+20+8+28 {
		t.Fatalf("%s: frame of %d bytes, want %d", name, len(out), 14+20+8+28)
	}
	if !bytesEqual(out[0:6], in[6:12]) || !bytesEqual(out[6:12], in[0:6]) {
		t.Errorf("%s: eth %x -> %x, want %x -> %x (back to the pod)", name, out[6:12], out[0:6], in[0:6], in[6:12])
	}
	if et := binary.BigEndian.Uint16(out[12:14]); et != 0x0800 {
		t.Errorf("%s: ethertype %#x, want IPv4", name, et)
	}
	ip := out[14:34]
	if ip[0] != 0x45 || ip[9] != 1 || ip[8] != 64 {
		t.Errorf("%s: IPv4 version/ihl %#x protocol %d ttl %d, want 0x45, 1 (ICMP), 64", name, ip[0], ip[9], ip[8])
	}
	if got := binary.BigEndian.Uint16(ip[2:]); got != 20+8+28 {
		t.Errorf("%s: total length %d, want %d", name, got, 20+8+28)
	}
	if c := csum(ip, 0); c != 0 {
		t.Errorf("%s: IPv4 checksum invalid (residue %#x)", name, c)
	}
	if got := netip.AddrFrom4([4]byte(ip[12:16])); got != gwIP {
		t.Errorf("%s: src = %v, want the gateway %v", name, got, gwIP)
	}
	if got, want := netip.AddrFrom4([4]byte(ip[16:20])), netip.AddrFrom4([4]byte(in[26:30])); got != want {
		t.Errorf("%s: dst = %v, want the sender %v", name, got, want)
	}
	icmp := out[34 : 34+8+28]
	if icmp[0] != 3 || icmp[1] != 4 {
		t.Errorf("%s: ICMP type %d code %d, want 3 (Destination Unreachable) 4 (Fragmentation Needed)", name, icmp[0], icmp[1])
	}
	if got := int(binary.BigEndian.Uint16(icmp[6:8])); got != pmtu {
		t.Errorf("%s: next-hop MTU %d, want %d", name, got, pmtu)
	}
	if got := binary.BigEndian.Uint16(icmp[4:6]); got != 0 {
		t.Errorf("%s: unused field %#x, want 0", name, got)
	}
	if c := csum(icmp, 0); c != 0 {
		t.Errorf("%s: ICMP checksum invalid (residue %#x)", name, c)
	}
	if !bytesEqual(icmp[8:], in[14:14+28]) {
		t.Errorf("%s: quote %x, want the packet's head as sent %x", name, icmp[8:], in[14:14+28])
	}
}

func bytesEqual(a, b []byte) bool { return string(a) == string(b) }

// A packet that would no longer fit the NIC once encapsulated is not sent:
// the pod gets ICMP Fragmentation Needed from the gateway with the NIC's MTU
// minus 20, quoting the packet as the pod sent it (to the gateway, for the
// dialler), so its socket finds the error. 20 bytes less is encapsulated.
// Both ways: the dialler's request and the owner's answer.
func TestXPeerAnswersWhatNoLongerFits(t *testing.T) {
	d := loadXPeerForTest(t)
	mtu := bindTestNIC(t, d)
	egress := d.coll.Programs["netdp_egress"]

	// A's request to R's peer ports: UDP, and a TCP segment with DF.
	for _, c := range []struct {
		name  string
		proto byte
		port  uint16
		flags byte
	}{
		{"udp request", 17, 7001, 0},
		{"tcp request", 6, 7000, 0x18},
	} {
		in := sized(podA, gwIP, c.proto, 40001, c.port, c.flags, mtu)
		ret, out := runGSO(t, egress, in, 0)
		if ret != tcActRedirect {
			t.Fatalf("%s of MTU: verdict %d, want TC_ACT_REDIRECT (back to the pod)", c.name, ret)
		}
		verifyTooBig(t, c.name+" of MTU", out, in, mtu-20)
		small := sized(podA, gwIP, c.proto, 40001, c.port, c.flags, mtu-20)
		ret, out = run(t, egress, small)
		if ret != tcActRedirect {
			t.Fatalf("%s of MTU-20: verdict %d, want TC_ACT_REDIRECT", c.name, ret)
		}
		if n := binary.BigEndian.Uint16(out[16:18]); int(n) != mtu {
			t.Errorf("%s of MTU-20: outer total length %d, want %d", c.name, n, mtu)
		}
		verifyEncap(t, c.name+" of MTU-20", out, small, remoteNode)
	}

	// B's answer to R, on a connection R opened.
	if ret, _ := run(t, d.coll.Programs["netdp_ingress"], fromNode(remoteNode, podSend(podR, podB, 17, 50000, 5353, 0, false))); ret != tcActRedirect {
		t.Fatalf("R -> B: verdict %d", ret)
	}
	in := sized(podB, podR, 17, 5353, 50000, 0, mtu)
	ret, out := runGSO(t, egress, in, 0)
	if ret != tcActRedirect {
		t.Fatalf("answer of MTU: verdict %d, want TC_ACT_REDIRECT (back to the pod)", ret)
	}
	verifyTooBig(t, "answer of MTU", out, in, mtu-20)
	small := sized(podB, podR, 17, 5353, 50000, 0, mtu-20)
	if ret, out = run(t, egress, small); ret != tcActRedirect {
		t.Fatalf("answer of MTU-20: verdict %d, want TC_ACT_REDIRECT", ret)
	}
	verifyEncap(t, "answer of MTU-20", out, small, remoteNode)

	if n := counter(t, d, "xpeer_too_big"); n != 3 {
		t.Errorf("xpeer_too_big = %d, want 3", n)
	}
	if n := counter(t, d, "xpeer_out"); n != 2 {
		t.Errorf("xpeer_out = %d, want 2 (only what fits)", n)
	}
	if n := counter(t, d, "xpeer_reply"); n != 1 {
		t.Errorf("xpeer_reply = %d, want 1 (only what fits)", n)
	}
}

// runGSO runs prog on in as a GSO packet of segment size gso (0: not GSO) on
// the loopback device, and returns the verdict and the frame as it left,
// trimmed to its length. The context is struct __sk_buff up to gso_size
// (offsets from <linux/bpf.h>), which BPF_PROG_TEST_RUN takes from userspace.
func runGSO(t *testing.T, prog *ebpf.Program, in []byte, gso uint32) (uint32, []byte) {
	t.Helper()
	const (
		offIngressIfindex = 36
		offIfindex        = 40
		offGSOSegs        = 164
		offGSOSize        = 176
		ctxSize           = 192
	)
	ctx := make([]byte, ctxSize)
	binary.NativeEndian.PutUint32(ctx[offIngressIfindex:], loIfindex)
	binary.NativeEndian.PutUint32(ctx[offIfindex:], loIfindex)
	if gso != 0 {
		binary.NativeEndian.PutUint32(ctx[offGSOSegs:], 2)
		binary.NativeEndian.PutUint32(ctx[offGSOSize:], gso)
	}
	opts := ebpf.RunOptions{Data: in, DataOut: make([]byte, len(in)+64), Context: ctx}
	ret, err := prog.Run(&opts)
	if err != nil {
		if gso != 0 {
			t.Skipf("test run with gso_size (kernel too old?): %v", err)
		}
		t.Fatalf("test run: %v", err)
	}
	return ret, opts.DataOut
}

// A GSO packet is cut into segments after encapsulation: it is sized by its
// segments, not its length. Segments that would not fit even 20 bytes
// shorter (a UDP GSO packet, whose segments cannot shrink, or segments larger
// than the NIC's MTU) are answered with Fragmentation Needed, as a single
// packet is; segments that fit are not. BPF_PROG_TEST_RUN builds a GSO skb
// without a GSO type, which bpf_skb_adjust_room refuses: what is not answered
// ends there (out_err) instead of in IPIP. TestXPeerRealFullSize encapsulates
// real GSO packets.
func TestXPeerSizesGSOBySegment(t *testing.T) {
	d := loadXPeerForTest(t)
	mtu := bindTestNIC(t, d)
	egress := d.coll.Programs["netdp_egress"]
	// Short frames: a GSO packet's length does not count, its segments do.
	tcp := func() []byte { return sized(podA, gwIP, 6, 40001, 7000, 0x10, 200) }
	udp := func() []byte { return sized(podA, gwIP, 17, 40001, 7001, 0, 200) }
	for _, c := range []struct {
		name   string
		in     []byte
		gso    int
		answer bool
	}{
		{"tcp segments that fit encapsulated", tcp(), mtu - 20 - 40, false},
		{"tcp segments larger than the NIC's MTU", tcp(), mtu - 40 + 1, true},
		{"udp segments that fit encapsulated", udp(), mtu - 20 - 28, false},
		{"udp segments that fit only unencapsulated", udp(), mtu - 28, true},
	} {
		big, errs := counter(t, d, "xpeer_too_big"), counter(t, d, "out_err")
		ret, out := runGSO(t, egress, c.in, uint32(c.gso))
		switch {
		case c.answer:
			if ret != tcActRedirect {
				t.Fatalf("%s: verdict %d, want TC_ACT_REDIRECT (back to the pod)", c.name, ret)
			}
			verifyTooBig(t, c.name, out, c.in, mtu-20)
		case ret == tcActRedirect:
			verifyEncap(t, c.name, out, c.in, remoteNode)
		case counter(t, d, "out_err") == errs+1:
			// Refused by bpf_skb_adjust_room (no GSO type): not answered.
		default:
			t.Errorf("%s: verdict %d, want it encapsulated", c.name, ret)
		}
		if got := counter(t, d, "xpeer_too_big") - big; (got == 1) != c.answer {
			t.Errorf("%s: xpeer_too_big +%d, want +%d", c.name, got, btoi(c.answer))
		}
	}
}

// adoptedForTest is what a taken-over datapath held for a (veth 11) and b
// (veth 12) on this node and r on another: r reaches b's tcp:8080, a reaches
// r's tcp:7000 and b's tcp:8080.
func adoptedForTest() *adoptedRemote {
	return &adoptedRemote{
		allow: map[peerAllowKey]bool{
			{SrcIP: podR.As4(), DstIP: podB.As4(), Proto: ipprotoTCP, Port: be16(8080)}: true,
			{SrcIP: podA.As4(), DstIP: podB.As4(), Proto: ipprotoTCP, Port: be16(8080)}: true,
			{SrcIP: podA.As4(), DstIP: podR.As4(), Proto: ipprotoTCP, Port: be16(7000)}: true,
		},
		xin:     map[portKey][4]byte{{Proto: ipprotoTCP, Port: be16(7000)}: podR.As4()},
		xpods:   map[[4]byte][4]byte{podR.As4(): remoteNode.As4()},
		podVeth: map[[4]byte]uint32{podA.As4(): 11, podB.As4(): 12},
	}
}

// An agent that restarted without the control plane knows its pods (the
// restored container set) but no remote endpoint: the set built from that
// alone has no other node in it, and keepAdoptedRemote puts the taken-over
// entries between nodes back, for the pods that are what they were.
func TestKeepAdoptedRemote(t *testing.T) {
	ipOf := map[string][4]byte{"a": podA.As4(), "b": podB.As4()}
	claims := []peerClaim{{name: "b", dest: podBDest(), ports: peerRules(t, "b", "tcp:8080:r", "tcp:8080:a")}}
	rToB := peerAllowKey{SrcIP: podR.As4(), DstIP: podB.As4(), Proto: ipprotoTCP, Port: be16(8080)}
	aToB := peerAllowKey{SrcIP: podA.As4(), DstIP: podB.As4(), Proto: ipprotoTCP, Port: be16(8080)}
	aToR := peerAllowKey{SrcIP: podA.As4(), DstIP: podR.As4(), Proto: ipprotoTCP, Port: be16(7000)}
	x7000 := portKey{Proto: ipprotoTCP, Port: be16(7000)}
	build := func(claims []peerClaim, ipOf map[string][4]byte, podVeth map[[4]byte]uint32) peerSet {
		ps, errs := claimAllPeers(claims, ipOf, nil)
		if len(errs) != 0 {
			t.Fatalf("claimAllPeers: %v", errs)
		}
		if ps.allow[rToB] || ps.allow[aToR] || len(ps.xin) != 0 || len(ps.xpods) != 0 {
			t.Fatalf("the set without remote endpoints holds another node: %+v", ps)
		}
		keepAdoptedRemote(&ps, adoptedForTest(), claims, ipOf, podVeth)
		return ps
	}

	// The same pods on the same veths: everything between nodes stays.
	ps := build(claims, ipOf, map[[4]byte]uint32{podA.As4(): 11, podB.As4(): 12})
	if !ps.allow[rToB] || !ps.allow[aToR] || !ps.allow[aToB] || len(ps.allow) != 3 {
		t.Errorf("allows %v, want r->b, a->r and a->b", ps.allow)
	}
	if ps.xin[x7000] != podR.As4() || ps.xpods[podR.As4()] != remoteNode.As4() {
		t.Errorf("remote owner %v, remote pods %v: want r's tcp:7000 on its node", ps.xin, ps.xpods)
	}

	// b was recreated (another veth): nothing is let in to the new pod; a,
	// unchanged, still reaches r.
	ps = build(claims, ipOf, map[[4]byte]uint32{podA.As4(): 11, podB.As4(): 99})
	if ps.allow[rToB] || !ps.allow[aToR] {
		t.Errorf("b recreated: allows %v, want a->r kept and r->b gone", ps.allow)
	}
	// a was recreated: it does not inherit the allow to r.
	ps = build(claims, ipOf, map[[4]byte]uint32{podA.As4(): 98, podB.As4(): 12})
	if ps.allow[aToR] || !ps.allow[rToB] {
		t.Errorf("a recreated: allows %v, want r->b kept and a->r gone", ps.allow)
	}

	// b's declaration no longer names a container of another node: r's allow goes.
	onlyA := []peerClaim{{name: "b", dest: podBDest(), ports: peerRules(t, "b", "tcp:8080:a")}}
	ps = build(onlyA, ipOf, map[[4]byte]uint32{podA.As4(): 11, podB.As4(): 12})
	if ps.allow[rToB] {
		t.Errorf("r->b kept though b names no container of another node: %v", ps.allow)
	}
	// b no longer declares the port at all.
	ps = build(nil, ipOf, map[[4]byte]uint32{podA.As4(): 11, podB.As4(): 12})
	if ps.allow[rToB] || len(ps.in) != 0 {
		t.Errorf("r->b kept though b declares nothing: %v", ps.allow)
	}

	// r's address is now a pod's of this node: nothing of r stays.
	withC := map[string][4]byte{"a": podA.As4(), "b": podB.As4(), "c": podR.As4()}
	ps = build(claims, withC, map[[4]byte]uint32{podA.As4(): 11, podB.As4(): 12, podR.As4(): 13})
	if len(ps.xpods) != 0 || len(ps.xin) != 0 || ps.allow[rToB] || ps.allow[aToR] {
		t.Errorf("r's address reused here: %+v", ps)
	}

	// Two pods here now declare tcp:7000: neither owns it, and r does not
	// get it back either.
	both := append([]peerClaim{
		{name: "a", dest: podDest{Ifindex: 11, PodIP: podA.As4()}, ports: peerRules(t, "a", "tcp:7000:b")},
		{name: "b2", dest: podBDest(), ports: peerRules(t, "b2", "tcp:7000:a")},
	}, claims...)
	contested, errs := claimAllPeers(both, ipOf, nil)
	if _, owned := contested.in[x7000]; owned || len(errs) != 1 {
		t.Fatalf("tcp:7000 declared twice here: owner %v, errs %v; want no owner and one error", contested.in, errs)
	}
	keepAdoptedRemote(&contested, adoptedForTest(), both, ipOf, map[[4]byte]uint32{podA.As4(): 11, podB.As4(): 12})
	if _, ok := contested.xin[x7000]; ok || contested.allow[aToR] {
		t.Errorf("tcp:7000 contested here: remote owner %v allows %v, want r not to get it", contested.xin, contested.allow)
	}

	// A pod here that now declares tcp:7000 owns it: r's entry does not come back.
	owns := append([]peerClaim{{name: "a", dest: podDest{Ifindex: 11, PodIP: podA.As4()}, ports: peerRules(t, "a", "tcp:7000:b")}}, claims...)
	ps = build(owns, ipOf, map[[4]byte]uint32{podA.As4(): 11, podB.As4(): 12})
	if _, ok := ps.xin[x7000]; ok || ps.allow[aToR] {
		t.Errorf("tcp:7000 declared here: remote owner %v allows %v", ps.xin, ps.allow)
	}
}

// stubLinks makes SetEndpoints find the host veth of each sandbox in veths
// (sandbox ID -> ifindex) without a kernel.
func stubLinks(t *testing.T, veths map[string]int) {
	t.Helper()
	byName := map[string]int{}
	for sandbox, idx := range veths {
		name, err := podnet.HostVethName(sandbox)
		if err != nil {
			t.Fatal(err)
		}
		byName[name] = idx
	}
	lookup, list := linkByName, linkList
	linkByName = func(name string) (netlink.Link, error) {
		idx, ok := byName[name]
		if !ok {
			return nil, fmt.Errorf("no link %s", name)
		}
		return &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name, Index: idx}}, nil
	}
	linkList = func() ([]netlink.Link, error) { return nil, nil }
	t.Cleanup(func() { linkByName, linkList = lookup, list })
}

// adoptedDatapathForTest is a Datapath as taking over pins leaves it (pin.go:
// the state read back, then the hold), without an object: SetEndpoints then
// computes the state it would write.
func adoptedDatapathForTest(t *testing.T) (*Datapath, []workload.Endpoint) {
	t.Helper()
	// The host veth is named after the head of the sandbox ID.
	sbA, sbB := "a"+strings.Repeat("0", 63), "b"+strings.Repeat("0", 63)
	stubLinks(t, map[string]int{sbA: 11, sbB: 12})
	a := adoptedForTest()
	d := New(nil)
	d.peerAllow, d.xpeerIn, d.xpeerPods, d.podVeth = a.allow, a.xin, a.xpods, a.podVeth
	d.adoptedPeers = true
	d.holdAdoptedRemoteLocked()
	return d, []workload.Endpoint{
		{Name: "a", SandboxID: sbA, PodIP: podA},
		{Name: "b", SandboxID: sbB, PodIP: podB, PeerPorts: peerRules(t, "b", "tcp:8080:r", "tcp:8080:a")},
	}
}

// The path of an agent that restarted without the control plane: it takes the
// pinned datapath over, then syncs the endpoints of the restored set, with no
// remote endpoint. What the datapath held between nodes is still there after
// that sync, and after the next one.
func TestSetEndpointsKeepsAdoptedRemote(t *testing.T) {
	d, eps := adoptedDatapathForTest(t)
	rToB := peerAllowKey{SrcIP: podR.As4(), DstIP: podB.As4(), Proto: ipprotoTCP, Port: be16(8080)}
	aToB := peerAllowKey{SrcIP: podA.As4(), DstIP: podB.As4(), Proto: ipprotoTCP, Port: be16(8080)}
	aToR := peerAllowKey{SrcIP: podA.As4(), DstIP: podR.As4(), Proto: ipprotoTCP, Port: be16(7000)}
	x7000 := portKey{Proto: ipprotoTCP, Port: be16(7000)}
	for i := 0; i < 2; i++ {
		if err := d.SetEndpoints(eps); err != nil {
			t.Fatal(err)
		}
		if !d.peerAllow[rToB] || !d.peerAllow[aToR] || !d.peerAllow[aToB] {
			t.Fatalf("sync %d: allows %v, want r->b, a->r and a->b", i, d.peerAllow)
		}
		if d.xpeerIn[x7000] != podR.As4() || d.xpeerPods[podR.As4()] != remoteNode.As4() {
			t.Fatalf("sync %d: remote owner %v, remote pods %v: want r's tcp:7000 on its node", i, d.xpeerIn, d.xpeerPods)
		}
	}
	// The control plane's remote endpoints end the hold: an empty set leaves
	// nothing between nodes, and the allow inside the node stays.
	if err := d.SetRemoteEndpoints(nil); err != nil {
		t.Fatal(err)
	}
	if d.peerAllow[rToB] || d.peerAllow[aToR] || len(d.xpeerIn) != 0 || len(d.xpeerPods) != 0 || !d.peerAllow[aToB] {
		t.Fatalf("after SetRemoteEndpoints(nil): allows %v, remote owners %v, remote pods %v", d.peerAllow, d.xpeerIn, d.xpeerPods)
	}
}

// The owner drops the hold before it syncs declarations other than the ones
// the taken-over datapath was synced with (here b names r2, not r, any more):
// the maps hold addresses, so the hold could not tell that r is no longer
// named, and nothing between nodes is kept.
func TestDropAdoptedRemoteKeepsNothing(t *testing.T) {
	d, eps := adoptedDatapathForTest(t)
	eps[1].PeerPorts = peerRules(t, "b", "tcp:8080:r2", "tcp:8080:a")
	d.DropAdoptedRemote()
	if err := d.SetEndpoints(eps); err != nil {
		t.Fatal(err)
	}
	aToB := peerAllowKey{SrcIP: podA.As4(), DstIP: podB.As4(), Proto: ipprotoTCP, Port: be16(8080)}
	if len(d.peerAllow) != 1 || !d.peerAllow[aToB] || len(d.xpeerIn) != 0 || len(d.xpeerPods) != 0 {
		t.Fatalf("after the drop: allows %v, remote owners %v, remote pods %v; want a->b alone", d.peerAllow, d.xpeerIn, d.xpeerPods)
	}
}
