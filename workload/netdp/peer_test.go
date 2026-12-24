package netdp

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/on-keyday/kscale/workload"
	"github.com/on-keyday/kscale/workload/podnet"
)

// Peer ports: pod A reaches pod B of the same node at gateway:port only when B
// declared that port for A; B answers only on the connections A opened.
//
// B is podIP, which also steers VIP tcp:8080 and relays local tcp:9090 (so the
// peer path must win over those), A is podIP2, and podIP3 (C) is a pod B never
// named. Every pod is bound to the loopback, where BPF_PROG_TEST_RUN runs.

var (
	podB, podA, podC = podIP, podIP2, podIP3
	gwIP             = podnet.GatewayIP
	podBMAC          = net.HardwareAddr{0x02, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b}
	hostBMAC         = net.HardwareAddr{0x0a, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b}
)

func peerRules(t *testing.T, self string, entries ...string) []workload.PeerPort {
	t.Helper()
	p, err := workload.ParsePeerPorts(self, entries)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func podBDest() podDest {
	dest := podDest{Ifindex: 7, PodIP: podB.As4()}
	copy(dest.PodMAC[:], podBMAC)
	copy(dest.HostMAC[:], hostBMAC)
	return dest
}

// loadPeerForTest is loadForTest with A and C bound as pods and B ("b")
// declaring tcp:8080 and udp:5353 for A ("a"), and tcp:8081 for a container
// that is not on the node.
func loadPeerForTest(t *testing.T) *Datapath {
	t.Helper()
	d := loadForTest(t)
	d.mu.Lock()
	defer d.mu.Unlock()
	d.podVeth[podA.As4()] = loIfindex
	d.podVeth[podC.As4()] = loIfindex
	claims := []peerClaim{{name: "b", dest: podBDest(), ports: peerRules(t, "b", "tcp:8080:a", "udp:5353:a", "tcp:8081:elsewhere")}}
	ipOf := map[string][4]byte{"a": podA.As4(), "b": podB.As4(), "c": podC.As4()}
	in, allow, errs := claimPeers(claims, ipOf)
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	d.peerIn, d.peerAllow = in, allow
	if err := d.fillMaps(d.coll); err != nil {
		t.Fatal(err)
	}
	return d
}

// toPeer is what a pod at src sends to the gateway on dport.
func toPeer(src netip.Addr, proto byte, sport, dport uint16, flags byte, zeroCsum bool) []byte {
	return podSend(src, gwIP, proto, sport, dport, flags, zeroCsum)
}

func TestPeerRequestDNATsToOwner(t *testing.T) {
	d := loadPeerForTest(t)
	in := toPeer(podA, 6, 40001, 8080, 0x02, false)
	ret, out := run(t, d.coll.Programs["netdp_egress"], in)
	if ret != tcActRedirect {
		t.Fatalf("verdict %d, want TC_ACT_REDIRECT", ret)
	}
	pkt := out[:len(in)]
	if got := net.HardwareAddr(pkt[0:6]); got.String() != podBMAC.String() {
		t.Errorf("eth dst = %v, want B's pod MAC", got)
	}
	if got := net.HardwareAddr(pkt[6:12]); got.String() != hostBMAC.String() {
		t.Errorf("eth src = %v, want B's host veth MAC", got)
	}
	// The sender's address stays: B sees who dialled.
	verifyIPv4AndTCP(t, pkt, podA, podB)
	if sp, dp := binary.BigEndian.Uint16(pkt[34:36]), binary.BigEndian.Uint16(pkt[36:38]); sp != 40001 || dp != 8080 {
		t.Errorf("ports %d -> %d, want 40001 -> 8080", sp, dp)
	}
	if string(pkt[len(pkt)-5:]) != "query" {
		t.Errorf("payload corrupted: %q", pkt[len(pkt)-5:])
	}
	if n := counter(t, d, "peer_out"); n != 1 {
		t.Errorf("peer_out = %d", n)
	}
}

// B's answer goes back to A from the gateway: TCP (handshake from the
// half-open table, then the main one) and UDP with and without a checksum.
func TestPeerReplyReturnsToDialler(t *testing.T) {
	d := loadPeerForTest(t)
	if ret, _ := run(t, d.coll.Programs["netdp_egress"], toPeer(podA, 6, 40001, 8080, 0x02, false)); ret != tcActRedirect {
		t.Fatalf("SYN: verdict %d", ret)
	}
	checkReply := func(name string, in []byte, proto byte, zero bool) {
		t.Helper()
		ret, out := run(t, d.coll.Programs["netdp_egress"], in)
		if ret != tcActRedirect {
			t.Fatalf("%s: verdict %d, want TC_ACT_REDIRECT", name, ret)
		}
		pkt := out[:len(in)]
		// A's MACs, as its own packet carried them.
		if got := net.HardwareAddr(pkt[0:6]); got.String() != podMAC.String() {
			t.Errorf("%s: eth dst = %v, want A's pod MAC", name, got)
		}
		if got := net.HardwareAddr(pkt[6:12]); got.String() != hostMAC.String() {
			t.Errorf("%s: eth src = %v, want A's host veth MAC", name, got)
		}
		if proto == 6 {
			verifyIPv4AndTCP(t, pkt, gwIP, podA)
		} else {
			verifyIPv4AndUDP(t, pkt, gwIP, podA, zero)
		}
	}
	checkReply("SYN-ACK", podSend(podB, podA, 6, 8080, 40001, 0x12, false), 6, false)
	if ret, _ := run(t, d.coll.Programs["netdp_egress"], toPeer(podA, 6, 40001, 8080, 0x10, false)); ret != tcActRedirect {
		t.Fatalf("ACK: verdict %d", ret)
	}
	checkReply("data", podSend(podB, podA, 6, 8080, 40001, 0x18, false), 6, false)
	for i, zero := range []bool{false, true} {
		sport := uint16(50000 + i)
		if ret, _ := run(t, d.coll.Programs["netdp_egress"], toPeer(podA, 17, sport, 5353, 0, zero)); ret != tcActRedirect {
			t.Fatalf("udp zero checksum %v: verdict %d", zero, ret)
		}
		checkReply(fmt.Sprintf("udp zero checksum %v", zero), podSend(podB, podA, 17, 5353, sport, 0, zero), 17, zero)
	}
	if n := counter(t, d, "peer_reply"); n != 4 {
		t.Errorf("peer_reply = %d, want 4", n)
	}
	// The VIP path did not take the reply from B's VIP port 8080.
	if n := counter(t, d, "out_snat"); n != 0 {
		t.Errorf("out_snat = %d, want 0", n)
	}
}

// Nothing else passes between the pods, or to the node.
func TestPeerDropsUndeclared(t *testing.T) {
	d := loadPeerForTest(t)
	cases := []struct {
		name string
		in   []byte
	}{
		{"port not declared", toPeer(podA, 6, 40001, 8082, 0x02, false)},
		{"proto not declared", toPeer(podA, 17, 40001, 8080, 0, false)},
		{"pod the declaration does not name", toPeer(podC, 6, 40001, 8080, 0x02, false)},
		{"declared for a container not on the node", toPeer(podA, 6, 40001, 8081, 0x02, false)},
		{"the owner's pod IP, not the gateway", podSend(podA, podB, 6, 40001, 8080, 0x02, false)},
		{"the owner dialling its own peer port", toPeer(podB, 6, 40001, 8080, 0x02, false)},
		{"the node's address", podSend(podA, nodeIP, 6, 40001, 8080, 0x02, false)},
		{"owner to a pod that dialled nothing", podSend(podB, podC, 6, 8080, 40001, 0x12, false)},
		{"owner from a port that is not a peer port", podSend(podB, podA, 6, 9090, 40001, 0x10, false)},
	}
	for _, c := range cases {
		if ret, _ := run(t, d.coll.Programs["netdp_egress"], c.in); ret != tcActShot {
			t.Errorf("%s: verdict %d, want TC_ACT_SHOT", c.name, ret)
		}
	}
	if n := counter(t, d, "peer_out") + counter(t, d, "peer_reply"); n != 0 {
		t.Errorf("peer counters = %d, want 0", n)
	}
	if n := counter(t, d, "out_denied") + counter(t, d, "out_no_flow"); n != uint64(len(cases)) {
		t.Errorf("out_denied + out_no_flow = %d, want %d", n, len(cases))
	}
}

// The owner may only answer: not open a connection to the dialler, not answer
// a connection it was not asked on, not after the connection went quiet.
func TestPeerReplyNeedsTheConnection(t *testing.T) {
	d := loadPeerForTest(t)
	if ret, _ := run(t, d.coll.Programs["netdp_egress"], toPeer(podA, 6, 40001, 8080, 0x02, false)); ret != tcActRedirect {
		t.Fatalf("SYN: verdict %d", ret)
	}
	cases := []struct {
		name string
		in   []byte
	}{
		{"pure SYN on the connection", podSend(podB, podA, 6, 8080, 40001, 0x02, false)},
		{"other port of the dialler", podSend(podB, podA, 6, 8080, 40002, 0x12, false)},
		{"udp on the tcp connection's ports", podSend(podB, podA, 17, 8080, 40001, 0, false)},
	}
	for _, c := range cases {
		if ret, _ := run(t, d.coll.Programs["netdp_egress"], c.in); ret != tcActShot {
			t.Errorf("%s: verdict %d, want TC_ACT_SHOT", c.name, ret)
		}
	}
	if err := d.setFlowTimeouts(20*time.Millisecond, 20*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	time.Sleep(60 * time.Millisecond)
	if ret, _ := run(t, d.coll.Programs["netdp_egress"], podSend(podB, podA, 6, 8080, 40001, 0x12, false)); ret != tcActShot {
		t.Fatalf("after the connection expired: verdict %d, want TC_ACT_SHOT", ret)
	}
}

// Removing the declaration cuts a live connection in both directions.
func TestPeerRemovedDeclarationCutsConnection(t *testing.T) {
	d := loadPeerForTest(t)
	if ret, _ := run(t, d.coll.Programs["netdp_egress"], toPeer(podA, 6, 40001, 8080, 0x02, false)); ret != tcActRedirect {
		t.Fatalf("SYN: verdict %d", ret)
	}
	d.mu.Lock()
	in, allow, _ := claimPeers([]peerClaim{{name: "b", dest: podBDest(), ports: peerRules(t, "b", "udp:5353:a")}},
		map[string][4]byte{"a": podA.As4(), "b": podB.As4()})
	d.peerIn, d.peerAllow = in, allow
	err := syncPeers(d.coll, d.peerIn, d.peerAllow)
	d.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if ret, _ := run(t, d.coll.Programs["netdp_egress"], podSend(podB, podA, 6, 8080, 40001, 0x12, false)); ret != tcActShot {
		t.Errorf("reply after the declaration was removed: verdict %d, want TC_ACT_SHOT", ret)
	}
	if ret, _ := run(t, d.coll.Programs["netdp_egress"], toPeer(podA, 6, 40001, 8080, 0x10, false)); ret != tcActShot {
		t.Errorf("request after the declaration was removed: verdict %d, want TC_ACT_SHOT", ret)
	}
}

// When the port passes to another pod, the old owner's allow does not let the
// dialler reach the new owner, and the old owner can no longer answer from it.
func TestPeerAllowDoesNotFollowThePort(t *testing.T) {
	d := loadPeerForTest(t)
	if ret, _ := run(t, d.coll.Programs["netdp_egress"], toPeer(podA, 6, 40001, 8080, 0x02, false)); ret != tcActRedirect {
		t.Fatalf("SYN: verdict %d", ret)
	}
	d.mu.Lock()
	// Only the owner moves (as between the two writes of a sync): C owns
	// tcp:8080, the allow from A still names B.
	dest := podBDest()
	dest.PodIP = podC.As4()
	d.peerIn[portKey{Proto: ipprotoTCP, Port: be16(8080)}] = dest
	err := syncPeers(d.coll, d.peerIn, d.peerAllow)
	d.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if ret, _ := run(t, d.coll.Programs["netdp_egress"], toPeer(podA, 6, 40002, 8080, 0x02, false)); ret != tcActShot {
		t.Errorf("to the new owner on the old owner's allow: verdict %d, want TC_ACT_SHOT", ret)
	}
	if ret, _ := run(t, d.coll.Programs["netdp_egress"], podSend(podB, podA, 6, 8080, 40001, 0x12, false)); ret != tcActShot {
		t.Errorf("old owner's reply: verdict %d, want TC_ACT_SHOT", ret)
	}
}

// A dialler bound to another veth since it dialled (made again under the
// same IP) gets no reply meant for the old one.
func TestPeerReplyChecksTheDiallersVeth(t *testing.T) {
	d := loadPeerForTest(t)
	other := otherIfindex(t)
	if ret, _ := run(t, d.coll.Programs["netdp_egress"], toPeer(podA, 6, 40001, 8080, 0x02, false)); ret != tcActRedirect {
		t.Fatalf("SYN: verdict %d", ret)
	}
	d.mu.Lock()
	d.podVeth[podA.As4()] = other
	err := syncPodVeth(d.coll, d.podVeth)
	d.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if ret, _ := run(t, d.coll.Programs["netdp_egress"], podSend(podB, podA, 6, 8080, 40001, 0x12, false)); ret != tcActShot {
		t.Fatalf("reply to a dialler on another veth: verdict %d, want TC_ACT_SHOT", ret)
	}
}

// LoadObject carries the peer connections.
func TestReloadKeepsPeerFlows(t *testing.T) {
	d := loadPeerForTest(t)
	if ret, _ := run(t, d.coll.Programs["netdp_egress"], toPeer(podA, 6, 40001, 8080, 0x02, false)); ret != tcActRedirect {
		t.Fatalf("SYN: verdict %d", ret)
	}
	if ret, _ := run(t, d.coll.Programs["netdp_egress"], toPeer(podA, 6, 40002, 8080, 0x10, false)); ret != tcActRedirect {
		t.Fatalf("ACK: verdict %d", ret)
	}
	if err := d.LoadObject(objPath); err != nil {
		t.Fatal(err)
	}
	for _, port := range []uint16{40001, 40002} {
		if ret, _ := run(t, d.coll.Programs["netdp_egress"], podSend(podB, podA, 6, 8080, port, 0x12, false)); ret != tcActRedirect {
			t.Errorf("reply to %d after reload: verdict %d, want TC_ACT_REDIRECT", port, ret)
		}
	}
}

// A port two endpoints declare goes to neither (fail closed); the rest is
// claimed, and a name not on the node opens nothing.
func TestClaimPeers(t *testing.T) {
	ipOf := map[string][4]byte{"a": podA.As4(), "b": podB.As4(), "c": podC.As4()}
	destC := podBDest()
	destC.PodIP = podC.As4()
	in, allow, errs := claimPeers([]peerClaim{
		{name: "b", dest: podBDest(), ports: peerRules(t, "b", "tcp:8080:a", "tcp:8080:c", "udp:53:a", "tcp:9000:gone")},
		{name: "c", dest: destC, ports: peerRules(t, "c", "tcp:8080:a", "tcp:7000:a")},
	}, ipOf)
	if len(errs) != 1 || !strings.Contains(errs[0].Error(), "tcp:8080 declared by b, c: no one gets it") {
		t.Fatalf("errs %v, want one contested-port error", errs)
	}
	if len(in) != 3 {
		t.Errorf("%d peer ports, want 3 (b: udp:53 tcp:9000; c: tcp:7000)", len(in))
	}
	if _, ok := in[portKey{Proto: ipprotoTCP, Port: be16(8080)}]; ok {
		t.Error("the contested tcp:8080 has an owner")
	}
	want := map[peerAllowKey]bool{
		{SrcIP: podA.As4(), DstIP: podB.As4(), Proto: ipprotoUDP, Port: be16(53)}:   true,
		{SrcIP: podA.As4(), DstIP: podC.As4(), Proto: ipprotoTCP, Port: be16(7000)}: true,
	}
	if len(allow) != len(want) {
		t.Fatalf("allows %v, want %v", allow, want)
	}
	for k := range want {
		if !allow[k] {
			t.Errorf("missing allow %+v", k)
		}
	}
}

func TestClaimPeersAllOrNothingOnOverflow(t *testing.T) {
	ipOf := map[string][4]byte{}
	var ports []string
	for i := 0; i < workload.MaxPeerPorts; i++ {
		name := fmt.Sprintf("p%d", i)
		ipOf[name] = [4]byte{10, 201, byte(i >> 8), byte(i)}
		ports = append(ports, fmt.Sprintf("tcp:8080:%s", name))
	}
	var claims []peerClaim
	n := peerAllowMax/workload.MaxPeerPorts + 1
	for i := 0; i < n; i++ {
		dest := podBDest()
		dest.PodIP = [4]byte{10, 202, 0, byte(i)}
		claims = append(claims, peerClaim{name: fmt.Sprintf("o%d", i), dest: dest,
			ports: []workload.PeerPort{}})
		for _, p := range peerRules(t, "", ports...) {
			p.Port = uint16(1000 + i) // one port per owner
			claims[i].ports = append(claims[i].ports, p)
		}
	}
	_, allow, errs := claimPeers(claims, ipOf)
	if len(errs) != 1 || !strings.Contains(errs[0].Error(), "do not fit") {
		t.Fatalf("errs %v, want one do-not-fit error", errs)
	}
	if len(allow) != peerAllowMax {
		t.Errorf("%d allows, want %d (the last owner's are left out whole)", len(allow), peerAllowMax)
	}
}

// netdp.c's PEER_GW_ADDR is the address the CNI plugin gives the pods as their
// gateway.
func TestPeerGatewayMatchesPodnet(t *testing.T) {
	src, err := os.ReadFile("c/netdp.c")
	if errors.Is(err, os.ErrNotExist) {
		t.Skip("c/netdp.c not here (the test binary runs apart from the source)")
	}
	if err != nil {
		t.Fatal(err)
	}
	gw := podnet.GatewayIP.As4()
	want := fmt.Sprintf("#define PEER_GW_ADDR bpf_htonl(0x%02X%02X%02X%02X)", gw[0], gw[1], gw[2], gw[3])
	if !strings.Contains(string(src), want) {
		t.Fatalf("c/netdp.c has no %q", want)
	}
}

// A port opened to a group belongs to its container also while the group is empty: a
// second container that declares it is reported then, not when the first caller joins.
func TestClaimPeersEmptyGroupKeepsThePort(t *testing.T) {
	ports, err := workload.PeerPortsWithGroups("b", nil, []string{"tcp:8080:group:workers"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ipOf := map[string][4]byte{"b": {10, 200, 0, 12}, "c": {10, 200, 0, 13}}
	b := peerClaim{name: "b", dest: podDest{PodIP: ipOf["b"]}, ports: ports}
	in, allow, errs := claimPeers([]peerClaim{b}, ipOf)
	if len(in) != 1 || len(allow) != 0 || len(errs) != 0 {
		t.Errorf("in %v, allow %v, errs %v: want the port and nobody let in", in, allow, errs)
	}
	c := peerClaim{name: "c", dest: podDest{PodIP: ipOf["c"]}, ports: []workload.PeerPort{{Proto: "tcp", Port: 8080, From: "b"}}}
	if _, _, errs := claimPeers([]peerClaim{b, c}, ipOf); len(errs) != 1 {
		t.Errorf("errs %v, want the conflict", errs)
	}
}
