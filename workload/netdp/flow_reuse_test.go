package netdp

import (
	"encoding/binary"
	"testing"
	"time"

	"github.com/cilium/ebpf"
)

// ageFlow makes the entry k of the flow table name last seen just after boot.
// Every flow table's value starts with that time; the rest is left as it is.
func ageFlow(t *testing.T, d *Datapath, name string, k flowKey) {
	t.Helper()
	m := d.coll.Maps[name]
	v, err := m.LookupBytes(k)
	if err != nil || v == nil {
		t.Fatalf("%s: no entry to age: %v, %v", name, v, err)
	}
	binary.NativeEndian.PutUint64(v, 1)
	if err := m.Update(k, v, ebpf.UpdateExist); err != nil {
		t.Fatal(err)
	}
}

// A dialler that comes back on a source port whose earlier connection expired,
// but is still in the flow table, connects: the old entry does not hide the
// half-open one its new SYN makes. Until that SYN the expired connection passes
// nothing. The same on every path that looks a TCP flow up.
func TestExpiredFlowDoesNotHideNewHandshake(t *testing.T) {
	const syn, ack, synAck = 0x02, 0x10, 0x12
	peerKey := func(dialler, owner [4]byte, port uint16) flowKey {
		return flowKey{ClientIP: dialler, PodIP: owner, ClientPort: be16(40001), Port: be16(port), Proto: ipprotoTCP}
	}
	for _, tc := range []struct {
		name       string
		load       func(*testing.T) *Datapath
		table      string // and its half-open one, table + "_syn"
		key        flowKey
		dialProg   string
		dial       func(flags byte) []byte
		answerProg string
		answer     func(flags byte) []byte
	}{
		{
			name: "client through the VIP", load: loadForTest,
			table: "netdp_flows", key: flowOf(clientIP, 6, 40001, 8080),
			dialProg:   "netdp_ingress",
			dial:       func(f byte) []byte { return ipipFrameFrom(clientIP, 6, 40001, 8080, f) },
			answerProg: "netdp_egress",
			answer:     func(f byte) []byte { return podReply(clientIP, 6, 8080, 40001, f) },
		},
		{
			name: "pod to a pod of the node", load: loadPeerForTest,
			table: "netdp_peer_flows", key: peerKey(podA.As4(), podB.As4(), 8080),
			dialProg:   "netdp_egress",
			dial:       func(f byte) []byte { return toPeer(podA, 6, 40001, 8080, f, false) },
			answerProg: "netdp_egress",
			answer:     func(f byte) []byte { return podSend(podB, podA, 6, 8080, 40001, f, false) },
		},
		{
			name: "pod of another node to a pod here", load: loadXPeerForTest,
			table: "netdp_xpeer_flows", key: peerKey(podR.As4(), podB.As4(), 8080),
			dialProg:   "netdp_ingress",
			dial:       func(f byte) []byte { return fromNode(remoteNode, podSend(podR, podB, 6, 40001, 8080, f, false)) },
			answerProg: "netdp_egress",
			answer:     func(f byte) []byte { return podSend(podB, podR, 6, 8080, 40001, f, false) },
		},
		{
			name: "pod here to a pod of another node", load: loadXPeerForTest,
			table: "netdp_peer_flows", key: peerKey(podA.As4(), podR.As4(), 7000),
			dialProg:   "netdp_egress",
			dial:       func(f byte) []byte { return toPeer(podA, 6, 40001, 7000, f, false) },
			answerProg: "netdp_ingress",
			answer:     func(f byte) []byte { return fromNode(remoteNode, podSend(podR, podA, 6, 7000, 40001, f, false)) },
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := tc.load(t)
			if err := d.setFlowTimeouts(time.Minute, time.Minute); err != nil {
				t.Fatal(err)
			}
			expect := func(what, prog string, in []byte, want uint32) {
				t.Helper()
				if ret, _ := run(t, d.coll.Programs[prog], in); ret != want {
					t.Fatalf("%s: verdict %d, want %d", what, ret, want)
				}
			}
			expect("SYN", tc.dialProg, tc.dial(syn), tcActRedirect)
			expect("SYN-ACK", tc.answerProg, tc.answer(synAck), tcActRedirect)
			expect("ACK", tc.dialProg, tc.dial(ack), tcActRedirect)
			expect("data", tc.answerProg, tc.answer(ack), tcActRedirect)

			ageFlow(t, d, tc.table, tc.key)
			ageFlow(t, d, tc.table+"_syn", tc.key)
			expect("data after expiry", tc.answerProg, tc.answer(ack), tcActShot)
			expect("SYN-ACK after expiry, no new SYN", tc.answerProg, tc.answer(synAck), tcActShot)

			expect("new SYN", tc.dialProg, tc.dial(syn), tcActRedirect)
			expect("SYN-ACK to the new SYN", tc.answerProg, tc.answer(synAck), tcActRedirect)
			expect("new ACK", tc.dialProg, tc.dial(ack), tcActRedirect)
			// The ACK revived the main entry: the connection no longer needs
			// the half-open one, which a SYN flood may evict.
			if err := d.coll.Maps[tc.table+"_syn"].Delete(tc.key); err != nil {
				t.Fatal(err)
			}
			expect("data on the new connection", tc.answerProg, tc.answer(ack), tcActRedirect)
		})
	}
}
