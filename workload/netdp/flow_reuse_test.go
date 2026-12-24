package netdp

import (
	"encoding/binary"
	"net"
	"net/netip"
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

// A dialler made again under the same pod IP, on another veth or another node,
// connects from a source port its predecessor used: the predecessor's entry,
// still within its timeout, does not hide the half-open one the new SYN makes.
// Until that SYN, and for UDP until the new pod sends, the predecessor's
// connection passes nothing to it. The same on each of the three lookups that
// compare where the dialler is.
func TestMovedDiallerIsNotHiddenByItsPredecessor(t *testing.T) {
	const syn, ack, synAck = 0x02, 0x10, 0x12
	oldMAC := net.HardwareAddr{0x02, 0x0c, 0x0c, 0x0c, 0x0c, 0x0c}
	for _, tc := range []struct {
		name string
		load func(*testing.T) *Datapath
		// remote: the dialler is a pod of another node (R, to B here), which
		// moves to otherNode. Else it is A, which moves to the loopback from
		// another device.
		remote     bool
		owner      netip.Addr
		tcp, udp   uint16 // the owner's peer ports
		answerProg string
		answer     func(proto byte, port uint16, flags byte) []byte
	}{
		{
			name: "pod to a pod of the node", load: loadPeerForTest,
			owner: podB, tcp: 8080, udp: 5353,
			answerProg: "netdp_egress",
			answer:     func(p byte, port uint16, f byte) []byte { return podSend(podB, podA, p, port, 40001, f, false) },
		},
		{
			name: "pod of another node to a pod here", load: loadXPeerForTest, remote: true,
			owner: podB, tcp: 8080, udp: 5353,
			answerProg: "netdp_egress",
			answer:     func(p byte, port uint16, f byte) []byte { return podSend(podB, podR, p, port, 40001, f, false) },
		},
		{
			name: "pod here to a pod of another node", load: loadXPeerForTest,
			owner: podR, tcp: 7000, udp: 7001,
			answerProg: "netdp_ingress",
			answer: func(p byte, port uint16, f byte) []byte {
				return fromNode(remoteNode, podSend(podR, podA, p, port, 40001, f, false))
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := tc.load(t)
			oldVeth := uint32(0)
			if !tc.remote {
				oldVeth = otherIfindex(t)
			}
			// place puts the dialler where the predecessor was, or where it is now.
			place := func(moved bool) {
				t.Helper()
				if tc.remote {
					rs := remoteEndpoints(t)
					if moved {
						rs[0].Node = otherNode
					}
					if err := d.SetRemoteEndpoints(rs); err != nil {
						t.Fatal(err)
					}
					return
				}
				d.mu.Lock()
				defer d.mu.Unlock()
				d.podVeth[podA.As4()] = oldVeth
				if moved {
					d.podVeth[podA.As4()] = loIfindex
				}
				if err := syncPodVeth(d.coll, d.podVeth); err != nil {
					t.Fatal(err)
				}
			}
			dial := func(what string, moved bool, proto byte, port uint16, flags byte) {
				t.Helper()
				prog, ifindex, in := "netdp_egress", uint32(loIfindex), []byte(nil)
				switch {
				case tc.remote && moved:
					prog, in = "netdp_ingress", fromNode(otherNode, podSend(podR, tc.owner, proto, 40001, port, flags, false))
				case tc.remote:
					prog, in = "netdp_ingress", fromNode(remoteNode, podSend(podR, tc.owner, proto, 40001, port, flags, false))
				default:
					in = toPeer(podA, proto, 40001, port, flags, false)
					if !moved {
						ifindex = oldVeth
						copy(in[6:12], oldMAC)
					}
				}
				if ret := runOn(t, d.coll.Programs[prog], ifindex, in); ret != tcActRedirect {
					t.Fatalf("%s: verdict %d, want TC_ACT_REDIRECT", what, ret)
				}
			}
			// answer runs what the owner sends and, when it passes, checks that it
			// goes to where the dialler is.
			answer := func(what string, moved bool, proto byte, port uint16, flags byte, want uint32) {
				t.Helper()
				in := tc.answer(proto, port, flags)
				ret, out := run(t, d.coll.Programs[tc.answerProg], in)
				if ret != want {
					t.Fatalf("%s: verdict %d, want %d", what, ret, want)
				}
				if ret != tcActRedirect {
					return
				}
				if tc.remote {
					node := remoteNode
					if moved {
						node = otherNode
					}
					verifyEncap(t, what, out, in, node)
					return
				}
				mac := oldMAC
				if moved {
					mac = podMAC
				}
				if got := net.HardwareAddr(out[0:6]); got.String() != mac.String() {
					t.Errorf("%s: eth dst = %v, want %v", what, got, mac)
				}
			}

			place(false)
			dial("SYN", false, 6, tc.tcp, syn)
			answer("SYN-ACK", false, 6, tc.tcp, synAck, tcActRedirect)
			dial("ACK", false, 6, tc.tcp, ack)
			answer("data", false, 6, tc.tcp, ack, tcActRedirect)
			dial("udp query", false, 17, tc.udp, 0)
			answer("udp answer", false, 17, tc.udp, 0, tcActRedirect)

			place(true)
			answer("data of the predecessor's connection", true, 6, tc.tcp, ack, tcActShot)
			answer("SYN-ACK, no new SYN", true, 6, tc.tcp, synAck, tcActShot)
			answer("udp answer to the predecessor", true, 17, tc.udp, 0, tcActShot)
			reason := "out_no_flow"
			if tc.answerProg == "netdp_ingress" {
				reason = "xpeer_in_denied"
			}
			if n := counter(t, d, reason); n != 3 {
				t.Errorf("%s = %d, want 3", reason, n)
			}

			dial("new SYN", true, 6, tc.tcp, syn)
			answer("SYN-ACK to the new SYN", true, 6, tc.tcp, synAck, tcActRedirect)
			dial("new ACK", true, 6, tc.tcp, ack)
			// The ACK replaced the predecessor's main entry: the connection no
			// longer needs the half-open one, which a SYN flood may evict.
			table, dialler := "netdp_peer_flows_syn", podA
			if tc.remote {
				table, dialler = "netdp_xpeer_flows_syn", podR
			}
			k := flowKey{ClientIP: dialler.As4(), PodIP: tc.owner.As4(), ClientPort: be16(40001), Port: be16(tc.tcp), Proto: ipprotoTCP}
			if err := d.coll.Maps[table].Delete(k); err != nil {
				t.Fatal(err)
			}
			answer("data on the new connection", true, 6, tc.tcp, ack, tcActRedirect)
			dial("udp query of the new pod", true, 17, tc.udp, 0)
			answer("udp answer to the new pod", true, 17, tc.udp, 0, tcActRedirect)
		})
	}
}
