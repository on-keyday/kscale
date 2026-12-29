package netdp

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"golang.org/x/net/dns/dnsmessage"

	"github.com/on-keyday/kscale/workload"
)

// Egress by DNS name: a pod reaches the addresses a trusted DNS server answered
// it with for a name its declaration allows, and only those, for their TTL.

var (
	// untrustedDNS is a server podIP may ask (udp:0.0.0.0/0:53) but whose answers
	// its declaration does not trust.
	untrustedDNS = netip.MustParseAddr("198.51.100.66")
	namedAddr    = netip.MustParseAddr("192.0.2.80")
	namedAddr2   = netip.MustParseAddr("192.0.2.81")
)

var namedRules = []string{"dns:198.51.100.53", "udp:0.0.0.0/0:53",
	"tcp:api.example.com:443", "tcp:*.cdn.example.com:443", "udp:*.cdn.example.com:443", "tcp:any.example.com"}

// loadNamesForTest is loadEgressForTest with podIP and podIP3 declaring namedRules
// only.
func loadNamesForTest(t *testing.T) *Datapath {
	t.Helper()
	d := loadEgressForTest(t)
	d.mu.Lock()
	defer d.mu.Unlock()
	d.snat.PortHi = 65535
	d.egress = map[egressAllowKey]uint8{}
	declareNames(t, d, podIP, namedRules...)
	declareNames(t, d, podIP3, namedRules...)
	if err := d.fillMaps(d.coll); err != nil {
		t.Fatal(err)
	}
	return d
}

func declareNames(t *testing.T, d *Datapath, pod netip.Addr, rules ...string) {
	t.Helper()
	r := egressRules(t, rules...)
	if err := errors.Join(claimEgress(d.egress, "p", pod.As4(), r), claimNames(d.names, d.dns, "p", pod.As4(), r)); err != nil {
		t.Fatal(err)
	}
}

// rec is one answer record: an A or AAAA record for addr, or a CNAME to target.
type rec struct {
	name   string
	ttl    uint32
	addr   netip.Addr
	target string
}

// dnsMsg builds the answer to an A question for name.
func dnsMsg(t *testing.T, name string, recs ...rec) []byte {
	t.Helper()
	return dnsMsgOf(t, dnsmessage.TypeA, name, recs...)
}

func dnsMsgOf(t *testing.T, qtype dnsmessage.Type, name string, recs ...rec) []byte {
	t.Helper()
	m := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 7, Response: true, RecursionDesired: true, RecursionAvailable: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name + "."), Type: qtype, Class: dnsmessage.ClassINET}},
	}
	for _, r := range recs {
		h := dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(r.name + "."), Class: dnsmessage.ClassINET, TTL: r.ttl}
		if r.target != "" {
			m.Answers = append(m.Answers, dnsmessage.Resource{Header: h, Body: &dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName(r.target + ".")}})
		} else if r.addr.Is6() {
			m.Answers = append(m.Answers, dnsmessage.Resource{Header: h, Body: &dnsmessage.AAAAResource{AAAA: r.addr.As16()}})
		} else {
			m.Answers = append(m.Answers, dnsmessage.Resource{Header: h, Body: &dnsmessage.AResource{A: r.addr.As4()}})
		}
	}
	b, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

var nextDNSPort = uint16(20000)

// answer has pod ask server:sport something and gives it msg as the answer. The
// answer has to reach the pod, byte for byte, whatever is learned from it.
func answer(t *testing.T, d *Datapath, pod, server netip.Addr, sport uint16, msg []byte) {
	t.Helper()
	nextDNSPort++
	ret, snatPort := sendOut(t, d, podSend(pod, server, 17, nextDNSPort, sport, 0, false))
	if ret != tcActRedirect {
		t.Fatalf("query to %v:%d: verdict %d, want it SNATed", server, sport, ret)
	}
	l4 := udpDatagram(server, nodeIP, sport, snatPort, msg, false)
	in := append(eth(nicMAC, routerMAC), append(ipHeader(server, nodeIP, 17, len(l4)), l4...)...)
	ret, out := run(t, d.coll.Programs["netdp_ingress"], in)
	if ret != tcActRedirect {
		t.Fatalf("answer from %v: verdict %d, want it passed to the pod", server, ret)
	}
	verifyIPv4AndUDP(t, out[:len(in)], server, pod, false)
	if got := out[42:len(in)]; string(got) != string(msg) {
		t.Fatalf("the answer was changed: %x, want %x", got, msg)
	}
}

var nextPort = uint16(30000)

// dials reports whether a new connection (a SYN, or a datagram) from pod gets out.
func dials(t *testing.T, d *Datapath, pod, dst netip.Addr, proto byte, port uint16) bool {
	t.Helper()
	nextPort++
	ret, _ := sendOut(t, d, podSend(pod, dst, proto, nextPort, port, 0x02, false))
	return ret == tcActRedirect
}

func learned(t *testing.T, d *Datapath) int { return countEntries(t, d, mapLearned) }

func TestNameOpensOnlyItsAnswers(t *testing.T) {
	d := loadNamesForTest(t)
	if dials(t, d, podIP, namedAddr, 6, 443) {
		t.Fatal("reached before any answer")
	}
	answer(t, d, podIP, remoteDNS, 53, dnsMsg(t, "api.example.com", rec{name: "api.example.com", ttl: 300, addr: namedAddr},
		rec{name: "api.example.com", ttl: 300, addr: namedAddr2}))
	for _, c := range []struct {
		what  string
		pod   netip.Addr
		dst   netip.Addr
		proto byte
		port  uint16
		want  bool
	}{
		{"the answer's address", podIP, namedAddr, 6, 443, true},
		{"its second address", podIP, namedAddr2, 6, 443, true},
		{"another port", podIP, namedAddr, 6, 80, false},
		{"another protocol", podIP, namedAddr, 17, 443, false},
		{"an address not in the answer", podIP, netip.MustParseAddr("192.0.2.82"), 6, 443, false},
		{"another pod with the same declaration that did not ask", podIP3, namedAddr, 6, 443, false},
		{"a pod with no declaration", podIP2, namedAddr, 6, 443, false},
	} {
		if got := dials(t, d, c.pod, c.dst, c.proto, c.port); got != c.want {
			t.Errorf("%s: reached = %v, want %v", c.what, got, c.want)
		}
	}
	if n := counter(t, d, "dns_learned"); n != 2 {
		t.Errorf("dns_learned = %d, want 2", n)
	}
	// A rule without a port opens every port.
	answer(t, d, podIP, remoteDNS, 53, dnsMsg(t, "any.example.com", rec{name: "any.example.com", ttl: 300, addr: remoteWeb}))
	if !dials(t, d, podIP, remoteWeb, 6, 8022) || dials(t, d, podIP, remoteWeb, 17, 8022) {
		t.Error("tcp:any.example.com: want every TCP port and no UDP")
	}
}

func TestNameMatching(t *testing.T) {
	d := loadNamesForTest(t)
	l63 := strings.Repeat("a", 63)
	for i, c := range []struct {
		name     string
		tcp, udp bool
	}{
		{"api.example.com", true, false},
		{"API.eXample.COM", true, false},
		{"x.api.example.com", false, false},
		{"example.com", false, false},
		{"xapi.example.com", false, false},
		{"api.example.com.evil.test", false, false},
		{"api.example.org", false, false},
		{"cdn.example.com", false, false}, // a wildcard is not its own apex
		{"a.cdn.example.com", true, true},
		{"A.B.CDN.example.com", true, true},
		{"xcdn.example.com", false, false},
		{"cdn", false, false},
		// 255 bytes in wire format, the longest name there is.
		{l63 + "." + l63 + "." + l63 + "." + strings.Repeat("b", 45) + ".cdn.example.com", true, true},
		{strings.Repeat("a.", 29) + "cdn.example.com", true, true},   // 32 labels
		{strings.Repeat("a.", 60) + "cdn.example.com", false, false}, // deeper than looked at
	} {
		dst := netip.AddrFrom4([4]byte{192, 0, 2, byte(100 + i)})
		answer(t, d, podIP, remoteDNS, 53, dnsMsg(t, c.name, rec{name: c.name, ttl: 300, addr: dst}))
		if got := dials(t, d, podIP, dst, 6, 443); got != c.tcp {
			t.Errorf("%s: tcp:443 reached = %v, want %v", c.name, got, c.tcp)
		}
		if got := dials(t, d, podIP, dst, 17, 443); got != c.udp {
			t.Errorf("%s: udp:443 reached = %v, want %v", c.name, got, c.udp)
		}
	}
}

// A dot inside a label is not a label boundary.
func TestNameDotInLabel(t *testing.T) {
	d := loadNamesForTest(t)
	msg := dnsMsg(t, "a.cdn.example.com", rec{name: "a.cdn.example.com", ttl: 300, addr: namedAddr})
	msg[12+2] = 11      // 3cdn7example -> the one label "cdn.example"
	msg[12+2+1+3] = '.' // the length byte of "example"
	if string(msg[12+2+1:12+2+12]) != "cdn.example" {
		t.Fatalf("test message: %q", msg[12:])
	}
	answer(t, d, podIP, remoteDNS, 53, msg)
	if learned(t, d) != 0 {
		t.Fatal("learned for a name that only looks like a declared one")
	}
}

func TestNameUntrustedAnswers(t *testing.T) {
	d := loadNamesForTest(t)
	msg := dnsMsg(t, "api.example.com", rec{name: "api.example.com", ttl: 300, addr: namedAddr})
	// The pod may ask this server, but the declaration does not trust it.
	answer(t, d, podIP, untrustedDNS, 53, msg)
	if learned(t, d) != 0 || dials(t, d, podIP, namedAddr, 6, 443) {
		t.Fatal("learned from a server the declaration does not trust")
	}
	// An answer nobody asked for: no session, not passed and not learned.
	l4 := udpDatagram(remoteDNS, nodeIP, 53, 62000, msg, false)
	in := append(eth(nicMAC, routerMAC), append(ipHeader(remoteDNS, nodeIP, 17, len(l4)), l4...)...)
	if ret, _ := run(t, d.coll.Programs["netdp_ingress"], in); ret != tcActOK {
		t.Fatalf("unsolicited answer: verdict %d", ret)
	}
	if learned(t, d) != 0 {
		t.Fatal("learned from an answer on no session")
	}
	// The trusted server's address, but not its DNS port.
	d.mu.Lock()
	declareNames(t, d, podIP, append([]string{"udp:198.51.100.53:5353"}, namedRules...)...)
	err := d.fillMaps(d.coll)
	d.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	answer(t, d, podIP, remoteDNS, 5353, msg)
	if learned(t, d) != 0 {
		t.Fatal("learned from a port other than 53")
	}
	answer(t, d, podIP, remoteDNS, 53, msg)
	if learned(t, d) != 1 {
		t.Fatal("the same answer from the trusted server was not learned")
	}
}

// A name cannot open what the except ranges close, nor the node, its pods or an
// l4lb front, whatever it answers.
func TestNameExcepts(t *testing.T) {
	d := loadNamesForTest(t)
	bad := []string{"0.1.2.3", "10.9.9.9", "100.64.1.1", "127.0.0.1", "169.254.169.254", "172.16.0.1", "192.168.10.20", "224.0.0.1", "255.255.255.255"}
	// Outside every range: the node, a pod and an l4lb front.
	node, pod, lb := netip.MustParseAddr("192.0.2.201"), netip.MustParseAddr("192.0.2.202"), netip.MustParseAddr("192.0.2.203")
	d.mu.Lock()
	d.localAddrs[node.As4()], d.podVeth[pod.As4()], d.lbSrcs[lb.As4()] = true, loIfindex, true
	err := d.fillMaps(d.coll)
	d.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	recs := []rec{{name: "api.example.com", ttl: 300, addr: node}, {name: "api.example.com", ttl: 300, addr: pod}, {name: "api.example.com", ttl: 300, addr: lb}}
	for _, a := range bad {
		recs = append(recs, rec{name: "api.example.com", ttl: 300, addr: netip.MustParseAddr(a)})
	}
	recs = append(recs, rec{name: "api.example.com", ttl: 300, addr: namedAddr})
	answer(t, d, podIP, remoteDNS, 53, dnsMsg(t, "api.example.com", recs...))
	if n := learned(t, d); n != 1 {
		t.Errorf("%d addresses learned, want the public one", n)
	}
	if n := counter(t, d, "dns_refused"); n != uint64(len(recs)-1) {
		t.Errorf("dns_refused = %d, want %d", n, len(recs)-1)
	}
	if !dials(t, d, podIP, namedAddr, 6, 443) {
		t.Error("the public address of the same answer not reached")
	}
	// Were one in the table all the same (learned before it became the node's,
	// say), the packet check still refuses it.
	for _, r := range recs[:len(recs)-1] {
		k := learnedKey{PodIP: podIP.As4(), Dst: r.addr.As4(), Port: be16(443), Proto: ipprotoTCP}
		if err := d.coll.Maps[mapLearned].Put(k, learnedVal{Expires: 1 << 62, ServerIP: remoteDNS.As4()}); err != nil {
			t.Fatal(err)
		}
		if dials(t, d, podIP, r.addr, 6, 443) {
			t.Errorf("%v reached through a learned entry", r.addr)
		}
	}
}

// setTTLBounds makes every answer count for ttl.
func setTTLBounds(t *testing.T, d *Datapath, ttl time.Duration) {
	t.Helper()
	d.dnsCfg.MinTTLNs, d.dnsCfg.MaxTTLNs = uint64(ttl), uint64(ttl)
	if err := d.fillNames(d.coll); err != nil {
		t.Fatal(err)
	}
}

func TestNameExpiry(t *testing.T) {
	d := loadNamesForTest(t)
	setTTLBounds(t, d, 300*time.Millisecond)
	msg := dnsMsg(t, "a.cdn.example.com", rec{name: "a.cdn.example.com", ttl: 300, addr: namedAddr})
	answer(t, d, podIP, remoteDNS, 53, msg)
	ingress := d.coll.Programs["netdp_ingress"]
	ret, port := sendOut(t, d, podSend(podIP, namedAddr, 6, 40001, 443, 0x02, false))
	retU, portU := sendOut(t, d, podSend(podIP, namedAddr, 17, 40002, 443, 0, false))
	if ret != tcActRedirect || retU != tcActRedirect {
		t.Fatal("not reached while the TTL lasts")
	}
	if ret, _ := run(t, ingress, remoteSend(namedAddr, 6, 443, port, 0x12)); ret != tcActRedirect {
		t.Fatal("SYN-ACK not returned")
	}
	time.Sleep(350 * time.Millisecond)

	if dials(t, d, podIP, namedAddr, 6, 443) || dials(t, d, podIP, namedAddr, 17, 443) {
		t.Fatal("a new session got out after the TTL")
	}
	if n := counter(t, d, "out_egress_expired"); n != 2 {
		t.Errorf("out_egress_expired = %d, want 2", n)
	}
	established := func(when string) {
		t.Helper()
		for i := range 2 {
			if ret, p := sendOut(t, d, podSend(podIP, namedAddr, 6, 40001, 443, 0x10, false)); ret != tcActRedirect || p != port {
				t.Fatalf("%s: segment %d of the established connection: verdict %d, SNAT port %d (was %d)", when, i, ret, p, port)
			}
			if ret, _ := run(t, ingress, remoteSend(namedAddr, 6, 443, port, 0x10)); ret != tcActRedirect {
				t.Fatalf("%s: reply on the established connection not returned", when)
			}
		}
	}
	established("after the TTL")
	if ret, p := sendOut(t, d, podSend(podIP, namedAddr, 17, 40002, 443, 0, false)); ret != tcActRedirect || p != portU {
		t.Fatal("the UDP session was cut by the TTL")
	}
	// The sweep keeps the address while a session uses it.
	st, err := d.SweepSNAT()
	if err != nil || st.Learned != 2 || st.Forgotten != 0 {
		t.Fatalf("sweep with live sessions: %+v, %v", st, err)
	}
	established("after the sweep")
	// A SYN on the answered connection's 4-tuple is a new connection.
	if ret, _ := sendOut(t, d, podSend(podIP, namedAddr, 6, 40001, 443, 0x02, false)); ret != tcActShot {
		t.Fatalf("a second SYN on the 4-tuple after the TTL: verdict %d, want it dropped", ret)
	}
	// The next answer opens it again.
	setTTLBounds(t, d, time.Hour)
	answer(t, d, podIP, remoteDNS, 53, msg)
	if !dials(t, d, podIP, namedAddr, 6, 443) {
		t.Fatal("not reached after a new answer")
	}
}

func TestSweepForgetsExpiredNames(t *testing.T) {
	d := loadNamesForTest(t)
	answer(t, d, podIP3, remoteDNS, 53, dnsMsg(t, "api.example.com", rec{name: "api.example.com", ttl: 300, addr: namedAddr2}))
	answer(t, d, podIP, remoteDNS, 53, dnsMsg(t, "api.example.com", rec{name: "api.example.com", ttl: 300, addr: namedAddr}))
	expireLearned(t, d, podIP, namedAddr, learnedGrace/2)
	if st, err := d.SweepSNAT(); err != nil || st.Forgotten != 0 || st.Learned != 2 {
		t.Fatalf("sweep right after the TTL: %+v, %v; want both addresses kept", st, err)
	}
	expireLearned(t, d, podIP, namedAddr, learnedGrace)
	st, err := d.SweepSNAT()
	if err != nil || st.Forgotten != 1 || st.Learned != 1 {
		t.Fatalf("sweep: %+v, %v; want the expired address gone and the other pod's kept", st, err)
	}
	var n uint32
	if err := d.coll.Maps[mapLearnedN].Lookup(podIP.As4(), &n); !errors.Is(err, ebpf.ErrKeyNotExist) {
		t.Errorf("count of the pod that holds nothing: %d, %v", n, err)
	}
	if err := d.coll.Maps[mapLearnedN].Lookup(podIP3.As4(), &n); err != nil || n != 1 {
		t.Errorf("count of the other pod: %d, %v, want 1", n, err)
	}
}

// expireLearned makes the TTL of the address that pod learned for tcp:443 end ago.
func expireLearned(t *testing.T, d *Datapath, pod, addr netip.Addr, ago time.Duration) {
	t.Helper()
	k := learnedKey{PodIP: pod.As4(), Dst: addr.As4(), Port: be16(443), Proto: ipprotoTCP}
	now, err := ktimeCoarse()
	if err != nil {
		t.Fatal(err)
	}
	var v learnedVal
	if err := d.coll.Maps[mapLearned].Lookup(k, &v); err != nil {
		t.Fatal(err)
	}
	v.Expires = now - uint64(ago)
	if err := d.coll.Maps[mapLearned].Put(k, v); err != nil {
		t.Fatal(err)
	}
}

// A session that the datapath records or refreshes behind the sweep's scan keeps its
// address: the packet passed the check before the scan, and was recorded after it.
func TestSweepKeepsAddressOfSessionBehindScan(t *testing.T) {
	const hour = uint64(time.Hour)
	key := snatKey{PodIP: podIP.As4(), RemoteIP: namedAddr.As4(), PodPort: be16(40001), RemotePort: be16(443), Proto: ipprotoTCP}
	for _, c := range []struct {
		what    string
		before  bool // the session is there at the scan, but over
		expired time.Duration
	}{
		{"opened in the last moment of the TTL", false, 10 * time.Millisecond},
		{"used again in the last moment of its timeout", true, 2 * time.Hour},
	} {
		t.Run(c.what, func(t *testing.T) {
			d := loadNamesForTest(t)
			answer(t, d, podIP, remoteDNS, 53, dnsMsg(t, "api.example.com", rec{name: "api.example.com", ttl: 300, addr: namedAddr}))
			ret, port := sendOut(t, d, podSend(podIP, namedAddr, 6, 40001, 443, 0x02, false))
			if ret != tcActRedirect {
				t.Fatal("not reached")
			}
			if ret, _ := run(t, d.coll.Programs["netdp_ingress"], remoteSend(namedAddr, 6, 443, port, 0x12)); ret != tcActRedirect {
				t.Fatal("SYN-ACK not returned")
			}
			fwd := d.coll.Maps["netdp_snat"]
			var live snatVal
			if err := fwd.Lookup(key, &live); err != nil {
				t.Fatal(err)
			}
			if c.before {
				over := live
				over.Seen -= 3 * hour
				if err := fwd.Put(key, over); err != nil {
					t.Fatal(err)
				}
			} else if err := fwd.Delete(key); err != nil {
				t.Fatal(err)
			}
			expireLearned(t, d, podIP, namedAddr, c.expired)
			d.afterScan = func() {
				if err := fwd.Put(key, live); err != nil {
					t.Error(err)
				}
			}
			st, err := d.SweepSNAT()
			if err != nil || st.Forgotten != 0 || st.Learned != 1 {
				t.Fatalf("sweep: %+v, %v; want the address kept", st, err)
			}
			if ret, _ := sendOut(t, d, podSend(podIP, namedAddr, 6, 40001, 443, 0x10, false)); ret != tcActRedirect {
				t.Fatalf("the connection was cut: verdict %d", ret)
			}
		})
	}
}

// olderAgentSync is what SetEndpoints of an agent from before egress by name leaves in
// the maps it took over: the allows as it knows them, and the names, the servers and
// what was learned as they were.
func olderAgentSync(t *testing.T, d *Datapath, pod netip.Addr, rules ...string) {
	t.Helper()
	allows := map[egressAllowKey]uint8{}
	if err := claimEgress(allows, "p", pod.As4(), egressRules(t, rules...)); err != nil {
		t.Fatal(err)
	}
	if err := syncEgress(d.coll, allows); err != nil {
		t.Fatal(err)
	}
}

// An agent from before egress by name takes the datapath over: nothing is learned any
// more, and what was learned is allowed to nobody, whoever has the pod IP then. With
// this agent back, the names work again.
func TestOlderAgentEndsNames(t *testing.T) {
	d := loadNamesForTest(t)
	msg := dnsMsg(t, "api.example.com", rec{name: "api.example.com", ttl: 300, addr: namedAddr})
	msg2 := dnsMsg(t, "api.example.com", rec{name: "api.example.com", ttl: 300, addr: namedAddr2})
	answer(t, d, podIP, remoteDNS, 53, msg)
	if ret, _ := sendOut(t, d, podSend(podIP, namedAddr, 6, 40001, 443, 0x02, false)); ret != tcActRedirect {
		t.Fatal("not reached")
	}
	// What the control plane sends it, or what the next pod with that IP declares.
	plain, _ := workload.EgressWithoutNames(namedRules)
	olderAgentSync(t, d, podIP, plain...)
	if ret, _ := sendOut(t, d, podSend(podIP, namedAddr, 6, 40001, 443, 0x10, false)); ret != tcActShot {
		t.Errorf("the open connection goes on: verdict %d", ret)
	}
	if dials(t, d, podIP, namedAddr, 6, 443) {
		t.Error("the learned address is still reached")
	}
	answer(t, d, podIP, remoteDNS, 53, msg2) // the pod still resolves
	if n := learned(t, d); n != 1 {
		t.Errorf("%d addresses learned, want only the one from before", n)
	}

	d.mu.Lock()
	err := d.fillMaps(d.coll)
	d.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	answer(t, d, podIP, remoteDNS, 53, msg2)
	if !dials(t, d, podIP, namedAddr2, 6, 443) {
		t.Error("not reached with this agent back")
	}
}

// An agent that has the names but not the mark on the servers (its dns_cfg says 0) works
// on this object.
func TestUnmarkedServersOfAnOlderAgent(t *testing.T) {
	d := loadNamesForTest(t)
	d.dnsCfg.Marked = 0
	if err := d.fillNames(d.coll); err != nil {
		t.Fatal(err)
	}
	plain, _ := workload.EgressWithoutNames(namedRules)
	olderAgentSync(t, d, podIP, plain...)
	answer(t, d, podIP, remoteDNS, 53, dnsMsg(t, "api.example.com", rec{name: "api.example.com", ttl: 300, addr: namedAddr}))
	if !dials(t, d, podIP, namedAddr, 6, 443) {
		t.Fatal("not reached")
	}
}

// How long an answer counts: the lowest TTL up to the address, within the bounds.
func TestNameTTL(t *testing.T) {
	d := loadNamesForTest(t)
	const name = "a.cdn.example.com"
	for i, c := range []struct {
		what string
		recs []rec
		want time.Duration
	}{
		{"its own", []rec{{name: name, ttl: 600}}, 10 * time.Minute},
		{"the least", []rec{{name: name, ttl: 1}}, time.Minute},
		{"0", []rec{{name: name, ttl: 0}}, time.Minute},
		{"the most", []rec{{name: name, ttl: 1 << 30}}, 24 * time.Hour},
		{"the high bit set is 0 (RFC 2181)", []rec{{name: name, ttl: 1 << 31}}, time.Minute},
		{"the alias's", []rec{{name: name, ttl: 120, target: "x.other.test"}, {name: "x.other.test", ttl: 600}}, 2 * time.Minute},
	} {
		dst := netip.AddrFrom4([4]byte{192, 0, 2, byte(100 + i)})
		c.recs[len(c.recs)-1].addr = dst
		answer(t, d, podIP, remoteDNS, 53, dnsMsg(t, name, c.recs...))
		var v learnedVal
		if err := d.coll.Maps[mapLearned].Lookup(learnedKey{PodIP: podIP.As4(), Dst: dst.As4(), Port: be16(443), Proto: ipprotoTCP}, &v); err != nil {
			t.Errorf("%s: %v", c.what, err)
			continue
		}
		now, err := ktimeCoarse()
		if err != nil {
			t.Fatal(err)
		}
		if left := time.Duration(v.Expires - now); left > c.want || left < c.want-5*time.Second {
			t.Errorf("%s: %v left, want %v", c.what, left, c.want)
		}
	}
	// A shorter answer does not take away what a longer one gave.
	dst := netip.AddrFrom4([4]byte{192, 0, 2, 100})
	answer(t, d, podIP, remoteDNS, 53, dnsMsg(t, name, rec{name: name, ttl: 60, addr: dst}))
	var v learnedVal
	if err := d.coll.Maps[mapLearned].Lookup(learnedKey{PodIP: podIP.As4(), Dst: dst.As4(), Port: be16(443), Proto: ipprotoTCP}, &v); err != nil {
		t.Fatal(err)
	}
	if now, _ := ktimeCoarse(); time.Duration(v.Expires-now) < 9*time.Minute {
		t.Error("a shorter answer cut the time short")
	}
}

func TestNameAnswerForms(t *testing.T) {
	const name = "api.example.com"
	a := rec{name: name, ttl: 300, addr: namedAddr}
	edit := func(f func(m []byte) []byte) func(*testing.T) []byte {
		return func(t *testing.T) []byte { return f(dnsMsg(t, name, a, rec{name: name, ttl: 300, addr: namedAddr2})) }
	}
	qtype := 12 + len(name) + 2 // the question's type
	ans := qtype + 4            // the first record (a pointer, 2 bytes, then its fields)
	for _, c := range []struct {
		what string
		msg  func(*testing.T) []byte
		want int // addresses learned
	}{
		{"as it is", edit(func(m []byte) []byte { return m }), 2},
		{"an alias chain", func(t *testing.T) []byte {
			return dnsMsg(t, name, rec{name: name, ttl: 300, target: "e.cdn.test"}, rec{name: "e.cdn.test", ttl: 300, target: "f.cdn.test"},
				rec{name: "f.cdn.test", ttl: 300, addr: namedAddr})
		}, 1},
		{"record names not compressed", edit(func(m []byte) []byte {
			out := append([]byte{}, m[:ans]...)
			for i := range 2 {
				out = append(out, m[12:12+len(name)+2]...)
				out = append(out, m[ans+16*i+2:ans+16*i+16]...)
			}
			return out
		}), 2},
		{"a label, then a pointer", edit(func(m []byte) []byte {
			return append(append(append([]byte{}, m[:ans]...), 3, 'a', 'p', 'i', 0xc0, 16), m[ans+2:]...)
		}), 2},
		{"an AAAA question", edit(func(m []byte) []byte { m[qtype+1] = 28; return m }), 0},
		{"a CHAOS question", edit(func(m []byte) []byte { m[qtype+3] = 3; return m }), 0},
		{"a query", edit(func(m []byte) []byte { m[2] &^= 0x80; return m }), 0},
		{"an update", edit(func(m []byte) []byte { m[2] |= 5 << 3; return m }), 0},
		{"NXDOMAIN", edit(func(m []byte) []byte { m[3] |= 3; return m }), 0},
		{"no question", edit(func(m []byte) []byte { m[5] = 0; return m }), 0},
		{"two questions", edit(func(m []byte) []byte { m[5] = 2; return m }), 0},
		{"no answers", edit(func(m []byte) []byte { m[7] = 0; return m }), 0},
		{"the second record not counted", edit(func(m []byte) []byte { m[7] = 1; return m }), 1},
		{"more records counted than sent", edit(func(m []byte) []byte { m[6] = 0xff; return m }), 2},
		{"a record of another type", edit(func(m []byte) []byte { m[ans+3] = 16; return m }), 1},
		{"a record of another class", edit(func(m []byte) []byte { m[ans+5] = 3; return m }), 1},
		{"an A record of 5 bytes", edit(func(m []byte) []byte { m[ans+11] = 5; return m }), 0},
		{"a record past the end", edit(func(m []byte) []byte { m[ans+10] = 0xff; return m }), 0},
		{"the last address cut short", edit(func(m []byte) []byte { return m[:len(m)-1] }), 1},
		{"cut in the header", edit(func(m []byte) []byte { return m[:11] }), 0},
		{"cut in the question", edit(func(m []byte) []byte { return m[:20] }), 0},
		{"cut after the question", edit(func(m []byte) []byte { return m[:ans] }), 0},
		{"a compressed question", edit(func(m []byte) []byte { m[12] = 0xc0; return m }), 0},
		{"a bad label type in the question", edit(func(m []byte) []byte { m[12] = 0x80; return m }), 0},
		{"a bad label type in a record", edit(func(m []byte) []byte { m[ans] = 0x80; return m }), 0},
		{"no payload", func(*testing.T) []byte { return nil }, 0},
	} {
		t.Run(c.what, func(t *testing.T) {
			d := loadNamesForTest(t)
			answer(t, d, podIP, remoteDNS, 53, c.msg(t))
			if n := learned(t, d); n != c.want {
				t.Errorf("%d addresses learned, want %d", n, c.want)
			}
		})
	}
}

// A truncated answer is counted if it is about a declared name, with and without
// records; the records it has are learned.
func TestNameTruncatedAnswer(t *testing.T) {
	d := loadNamesForTest(t)
	tc := func(name string, recs ...rec) []byte {
		m := dnsMsg(t, name, recs...)
		m[2] |= 0x02
		return m
	}
	for _, c := range []struct {
		what               string
		msg                []byte
		truncated, learned int // so far
	}{
		{"another name", tc("other.example.org"), 0, 0},
		{"a whole answer", dnsMsg(t, "api.example.com", rec{name: "api.example.com", ttl: 300, addr: namedAddr}), 0, 1},
		{"no records", tc("api.example.com"), 1, 1},
		{"one record", tc("api.example.com", rec{name: "api.example.com", ttl: 300, addr: namedAddr2}), 2, 2},
	} {
		answer(t, d, podIP, remoteDNS, 53, c.msg)
		if n, l := counter(t, d, "dns_truncated"), learned(t, d); n != uint64(c.truncated) || l != c.learned {
			t.Errorf("%s: dns_truncated = %d and %d learned, want %d and %d", c.what, n, l, c.truncated, c.learned)
		}
	}
}

// Bytes after the IPv4 packet (Ethernet padding) are no part of the answer: here
// they would complete its last address.
func TestNameIgnoresFrameTrailer(t *testing.T) {
	d := loadNamesForTest(t)
	msg := dnsMsg(t, "api.example.com", rec{name: "api.example.com", ttl: 300, addr: namedAddr}, rec{name: "api.example.com", ttl: 300, addr: namedAddr2})
	_, snatPort := sendOut(t, d, podSend(podIP, remoteDNS, 17, 40001, 53, 0, false))
	l4 := udpDatagram(remoteDNS, nodeIP, 53, snatPort, msg[:len(msg)-4], false)
	in := append(eth(nicMAC, routerMAC), append(ipHeader(remoteDNS, nodeIP, 17, len(l4)), l4...)...)
	run(t, d.coll.Programs["netdp_ingress"], append(in, msg[len(msg)-4:]...))
	if n := learned(t, d); n != 1 {
		t.Fatalf("%d addresses learned, want 1", n)
	}
}

// One pod cannot use up the table, and what one pod learns leaves the other's
// room alone.
func TestNameQuota(t *testing.T) {
	d := loadNamesForTest(t)
	d.dnsCfg.PodMax = 3
	if err := d.fillNames(d.coll); err != nil {
		t.Fatal(err)
	}
	var recs []rec
	for i := range 5 {
		recs = append(recs, rec{name: "api.example.com", ttl: 300, addr: netip.AddrFrom4([4]byte{192, 0, 2, byte(100 + i)})})
	}
	msg := dnsMsg(t, "api.example.com", recs...)
	answer(t, d, podIP, remoteDNS, 53, msg)
	if n, full := learned(t, d), counter(t, d, "dns_full"); n != 3 || full != 2 {
		t.Fatalf("%d learned, dns_full %d; want 3 and 2", n, full)
	}
	answer(t, d, podIP, remoteDNS, 53, msg) // renews the three
	answer(t, d, podIP3, remoteDNS, 53, msg)
	if n := learned(t, d); n != 6 {
		t.Fatalf("%d learned by two pods, want 6", n)
	}
	if st, err := d.SweepSNAT(); err != nil || st.Learned != 6 || st.LearnFull != 2 {
		t.Fatalf("sweep: %+v, %v", st, err)
	}
	answer(t, d, podIP, remoteDNS, 53, dnsMsg(t, "a.cdn.example.com", rec{name: "a.cdn.example.com", ttl: 300, addr: namedAddr}))
	if n := learned(t, d); n != 6 {
		t.Fatalf("%d learned after the sweep's recount, want still 6", n)
	}
}

// A declaration that is gone takes with it what was learned for it, live sessions
// included; the other names keep theirs.
func TestRemovedNameCutsSessions(t *testing.T) {
	d := loadNamesForTest(t)
	answer(t, d, podIP, remoteDNS, 53, dnsMsg(t, "api.example.com", rec{name: "api.example.com", ttl: 300, addr: namedAddr}))
	answer(t, d, podIP, remoteDNS, 53, dnsMsg(t, "a.cdn.example.com", rec{name: "a.cdn.example.com", ttl: 300, addr: namedAddr2}))
	_, port := sendOut(t, d, podSend(podIP, namedAddr, 6, 40001, 443, 0x02, false))
	_, port2 := sendOut(t, d, podSend(podIP, namedAddr2, 6, 40002, 443, 0x02, false))
	if port == 0 || port2 == 0 {
		t.Fatal("not reached")
	}
	prune := func(rules ...string) {
		t.Helper()
		d.mu.Lock()
		defer d.mu.Unlock()
		d.names, d.dns = map[egressNameKey]egressName{}, map[egressDNSKey]bool{}
		declareNames(t, d, podIP, rules...)
		if err := d.pruneNamesLocked(d.coll); err != nil {
			t.Fatal(err)
		}
		if err := d.fillNames(d.coll); err != nil {
			t.Fatal(err)
		}
	}
	prune("dns:198.51.100.53", "tcp:*.cdn.example.com:443", "udp:*.cdn.example.com:443")
	if ret, _ := sendOut(t, d, podSend(podIP, namedAddr, 6, 40001, 443, 0x10, false)); ret != tcActShot {
		t.Errorf("the session of the removed name goes on: verdict %d", ret)
	}
	if ret, _ := run(t, d.coll.Programs["netdp_ingress"], remoteSend(namedAddr, 6, 443, port, 0x12)); ret != tcActOK {
		t.Errorf("a reply of the removed name still returned: verdict %d", ret)
	}
	if ret, _ := sendOut(t, d, podSend(podIP, namedAddr2, 6, 40002, 443, 0x10, false)); ret != tcActRedirect {
		t.Errorf("the session of the name that stays was cut: verdict %d", ret)
	}
	answer(t, d, podIP, remoteDNS, 53, dnsMsg(t, "api.example.com", rec{name: "api.example.com", ttl: 300, addr: namedAddr}))
	if dials(t, d, podIP, namedAddr, 6, 443) {
		t.Error("the removed name was learned again")
	}

	// The pod missing from one sync (its status could not be read) loses nothing.
	delete(d.podVeth, podIP.As4())
	prune("dns:198.51.100.53", "tcp:api.example.com:443")
	if n := learned(t, d); n != 2 {
		t.Errorf("%d addresses left of a pod that is absent for a moment, want 2", n)
	}
	// Gone for longer than that, everything.
	d.absent[podIP.As4()] = time.Now().Add(-keepAbsent)
	prune("dns:198.51.100.53", "tcp:api.example.com:443")
	if n := learned(t, d); n != 0 {
		t.Errorf("%d addresses left of a pod that is gone", n)
	}
}

// What a DNS server said goes with the declaration that trusted it.
func TestRemovedServerForgetsItsAnswers(t *testing.T) {
	d := loadNamesForTest(t)
	redeclare := func(rules ...string) {
		t.Helper()
		d.mu.Lock()
		defer d.mu.Unlock()
		d.names, d.dns = map[egressNameKey]egressName{}, map[egressDNSKey]bool{}
		declareNames(t, d, podIP, rules...)
		if err := errors.Join(d.pruneNamesLocked(d.coll), syncEgress(d.coll, d.egress), d.fillNames(d.coll)); err != nil {
			t.Fatal(err)
		}
	}
	msg := dnsMsg(t, "api.example.com", rec{name: "api.example.com", ttl: 300, addr: namedAddr})
	answer(t, d, podIP, remoteDNS, 53, msg)
	redeclare("dns:198.51.100.53", "dns:198.51.100.66", "tcp:api.example.com:443")
	if !dials(t, d, podIP, namedAddr, 6, 443) {
		t.Fatal("lost when another server was added")
	}
	redeclare("dns:198.51.100.66", "tcp:api.example.com:443")
	if dials(t, d, podIP, namedAddr, 6, 443) {
		t.Fatal("still reached after the server that gave the address was removed")
	}
	answer(t, d, podIP, untrustedDNS, 53, msg) // trusted now
	if !dials(t, d, podIP, namedAddr, 6, 443) {
		t.Fatal("not learned from the new server")
	}
}

// Adding or removing a wildcard over a declared name leaves the name's
// connections alone, and what is no longer allowed on a name goes.
func TestOverlappingNamesKeepSessions(t *testing.T) {
	d := loadNamesForTest(t)
	const srv, api, wild = "dns:198.51.100.53", "tcp:api.example.com:443", "tcp:*.example.com:443"
	redeclare := func(rules ...string) {
		t.Helper()
		d.mu.Lock()
		defer d.mu.Unlock()
		d.names, d.dns = map[egressNameKey]egressName{}, map[egressDNSKey]bool{}
		declareNames(t, d, podIP, rules...)
		// Only the prune: what stays has to work without the sync after it.
		if err := d.pruneNamesLocked(d.coll); err != nil {
			t.Fatal(err)
		}
	}
	redeclare(srv, api)
	answer(t, d, podIP, remoteDNS, 53, dnsMsg(t, "api.example.com", rec{name: "api.example.com", ttl: 300, addr: namedAddr}))
	if ret, _ := sendOut(t, d, podSend(podIP, namedAddr, 6, 40001, 443, 0x02, false)); ret != tcActRedirect {
		t.Fatal("not reached")
	}
	for _, rules := range [][]string{{srv, wild, api}, {srv, api, wild}, {srv, wild, api, "tcp:api.example.com:80"}, {srv, api}} {
		redeclare(rules...)
		if ret, _ := sendOut(t, d, podSend(podIP, namedAddr, 6, 40001, 443, 0x10, false)); ret != tcActRedirect {
			t.Fatalf("%v: the connection was cut", rules)
		}
	}
	redeclare(srv, "tcp:api.example.com:80")
	if ret, _ := sendOut(t, d, podSend(podIP, namedAddr, 6, 40001, 443, 0x10, false)); ret != tcActShot {
		t.Fatal("the port was removed from the name, but its connection goes on")
	}
	// Changed in place: the answer right after the prune is learned for port 80.
	answer(t, d, podIP, remoteDNS, 53, dnsMsg(t, "api.example.com", rec{name: "api.example.com", ttl: 300, addr: namedAddr}))
	if !dials(t, d, podIP, namedAddr, 6, 80) || dials(t, d, podIP, namedAddr, 6, 443) {
		t.Fatal("want port 80 and not 443 after the change")
	}
}

// A session nobody answered cannot be kept in reserve past the TTL.
func TestUnansweredSessionEndsAfterTTL(t *testing.T) {
	d := loadNamesForTest(t)
	setTTLBounds(t, d, 100*time.Millisecond)
	answer(t, d, podIP, remoteDNS, 53, dnsMsg(t, "a.cdn.example.com", rec{name: "a.cdn.example.com", ttl: 300, addr: namedAddr}))
	send := func(proto byte) uint32 {
		ret, _ := sendOut(t, d, podSend(podIP, namedAddr, proto, 40001, 443, 0x02, false))
		return ret
	}
	if send(6) != tcActRedirect || send(17) != tcActRedirect {
		t.Fatal("not reached")
	}
	if err := d.setSNATTimeouts(2500*time.Millisecond, 2500*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1300 * time.Millisecond) // past the TTL and the refresh interval
	if send(6) != tcActRedirect || send(17) != tcActRedirect {
		t.Fatal("a retransmission right after the TTL was dropped")
	}
	time.Sleep(1500 * time.Millisecond)
	if send(6) != tcActShot || send(17) != tcActShot {
		t.Fatal("sending again kept an unanswered session alive past the TTL")
	}
}

func TestReloadKeepsLearnedNames(t *testing.T) {
	d := loadNamesForTest(t)
	answer(t, d, podIP, remoteDNS, 53, dnsMsg(t, "api.example.com", rec{name: "api.example.com", ttl: 300, addr: namedAddr}))
	if err := d.LoadObject(objPath); err != nil {
		t.Fatal(err)
	}
	if !dials(t, d, podIP, namedAddr, 6, 443) {
		t.Fatal("a learned address was lost with the object swap")
	}
	answer(t, d, podIP, remoteDNS, 53, dnsMsg(t, "api.example.com", rec{name: "api.example.com", ttl: 300, addr: namedAddr2}))
	if !dials(t, d, podIP, namedAddr2, 6, 443) {
		t.Fatal("the new object does not learn")
	}
}

func TestOldObjectWithoutNames(t *testing.T) {
	d := loadNamesForTest(t)
	delete(d.coll.Maps, mapNames)
	if err := d.fillMaps(d.coll); err != nil {
		t.Fatalf("an object built before names cannot be loaded: %v", err)
	}
	if _, err := d.SweepSNAT(); err != nil {
		t.Fatal(err)
	}
	if err := syncNames(d.coll, d.names, d.dns, d.dnsCfg); err == nil || !strings.Contains(err.Error(), "by name") {
		t.Fatalf("names declared on an object without them: %v, want an error", err)
	}
	if err := d.SetEndpoints(nil); err != nil {
		t.Fatalf("SetEndpoints without names on an old object: %v", err)
	}
}

// The next agent takes over the declared names and what was learned for them, and
// an established connection to a learned address goes on through the restart.
func TestPinnedNamesTakenOver(t *testing.T) {
	t.Run("marked", func(t *testing.T) { testPinnedNamesTakenOver(t, true) })
	t.Run("unmarked", func(t *testing.T) { testPinnedNamesTakenOver(t, false) })
}

func testPinnedNamesTakenOver(t *testing.T, marked bool) {
	e := newPinEnv(t)
	d := loadPinned(t, e, nil)
	ep := pinEndpoint(t)
	ep.Egress = egressRules(t, "dns:198.51.100.53", "tcp:api.example.com:443")
	if err := d.SetEndpoints([]workload.Endpoint{ep}); err != nil {
		t.Fatal(err)
	}
	send := func(d *Datapath, in []byte) (uint32, uint16) {
		t.Helper()
		out := make([]byte, len(in)+64)
		ret, err := d.coll.Programs["netdp_egress"].Run(&ebpf.RunOptions{Data: in, DataOut: out, Context: skbCtx{IngressIfindex: e.vethIdx, Ifindex: e.vethIdx}})
		if err != nil {
			t.Fatal(err)
		}
		return ret, binary.BigEndian.Uint16(out[34:36])
	}
	_, port := send(d, podSend(podIP, remoteDNS, 17, 40000, 53, 0, false))
	l4 := udpDatagram(remoteDNS, nodeIP, 53, port, dnsMsg(t, "api.example.com", rec{name: "api.example.com", ttl: 300, addr: namedAddr}), false)
	if ret, _ := run(t, d.coll.Programs["netdp_ingress"], append(eth(nicMAC, routerMAC), append(ipHeader(remoteDNS, nodeIP, 17, len(l4)), l4...)...)); ret != tcActRedirect {
		t.Fatalf("answer: verdict %d", ret)
	}
	if ret, _ := send(d, podSend(podIP, namedAddr, 6, 40001, 443, 0x02, false)); ret != tcActRedirect {
		t.Fatalf("SYN: verdict %d", ret)
	}
	names, dns := fmt.Sprint(d.names), fmt.Sprint(d.dns)
	if !marked {
		// As an agent that has the names but not the mark leaves the maps.
		d.dnsCfg.Marked = 0
		for k := range d.egress {
			d.egress[k] &^= egressAllowTrusted | egressAllowTrusted6
		}
		if err := errors.Join(syncEgress(d.coll, d.egress), d.fillNames(d.coll)); err != nil {
			t.Fatal(err)
		}
	}
	d.Close()

	d, err := NewPinned(nil, e.dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	if fmt.Sprint(d.names) != names || fmt.Sprint(d.dns) != dns || len(d.names) != 1 {
		t.Fatalf("names read back: %d, DNS servers %d", len(d.names), len(d.dns))
	}
	goesOn := func(when string) {
		t.Helper()
		if ret, _ := send(d, podSend(podIP, namedAddr, 6, 40001, 443, 0x10, false)); ret != tcActRedirect {
			t.Fatalf("%s: the connection was cut: verdict %d", when, ret)
		}
	}
	goesOn("taken over")
	if err := d.LoadObject(objPath); err != nil {
		t.Fatal(err)
	}
	goesOn("new object")
	if err := d.SetEndpoints([]workload.Endpoint{ep}); err != nil {
		t.Fatal(err)
	}
	goesOn("synced")
	var cfg dnsCfg
	if err := d.coll.Maps[mapDNSCfg].Lookup(uint32(0), &cfg); err != nil || cfg != defaultDNSCfg {
		t.Fatalf("dns_cfg after the sync: %+v, %v; want %+v", cfg, err, defaultDNSCfg)
	}
	if err := d.SetEndpoints([]workload.Endpoint{pinEndpoint(t)}); err != nil {
		t.Fatal(err)
	}
	if ret, _ := send(d, podSend(podIP, namedAddr, 6, 40001, 443, 0x10, false)); ret != tcActShot {
		t.Fatalf("name withdrawn: verdict %d, want the connection cut", ret)
	}
}

func TestClaimNamesAllOrNothing(t *testing.T) {
	names, dns := map[egressNameKey]egressName{}, map[egressDNSKey]bool{}
	rules := egressRules(t, "dns:198.51.100.53", "tcp:api.example.com:443", "tcp:*.example.com", "tcp:192.0.2.0/24:80")
	if err := claimNames(names, dns, "a", podIP.As4(), rules); err != nil {
		t.Fatal(err)
	}
	if len(names) != 2 || len(dns) != 1 {
		t.Fatalf("%d names, %d servers", len(names), len(dns))
	}
	k, err := nameKey(podIP.As4(), "api.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if want := "\x03api\x07example\x03com\x00"; string(k.Name[:len(want)]) != want || k.Wildcard != 0 || names[k].N != 2 {
		t.Fatalf("key %+v, value %+v", k, names[k])
	}
	for i := 0; len(names) < egressNamesMax-1; i++ {
		names[egressNameKey{Wildcard: uint32(i + 2)}] = egressName{}
	}
	if err := claimNames(names, dns, "b", podIP2.As4(), rules); err == nil {
		t.Fatal("overflow not reported")
	}
	if len(names) != egressNamesMax-1 || len(dns) != 1 {
		t.Fatalf("part of an overflowing claim was kept: %d names, %d servers", len(names), len(dns))
	}
	// The static part: the server on 53, UDP and TCP, and the CIDR.
	egress := map[egressAllowKey]uint8{}
	if err := claimEgress(egress, "a", podIP.As4(), rules); err != nil || len(egress) != 3 {
		t.Fatalf("static allows: %v, %v", egress, err)
	}
	// The server is marked whichever of the two entries for it comes first.
	for _, rules := range [][]string{{"udp:198.51.100.53:53", "dns:198.51.100.53"}, {"dns:198.51.100.53", "udp:198.51.100.53:53"}} {
		egress := map[egressAllowKey]uint8{}
		if err := claimEgress(egress, "a", podIP.As4(), egressRules(t, rules...)); err != nil {
			t.Fatal(err)
		}
		k := egressAllowKey{Prefixlen: egressAllowFixedBits + 32, PodIP: podIP.As4(), Proto: ipprotoUDP, Port: be16(53), Dst: remoteDNS.As4()}
		if egress[k] != 32|egressAllowTrusted|egressAllowTrusted6 {
			t.Errorf("%v: %#x, want the server marked", rules, egress[k])
		}
	}
}
