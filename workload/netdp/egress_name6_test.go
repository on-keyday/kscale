package netdp

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"golang.org/x/net/dns/dnsmessage"

	"github.com/on-keyday/kscale/workload"
	"github.com/on-keyday/kscale/workload/podnet"
)

// Egress by DNS name over IPv6: egress_name_test.go's cases for AAAA records.

var (
	named6A = netip.MustParseAddr("2001:db8:e::80")
	named6B = netip.MustParseAddr("2001:db8:e::81")
)

// loadNames6ForTest is loadEgress6ForTest with namedRules for podIP and podIP3, besides the
// IPv6 ranges that podIP has there. podIP3 declares nothing else over IPv6.
func loadNames6ForTest(t *testing.T) *Datapath {
	t.Helper()
	d := loadEgress6ForTest(t)
	d.mu.Lock()
	defer d.mu.Unlock()
	d.snat.PortHi = 65535
	declareNames(t, d, podIP, namedRules...)
	declareNames(t, d, podIP3, namedRules...)
	if err := errors.Join(d.fillMaps(d.coll), d.fillEgress6Locked(d.coll)); err != nil {
		t.Fatal(err)
	}
	return d
}

func aaaaMsg(t *testing.T, name string, addrs ...netip.Addr) []byte {
	t.Helper()
	var recs []rec
	for _, a := range addrs {
		recs = append(recs, rec{name: name, ttl: 300, addr: a})
	}
	return dnsMsgOf(t, dnsmessage.TypeAAAA, name, recs...)
}

func learned6(t *testing.T, d *Datapath) int { t.Helper(); return countEntries(t, d, mapLearned6) }

// from6 is send6 for any pod.
func from6(t *testing.T, d *Datapath, pod, dst netip.Addr, proto byte, sport, dport uint16, flags byte) uint16 {
	t.Helper()
	ret, out := run(t, d.coll.Programs["netdp_egress"], pod6(podnet.PodIPv6(pod), dst, proto, sport, dport, flags))
	if ret != tcActRedirect {
		return 0
	}
	return binary.BigEndian.Uint16(out[54:56])
}

// dials6 is dials over IPv6.
func dials6(t *testing.T, d *Datapath, pod, dst netip.Addr, proto byte, port uint16) bool {
	t.Helper()
	nextPort++
	return from6(t, d, pod, dst, proto, nextPort, port, 0x02) != 0
}

func TestName6OpensOnlyItsAnswers(t *testing.T) {
	d := loadNames6ForTest(t)
	if dials6(t, d, podIP3, named6A, 6, 443) {
		t.Fatal("reached before any answer")
	}
	answer(t, d, podIP3, remoteDNS, 53, aaaaMsg(t, "api.example.com", named6A, named6B))
	for _, c := range []struct {
		what  string
		pod   netip.Addr
		dst   netip.Addr
		proto byte
		port  uint16
		want  bool
	}{
		{"the answer's address", podIP3, named6A, 6, 443, true},
		{"its second address", podIP3, named6B, 6, 443, true},
		{"another port", podIP3, named6A, 6, 80, false},
		{"another protocol", podIP3, named6A, 17, 443, false},
		{"an address not in the answer", podIP3, netip.MustParseAddr("2001:db8:e::82"), 6, 443, false},
		{"another pod with the same declaration that did not ask", podIP, named6A, 6, 443, false},
	} {
		if got := dials6(t, d, c.pod, c.dst, c.proto, c.port); got != c.want {
			t.Errorf("%s: reached = %v, want %v", c.what, got, c.want)
		}
	}
	if n := counter(t, d, "dns_learned"); n != 2 {
		t.Errorf("dns_learned = %d, want 2", n)
	}
	// The reply finds the pod.
	port := from6(t, d, podIP3, named6A, 6, 41000, 443, 0x02)
	if ret, _ := run(t, d.coll.Programs["netdp_ingress"], nic6(named6A, node6, 6, 443, port, 0x12)); port == 0 || ret != tcActRedirect {
		t.Errorf("SYN-ACK to port %d: verdict %d", port, ret)
	}
	// A rule without a port opens every port. The pod's own ranges go on beside the names.
	answer(t, d, podIP, remoteDNS, 53, aaaaMsg(t, "any.example.com", named6A))
	if !dials6(t, d, podIP, named6A, 6, 8022) || dials6(t, d, podIP, named6A, 17, 8022) {
		t.Error("tcp:any.example.com: want every TCP port and no UDP")
	}
	if !dials6(t, d, podIP, remote6A, 6, 443) {
		t.Error("a declared range is not reached any more")
	}
}

func TestName6NotLearned(t *testing.T) {
	d := loadNames6ForTest(t)
	const name = "api.example.com"
	short := aaaaMsg(t, name, named6A)
	short[12+len(name)+2+4+11] = 15 // the record's length
	for what, msg := range map[string][]byte{
		"a name that is not declared":     aaaaMsg(t, "api.example.org", named6A),
		"a name below a declared one":     aaaaMsg(t, "x.api.example.com", named6A),
		"an A record for an AAAA query":   aaaaMsg(t, name, namedAddr),
		"an AAAA record for an A query":   dnsMsg(t, name, rec{name: name, ttl: 300, addr: named6A}),
		"an AAAA record of 15 bytes":      short,
		"an AAAA record that is cut":      aaaaMsg(t, name, named6A)[:12+len(name)+2+4+12+10],
		"both for a query of another typ": dnsMsgOf(t, dnsmessage.TypeALL, name, rec{name: name, ttl: 300, addr: named6A}, rec{name: name, ttl: 300, addr: namedAddr}),
	} {
		answer(t, d, podIP, remoteDNS, 53, msg)
		if n, n6 := learned(t, d), learned6(t, d); n+n6 != 0 {
			t.Fatalf("%s: %d IPv4 and %d IPv6 addresses learned", what, n, n6)
		}
	}
	answer(t, d, podIP, untrustedDNS, 53, aaaaMsg(t, name, named6A))
	if learned6(t, d) != 0 {
		t.Fatal("learned from a server the declaration does not trust")
	}
	answer(t, d, podIP, remoteDNS, 53, dnsMsgOf(t, dnsmessage.TypeAAAA, name, rec{name: name, ttl: 300, target: "e.cdn.test"}, rec{name: "e.cdn.test", ttl: 300, addr: named6A}))
	if learned6(t, d) != 1 {
		t.Fatal("the address behind an alias was not learned")
	}
}

// A name cannot open what the except ranges close, the node's own networks among them
// (DNS rebinding), nor the node or the VIP.
func TestName6Excepts(t *testing.T) {
	d := loadNames6ForTest(t)
	var bad []netip.Addr
	for _, a := range []string{neighbour6.String(), node6.String(), vip6.String(), podnet.PodIPv6(podIP).String(), "fd00::1", "fe80::1", "ff02::1", "::", "::1",
		"::ffff:192.168.10.20", "64:ff9b::a01:203", "2002:a01:203::1", "2001::1", "2001:db8:a::22"} { // the last is allowed on port 22 by its address
		bad = append(bad, netip.MustParseAddr(a))
	}
	answer(t, d, podIP3, remoteDNS, 53, aaaaMsg(t, "api.example.com", append(bad, named6A)...))
	if n := learned6(t, d); n != 1 {
		t.Errorf("%d addresses learned, want the public one", n)
	}
	if n := counter(t, d, "dns_refused"); n != uint64(len(bad)) {
		t.Errorf("dns_refused = %d, want %d", n, len(bad))
	}
	if !dials6(t, d, podIP3, named6A, 6, 443) {
		t.Error("the public address of the same answer not reached")
	}
	// Learned before the node joined the network, say.
	for _, a := range bad {
		k := learned6Key{PodIP: podIP3.As4(), Dst: a.As16(), Port: be16(443), Proto: ipprotoTCP}
		if err := d.coll.Maps[mapLearned6].Put(k, learnedVal{Expires: 1 << 62, ServerIP: remoteDNS.As4()}); err != nil {
			t.Fatal(err)
		}
		if dials6(t, d, podIP3, a, 6, 443) {
			t.Errorf("%v reached through a learned entry", a)
		}
	}
}

func expireLearned6(t *testing.T, d *Datapath, pod, addr netip.Addr, proto uint8, ago time.Duration) {
	t.Helper()
	k := learned6Key{PodIP: pod.As4(), Dst: addr.As16(), Port: be16(443), Proto: proto}
	now, err := ktimeCoarse()
	if err != nil {
		t.Fatal(err)
	}
	var v learnedVal
	if err := d.coll.Maps[mapLearned6].Lookup(k, &v); err != nil {
		t.Fatal(err)
	}
	v.Expires = now - uint64(ago)
	if err := d.coll.Maps[mapLearned6].Put(k, v); err != nil {
		t.Fatal(err)
	}
}

// Past the TTL the sessions go on, and nothing new begins; the sweep keeps an address as
// long as a session has it.
func TestName6Expiry(t *testing.T) {
	d := loadNames6ForTest(t)
	const name = "a.cdn.example.com"
	answer(t, d, podIP3, remoteDNS, 53, aaaaMsg(t, name, named6A, named6B))
	port := from6(t, d, podIP3, named6A, 6, 40001, 443, 0x02)
	if port == 0 {
		t.Fatal("not reached while the TTL lasts")
	}
	if ret, _ := run(t, d.coll.Programs["netdp_ingress"], nic6(named6A, node6, 6, 443, port, 0x12)); ret != tcActRedirect {
		t.Fatal("SYN-ACK not returned")
	}
	for _, a := range []netip.Addr{named6A, named6B} {
		expireLearned6(t, d, podIP3, a, ipprotoTCP, learnedGrace)
		expireLearned6(t, d, podIP3, a, ipprotoUDP, learnedGrace)
	}
	for _, a := range []netip.Addr{named6A, named6B} {
		if dials6(t, d, podIP3, a, 6, 443) || dials6(t, d, podIP3, a, 17, 443) {
			t.Errorf("%v: a new session got out after the TTL", a)
		}
	}
	if n := counter(t, d, "out_egress_expired"); n != 4 {
		t.Errorf("out_egress_expired = %d, want 4", n)
	}
	if n := countEntries(t, d, mapRemote6); n != 1 {
		t.Errorf("%d addresses have an ID, want only the one with a session", n)
	}
	goesOn := func(when string) {
		t.Helper()
		if p := from6(t, d, podIP3, named6A, 6, 40001, 443, 0x10); p != port {
			t.Errorf("%s: the connection went from port %d to %d", when, port, p)
		}
		if ret, _ := run(t, d.coll.Programs["netdp_ingress"], nic6(named6A, node6, 6, 443, port, 0x10)); ret != tcActRedirect {
			t.Errorf("%s: a reply is not returned", when)
		}
	}
	goesOn("after the TTL")
	if st, err := d.SweepSNAT(); err != nil || st.Learned != 1 || st.Forgotten != 3 {
		t.Fatalf("sweep: %+v, %v; want the address with a session kept and three entries gone", st, err)
	}
	goesOn("after the sweep")
	if from6(t, d, podIP3, named6A, 6, 40001, 443, 0x02) != 0 {
		t.Error("a second SYN on the 4-tuple got out after the TTL")
	}
	var n uint32
	if err := d.coll.Maps[mapLearned6N].Lookup(podIP3.As4(), &n); err != nil || n != 1 {
		t.Errorf("the pod's count: %d, %v; want 1", n, err)
	}
	// Without the session, the address goes too.
	if err := d.endWhereLocked(d.coll, func(k snatKey) bool { return isID6(k.RemoteIP) }, func(snatKey, snatVal) bool { return false }); err != nil {
		t.Fatal(err)
	}
	if st, err := d.SweepSNAT(); err != nil || st.Learned != 0 || st.Forgotten != 1 {
		t.Fatalf("sweep without the session: %+v, %v", st, err)
	}
	// The next answer opens it again.
	answer(t, d, podIP3, remoteDNS, 53, aaaaMsg(t, name, named6A))
	if !dials6(t, d, podIP3, named6A, 6, 443) {
		t.Error("not reached after a new answer")
	}
}

// Each family has a quota of its own.
func TestName6Quota(t *testing.T) {
	d := loadNames6ForTest(t)
	d.dnsCfg.PodMax = 2
	if err := d.fillNames(d.coll); err != nil {
		t.Fatal(err)
	}
	const name = "api.example.com"
	answer(t, d, podIP, remoteDNS, 53, aaaaMsg(t, name, named6A, named6B, netip.MustParseAddr("2001:db8:e::82")))
	if n, full := learned6(t, d), counter(t, d, "dns_full"); n != 2 || full != 1 {
		t.Fatalf("%d learned, dns_full %d; want 2 and 1", n, full)
	}
	answer(t, d, podIP, remoteDNS, 53, dnsMsg(t, name, rec{name: name, ttl: 300, addr: namedAddr}, rec{name: name, ttl: 300, addr: namedAddr2}))
	if n := learned(t, d); n != 2 {
		t.Fatalf("%d IPv4 addresses learned beside the IPv6 ones, want 2", n)
	}
	if st, err := d.SweepSNAT(); err != nil || st.Learned != 4 || st.LearnFull != 1 {
		t.Fatalf("sweep: %+v, %v; want 4 held, by one pod", st, err)
	}
}

// Where the pod could not send over IPv6, the answer passes and nothing is kept.
func TestName6WithoutIPv6(t *testing.T) {
	for what, without := range map[string]func(d *Datapath) error{
		"the node has no source": func(d *Datapath) error { return d.coll.Maps[mapSNATCfg6].Put(uint32(0), snat6Cfg{}) },
		"the pod has no address": func(d *Datapath) error { return d.coll.Maps["netdp_pod_ip6"].Delete(podIP.As4()) },
	} {
		d := loadNames6ForTest(t)
		if err := without(d); err != nil {
			t.Fatal(err)
		}
		answer(t, d, podIP, remoteDNS, 53, aaaaMsg(t, "api.example.com", named6A))
		if n := learned6(t, d); n != 0 {
			t.Errorf("%s: %d addresses learned", what, n)
		}
	}
}

// An agent that knows the names and the IPv6 ranges, but not AAAA records, takes the
// datapath over: what was learned from them is allowed to nobody, whoever has the pod IP
// then, and nothing more is learned. The rest works. So it does for the agents before it.
func TestOlderAgentEndsNames6(t *testing.T) {
	d := loadNames6ForTest(t)
	const name = "api.example.com"
	answer(t, d, podIP, remoteDNS, 53, aaaaMsg(t, name, named6A))
	port := from6(t, d, podIP, named6A, 6, 40001, 443, 0x02)
	if port == 0 {
		t.Fatal("not reached")
	}
	for _, marked := range []uint32{1, 0} {
		// What its SetEndpoints writes.
		allows := map[egressAllowKey]uint8{allow6Mark(podIP.As4()): 32}
		if err := claimEgress(allows, "p", podIP.As4(), egressRules(t, namedRules...)); err != nil {
			t.Fatal(err)
		}
		for k, v := range allows {
			allows[k] = v &^ egressAllowTrusted6
			if marked == 0 {
				allows[k] &^= egressAllowTrusted
			}
		}
		cfg := d.dnsCfg
		cfg.Marked = marked
		if err := errors.Join(syncEgress(d.coll, allows), d.coll.Maps[mapDNSCfg].Put(uint32(0), cfg)); err != nil {
			t.Fatal(err)
		}
		if from6(t, d, podIP, named6A, 6, 40001, 443, 0x10) != 0 {
			t.Errorf("marked %d: the open connection goes on", marked)
		}
		if ret, _ := run(t, d.coll.Programs["netdp_ingress"], nic6(named6A, node6, 6, 443, port, 0x12)); ret != tcActOK {
			t.Errorf("marked %d: a reply is still returned: verdict %d", marked, ret)
		}
		if dials6(t, d, podIP, named6A, 6, 443) {
			t.Errorf("marked %d: the learned address is still reached", marked)
		}
		answer(t, d, podIP, remoteDNS, 53, aaaaMsg(t, name, named6B))
		if n := learned6(t, d); n != 1 {
			t.Errorf("marked %d: %d addresses, want only the one from before", marked, n)
		}
		answer(t, d, podIP, remoteDNS, 53, dnsMsg(t, name, rec{name: name, ttl: 300, addr: namedAddr}))
		if !dials(t, d, podIP, namedAddr, 6, 443) || !dials6(t, d, podIP, remote6A, 6, 443) {
			t.Errorf("marked %d: the IPv4 address of the name, or the declared IPv6 range, is not reached", marked)
		}
	}
	// This agent again.
	d.mu.Lock()
	err := d.fillMaps(d.coll)
	d.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	answer(t, d, podIP, remoteDNS, 53, aaaaMsg(t, name, named6B))
	if !dials6(t, d, podIP, named6B, 6, 443) {
		t.Error("not reached with this agent back")
	}
}

// What was learned goes with the name, or with the server that said so.
func TestRemovedName6CutsSessions(t *testing.T) {
	for what, rules := range map[string][]string{
		"name":   {"dns:198.51.100.53", "tcp:*.cdn.example.com:443"},
		"server": {"dns:198.51.100.66", "tcp:api.example.com:443"},
	} {
		d := loadNames6ForTest(t)
		answer(t, d, podIP, remoteDNS, 53, aaaaMsg(t, "api.example.com", named6A))
		if from6(t, d, podIP, named6A, 6, 40001, 443, 0x02) == 0 {
			t.Fatal("not reached")
		}
		d.mu.Lock()
		d.names, d.dns = map[egressNameKey]egressName{}, map[egressDNSKey]bool{}
		declareNames(t, d, podIP, rules...)
		err := d.pruneNamesLocked(d.coll)
		d.mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		if n := learned6(t, d); n != 0 {
			t.Errorf("%s removed: %d addresses left", what, n)
		}
		if from6(t, d, podIP, named6A, 6, 40001, 443, 0x10) != 0 {
			t.Errorf("%s removed: the session goes on", what)
		}
	}
}

func TestReloadKeepsLearnedNames6(t *testing.T) {
	d := loadNames6ForTest(t)
	answer(t, d, podIP, remoteDNS, 53, aaaaMsg(t, "api.example.com", named6A))
	port := from6(t, d, podIP, named6A, 6, 40001, 443, 0x02)
	if err := d.LoadObject(objPath); err != nil {
		t.Fatal(err)
	}
	if p := from6(t, d, podIP, named6A, 6, 40001, 443, 0x10); p != port || p == 0 {
		t.Errorf("the connection went from port %d to %d", port, p)
	}
	if !dials6(t, d, podIP, named6A, 6, 443) {
		t.Error("a learned address was lost with the object swap")
	}
}

// An object from before AAAA records were read works as it did.
func TestOldObjectWithoutNames6(t *testing.T) {
	d := loadNames6ForTest(t)
	old := &ebpf.Collection{Programs: d.coll.Programs, Maps: map[string]*ebpf.Map{}}
	for name, m := range d.coll.Maps {
		if name != mapLearned6 && name != mapLearned6N {
			old.Maps[name] = m
		}
	}
	whole := d.coll
	d.coll = old
	defer func() { d.coll = whole }()
	if err := errors.Join(d.fillMaps(old), d.fillEgress6Locked(old), syncNames(old, d.names, d.dns, d.dnsCfg), d.pruneNamesLocked(old)); err != nil {
		t.Fatal(err)
	}
	answer(t, d, podIP, remoteDNS, 53, dnsMsg(t, "api.example.com", rec{name: "api.example.com", ttl: 300, addr: namedAddr}))
	if !dials(t, d, podIP, namedAddr, 6, 443) {
		t.Error("the name is not reached over IPv4")
	}
	if _, err := d.SweepSNAT(); err != nil {
		t.Error(err)
	}
}

// The whole way through SetEndpoints, for a pod that declares names and no IPv6 range, and
// through a restart of the agent.
func TestPinnedNames6TakenOver(t *testing.T) {
	e, d, syn := nic6Env(t)
	ep := pinEndpoint(t)
	ep.Egress = egressRules(t, "dns:198.51.100.53", "tcp:api.example.com:443")
	if err := errors.Join(d.SetLocal6([]netip.Addr{node6}, []netip.Prefix{lanNet6}), d.SetEndpoints([]workload.Endpoint{ep})); err != nil {
		t.Fatal(err)
	}
	if ret := syn(d, named6A); ret != tcActShot {
		t.Fatalf("SYN before the answer: verdict %d", ret)
	}
	in := podSend(podIP, remoteDNS, 17, 40000, 53, 0, false)
	out := make([]byte, len(in)+64)
	ret, err := d.coll.Programs["netdp_egress"].Run(&ebpf.RunOptions{Data: in, DataOut: out, Context: skbCtx{IngressIfindex: e.vethIdx, Ifindex: e.vethIdx}})
	if err != nil || ret != tcActRedirect {
		t.Fatalf("query: verdict %d, %v", ret, err)
	}
	l4 := udpDatagram(remoteDNS, nodeIP, 53, binary.BigEndian.Uint16(out[34:36]), aaaaMsg(t, "api.example.com", named6A), false)
	if ret, _ := run(t, d.coll.Programs["netdp_ingress"], append(eth(nicMAC, routerMAC), append(ipHeader(remoteDNS, nodeIP, 17, len(l4)), l4...)...)); ret != tcActRedirect {
		t.Fatalf("answer: verdict %d", ret)
	}
	reached := func(when string, want uint32) {
		t.Helper()
		if ret := syn(d, named6A); ret != want {
			t.Errorf("%s: SYN: verdict %d, want %d", when, ret, want)
		}
	}
	reached("learned", tcActRedirect)
	d = takeOver(t, e, d)
	reached("taken over", tcActRedirect)
	if err := d.LoadObject(objPath); err != nil {
		t.Fatal(err)
	}
	reached("another object", tcActRedirect)
	if err := d.SetEndpoints([]workload.Endpoint{ep}); err != nil {
		t.Fatal(err)
	}
	reached("synced", tcActRedirect)
	ep.Egress = egressRules(t, "dns:198.51.100.53", "tcp:other.example.com:443") // the server stays
	if err := d.SetEndpoints([]workload.Endpoint{ep}); err != nil {
		t.Fatal(err)
	}
	reached("withdrawn", tcActShot)
}
