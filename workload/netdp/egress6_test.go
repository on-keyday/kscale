package netdp

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/on-keyday/kscale/workload"
	"github.com/on-keyday/kscale/workload/egresslog"
	"github.com/on-keyday/kscale/workload/podnet"
)

// Egress over IPv6: egress_test.go's cases for it, and what only it has (the IDs of the
// addresses, the mark, the node's networks).

var (
	node6    = netip.MustParseAddr("2001:db8:a::4")
	lanNet6  = netip.MustParsePrefix("2001:db8:a::/64")
	remote6A = netip.MustParseAddr("2001:db8:c::7")
	remote6B = netip.MustParseAddr("2001:db8:c::8")
	router6  = netip.MustParseAddr("2001:db8:9::1")
)

// loadEgress6ForTest is loadEgressForTest with the IPv6 source node6 and podIP allowed:
// TCP to 2001:db8:c::/48 on 443, UDP to every port there, TCP to any address on 8443, and
// to port 22 of one address of the node's network. podIP3 has an IPv6 address, and IPv4 rules only.
func loadEgress6ForTest(t *testing.T, opts ...Option) *Datapath {
	t.Helper()
	d := loadEgressForTest(t)
	for _, o := range opts {
		o(d)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.podIP6 = map[[4]byte][16]byte{podIP.As4(): podIP6.As16(), podIP3.As4(): podnet.PodIPv6(podIP3).As16()}
	d.vip6 = vip6.As16()
	d.localAddrs6 = map[[16]byte]bool{node6.As16(): true}
	d.nets6 = []netip.Prefix{lanNet6}
	d.snat6 = snat6Cfg{Addr: node6.As16(), ID: addrID6(node6.As16())}
	if err := claimEgress6(d.egress, d.egress6, "web", podIP.As4(), egressRules(t, "tcp:[2001:db8:c::/48]:443", "udp:[2001:db8:c::/48]",
		"tcp:[::/0]:8443", "tcp:[2001:db8:a::22]:22")); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(d.fillMaps(d.coll), d.fillEgress6Locked(d.coll)); err != nil {
		t.Fatal(err)
	}
	return d
}

// nic6 is an IPv6 packet as it arrives on the NIC.
func nic6(src, dst netip.Addr, proto byte, sport, dport uint16, flags byte) []byte {
	return append(ethType(nicMAC, routerMAC, 0x86dd), ip6Packet(src, dst, proto, sport, dport, flags)...)
}

// send6 runs a packet of podIP through the egress and returns the SNAT port (0: not sent).
func send6(t *testing.T, d *Datapath, dst netip.Addr, proto byte, sport, dport uint16, flags byte) uint16 {
	t.Helper()
	ret, out := run(t, d.coll.Programs["netdp_egress"], pod6(podIP6, dst, proto, sport, dport, flags))
	if ret != tcActRedirect {
		return 0
	}
	return binary.BigEndian.Uint16(out[54:56])
}

func TestEgress6SessionAndReply(t *testing.T) {
	for _, proto := range []byte{ipprotoTCP, ipprotoUDP} {
		d := loadEgress6ForTest(t)
		in := pod6(podIP6, remote6A, proto, 40001, 443, 0x02)
		ret, out := run(t, d.coll.Programs["netdp_egress"], in)
		if ret != tcActRedirect {
			t.Fatalf("proto %d: verdict %d, want TC_ACT_REDIRECT", proto, ret)
		}
		verify6(t, out[:len(in)], node6, remote6A)
		port := binary.BigEndian.Uint16(out[54:56])
		if port < snatPortLo || port > snatPortHi || binary.BigEndian.Uint16(out[56:58]) != 443 {
			t.Errorf("proto %d: ports % x", proto, out[54:58])
		}
		if again := send6(t, d, remote6A, proto, 40001, 443, 0x10); again != port {
			t.Errorf("proto %d: the next packet leaves from port %d, not %d", proto, again, port)
		}
		in = nic6(remote6A, node6, proto, 443, port, 0x12)
		ret, out = run(t, d.coll.Programs["netdp_ingress"], in)
		if ret != tcActRedirect {
			t.Fatalf("proto %d: reply: verdict %d, want TC_ACT_REDIRECT", proto, ret)
		}
		verify6(t, out[:len(in)], remote6A, podIP6)
		if got, want := string(out[:14]), string(ethType(podMAC, hostMAC, 0x86dd)); got != want {
			t.Errorf("proto %d: Ethernet header % x, want % x", proto, got, want)
		}
		if a, b := binary.BigEndian.Uint16(out[54:56]), binary.BigEndian.Uint16(out[56:58]); a != 443 || b != 40001 {
			t.Errorf("proto %d: reply from port %d to %d", proto, a, b)
		}
		if a, b := counter(t, d, "out_egress"), counter(t, d, "in_egress"); a != 2 || b != 1 {
			t.Errorf("proto %d: out_egress = %d, in_egress = %d; want 2, 1", proto, a, b)
		}
	}
}

func TestEgress6KeepsChecksumComplete(t *testing.T) {
	d := loadEgress6ForTest(t)
	tcp, udp := send6(t, d, remote6A, ipprotoTCP, 40001, 443, 0x02), send6(t, d, remote6A, ipprotoUDP, 40001, 443, 0)
	if tcp == 0 || udp == 0 {
		t.Fatal("no session")
	}
	for _, c := range []struct {
		name, prog string
		in         []byte
	}{
		{"tcp out", "netdp_egress", pod6(podIP6, remote6A, ipprotoTCP, 40001, 443, 0x10)},
		{"udp out", "netdp_egress", pod6(podIP6, remote6A, ipprotoUDP, 40001, 443, 0)},
		{"tcp in", "netdp_ingress", nic6(remote6A, node6, ipprotoTCP, 443, tcp, 0x12)},
		{"udp in", "netdp_ingress", nic6(remote6A, node6, ipprotoUDP, 443, udp, 0)},
		{"icmp in", "netdp_ingress", error6(2, node6, node6, ipprotoTCP, remote6A, tcp, 443, 20)},
	} {
		ret, err := d.coll.Programs[c.prog].Run(&ebpf.RunOptions{Data: c.in, DataOut: make([]byte, len(c.in)+64), Flags: 1 << 2})
		if errors.Is(err, unix.EINVAL) {
			t.Skip("this kernel's BPF_PROG_TEST_RUN has no BPF_F_TEST_SKB_CHECKSUM_COMPLETE")
		}
		if err != nil || ret != tcActRedirect {
			t.Errorf("%s: verdict %d, error %v; want TC_ACT_REDIRECT and a correct skb->csum", c.name, ret, err)
		}
	}
}

func TestEgress6DropsTheRest(t *testing.T) {
	d := loadEgress6ForTest(t)
	addr := netip.MustParseAddr
	pod3 := podnet.PodIPv6(podIP3)
	out := func(dst string, port uint16) []byte { return pod6(podIP6, addr(dst), ipprotoTCP, 40001, port, 0x02) }
	cases := map[string][]byte{
		"port not allowed":              out("2001:db8:c::7", 80),
		"outside the prefix":            out("2001:db8:d::7", 443),
		"only IPv4 rules":               pod6(pod3, remote6A, ipprotoTCP, 40001, 443, 0x02),
		"no declaration":                pod6(podnet.PodIPv6(podIP2), remote6A, ipprotoTCP, 40001, 443, 0x02),
		"another source":                pod6(node6, remote6A, ipprotoTCP, 40001, 443, 0x02),
		"no session, not a SYN":         pod6(podIP6, remote6A, ipprotoTCP, 40009, 443, 0x10),
		"the node itself":               out(node6.String(), 8443),
		"the VIP":                       out(vip6.String(), 8443),
		"the node's network":            out("2001:db8:a::9", 8443),
		"a unique local address":        out("fd00::1", 8443),
		"a pod":                         out(pod3.String(), 8443),
		"loopback":                      out("::1", 8443),
		"IPv4-mapped":                   out("::ffff:192.168.10.20", 8443),
		"NAT64":                         out("64:ff9b::a01:203", 8443),
		"6to4":                          out("2002:a01:203::1", 8443),
		"link-local":                    out("fe80::1", 8443),
		"multicast":                     out("ff02::1", 8443),
		"a SYN from a VIP port":         pod6(podIP6, remote6A, ipprotoTCP, 8080, 443, 0x02),
		"a SYN from a local_ports port": pod6(podIP6, remote6A, ipprotoTCP, 9090, 443, 0x02),
	}
	for name, in := range cases {
		if ret, _ := run(t, d.coll.Programs["netdp_egress"], in); ret != tcActShot {
			t.Errorf("%s: verdict %d, want TC_ACT_SHOT", name, ret)
		}
	}
	if n := counter(t, d, "out_denied"); n != uint64(len(cases)) {
		t.Errorf("out_denied = %d, want %d", n, len(cases))
	}
	if n := countEntries(t, d, mapRemote6); n != 0 {
		t.Errorf("%d addresses noted for dropped packets", n)
	}
	for _, in := range [][]byte{out("2001:db8:d::7", 8443), out("2001:db8:a::22", 22)} {
		if ret, _ := run(t, d.coll.Programs["netdp_egress"], in); ret != tcActRedirect {
			t.Errorf("an allowed address: verdict %d", ret)
		}
	}
}

func TestEgress6ReplyLeftAloneUnlessItsSession(t *testing.T) {
	d := loadEgress6ForTest(t)
	port := send6(t, d, remote6A, ipprotoTCP, 40001, 443, 0x02)
	send6(t, d, remote6B, ipprotoUDP, 40001, 443, 0) // so that it has an ID
	if port == 0 {
		t.Fatal("no session")
	}
	for name, in := range map[string][]byte{
		"other remote port":   nic6(remote6A, node6, ipprotoTCP, 444, port, 0x12),
		"other known remote":  nic6(remote6B, node6, ipprotoTCP, 443, port, 0x12),
		"unknown remote":      nic6(client6, node6, ipprotoTCP, 443, port, 0x12),
		"other proto":         nic6(remote6A, node6, ipprotoUDP, 443, port, 0),
		"to another address":  nic6(remote6A, vip6, ipprotoTCP, 443, port, 0x12),
		"the node's own port": nic6(remote6A, node6, ipprotoTCP, 443, 22, 0x12),
		"neighbour discovery": error6(135, node6, node6, ipprotoTCP, remote6A, port, 443, 8),
		"an echo reply":       error6(129, node6, node6, ipprotoTCP, remote6A, port, 443, 8),
	} {
		ret, out := run(t, d.coll.Programs["netdp_ingress"], in)
		if ret != tcActOK || string(out[:len(in)]) != string(in) {
			t.Errorf("%s: verdict %d (want TC_ACT_OK), or the packet was modified", name, ret)
		}
	}
	if n := counter(t, d, "in_egress"); n != 0 {
		t.Errorf("in_egress = %d, want 0", n)
	}
}

// error6 is an ICMPv6 message from router6 to dst as it arrives on the NIC, about a packet
// that left from quoted:port to remote:rport.
func error6(typ byte, dst, quoted netip.Addr, proto byte, remote netip.Addr, port, rport uint16, quoteL4 int) []byte {
	msg := []byte{typ, 0, 0, 0, 0, 0, 1300 >> 8, 1300 & 0xff}
	msg = append(msg, ip6Packet(quoted, remote, proto, port, rport, 0x10)[:40+quoteL4]...)
	binary.BigEndian.PutUint16(msg[2:], csum(msg, pseudoSum6(router6, dst, 58, len(msg))))
	h := make([]byte, 40)
	h[0] = 0x60
	binary.BigEndian.PutUint16(h[4:], uint16(len(msg)))
	h[6], h[7] = 58, 64
	s, a := router6.As16(), dst.As16()
	copy(h[8:], s[:])
	copy(h[24:], a[:])
	return append(ethType(nicMAC, routerMAC, 0x86dd), append(h, msg...)...)
}

func TestEgress6ErrorReachesPod(t *testing.T) {
	d := loadEgress6ForTest(t)
	port := send6(t, d, remote6A, ipprotoTCP, 40001, 443, 0x02)
	if port == 0 {
		t.Fatal("no session")
	}
	pod := podIP6.As16()
	for _, typ := range []byte{1, 2, 3, 4} {
		for _, quote := range []int{8, 20, 21} {
			in := error6(typ, node6, node6, ipprotoTCP, remote6A, port, 443, quote)
			ret, out := run(t, d.coll.Programs["netdp_ingress"], in)
			if ret != tcActRedirect {
				t.Fatalf("type %d: verdict %d, want TC_ACT_REDIRECT", typ, ret)
			}
			ip := out[14:len(in)]
			if s := csum(ip[40:], pseudoSum6(router6, podIP6, 58, len(ip)-40)); s != 0 {
				t.Errorf("type %d, %d bytes: ICMPv6 checksum invalid (residue %#x)", typ, quote, s)
			}
			want := append([]byte{}, in[14:]...)
			copy(want[24:40], pod[:])
			copy(want[48+8:48+24], pod[:])
			binary.BigEndian.PutUint16(want[88:], 40001)
			copy(want[42:44], ip[42:44])
			if string(ip) != string(want) {
				t.Errorf("type %d:\n got % x\nwant % x", typ, ip, want)
			}
		}
	}
	// A port of the range that no session has.
	free := snatPortLo
	if free == port {
		free++
	}
	in := error6(2, node6, node6, ipprotoTCP, remote6A, free, 443, 8)
	if ret, _ := run(t, d.coll.Programs["netdp_ingress"], in); ret != tcActOK || counter(t, d, "in_egress_icmp_stale") != 1 {
		t.Errorf("no session: verdict %d, in_egress_icmp_stale = %d", ret, counter(t, d, "in_egress_icmp_stale"))
	}
}

// A withdrawn allow ends the session in both directions, as does the loss of the mark,
// which is what an agent from before IPv6 egress takes away.
func TestEgress6EndsWithItsDeclaration(t *testing.T) {
	for name, withdraw := range map[string]func(d *Datapath) error{
		"allow": func(d *Datapath) error { return pruneEgress6(d.coll, nil) },
		"mark": func(d *Datapath) error {
			delete(d.egress, allow6Mark(podIP.As4()))
			return pruneAllows(d.coll, d.egress, d.peerIn, d.peerAllow, d.xpeerIn, d.xpeerPods)
		},
		"max age": func(d *Datapath) error { return putMaxAge(d.coll, map[[4]byte]uint64{podIP.As4(): 1}) },
	} {
		d := loadEgress6ForTest(t)
		port := send6(t, d, remote6A, ipprotoTCP, 40001, 443, 0x02)
		if port == 0 {
			t.Fatalf("%s: no session", name)
		}
		if err := withdraw(d); err != nil {
			t.Fatal(err)
		}
		if p := send6(t, d, remote6A, ipprotoTCP, 40001, 443, 0x10); p != 0 {
			t.Errorf("%s: the pod still sends", name)
		}
		if ret, _ := run(t, d.coll.Programs["netdp_ingress"], nic6(remote6A, node6, ipprotoTCP, 443, port, 0x12)); ret != tcActOK {
			t.Errorf("%s: reply: verdict %d, want TC_ACT_OK", name, ret)
		}
		if name != "max age" {
			if p, _ := sendOut(t, d, podSend(podIP, remoteWeb, 6, 40002, 443, 0x02, false)); p != tcActRedirect {
				t.Errorf("%s: IPv4 egress: verdict %d", name, p)
			}
		}
	}
}

// Each address has one ID, both ways, and loses it with its last session.
func TestSweepRemote6(t *testing.T) {
	d := loadEgress6ForTest(t)
	port := send6(t, d, remote6A, ipprotoTCP, 40001, 443, 0x02)
	send6(t, d, remote6A, ipprotoUDP, 40001, 443, 0)
	send6(t, d, remote6B, ipprotoUDP, 40001, 443, 0)
	ids := func() (int, int) { return countEntries(t, d, mapRemote6), countEntries(t, d, mapRemote6Addr) }
	if a, b := ids(); a != 2 || b != 2 {
		t.Fatalf("%d addresses, %d IDs; want 2, 2", a, b)
	}
	// All were last used long ago; the session of remote6A lives on.
	age := func() {
		t.Helper()
		for _, a := range []netip.Addr{remote6A, remote6B} {
			var r remote6
			if err := d.coll.Maps[mapRemote6].Lookup(a.As16(), &r); err != nil {
				continue
			}
			r.Seen -= uint64(time.Minute)
			if err := d.coll.Maps[mapRemote6].Put(a.As16(), r); err != nil {
				t.Fatal(err)
			}
		}
	}
	age()
	del := func(k snatKey) {
		t.Helper()
		if err := d.coll.Maps["netdp_snat"].Delete(k); err != nil {
			t.Fatal(err)
		}
	}
	key := func(a netip.Addr, proto uint8) snatKey {
		var r remote6
		if err := d.coll.Maps[mapRemote6].Lookup(a.As16(), &r); err != nil || !isID6(r.ID) || remoteAddr(d.coll, r.ID) != a {
			t.Fatalf("%v: ID %v (%v), error %v", a, r.ID, remoteAddr(d.coll, r.ID), err)
		}
		return snatKey{PodIP: podIP.As4(), RemoteIP: r.ID, PodPort: be16(40001), RemotePort: be16(443), Proto: proto}
	}
	udpA, tcpA := key(remote6A, ipprotoUDP), key(remote6A, ipprotoTCP)
	del(key(remote6B, ipprotoUDP))
	del(udpA)
	// An ID whose address was never written.
	if err := d.coll.Maps[mapRemote6Addr].Put([4]byte{0xf1, 2, 3, 4}, client6.As16()); err != nil {
		t.Fatal(err)
	}
	if _, err := d.SweepSNAT(); err != nil {
		t.Fatal(err)
	}
	if a, b := ids(); a != 1 || b != 1 {
		t.Fatalf("after the sweep: %d addresses, %d IDs; want 1, 1", a, b)
	}
	if p := send6(t, d, remote6A, ipprotoTCP, 40001, 443, 0x10); p != port {
		t.Errorf("the session went from port %d to %d", port, p)
	}
	del(tcpA)
	if _, err := d.SweepSNAT(); err != nil { // used just now
		t.Fatal(err)
	}
	if a, _ := ids(); a != 1 {
		t.Fatalf("an address used just now is gone")
	}
	age()
	if _, err := d.SweepSNAT(); err != nil {
		t.Fatal(err)
	}
	if a, b := ids(); a != 0 || b != 0 {
		t.Errorf("without a session: %d addresses, %d IDs", a, b)
	}
}

// The sessions stay when another object takes over, and the record names the addresses.
func TestEgress6SurvivesReloadAndIsRecorded(t *testing.T) {
	d := loadEgress6ForTest(t, WithEgressLog(openLog(t, t.TempDir())))
	d.mu.Lock()
	d.recordTableLocked()
	d.mu.Unlock()
	port := send6(t, d, remote6A, ipprotoTCP, 40001, 443, 0x02)
	if err := d.LoadObject(objPath); err != nil {
		t.Fatal(err)
	}
	if p := send6(t, d, remote6A, ipprotoTCP, 40001, 443, 0x10); p == 0 || p != port {
		t.Fatalf("after the reload: port %d, want %d", p, port)
	}
	open, _, err := d.openSessionsNow(be16(port))
	if err != nil || len(open) != 1 {
		t.Fatalf("%v, error %v; want one session", open, err)
	}
	if s := open[0]; s.Addr != node6 || s.Remote != netip.AddrPortFrom(remote6A, 443) || s.PodPort != 40001 {
		t.Errorf("recorded %v:%d -> %v from pod port %d", s.Addr, s.Port, s.Remote, s.PodPort)
	}
	// Another source: the sessions over IPv6 end, those over IPv4 do not.
	_, port4 := sendOut(t, d, podSend(podIP, remoteWeb, 6, 40002, 443, 0x02, false))
	d.mu.Lock()
	next := netip.MustParseAddr("2001:db8:a::5").As16()
	d.snat6 = snat6Cfg{Addr: next, ID: addrID6(next)}
	d.recordSNATIP6Locked()
	err = d.coll.Maps[mapSNATCfg6].Put(uint32(0), d.snat6)
	d.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if p := send6(t, d, remote6A, ipprotoTCP, 40001, 443, 0x10); p != 0 {
		t.Errorf("the session of the previous address goes on from port %d", p)
	}
	if _, p := sendOut(t, d, podSend(podIP, remoteWeb, 6, 40002, 443, 0x10, false)); p != port4 || p == 0 {
		t.Errorf("the IPv4 session went from port %d to %d", port4, p)
	}
}

// An object from before IPv6 egress keeps the pods' other egress, and it is said that
// they reach nothing over IPv6.
func TestEgress6NeedsTheObject(t *testing.T) {
	d := loadEgress6ForTest(t)
	if err := d.egress6MissingLocked(); err != nil {
		t.Errorf("reported on an object that has it: %v", err)
	}
	old := &ebpf.Collection{Programs: d.coll.Programs, Maps: map[string]*ebpf.Map{}}
	for name, m := range d.coll.Maps {
		switch name {
		case mapAllow6, mapExcept6, mapLocalAddrs6, mapSNATCfg6, mapRemote6, mapRemote6Addr:
		default:
			old.Maps[name] = m
		}
	}
	whole := d.coll
	d.coll = old
	defer func() { d.coll = whole }()
	if err := errors.Join(d.fillMaps(old), d.fillEgress6Locked(old)); err != nil {
		t.Fatal(err)
	}
	if err := d.egress6MissingLocked(); err == nil {
		t.Error("not reported")
	}
	if _, err := d.SweepSNAT(); err != nil {
		t.Error(err)
	}
}

func TestSetLocal6(t *testing.T) {
	d := New(nil)
	if err := d.SetLocal6([]netip.Addr{node6}, []netip.Prefix{netip.MustParsePrefix("2001:db8:a::4/64"), lanNet6, netip.MustParsePrefix("fe80::/64"),
		netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("fd29:f031:e77e::ac8:2/128")}); err != nil {
		t.Fatal(err)
	}
	if len(d.nets6) != 1 || d.nets6[0] != lanNet6 {
		t.Fatalf("nets6 = %v, want %v alone", d.nets6, lanNet6)
	}
	m := egressExcept6Map(d.nets6)
	if e, ok := m[except6Key(lanNet6)]; !ok || e.Hard != 0 || e.Bits != 64 {
		t.Errorf("%v = %+v, %v; want a soft range", lanNet6, e, ok)
	}
	if e := m[except6Key(netip.MustParsePrefix("fd29:f031:e77e::/48"))]; e.Hard != 1 {
		t.Error("the pods' addresses are not a hard range")
	}
}

func TestPrimaryIPv6(t *testing.T) {
	addr := func(s string, scope, flags int) netlink.Addr {
		return netlink.Addr{IPNet: &net.IPNet{IP: net.ParseIP(s), Mask: net.CIDRMask(64, 128)}, Scope: scope, Flags: flags}
	}
	link := addr("fe80::4", unix.RT_SCOPE_LINK, 0)
	ula, vip := addr("fd00::4", 0, 0), addr(vip6.String(), 0, 0)
	old := addr("2001:db8:a::1", 0, unix.IFA_F_DEPRECATED)
	temp := addr("2001:db8:a::2", 0, unix.IFA_F_TEMPORARY)
	dad := addr("2001:db8:a::3", 0, unix.IFA_F_TENTATIVE)
	a, b := addr("2001:db8:a::4", 0, 0), addr("2001:db8:a::5", 0, 0)
	for _, c := range []struct {
		addrs   []netlink.Addr
		current string
		want    string
	}{
		{[]netlink.Addr{link, vip, temp, dad}, "", ""},
		{[]netlink.Addr{link, ula}, "", "fd00::4"},
		{[]netlink.Addr{ula, old, temp, a, b}, "", "2001:db8:a::4"},
		{[]netlink.Addr{a, b}, "2001:db8:a::5", "2001:db8:a::5"},
		{[]netlink.Addr{old, a}, "2001:db8:a::1", "2001:db8:a::4"},
		{[]netlink.Addr{old}, "", "2001:db8:a::1"},
	} {
		var current [16]byte
		if c.current != "" {
			current = netip.MustParseAddr(c.current).As16()
		}
		got := ""
		if a := primaryIPv6(c.addrs, vip6.As16(), current); a.IsValid() {
			got = a.String()
		}
		if got != c.want {
			t.Errorf("%v (current %q): %q, want %q", c.addrs, c.current, got, c.want)
		}
	}
}

func TestClaimEgress6(t *testing.T) {
	egress, egress6 := map[egressAllowKey]uint8{}, map[egressAllow6Key]uint8{}
	if err := claimEgress6(egress, egress6, "a", podIP.As4(), egressRules(t, "tcp:203.0.113.0/24:443")); err != nil || len(egress)+len(egress6) != 0 {
		t.Fatalf("IPv4 rules alone: %v, %v, %v", egress, egress6, err)
	}
	rules := egressRules(t, "tcp:[2001:db8::/32]:443", "udp:[2001:db8::1]", "tcp:203.0.113.0/24:443")
	if err := claimEgress6(egress, egress6, "a", podIP.As4(), rules); err != nil || len(egress6) != 2 || egress[allow6Mark(podIP.As4())] != 32 {
		t.Fatalf("%v, %v, %v", egress, egress6, err)
	}
	for i := range egressAllow6Max - 3 {
		egress6[egressAllow6Key{Prefixlen: uint32(i)}] = 1
	}
	var over []workload.EgressRule = egressRules(t, "tcp:[2001:db8::/32]:443", "udp:[2001:db8::1]")
	if err := claimEgress6(egress, egress6, "b", podIP3.As4(), over); err == nil || egress[allow6Mark(podIP3.As4())] != 0 {
		t.Errorf("more than the map holds: error %v", err)
	}
}

// nic6Env is newPinEnv with node6 on the NIC and podIP allowed tcp:[::/0]:443. syn is the
// verdict on its SYN to dst.
func nic6Env(t *testing.T) (e *pinEnv, d *Datapath, syn func(*Datapath, netip.Addr) uint32) {
	t.Helper()
	e = newPinEnv(t)
	addNIC6(t, node6)
	d = loadPinned(t, e, nil)
	ep := pinEndpoint(t)
	ep.Egress = egressRules(t, "tcp:[::/0]:443")
	if err := d.SetEndpoints([]workload.Endpoint{ep}); err == nil || d.mapsErr != nil {
		t.Fatalf("%v, want it to say that nothing is reachable over IPv6 yet", err)
	}
	sport := uint16(40000)
	return e, d, func(d *Datapath, dst netip.Addr) uint32 {
		t.Helper()
		sport++
		in := pod6(podIP6, dst, ipprotoTCP, sport, 443, 0x02)
		ret, err := d.coll.Programs["netdp_egress"].Run(&ebpf.RunOptions{Data: in, DataOut: make([]byte, len(in)+64),
			Context: skbCtx{IngressIfindex: e.vethIdx, Ifindex: e.vethIdx}})
		if err != nil {
			t.Fatal(err)
		}
		return ret
	}
}

func nic6Addr(t *testing.T, a netip.Addr) (netlink.Link, *netlink.Addr) {
	t.Helper()
	l, err := netlink.LinkByName("nic0")
	if err != nil {
		t.Fatal(err)
	}
	return l, &netlink.Addr{IPNet: &net.IPNet{IP: a.AsSlice(), Mask: net.CIDRMask(64, 128)}, Flags: unix.IFA_F_NODAD}
}

func addNIC6(t *testing.T, a netip.Addr) {
	t.Helper()
	if err := netlink.AddrAdd(nic6Addr(t, a)); err != nil {
		t.Fatal(err)
	}
}

// takeOver ends the agent of d and starts the next one on its datapath.
func takeOver(t *testing.T, e *pinEnv, d *Datapath) *Datapath {
	t.Helper()
	d.Close()
	next, err := NewPinned(nil, e.dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { next.Close() })
	if next.coll == nil {
		t.Fatal("not taken over")
	}
	return next
}

var neighbour6 = netip.MustParseAddr("2001:db8:a::9")

// An agent that never learned the node's networks leaves the built-in ranges in the object.
// The next one must not read them as all there are.
func TestEgress6TakenOverWithoutNetworks(t *testing.T) {
	e, d, syn := nic6Env(t)
	if err := d.SetLocalAddrs([]netip.Addr{nodeIP}); err != nil {
		t.Fatal(err)
	}
	closed := func(when string, d *Datapath) {
		t.Helper()
		for _, dst := range []netip.Addr{neighbour6, remote6A} {
			if ret := syn(d, dst); ret != tcActShot {
				t.Errorf("%s: SYN to %v: verdict %d, want TC_ACT_SHOT", when, dst, ret)
			}
		}
	}
	closed("networks not known", d)
	d = takeOver(t, e, d)
	closed("taken over", d)
	if err := d.LoadObject(objPath); err != nil {
		t.Fatal(err)
	}
	closed("taken over, another object", d)
	if err := d.SetLocal6([]netip.Addr{node6}, []netip.Prefix{lanNet6}); err != nil {
		t.Fatal(err)
	}
	open := func(when string, d *Datapath) {
		t.Helper()
		if ret := syn(d, remote6A); ret != tcActRedirect {
			t.Errorf("%s: SYN to %v: verdict %d, want TC_ACT_REDIRECT", when, remote6A, ret)
		}
		if ret := syn(d, neighbour6); ret != tcActShot {
			t.Errorf("%s: SYN to the neighbour: verdict %d, want TC_ACT_SHOT", when, ret)
		}
	}
	open("networks known", d)
	d = takeOver(t, e, d)
	open("networks known, taken over", d)
}

// The node got another prefix while no agent ran: the networks read back are not those of
// its new address.
func TestEgress6TakenOverOnAnotherNetwork(t *testing.T) {
	e, d, syn := nic6Env(t)
	if err := d.SetLocal6([]netip.Addr{node6}, []netip.Prefix{lanNet6}); err != nil {
		t.Fatal(err)
	}
	if ret := syn(d, remote6A); ret != tcActRedirect {
		t.Fatalf("SYN: verdict %d, want TC_ACT_REDIRECT", ret)
	}
	d.Close()
	if err := netlink.AddrDel(nic6Addr(t, node6)); err != nil {
		t.Fatal(err)
	}
	moved, near := netip.MustParseAddr("2001:db8:b::4"), netip.MustParseAddr("2001:db8:b::9")
	addNIC6(t, moved)
	d = takeOver(t, e, d)
	if ret := syn(d, near); ret != tcActShot {
		t.Errorf("SYN to the new neighbour: verdict %d, want TC_ACT_SHOT", ret)
	}
	if err := d.SetLocal6([]netip.Addr{moved}, []netip.Prefix{netip.MustParsePrefix("2001:db8:b::/64")}); err != nil {
		t.Fatal(err)
	}
	if ret := syn(d, near); ret != tcActShot {
		t.Errorf("networks known: SYN to the new neighbour: verdict %d, want TC_ACT_SHOT", ret)
	}
	if ret := syn(d, remote6A); ret != tcActRedirect || d.snat6Addr() != moved {
		t.Errorf("networks known: SYN: verdict %d from %v, want TC_ACT_REDIRECT from %v", ret, d.snat6Addr(), moved)
	}
}

// Networks that do not get into the object leave no source in it, whether it had one or not.
func TestEgress6ClosedWithoutTheRanges(t *testing.T) {
	for _, m := range []string{mapExcept6, mapLocalAddrs6} {
		for _, had := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s open before %v", m, had), func(t *testing.T) {
				_, d, syn := nic6Env(t)
				if had {
					if err := d.SetLocal6([]netip.Addr{node6}, []netip.Prefix{netip.MustParsePrefix("2001:db8:a::/112")}); err != nil {
						t.Fatal(err)
					}
					if ret := syn(d, remote6A); ret != tcActRedirect {
						t.Fatalf("SYN: verdict %d, want TC_ACT_REDIRECT", ret)
					}
				}
				if err := d.coll.Maps[m].Freeze(); err != nil {
					t.Fatal(err)
				}
				if err := d.SetLocal6([]netip.Addr{node6, netip.MustParseAddr("2001:db8:a::5")}, []netip.Prefix{lanNet6}); err == nil {
					t.Fatal("no error")
				}
				again := func(when string) {
					t.Helper()
					if a := sourceAddr6(d.coll); a.IsValid() {
						t.Errorf("%s: the object has the source %v", when, a)
					}
					if ret := syn(d, remote6A); ret != tcActShot {
						t.Errorf("%s: SYN: verdict %d, want TC_ACT_SHOT", when, ret)
					}
				}
				again("ranges not written")
				if err := d.SetLocalAddrs([]netip.Addr{nodeIP}); err != nil {
					t.Fatal(err)
				}
				again("after the IPv4 addresses")
				ep := pinEndpoint(t)
				ep.Egress = egressRules(t, "tcp:[::/0]:443")
				if err := d.SetEndpoints([]workload.Endpoint{ep}); err == nil {
					t.Error("SetEndpoints does not say that nothing is reachable over IPv6")
				}
				if d.mapsErr != nil {
					t.Errorf("holds every pod: %v", d.mapsErr)
				}
				again("after the endpoints")
			})
		}
	}
}

// What the object holds already is not written again: a write that fails would close the
// egress for nothing.
func TestEgress6SameNetworksNeedNoWrite(t *testing.T) {
	_, d, syn := nic6Env(t)
	same := func() error { return d.SetLocal6([]netip.Addr{node6}, []netip.Prefix{lanNet6}) }
	if err := same(); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(d.coll.Maps[mapExcept6].Freeze(), d.coll.Maps[mapLocalAddrs6].Freeze()); err != nil {
		t.Fatal(err)
	}
	if err := same(); err != nil {
		t.Fatal(err)
	}
	if ret := syn(d, remote6A); ret != tcActRedirect {
		t.Errorf("SYN: verdict %d, want TC_ACT_REDIRECT", ret)
	}
}

func TestReplaceMap(t *testing.T) {
	m, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.Hash, KeySize: 4, ValueSize: 4, MaxEntries: 2})
	if err != nil {
		cannotRun(t, "needs CAP_BPF: %v", err)
	}
	defer m.Close()
	for _, want := range []map[uint32]uint32{{1: 1, 2: 2}, {3: 3, 4: 4}, {4: 5}, {}} { // the second does not fit beside the first
		if err := replaceMap(m, want); err != nil {
			t.Fatalf("%v: %v", want, err)
		}
		got := map[uint32]uint32{}
		var k, v uint32
		for it := m.Iterate(); it.Next(&k, &v); {
			got[k] = v
		}
		if !maps.Equal(got, want) {
			t.Errorf("%v, want %v", got, want)
		}
	}
}

// before6 is the object as it was before IPv6 egress: without the maps of these names. Its
// programs still have the code, which works on maps that nobody fills.
func before6(t *testing.T) *ebpf.CollectionSpec {
	t.Helper()
	spec, err := ebpf.LoadCollectionSpec(objPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{mapAllow6, mapExcept6, mapLocalAddrs6, mapSNATCfg6, mapRemote6, mapRemote6Addr} {
		spec.Maps["old_"+name] = spec.Maps[name]
		delete(spec.Maps, name)
		for _, p := range spec.Programs {
			for i, ins := range p.Instructions {
				if ins.IsLoadFromMap() && ins.Reference() == name {
					p.Instructions[i] = ins.WithReference("old_" + name)
				}
			}
		}
	}
	return spec
}

// An object from before IPv6 egress takes the session table over, but not the addresses that
// the IDs in it stand for.
func TestEgress6RecordedBeforeAnOlderObject(t *testing.T) {
	d := loadEgress6ForTest(t, WithEgressLog(openLog(t, t.TempDir())))
	d.mu.Lock()
	d.recordTableLocked()
	d.mu.Unlock()
	settle()
	port := send6(t, d, remote6A, ipprotoTCP, 40001, 443, 0x02)
	_, port4 := sendOut(t, d, podSend(podIP, remoteWeb, 6, 40002, 443, 0x02, false))
	at := time.Now()
	settle()
	if err := d.loadSpec(before6(t), "old", ""); err != nil {
		t.Fatal(err)
	}
	if hasEgress6(d.coll) {
		t.Fatal("the object has IPv6 egress")
	}
	saved(t, d)
	r, err := d.EgressSessions(context.Background(), egresslog.Query{Addr: netip.AddrPortFrom(node6, port), From: at, To: at})
	if err != nil || len(r.Sessions) != 1 || len(r.Unknown) != 0 {
		t.Fatalf("%+v, error %v; want one session", r, err)
	}
	if s := r.Sessions[0]; s.Open || s.Remote != netip.AddrPortFrom(remote6A, 443) || s.PodPort != 40001 {
		t.Errorf("recorded -> %v from pod port %d, open %v; want %v, over", s.Remote, s.PodPort, s.Open, remote6A)
	}
	if _, p := sendOut(t, d, podSend(podIP, remoteWeb, 6, 40002, 443, 0x10, false)); p != port4 || p == 0 {
		t.Errorf("the IPv4 session went from port %d to %d", port4, p)
	}
}

// allowBoth lets the pod out over IPv4 as well as over IPv6.
func allowBoth(t *testing.T, d *Datapath) {
	t.Helper()
	ep := pinEndpoint(t)
	ep.Egress = append(ep.Egress, egressRules(t, "tcp:[::/0]:443")...)
	if err := d.SetEndpoints([]workload.Endpoint{ep}); err == nil || d.mapsErr != nil {
		t.Fatalf("%v, want it to say that nothing is reachable over IPv6 yet", err)
	}
}

// Allows for IPv6 that find no room hold back no pod, neither at the load nor at the next sync.
func TestEgress6AllowsWithoutRoom(t *testing.T) {
	e, d, _ := nic6Env(t)
	allowBoth(t, d)
	if err := d.SetLocal6([]netip.Addr{node6}, []netip.Prefix{lanNet6}); err != nil {
		t.Fatal(err)
	}
	spec, err := ebpf.LoadCollectionSpec(objPath)
	if err != nil {
		t.Fatal(err)
	}
	spec.Maps[mapAllow6].MaxEntries = 1
	ep := pinEndpoint(t)
	ep.Egress = append(ep.Egress, egressRules(t, "tcp:[::/0]:443", "tcp:[::/0]:8443")...)
	if err := d.SetEndpoints([]workload.Endpoint{ep}); err != nil {
		t.Fatal(err)
	}
	if err := d.loadSpec(spec, objPath, ""); err != nil {
		t.Fatal(err)
	}
	if err := d.SetEndpoints([]workload.Endpoint{ep}); err == nil {
		t.Error("the sync does not say that an allow is missing")
	}
	if d.mapsErr != nil {
		t.Errorf("holds every pod: %v", d.mapsErr)
	}
	openSession(t, d, e)
}

// More addresses than the object holds stop the IPv6 egress, not the object.
func TestEgress6TooManyAddresses(t *testing.T) {
	e, d, syn := nic6Env(t)
	allowBoth(t, d)
	addrs := func(net string, n int) []netip.Addr {
		out, a := []netip.Addr{node6}, netip.MustParseAddr(net)
		for range n {
			a = a.Next()
			out = append(out, a)
		}
		return out
	}
	nets := []netip.Prefix{lanNet6}
	check := func(when string, want uint32) {
		t.Helper()
		if ret := syn(d, remote6A); ret != want {
			t.Errorf("%s: SYN: verdict %d, want %d", when, ret, want)
		}
		if ret := syn(d, neighbour6); ret != tcActShot {
			t.Errorf("%s: SYN to the neighbour: verdict %d, want TC_ACT_SHOT", when, ret)
		}
		openSession(t, d, e) // over IPv4
	}
	// One for each pod veth.
	if err := d.SetLocal6(addrs("fe80::1:0", 2000), nets); err != nil {
		t.Errorf("many link-local addresses: %v", err)
	}
	check("many link-local addresses", tcActRedirect)

	if err := d.SetLocal6(addrs("2001:db8:a::1:0", 2000), nets); err == nil {
		t.Error("too many addresses: no error")
	}
	check("too many addresses", tcActShot)
	if err := d.LoadObject(objPath); err != nil {
		t.Fatalf("too many addresses: %v", err)
	}
	check("too many addresses, another object", tcActShot)
	if err := d.BindInterface("nic0"); err != nil {
		t.Fatal(err)
	}
	if err := d.SetLocalAddrs([]netip.Addr{nodeIP}); err != nil { // looks for the source again
		t.Fatal(err)
	}
	check("too many addresses, the source looked for", tcActShot)
	if err := d.SetLocal6([]netip.Addr{node6}, nets); err != nil {
		t.Fatal(err)
	}
	check("few addresses again", tcActRedirect)
}

// An object whose IPv6 maps cannot be filled runs without an IPv6 source, whatever the state
// was before.
func TestEgress6LoadsWithoutTheLimits(t *testing.T) {
	e, d, syn := nic6Env(t)
	allowBoth(t, d)
	if err := d.SetLocal6([]netip.Addr{node6}, []netip.Prefix{lanNet6}); err != nil {
		t.Fatal(err)
	}
	spec, err := ebpf.LoadCollectionSpec(objPath)
	if err != nil {
		t.Fatal(err)
	}
	spec.Maps[mapExcept6].MaxEntries = 1
	if err := d.loadSpec(spec, objPath, ""); err != nil {
		t.Fatal(err)
	}
	closed := func(when string) {
		t.Helper()
		if a := sourceAddr6(d.coll); a.IsValid() {
			t.Errorf("%s: the object has the source %v", when, a)
		}
		if ret := syn(d, remote6A); ret != tcActShot {
			t.Errorf("%s: SYN: verdict %d, want TC_ACT_SHOT", when, ret)
		}
		openSession(t, d, e)
	}
	closed("loaded")
	if err := d.SetLocalAddrs([]netip.Addr{nodeIP}); err != nil {
		t.Fatal(err)
	}
	closed("the source looked for")
	if err := d.LoadObject(objPath); err != nil {
		t.Fatal(err)
	}
	closed("an object with room, before the networks are read again")
	if err := d.SetLocal6([]netip.Addr{node6}, []netip.Prefix{lanNet6}); err != nil {
		t.Fatal(err)
	}
	if ret := syn(d, remote6A); ret != tcActRedirect {
		t.Errorf("an object with room: SYN: verdict %d, want TC_ACT_REDIRECT", ret)
	}
}
