package netdp

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// ICMPv6 Packet Too Big about a pod's reply from the IPv6 VIP: what
// vip_icmp_test.go has for IPv4. The l4lb sends it on in protocol 41.

var pathRouter6 = netip.MustParseAddr("2001:db8:9::1") // the error's own source

// icmp6Error is an ICMPv6 message (typ, code, MTU 1300) from pathRouter6 to the
// VIP, quoting a packet of proto from quoted:port to client:cport with quoteL4
// bytes behind its IPv6 header.
func icmp6Error(typ, code byte, quoted netip.Addr, proto byte, client netip.Addr, port, cport uint16, quoteL4 int) []byte {
	msg := []byte{typ, code, 0, 0, 0, 0, 1300 >> 8, 1300 & 0xff}
	msg = append(msg, ip6Packet(quoted, client, proto, port, cport, 0x10)[:40+quoteL4]...)
	h := make([]byte, 40)
	h[0] = 0x60
	binary.BigEndian.PutUint16(h[4:], uint16(len(msg)))
	h[6], h[7] = 58, 64
	s, d := pathRouter6.As16(), vip6.As16()
	copy(h[8:], s[:])
	copy(h[24:], d[:])
	return sumICMP6(append(h, msg...))
}

// sumICMP6 sets the checksum of the ICMPv6 message in the IPv6 packet p.
func sumICMP6(p []byte) []byte {
	msg := p[40:]
	msg[2], msg[3] = 0, 0
	binary.BigEndian.PutUint16(msg[2:], csum(msg, pseudoSum6(pathRouter6, vip6, 58, len(msg))))
	return p
}

func tooBig6(client netip.Addr, port, cport uint16, quoteL4 int) []byte {
	return icmp6Error(2, 0, vip6, ipprotoTCP, client, port, cport, quoteL4)
}

func TestVIP6TooBigReachesPod(t *testing.T) {
	d := loadVIP6ForTest(t)
	steer6(t, d, ipprotoTCP, 40000, 8080, 0x10) // established
	steer6(t, d, ipprotoTCP, 40001, 8080, 0x02) // half-open: only the SYN seen
	cases := []struct {
		name string
		in   []byte // before the l4lb's encapsulation
	}{
		{"8 bytes quoted", tooBig6(client6, 8080, 40000, 8)},
		{"whole TCP header quoted", tooBig6(client6, 8080, 40000, 20)},
		{"odd length", tooBig6(client6, 8080, 40000, 21)},
		{"handshake in progress", tooBig6(client6, 8080, 40001, 8)},
	}
	pod := podIP6.As16()
	for _, c := range cases {
		ret, out := run(t, d.coll.Programs["netdp_ingress"], lb6(lbIP, c.in))
		if ret != tcActRedirect {
			t.Errorf("%s: verdict %d, want TC_ACT_REDIRECT", c.name, ret)
			continue
		}
		if got, want := string(out[:14]), string(ethType(podMAC, hostMAC, 0x86dd)); got != want {
			t.Errorf("%s: Ethernet header % x, want % x", c.name, got, want)
		}
		ip := out[14 : 14+len(c.in)]
		if s := csum(ip[40:], pseudoSum6(pathRouter6, podIP6, 58, len(ip)-40)); s != 0 {
			t.Errorf("%s: ICMPv6 checksum invalid (residue %#x)", c.name, s)
		}
		// Only the destination, the quoted source and the checksum change.
		want := append([]byte{}, c.in...)
		copy(want[24:40], pod[:])
		copy(want[48+8:48+24], pod[:])
		copy(want[42:44], ip[42:44])
		if string(ip) != string(want) {
			t.Errorf("%s:\n got % x\nwant % x", c.name, ip, want)
		}
	}
	if n := counter(t, d, "in_vip_icmp"); n != uint64(len(cases)) {
		t.Errorf("in_vip_icmp = %d, want %d", n, len(cases))
	}
	if n := counter(t, d, "in_vip_icmp_stale"); n != 0 {
		t.Errorf("in_vip_icmp_stale = %d, want 0", n)
	}
}

// As TestVIP6KeepsChecksumComplete, for the error.
func TestVIP6TooBigKeepsChecksumComplete(t *testing.T) {
	const checksumComplete = 1 << 2
	d := loadVIP6ForTest(t)
	steer6(t, d, ipprotoTCP, 40000, 8080, 0x10)
	in := lb6(lbIP, tooBig6(client6, 8080, 40000, 20))
	ret, err := d.coll.Programs["netdp_ingress"].Run(&ebpf.RunOptions{Data: in, DataOut: make([]byte, len(in)+64), Flags: checksumComplete})
	if errors.Is(err, unix.EINVAL) {
		t.Skip("this kernel's BPF_PROG_TEST_RUN has no BPF_F_TEST_SKB_CHECKSUM_COMPLETE")
	}
	if err != nil || ret != tcActRedirect {
		t.Errorf("verdict %d, error %v; want TC_ACT_REDIRECT and a correct skb->csum", ret, err)
	}
}

// Anything but a Packet Too Big about a live TCP flow of a pod is left to the
// kernel, unchanged.
func TestVIP6TooBigLeftAloneUnlessItsFlow(t *testing.T) {
	d := loadVIP6ForTest(t)
	steer6(t, d, ipprotoTCP, 40000, 8080, 0x10)
	steer6(t, d, ipprotoUDP, 40000, 4433, 0)
	good := func() []byte { return tooBig6(client6, 8080, 40000, 8) }
	edit := func(f func(p []byte)) []byte { p := good(); f(p); return sumICMP6(p) }
	// Cut before the client's port; the bytes after the packet would read as it.
	cut := lb6(lbIP, tooBig6(client6, 8080, 40000, 2))
	cut = append(cut, 40000>>8, 40000&0xff, 0, 0, 0, 0)

	names := []string{"in_vip_icmp", "in_vip_icmp_stale", "in_steered", "in_no_port", "in_not_lb_src", "in_no_pod_ip6", "in_err"}
	check := func(name string, in []byte, count string) {
		t.Helper()
		before := map[string]uint64{}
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
	for _, c := range []struct {
		name  string
		in    []byte
		count string // the counter it adds one to
	}{
		{"no flow: other client port", lb6(lbIP, tooBig6(client6, 8080, 40009, 8)), "in_vip_icmp_stale"},
		{"no flow: other client", lb6(lbIP, tooBig6(pathRouter6, 8080, 40000, 8)), "in_vip_icmp_stale"},
		{"a port no pod owns", lb6(lbIP, tooBig6(client6, 80, 40000, 8)), "in_no_port"},
		{"not from an l4lb front", lb6(remoteWeb, good()), "in_not_lb_src"},
		{"not encapsulated", append(ethType(nicMAC, hostMAC, 0x86dd), good()...), ""},
		{"not to the VIP", lb6(lbIP, edit(func(p []byte) { p[39]++ })), ""},
		{"about UDP", lb6(lbIP, icmp6Error(2, 0, vip6, ipprotoUDP, client6, 4433, 40000, 8)), ""},
		{"port unreachable", lb6(lbIP, icmp6Error(1, 4, vip6, ipprotoTCP, client6, 8080, 40000, 8)), ""},
		{"time exceeded", lb6(lbIP, icmp6Error(3, 0, vip6, ipprotoTCP, client6, 8080, 40000, 8)), ""},
		{"echo request", lb6(lbIP, icmp6Error(128, 0, vip6, ipprotoTCP, client6, 8080, 40000, 8)), ""},
		{"quote not from the VIP", lb6(lbIP, icmp6Error(2, 0, client6, ipprotoTCP, client6, 8080, 40000, 8)), ""},
		{"quote from the pod's address", lb6(lbIP, icmp6Error(2, 0, podIP6, ipprotoTCP, client6, 8080, 40000, 8)), ""},
		{"quote not IPv6", lb6(lbIP, edit(func(p []byte) { p[48] = 0x45 })), ""},
		{"quote with an extension header", lb6(lbIP, edit(func(p []byte) { p[48+6] = 44 })), ""},
		{"quote cut before the ports", lb6(lbIP, tooBig6(client6, 8080, 40000, 0)), ""},
		{"quote cut, trailing bytes after the packet", cut, ""},
	} {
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

// An error neither refreshes the flow (RFC 7857 §7.1) nor passes once the flow
// has expired.
func TestVIP6TooBigNeedsLiveFlowAndDoesNotRefreshIt(t *testing.T) {
	d := loadVIP6ForTest(t)
	steer6(t, d, ipprotoTCP, 40000, 8080, 0x10)
	m := d.coll.Maps["netdp_flows6"]
	var k [28]byte // struct flow6_key
	var seen, after uint64
	it := m.Iterate()
	if !it.Next(&k, &seen) {
		t.Fatalf("no flow: %v", it.Err())
	}
	// Older than FLOW_REFRESH_NS, so a packet that refreshed it would move it.
	seen -= uint64(2 * time.Second)
	if err := m.Put(k, seen); err != nil {
		t.Fatal(err)
	}
	in := lb6(lbIP, tooBig6(client6, 8080, 40000, 8))
	if ret, _ := run(t, d.coll.Programs["netdp_ingress"], in); ret != tcActRedirect {
		t.Fatalf("live flow: verdict %d, want TC_ACT_REDIRECT", ret)
	}
	if err := m.Lookup(k, &after); err != nil {
		t.Fatal(err)
	}
	if after != seen {
		t.Errorf("flow refreshed: seen %d, want %d", after, seen)
	}
	if err := d.setFlowTimeouts(time.Second, time.Second); err != nil {
		t.Fatal(err)
	}
	if ret, _ := run(t, d.coll.Programs["netdp_ingress"], in); ret != tcActOK {
		t.Errorf("expired flow: verdict %d, want TC_ACT_OK", ret)
	}
	if n := counter(t, d, "in_vip_icmp_stale"); n != 1 {
		t.Errorf("in_vip_icmp_stale = %d, want 1", n)
	}
}
