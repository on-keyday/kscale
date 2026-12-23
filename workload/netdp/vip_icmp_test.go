package netdp

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"
)

// ICMP Fragmentation Needed about a pod's reply from the VIP: a router on the
// way to the client reports to the VIP, and the l4lb sends the error on to this
// node in IPIP.

// lbEncap is what the l4lb front outerSrc sends the node for frame (Ethernet +
// IPv4 to the VIP).
func lbEncap(outerSrc netip.Addr, frame []byte) []byte {
	return append(eth(nicMAC, hostMAC), append(ipHeader(outerSrc, nodeIP, 4, len(frame)-14), frame[14:]...)...)
}

// fragNeeded is a router's Fragmentation Needed (next-hop MTU 1300) about a TCP
// segment from VIP:port to client:cport, with quoteL4 bytes of its TCP header.
func fragNeeded(client netip.Addr, port, cport uint16, opts []byte, quoteL4 int) []byte {
	return icmpErrorAbout(vip, pathRouter, 3, 4, 1300, 6, client, port, cport, opts, quoteL4)
}

// steerFlags runs a client's TCP segment with flags to VIP:8080 through the ingress.
func steerFlags(t *testing.T, d *Datapath, cport uint16, flags byte) {
	t.Helper()
	if ret, _ := run(t, d.coll.Programs["netdp_ingress"], ipipFrameFrom(clientIP, 6, cport, 8080, flags)); ret != tcActRedirect {
		t.Fatalf("steer: verdict %d, want TC_ACT_REDIRECT", ret)
	}
}

func TestVIPFragNeededReachesPod(t *testing.T) {
	d := loadForTest(t)
	steerFlags(t, d, 40000, 0x10) // established
	steerFlags(t, d, 40001, 0x02) // half-open: only the SYN seen
	cases := []struct {
		name  string
		plain []byte // before the l4lb's encapsulation
	}{
		{"8 bytes quoted", fragNeeded(clientIP, 8080, 40000, nil, 8)},
		{"whole TCP header quoted", fragNeeded(clientIP, 8080, 40000, nil, 20)},
		{"odd length", fragNeeded(clientIP, 8080, 40000, nil, 21)},
		{"quote with ip options", fragNeeded(clientIP, 8080, 40000, []byte{1, 1, 1, 0}, 8)},
		{"handshake in progress", fragNeeded(clientIP, 8080, 40001, nil, 8)},
	}
	for _, c := range cases {
		ret, out := run(t, d.coll.Programs["netdp_ingress"], lbEncap(lbIP, c.plain))
		if ret != tcActRedirect {
			t.Errorf("%s: verdict %d, want TC_ACT_REDIRECT", c.name, ret)
			continue
		}
		verifyICMPError(t, c.name, c.plain, out, pathRouter, 8080)
	}
	if n := counter(t, d, "in_vip_icmp"); n != uint64(len(cases)) {
		t.Errorf("in_vip_icmp = %d, want %d", n, len(cases))
	}
	if n := counter(t, d, "in_vip_icmp_stale"); n != 0 {
		t.Errorf("in_vip_icmp_stale = %d, want 0", n)
	}
}

// Anything but a Fragmentation Needed about a live TCP flow of a pod is left to
// the kernel, unchanged.
func TestVIPFragNeededLeftAloneUnlessItsFlow(t *testing.T) {
	d := loadForTest(t)
	steerFlags(t, d, 40000, 0x10)
	steer(t, d, clientIP, 17, 40000, 4433)

	edit := func(f func(quote []byte)) []byte {
		p := fragNeeded(clientIP, 8080, 40000, nil, 8)
		f(p[42:])
		return p
	}
	// Cut before the client's port; the bytes after the packet would read as it.
	cut := append(fragNeeded(clientIP, 8080, 40000, nil, 2), 0, 0, 0, 0, 0, 0)
	binary.BigEndian.PutUint16(cut[42+20+2:], 40000)
	cutFrame := lbEncap(lbIP, cut[:len(cut)-6])
	cutFrame = append(cutFrame, cut[len(cut)-6:]...)

	cases := []struct {
		name  string
		in    []byte
		count string // the counter it adds one to
	}{
		{"no flow: other client port", lbEncap(lbIP, fragNeeded(clientIP, 8080, 40009, nil, 8)), "in_vip_icmp_stale"},
		{"no flow: other client", lbEncap(lbIP, fragNeeded(remoteWeb, 8080, 40000, nil, 8)), "in_vip_icmp_stale"},
		{"a port no pod owns", lbEncap(lbIP, fragNeeded(clientIP, 80, 40000, nil, 8)), "in_no_port"},
		{"not from an l4lb front", lbEncap(remoteWeb, fragNeeded(clientIP, 8080, 40000, nil, 8)), "in_not_lb_src"},
		{"not encapsulated", fragNeeded(clientIP, 8080, 40000, nil, 8), ""},
		{"about UDP", lbEncap(lbIP, icmpErrorAbout(vip, pathRouter, 3, 4, 1300, 17, clientIP, 4433, 40000, nil, 8)), ""},
		{"port unreachable", lbEncap(lbIP, icmpErrorAbout(vip, pathRouter, 3, 3, 0, 6, clientIP, 8080, 40000, nil, 8)), ""},
		{"time exceeded", lbEncap(lbIP, icmpErrorAbout(vip, pathRouter, 11, 0, 0, 6, clientIP, 8080, 40000, nil, 8)), ""},
		{"quote not from the VIP", lbEncap(lbIP, edit(func(q []byte) { copy(q[12:16], nodeIP.AsSlice()) })), ""},
		{"quote from the pod's address", lbEncap(lbIP, edit(func(q []byte) { copy(q[12:16], podIP.AsSlice()) })), ""},
		{"quote not IPv4", lbEncap(lbIP, edit(func(q []byte) { q[0] = 0x65 })), ""},
		{"quoted header length below 20", lbEncap(lbIP, edit(func(q []byte) { q[0] = 0x44 })), ""},
		{"quoted header length past the packet", lbEncap(lbIP, edit(func(q []byte) { q[0] = 0x4f })), ""},
		{"quote of a non-first fragment", lbEncap(lbIP, edit(func(q []byte) { q[7] = 1 })), ""},
		{"quote cut before the ports", lbEncap(lbIP, fragNeeded(clientIP, 8080, 40000, nil, 0)), ""},
		{"quote cut, trailing bytes after the packet", cutFrame, ""},
	}
	names := []string{"in_vip_icmp", "in_vip_icmp_stale", "in_no_port", "in_not_lb_src", "in_err"}
	for _, c := range cases {
		before := map[string]uint64{}
		for _, n := range names {
			before[n] = counter(t, d, n)
		}
		ret, out := run(t, d.coll.Programs["netdp_ingress"], c.in)
		if ret != tcActOK {
			t.Errorf("%s: verdict %d, want TC_ACT_OK", c.name, ret)
		}
		if string(out[:len(c.in)]) != string(c.in) {
			t.Errorf("%s: packet modified although it was passed through", c.name)
		}
		for _, n := range names {
			want := before[n]
			if n == c.count {
				want++
			}
			if got := counter(t, d, n); got != want {
				t.Errorf("%s: %s = %d, want %d", c.name, n, got, want)
			}
		}
	}
}

// An error neither refreshes the flow (RFC 7857 §7.1) nor passes once the flow
// has expired.
func TestVIPFragNeededNeedsLiveFlowAndDoesNotRefreshIt(t *testing.T) {
	d := loadForTest(t)
	steerFlags(t, d, 40000, 0x10)
	m := d.coll.Maps["netdp_flows"]
	k := flowKey{ClientIP: clientIP.As4(), PodIP: podIP.As4(), ClientPort: be16(40000), Port: be16(8080), Proto: ipprotoTCP}
	var seen uint64
	if err := m.Lookup(k, &seen); err != nil {
		t.Fatal(err)
	}
	// Older than FLOW_REFRESH_NS, so a packet that refreshed it would move it.
	seen -= uint64(2 * time.Second)
	if err := m.Put(k, seen); err != nil {
		t.Fatal(err)
	}
	in := lbEncap(lbIP, fragNeeded(clientIP, 8080, 40000, nil, 8))
	if ret, _ := run(t, d.coll.Programs["netdp_ingress"], in); ret != tcActRedirect {
		t.Fatalf("live flow: verdict %d, want TC_ACT_REDIRECT", ret)
	}
	var after uint64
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
