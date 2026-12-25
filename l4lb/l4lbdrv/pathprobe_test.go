package l4lbdrv

import (
	"bytes"
	"encoding/binary"
	"log/slog"
	"net/netip"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

var testProbeTag = PathProbeTag{0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07, 0x18}

// probeReply is the answer of a node to a path probe, as change alters it.
func (f *flowLB) probeReply(change func(*layers.IPv4, *layers.ICMPv4, []byte)) []byte {
	f.t.Helper()
	ip := &layers.IPv4{SrcIP: f.cfg.VIP.AsSlice(), DstIP: f.cfg.Dests[0].IPAddr.AsSlice(), Version: 4, TTL: 64, Protocol: layers.IPProtocolICMPv4}
	icmp := &layers.ICMPv4{TypeCode: layers.CreateICMPv4TypeCode(layers.ICMPv4TypeEchoReply, 0), Id: 7, Seq: 9}
	data := append(testProbeTag[:], bytes.Repeat([]byte{0x5a}, 1444)...)
	if change != nil {
		change(ip, icmp, data)
	}
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true},
		&layers.Ethernet{SrcMAC: f.cfg.Dests[1].HardwareAddr, DstMAC: f.cfg.Dests[0].HardwareAddr, EthernetType: layers.EthernetTypeIPv4},
		ip, icmp, gopacket.Payload(data)); err != nil {
		f.t.Fatal(err)
	}
	return bytes.Clone(buf.Bytes())
}

// probeCounts returns the answers counted and the packets counted for source src.
func (f *flowLB) probeCounts(src netip.Addr) (replies, perSource uint64) {
	f.t.Helper()
	replies, err := f.lb.PathProbeReplies()
	if err != nil {
		f.t.Fatal(err)
	}
	ips, err := f.lb.GetSrcIPCounters()
	if err != nil {
		f.t.Fatal(err)
	}
	for _, ports := range ips.Map[src] {
		for _, n := range ports {
			perSource += n
		}
	}
	return replies, perSource
}

// TestL4LBPathProbeReplies: an answer to a path probe goes to the kernel as before and is
// counted as one, not per source; any other packet from the VIP is counted per source.
func TestL4LBPathProbeReplies(t *testing.T) {
	f := newFlowLB(t)
	vip, self := f.cfg.VIP, f.cfg.Dests[0].IPAddr
	// check runs the program on in; answer: it is to be counted as an answer.
	check := func(what string, in []byte, answer bool) {
		t.Helper()
		src := netip.AddrFrom4([4]byte(in[26:30]))
		r0, s0 := f.probeCounts(src)
		want := uint32(XDP_PASS)
		if netip.AddrFrom4([4]byte(in[30:34])) == vip {
			want = XDP_DROP
		}
		f.verdict(what, in, want)
		r1, s1 := f.probeCounts(src)
		if r, s := r1-r0, s1-s0; answer && (r != 1 || s != 0) || !answer && (r != 0 || s != 1) {
			t.Errorf("%s: %d counted as answers, %d per source", what, r, s)
		}
	}
	none := func(_ *layers.IPv4, _ *layers.ICMPv4, data []byte) { clear(data) }
	check("no tag programmed", f.probeReply(nil), false)
	check("no tag programmed, data of zeros", f.probeReply(none), false)

	f.cfg.PathProbeTag = testProbeTag
	next, err := Replace(slog.New(slog.DiscardHandler), f.fix, f.cfg, f.lb)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.lb.Release(); err != nil {
		t.Fatal(err)
	}
	f.lb = next
	check("answer", f.probeReply(nil), true)
	check("answer padded", append(f.probeReply(nil), 0, 0), true)

	for name, change := range map[string]func(*layers.IPv4, *layers.ICMPv4, []byte){
		"no tag":            none,
		"tag's first half":  func(_ *layers.IPv4, _ *layers.ICMPv4, data []byte) { data[7] ^= 1 },
		"tag's second half": func(_ *layers.IPv4, _ *layers.ICMPv4, data []byte) { data[0] ^= 1 },
		"another source":    func(ip *layers.IPv4, _ *layers.ICMPv4, _ []byte) { ip.SrcIP = anyHost4.AsSlice() },
		"another address":   func(ip *layers.IPv4, _ *layers.ICMPv4, _ []byte) { ip.DstIP = anyHost4.AsSlice() },
		"to the VIP":        func(ip *layers.IPv4, _ *layers.ICMPv4, _ []byte) { ip.DstIP = vip.AsSlice() },
		"UDP":               func(ip *layers.IPv4, _ *layers.ICMPv4, _ []byte) { ip.Protocol = layers.IPProtocolUDP },
		"first fragment":    func(ip *layers.IPv4, _ *layers.ICMPv4, _ []byte) { ip.Flags = layers.IPv4MoreFragments },
		"a later fragment":  func(ip *layers.IPv4, _ *layers.ICMPv4, _ []byte) { ip.FragOffset = 8 },
		"IP options": func(ip *layers.IPv4, _ *layers.ICMPv4, _ []byte) {
			ip.Options = []layers.IPv4Option{{OptionType: 1}, {OptionType: 1}, {OptionType: 1}, {OptionType: 1}}
		},
		"echo request":       func(_ *layers.IPv4, i *layers.ICMPv4, _ []byte) { i.TypeCode = layers.CreateICMPv4TypeCode(8, 0) },
		"echo reply, code 1": func(_ *layers.IPv4, i *layers.ICMPv4, _ []byte) { i.TypeCode = layers.CreateICMPv4TypeCode(0, 1) },
	} {
		check(name, f.probeReply(change), false)
	}
	short := f.probeReply(nil)[:14+20+8+len(testProbeTag)-1] // the tag is cut
	binary.BigEndian.PutUint16(short[16:], uint16(len(short)-14))
	check("cut", short, false)
	check("TCP from the VIP", f.frame(vip, self, true), false)

	// Without an IPv4 VIP no packet is an answer, not even one from the address that
	// stands for none.
	answer := f.probeReply(nil)
	if err := f.lb.RemoveVIP(vip); err != nil { // also from f.cfg
		t.Fatal(err)
	}
	check("VIP removed", answer, false)
	check("VIP removed, from 0.0.0.0", f.probeReply(func(ip *layers.IPv4, _ *layers.ICMPv4, _ []byte) { ip.SrcIP = unset4.AsSlice() }), false)
}

// TestStandInPathProbeMaps: as TestStandInPortFilterDropMap, for the path probe maps.
func TestStandInPathProbeMaps(t *testing.T) {
	spec, err := ebpf.LoadCollectionSpec("../c/lb.o")
	if err != nil {
		t.Skipf("no usable ../c/lb.o (run `make -C l4lb/c`): %v", err)
	}
	if standInPathProbeMaps(spec) {
		t.Fatal("the current lb.o got stand-ins")
	}
	size := map[string]uint32{pathProbeTagMapName: PATH_PROBE_TAG_SIZE, pathProbeReplyMapName: 8}
	for name := range size {
		delete(spec.Maps, name)
	}
	if !standInPathProbeMaps(spec) {
		t.Fatal("no stand-ins for an object without the maps")
	}
	for name, n := range size {
		if m := spec.Maps[name]; m == nil || m.KeySize != 4 || m.ValueSize != n || m.MaxEntries != 1 || len(m.Name) > 15 {
			t.Fatalf("stand-in %s = %+v", name, m)
		}
	}
}
