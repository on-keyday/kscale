package l4lbdrv

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// tooBigFrame is a TCP segment to the VIP of src's family, in an IP packet of 1500 bytes:
// too big once encapsulated.
func tooBigFrame(t *testing.T, f *flowLB, src netip.Addr) []byte {
	t.Helper()
	eth := &layers.Ethernet{SrcMAC: f.cfg.Dests[1].HardwareAddr, DstMAC: f.cfg.Dests[0].HardwareAddr, EthernetType: layers.EthernetTypeIPv4}
	tcp := &layers.TCP{SrcPort: 40000, DstPort: 8443, Seq: 7, ACK: true}
	var ip interface {
		gopacket.NetworkLayer
		gopacket.SerializableLayer
	} = &layers.IPv4{SrcIP: src.AsSlice(), DstIP: f.cfg.VIP.AsSlice(), Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolTCP}
	size := 1460
	if src.Is6() {
		eth.EthernetType = layers.EthernetTypeIPv6
		ip = &layers.IPv6{SrcIP: src.AsSlice(), DstIP: f.cfg.VIPv6.AsSlice(), Version: 6, HopLimit: 64, NextHeader: layers.IPProtocolTCP}
		size = 1440
	}
	_ = tcp.SetNetworkLayerForChecksum(ip)
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, ip, tcp, gopacket.Payload(make([]byte, size))); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func verdict(t *testing.T, f *flowLB, frame []byte) uint32 {
	t.Helper()
	ret, _, err := f.lb.bindings.LBMain.Test(frame)
	if err != nil {
		t.Fatal(err)
	}
	return ret
}

// A packet that is too big is dropped, not answered, if its source is no single host
// (RFC 4443 2.4 (e.6), RFC 1122 3.2.2).
func TestL4LBTooBigSources(t *testing.T) {
	f := newFlowLB(t)
	for src, want := range map[string]uint32{
		"2001:db8:1::1": XDP_TX, "::": XDP_DROP, "ff02::1": XDP_DROP,
		"203.0.113.7": XDP_TX, "0.0.0.0": XDP_DROP, "224.0.0.1": XDP_DROP, "255.255.255.255": XDP_DROP,
	} {
		if got := verdict(t, f, tooBigFrame(t, f, netip.MustParseAddr(src))); got != want {
			t.Errorf("from %s: %s, want %s", src, XdpRetValToString(got), XdpRetValToString(want))
		}
	}
}

// The token bucket of the ICMPv6 Packet Too Big, by the time at which it is full again:
// at most 1000 messages, a tenth of a millisecond each, ahead of now. IPv4 is not limited.
func TestL4LBTooBigRate(t *testing.T) {
	f := newFlowLB(t)
	info, err := f.lb.bindings.LBMain.Info()
	if err != nil {
		t.Fatal(err)
	}
	ids, _ := info.MapIDs()
	var rate *ebpf.Map
	for _, id := range ids {
		m, err := ebpf.NewMapFromID(id)
		if err != nil {
			t.Fatal(err)
		}
		if mi, err := m.Info(); err == nil && strings.HasPrefix(mi.Name, "too_big_rate") {
			rate = m
			defer m.Close()
			continue
		}
		m.Close()
	}
	if rate == nil {
		t.Fatal("no too_big_rate_map")
	}
	set := func(fullAt uint64) {
		t.Helper()
		all := make([]uint64, ebpf.MustPossibleCPU())
		for i := range all {
			all[i] = fullAt
		}
		if err := rate.Put(uint32(0), all); err != nil {
			t.Fatal(err)
		}
	}
	const ms, interval = 1_000_000, 100_000
	v6, v4 := tooBigFrame(t, f, netip.MustParseAddr("2001:db8:1::1")), tooBigFrame(t, f, netip.MustParseAddr("203.0.113.7"))

	empty := NowNanoseconds() + 60_000*ms
	set(empty)
	if got := verdict(t, f, v6); got != XDP_DROP {
		t.Fatalf("no token left: %s, want XDP_DROP", XdpRetValToString(got))
	}
	if got := verdict(t, f, v4); got != XDP_TX {
		t.Fatalf("IPv4: %s, want XDP_TX", XdpRetValToString(got))
	}

	for _, fullAt := range []uint64{0, NowNanoseconds() + 90*ms} {
		before := NowNanoseconds()
		set(fullAt)
		if got := verdict(t, f, v6); got != XDP_TX {
			t.Fatalf("tokens left: %s, want XDP_TX", XdpRetValToString(got))
		}
		var all []uint64
		if err := rate.Lookup(uint32(0), &all); err != nil {
			t.Fatal(err)
		}
		taken := 0
		for _, v := range all {
			if v == fullAt {
				continue
			}
			taken++
			if v < max(fullAt, before)+interval || v > max(fullAt, NowNanoseconds())+interval {
				t.Errorf("full at %d after one message, was %d", v, fullAt)
			}
		}
		if taken != 1 {
			t.Errorf("%d CPUs took a token, want 1", taken)
		}
	}
}
