package l4lbdrv

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// TestL4LBPacketTooBig: an IPv6 packet that does not fit once encapsulated is
// answered with an ICMPv6 Packet Too Big from the VIP (RFC 4443 3.2), one that just
// fits is sent on, and with an MTU that leaves less than IPv6 needs nothing is sent.
func TestL4LBPacketTooBig(t *testing.T) {
	f := newFlowLB(t)
	client := netip.MustParseAddr("2001:db8:1::1")
	src := net.HardwareAddr{0, 0, 0x5e, 0, 0x53, 0xff}
	// frame is a TCP segment in an IPv6 packet of size bytes.
	frame := func(size int) []byte {
		ip := &layers.IPv6{SrcIP: client.AsSlice(), DstIP: f.cfg.VIPv6.AsSlice(), Version: 6, HopLimit: 64, NextHeader: layers.IPProtocolTCP}
		tcp := &layers.TCP{SrcPort: 40000, DstPort: 8443, Seq: 7, ACK: true}
		_ = tcp.SetNetworkLayerForChecksum(ip)
		buf := gopacket.NewSerializeBuffer()
		if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true},
			&layers.Ethernet{SrcMAC: src, DstMAC: f.cfg.Dests[0].HardwareAddr, EthernetType: layers.EthernetTypeIPv6},
			ip, tcp, gopacket.Payload(bytes.Repeat([]byte{0xa5, 0x5a, 0x17}, size)[:size-60])); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}
	run := func(in []byte) (uint32, []byte) {
		t.Helper()
		ret, out, err := f.lb.bindings.LBMain.Test(in)
		if err != nil {
			t.Fatal(err)
		}
		return ret, out
	}

	{
		in := frame(1480)
		if ret, out := run(in); ret != XDP_TX || !encapsulated(in, out) || !bytes.Equal(out[34:], in[14:]) {
			t.Fatalf("1480 bytes: verdict %s, not sent on", XdpRetValToString(ret))
		}
	}
	for _, size := range []int{1481, 1500} {
		in := frame(size)
		ret, out := run(in)
		if ret != XDP_TX || len(out) != 14+1280 {
			t.Fatalf("%d bytes: verdict %s, %d bytes; want a frame of %d", size, XdpRetValToString(ret), len(out), 14+1280)
		}
		p := gopacket.NewPacket(out, layers.LayerTypeEthernet, gopacket.Default)
		eth := p.Layer(layers.LayerTypeEthernet).(*layers.Ethernet)
		ip, _ := p.Layer(layers.LayerTypeIPv6).(*layers.IPv6)
		icmp, _ := p.Layer(layers.LayerTypeICMPv6).(*layers.ICMPv6)
		if ip == nil || icmp == nil {
			t.Fatalf("%d bytes: not ICMPv6: %v", size, p)
		}
		if !bytes.Equal(eth.DstMAC, src) || !bytes.Equal(eth.SrcMAC, f.cfg.Dests[0].HardwareAddr) {
			t.Fatalf("%d bytes: sent %v -> %v", size, eth.SrcMAC, eth.DstMAC)
		}
		if !ip.SrcIP.Equal(f.cfg.VIPv6.AsSlice()) || !ip.DstIP.Equal(client.AsSlice()) || ip.Length != 1240 {
			t.Fatalf("%d bytes: %v -> %v, length %d", size, ip.SrcIP, ip.DstIP, ip.Length)
		}
		msg := out[54:]
		if icmp.TypeCode != layers.CreateICMPv6TypeCode(layers.ICMPv6TypePacketTooBig, 0) || binary.BigEndian.Uint32(msg[4:8]) != 1480 {
			t.Fatalf("%d bytes: %v, MTU %d; want Packet Too Big, 1480", size, icmp.TypeCode, binary.BigEndian.Uint32(msg[4:8]))
		}
		if !bytes.Equal(msg[8:], in[14:14+1232]) {
			t.Fatalf("%d bytes: the quote is not the start of the packet", size)
		}
		// The one's complement sum over the pseudo-header and the message is all ones.
		sum := uint32(1240) + 58
		for _, b := range [][]byte{out[22:54], msg} {
			for i := 0; i < len(b); i += 2 {
				sum += uint32(binary.BigEndian.Uint16(b[i:]))
			}
		}
		for sum > 0xffff {
			sum = sum>>16 + sum&0xffff
		}
		if sum != 0xffff {
			t.Fatalf("%d bytes: bad ICMPv6 checksum (sum %#x)", size, sum)
		}
	}

	f.cfg.MTU = 1299
	if err := f.lb.Sync(); err != nil {
		t.Fatal(err)
	}
	if ret, _ := run(frame(1280)); ret != XDP_DROP {
		t.Fatalf("MTU 1299: verdict %s, want XDP_DROP", XdpRetValToString(ret))
	}
}
