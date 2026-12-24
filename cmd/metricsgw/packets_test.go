package main

import (
	"context"
	"net/netip"
	"testing"

	"github.com/on-keyday/kscale/popcache/reqlog"
)

// The l4lb's per-source counters are read back out of its exposition.
func TestParsePacketCounts(t *testing.T) {
	text := `# HELP ksdk_l4lb_ebpf_src_ip_map L4LB eBPF Packet per Source IP and Protocol
# TYPE ksdk_l4lb_ebpf_src_ip_map counter
ksdk_l4lb_ebpf_src_ip_map{instance="s3.l4lb.dp.system.kscale.local",port="8890",protocol="Tcp",src_ip="203.0.113.9"} 581
ksdk_l4lb_ebpf_src_ip_map{instance="s3.l4lb.dp.system.kscale.local",port="0",protocol="Icmp",src_ip="198.51.100.2"} 343
# HELP other_metric x
# TYPE other_metric gauge
other_metric{instance="s3"} 1
`
	c, _, _, err := packetCountsOf(text)
	if err != nil {
		t.Fatal(err)
	}
	if c[netip.MustParseAddr("203.0.113.9")]["Tcp"][8890] != 581 || c[netip.MustParseAddr("198.51.100.2")]["Icmp"][0] != 343 || len(c) != 2 {
		t.Fatalf("%v", c)
	}
	if nodeName("s3.l4lb.dp.system.kscale.local") != "s3" {
		t.Fatal("nodeName")
	}
}

// The open_port entries say which protocol/port the router lets through to the
// VIP; packets to anything else (replies to the node's own traffic) are kept but
// marked as such.
func TestOpenPortSet(t *testing.T) {
	set := openPortSet([]string{"tcp:8889", "udp:8890", "icmp:echo", "tcp:8539@203.0.113.7", "bogus"})
	for _, c := range []struct {
		proto string
		port  int
		want  bool
	}{
		{"Tcp", 8889, true}, {"Udp", 8890, true}, {"Icmp", 0, true}, {"Tcp", 8539, true},
		{"Tcp", 8890, false}, {"Udp", 49035, false}, {"Tcp", 58900, false},
	} {
		if got := set.has(c.proto, c.port); got != c.want {
			t.Errorf("%s/%d: %v, want %v", c.proto, c.port, got, c.want)
		}
	}
}

// The per-source pure SYN counters come from their own series; a node whose
// XDP object predates them has no such series, which reads as nil (unknown).
func TestParsePacketCountsSyn(t *testing.T) {
	text := `# TYPE ksdk_l4lb_ebpf_src_ip_map counter
ksdk_l4lb_ebpf_src_ip_map{instance="s3",port="22",protocol="Tcp",src_ip="203.0.113.9"} 581
# TYPE ksdk_l4lb_ebpf_src_ip_syn_map counter
ksdk_l4lb_ebpf_src_ip_syn_map{instance="s3",port="22",protocol="Tcp",src_ip="203.0.113.9"} 570
`
	_, syn, _, err := packetCountsOf(text)
	if err != nil {
		t.Fatal(err)
	}
	if syn == nil || syn[netip.MustParseAddr("203.0.113.9")]["Tcp"][22] != 570 {
		t.Fatalf("syn = %v", syn)
	}
	_, syn, _, err = packetCountsOf(`# TYPE ksdk_l4lb_ebpf_src_ip_map counter
ksdk_l4lb_ebpf_src_ip_map{instance="s3",port="22",protocol="Tcp",src_ip="203.0.113.9"} 581
`)
	if err != nil || syn != nil {
		t.Fatalf("no SYN series: syn = %v, err = %v", syn, err)
	}
}

// The QUIC long header counters are read back out of the exposition, the way
// stat.PromMetrics writes them: version in hex, an empty scid_len for a
// datagram that ended before the byte. A series whose labels do not parse is
// left out; a node without the family gives an empty set.
func TestParseQUICLongCounts(t *testing.T) {
	text := `# TYPE ksdk_l4lb_ebpf_src_ip_map counter
ksdk_l4lb_ebpf_src_ip_map{instance="s3",port="443",protocol="Udp",src_ip="203.0.113.9"} 581
# TYPE ksdk_l4lb_ebpf_quic_long_header_map counter
ksdk_l4lb_ebpf_quic_long_header_map{dcid_len="8",fixed_bit="1",instance="s3",long_type="0",port="443",scid_len="5",src_ip="203.0.113.9",version="0x00000001"} 12
ksdk_l4lb_ebpf_quic_long_header_map{dcid_len="255",fixed_bit="0",instance="s3",long_type="3",port="8443",scid_len="",src_ip="2001:db8:c1::",version="0x6b3343cf"} 3
ksdk_l4lb_ebpf_quic_long_header_map{dcid_len="20",fixed_bit="1",instance="s3",long_type="1",port="443",scid_len="0",src_ip="203.0.113.9",version="0xbabababa"} 1
ksdk_l4lb_ebpf_quic_long_header_map{dcid_len="300",fixed_bit="1",instance="s3",long_type="0",port="443",scid_len="5",src_ip="203.0.113.9",version="0x00000001"} 7
ksdk_l4lb_ebpf_quic_long_header_map{dcid_len="8",fixed_bit="1",instance="s3",long_type="4",port="443",scid_len="5",src_ip="203.0.113.9",version="0x00000001"} 7
ksdk_l4lb_ebpf_quic_long_header_map{dcid_len="8",fixed_bit="yes",instance="s3",long_type="0",port="443",scid_len="5",src_ip="203.0.113.9",version="0x00000001"} 7
ksdk_l4lb_ebpf_quic_long_header_map{dcid_len="8",fixed_bit="1",instance="s3",long_type="0",port="443",scid_len="256",src_ip="203.0.113.9",version="0x00000001"} 7
ksdk_l4lb_ebpf_quic_long_header_map{dcid_len="8",fixed_bit="1",instance="s3",long_type="0",port="443",scid_len="5",src_ip="203.0.113.9",version="0x100000000"} 7
ksdk_l4lb_ebpf_quic_long_header_map{dcid_len="8",fixed_bit="1",instance="s3",long_type="0",port="443",scid_len="5",src_ip="nowhere",version="0x00000001"} 7
`
	_, _, q, err := packetCountsOf(text)
	if err != nil {
		t.Fatal(err)
	}
	v4 := netip.MustParseAddr("203.0.113.9")
	want := reqlog.QUICLongCounts{
		{Src: v4, Port: 443, Version: 1, FixedBit: true, LongType: 0, DCIDLen: 8, SCIDLen: 5}:                                12,
		{Src: netip.MustParseAddr("2001:db8:c1::"), Port: 8443, Version: 0x6b3343cf, LongType: 3, DCIDLen: 255, SCIDLen: -1}: 3,
		{Src: v4, Port: 443, Version: 0xbabababa, FixedBit: true, LongType: 1, DCIDLen: 20, SCIDLen: 0}:                      1,
	}
	if len(q) != len(want) {
		t.Fatalf("got %v, want %v", q, want)
	}
	for k, n := range want {
		if q[k] != n {
			t.Fatalf("%+v = %d, want %d (all: %v)", k, q[k], n, q)
		}
	}

	_, _, q, err = packetCountsOf(`# TYPE ksdk_l4lb_ebpf_src_ip_map counter
ksdk_l4lb_ebpf_src_ip_map{instance="s3",port="22",protocol="Tcp",src_ip="203.0.113.9"} 581
`)
	if err != nil || q == nil || len(q) != 0 {
		t.Fatalf("no QUIC long header series: %v, err = %v", q, err)
	}
}

// packetCountsOf is packetCounts of a node's exposition text.
func packetCountsOf(text string) (packets, syn reqlog.PacketCounts, quicLong reqlog.QUICLongCounts, err error) {
	fams, err := parseTarget(context.Background(), text)
	if err != nil {
		return nil, nil, nil, err
	}
	packets, syn, quicLong = packetCounts(fams)
	return packets, syn, quicLong, nil
}
