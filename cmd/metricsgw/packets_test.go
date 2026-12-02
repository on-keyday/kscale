package main

import (
	"net/netip"
	"testing"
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
	c, err := parsePacketCounts(text)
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
