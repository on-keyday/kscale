package main

import (
	"net/netip"
	"path/filepath"
	"strings"
	"testing"

	"github.com/on-keyday/kscale/workload/podnet"
)

func TestParsePodRange(t *testing.T) {
	if r, err := parsePodRange(netConf{}); err != nil || r.IsValid() {
		t.Fatalf("no node-subnet fields: %v, %v", r, err)
	}
	if r, err := parsePodRange(netConf{PodRange: "10.200.0.0/16", SubnetFile: "/var/lib/x/pod_subnet"}); err != nil || r != netip.MustParsePrefix("10.200.0.0/16") {
		t.Fatalf("both fields: %v, %v", r, err)
	}
	for _, c := range []netConf{
		{PodRange: "10.200.0.0/16"},
		{SubnetFile: "/var/lib/x/pod_subnet"},
		{PodRange: "10.200.0.0/16", SubnetFile: "pod_subnet"},
		{PodRange: "10.200.1.0/8", SubnetFile: "/p"},
		{PodRange: "fd00::/48", SubnetFile: "/p"},
		{PodRange: "nope", SubnetFile: "/p"},
	} {
		if _, err := parsePodRange(c); err == nil {
			t.Errorf("parsePodRange(%+v) accepted", c)
		}
	}
}

// An ADD allocates from the node's subnet once the agent has written it, and
// from the config's subnet before that; leases are one set either way, so a
// pod keeps its IP across a subnet change and DEL finds it.
func TestAddAllocatesFromNodeSubnet(t *testing.T) {
	dataDir := t.TempDir()
	file := filepath.Join(t.TempDir(), "pod_subnet")
	conf := netConf{Name: "kscale", DataDir: dataDir, PodRange: "10.200.0.0/16", SubnetFile: file}
	confSubnet := netip.MustParsePrefix("10.200.0.0/24")
	podRange, err := parsePodRange(conf)
	if err != nil {
		t.Fatal(err)
	}

	alloc := func(id string) netip.Addr {
		t.Helper()
		ipam, err := nodeIPAM(conf, confSubnet, podRange)
		if err != nil {
			t.Fatal(err)
		}
		ip, err := ipam.Allocate(id)
		if err != nil {
			t.Fatal(err)
		}
		return ip
	}

	if ip := alloc("before"); ip != netip.MustParseAddr("10.200.0.2") {
		t.Fatalf("no node subnet yet: %v, want the config's subnet", ip)
	}
	if err := podnet.SaveNodeSubnet(file, "10.200.5.0/24"); err != nil {
		t.Fatal(err)
	}
	if ip := alloc("after"); ip != netip.MustParseAddr("10.200.5.2") {
		t.Fatalf("with node subnet: %v, want 10.200.5.2", ip)
	}
	if ip := alloc("before"); ip != netip.MustParseAddr("10.200.0.2") {
		t.Fatalf("retried ADD: %v, want the IP it holds", ip)
	}
	// DEL uses the config's IPAM and still frees a lease of the node subnet.
	ipam, err := podnet.NewIPAM(filepath.Join(dataDir, "kscale"), confSubnet)
	if err != nil {
		t.Fatal(err)
	}
	if err := ipam.Release("after"); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := ipam.Lookup("after"); ok {
		t.Fatal("lease of the node subnet not released")
	}

	// A subnet outside the config's range fails the ADD instead of allocating
	// from the config's subnet, which may be another node's.
	if err := podnet.SaveNodeSubnet(file, "10.201.0.0/24"); err != nil {
		t.Fatal(err)
	}
	_, err = nodeIPAM(conf, confSubnet, podRange)
	f, ok := err.(*failure)
	if !ok || f.code != errInvalidConfig || !strings.Contains(err.Error(), "outside the pod range") {
		t.Fatalf("subnet outside the range: %v", err)
	}
}
