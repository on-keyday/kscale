package podsubnet_test

import (
	"context"
	"strings"
	"sync"
	"testing"

	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/service/podsubnet"
)

func apply(s *podsubnet.Service, node, subnet string) error {
	_, err := s.Apply(context.Background(), &pbaccess.ResourcePodSubnetActionApplyArgsDTO{Node: node, Subnet: subnet})
	return err
}

func errContains(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("err = %v, want one containing %q", err, want)
	}
}

func TestApplyRefusesOverlap(t *testing.T) {
	s := &podsubnet.Service{Handlers: podsubnet.New()}
	if err := apply(s, "w1", "10.200.1.0/24"); err != nil {
		t.Fatal(err)
	}
	if err := apply(s, "w2", "10.200.2.0/24"); err != nil {
		t.Fatal(err)
	}
	// Same subnet, a subnet inside, and one around another node's.
	errContains(t, apply(s, "w3", "10.200.1.0/24"), `overlaps node "w1"'s 10.200.1.0/24`)
	errContains(t, apply(s, "w3", "10.200.2.128/25"), `overlaps node "w2"'s 10.200.2.0/24`)
	errContains(t, apply(s, "w3", "10.200.0.0/16"), "overlaps node")
	// Moving a node's own subnet is not an overlap with itself.
	if err := apply(s, "w1", "10.200.1.0/25"); err != nil {
		t.Fatalf("re-apply own node: %v", err)
	}
	// Another spelling of w2 is w2: it replaces w2's subnet, not overlaps it.
	if err := apply(s, "workload/w2", "10.200.2.0/23"); err != nil {
		t.Fatalf("w2 as workload/w2: %v", err)
	}
	got := map[string]string{}
	for _, it := range s.Desired() {
		got[it.Node] = it.Subnet
	}
	if len(got) != 2 || got["w1"] != "10.200.1.0/25" || got["w2"] != "10.200.2.0/23" {
		t.Fatalf("stored = %v", got)
	}
	// The freed half of w1's old /24 is free for another node.
	if err := apply(s, "w3", "10.200.1.128/25"); err != nil {
		t.Fatal(err)
	}
}

func TestApplyRefusesMalformed(t *testing.T) {
	s := &podsubnet.Service{Handlers: podsubnet.New()}
	for node, want := range map[string]string{
		"":           "exactly one workload node",
		"*":          "exactly one workload node",
		"workload/*": "exactly one workload node",
		"l4lb/n1":    "exactly one workload node",
	} {
		errContains(t, apply(s, node, "10.200.1.0/24"), want)
	}
	for subnet, want := range map[string]string{
		"":               "IPv4 CIDR",
		"10.200.1.1/24":  "host bits",
		"203.0.113.0/24": "private range",
		"10.0.0.0/12":    "/16 to /30",
		"fd00::/64":      "only IPv4",
	} {
		errContains(t, apply(s, "w1", subnet), want)
	}
	if n := len(s.Desired()); n != 0 {
		t.Fatalf("%d refused declarations stored", n)
	}
}

func TestApplyStoresCanonical(t *testing.T) {
	s := &podsubnet.Service{Handlers: podsubnet.New()}
	if err := apply(s, "w1.workload.example", "10.200.1.0/24"); err != nil {
		t.Fatal(err)
	}
	d := s.Desired()
	if len(d) != 1 || d[0].Node != "w1" || d[0].Subnet != "10.200.1.0/24" {
		t.Fatalf("stored = %+v", d)
	}
}

// Applies at once cannot both pass the overlap check.
func TestApplyConcurrentOverlap(t *testing.T) {
	for range 20 {
		s := &podsubnet.Service{Handlers: podsubnet.New()}
		var wg sync.WaitGroup
		for _, n := range []string{"a", "b", "c", "d"} {
			wg.Add(1)
			go func() { defer wg.Done(); _ = apply(s, n, "10.200.9.0/24") }()
		}
		wg.Wait()
		if n := len(s.Desired()); n != 1 {
			t.Fatalf("%d nodes hold one subnet", n)
		}
	}
}

// Get and Delete find a node under every spelling Apply accepts.
func TestGetDeleteByNodeName(t *testing.T) {
	ctx := context.Background()
	s := &podsubnet.Service{Handlers: podsubnet.New()}
	if err := apply(s, "workload/w1", "10.200.1.0/24"); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"w1", "workload/w1", "w1.workload.example"} {
		got, err := s.Get(ctx, &pbaccess.ResourcePodSubnetActionGetArgsDTO{Node: n})
		if err != nil || got.Subnet != "10.200.1.0/24" {
			t.Errorf("Get(%q) = %v, %v", n, got, err)
		}
	}
	if _, err := s.Delete(ctx, &pbaccess.ResourcePodSubnetActionDeleteArgsDTO{Node: "workload/w1"}); err != nil {
		t.Fatal(err)
	}
	if n := len(s.Desired()); n != 0 {
		t.Fatalf("Delete(workload/w1) left %d declarations", n)
	}
	_, err := s.Delete(ctx, &pbaccess.ResourcePodSubnetActionDeleteArgsDTO{Node: "*"})
	errContains(t, err, "exactly one workload node")
}
