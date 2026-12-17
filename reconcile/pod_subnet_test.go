package reconcile

import (
	"strings"
	"testing"

	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
)

func TestPodSubnetForNode(t *testing.T) {
	items := []*pbaccess.ResourcePodSubnetActionGetResponseDTO{
		{Node: "w1", Subnet: "10.200.1.0/24"},
		{Node: "w2", Subnet: "10.200.2.0/24"},
	}
	for cn, want := range map[string]string{
		"w1":                  "10.200.1.0/24",
		"w2.workload.example": "10.200.2.0/24",
		"w3":                  "", // none declared: the node falls back to its CNI config
	} {
		if got, err := PodSubnetForNode(items, cn); err != nil || got != want {
			t.Errorf("PodSubnetForNode(%q) = %q, %v; want %q", cn, got, err, want)
		}
	}

	// Restored state apply would refuse is not pushed to either node.
	bad := []*pbaccess.ResourcePodSubnetActionGetResponseDTO{
		{Node: "w1", Subnet: "10.200.0.0/16"},
		{Node: "w2", Subnet: "10.200.2.0/24"},
		{Node: "w3", Subnet: "203.0.113.0/24"},
	}
	for cn, want := range map[string]string{"w1": "overlaps", "w2": "overlaps", "w3": "private range"} {
		got, err := PodSubnetForNode(bad, cn)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("PodSubnetForNode(%q) = %q, %v; want an error with %q", cn, got, err, want)
		}
	}
}
