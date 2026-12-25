package workload

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/on-keyday/kscale/workload/podnet"
)

// A node's pod subnet must lie where a broad egress allow does not reach, so
// podnet's private ranges are exactly the soft egress excepts of IPv4.
func TestPodSubnetRangesAreSoftEgressExcepts(t *testing.T) {
	var soft []netip.Prefix
	for _, ex := range EgressExcepts {
		if !ex.Hard && ex.Prefix.Addr().Is4() {
			soft = append(soft, ex.Prefix)
		}
	}
	cmp := func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) }
	slices.SortFunc(soft, cmp)
	got := slices.SortedFunc(slices.Values(podnet.PrivateRanges), cmp)
	if !slices.Equal(soft, got) {
		t.Fatalf("podnet.PrivateRanges = %v, soft egress excepts = %v", got, soft)
	}
}
