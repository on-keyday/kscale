package container_test

import (
	"context"
	"math"
	"slices"
	"strings"
	"testing"

	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	pbstat "github.com/on-keyday/kscale/protobuf/proto/stat"
	"github.com/on-keyday/kscale/service/container"
)

const (
	gib   = uint64(1) << 30
	nodeA = "a.workload.dp.system.example"
	nodeB = "b.workload.dp.system.example"
)

// capacityService has two workload nodes of 8 GiB and 4 CPUs, 2 GiB and 1 CPU of
// them reserved. specs is what they have reported; a test changes it.
func capacityService() (s *container.Service, specs map[string]*pbstat.HostSpecStat) {
	specs = map[string]*pbstat.HostSpecStat{
		nodeA: {CpuCount: 4, MemoryTotal: 8 * gib},
		nodeB: {CpuCount: 4, MemoryTotal: 8 * gib},
	}
	return &container.Service{
		Handlers: container.New(),
		Nodes: func() map[string]string {
			return map[string]string{nodeA: "workload", nodeB: "workload", "a.popcache.dp.system.example": "popcache"}
		},
		HostSpec: func(cn string) *pbstat.HostSpecStat { return specs[cn] },
		Reserved: func(string) (uint64, uint64) { return 2 * gib, 1000 },
	}, specs
}

func applyLimits(t *testing.T, s *container.Service, name, node string, memory uint64, cpu uint32) []string {
	t.Helper()
	resp, err := s.Apply(context.Background(), &pbaccess.ResourceContainerActionApplyArgsDTO{
		Name: name, Node: node, Image: "img", MemoryLimitBytes: memory, CpuLimitMillicores: cpu,
	})
	if err != nil {
		t.Fatalf("apply %s: %v", name, err)
	}
	return resp.CapacityNotes
}

func nodeRow(s *container.Service, cn, dpType string) *pbaccess.ResourceDataplaneNodeActionGetResponseDTO {
	row := &pbaccess.ResourceDataplaneNodeActionGetResponseDTO{CommonName: cn, DpType: dpType}
	s.AddCapacity(row)
	return row
}

// Limits that add up to more than the capacity less the reserve are noted, and the
// container is stored. A changed limit replaces the container's former one in the sum.
func TestApplyNotesOverCapacity(t *testing.T) {
	s, _ := capacityService()
	if n := applyLimits(t, s, "one", "a", 4*gib, 0); n != nil {
		t.Fatalf("4 of 6 GiB: %q", n)
	}
	if n := applyLimits(t, s, "two", "a", 2*gib, 0); n != nil {
		t.Fatalf("exactly 6 of 6 GiB: %q", n)
	}
	if n := applyLimits(t, s, "one", "a", 4*gib, 0); n != nil {
		t.Fatalf("the same declaration again: %q", n)
	}
	n := applyLimits(t, s, "one", "a", 5*gib, 0)
	want := nodeA + ": memory: the containers' limits add up to 7516192768 bytes, more than the 6442450944 the node has for them (8589934592 less 2147483648 reserved)"
	if !slices.Equal(n, []string{want}) {
		t.Fatalf("7 of 6 GiB: %q, want %q", n, want)
	}
	if d := s.Desired(); len(d) != 2 {
		t.Fatalf("not stored: %+v", d)
	}
	if n := applyLimits(t, s, "one", "a", 3*gib, 0); n != nil {
		t.Fatalf("after lowering: %q", n)
	}
	// Moving a container away takes it out of the node's sum.
	if n := applyLimits(t, s, "one", "b", 6*gib, 0); n != nil {
		t.Fatalf("on the other node: %q", n)
	}
	if n := applyLimits(t, s, "three", "a", 0, 3001); len(n) != 1 || !strings.HasPrefix(n[0], nodeA+": cpu: ") || !strings.HasSuffix(n[0], "(4000 less 1000 reserved); 1 more without cpu_limit_millicores are not counted") {
		t.Fatalf("3001 of 3000 millicores: %q", n)
	}
}

// A "*" container counts on every workload node, and each node is judged by itself.
func TestCapacityGroupSelector(t *testing.T) {
	s, _ := capacityService()
	applyLimits(t, s, "local", "a", 4*gib, 0)
	n := applyLimits(t, s, "everywhere", "*", 3*gib, 0)
	if len(n) != 1 || !strings.HasPrefix(n[0], nodeA+": memory: ") {
		t.Fatalf("notes = %q, want one about %s", n, nodeA)
	}
	if r := nodeRow(s, nodeB, "workload"); r.MemoryDeclaredBytes != 3*gib || r.OverCapacity != nil {
		t.Fatalf("node b: %+v", r)
	}
}

// A node without a reported capacity (not connected, or an older agent) takes every
// apply as before; the answer says that it was not checked.
func TestCapacityUnknown(t *testing.T) {
	s, specs := capacityService()
	delete(specs, nodeA)
	n := applyLimits(t, s, "big", "*", 100*gib, 0)
	if len(n) != 2 || !strings.HasPrefix(n[0], nodeB+": memory: ") || !strings.HasPrefix(n[1], "not checked on 1 node(s)") || !strings.HasSuffix(n[1], ": "+nodeA) {
		t.Fatalf("notes = %q", n)
	}
	r := nodeRow(s, nodeA, "workload")
	if r.MemoryCapacityBytes != 0 || r.MemoryDeclaredBytes != 100*gib || r.OverCapacity != nil {
		t.Fatalf("row = %+v", r)
	}
	s.HostSpec = nil // no capacity source at all
	if n := applyLimits(t, s, "big", "*", 100*gib, 0); n != nil {
		t.Fatalf("without a source: %q", n)
	}
}

func TestNodeCapacityRow(t *testing.T) {
	s, specs := capacityService()
	applyLimits(t, s, "limited", "a", gib, 500)
	applyLimits(t, s, "cpu-only", "a", 0, 250)
	applyLimits(t, s, "free", "*", 0, 0)
	r := nodeRow(s, nodeA, "workload")
	if r.MemoryCapacityBytes != 8*gib || r.MemoryReservedBytes != 2*gib || r.MemoryDeclaredBytes != gib ||
		r.CpuCapacityMillicores != 4000 || r.CpuReservedMillicores != 1000 || r.CpuDeclaredMillicores != 750 ||
		r.ContainersDeclared != 3 || r.ContainersWithoutMemoryLimit != 2 || r.ContainersWithoutCpuLimit != 1 || r.OverCapacity != nil {
		t.Fatalf("row = %+v", r)
	}
	// More reserved than there is: nothing is left, not a huge number.
	specs[nodeA].MemoryTotal = gib
	r = nodeRow(s, nodeA, "workload")
	if len(r.OverCapacity) != 1 || !strings.Contains(r.OverCapacity[0], "more than the 0 the node has") || !strings.HasSuffix(r.OverCapacity[0], "; 2 more without memory_limit_bytes are not counted") {
		t.Fatalf("over = %q", r.OverCapacity)
	}
	if r := nodeRow(s, "a.popcache.dp.system.example", "popcache"); r.ContainersDeclared != 0 || r.MemoryReservedBytes != 0 {
		t.Fatalf("a node that runs no containers: %+v", r)
	}
}

// The sum of limits near the largest one allowed does not wrap around.
func TestCapacitySumSaturates(t *testing.T) {
	s, _ := capacityService()
	for _, name := range []string{"x", "y", "z"} {
		if n := applyLimits(t, s, name, "a", math.MaxInt64, 0); len(n) != 1 {
			t.Fatalf("%s: %q", name, n)
		}
	}
	if r := nodeRow(s, nodeA, "workload"); r.MemoryDeclaredBytes != math.MaxUint64 {
		t.Fatalf("sum = %d", r.MemoryDeclaredBytes)
	}
}

func TestNeedsPodNetwork(t *testing.T) {
	s, _ := capacityService()
	applyLimits(t, s, "host", "a", 0, 0)
	if s.NeedsPodNetwork(nodeA) {
		t.Error("only a container on the node's own network is declared")
	}
	if _, err := s.Apply(context.Background(), &pbaccess.ResourceContainerActionApplyArgsDTO{Name: "pod", Node: "b", Image: "img", Network: "pod"}); err != nil {
		t.Fatal(err)
	}
	if s.NeedsPodNetwork(nodeA) || !s.NeedsPodNetwork(nodeB) {
		t.Errorf("a: %v, b: %v", s.NeedsPodNetwork(nodeA), s.NeedsPodNetwork(nodeB))
	}
}
