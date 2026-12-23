package expectednode

import (
	"context"
	"testing"

	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
)

// The declared reserve outlives what node start and node drain write to the entry.
func TestReservedSurvivesRunStateAndDrain(t *testing.T) {
	const cn = "w1.workload.dp.system.example"
	h := New()
	if _, err := h.Apply(context.Background(), &pbaccess.ResourceExpectedNodeActionApplyArgsDTO{CommonName: cn, DpType: "workload", MemoryReservedBytes: 4 << 30, CpuReservedMillicores: 1500}); err != nil {
		t.Fatal(err)
	}
	h.SetDesiredRun(map[string]string{cn: "workload"}, "running")
	h.SetDrained(map[string]string{cn: "workload"}, "2026-01-02T03:04:05Z")
	if m, c := h.Reserved(cn); m != 4<<30 || c != 1500 {
		t.Fatalf("reserved = %d, %d", m, c)
	}
	if m, c := h.Reserved("w2.workload.dp.system.example"); m != 0 || c != 0 {
		t.Fatalf("a node that is not declared: %d, %d", m, c)
	}
}

func TestApplyRefusesABadReserve(t *testing.T) {
	s := &Service{Handlers: New()}
	for _, req := range []*pbaccess.ResourceExpectedNodeActionApplyArgsDTO{
		{CommonName: "w1.workload.dp.system.example", DpType: "workload", MemoryReservedBytes: 1<<64 - 1},
		{CommonName: "p1.popcache.dp.system.example", DpType: "popcache", MemoryReservedBytes: 1},
		{CommonName: "p1.popcache.dp.system.example", DpType: "popcache", CpuReservedMillicores: 1},
	} {
		if _, err := s.Apply(context.Background(), req); err == nil {
			t.Errorf("%+v: accepted", req)
		}
	}
	if d := s.Desired(); len(d) != 0 {
		t.Fatalf("stored: %+v", d)
	}
}
