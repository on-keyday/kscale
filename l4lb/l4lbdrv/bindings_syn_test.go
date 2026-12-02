package l4lbdrv

import (
	"os"
	"testing"

	"github.com/cilium/ebpf"
)

// An object built before per-source SYN counting has no
// src_ip_syn_counters_map; asking LoadAndAssign for it would fail the whole
// load, so only the core objects may be requested then.
func TestAssignTargetFollowsSynMapPresence(t *testing.T) {
	f, err := os.Open("../c/lb.o")
	if err != nil {
		t.Skipf("needs `make -C l4lb/c`: %v", err)
	}
	defer f.Close()
	spec, err := ebpf.LoadCollectionSpecFromReader(f)
	if err != nil {
		t.Fatal(err)
	}

	var b Bindings
	if got := b.assignTarget(spec); got != any(&b) {
		t.Fatalf("object with %s: assign target = %T, want *Bindings", srcIPSynCountersMapName, got)
	}

	delete(spec.Maps, srcIPSynCountersMapName)
	if got := b.assignTarget(spec); got != any(&b.coreBindings) {
		t.Fatalf("object without %s: assign target = %T, want *coreBindings", srcIPSynCountersMapName, got)
	}
}

func TestReadSrcIPSynCountersWithoutMap(t *testing.T) {
	var b Bindings
	if _, _, err := b.ReadSrcIPSynCounters(); err != ErrNoSynCounters {
		t.Fatalf("err = %v, want ErrNoSynCounters", err)
	}
}
