package container

import (
	"slices"
	"testing"
)

// A node the container was withheld from (its push went through without it)
// is not in pushed_to.
func TestWithoutWithheld(t *testing.T) {
	got := withoutWithheld([]string{"w1", "w2", "w3"}, []string{"w2: the node's workload agent does not support egress; update the agent"})
	if !slices.Equal(got, []string{"w1", "w3"}) {
		t.Fatalf("pushed = %v", got)
	}
}

// targets picks workload nodes only, by the reconcile's match, over every
// selector given (the new and the previous one).
func TestTargets(t *testing.T) {
	nodes := map[string]string{
		"w1.workload.dp.system.example": "workload",
		"w2.workload.dp.system.example": "workload",
		"w1.popcache.dp.system.example": "popcache",
	}
	if got := targets(nodes, "w1"); !slices.Equal(got, []string{"w1.workload.dp.system.example"}) {
		t.Errorf("w1 -> %v", got)
	}
	if got := targets(nodes, "w1", "workload/w2"); len(got) != 2 {
		t.Errorf("w1 + workload/w2 -> %v", got)
	}
	if got := targets(nodes, "*"); len(got) != 2 {
		t.Errorf("* -> %v", got)
	}
	if got := targets(nodes, "popcache/*"); len(got) != 0 {
		t.Errorf("popcache/* -> %v", got)
	}
}
