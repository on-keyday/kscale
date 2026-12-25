package client

import (
	"errors"
	"slices"
	"testing"
)

// PendingOn reads pending_on from a successful apply; one that has none, from an older
// control plane too, a failed apply and output that is not JSON have no such nodes.
func TestApplyResultPendingOn(t *testing.T) {
	r := ApplyResult{Resource: "container", Output: `{"name": "web", "pushed_to": ["w1"], "pending_on": ["w2", "w3"]}`}
	if got := r.PendingOn(); !slices.Equal(got, []string{"w2", "w3"}) {
		t.Errorf("PendingOn = %v", got)
	}
	for _, r := range []ApplyResult{{Output: `{"name": "web"}`}, {Output: "not json"}, {Output: r.Output, Err: errors.New("push failed")}} {
		if got := r.PendingOn(); got != nil {
			t.Errorf("%+v: %v", r, got)
		}
	}
}

// A dump lists the declared nodes before every resource that names one, so
// re-applying it to a control plane with no node connected brings no warning
// from container; the order is otherwise ResourceSpecs'.
func TestDumpOrderDeclaresNodesFirst(t *testing.T) {
	order := dumpOrder()
	if len(order) != len(ResourceSpecs) || order[0].Command != expectedNodeResource {
		t.Fatalf("dump order starts with %q (%d of %d)", order[0].Command, len(order), len(ResourceSpecs))
	}
	var rest []string
	for _, r := range ResourceSpecs {
		if r.Command != expectedNodeResource {
			rest = append(rest, r.Command)
		}
	}
	for i, c := range rest {
		if order[i+1].Command != c {
			t.Fatalf("dump order[%d] = %q, want %q", i+1, order[i+1].Command, c)
		}
	}
}

func TestApplyResultCapacityNotes(t *testing.T) {
	r := ApplyResult{Resource: "container", Output: `{"name": "web", "capacity_notes": ["w1: memory: M"]}`}
	if got := r.CapacityNotes(); !slices.Equal(got, []string{"w1: memory: M"}) {
		t.Errorf("notes = %q", got)
	}
	for _, r := range []ApplyResult{{Output: `{"vip": "192.0.2.10"}`}, {Output: "not json"}, {Output: r.Output, Err: errors.New("push failed")}} {
		if got := r.CapacityNotes(); got != nil {
			t.Errorf("%+v: %q", r, got)
		}
	}
}
