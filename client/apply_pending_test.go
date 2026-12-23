package client

import (
	"errors"
	"slices"
	"testing"
)

// Delivery reads pushed_to / pending_on from a successful apply of a resource
// whose apply reports them (container); another resource, a failed apply and
// output that is not JSON report nothing.
func TestApplyResultDelivery(t *testing.T) {
	r := ApplyResult{Resource: "container", Output: `{"name": "web", "pushed_to": ["w1"], "pending_on": ["w2", "w3"]}`}
	pushed, pending, ok := r.Delivery()
	if !ok || !slices.Equal(pushed, []string{"w1"}) || !slices.Equal(pending, []string{"w2", "w3"}) {
		t.Errorf("Delivery = %v %v %v", pushed, pending, ok)
	}
	// No target at all: reported, both empty (omitempty drops the fields).
	if pushed, pending, ok := (ApplyResult{Resource: "container", Output: `{"name": "web"}`}).Delivery(); !ok || len(pushed)+len(pending) != 0 {
		t.Errorf("no targets: %v %v %v", pushed, pending, ok)
	}
	for _, r := range []ApplyResult{
		{Resource: "vip", Output: `{"vip": "192.0.2.10"}`},
		{Resource: "container", Output: `{"pending_on": ["w2"]}`, Err: errors.New("push failed")},
		{Resource: "container", Output: "not json"},
	} {
		if _, _, ok := r.Delivery(); ok {
			t.Errorf("%+v: reported", r)
		}
	}
}

// A dump lists the declared nodes before every resource that names one, so
// re-applying it to a control plane with no node connected passes container's
// node check; the order is otherwise ResourceSpecs'.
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
