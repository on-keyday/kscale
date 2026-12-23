package expectednode

import (
	"context"
	"testing"

	"github.com/on-keyday/kscale/desiredstate"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
)

// TestSetDesiredRunSurvivesInventoryReapply: the deploy tooling re-applying the
// declared inventory must NOT wipe the run-state — desired_run/run_generation
// are readonly fields the generated Apply carries over. This is what keeps
// `node start` intent alive across Ansible runs.
func TestSetDesiredRunSurvivesInventoryReapply(t *testing.T) {
	h := New()
	ctx := context.Background()
	if _, err := h.Apply(ctx, &pbaccess.ResourceExpectedNodeActionApplyArgsDTO{CommonName: "s1", DpType: "l4lb"}); err != nil {
		t.Fatal(err)
	}
	h.SetDesiredRun(map[string]string{"s1": "l4lb"}, "running")

	// Deploy tooling re-applies the same inventory entry.
	if _, err := h.Apply(ctx, &pbaccess.ResourceExpectedNodeActionApplyArgsDTO{CommonName: "s1", DpType: "l4lb"}); err != nil {
		t.Fatal(err)
	}
	got, err := h.Get(ctx, &pbaccess.ResourceExpectedNodeActionGetArgsDTO{CommonName: "s1"})
	if err != nil {
		t.Fatal(err)
	}
	if got.DesiredRun != "running" || got.RunGeneration != 1 {
		t.Fatalf("after re-apply: desired_run=%q gen=%d, want running/1", got.DesiredRun, got.RunGeneration)
	}
}

// TestSetDesiredRunGenerationAndCreation: every call bumps run_generation (the
// operator's "try again" that clears a reconcile hold) even when the value is
// unchanged; an undeclared node is created so `node start` works on a node the
// inventory never listed; existing dp_type is preserved over the caller's.
func TestSetDesiredRunGenerationAndCreation(t *testing.T) {
	h := New()
	notified := 0
	h.OnChange(func() { notified++ })

	h.SetDesiredRun(map[string]string{"new.node": "popcache"}, "running")
	h.SetDesiredRun(map[string]string{"new.node": "SHOULD-NOT-OVERWRITE"}, "running")
	got, err := h.Get(context.Background(), &pbaccess.ResourceExpectedNodeActionGetArgsDTO{CommonName: "new.node"})
	if err != nil {
		t.Fatal(err)
	}
	if got.DpType != "popcache" || got.DesiredRun != "running" || got.RunGeneration != 2 {
		t.Fatalf("got %+v, want popcache/running/gen=2", got)
	}
	if notified != 2 {
		t.Fatalf("notify fired %d times, want once per batch", notified)
	}

	h.SetDesiredRun(map[string]string{"new.node": "popcache"}, "stopped")
	got, _ = h.Get(context.Background(), &pbaccess.ResourceExpectedNodeActionGetArgsDTO{CommonName: "new.node"})
	if got.DesiredRun != "stopped" || got.RunGeneration != 3 {
		t.Fatalf("got %+v, want stopped/gen=3", got)
	}
}

// SetDesiredRun changes the object, so it gives it a new revision: a write
// conditional on the revision read before `node start/stop` conflicts, and a node
// it creates has a revision (never 0, which would read as "no precondition").
func TestSetDesiredRunMovesRevision(t *testing.T) {
	h := New()
	ctx := context.Background()
	applied, err := h.Apply(ctx, &pbaccess.ResourceExpectedNodeActionApplyArgsDTO{CommonName: "s1", DpType: "l4lb"})
	if err != nil {
		t.Fatal(err)
	}
	h.SetDesiredRun(map[string]string{"s1": "l4lb", "s2": "l4lb"}, "stopped")
	got, _ := h.Get(ctx, &pbaccess.ResourceExpectedNodeActionGetArgsDTO{CommonName: "s1"})
	if got.Revision <= applied.Revision {
		t.Fatalf("revision %d after SetDesiredRun, was %d", got.Revision, applied.Revision)
	}
	if _, err := h.Delete(ctx, &pbaccess.ResourceExpectedNodeActionDeleteArgsDTO{CommonName: "s1", ExpectRevision: applied.Revision}); !desiredstate.IsConflict(err) {
		t.Fatalf("delete at the pre-stop revision: %v, want a conflict", err)
	}
	created, _ := h.Get(ctx, &pbaccess.ResourceExpectedNodeActionGetArgsDTO{CommonName: "s2"})
	if created.Revision == 0 {
		t.Fatal("a node created by SetDesiredRun has revision 0")
	}
}

// TestSetDrained: the maintenance state survives an inventory re-apply and a
// restore; draining again keeps the first time and the revision; undrain creates
// no entry; the run-state is not touched, nor drained_at by node start.
func TestSetDrained(t *testing.T) {
	h := New()
	ctx := context.Background()
	h.SetDesiredRun(map[string]string{"s1": "l4lb"}, "running")
	h.SetDrained(map[string]string{"s1": "l4lb"}, "2026-01-02T03:04:05Z")
	rev := h.Desired()[0].Revision
	h.SetDrained(map[string]string{"s1": "l4lb"}, "2026-01-03T00:00:00Z")
	h.SetDrained(map[string]string{"s9": "l4lb"}, "")
	if all := h.Desired(); len(all) != 1 || all[0].DrainedAt != "2026-01-02T03:04:05Z" || all[0].Revision != rev {
		t.Fatalf("drained again: %+v", all)
	}
	if _, err := h.Apply(ctx, &pbaccess.ResourceExpectedNodeActionApplyArgsDTO{CommonName: "s1", DpType: "l4lb"}); err != nil {
		t.Fatal(err)
	}
	h.SetDesiredRun(map[string]string{"s1": "l4lb"}, "stopped")
	raw, err := h.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	h = New()
	if err := h.Restore(raw); err != nil {
		t.Fatal(err)
	}
	if n := h.Desired()[0]; n.DrainedAt != "2026-01-02T03:04:05Z" || n.DesiredRun != "stopped" {
		t.Fatalf("restored: %+v", n)
	}
	h.SetDrained(map[string]string{"s1": "l4lb"}, "")
	if n := h.Desired()[0]; n.DrainedAt != "" || n.DesiredRun != "stopped" {
		t.Fatalf("undrained: %+v", n)
	}
	// A snapshot from before the field: not in maintenance.
	if err := h.Restore([]byte(`{"s1":{"common_name":"s1","dp_type":"l4lb"}}`)); err != nil || h.Desired()[0].DrainedAt != "" {
		t.Fatalf("old snapshot: %v %+v", err, h.Desired())
	}
}

// TestSetDrainedUndeclared: the entry drain creates for a node nobody declared goes
// with undrain, also after a restore; one that was declared or started meanwhile,
// or was there before, stays.
func TestSetDrainedUndeclared(t *testing.T) {
	ctx := context.Background()
	node := map[string]string{"s1": "l4lb"}
	apply := func(h *Handlers) {
		if _, err := h.Apply(ctx, &pbaccess.ResourceExpectedNodeActionApplyArgsDTO{CommonName: "s1", DpType: "l4lb"}); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		name          string
		before, while func(*Handlers)
		stays         bool
	}{
		{"nobody else", nil, nil, false},
		{"drained twice", nil, func(h *Handlers) { h.SetDrained(node, "2026-01-03T00:00:00Z") }, false},
		{"restored", nil, func(h *Handlers) {
			raw, err := h.Snapshot()
			if err == nil {
				err = h.Restore(raw)
			}
			if err != nil {
				t.Fatal(err)
			}
		}, false},
		{"declared meanwhile", nil, apply, true},
		{"started meanwhile", nil, func(h *Handlers) { h.SetDesiredRun(node, "running") }, true},
		{"declared before", apply, nil, true},
	} {
		h := New()
		if c.before != nil {
			c.before(h)
		}
		h.SetDrained(node, "2026-01-02T03:04:05Z")
		if c.while != nil {
			c.while(h)
		}
		h.SetDrained(node, "")
		all := h.Desired()
		if (len(all) == 1) != c.stays {
			t.Errorf("%s: left %+v", c.name, all)
		}
		if c.stays && (all[0].DrainedAt != "" || all[0].DrainEntryRevision != 0) {
			t.Errorf("%s: %+v", c.name, all[0])
		}
	}
}
