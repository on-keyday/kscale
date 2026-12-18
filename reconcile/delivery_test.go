package reconcile

import (
	"errors"
	"slices"
	"testing"
	"time"
)

// Delivery splits a change's targets by their push outcome: an outcome of the
// change's generation or later is pushed (OK) or neither (failed: the error
// reports it); no such outcome is pending, and leaves a Pending mark that is
// not an error, survives a disconnect, and goes away with the next outcome.
func TestStatusDelivery(t *testing.T) {
	s := NewStatus()
	s.Record("container", "ok", 5, time.Now(), nil)
	s.Record("container", "failed", 5, time.Now(), errors.New("boom"))
	s.Record("container", "stale", 4, time.Now(), nil) // pushed before the change
	pushed, pending := s.Delivery("container", 5, []string{"ok", "failed", "stale", "away"})
	if !slices.Equal(pushed, []string{"ok"}) || !slices.Equal(pending, []string{"away", "stale"}) {
		t.Fatalf("pushed %v pending %v, want [ok] [away stale]", pushed, pending)
	}
	if err := s.ResourceErrorSince("container", 5); err == nil || err.Error() != "push failed on 1 node(s): failed: boom" {
		t.Fatalf("ResourceErrorSince = %v, want only the failed node", err)
	}
	for _, n := range []string{"away", "stale"} {
		if got := s.PendingForNode(n); !slices.Equal(got, []string{"container"}) {
			t.Errorf("%s pending %v", n, got)
		}
		if errs := s.ErrorsForNode(n); len(errs) != 0 {
			t.Errorf("%s: a pending mark reads as an error: %v", n, errs)
		}
		if err := s.NodeError("container", n); err != nil {
			t.Errorf("%s: NodeError %v", n, err)
		}
	}

	s.ClearNode("away") // a disconnect does not deliver the change
	if got := s.PendingForNode("away"); len(got) != 1 {
		t.Fatalf("ClearNode dropped the pending mark")
	}
	s.Record("container", "away", 4, time.Now(), nil) // a push that read the state before the change
	if got := s.PendingForNode("away"); len(got) != 1 {
		t.Fatalf("an older outcome cleared the pending mark")
	}
	// A later apply of an older generation's view does not lower the mark.
	if _, pending := s.Delivery("container", 3, []string{"away"}); !slices.Equal(pending, []string{"away"}) {
		t.Fatalf("pending %v", pending)
	}
	if e, _ := s.Get("container", "away"); e.Generation != 5 {
		t.Fatalf("pending mark lowered to %d", e.Generation)
	}
	s.Record("container", "away", 6, time.Now(), errors.New("refused"))
	if got := s.PendingForNode("away"); len(got) != 0 {
		t.Fatalf("an outcome did not replace the pending mark: %v", got)
	}
	if errs := s.ErrorsForNode("away"); len(errs) != 1 {
		t.Fatalf("the failed push is not an error: %v", errs)
	}
	// The node drops off after that failed push: it still lacks the change.
	s.ClearNode("away")
	if got := s.PendingForNode("away"); !slices.Equal(got, []string{"container"}) {
		t.Fatalf("after a failed push and a disconnect: pending %v", got)
	}
	if errs := s.ErrorsForNode("away"); len(errs) != 0 {
		t.Fatalf("after a disconnect: errors %v", errs)
	}
	// A successful push delivers it; a later disconnect leaves nothing.
	s.Record("container", "away", 7, time.Now(), nil)
	s.ClearNode("away")
	if _, ok := s.Get("container", "away"); ok {
		t.Fatal("a delivered node kept an entry after its disconnect")
	}
	// An ordinary failure (never pending) is dropped on disconnect, as before.
	s.ClearNode("failed")
	if _, ok := s.Get("container", "failed"); ok {
		t.Fatal("a failure that was not pending survived the disconnect")
	}
}
