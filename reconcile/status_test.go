package reconcile

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// Status.ClearFailureIfUnchanged is the atomic form of the clear a node_file push makes
// when it finds no entry targeting the node: it drops the failure the push read, and only
// that one. Status is keyed by the node's CN while a resource's pushes are queued per
// connection, so a node that reconnects has two of them running at once, and the outcome
// the node holds when the clear writes is not always the one the clear was decided from.
// The calls below are ordered by hand — read, then the write that races it, then the clear
// — so they pin the interleaving itself, not a schedule that happens to produce it.

// TestStatusClearFailureIfUnchangedClearsTheFailureItRead: the plain case the clear exists
// for — a node whose entry is still the failure the caller read gets an OK outcome of the
// generation the caller pushed, so its stale error leaves ErrorsForNode and the node start
// gate. A Pending mark is a not-OK outcome too, and goes the same way: the node has no
// change left to receive.
func TestStatusClearFailureIfUnchangedClearsTheFailureItRead(t *testing.T) {
	s := NewStatus()
	s.Record("node_file", "n1", 7, time.Now(), errors.New("a.bin: cplane file missing: not found"))
	was, ok := s.Get("node_file", "n1")
	if !ok || was.OK {
		t.Fatalf("the harness entry is %+v (present: %v), want the failure just recorded", was, ok)
	}
	if !s.ClearFailureIfUnchanged("node_file", "n1", 7, was) {
		t.Fatal("the clear refused the failure it was handed")
	}
	if e, _ := s.Get("node_file", "n1"); !e.OK || e.Generation != 7 || e.Message != "" {
		t.Fatalf("the node's outcome is %+v, want an OK outcome of generation 7 with no message", e)
	}
	if errs := s.ErrorsForNode("n1"); len(errs) != 0 {
		t.Fatalf("ErrorsForNode = %v after the clear, want empty", errs)
	}
	if err := s.NodeError("node_file", "n1"); err != nil {
		t.Fatalf("NodeError = %v after the clear, want nil", err)
	}

	s.Record("container", "n2", 4, time.Now(), errors.New("boom"))
	if pushed, pending := s.Delivery("container", 9, []string{"n2"}); len(pushed) != 0 || len(pending) != 1 {
		t.Fatalf("Delivery: pushed %v pending %v, want n2 pending at generation 9", pushed, pending)
	}
	was, _ = s.Get("container", "n2")
	if !s.ClearFailureIfUnchanged("container", "n2", 9, was) {
		t.Fatal("the clear refused the pending mark it was handed")
	}
	if got := s.PendingForNode("n2"); len(got) != 0 {
		t.Fatalf("PendingForNode = %v after the clear, want empty", got)
	}
}

// TestStatusClearFailureIfUnchangedKeepsADifferentFailureOfTheSameGeneration: the race the
// clear had to be made atomic against. Two connections of one node — the one being replaced
// and the one replacing it — read the same generation. The reader looks, finds the error of
// an older set, and between its read and its write the older connection's push fails at the
// generation the reader is about to clear at. The entry the reader holds is not the node's
// entry any more, and clearing what the node holds now would erase a live connection's
// failure from ErrorsForNode, the node start gate and the apply feedback.
func TestStatusClearFailureIfUnchangedKeepsADifferentFailureOfTheSameGeneration(t *testing.T) {
	s := NewStatus()
	s.Record("node_file", "n1", 5, time.Now(), errors.New("a.bin: an entry removed from desired"))
	was, ok := s.Get("node_file", "n1")
	if !ok || was.OK {
		t.Fatalf("the reader found %+v (present: %v), want the stale failure", was, ok)
	}
	s.Record("node_file", "n1", 7, time.Now(), errors.New("b.bin: the connection being replaced failed"))

	if s.ClearFailureIfUnchanged("node_file", "n1", 7, was) {
		t.Fatal("the clear reported clearing an outcome other than the failure it was handed")
	}
	if e, _ := s.Get("node_file", "n1"); e.OK || e.Generation != 7 || !strings.Contains(e.Message, "connection being replaced") {
		t.Fatalf("the node's outcome is %+v, want the failure recorded after the read kept", e)
	}
	errs := s.ErrorsForNode("n1")
	if len(errs) != 1 || !strings.Contains(errs[0], "connection being replaced") {
		t.Fatalf("ErrorsForNode = %v, want the failure recorded after the read reported", errs)
	}
}

// TestStatusClearFailureIfUnchangedKeepsAnOutcomeWrittenAfterTheRead: a successful outcome
// or a newer generation landing in between is not the stale leftover the clear was decided
// from, and re-deciding it at clear time leaves it alone — the first because there is
// nothing to clear, the second because it is about a desired state the reader's push never
// read.
func TestStatusClearFailureIfUnchangedKeepsAnOutcomeWrittenAfterTheRead(t *testing.T) {
	s := NewStatus()
	s.Record("node_file", "n1", 5, time.Now(), errors.New("a.bin: boom"))
	was, _ := s.Get("node_file", "n1")
	s.Record("node_file", "n1", 6, time.Now(), nil) // the node's other connection succeeded at gen 6
	if s.ClearFailureIfUnchanged("node_file", "n1", 7, was) {
		t.Fatal("the clear reported clearing an OK outcome")
	}
	if e, _ := s.Get("node_file", "n1"); !e.OK || e.Generation != 6 {
		t.Fatalf("the node's outcome is %+v, want the OK outcome of generation 6 kept", e)
	}

	s2 := NewStatus()
	s2.Record("node_file", "n2", 5, time.Now(), errors.New("a.bin: boom"))
	was, _ = s2.Get("node_file", "n2")
	s2.Record("node_file", "n2", 9, time.Now(), errors.New("c.bin: a newer desired state failed"))
	if s2.ClearFailureIfUnchanged("node_file", "n2", 7, was) {
		t.Fatal("the clear reported clearing an outcome of a newer generation")
	}
	if e, _ := s2.Get("node_file", "n2"); e.OK || e.Generation != 9 || !strings.Contains(e.Message, "c.bin") {
		t.Fatalf("the node's outcome is %+v, want the failure of generation 9 kept", e)
	}
	if err := s2.ResourceErrorSince("node_file", 9); err == nil || !strings.Contains(err.Error(), "c.bin") {
		t.Fatalf("ResourceErrorSince = %v, want the failure of generation 9 reported", err)
	}
}

// TestStatusClearFailureIfUnchangedWritesNothingItShouldNot: the entry the reader was handed
// is gone or is newer than the generation the reader pushed — Record's rule, kept here
// because the clear writes like Record. A clear of an older generation must not write an OK
// outcome over a newer outcome, not even when it read that newer outcome itself, and it
// invents nothing for a node with no entry or a clean one.
func TestStatusClearFailureIfUnchangedWritesNothingItShouldNot(t *testing.T) {
	s := NewStatus()
	if s.ClearFailureIfUnchanged("node_file", "away", 7, Entry{Generation: 7, Message: "never recorded"}) {
		t.Fatal("the clear reported clearing a node with no entry")
	}
	if _, ok := s.Get("node_file", "away"); ok {
		t.Fatal("the clear wrote an outcome for a node with no entry")
	}

	s.Record("node_file", "clean", 7, time.Now(), nil)
	was, _ := s.Get("node_file", "clean")
	if s.ClearFailureIfUnchanged("node_file", "clean", 7, was) {
		t.Fatal("the clear reported clearing an OK outcome")
	}

	s.Record("node_file", "stale", 12, time.Now(), errors.New("a.bin: a newer push failed"))
	was, _ = s.Get("node_file", "stale") // what a push that read an older desired state would see
	if s.ClearFailureIfUnchanged("node_file", "stale", 11, was) {
		t.Fatal("the clear of an older generation replaced a newer outcome")
	}
	if e, _ := s.Get("node_file", "stale"); e.OK || e.Generation != 12 {
		t.Fatalf("the node's outcome is %+v, want the failure of generation 12 kept", e)
	}
	if errs := s.ErrorsForNode("stale"); len(errs) != 1 {
		t.Fatalf("ErrorsForNode = %v, want the failure of generation 12 reported", errs)
	}
}
