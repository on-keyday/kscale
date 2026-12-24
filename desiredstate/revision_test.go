package desiredstate

import (
	"errors"
	"fmt"
	"testing"

	"github.com/on-keyday/kscale/rpc"
	framewire "github.com/on-keyday/kscale/rpc/wire"
)

func TestCheckPrecondition(t *testing.T) {
	for _, c := range []struct {
		name           string
		exists         bool
		current        uint64
		expectRevision uint64
		expectAbsent   bool
		conflict       bool
	}{
		{"unconditional, absent", false, 0, 0, false, false},
		{"unconditional, present", true, 5, 0, false, false},
		{"revision matches", true, 5, 5, false, false},
		{"revision stale", true, 6, 5, false, true},
		{"revision on absent", false, 0, 5, false, true},
		{"create, absent", false, 0, 0, true, false},
		{"create, present", true, 5, 0, true, true},
	} {
		err := CheckPrecondition("r", "k", c.exists, c.current, c.expectRevision, c.expectAbsent)
		if got := IsConflict(err); got != c.conflict || (!c.conflict && err != nil) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	if err := CheckPrecondition("r", "k", false, 0, 5, true); err == nil || IsConflict(err) {
		t.Errorf("both preconditions: %v, want an argument error", err)
	}
}

// A conflict that crossed the RPC (the server writes err.Error() under
// RPCStatus_Unknown) is still recognized; other RPC errors are not.
func TestIsConflictOverRPC(t *testing.T) {
	ce := CheckPrecondition("agent_memory", "agent/a", true, 7, 5, false)
	remote := fmt.Errorf("put: %w", &rpc.RPCError{Status: framewire.RPCStatus_Unknown, Message: ce.Error()})
	if !IsConflict(remote) {
		t.Fatalf("remote conflict %v not recognized", remote)
	}
	other := &rpc.RPCError{Status: framewire.RPCStatus_Unknown, Message: "permission denied: conflict: x"}
	if IsConflict(other) {
		t.Fatalf("%v read as a conflict", other)
	}
	if err := error(&rpc.RPCError{Status: framewire.RPCStatus_Internal, Message: ce.Error()}); IsConflict(err) {
		t.Fatalf("%v read as a conflict", err)
	}
	if IsConflict(errors.New(ce.Error())) {
		t.Fatal("a local error that merely reads like a conflict was taken for one")
	}
}

func TestRevisions(t *testing.T) {
	far := NextRevision(0) + 1<<40
	if g := RestoredRevision(0, far); g <= far {
		t.Fatalf("RestoredRevision(0, %d) = %d", far, g)
	}
	if g := RestoredRevision(far, 1); g <= far {
		t.Fatalf("RestoredRevision(%d, 1) = %d", far, g)
	}
	// Exactly representable as a float64 (JSON numbers in jq / JavaScript).
	if r := NextRevision(0); r >= 1<<53 || uint64(float64(r)) != r {
		t.Fatalf("revision %d is not a safe JSON integer", r)
	}
}
