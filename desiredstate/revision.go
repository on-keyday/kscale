package desiredstate

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/on-keyday/kscale/rpc"
	framewire "github.com/on-keyday/kscale/rpc/wire"
)

// Object revisions and write preconditions of the generated declarative stores.
//
// Every object a generated store holds carries a revision, issued by the store
// (NextRevision) at the object's last write — etcd's mod_revision. get/list/apply
// return it; apply and delete take an optional precondition on it, checked under the
// store's lock after the ABAC gate:
//
//   - expect_revision = R (R != 0): the object must exist at revision R (If-Match).
//   - expect_absent: the object must not exist (If-None-Match: *), i.e. create.
//   - neither: unconditional, last writer wins (yaml apply, reconcile tooling).
//
// A failed precondition changes nothing and returns a *ConflictError. The revision is
// never 0 for a stored object, so 0 can mean "no precondition".
//
// A client sends a write with a precondition by an RPC of its own (ApplyIf, DeleteIf):
// a control plane from before preconditions does not have it, and so refuses the write
// instead of ignoring the condition. See ConditionalWriteError.

// ErrConflict matches (errors.Is) every *ConflictError.
var ErrConflict = errors.New("conflict")

// ConflictPrefix starts the message of every conflict. The RPC frame
// (rpc/wire/frame.bgn RPCStatus) has no conflict status yet, so a conflict crosses
// the wire as RPCStatus_Unknown, the status of every handler's error, with this prefix,
// and IsConflict recognizes it there.
const ConflictPrefix = "conflict: "

// ConflictError is a write whose precondition did not hold.
type ConflictError struct {
	Resource string // e.g. agent_memory
	Key      string
	Exists   bool   // the object existed when checked
	Current  uint64 // its revision (when Exists)
	// What the writer expected: ExpectAbsent, or ExpectRevision.
	ExpectAbsent   bool
	ExpectRevision uint64
}

func (e *ConflictError) Error() string {
	var cur string
	if e.Exists {
		cur = fmt.Sprintf("is at revision %d", e.Current)
	} else {
		cur = "does not exist"
	}
	var want string
	if e.ExpectAbsent {
		want = "expected it absent"
	} else {
		want = fmt.Sprintf("expected revision %d", e.ExpectRevision)
	}
	return fmt.Sprintf("%s%s %q %s, %s: re-read and retry", ConflictPrefix, e.Resource, e.Key, cur, want)
}

func (e *ConflictError) Is(target error) bool { return target == ErrConflict }

// CheckPrecondition checks a write's precondition against the object's current state
// (exists, and its revision current). It returns nil when the write may proceed, a
// *ConflictError when the precondition does not hold, or an argument error when
// expectAbsent and expectRevision are both given.
func CheckPrecondition(resource string, key any, exists bool, current, expectRevision uint64, expectAbsent bool) error {
	if expectAbsent && expectRevision != 0 {
		return fmt.Errorf("%s %q: expect_absent and expect_revision are exclusive", resource, fmt.Sprint(key))
	}
	ok := true
	switch {
	case expectAbsent:
		ok = !exists
	case expectRevision != 0:
		ok = exists && current == expectRevision
	}
	if ok {
		return nil
	}
	return &ConflictError{
		Resource: resource, Key: fmt.Sprint(key), Exists: exists, Current: current,
		ExpectAbsent: expectAbsent, ExpectRevision: expectRevision,
	}
}

// IsConflict reports whether err is a failed write precondition: a *ConflictError
// in-process, or the same carried back by an RPC.
func IsConflict(err error) bool {
	if errors.Is(err, ErrConflict) {
		return true
	}
	var rpcErr *rpc.RPCError
	return errors.As(err, &rpcErr) && rpcErr.Status == framewire.RPCStatus_Unknown &&
		strings.HasPrefix(rpcErr.Message, ConflictPrefix)
}

// ErrNoPreconditions matches the error of a conditional write to a control plane without
// the RPC for it (or, for a client that saw no revision, without revisions). Nothing was
// written. It may check preconditions all the same: the first ones did, by Apply and
// Delete, but no client can tell them from those that ignore the condition.
var ErrNoPreconditions = errors.New("the control plane is older than this client and may ignore the condition of this write (expect_*), so nothing was written; update the control plane first")

// ConditionalWriteError gives the error of a conditional write's RPC (ApplyIf, DeleteIf)
// its meaning: Unimplemented becomes ErrNoPreconditions; any other, and nil, stay.
func ConditionalWriteError(err error) error {
	var rpcErr *rpc.RPCError
	if errors.As(err, &rpcErr) && rpcErr.Status == framewire.RPCStatus_Unimplemented {
		return fmt.Errorf("%w (%w)", ErrNoPreconditions, err)
	}
	return err
}

// NextRevision returns the revision a store issues next, given the last one:
// max(prev+1, wall clock in µs). Strictly increasing within a process; across a CP
// restart the wall clock carries it past revisions issued after the last snapshot
// write and lost in a crash (the snapshot is written on a ticker), unless the clock
// stepped back across the restart. Microseconds, not NextGeneration's nanoseconds, so
// a revision stays below 2^53 (until the 23rd century) and survives a JSON consumer
// that reads numbers as float64 (jq, JavaScript) — a rounded revision fed back as
// expect_revision would only ever conflict.
func NextRevision(prev uint64) uint64 {
	now := uint64(time.Now().UnixMicro())
	if now > prev {
		return now
	}
	return prev + 1
}

// RestoredRevision returns the last revision a store continues from after restoring
// a snapshot whose highest object revision is maxRevision: past both what this
// process already issued (prev) and every restored revision, so a revision is never
// issued twice even when the wall clock stepped back across the restart.
func RestoredRevision(prev, maxRevision uint64) uint64 {
	if maxRevision > prev {
		prev = maxRevision
	}
	return NextRevision(prev)
}
