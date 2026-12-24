package service

import (
	"context"
	"errors"
	"fmt"

	"github.com/on-keyday/kscale/access/audit"
	"github.com/on-keyday/kscale/desiredstate"
	"github.com/on-keyday/kscale/peer"
)

// startChange records that an authorized operation is about to run. Should the process die
// in it, this record is all that names its caller. From here on the operation counts as
// failed until Inner returns.
func startChange(ctx context.Context, a audit.Audit, change *audit.ChangeRecord) {
	if p := peer.GetPeer(ctx); p != nil {
		change.Caller = p.CommonName()
	}
	started := *change
	started.Outcome = audit.ChangeStarted
	a.RecordChange(&started)
	change.Outcome = audit.ChangeFailed
}

// recordChange completes the record of a mutating operation that has ended with err
// and hands it to a. The generated gates defer it, so an operation that panics is
// recorded too (as failed, with no error: Outcome is still what the gate set before
// it called Inner).
func recordChange(ctx context.Context, a audit.Audit, change *audit.ChangeRecord, err error) {
	if p := peer.GetPeer(ctx); p != nil {
		change.Caller = p.CommonName()
	}
	change.Err = err
	a.RecordChange(change)
}

// changeOutcome is the outcome of an authorized operation that returned err.
func changeOutcome(err error) audit.ChangeOutcome {
	switch {
	case err == nil:
		return audit.ChangeAllowed
	case desiredstate.IsConflict(err):
		return audit.ChangeConflict
	default:
		return audit.ChangeFailed
	}
}

// errNoPrecondition refuses a conditional RPC (ApplyIf, ...) that states no condition:
// the caller meant to state one, so an unconditional write is not what it asked for.
var errNoPrecondition = errors.New("a conditional write needs a precondition (expect_*)")

// storedAnyway is err of a conditional write that took effect in the store all the same,
// as when its push to a node failed. It names the new revision: repeated with the same
// expect_revision, the write would conflict with itself.
func storedAnyway(err error, revision uint64) error {
	if revision == 0 {
		return err
	}
	return fmt.Errorf("%w (the declaration is now at revision %d: expect that one to write again)", err, revision)
}
