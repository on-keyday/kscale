package service

import (
	"context"

	"github.com/on-keyday/kscale/access/audit"
	"github.com/on-keyday/kscale/desiredstate"
	"github.com/on-keyday/kscale/peer"
)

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
