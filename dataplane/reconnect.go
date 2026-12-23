package dataplane

import (
	"time"

	"github.com/on-keyday/kscale/ca"
)

const (
	// reconnectDelay is the wait before the next attempt when the last one says nothing
	// against trying again soon: the control plane did not answer, or cannot serve now.
	reconnectDelay = 5 * time.Second
	// refusedDelayMax caps the wait after refusals that trying again does not change. It is
	// also how long the agent may take to notice that the operator fixed the cause (a new
	// token in DataDir, with the refused certificate there set aside; the name revoked):
	// no restart is needed.
	refusedDelayMax = 2 * time.Minute
)

// reconnectBackoff decides how long Run waits before its next attempt.
type reconnectBackoff struct {
	refused int // consecutive refusals that a retry does not change
}

// next returns the wait after an attempt that ended with err. It doubles from reconnectDelay
// to refusedDelayMax while the control plane, verified as such, keeps refusing this node's
// token, certificate or configuration. Anything else, an unverified refusal included, waits
// reconnectDelay and starts the doubling over, so nobody but the control plane can slow the
// node down. It never gives up.
func (b *reconnectBackoff) next(err error) time.Duration {
	switch ca.RejectClassOf(err) {
	case ca.RejectCredential, ca.RejectConfig:
	default:
		b.refused = 0
		return reconnectDelay
	}
	d := reconnectDelay
	for i := 0; i < b.refused && d < refusedDelayMax; i++ {
		d *= 2
	}
	b.refused++
	return min(d, refusedDelayMax)
}
