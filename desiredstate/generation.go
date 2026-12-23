package desiredstate

import (
	"sync/atomic"
	"time"
)

// lastGeneration is the highest generation this process has issued, for any store.
var lastGeneration atomic.Uint64

// NextGeneration returns the generation a declarative store assigns to its next
// desired-state change, given the current one. A store bumps it under its own lock in
// the same critical section as the change, so a generation names exactly the set of
// changes made up to it (the role metadata.generation plays in Kubernetes).
//
// It is above every generation issued before it in this process, for any store: a push
// made from two stores carries the larger of their generations, which must move with a
// change of either, also after the wall clock stepped back.
//
// The value is the wall clock in ns, or one more than the last if that is not above it:
// increasing across a CP restart as long as the wall clock at restart is past the last
// generation issued — which holds unless the clock steps backwards across the restart,
// because generations only run ahead of the clock by one per change made within the
// same nanosecond. It is not persisted: the desired-state file is written on a ticker,
// so a persisted value could lag the last generation pushed anyway.
func NextGeneration(prev uint64) uint64 {
	return nextGeneration(prev, uint64(time.Now().UnixNano()))
}

func nextGeneration(prev, now uint64) uint64 {
	for {
		last := lastGeneration.Load()
		next := max(now, prev+1, last+1)
		if lastGeneration.CompareAndSwap(last, next) {
			return next
		}
	}
}
