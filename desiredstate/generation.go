package desiredstate

import "time"

// NextGeneration returns the generation a declarative store assigns to its next
// desired-state change, given the current one. A store bumps it under its own lock in
// the same critical section as the change, so a generation names exactly the set of
// changes made up to it (the role metadata.generation plays in Kubernetes).
//
// The value is max(prev+1, wall clock in ns): strictly increasing within a process, and
// increasing across a CP restart as long as the wall clock at restart is past the last
// generation issued — which holds unless the clock steps backwards across the restart,
// because generations only run ahead of the clock by one per change made within the
// same nanosecond. It is not persisted: the desired-state file is written on a ticker,
// so a persisted value could lag the last generation pushed anyway.
func NextGeneration(prev uint64) uint64 {
	now := uint64(time.Now().UnixNano())
	if now > prev {
		return now
	}
	return prev + 1
}
