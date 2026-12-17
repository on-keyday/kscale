package workload

import "errors"

// ErrStalePush is what Engine.ApplyAt returns for a push older than one it has
// already applied.
var ErrStalePush = errors.New("stale push")

// PushOrder places one ApplyContainers push in the order the control plane sent
// them. Pushes compare by Conn, then by Gen:
//
//   - Conn numbers the agent's connections to the control plane, from 1 upward.
//     The agent opens one connection at a time, so every push on a later
//     connection was sent after every push on an earlier one. A handler on a
//     connection that is gone may still be waiting for the engine's lock.
//   - Gen is the control plane's desired-state generation the push carries
//     (desiredstate.NextGeneration). One connection is one control-plane
//     process, whose generations only increase. A new process may start below
//     the last process's generations when its wall clock stepped back; Conn
//     keeps that from locking the node out, as its pushes come on a new
//     connection.
//
// Gen 0 is what a control plane that predates the field sends on every push, so
// on its connections every push compares equal and they apply in the order they
// take the lock, as before. A control plane that sends generations sends 0 only
// before its stores have one, so a 0 after a higher generation on the same
// connection is older.
type PushOrder struct {
	Conn uint64
	Gen  uint64
}

// before reports whether o was sent before last.
func (o PushOrder) before(last PushOrder) bool {
	if o.Conn != last.Conn {
		return o.Conn < last.Conn
	}
	return o.Gen < last.Gen
}
