package reconcile

import (
	"fmt"
	"sync"
	"time"

	"github.com/on-keyday/kscale/peer"
)

// pushWaitLimit bounds how long a caller of pushQueue.Push waits for an EARLIER push to
// the same node to finish before giving up on confirming its own. It bounds only the
// wait this queue adds: the caller's own push, once it starts, is not cut short.
const pushWaitLimit = 60 * time.Second

// pushQueue runs one resource's push to each node connection one at a time.
//
// Every push of a resource reads the desired state when it starts and sends the node
// that whole state, so two pushes to the same node running at once could deliver an
// older state after a newer one, and the node would keep the older one until the next
// change or reconnect. pushQueue rules that out: per connection, at most one push runs,
// and Push returns only after a push that STARTED after the call has finished, so the
// state that push sent includes every change made before the call. Calls that arrive
// while a push runs share the next one (the client-go workqueue rule: a key is never
// processed by two workers at once, and a key re-added while in process is processed
// once more afterwards).
//
// All callers of one queue run the same push function — a caller may return on a push
// another caller ran — so the function must push the node its WHOLE desired state.
//
// The key is the connection (*peer.Peer), not the node name: a node that reconnects
// gets a new connection, and its first push must not wait behind one still stuck on
// the connection it replaced.
type pushQueue struct {
	resource string
	status   *Status
	gen      func() uint64
	push     func(dpType string, p *peer.Peer)
	limit    time.Duration // pushWaitLimit; a test sets its own before the first Push

	mu    sync.Mutex
	slots map[*peer.Peer]*pushSlot
}

type pushSlot struct {
	running  bool
	started  uint64        // pushes started on this connection
	finished uint64        // pushes finished; pushes finish in the order they start
	refs     int           // callers inside do; the slot is dropped at 0
	changed  chan struct{} // closed (and replaced) when a push finishes
	// owed: a caller gave up waiting behind the running push, so one more push must
	// start when it finishes (owedType is the dp type to pass it).
	owed     bool
	owedType string
}

// newPushQueue builds the queue for resource. gen is the store's current generation;
// push sends one node its whole desired state and records the outcome in status.
func newPushQueue(resource string, status *Status, gen func() uint64, push func(dpType string, p *peer.Peer)) *pushQueue {
	return &pushQueue{resource: resource, status: status, gen: gen, push: push, limit: pushWaitLimit, slots: map[*peer.Peer]*pushSlot{}}
}

// Push makes sure a push to p that starts after this call runs, and waits for it to
// finish. If an EARLIER push to p is still running after pushWaitLimit, Push marks p's
// status not confirmed at the current generation and returns; the push it owes is then
// started as soon as the earlier one finishes (one push however many callers gave up).
func (q *pushQueue) Push(dpType string, p *peer.Peer) { q.do(dpType, p, q.limit) }

// do is Push's core. limit <= 0 waits without a limit.
func (q *pushQueue) do(dpType string, p *peer.Peer, limit time.Duration) {
	var deadline <-chan time.Time
	if limit > 0 {
		t := time.NewTimer(limit)
		defer t.Stop()
		deadline = t.C
	}
	q.mu.Lock()
	sl := q.slots[p]
	if sl == nil {
		sl = &pushSlot{changed: make(chan struct{})}
		q.slots[p] = sl
	}
	sl.refs++
	// The push numbered started+1 is the first to start after this call: when one is
	// running now it may have read the state before this call's change.
	target := sl.started + 1
	for sl.finished < target {
		if !sl.running {
			sl.running = true
			sl.started++
			q.mu.Unlock()
			q.run(sl, dpType, p)
			q.mu.Lock()
			continue
		}
		ch := sl.changed
		q.mu.Unlock()
		select {
		case <-ch:
			q.mu.Lock()
			continue
		case <-deadline:
		}
		q.mu.Lock()
		deadline = nil // fired; wait without a limit from here on
		if sl.started < target {
			// Still behind the earlier push. Once a push numbered target or later has
			// started, it carries this call's change: keep waiting for it instead.
			sl.owed, sl.owedType = true, dpType
			q.status.recordUnconfirmed(q.resource, p.CommonName(), q.gen(),
				fmt.Errorf("push not confirmed within %s: an earlier push to this node is still running", limit))
			break
		}
	}
	sl.refs--
	if sl.refs == 0 {
		delete(q.slots, p)
	}
	q.mu.Unlock()
}

// run runs one push and marks it finished even if the push panics, so the callers
// waiting on it are released. A "not confirmed" mark the push did not replace (it
// recorded nothing: the node is no longer a target) is cleared, since the push read a
// state at least as new as the mark.
func (q *pushQueue) run(sl *pushSlot, dpType string, p *peer.Peer) {
	gen := q.gen()
	defer func() {
		q.status.settleUnconfirmed(q.resource, p.CommonName(), gen)
		q.mu.Lock()
		sl.running = false
		sl.finished++
		close(sl.changed)
		sl.changed = make(chan struct{})
		if sl.owed {
			// If the slot is dropped before the goroutine looks it up, it makes a fresh
			// one; that is safe because a slot is dropped only when no push to p runs.
			sl.owed = false
			go q.do(sl.owedType, p, 0)
		}
		q.mu.Unlock()
	}()
	q.push(dpType, p)
}
