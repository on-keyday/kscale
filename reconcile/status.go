package reconcile

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

// Status records the outcome of the LAST reconcile push of each declarative resource to
// each node. The reconcile loops (and the synchronous apply path) write to it; the `node`
// resource surfaces it (get/list), apply reads it back for immediate feedback, and
// `node start` gates on it. Without this, a failed push was only ever logged — invisible
// to the operator, who'd then start a misconfigured node none the wiser.
type Status struct {
	mu sync.Mutex
	m  map[statusKey]Entry
	// withheld: per (resource, node), the items the last push left out on
	// purpose, and why. Not push failures: the rest of the node's set went out.
	withheld map[statusKey]withheldEntry
}

type withheldEntry struct {
	gen   uint64
	items map[string]string // item name -> reason
}

type statusKey struct{ resource, node string }

// Entry is the last push outcome for one (resource, node).
type Entry struct {
	OK      bool
	Message string // the error, when !OK
	Time    time.Time
	// Generation is the desired-state generation the push sent: the resource's
	// generation read before the push read its desired state, so the state sent
	// includes every change up to it. 0 for a writer that does not track generations.
	Generation uint64
	// Unconfirmed marks an entry that is not a push outcome: a push of Generation
	// was queued behind a slow earlier push and its result was not known in time.
	Unconfirmed bool
	// Pending marks an entry that is not a push outcome either: a change of
	// Generation targets the node, and no push of it (or of a later one) has
	// recorded an outcome yet — the node was not connected, or its push had not
	// finished, when the apply looked (Delivery). The node gets the change when
	// it connects. Not an error: ErrorsForNode, NodeError and ResourceError skip it.
	Pending bool
	// undelivered: this entry replaced a Pending one without a successful push
	// (the push failed, or was not confirmed), so the node still lacks the
	// change. ClearNode turns it back into Pending instead of dropping it.
	undelivered bool
	// failedItems are the items of the push that failed, if it told (ItemsError): the
	// others were delivered.
	failedItems []string
}

// ItemsError is a push's error that is about some of its items only.
type ItemsError struct {
	Msg   string
	Items []string
}

func (e *ItemsError) Error() string { return e.Msg }

// ItemFailed reports whether the last push of resource to node failed for item, or may
// have: an error that does not name its items counts for each.
func (s *Status) ItemFailed(resource, node, item string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.m[statusKey{resource, node}]
	return ok && !e.OK && !e.Pending && (e.failedItems == nil || slices.Contains(e.failedItems, item))
}

func NewStatus() *Status {
	return &Status{m: map[statusKey]Entry{}, withheld: map[statusKey]withheldEntry{}}
}

// SetWithheld records the items of resource that the push of generation gen to
// node left out on purpose, item name -> reason (empty: none). It replaces what
// an older push recorded; an older push finishing late is dropped, as in Record.
// Unlike a failure, it does not put the node's resource in error: an apply of
// an unrelated item is not answered with it (see Withheld).
func (s *Status) SetWithheld(resource, node string, gen uint64, items map[string]string) {
	k := statusKey{resource, node}
	s.mu.Lock()
	defer s.mu.Unlock()
	if cur, ok := s.withheld[k]; ok && gen < cur.gen {
		return
	}
	s.withheld[k] = withheldEntry{gen: gen, items: items}
}

// Withheld returns "<node>: <reason>" for every node whose last push of
// resource left item out, sorted.
func (s *Status) Withheld(resource, item string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for k, e := range s.withheld {
		if reason, ok := e.items[item]; ok && k.resource == resource {
			out = append(out, k.node+": "+reason)
		}
	}
	sort.Strings(out)
	return out
}

// WithheldOn returns the reasons node's last push of resource left something out,
// by item. Not to be modified.
func (s *Status) WithheldOn(resource, node string) map[string]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.withheld[statusKey{resource, node}].items
}

// Record stores the outcome of pushing generation gen of resource's config to node
// (err == nil means OK). now is passed in so callers can stamp a real time (the
// generated reconcile loops pass time.Now()). An outcome older than the one already
// recorded (a lower generation) is dropped: a push that read an older desired state
// and finished late must not overwrite the result of a newer one.
func (s *Status) Record(resource, node string, gen uint64, now time.Time, err error) {
	e := Entry{OK: err == nil, Time: now, Generation: gen}
	if err != nil {
		e.Message = err.Error()
		var items *ItemsError
		if errors.As(err, &items) {
			e.failedItems = items.Items
		}
	}
	k := statusKey{resource, node}
	s.mu.Lock()
	if cur, ok := s.m[k]; !ok || gen >= cur.Generation {
		e.undelivered = err != nil && (cur.Pending || cur.undelivered)
		s.m[k] = e
	}
	s.mu.Unlock()
}

// recordUnconfirmed marks (resource, node) as not confirmed at gen, unless an entry of
// gen or later is already recorded (that outcome already covers gen).
func (s *Status) recordUnconfirmed(resource, node string, gen uint64, err error) {
	k := statusKey{resource, node}
	s.mu.Lock()
	if cur, ok := s.m[k]; !ok || gen > cur.Generation {
		s.m[k] = Entry{Time: time.Now(), Message: err.Error(), Generation: gen, Unconfirmed: true, undelivered: cur.Pending || cur.undelivered}
	}
	s.mu.Unlock()
}

// settleUnconfirmed drops a "not confirmed" mark of generation gen or older: a push
// that read the state at gen or later has finished without recording an outcome.
func (s *Status) settleUnconfirmed(resource, node string, gen uint64) {
	k := statusKey{resource, node}
	s.mu.Lock()
	if cur, ok := s.m[k]; ok && cur.Unconfirmed && cur.Generation <= gen {
		delete(s.m, k)
	}
	s.mu.Unlock()
}

// Get returns the recorded outcome for one (resource, node).
func (s *Status) Get(resource, node string) (Entry, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.m[statusKey{resource, node}]
	return e, ok
}

// ClearFailureIfUnchanged records a successful push of generation gen (what Record(gen,
// nil) would record) for (resource, node), but only when the entry stored at that moment
// is still the failure the caller read — `was`, what its earlier Get returned: OK false,
// the same Generation and Message. It is the atomic form of a clear decided from a Get:
// the lookup and the swap happen under one lock, so an outcome some other writer recorded
// in between is left alone and the method reports false. Status is keyed by the node's CN
// while a resource's pushes are queued per connection, so a node that reconnects can have
// two of them running at once: the failure one connection recorded at the generation the
// other read is a different outcome from the one that other connection looked at, and it
// is not the stale leftover that clear was meant to drop. An OK entry, a newer generation
// than gen (Record's rule: that outcome is about a desired state the caller never read),
// or no entry at all is left as it is. Pending and not-confirmed marks count as failures
// to clear, as they do in the readers.
func (s *Status) ClearFailureIfUnchanged(resource, node string, gen uint64, was Entry) bool {
	if was.OK {
		return false // nothing to clear
	}
	k := statusKey{resource, node}
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, ok := s.m[k]
	if !ok || cur.OK || cur.Generation != was.Generation || cur.Message != was.Message || gen < cur.Generation {
		return false
	}
	s.m[k] = Entry{OK: true, Time: time.Now(), Generation: gen}
	return true
}

// clearUntargeted is for a push of generation gen that found nothing in the desired state
// for node: a failure recorded for an older state is about an entry that is gone, and would
// stay in ErrorsForNode and the node start gate with no later push to replace it.
func (s *Status) clearUntargeted(resource, node string, gen uint64) {
	if e, ok := s.Get(resource, node); ok && !e.OK {
		s.ClearFailureIfUnchanged(resource, node, gen, e)
	}
}

// ClearNode drops a node's push outcomes — called when it disconnects, so its last
// (now stale) reconcile results don't linger in ResourceError / ErrorsForNode. A
// Pending entry stays: it is about a change the node has yet to receive, which a
// disconnect does not deliver. So does a failure that replaced one (the node's
// push after it connected failed): it becomes Pending again.
func (s *Status) ClearNode(node string) {
	s.mu.Lock()
	for k, e := range s.m {
		switch {
		case k.node != node || e.Pending:
		case e.undelivered:
			s.m[k] = Entry{Time: e.Time, Generation: e.Generation, Pending: true}
		default:
			delete(s.m, k)
		}
	}
	for k := range s.withheld {
		if k.node == node {
			delete(s.withheld, k)
		}
	}
	s.mu.Unlock()
}

// ErrorsForNode returns "<resource>: <message>" for every resource currently in error on
// node (the last push failed), sorted. Empty when the node is clean.
func (s *Status) ErrorsForNode(node string) []string {
	return s.ErrorsForNodeExcept(node, "")
}

// ErrorsForNodeExcept is ErrorsForNode minus one resource's own entries — for a
// consumer that both writes status and gates on the OTHERS' status (node_run
// refuses to start a node whose config failed to reconcile, but must not block
// on its own previous start failure, which its backoff already handles).
func (s *Status) ErrorsForNodeExcept(node, except string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for k, e := range s.m {
		if k.node == node && !e.OK && !e.Pending && k.resource != except {
			out = append(out, k.resource+": "+e.Message)
		}
	}
	sort.Strings(out)
	return out
}

// PendingForNode returns the resources with a change node has not received yet
// (a Pending entry), sorted. Empty when nothing is pending.
func (s *Status) PendingForNode(node string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for k, e := range s.m {
		if k.node == node && e.Pending {
			out = append(out, k.resource)
		}
	}
	sort.Strings(out)
	return out
}

// Delivery splits the nodes a change of resource at generation gen targets, read
// right after the apply's synchronous push: pushed, whose push of gen or later
// succeeded; pending, with no outcome of gen or later — a declared node that is
// not connected, or one whose push has not finished. Each pending node gets a
// Pending entry (unless an outcome of gen or later is recorded by then), which
// the next push to it that records an outcome replaces. A node whose push of gen
// or later failed (or was not confirmed) is in neither: ResourceErrorSince
// reports it. Both lists are sorted.
func (s *Status) Delivery(resource string, gen uint64, targets []string) (pushed, pending []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, node := range targets {
		k := statusKey{resource, node}
		cur, ok := s.m[k]
		switch {
		case ok && !cur.Pending && cur.Generation >= gen:
			if cur.OK {
				pushed = append(pushed, node)
			}
		default:
			pending = append(pending, node)
			// An older outcome (or none) is replaced by a pending mark at gen; a
			// pending mark of gen or later already covers this change.
			if !ok || !cur.Pending || cur.Generation < gen {
				s.m[k] = Entry{Time: time.Now(), Generation: gen, Pending: true}
			}
		}
	}
	sort.Strings(pushed)
	sort.Strings(pending)
	return pushed, pending
}

// NodeError returns one (resource, node)'s current error, nil when its last push
// succeeded or was never attempted — per-node synchronous feedback for an
// operation that just changed that node's desired state.
func (s *Status) NodeError(resource, node string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e, ok := s.m[statusKey{resource, node}]; ok && !e.OK && !e.Pending {
		return fmt.Errorf("%s", e.Message)
	}
	return nil
}

// ResourceError combines the current per-node failures of one resource into a single
// error (nil when every node's last push of it succeeded).
func (s *Status) ResourceError(resource string) error {
	return s.ResourceErrorSince(resource, 0)
}

// ResourceErrorSince is ResourceError limited to outcomes of generation gen or later —
// the synchronous feedback of an apply whose change got generation gen. An older
// outcome is about a desired state the apply already replaced (or, on a node the
// current state no longer targets, one nothing pushes any more), so it is not the
// apply's result; an outcome of a later generation includes the apply's change.
func (s *Status) ResourceErrorSince(resource string, gen uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var parts []string
	for k, e := range s.m {
		if k.resource == resource && !e.OK && !e.Pending && e.Generation >= gen {
			parts = append(parts, k.node+": "+e.Message)
		}
	}
	if len(parts) == 0 {
		return nil
	}
	sort.Strings(parts)
	return fmt.Errorf("push failed on %d node(s): %s", len(parts), strings.Join(parts, "; "))
}
