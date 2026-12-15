package reconcile

import (
	"fmt"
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

// Record stores the outcome of pushing generation gen of resource's config to node
// (err == nil means OK). now is passed in so callers can stamp a real time (the
// generated reconcile loops pass time.Now()). An outcome older than the one already
// recorded (a lower generation) is dropped: a push that read an older desired state
// and finished late must not overwrite the result of a newer one.
func (s *Status) Record(resource, node string, gen uint64, now time.Time, err error) {
	e := Entry{OK: err == nil, Time: now, Generation: gen}
	if err != nil {
		e.Message = err.Error()
	}
	k := statusKey{resource, node}
	s.mu.Lock()
	if cur, ok := s.m[k]; !ok || gen >= cur.Generation {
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
		s.m[k] = Entry{Time: time.Now(), Message: err.Error(), Generation: gen, Unconfirmed: true}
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

// ClearNode drops all status entries for a node — called when it disconnects, so its
// last (now stale) reconcile results don't linger in ResourceError / ErrorsForNode.
func (s *Status) ClearNode(node string) {
	s.mu.Lock()
	for k := range s.m {
		if k.node == node {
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
		if k.node == node && !e.OK && k.resource != except {
			out = append(out, k.resource+": "+e.Message)
		}
	}
	sort.Strings(out)
	return out
}

// NodeError returns one (resource, node)'s current error, nil when its last push
// succeeded or was never attempted — per-node synchronous feedback for an
// operation that just changed that node's desired state.
func (s *Status) NodeError(resource, node string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e, ok := s.m[statusKey{resource, node}]; ok && !e.OK {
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
		if k.resource == resource && !e.OK && e.Generation >= gen {
			parts = append(parts, k.node+": "+e.Message)
		}
	}
	if len(parts) == 0 {
		return nil
	}
	sort.Strings(parts)
	return fmt.Errorf("push failed on %d node(s): %s", len(parts), strings.Join(parts, "; "))
}
