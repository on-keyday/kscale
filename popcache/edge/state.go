package edge

import (
	"bytes"
	"container/list"
	"context"
	"encoding/binary"
	"math/rand/v2"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tetratelabs/wazero/api"
)

// State that outlives a request ("kscale.state"): a small key-value store per
// registered module, in this process's memory. Each request runs on an instance
// of its own, so this is the only place where a module can remember one request
// when it answers the next.
//
// It is best effort by design: another node does not see it, a restart of
// popcache and unregistering the module clear it, and entries are evicted. A
// module must have an answer for a key that is not there. Registering the module
// again (a new binary or spec under the same id) keeps it; that is also what a
// node sees of a module deleted and another created under its id while the node
// was not connected. A request in flight when its module is unregistered goes on
// with the store it started with, which nothing else sees any more.
//
// Keys and values come from whoever sends requests: the host never acts on them.

// stateLimits bounds one module's store. Sizes are charged sizes (see
// stateEntryOverhead), so the byte limits bound the number of entries too.
type stateLimits struct {
	maxKey         int
	maxValue       int
	maxBytes       int64 // of a module's store
	maxClientBytes int64 // of those, by one client (ClientKey); at least one entry of the maximum size
	defaultTTL     time.Duration
	maxTTL         time.Duration
}

var defaultStateLimits = stateLimits{
	maxKey:         256,
	maxValue:       32 << 10,
	maxBytes:       4 << 20,
	maxClientBytes: 256 << 10,
	defaultTTL:     time.Hour,
	maxTTL:         7 * 24 * time.Hour,
}

const (
	// stateEntryOverhead is charged per entry for what Go allocates around the key
	// and the value: the entry, two list elements, two map slots and, at worst, a
	// stateClient of its own. An estimate, like the HTTP cache's.
	stateEntryOverhead = 384
	// minStateOut is the size of the longest answer to a write: the fixed fields of
	// StateResponse and an 8-byte value. A smaller out buffer is refused before
	// anything is done, so a write is never done without the module learning it.
	minStateOut = 1 + 8 + 4 + 8
)

// StateStats is the use of all modules' state on this node.
type StateStats struct {
	Entries int
	Bytes   int64 // charged size
	// Evictions counts entries removed before their expiry to stay within a limit.
	Evictions uint64
	// TooLarge counts operations refused because the key or value is over the limit.
	TooLarge uint64
}

// stateCounters are the node's totals: they do not go back when a module's
// store is dropped.
type stateCounters struct {
	evictions atomic.Uint64
	tooLarge  atomic.Uint64
}

type stateEntry struct {
	key     string
	value   []byte // never changed in place: a reader uses it after the lock is released
	version uint64
	expires time.Time
	client  *stateClient
	inAll   *list.Element
	inOwn   *list.Element
}

func (e *stateEntry) size() int64 {
	return stateEntryOverhead + int64(len(e.key)) + int64(len(e.value))
}

// stateClient is what the entries last written for one client add up to.
type stateClient struct {
	addr    netip.Prefix
	entries list.List // front = most recently used
	bytes   int64
}

// moduleState is one module's store. When it is full the least recently used
// entry makes room, and an entry counts against the client whose request wrote it
// last: a client that makes up key after key first runs into its own limit and
// evicts its own entries. Among those are keys shared by several clients if it was
// the last to write them, so a client can make a shared counter start again.
type moduleState struct {
	lim      stateLimits
	counters *stateCounters
	now      func() time.Time

	mu          sync.Mutex
	items       map[string]*stateEntry
	all         list.List // front = most recently used
	clients     map[netip.Prefix]*stateClient
	bytes       int64
	lastVersion uint64 // over all keys, so a key deleted and written again gets a new one
}

func newModuleState(lim stateLimits, counters *stateCounters) *moduleState {
	return &moduleState{
		lim:      lim,
		counters: counters,
		now:      time.Now,
		items:    make(map[string]*stateEntry),
		clients:  make(map[netip.Prefix]*stateClient),
		// Not 0: a version that a module handed out (in a cookie, say) must not fit
		// another value after a restart or on another node.
		lastVersion: rand.Uint64(),
	}
}

// do carries out one operation for a request of client. req may alias the
// module's memory; what is kept is copied.
func (s *moduleState) do(req *StateRequest, client netip.Prefix) *StateResponse {
	if req.Op > StateOp_Delete || req.Cond > StateCond_Version {
		return &StateResponse{Result: StateResult_Unsupported}
	}
	if len(req.Key.Data) > s.lim.maxKey || (req.Op == StateOp_Set && len(req.Value) > s.lim.maxValue) {
		s.counters.tooLarge.Add(1)
		return &StateResponse{Result: StateResult_TooLarge}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	e := s.items[string(req.Key.Data)]
	if e != nil && !now.Before(e.expires) {
		s.remove(e)
		e = nil
	}
	if e != nil { // a refused write is a use too: "only if absent" asks for the key
		s.all.MoveToFront(e.inAll)
		e.client.entries.MoveToFront(e.inOwn)
	}

	if req.Op == StateOp_Get {
		if e == nil {
			return &StateResponse{Result: StateResult_NotFound}
		}
		return stateOK(e.version, e.value)
	}

	switch {
	case req.Cond == StateCond_Absent && e != nil,
		req.Cond == StateCond_Version && (e == nil || e.version != req.Version):
		return &StateResponse{Result: StateResult_Conflict}
	}

	var value, answer []byte
	switch req.Op {
	case StateOp_Delete:
		if e == nil {
			return &StateResponse{Result: StateResult_NotFound}
		}
		s.remove(e)
		return stateOK(0, nil)
	case StateOp_Set:
		value = bytes.Clone(req.Value)
	case StateOp_Add:
		var n uint64
		if e != nil {
			if len(e.value) != 8 {
				return &StateResponse{Result: StateResult_NotNumber}
			}
			n = binary.LittleEndian.Uint64(e.value)
		}
		value = binary.LittleEndian.AppendUint64(nil, n+req.Delta)
		answer = value
	}

	ttl := time.Duration(req.TtlMs) * time.Millisecond
	if ttl == 0 {
		ttl = s.lim.defaultTTL
	}
	expires := now.Add(min(ttl, s.lim.maxTTL))
	key := ""
	if e != nil {
		if req.KeepExpiry() {
			expires = e.expires
		}
		key = e.key
		s.remove(e)
	} else {
		key = string(req.Key.Data)
	}
	return stateOK(s.insert(key, value, expires, client, now), answer)
}

func stateOK(version uint64, value []byte) *StateResponse {
	r := &StateResponse{Result: StateResult_Ok, Version: version}
	r.SetValue(value) // far below its u32 length
	return r
}

// insert stores a new entry, makes room for it and returns its version. The
// caller holds s.mu.
func (s *moduleState) insert(key string, value []byte, expires time.Time, client netip.Prefix, now time.Time) uint64 {
	c := s.clients[client]
	if c == nil {
		c = &stateClient{addr: client}
		s.clients[client] = c
	}
	s.lastVersion++
	e := &stateEntry{key: key, value: value, version: s.lastVersion, expires: expires, client: c}
	s.items[key] = e
	e.inAll = s.all.PushFront(e)
	e.inOwn = c.entries.PushFront(e)
	s.bytes += e.size()
	c.bytes += e.size()
	// The new entry is at the front of both lists and fits either limit alone, so
	// it is never the one that goes.
	for c.bytes > s.lim.maxClientBytes {
		s.evict(c.entries.Back(), now)
	}
	for s.bytes > s.lim.maxBytes {
		s.evict(s.all.Back(), now)
	}
	return e.version
}

func (s *moduleState) evict(el *list.Element, now time.Time) {
	e := el.Value.(*stateEntry)
	if now.Before(e.expires) {
		s.counters.evictions.Add(1)
	}
	s.remove(e)
}

func (s *moduleState) remove(e *stateEntry) {
	delete(s.items, e.key)
	s.all.Remove(e.inAll)
	e.client.entries.Remove(e.inOwn)
	s.bytes -= e.size()
	e.client.bytes -= e.size()
	if e.client.entries.Len() == 0 {
		delete(s.clients, e.client.addr)
	}
}

// sweep removes the expired entries and returns what is left.
func (s *moduleState) sweep() (entries int, bytes int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	for el := s.all.Front(); el != nil; {
		e := el.Value.(*stateEntry)
		el = el.Next()
		if !now.Before(e.expires) {
			s.remove(e)
		}
	}
	return len(s.items), s.bytes
}

// SweepState removes the expired entries of every module's state and returns
// what is in use.
func (r *edgeComputing) SweepState() StateStats {
	st := StateStats{
		Evictions: r.routing.stateCounters.evictions.Load(),
		TooLarge:  r.routing.stateCounters.tooLarge.Load(),
	}
	for _, s := range r.routing.states() {
		entries, bytes := s.sweep()
		st.Entries += entries
		st.Bytes += bytes
	}
	return st
}

// ClientKey is who something a client makes this node hold counts against: an
// IPv4 address, or an IPv6 /64, which one host has to itself.
func ClientKey(a netip.Addr) netip.Prefix {
	a, bits := a.Unmap(), 64
	if a.Is4() {
		bits = 32
	}
	p, _ := a.Prefix(bits)
	return p
}

// hostState is the "kscale.state" host function (request_info.bgn describes the
// convention). It works in every hook, on_stream included.
func (r *edgeComputing) hostState(c context.Context, mod api.Module, reqPtr, reqSize, outPtr, outSize uint32) uint32 {
	h, ok := r.handleFromCtx(c)
	if !ok {
		return 0
	}
	var state *moduleState
	var client netip.Prefix
	h.withLock(func(h *HandleContext) error {
		state = h.state
		if h.req != nil {
			if a, ok := addressToAddr(&h.req.Remote.Addr); ok {
				client = ClientKey(a)
			}
		}
		return nil
	})
	if state == nil { // unregistered while this request started
		return 0
	}
	if _, ok := mod.Memory().Read(outPtr, outSize); !ok || outSize < minStateOut {
		r.logger.Error("state: bad output buffer", "ptr", outPtr, "size", outSize)
		return 0
	}
	in, ok := mod.Memory().Read(reqPtr, reqSize)
	if !ok {
		r.logger.Error("state: failed to read request buffer", "ptr", reqPtr, "size", reqSize)
		return 0
	}
	req := &StateRequest{}
	if err := req.DecodeExact(in); err != nil {
		r.logger.Error("state: failed to decode request", "error", err)
		return 0
	}
	resp, err := state.do(req, client).Append(nil)
	if err != nil {
		r.logger.Error("state: failed to encode response", "error", err)
		return 0
	}
	return writeBody(mod, outPtr, outSize, resp)
}
