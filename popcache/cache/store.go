package cache

import (
	"container/list"
	"hash/maphash"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

// entry is one stored response. Everything but freq is immutable once the entry
// is in the store, so a reader may use it after the store's lock is released.
type entry struct {
	key        string
	statusCode int
	// varyRequest holds only the request header fields the response's Vary names
	// (the fields a later request is compared against); the other request header
	// fields are not kept.
	varyRequest http.Header
	header      http.Header
	body        []byte
	storedAt    time.Time
	initialAge  time.Duration
	// freshUntil is storedAt + freshness lifetime - initialAge. The cache does
	// not revalidate, so an entry past it can never be served again.
	freshUntil time.Time
	size       int64

	// freq counts hits since the entry was inserted or last given a second
	// chance (saturating at maxFreq). A hit changes nothing else, so the lookup
	// takes only the store's read lock and the count is raised with no lock.
	freq atomic.Int32

	// guarded by store.mu
	inMain bool
	elem   *list.Element
}

const maxFreq = 3

func (e *entry) touch() {
	for {
		f := e.freq.Load()
		if f >= maxFreq || e.freq.CompareAndSwap(f, f+1) {
			return
		}
	}
}

// Sizes charged to the byte limit for what Go allocates around the payload.
// They are estimates: the limit bounds the charged size, and the process's
// memory for the cache stays within a small constant factor of it.
const (
	entryOverhead       = 256
	headerFieldOverhead = 64
)

func headerSize(h http.Header) int64 {
	var n int64
	for k, vs := range h {
		n += int64(len(k)) + headerFieldOverhead
		for _, v := range vs {
			n += int64(len(v)) + 16
		}
	}
	return n
}

func (e *entry) computeSize() int64 {
	return entryOverhead + int64(len(e.key)) + int64(len(e.body)) + headerSize(e.header) + headerSize(e.varyRequest)
}

// store is a byte-bounded map of entries evicted by S3-FIFO (Yang et al.,
// SOSP 2023): new entries enter a small FIFO queue; at its tail an entry that
// was hit since insertion moves to the main queue and any other is evicted,
// leaving only a hash of its key in the ghost queue; a key found in the ghost
// queue enters the main queue directly. At the main queue's tail an entry with
// hits is reinserted with one hit fewer and any other is evicted. A stream of
// keys requested once each therefore passes through the small queue only and
// cannot push out the entries in the main queue.
type store struct {
	mu          sync.RWMutex
	maxBytes    int64
	smallTarget int64
	items       map[string]*entry
	small       *list.List // front = newest
	main        *list.List
	smallBytes  int64
	mainBytes   int64

	// The ghost queue keeps seeded 64-bit hashes, not keys: the keys are chosen
	// by clients and can be long, the hashes cost a fixed size each. A collision
	// only sends one entry to the main queue early.
	seed     maphash.Seed
	ghost    map[uint64]*list.Element
	ghostQ   *list.List
	ghostMax int

	evictions atomic.Uint64
}

func newStore(maxBytes int64) *store {
	if maxBytes < 0 {
		maxBytes = 0
	}
	ghostMax := int(maxBytes / 4096)
	ghostMax = min(max(ghostMax, 1024), 1<<20)
	return &store{
		maxBytes:    maxBytes,
		smallTarget: maxBytes / 10,
		items:       make(map[string]*entry),
		small:       list.New(),
		main:        list.New(),
		seed:        maphash.MakeSeed(),
		ghost:       make(map[uint64]*list.Element),
		ghostQ:      list.New(),
		ghostMax:    ghostMax,
	}
}

// get returns the entry without recording a hit; the caller calls touch when it
// serves the entry.
func (s *store) get(key string) (*entry, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	e, ok := s.items[key]
	return e, ok
}

// set stores e, replacing any entry of the same key, and evicts until the
// stored size is within the limit. It reports false (and stores nothing) when e
// alone exceeds the limit.
//
// A replacement takes the old entry's place — its queue, its position in it and
// its hit count: a popular URL whose response is fetched again (it expired) is
// the same popular URL, and must not start again in the small queue.
func (s *store) set(e *entry, now time.Time) bool {
	e.size = e.computeSize()
	s.mu.Lock()
	defer s.mu.Unlock()
	if old, ok := s.items[e.key]; ok {
		if e.size > s.maxBytes {
			s.unlink(old)
			return false
		}
		e.freq.Store(old.freq.Load())
		e.inMain, e.elem = old.inMain, old.elem
		e.elem.Value = e
		old.elem = nil
		if e.inMain {
			s.mainBytes += e.size - old.size
		} else {
			s.smallBytes += e.size - old.size
		}
		s.items[e.key] = e
		s.evict(now)
		return true
	}
	if e.size > s.maxBytes {
		return false
	}
	h := maphash.String(s.seed, e.key)
	if g, ok := s.ghost[h]; ok {
		s.ghostQ.Remove(g)
		delete(s.ghost, h)
		e.inMain = true
		e.elem = s.main.PushFront(e)
		s.mainBytes += e.size
	} else {
		e.inMain = false
		e.elem = s.small.PushFront(e)
		s.smallBytes += e.size
	}
	s.items[e.key] = e
	s.evict(now)
	return true
}

// sweep deletes every entry that is no longer fresh and returns how many.
func (s *store) sweep(now time.Time) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, q := range []*list.List{s.small, s.main} {
		for el := q.Front(); el != nil; {
			next := el.Next()
			if e := el.Value.(*entry); !now.Before(e.freshUntil) {
				s.unlink(e)
				n++
			}
			el = next
		}
	}
	return n
}

func (s *store) stats() (entries int, bytes int64, evictions uint64) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.items), s.smallBytes + s.mainBytes, s.evictions.Load()
}

func (s *store) unlink(e *entry) {
	if e.inMain {
		s.main.Remove(e.elem)
		s.mainBytes -= e.size
	} else {
		s.small.Remove(e.elem)
		s.smallBytes -= e.size
	}
	e.elem = nil
	delete(s.items, e.key)
}

func (s *store) evict(now time.Time) {
	for s.smallBytes+s.mainBytes > s.maxBytes {
		// The small queue is drained when it is over its share, but never below
		// one entry while the main queue has something to give: otherwise an
		// entry larger than the small queue's share would be evicted by its own
		// insertion.
		if s.small.Len() > 0 && (s.main.Len() == 0 || (s.smallBytes > s.smallTarget && s.small.Len() > 1)) {
			s.evictSmall(now)
		} else {
			s.evictMain(now)
		}
	}
}

func (s *store) evictSmall(now time.Time) {
	e := s.small.Back().Value.(*entry)
	if e.freq.Load() > 0 && now.Before(e.freshUntil) {
		s.small.Remove(e.elem)
		s.smallBytes -= e.size
		e.freq.Store(0)
		e.inMain = true
		e.elem = s.main.PushFront(e)
		s.mainBytes += e.size
		return
	}
	s.unlink(e)
	s.evictions.Add(1)
	s.addGhost(e.key)
}

func (s *store) evictMain(now time.Time) {
	e := s.main.Back().Value.(*entry)
	if f := e.freq.Load(); f > 0 && now.Before(e.freshUntil) {
		// A concurrent hit between Load and Add is lost at worst; freq is a hint.
		e.freq.Add(-1)
		s.main.MoveToFront(e.elem)
		return
	}
	s.unlink(e)
	s.evictions.Add(1)
}

func (s *store) addGhost(key string) {
	h := maphash.String(s.seed, key)
	if _, ok := s.ghost[h]; ok {
		return
	}
	s.ghost[h] = s.ghostQ.PushFront(h)
	for s.ghostQ.Len() > s.ghostMax {
		back := s.ghostQ.Back()
		s.ghostQ.Remove(back)
		delete(s.ghost, back.Value.(uint64))
	}
}
