package cache

import (
	"container/list"
	"hash/maphash"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// entry is one stored response. Everything but freq is immutable once the entry
// is in the store, so a reader may use it after the store's lock is released.
type entry struct {
	key        string
	statusCode int
	// vary is the request header fields the response's Vary names, and variant
	// what the request that fetched the response had in them (variantOf); the
	// other request header fields are not kept.
	vary       []string
	variant    string
	header     http.Header
	body       []byte
	storedAt   time.Time
	initialAge time.Duration
	policy
	size int64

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
	return entryOverhead + int64(len(e.key)) + int64(len(e.body)) + headerSize(e.header) + int64(len(e.variant))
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
	// items has the variants of each key (responses that differ by Vary), the
	// newest last. A slice is never changed once it is in the map, so a reader may
	// use it after the lock is released.
	items      map[string][]*entry
	entries    int
	small      *list.List // front = newest
	main       *list.List
	smallBytes int64
	mainBytes  int64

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
		items:       make(map[string][]*entry),
		small:       list.New(),
		main:        list.New(),
		seed:        maphash.MakeSeed(),
		ghost:       make(map[uint64]*list.Element),
		ghostQ:      list.New(),
		ghostMax:    ghostMax,
	}
}

// maxVariants limits the variants of one key. Clients choose the values that
// Vary compares, and a lookup compares them one by one.
const maxVariants = 32

// get returns the variants of key, the newest last, without recording a hit; the
// caller calls touch on the one it serves.
func (s *store) get(key string) []*entry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.items[key]
}

// set stores e, the response to a request with the header req, and evicts until
// the stored size is within the limit. It reports false (and stores nothing) when
// e alone exceeds the limit.
//
// The entries of the key that match req are what e replaces. e takes the place
// of the newest of them — its queue, its position in it and its hit count: a
// popular URL whose response is fetched again (it expired) is the same popular
// URL, and must not start again in the small queue. The others go too: they could
// otherwise answer again, older than e, once e is gone.
func (s *store) set(e *entry, req http.Header, now time.Time) bool {
	e.size = e.computeSize()
	s.mu.Lock()
	defer s.mu.Unlock()
	var old *entry
	for _, v := range s.items[e.key] {
		if v.matches(req) {
			if old != nil {
				s.unlink(old)
			}
			old = v
		}
	}
	if old != nil {
		return s.replace(old, e, now)
	}
	if e.size > s.maxBytes {
		return false
	}
	if variants := s.items[e.key]; len(variants) >= maxVariants {
		s.unlink(variants[0])
		s.evictions.Add(1)
	}
	h := s.hash(e)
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
	s.addItem(e)
	s.evict(now)
	return true
}

// refresh puts e in the place of old, if old is still stored: what took its place
// since is newer than what e was made from.
func (s *store) refresh(old, e *entry, now time.Time) bool {
	e.size = e.computeSize()
	s.mu.Lock()
	defer s.mu.Unlock()
	return old.elem != nil && s.replace(old, e, now)
}

// remove deletes e if it is still stored.
func (s *store) remove(e *entry) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e.elem != nil {
		s.unlink(e)
	}
}

// replace is called with mu held and old stored.
func (s *store) replace(old, e *entry, now time.Time) bool {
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
	s.removeItem(old)
	s.addItem(e)
	s.evict(now)
	return true
}

func (s *store) addItem(e *entry) {
	s.items[e.key] = append(slices.Clone(s.items[e.key]), e)
	s.entries++
}

func (s *store) removeItem(e *entry) {
	left := slices.DeleteFunc(slices.Clone(s.items[e.key]), func(v *entry) bool { return v == e })
	if len(left) == 0 {
		delete(s.items, e.key)
	} else {
		s.items[e.key] = left
	}
	s.entries--
}

// sweep deletes every entry that is of no more use and returns how many.
func (s *store) sweep(now time.Time) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, q := range []*list.List{s.small, s.main} {
		for el := q.Front(); el != nil; {
			next := el.Next()
			if e := el.Value.(*entry); !now.Before(e.usefulUntil) {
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
	return s.entries, s.smallBytes + s.mainBytes, s.evictions.Load()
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
	s.removeItem(e)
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
	if e.freq.Load() > 0 && now.Before(e.usefulUntil) {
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
	s.addGhost(e)
}

func (s *store) evictMain(now time.Time) {
	e := s.main.Back().Value.(*entry)
	if f := e.freq.Load(); f > 0 && now.Before(e.usefulUntil) {
		// A concurrent hit between Load and Add is lost at worst; freq is a hint.
		e.freq.Add(-1)
		s.main.MoveToFront(e.elem)
		return
	}
	s.unlink(e)
	s.evictions.Add(1)
}

// hash identifies e's key and variant in the ghost queue.
func (s *store) hash(e *entry) uint64 {
	var h maphash.Hash
	h.SetSeed(s.seed)
	h.WriteString(e.key)
	h.WriteByte('\n')
	h.WriteString(e.variant)
	return h.Sum64()
}

func (s *store) addGhost(e *entry) {
	h := s.hash(e)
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
