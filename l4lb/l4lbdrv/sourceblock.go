package l4lbdrv

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
)

// SourceBlock drops VIP-destined packets whose source address is in Prefix
// until Expires (lb.c source_block_map; the source_block resource): both
// families, any protocol. Packets to the node's own address are never affected.
type SourceBlock struct {
	Prefix  netip.Prefix
	Expires time.Time // wall clock
}

func (b SourceBlock) String() string {
	return fmt.Sprintf("%s until %s", b.Prefix, b.Expires.UTC().Format(time.RFC3339))
}

// The widest prefixes a source block may have. Wider ones are refused so that
// a typo cannot drop a large part of the Internet (the control plane applies the
// same bounds, service/sourceblock).
const (
	SourceBlockMinBits4 = 16
	SourceBlockMinBits6 = 32
)

// v4MappedPrefix is ::ffff:0:0/96: the part of the trie that holds IPv4.
var v4MappedPrefix = netip.MustParsePrefix("::ffff:0:0/96")

// NormalizeSourcePrefix masks p and writes an IPv4-mapped IPv6 prefix of /96 or
// longer as the IPv4 prefix it covers: both are the same key in the trie.
func NormalizeSourcePrefix(p netip.Prefix) netip.Prefix {
	if a := p.Addr(); a.Is4In6() && p.Bits() >= 96 {
		p = netip.PrefixFrom(a.Unmap(), p.Bits()-96)
	}
	return p.Masked()
}

// CheckSourcePrefix checks one prefix against the structural bounds: valid,
// not wider than SourceBlockMinBits4 / SourceBlockMinBits6, and (IPv6) not
// covering the IPv4-mapped range, which would block IPv4 sources as well.
// p must be normalized (NormalizeSourcePrefix).
func CheckSourcePrefix(p netip.Prefix) error {
	if !p.IsValid() {
		return fmt.Errorf("invalid prefix")
	}
	if p.Addr().Is4() {
		if p.Bits() < SourceBlockMinBits4 {
			return fmt.Errorf("%s: an IPv4 source block must be /%d or narrower", p, SourceBlockMinBits4)
		}
		return nil
	}
	if p.Bits() < SourceBlockMinBits6 {
		return fmt.Errorf("%s: an IPv6 source block must be /%d or narrower", p, SourceBlockMinBits6)
	}
	if p.Overlaps(v4MappedPrefix) {
		return fmt.Errorf("%s: covers the IPv4-mapped range %s (write IPv4 prefixes as IPv4)", p, v4MappedPrefix)
	}
	return nil
}

// ValidateSourceBlocks rejects a set the XDP program cannot honour as declared:
// a prefix out of bounds (CheckSourcePrefix), no expiry, a prefix listed twice
// or overlapping another (the trie returns only the longest match, so an
// expired narrow entry would hide a live wider one, and a packet could not be
// counted against both), or more entries than the map holds.
func ValidateSourceBlocks(blocks []SourceBlock) error {
	if len(blocks) > SOURCE_BLOCK_MAP_SIZE {
		return fmt.Errorf("%d source blocks exceed the map size %d", len(blocks), SOURCE_BLOCK_MAP_SIZE)
	}
	seen := make(map[netip.Prefix]bool, len(blocks))
	for _, b := range blocks {
		p := NormalizeSourcePrefix(b.Prefix)
		if err := CheckSourcePrefix(p); err != nil {
			return fmt.Errorf("source block %v: %w", b.Prefix, err)
		}
		if b.Expires.IsZero() {
			return fmt.Errorf("source block %v: no expiry", b.Prefix)
		}
		if seen[p] {
			return fmt.Errorf("source block %v: listed twice", p)
		}
		seen[p] = true
	}
	// Overlap: a prefix overlaps another exactly when one contains the other, so
	// look for each prefix's wider ancestors among the set.
	for p := range seen {
		min := SourceBlockMinBits6
		if p.Addr().Is4() {
			min = SourceBlockMinBits4
		}
		for bits := p.Bits() - 1; bits >= min; bits-- {
			if q := netip.PrefixFrom(p.Addr(), bits).Masked(); seen[q] {
				return fmt.Errorf("source block %v overlaps %v", p, q)
			}
		}
	}
	return nil
}

// sourceBlockKey builds the trie key for a normalized prefix: IPv4 as
// ::ffff:a.b.c.d with 96 + bits.
func sourceBlockKey(p netip.Prefix) SourceBlockKey {
	a, bits := p.Addr(), p.Bits()
	if a.Is4() {
		bits += 96
	}
	return SourceBlockKey{Prefixlen: uint32(bits), Addr: netip.AddrFrom16(a.As16()).As16()}
}

// sourceBlockClock returns the wall-clock now and the CLOCK_MONOTONIC now
// (bpf_ktime_get_ns) read together. A variable so tests can move time.
var sourceBlockClock = func() (time.Time, uint64) {
	return time.Now(), NowNanoseconds()
}

// SourceBlockMaxLifetime caps how far ahead from now a programmed deadline may
// lie. The control plane refuses an expiry more than this far ahead
// (MaxLifetime, service/sourceblock; its block_test.go checks the two agree);
// monoDeadline cuts the deadline to it too, so a node whose wall clock reads
// earlier than the moment its stored expiry was written (booted with a wrong
// clock, restored from its checkpoint before time sync) cannot program a block
// that outlives the control plane's bound.
const SourceBlockMaxLifetime = 30 * 24 * time.Hour

// monoDeadline converts a wall-clock expiry to the bpf_ktime_get_ns() value the
// XDP program compares with; ok is false once it has passed. A left longer than
// SourceBlockMaxLifetime is cut to it (the clock-skew guard above).
func monoDeadline(expires, wallNow time.Time, monoNow uint64) (uint64, bool) {
	left := expires.Sub(wallNow)
	if left <= 0 {
		return 0, false
	}
	if left > SourceBlockMaxLifetime {
		left = SourceBlockMaxLifetime
	}
	return monoNow + uint64(left), true
}

// sourceBlockSlots is the driver's record of what source_block_map holds: each
// programmed prefix and its slot in source_block_dropped_map. A slot keeps its
// count while its prefix stays programmed (an expiry change rewrites only the
// deadline); a new prefix takes the lowest free slot with the count zeroed. A
// packet already past the trie lookup of a slot's previous holder can still
// add 1 to the reused count.
type sourceBlockSlots struct {
	byPrefix map[netip.Prefix]uint32
	// offset is the wall clock less CLOCK_MONOTONIC (ns) the programmed deadlines
	// were computed with.
	offset int64
	// incomplete: the last sync could not write everything.
	incomplete bool
}

// freeSlot returns the lowest slot no prefix holds.
func (s *sourceBlockSlots) freeSlot() (uint32, error) {
	used := make(map[uint32]bool, len(s.byPrefix))
	for _, i := range s.byPrefix {
		used[i] = true
	}
	for i := uint32(0); i < SOURCE_BLOCK_MAP_SIZE; i++ {
		if !used[i] {
			return i, nil
		}
	}
	return 0, fmt.Errorf("no free source block slot (%d in use)", len(s.byPrefix))
}

// mapWriter is the part of *ebpf.Map that sync uses.
type mapWriter interface {
	Put(key, value any) error
	Delete(key any) error
}

// sourceBlockClockStep is how far the wall clock may move against CLOCK_MONOTONIC
// before the deadlines are recomputed. Expiries are whole seconds.
const sourceBlockClockStep = time.Second

func clockOffset(wallNow time.Time, monoNow uint64) int64 {
	return wallNow.UnixNano() - int64(monoNow)
}

// needsSync reports whether the programmed deadlines no longer follow from the
// expiries (the wall clock was set, or drifted), or the last sync was incomplete.
func (s *sourceBlockSlots) needsSync(wallNow time.Time, monoNow uint64) bool {
	d := clockOffset(wallNow, monoNow) - s.offset
	return s.incomplete || d >= int64(sourceBlockClockStep) || d <= -int64(sourceBlockClockStep)
}

// sync makes m hold exactly the blocks unexpired at wallNow, each with its deadline
// computed from its expiry; counts is source_block_dropped_map on ncpu CPUs. An entry
// that cannot be written does not keep the others from being: what failed is as it
// was before, and needsSync says so until a sync succeeds.
func (s *sourceBlockSlots) sync(blocks []SourceBlock, m, counts mapWriter, ncpu int, wallNow time.Time, monoNow uint64) error {
	if s.byPrefix == nil {
		s.byPrefix = map[netip.Prefix]uint32{}
	}
	s.offset = clockOffset(wallNow, monoNow)
	var first error
	failed := 0
	fail := func(err error) {
		if failed++; first == nil {
			first = err
		}
	}
	want := map[netip.Prefix]uint64{}
	for _, b := range blocks {
		if d, ok := monoDeadline(b.Expires, wallNow, monoNow); ok {
			want[NormalizeSourcePrefix(b.Prefix)] = d
		}
	}

	// In a fixed order: slots are handed out the same way for the same set, and the
	// same failure reads the same each time.
	order := func(a, b netip.Prefix) int {
		return cmp.Or(a.Addr().Compare(b.Addr()), a.Bits()-b.Bits())
	}

	// Remove first, so the slots of removed entries can be reused below.
	for _, p := range slices.SortedFunc(maps.Keys(s.byPrefix), order) {
		if _, ok := want[p]; ok {
			continue
		}
		if err := m.Delete(sourceBlockKey(p)); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			fail(fmt.Errorf("delete source block %v: %w", p, err))
			continue
		}
		delete(s.byPrefix, p)
	}

	for _, p := range slices.SortedFunc(maps.Keys(want), order) {
		slot, ok := s.byPrefix[p]
		if !ok {
			var err error
			if slot, err = s.freeSlot(); err != nil {
				fail(fmt.Errorf("source block %v: %w", p, err))
				continue
			}
			// Zero the count before the entry can match.
			if err := counts.Put(slot, make([]uint64, ncpu)); err != nil {
				fail(fmt.Errorf("reset source block count %d: %w", slot, err))
				continue
			}
		}
		v := SourceBlockValue{ExpiresMonoNs: want[p], Index: slot}
		err := m.Put(sourceBlockKey(p), v)
		if ok && errors.Is(err, syscall.ENOSPC) {
			// Some kernels refuse to replace an entry of a full trie. Without it the
			// prefix is let through for the moment until the next line.
			if err = m.Delete(sourceBlockKey(p)); err == nil {
				delete(s.byPrefix, p)
				err = m.Put(sourceBlockKey(p), v)
			}
		}
		if err != nil {
			fail(fmt.Errorf("put source block %v: %w", p, err))
			continue
		}
		s.byPrefix[p] = slot
	}
	s.incomplete = failed > 0
	if failed > 1 {
		return fmt.Errorf("%w (and %d more source block errors)", first, failed-1)
	}
	return first
}

// syncSourceBlocks makes source_block_map hold exactly the unexpired blocks of
// the config, each with its deadline recomputed from its wall-clock expiry.
// Expired ones are removed (the XDP program already ignores them). The
// deadline is only as right as the node's wall clock at this moment; when the
// clock is set later, ResyncSourceBlocks recomputes it. Until then the skew cannot
// stretch one past SourceBlockMaxLifetime (monoDeadline).
func (lb *L4LB) syncSourceBlocks() error {
	ncpu, err := ebpf.PossibleCPU()
	if err != nil {
		lb.blocks.incomplete = true
		return fmt.Errorf("possible CPUs: %w", err)
	}
	wallNow, monoNow := sourceBlockClock()
	return lb.blocks.sync(lb.cfg.SourceBlocks, lb.bindings.SourceBlockMap, lb.bindings.SourceBlockDropped, ncpu, wallNow, monoNow)
}

// UpdateSourceBlocks replaces the source blocks and programs them. On an error from
// the kernel the new set is the config all the same, in force as far as it could be
// written: ResyncSourceBlocks completes it.
func (lb *L4LB) UpdateSourceBlocks(blocks []SourceBlock) error {
	if err := ValidateSourceBlocks(blocks); err != nil {
		return err
	}
	lb.cfg.SourceBlocks = blocks
	return lb.syncSourceBlocks()
}

// ResyncSourceBlocks programs the source blocks again if the node's wall clock was
// set since they were programmed (a block that had ended by the wrong clock comes
// back, one it had stretched ends in time), or if that failed in part. done is
// whether there was anything to do.
func (lb *L4LB) ResyncSourceBlocks() (done bool, err error) {
	if !lb.blocks.needsSync(sourceBlockClock()) {
		return false, nil
	}
	return true, lb.syncSourceBlocks()
}

// SourceBlockDrops returns, per programmed prefix, how many packets it has
// dropped since it was programmed into this driver's maps (summed over CPUs).
// A rebuilt driver (a balancer object reload) starts again from zero.
func (lb *L4LB) SourceBlockDrops() (map[netip.Prefix]uint64, error) {
	out := make(map[netip.Prefix]uint64, len(lb.blocks.byPrefix))
	for p, slot := range lb.blocks.byPrefix {
		var per []uint64
		if err := lb.bindings.SourceBlockDropped.Lookup(slot, &per); err != nil {
			return nil, fmt.Errorf("source block count %v: %w", p, err)
		}
		var sum uint64
		for _, n := range per {
			sum += n
		}
		out[p] = sum
	}
	return out, nil
}
