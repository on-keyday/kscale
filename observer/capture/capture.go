// Package capture loads the packet observation eBPF object
// (observer/capture/c/capture.c) and feeds it: it fixes the configuration
// (snaplen, rate, buffer sizes) at load, keeps the watchlist map in step with a
// set of prefixes, reads the counters and decodes the ring buffer's records.
//
// It does not attach anything. The caller attaches TCX() to a device's tcx
// ingress, or installs Hook() into an xdpcap hook map (index = XDP action).
// See notes/ai/2026_10_26_packet_observation_design.md.
package capture

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"sort"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/sys/unix"
)

// Limits of Config.
const (
	// MinSnaplen is the smallest snaplen: capture.c discards a record that
	// copies less than the Ethernet header (ETH_HLEN), so a smaller snaplen
	// would reserve the ring buffer and record nothing.
	MinSnaplen       = 14
	DefaultSnaplen   = 160 // Ethernet 14 + outer IPv4 20 + inner IPv6 40 + TCP with options 60 = 134
	MaxSnaplen       = 4096
	DefaultRate      = 200
	DefaultBurst     = 200
	MaxRate          = 10_000_000
	MaxBurst         = 1_000_000
	DefaultRingBytes = 1 << 20
	DefaultMaxWatch  = 4096
	MaxMaxWatch      = 1 << 16
)

// Config is fixed when the object is loaded; a zero field takes its default.
type Config struct {
	// Snaplen is how many bytes of each watched frame are copied
	// (MinSnaplen..MaxSnaplen).
	Snaplen uint32
	// RatePerCPU and BurstPerCPU size each CPU's token bucket: records per second
	// and the most taken at once. The machine-wide ceiling is the CPU count times these.
	RatePerCPU  uint64
	BurstPerCPU uint64
	// RingBytes is the ring buffer's size: a power of two, at least the page
	// size and room for two records.
	RingBytes uint32
	// MaxWatch is how many watchlist entries the map holds.
	MaxWatch uint32
}

func (c Config) withDefaults() (Config, error) {
	if c.Snaplen == 0 {
		c.Snaplen = DefaultSnaplen
	}
	if c.RatePerCPU == 0 {
		c.RatePerCPU = DefaultRate
	}
	if c.BurstPerCPU == 0 {
		c.BurstPerCPU = DefaultBurst
	}
	if c.RingBytes == 0 {
		c.RingBytes = DefaultRingBytes
	}
	if c.MaxWatch == 0 {
		c.MaxWatch = DefaultMaxWatch
	}
	switch {
	case c.Snaplen < MinSnaplen:
		return c, fmt.Errorf("snaplen %d: below %d", c.Snaplen, MinSnaplen)
	case c.Snaplen > MaxSnaplen:
		return c, fmt.Errorf("snaplen %d: above %d", c.Snaplen, MaxSnaplen)
	case c.RatePerCPU > MaxRate:
		return c, fmt.Errorf("rate %d/s: above %d", c.RatePerCPU, MaxRate)
	case c.BurstPerCPU > MaxBurst:
		return c, fmt.Errorf("burst %d: above %d", c.BurstPerCPU, MaxBurst)
	case c.RingBytes&(c.RingBytes-1) != 0 || c.RingBytes < uint32(os.Getpagesize()):
		return c, fmt.Errorf("ring buffer %d bytes: not a power of two of at least the page size", c.RingBytes)
	case c.RingBytes < 2*(ringbufSampleHdr+recordHeaderLen+c.Snaplen):
		return c, fmt.Errorf("ring buffer %d bytes: less than two %d-byte records", c.RingBytes, recordHeaderLen+c.Snaplen)
	case c.MaxWatch > MaxMaxWatch:
		return c, fmt.Errorf("watchlist of %d entries: above %d", c.MaxWatch, MaxMaxWatch)
	}
	return c, nil
}

// Program names in the object.
const (
	progTCX = "capture_tcx"
)

// XDP actions, the xdpcap hook map's keys.
const (
	XDPAborted = 0
	XDPDrop    = 1
	XDPPass    = 2
	XDPTx      = 3
)

var hookProgs = [4]string{
	XDPAborted: "capture_hook_aborted",
	XDPDrop:    "capture_hook_drop",
	XDPPass:    "capture_hook_pass",
	XDPTx:      "capture_hook_tx",
}

// Point is where a record was taken.
type Point uint8

const (
	PointTCXIngress Point = 1
	PointXDPHook    Point = 2
)

func (p Point) String() string {
	switch p {
	case PointTCXIngress:
		return "tcx_ingress"
	case PointXDPHook:
		return "xdp_hook"
	}
	return fmt.Sprintf("point(%d)", uint8(p))
}

// MatchedOn says which address of the packet was on the watchlist.
type MatchedOn uint8

const (
	MatchedSrc MatchedOn = 1
	MatchedDst MatchedOn = 2
)

// recordHeader mirrors struct capture_record.
type recordHeader struct {
	TsNs      uint64
	Ifindex   uint32
	OrigLen   uint32
	CapLen    uint32
	Entry     uint32
	Point     uint8
	Action    uint8
	MatchedOn uint8
	Pad       uint8
	Gen       uint32
}

const (
	recordHeaderLen  = 32
	ringbufSampleHdr = 8 // the kernel's header in front of each ring buffer sample
)

// Record is one captured packet.
type Record struct {
	// Mono is the CLOCK_MONOTONIC time it was seen (see MonoToWall).
	Mono      time.Duration
	Ifindex   uint32
	OrigLen   uint32
	Point     Point
	Action    uint8 // the XDP action (PointXDPHook)
	MatchedOn MatchedOn
	// Prefix is the watchlist entry that matched; zero if the entry has left
	// the watchlist since.
	Prefix netip.Prefix
	// Data is the head of the frame, OrigLen cut to the snaplen.
	Data []byte
}

// Counters are the object's counters summed over the CPUs.
type Counters struct {
	Matched     uint64 // on the watchlist
	Captured    uint64 // recorded
	RateLimited uint64 // not recorded: the token bucket was empty
	RingbufFull uint64 // not recorded: no room in the ring buffer
	LoadErr     uint64 // not recorded: copying the frame failed
}

// The order of enum counter.
const (
	cMatched = iota
	cCaptured
	cRateLimited
	cRingbufFull
	cLoadErr
	cMax
)

// watchKey mirrors struct watch_key (an LPM trie key: Prefixlen is host order
// and counts the bits of Addr that must match). IPv4 is stored ::ffff:a.b.c.d.
type watchKey struct {
	Prefixlen uint32
	Addr      [16]byte
}

// watchVal mirrors struct watch_val.
type watchVal struct {
	Index uint32
	Gen   uint32
}

// normalize masks p and writes an IPv4-mapped IPv6 prefix that covers only
// IPv4 addresses as IPv4: both would be the same key in the trie.
func normalize(p netip.Prefix) netip.Prefix {
	if a := p.Addr(); a.Is4In6() && p.Bits() >= 96 {
		p = netip.PrefixFrom(a.Unmap(), p.Bits()-96)
	}
	return p.Masked()
}

func keyOf(p netip.Prefix) watchKey {
	p = normalize(p)
	a := p.Addr()
	bits := p.Bits()
	if a.Is4() {
		a = netip.AddrFrom16(a.As16()) // ::ffff:a.b.c.d
		bits += 96
	}
	return watchKey{Prefixlen: uint32(bits), Addr: a.As16()}
}

// Capture is one loaded object.
type Capture struct {
	coll *ebpf.Collection
	cfg  Config

	mu      sync.Mutex
	entries map[netip.Prefix]watchVal // watchlist prefix -> its map value
	byIndex map[uint32]slot
	gen     uint32 // the last generation given out
}

// slot is who holds an index of capture_entry_matched.
type slot struct {
	prefix netip.Prefix
	gen    uint32
}

// Load loads the object at objPath with cfg. The watchlist starts empty.
func Load(objPath string, cfg Config) (*Capture, error) {
	cfg, err := cfg.withDefaults()
	if err != nil {
		return nil, err
	}
	spec, err := ebpf.LoadCollectionSpec(objPath)
	if err != nil {
		return nil, err
	}
	for name, v := range map[string]any{
		"cfg_snaplen": cfg.Snaplen,
		"cfg_rate":    cfg.RatePerCPU,
		"cfg_burst":   cfg.BurstPerCPU,
	} {
		vs, ok := spec.Variables[name]
		if !ok {
			return nil, fmt.Errorf("%s: no variable %s", objPath, name)
		}
		if err := vs.Set(v); err != nil {
			return nil, fmt.Errorf("%s: set %s: %w", objPath, name, err)
		}
	}
	for name, n := range map[string]uint32{
		"capture_watchlist":     cfg.MaxWatch,
		"capture_entry_matched": cfg.MaxWatch,
		"capture_ring":          cfg.RingBytes,
	} {
		ms, ok := spec.Maps[name]
		if !ok {
			return nil, fmt.Errorf("%s: no map %s", objPath, name)
		}
		ms.MaxEntries = n
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		return nil, fmt.Errorf("load %s: %w", objPath, err)
	}
	c := &Capture{coll: coll, cfg: cfg, entries: map[netip.Prefix]watchVal{}, byIndex: map[uint32]slot{}}
	for _, name := range append([]string{progTCX}, hookProgs[:]...) {
		if coll.Programs[name] == nil {
			coll.Close()
			return nil, fmt.Errorf("%s: no program %s", objPath, name)
		}
	}
	return c, nil
}

// Config is the configuration the object was loaded with (defaults filled in).
func (c *Capture) Config() Config { return c.cfg }

// TCX is the program for a tcx ingress: it always returns TCX_NEXT.
func (c *Capture) TCX() *ebpf.Program { return c.coll.Programs[progTCX] }

// Hook returns the xdpcap hook programs indexed by XDP action; each returns the
// action it is indexed by.
func (c *Capture) Hook() [4]*ebpf.Program {
	var ps [4]*ebpf.Program
	for i, name := range hookProgs {
		ps[i] = c.coll.Programs[name]
	}
	return ps
}

// Close releases the object. Attached links keep their programs alive.
func (c *Capture) Close() error {
	c.coll.Close()
	return nil
}

// SetWatchlist makes the watchlist exactly prefixes. An entry that stays keeps
// its index, so its per-entry count carries on; a new entry takes the lowest
// free index with its count zeroed, and a new generation, so a record of the
// index's former holder still in the ring buffer is not taken for it. (A packet
// already past the lookup of the former holder can still add 1 to the reused
// count.) An IPv4-mapped prefix of IPv4 addresses is the IPv4 prefix.
func (c *Capture) SetWatchlist(prefixes []netip.Prefix) error {
	want := map[netip.Prefix]bool{}
	for _, p := range prefixes {
		if !p.IsValid() {
			return fmt.Errorf("invalid prefix %v", p)
		}
		want[normalize(p)] = true
	}
	if uint32(len(want)) > c.cfg.MaxWatch {
		return fmt.Errorf("watchlist of %d entries: above %d", len(want), c.cfg.MaxWatch)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	wl, em := c.coll.Maps["capture_watchlist"], c.coll.Maps["capture_entry_matched"]
	var errs []error
	for p, v := range c.entries {
		if want[p] {
			continue
		}
		if err := wl.Delete(keyOf(p)); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			errs = append(errs, fmt.Errorf("delete %v: %w", p, err))
			continue
		}
		delete(c.entries, p)
		delete(c.byIndex, v.Index)
	}
	adds := make([]netip.Prefix, 0, len(want))
	for p := range want {
		if _, ok := c.entries[p]; !ok {
			adds = append(adds, p)
		}
	}
	sort.Slice(adds, func(i, j int) bool { return adds[i].String() < adds[j].String() })
	zero := make([]uint64, ebpf.MustPossibleCPU())
	next := uint32(0)
	for _, p := range adds {
		for {
			if _, used := c.byIndex[next]; !used {
				break
			}
			next++
		}
		if err := em.Put(next, zero); err != nil {
			errs = append(errs, fmt.Errorf("zero count of %v: %w", p, err))
			continue
		}
		c.gen++
		v := watchVal{Index: next, Gen: c.gen}
		if err := wl.Put(keyOf(p), v); err != nil {
			errs = append(errs, fmt.Errorf("add %v: %w", p, err))
			continue
		}
		c.entries[p] = v
		c.byIndex[next] = slot{prefix: p, gen: v.Gen}
	}
	return errors.Join(errs...)
}

// Watchlist is the current watchlist, sorted.
func (c *Capture) Watchlist() []netip.Prefix {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]netip.Prefix, 0, len(c.entries))
	for p := range c.entries {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].String() < out[j].String() })
	return out
}

func sum(vs []uint64) uint64 {
	var s uint64
	for _, v := range vs {
		s += v
	}
	return s
}

// Counters reads the counters.
func (c *Capture) Counters() (Counters, error) {
	m := c.coll.Maps["capture_counters"]
	var t [cMax]uint64
	for i := range t {
		var vs []uint64
		if err := m.Lookup(uint32(i), &vs); err != nil {
			return Counters{}, err
		}
		t[i] = sum(vs)
	}
	return Counters{
		Matched:     t[cMatched],
		Captured:    t[cCaptured],
		RateLimited: t[cRateLimited],
		RingbufFull: t[cRingbufFull],
		LoadErr:     t[cLoadErr],
	}, nil
}

// EntryMatched reads how many packets each watchlist entry matched.
func (c *Capture) EntryMatched() (map[netip.Prefix]uint64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	m := c.coll.Maps["capture_entry_matched"]
	out := make(map[netip.Prefix]uint64, len(c.entries))
	for p, v := range c.entries {
		var vs []uint64
		if err := m.Lookup(v.Index, &vs); err != nil {
			return nil, fmt.Errorf("%v: %w", p, err)
		}
		out[p] = sum(vs)
	}
	return out, nil
}

// Reader reads the ring buffer's records.
type Reader struct {
	c  *Capture
	rd *ringbuf.Reader
}

// NewReader opens a reader of the ring buffer. Close it to unblock Read.
func (c *Capture) NewReader() (*Reader, error) {
	rd, err := ringbuf.NewReader(c.coll.Maps["capture_ring"])
	if err != nil {
		return nil, err
	}
	return &Reader{c: c, rd: rd}, nil
}

// SetDeadline makes Read return os.ErrDeadlineExceeded once t passes with
// nothing to read.
func (r *Reader) SetDeadline(t time.Time) { r.rd.SetDeadline(t) }

// Close closes the reader; a blocked Read returns ringbuf.ErrClosed.
func (r *Reader) Close() error { return r.rd.Close() }

// Read blocks until a record is there and returns it decoded.
func (r *Reader) Read() (Record, error) {
	raw, err := r.rd.Read()
	if err != nil {
		return Record{}, err
	}
	rec, v, err := decodeRecord(raw.RawSample)
	if err != nil {
		return Record{}, err
	}
	r.c.mu.Lock()
	if s := r.c.byIndex[v.Index]; s.gen == v.Gen {
		rec.Prefix = s.prefix
	}
	r.c.mu.Unlock()
	return rec, nil
}

// MonoToWall converts a CLOCK_MONOTONIC time (Record.Mono) to wall-clock time,
// by the offset between the two clocks now.
func MonoToWall(mono time.Duration) (time.Time, error) {
	var ts unix.Timespec
	now := time.Now()
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return time.Time{}, err
	}
	return now.Add(mono - time.Duration(ts.Nano())), nil
}

// decodeRecord decodes one ring buffer sample: the header, then the frame's
// first CapLen bytes. It also returns the watchlist entry it matched.
func decodeRecord(b []byte) (Record, watchVal, error) {
	if len(b) < recordHeaderLen {
		return Record{}, watchVal{}, fmt.Errorf("record of %d bytes: shorter than its header", len(b))
	}
	var h recordHeader
	if err := binary.Read(bytes.NewReader(b[:recordHeaderLen]), binary.NativeEndian, &h); err != nil {
		return Record{}, watchVal{}, err
	}
	data := b[recordHeaderLen:]
	if int(h.CapLen) > len(data) || h.CapLen > h.OrigLen {
		return Record{}, watchVal{}, fmt.Errorf("record: %d bytes copied of %d, %d present", h.CapLen, h.OrigLen, len(data))
	}
	return Record{
		Mono:      time.Duration(h.TsNs),
		Ifindex:   h.Ifindex,
		OrigLen:   h.OrigLen,
		Point:     Point(h.Point),
		Action:    h.Action,
		MatchedOn: MatchedOn(h.MatchedOn),
		Data:      bytes.Clone(data[:h.CapLen]),
	}, watchVal{Index: h.Entry, Gen: h.Gen}, nil
}
