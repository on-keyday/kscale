package l4lbdrv

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"structs"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/on-keyday/kscale/l4lb/l4lbdrv/wire"
)

// Per-source counts of VIP-bound UDP datagrams that start like a QUIC long
// header, by what the header says (lb.c quic_long_counters_map). The XDP
// program counts them before the source block, the port filter and the port
// routes decide the datagram, so the counts include what the l4lb drops or
// sends to another node: datagrams no backend's QUIC stack reads.

const quicLongCountersMapName = "quic_long_counters_map"

// quicLongKey mirrors lb.c's struct quic_long_key by hand. It is not one of
// the generated go: structs: BindBalancer asserts the layout of each of those
// against the object it loads, which an object built before this map would
// fail. BindBalancer reads the map only when its key size is this struct's.
type quicLongKey struct {
	_          structs.HostLayout
	Family     uint8
	FirstBits  uint8
	DestPort   uint16 // network byte order
	Version    [4]uint8
	DcidLen    uint8
	ScidLen    uint8
	Flags      uint8
	Pad        uint8
	AddrPrefix [8]uint8
}

const quicLongKeySize = 20

var _ [quicLongKeySize]struct{} = [unsafe.Sizeof(quicLongKey{})]struct{}{}

// QUICLongFlagNoSCIDLen: the datagram ended before its SCID length byte.
const QUICLongFlagNoSCIDLen = 0x01

// ErrNoQUICLongCounters: the loaded object has no (readable)
// quic_long_counters_map.
var ErrNoQUICLongCounters = errors.New("balancer object has no QUIC long header counter map")

// QUICLongHeader is one counted shape: who sent it, to which UDP port, and the
// long header's version-independent fields (RFC 8999) as sent, uninterpreted.
type QUICLongHeader struct {
	// Src is the IPv4 source address, or the IPv6 source's /64 prefix.
	Src      netip.Addr
	DestPort uint16
	// Version as sent: 0 is Version Negotiation; greasing and unknown
	// versions are kept as they are.
	Version uint32
	// FirstBits is the first byte & 0xf0: 0x80 header form (always set), 0x40
	// the fixed bit of QUIC v1/v2, 0x30 the long packet type bits.
	FirstBits uint8
	DCIDLen   uint8
	// SCIDLen is 0 when Flags has QUICLongFlagNoSCIDLen.
	SCIDLen uint8
	Flags   uint8
}

// FixedBit reports the 0x40 bit, which QUIC v1/v2 set on every packet unless
// the peer negotiated otherwise (RFC 9287).
func (h QUICLongHeader) FixedBit() bool { return h.FirstBits&0x40 != 0 }

// LongType is the two long packet type bits. Their meaning depends on the
// version (v1: 0 Initial, 1 0-RTT, 2 Handshake, 3 Retry; v2: 1 Initial, 2
// 0-RTT, 3 Handshake, 0 Retry).
func (h QUICLongHeader) LongType() uint8 { return (h.FirstBits >> 4) & 0x3 }

// HasSCIDLen reports whether the datagram reached its SCID length byte.
func (h QUICLongHeader) HasSCIDLen() bool { return h.Flags&QUICLongFlagNoSCIDLen == 0 }

// MarshalText / UnmarshalText make the header usable as a JSON object key
// (encoding/json refuses a struct key without them):
// src|port|version|first_bits|dcid_len|scid_len|flags.
func (h QUICLongHeader) MarshalText() ([]byte, error) {
	return fmt.Appendf(nil, "%s|%d|%d|%d|%d|%d|%d", h.Src, h.DestPort, h.Version, h.FirstBits, h.DCIDLen, h.SCIDLen, h.Flags), nil
}

func (h *QUICLongHeader) UnmarshalText(b []byte) error {
	src, rest, ok := strings.Cut(string(b), "|")
	if !ok {
		return fmt.Errorf("QUIC long header key %q: no fields", b)
	}
	var out QUICLongHeader
	var err error
	if out.Src, err = netip.ParseAddr(src); err != nil {
		return fmt.Errorf("QUIC long header key %q: %w", b, err)
	}
	if n, err := fmt.Sscanf(rest, "%d|%d|%d|%d|%d|%d", &out.DestPort, &out.Version, &out.FirstBits, &out.DCIDLen, &out.SCIDLen, &out.Flags); err != nil || n != 6 {
		return fmt.Errorf("QUIC long header key %q: %v", b, err)
	}
	*h = out
	return nil
}

func (h QUICLongHeader) String() string {
	scid := "none"
	if h.HasSCIDLen() {
		scid = fmt.Sprintf("%d", h.SCIDLen)
	}
	return fmt.Sprintf("%s->udp:%d version=0x%08x first=0x%02x dcid_len=%d scid_len=%s",
		h.Src, h.DestPort, h.Version, h.FirstBits, h.DCIDLen, scid)
}

// QUICLongCounts are cumulative since the program loaded (an entry evicted
// from the LRU map starts again from zero).
type QUICLongCounts struct {
	Map map[QUICLongHeader]uint64
	Sum uint64
}

func (c *QUICLongCounts) String() string {
	keys := sortedQUICLongHeaders(c.Map)
	var sb strings.Builder
	for _, k := range keys {
		fmt.Fprintf(&sb, "%s: %d ", k, c.Map[k])
	}
	return sb.String()
}

func compareQUICLongHeader(a, b QUICLongHeader) int {
	if c := a.Src.Compare(b.Src); c != 0 {
		return c
	}
	ka := [...]uint64{uint64(a.DestPort), uint64(a.Version), uint64(a.FirstBits), uint64(a.DCIDLen), uint64(a.SCIDLen), uint64(a.Flags)}
	kb := [...]uint64{uint64(b.DestPort), uint64(b.Version), uint64(b.FirstBits), uint64(b.DCIDLen), uint64(b.SCIDLen), uint64(b.Flags)}
	return slices.Compare(ka[:], kb[:])
}

func sortedQUICLongHeaders(m map[QUICLongHeader]uint64) []QUICLongHeader {
	keys := make([]QUICLongHeader, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, compareQUICLongHeader)
	return keys
}

// standInQUICLongCountersMap adds an unused quic_long_counters_map to a spec
// whose object predates it, so the bindings load the same way for both; it
// reports whether the loaded map cannot be read as quicLongKey (a stand-in, or
// a map of another key size).
func standInQUICLongCountersMap(spec *ebpf.CollectionSpec) (unreadable bool) {
	if m, ok := spec.Maps[quicLongCountersMapName]; ok {
		return m.KeySize != quicLongKeySize || m.ValueSize != 8
	}
	spec.Maps[quicLongCountersMapName] = &ebpf.MapSpec{
		Name:       "quic_lh_standin", // kernel object names are at most 15 bytes
		Type:       ebpf.LRUCPUHash,
		KeySize:    quicLongKeySize,
		ValueSize:  8,
		MaxEntries: 1,
	}
	return true
}

func quicLongHeaderFromKey(key *quicLongKey) (QUICLongHeader, error) {
	var src netip.Addr
	switch key.Family {
	case IP_KEY_FAMILY_IPV4:
		src = netip.AddrFrom4([4]byte(key.AddrPrefix[:4]))
	case IP_KEY_FAMILY_IPV6:
		var a [16]byte
		copy(a[:], key.AddrPrefix[:])
		src = netip.AddrFrom16(a)
	default:
		return QUICLongHeader{}, fmt.Errorf("unknown IP family in QUIC long header counter key: %d", key.Family)
	}
	return QUICLongHeader{
		Src:       src,
		DestPort:  ntoh16(key.DestPort),
		Version:   binary.BigEndian.Uint32(key.Version[:]),
		FirstBits: key.FirstBits,
		DCIDLen:   key.DcidLen,
		SCIDLen:   key.ScidLen,
		Flags:     key.Flags,
	}, nil
}

// ReadQUICLongCounters reads quic_long_counters_map, summing the per-CPU
// values. It returns ErrNoQUICLongCounters when the loaded object has no such
// map.
func (b *Bindings) ReadQUICLongCounters() (*QUICLongCounts, error) {
	if b.QUICLongCounters == nil || b.quicLongUnreadable {
		return nil, ErrNoQUICLongCounters
	}
	out := &QUICLongCounts{Map: make(map[QUICLongHeader]uint64)}
	var (
		key   quicLongKey
		value []uint64
	)
	it := b.QUICLongCounters.Iterate()
	for it.Next(&key, &value) {
		h, err := quicLongHeaderFromKey(&key)
		if err != nil {
			return nil, err
		}
		sum := uint64(0)
		for _, v := range value {
			sum += v
		}
		// Assigned, not added: when an entry is evicted under the walk, the
		// walk starts over and meets the same keys again.
		out.Map[h] = sum
	}
	// ErrIterationAborted: the LRU map kept changing under the walk. What was
	// read is a sample that is merely incomplete; any other error is a failed
	// read.
	if err := it.Err(); err != nil && !errors.Is(err, ebpf.ErrIterationAborted) {
		return nil, fmt.Errorf("read %s: %w", quicLongCountersMapName, err)
	}
	for _, n := range out.Map {
		out.Sum += n
	}
	return out, nil
}

// GetQUICLongCounters returns the per-source QUIC long header counts. It
// returns ErrNoQUICLongCounters when the loaded object predates the map.
func (lb *L4LB) GetQUICLongCounters() (*QUICLongCounts, error) {
	return lb.bindings.ReadQUICLongCounters()
}

// QUICLongCountToBytes / QUICLongCountFromBytes carry the counts inside
// pbstat.L4lbStat.quic_long_headers (a `bytes` field). Wire schema:
// l4lb/l4lbdrv/wire/counter.bgn (format QUICLongCount). Entries are sorted so
// equal counts give equal bytes. An IPv6 source keeps its first 8 bytes.
func QUICLongCountToBytes(m map[QUICLongHeader]uint64) []byte {
	entries := make([]wire.QUICLongCountEntry, 0, len(m))
	for _, h := range sortedQUICLongHeaders(m) {
		e := wire.QUICLongCountEntry{
			DestPort:  h.DestPort,
			Version:   h.Version,
			FirstBits: h.FirstBits,
			DcidLen:   h.DCIDLen,
			ScidLen:   h.SCIDLen,
			Flags:     h.Flags,
		}
		src := h.Src.Unmap()
		if src.Is4() {
			e.Family = wire.Family_Ipv4
			e.SetPrefix4(src.As4())
		} else if src.Is6() {
			e.Family = wire.Family_Ipv6
			a := src.As16()
			e.SetPrefix6([8]uint8(a[:8]))
		} else {
			continue // the zero Addr: nothing the map produces
		}
		e.Count.Value = m[h]
		entries = append(entries, e)
	}
	out, err := (&wire.QUICLongCount{Entries: entries}).Append(nil)
	if err != nil {
		return nil // no length-bounded field: Append cannot fail
	}
	return out
}

func QUICLongCountFromBytes(data []byte) (*QUICLongCounts, error) {
	var pkt wire.QUICLongCount
	if err := pkt.DecodeExact(data); err != nil {
		return nil, fmt.Errorf("decode QUIC long header count: %w", err)
	}
	out := &QUICLongCounts{Map: make(map[QUICLongHeader]uint64, len(pkt.Entries))}
	for _, e := range pkt.Entries {
		h := QUICLongHeader{
			DestPort:  e.DestPort,
			Version:   e.Version,
			FirstBits: e.FirstBits,
			DCIDLen:   e.DcidLen,
			SCIDLen:   e.ScidLen,
			Flags:     e.Flags,
		}
		switch e.Family {
		case wire.Family_Ipv4:
			p4 := e.Prefix4()
			if p4 == nil {
				return nil, fmt.Errorf("ipv4 entry missing prefix4")
			}
			h.Src = netip.AddrFrom4(*p4)
		case wire.Family_Ipv6:
			p6 := e.Prefix6()
			if p6 == nil {
				return nil, fmt.Errorf("ipv6 entry missing prefix6")
			}
			var a [16]byte
			copy(a[:], p6[:])
			h.Src = netip.AddrFrom16(a)
		default:
			return nil, fmt.Errorf("unknown family: %d", e.Family)
		}
		out.Map[h] += e.Count.Value
		out.Sum += e.Count.Value
	}
	return out, nil
}

// EqualQUICLongCounts reports whether a and b hold the same counts.
func EqualQUICLongCounts(a, b map[QUICLongHeader]uint64) bool {
	return bytes.Equal(QUICLongCountToBytes(a), QUICLongCountToBytes(b))
}

// QUICLongSeries is one exported time series: a QUICLongHeader as label
// values, and its count.
type QUICLongSeries struct {
	SrcIP    string
	Port     string
	Version  string // "0x%08x"
	FixedBit string // "0" or "1"
	LongType string // "0".."3": the long packet type bits, uninterpreted
	DCIDLen  string
	SCIDLen  string // "" when the datagram ended before its SCID length byte
	Count    uint64
}

// Series returns the counts as label values, sorted. Headers that give the
// same labels are added up (the map the XDP program fills has none; counts
// decoded from a stat report might), so no label set appears twice: a
// collector that emitted one twice would fail the whole scrape.
func (c *QUICLongCounts) Series() []QUICLongSeries {
	sum := make(map[QUICLongSeries]uint64, len(c.Map))
	for h, n := range c.Map {
		e := QUICLongSeries{
			SrcIP:    h.Src.String(),
			Port:     fmt.Sprintf("%d", h.DestPort),
			Version:  fmt.Sprintf("0x%08x", h.Version),
			FixedBit: "0",
			LongType: fmt.Sprintf("%d", h.LongType()),
			DCIDLen:  fmt.Sprintf("%d", h.DCIDLen),
		}
		if h.FixedBit() {
			e.FixedBit = "1"
		}
		if h.HasSCIDLen() {
			e.SCIDLen = fmt.Sprintf("%d", h.SCIDLen)
		}
		sum[e] += n
	}
	out := make([]QUICLongSeries, 0, len(sum))
	for e, n := range sum {
		e.Count = n
		out = append(out, e)
	}
	slices.SortFunc(out, func(a, b QUICLongSeries) int {
		return slices.Compare(
			[]string{a.SrcIP, a.Port, a.Version, a.FixedBit, a.LongType, a.DCIDLen, a.SCIDLen},
			[]string{b.SrcIP, b.Port, b.Version, b.FixedBit, b.LongType, b.DCIDLen, b.SCIDLen})
	})
	return out
}
