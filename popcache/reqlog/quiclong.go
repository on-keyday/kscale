package reqlog

import (
	"fmt"
	"net/netip"
	"sync/atomic"
	"time"
)

// KindQUICLong marks a Record that counts the UDP datagrams one source sent to
// one VIP port since the previous sample that started with a QUIC long header,
// by what that header said — as the l4lb's XDP program saw them, before it
// dropped or routed them. Connection records (ConnInfo.QUIC) hold what a
// backend's QUIC socket received; this is the layer below: Initials the l4lb's
// port filter or a source block dropped, or that went to another node, show
// here and nowhere else.
const KindQUICLong = "quic_long"

// QUICLongCount is what a quic_long record adds. The header fields are the
// bytes as sent, uninterpreted.
type QUICLongCount struct {
	Port int `json:"port"`
	// Version: the long header's 32-bit version (1 = v1, 0x6b3343cf = v2,
	// 0 = Version Negotiation; greasing and unknown versions as they are).
	Version uint32 `json:"version"`
	// FixedBit: the first byte's 0x40 bit, which v1 and v2 set.
	FixedBit bool `json:"fixed_bit"`
	// LongType: the first byte's two long packet type bits. Their meaning
	// depends on the version (v1: 0 Initial, 1 0-RTT, 2 Handshake, 3 Retry;
	// v2: 1 Initial, 2 0-RTT, 3 Handshake, 0 Retry).
	LongType int `json:"long_type"`
	DCIDLen  int `json:"dcid_len"`
	// SCIDLen: nil when the datagram ended before its SCID length byte.
	SCIDLen *int   `json:"scid_len,omitempty"`
	Packets uint64 `json:"packets"`
	// OpenPort: whether udp/Port is one open_port lets through to the VIP;
	// nil when the open_port list was not known.
	OpenPort *bool `json:"open_port,omitempty"`
}

// QUICLongKey is one cumulative counter: a source, a destination port and a
// long header's fields. SCIDLen is -1 when the datagram ended before its SCID
// length byte.
type QUICLongKey struct {
	Src      netip.Addr
	Port     uint16
	Version  uint32
	FixedBit bool
	LongType uint8
	DCIDLen  uint8
	SCIDLen  int16
}

// quicLongKeptBaselines: how many counters absent from a sample keep their
// baseline (QUICLongSampler.Deltas); four times the l4lb's map.
const quicLongKeptBaselines = 4096

// QUICLongCounts are cumulative counters.
type QUICLongCounts map[QUICLongKey]uint64

// QUICLongSampler turns cumulative counters into per-interval records.
type QUICLongSampler struct {
	node   string
	boot   int64
	seq    atomic.Uint64
	prev   QUICLongCounts
	primed bool
}

// NewQUICLongSampler makes quic_long records for node.
func NewQUICLongSampler(node string) *QUICLongSampler {
	return &QUICLongSampler{node: node, boot: time.Now().Unix()}
}

// Deltas returns, for every public source, what its counters grew by since the
// last committed sample, and the commit that makes this sample the new
// baseline; the contract is PacketSampler.Deltas's (commit only once the
// records are stored; the first sample only takes the baseline; a counter that
// went down counts from zero). A node that exports no counters gives an empty
// c: its XDP program has none, or has counted nothing since it loaded. Not
// safe for concurrent use.
func (p *QUICLongSampler) Deltas(now time.Time, c QUICLongCounts) ([]Record, func()) {
	cur := make(QUICLongCounts, len(c))
	for k, n := range c {
		k.Src = k.Src.Unmap()
		cur[k] += n
	}
	// The baseline keeps a counter this sample does not have: the l4lb reads
	// an LRU map that may change under the read, so a sample can miss entries
	// that are still there, and a counter that came back without its baseline
	// would be recorded at its whole cumulative value. A counter that really
	// was evicted and counts again from zero is below its kept baseline and
	// counts from zero; should it have passed the baseline by then, the
	// interval is under-counted by it, never over-counted. Kept baselines are
	// bounded (which ones go is arbitrary).
	commit := func() {
		next := cur
		kept := 0
		for k, n := range p.prev {
			if kept >= quicLongKeptBaselines {
				break
			}
			if _, ok := next[k]; !ok {
				next[k] = n
				kept++
			}
		}
		p.prev, p.primed = next, true
	}
	if !p.primed {
		return nil, commit
	}
	var recs []Record
	for k, n := range cur {
		delta := n
		if prev, ok := p.prev[k]; ok && n >= prev {
			delta = n - prev
		}
		if delta == 0 || !PublicAddr(k.Src) {
			continue
		}
		q := &QUICLongCount{
			Port: int(k.Port), Version: k.Version, FixedBit: k.FixedBit,
			LongType: int(k.LongType), DCIDLen: int(k.DCIDLen), Packets: delta,
		}
		if k.SCIDLen >= 0 {
			n := int(k.SCIDLen)
			q.SCIDLen = &n
		}
		recs = append(recs, Record{
			Kind:     KindQUICLong,
			ID:       fmt.Sprintf("%s-%d-q%d", p.node, p.boot, p.seq.Add(1)),
			TS:       now.UTC(),
			Node:     p.node,
			SrcIP:    k.Src.String(),
			Proto:    "udp",
			Headers:  map[string][]string{},
			QUICLong: q,
		})
	}
	return recs, commit
}
