package reqlog

import (
	"fmt"
	"net/netip"
	"sync/atomic"
	"time"
)

// KindPackets marks a Record that counts packets one source sent to one
// protocol/port since the previous sample, as the l4lb's XDP program saw them —
// the layer below connections: a scanner that sends SYNs and never completes a
// handshake shows up here and nowhere else.
const KindPackets = "packets"

// PacketCount is what a packets record adds.
type PacketCount struct {
	Protocol string `json:"protocol"`
	Port     int    `json:"port"`
	Packets  uint64 `json:"packets"`
	// OpenPort: whether the protocol/port is one open_port lets through to the VIP
	// (true), or something else reaching the node — replies to its own traffic and
	// the like (false); nil when the open_port list was not known.
	OpenPort *bool `json:"open_port,omitempty"`
	// Syn: how many of Packets were pure SYNs (SYN set, ACK clear) — connection
	// openings, or a scan that never completes one. nil when the node does not
	// count them (an XDP object built before the SYN counter).
	Syn *uint64 `json:"syn,omitempty"`
}

// PacketCounts are cumulative counters: source -> protocol -> destination port.
type PacketCounts map[netip.Addr]map[string]map[uint16]uint64

type packetKey struct {
	src   netip.Addr
	proto string
	port  uint16
}

// PacketSampler turns cumulative counters into per-interval records.
type PacketSampler struct {
	node    string
	boot    int64
	seq     atomic.Uint64
	prev    map[packetKey]uint64
	prevSyn map[packetKey]uint64
	primed  bool
}

// NewPacketSampler makes packets records for node.
func NewPacketSampler(node string) *PacketSampler {
	return &PacketSampler{node: node, boot: time.Now().Unix()}
}

// Deltas returns, for every public source, what its counters grew by since the
// last committed sample, and the commit that makes this sample the new baseline.
// Call commit only once the records are stored: an uncommitted sample is counted
// again in the next one, so a database outage loses no packets (they arrive later
// with a later time). The first sample only takes the baseline: the counters run
// since the program loaded, possibly weeks, and that total does not belong to
// "now". A counter that went down (evicted from the LRU map and recreated) counts
// from zero. syn holds the pure SYN counters on the same keys, or nil when the
// node has none; its deltas ride on the packets records. Not safe for
// concurrent use.
func (p *PacketSampler) Deltas(now time.Time, c, syn PacketCounts) ([]Record, func()) {
	cur := flattenCounts(c, len(p.prev))
	var curSyn map[packetKey]uint64
	if syn != nil {
		curSyn = flattenCounts(syn, len(p.prevSyn))
	}
	commit := func() { p.prev, p.prevSyn, p.primed = cur, curSyn, true }
	if !p.primed {
		return nil, commit
	}
	var recs []Record
	for k, n := range cur {
		delta := counterDelta(p.prev, k, n)
		if delta == 0 || !PublicAddr(k.src) {
			continue
		}
		var synDelta *uint64
		if curSyn != nil {
			d := counterDelta(p.prevSyn, k, curSyn[k])
			synDelta = &d
		}
		recs = append(recs, Record{
			Kind:    KindPackets,
			ID:      fmt.Sprintf("%s-%d-p%d", p.node, p.boot, p.seq.Add(1)),
			TS:      now.UTC(),
			Node:    p.node,
			SrcIP:   k.src.String(),
			Proto:   k.proto,
			Headers: map[string][]string{},
			Packets: &PacketCount{Protocol: k.proto, Port: int(k.port), Packets: delta, Syn: synDelta},
		})
	}
	return recs, commit
}

func flattenCounts(c PacketCounts, sizeHint int) map[packetKey]uint64 {
	out := make(map[packetKey]uint64, sizeHint)
	for src, protos := range c {
		for proto, ports := range protos {
			for port, n := range ports {
				out[packetKey{src.Unmap(), proto, port}] = n
			}
		}
	}
	return out
}

// counterDelta is what counter k grew by since prev; a counter that is new or
// went down (evicted from the LRU map and recreated, or the program reloaded)
// counts from zero.
func counterDelta(prev map[packetKey]uint64, k packetKey, n uint64) uint64 {
	if p, ok := prev[k]; ok && n >= p {
		return n - p
	}
	return n
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// PublicAddr reports whether a is a public internet address: not private (RFC
// 1918, ULA), CGNAT, loopback, link-local, multicast or unspecified. What reaches
// the edge from outside comes from such addresses, to the VIP; the rest is the
// lab's own traffic.
func PublicAddr(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsValid() && !a.IsPrivate() && !cgnat.Contains(a) && !a.IsLoopback() &&
		!a.IsLinkLocalUnicast() && !a.IsLinkLocalMulticast() && !a.IsMulticast() && !a.IsUnspecified()
}
