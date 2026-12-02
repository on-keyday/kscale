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
	node   string
	boot   int64
	seq    atomic.Uint64
	prev   map[packetKey]uint64
	primed bool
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
// from zero. Not safe for concurrent use.
func (p *PacketSampler) Deltas(now time.Time, c PacketCounts) ([]Record, func()) {
	cur := make(map[packetKey]uint64, len(p.prev))
	for src, protos := range c {
		for proto, ports := range protos {
			for port, n := range ports {
				cur[packetKey{src.Unmap(), proto, port}] = n
			}
		}
	}
	commit := func() { p.prev, p.primed = cur, true }
	if !p.primed {
		return nil, commit
	}
	var recs []Record
	for k, n := range cur {
		delta := n
		if prev, ok := p.prev[k]; ok && n >= prev {
			delta = n - prev
		}
		if delta == 0 || !PublicAddr(k.src) {
			continue
		}
		recs = append(recs, Record{
			Kind:    KindPackets,
			ID:      fmt.Sprintf("%s-%d-p%d", p.node, p.boot, p.seq.Add(1)),
			TS:      now.UTC(),
			Node:    p.node,
			SrcIP:   k.src.String(),
			Proto:   k.proto,
			Headers: map[string][]string{},
			Packets: &PacketCount{Protocol: k.proto, Port: int(k.port), Packets: delta},
		})
	}
	return recs, commit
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
