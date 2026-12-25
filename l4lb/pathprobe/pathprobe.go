// Package pathprobe measures, from an l4lb front, whether what the balancer sends to a
// destination node arrives there: per destination the reachability, the round trip time
// and the loss.
//
// The control plane makes a node a destination because its agent is connected and
// reports; nothing of that says that the front's IPIP reaches the node, is taken out of
// the tunnel (the tunnel device, its rp_filter) and is delivered to the VIP on lo. A
// probe takes that way: a frame as lb_main (l4lb/c/lb.c) sends it, with the same
// outer headers and MAC addresses and of the full MTU, that holds an ICMP echo request
// from the front to the VIP. The node's kernel answers it, so nothing on the node
// listens for probes. Its reply has the VIP as its source and is not encapsulated, like
// a reply to a client, but goes to the front.
//
// What a result means:
//   - reachable: the front's IPIP is delivered to the VIP on that node. It does not say
//     that a service listens there, nor that the node reaches clients elsewhere, nor
//     that the front's XDP program forwards: the probe is sent by the agent.
//   - unreachable: no answer. The way there, the decapsulation or the way back is
//     broken; a probe cannot tell which, nor whether smaller packets would arrive. A
//     node that does not answer echo requests at all (icmp_echo_ignore_all, a firewall)
//     looks the same; its last_success stays 0.
//
// The result is a report and nothing acts on it. A machine on the front's link could
// answer for a node only by seeing the probe, as each has its own random bytes.
//
// Only the IPv4 VIP is probed, not the path of the IPv6 one (protocol 41).
package pathprobe

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/on-keyday/kscale/internal/safe"
	"github.com/on-keyday/kscale/stat"
)

const (
	// Interval is how often each destination is probed.
	Interval = time.Second
	// timeout is after how long without an answer a probe is lost.
	// Less than Interval, so that a round normally settles the one before it.
	timeout = 800 * time.Millisecond
	// downAfter is how many probes lost in a row make a destination unreachable.
	downAfter = 3
	// window is how many of the last probes the loss and the RTT are of (a minute).
	window = 60
)

// The states of a pair.
const (
	StateUnknown     = "unknown"
	StateReachable   = "reachable"
	StateUnreachable = "unreachable"
)

// Targets is what is to be probed.
type Targets struct {
	Interface string
	VIP       netip.Addr // IPv4
	MTU       uint16     // of the encapsulated packet, as the balancer's
	Self      Node
	Dests     []Node
}

// Prober probes the destinations that targets names, for as long as Run runs.
type Prober struct {
	// targets is asked before every round. nil: nothing is to be probed; an error says
	// why nothing can be, though it should.
	targets func() (*Targets, error)
	open    func(iface string, id uint16) (io.ReadWriteCloser, error)
	// hasAddr reports whether this node has the address on an interface.
	hasAddr func(netip.Addr) bool
	logger  *slog.Logger

	id   uint16
	tag  [tagLen]byte
	link *link // nil: none open. Only Run's goroutine uses the field.

	mu      sync.Mutex
	seq     uint16
	pairs   map[netip.Addr]*pair
	pending map[uint16]probe // by sequence number
	problem string
}

// link is an open socket and its reader.
type link struct {
	io.ReadWriteCloser
	iface string
	ended atomic.Bool // the reader: the socket failed or was closed
}

type probe struct {
	pair      *pair
	challenge challenge
	sent      time.Time
}

// pair is what is known of the path to one destination.
type pair struct {
	path        path
	results     []result // the last ones, oldest first, at most window
	sent, lost  uint64
	lastSuccess time.Time
}

type result struct {
	ok  bool
	rtt time.Duration
}

// New returns a Prober. targets must not call it back.
func New(targets func() (*Targets, error), logger *slog.Logger) *Prober {
	return &Prober{targets: targets, open: openPacket, hasAddr: hasAddr, logger: logger,
		id: binary.BigEndian.Uint16(random(2)), tag: [tagLen]byte(random(tagLen)), pairs: map[netip.Addr]*pair{}, pending: map[uint16]probe{}}
}

// Tag is what the echo data of each of its probes begins with, and so of each answer.
// It is random and stays the same as long as the Prober.
func (p *Prober) Tag() [tagLen]byte { return p.tag }

func random(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b) // never fails
	return b
}

func hasAddr(a netip.Addr) bool {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	return slices.ContainsFunc(addrs, func(x net.Addr) bool {
		n, ok := x.(*net.IPNet)
		return ok && n.IP.Equal(a.AsSlice())
	})
}

// Run probes until ctx ends.
func (p *Prober) Run(ctx context.Context) {
	t := time.NewTicker(Interval)
	defer t.Stop()
	defer p.closeLink()
	for {
		p.round(time.Now())
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// round settles the probes that are out for too long and sends the next ones.
func (p *Prober) round(now time.Time) {
	p.expire(now)
	t, err := p.targets()
	if err == nil && t != nil && p.hasAddr(t.VIP) {
		// The answers would not come, whatever the path is like: to send one, a node
		// asks for the front's MAC address with the VIP as the sender, and a kernel
		// ignores an ARP request from an address of its own.
		err = fmt.Errorf("this front has the VIP %s on an interface: destinations cannot answer it", t.VIP)
	}
	if err == nil && t != nil {
		err = p.connect(t.Interface)
	}
	if err != nil || t == nil {
		p.closeLink()
		if err != nil {
			// The destinations stand; it is this front that cannot probe them now.
			p.pause()
		} else {
			p.forget()
		}
		p.setProblem(err)
		return
	}
	p.setProblem(p.send(t))
}

// expire counts the probes sent at least timeout before now as lost.
func (p *Prober) expire(now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for seq, pr := range p.pending {
		if now.Sub(pr.sent) >= timeout {
			delete(p.pending, seq)
			pr.pair.add(result{})
		}
	}
}

// forget drops what is known of the paths while there is nothing to probe: it would go stale.
func (p *Prober) forget() {
	p.mu.Lock()
	defer p.mu.Unlock()
	clear(p.pairs)
	clear(p.pending)
}

// pause keeps each destination and what it totals but drops the results of the last probes,
// which no probe of this round answers any more. forget would make sent and lost begin
// again at 0 over a problem that lasts a second, and the counters of a destination would
// jump back every time.
func (p *Prober) pause() {
	p.mu.Lock()
	defer p.mu.Unlock()
	clear(p.pending)
	for _, pr := range p.pairs {
		pr.results = nil
	}
}

func (p *Prober) setProblem(err error) {
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	p.mu.Lock()
	changed := p.problem != msg
	p.problem = msg
	p.mu.Unlock()
	if changed && msg != "" {
		p.logger.Warn("l4lb: path probe", "problem", msg)
	}
}

// connect makes p.link a working one on iface.
func (p *Prober) connect(iface string) error {
	if p.link != nil && p.link.iface == iface && !p.link.ended.Load() {
		return nil
	}
	p.closeLink()
	conn, err := p.open(iface, p.id)
	if err != nil {
		return fmt.Errorf("open a packet socket on %s: %w", iface, err)
	}
	l := &link{ReadWriteCloser: conn, iface: iface}
	p.link = l
	go func() {
		defer safe.Recover(p.logger, "path probe reader")
		defer l.ended.Store(true)
		buf := make([]byte, 1<<16)
		for {
			n, err := l.Read(buf)
			if err != nil {
				return
			}
			p.receive(buf[:n], time.Now())
		}
	}()
	return nil
}

func (p *Prober) closeLink() {
	if p.link != nil {
		_ = p.link.Close()
		p.link = nil
	}
}

// send sends one probe to every destination of t and drops the pairs that are not in it.
// It returns the errors of those that could not be sent; they count as lost. (XDP_TX does
// not pass the queueing and the MTU check of the interface that may have refused them, so
// the balancer's packets can still have left.)
func (p *Prober) send(t *Targets) error {
	var errs []error
	current := map[netip.Addr]bool{}
	for _, d := range t.Dests {
		if d.Addr == t.Self.Addr || current[d.Addr] {
			continue // a frame to the front itself does not come back to it
		}
		pt, err := newPath(t, d)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		current[d.Addr] = true
		c := challenge(append(p.tag[:], random(challengeLen-tagLen)...))
		seq := p.begin(pt, c)
		frame, err := pt.request(p.id, seq, c)
		if err == nil {
			p.stamp(seq, time.Now())
			_, err = p.link.Write(frame)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("send to %s: %w", d.Addr, err))
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for addr, pr := range p.pairs {
		if !current[addr] {
			p.dropPendingLocked(pr)
			delete(p.pairs, addr)
		}
	}
	return errors.Join(errs...)
}

// begin registers a probe on pt and returns its sequence number. If the path to the
// destination is another one than before, it starts afresh, without the probes under way.
func (p *Prober) begin(pt path, c challenge) uint16 {
	p.mu.Lock()
	defer p.mu.Unlock()
	pr := p.pairs[pt.dest]
	if pr == nil {
		pr = &pair{path: pt}
		p.pairs[pt.dest] = pr
	} else if pr.path != pt {
		p.dropPendingLocked(pr)
		pr.path, pr.results, pr.lastSuccess = pt, nil, time.Time{} // the totals only grow
	}
	p.seq++
	p.pending[p.seq] = probe{pair: pr, challenge: c, sent: time.Now()}
	return p.seq
}

func (p *Prober) stamp(seq uint16, now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	pr := p.pending[seq]
	pr.sent = now
	p.pending[seq] = pr
}

func (p *Prober) dropPendingLocked(pr *pair) {
	for seq, q := range p.pending {
		if q.pair == pr {
			delete(p.pending, seq)
		}
	}
}

// receive takes a frame from the interface. Only the answer to a probe under way counts;
// it settles the probe, so a repeated one is ignored.
func (p *Prober) receive(frame []byte, now time.Time) {
	r, err := parseReply(frame)
	if err != nil || r.Echo.Identifier != p.id {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	pr, ok := p.pending[r.Echo.Sequence]
	if !ok || !pr.pair.path.answers(r, pr.challenge) {
		return
	}
	rtt := now.Sub(pr.sent)
	if rtt >= timeout {
		return // the next round counts it as lost
	}
	delete(p.pending, r.Echo.Sequence)
	pr.pair.add(result{ok: true, rtt: rtt})
	pr.pair.lastSuccess = now
}

func (pr *pair) add(r result) {
	pr.sent++
	if !r.ok {
		pr.lost++
	}
	if len(pr.results) == window {
		pr.results = append(pr.results[:0], pr.results[1:]...)
	}
	pr.results = append(pr.results, r)
}

// state: an answer makes the pair reachable at once, downAfter losses in a row
// unreachable; fewer since the first probe leave it unknown.
func (pr *pair) state() string {
	for i := range pr.results {
		if pr.results[len(pr.results)-1-i].ok {
			return StateReachable
		}
		if i+1 == downAfter {
			return StateUnreachable
		}
	}
	return StateUnknown
}

func (pr *pair) stat() stat.PathProbeStat {
	st := stat.PathProbeStat{Dest: pr.path.dest.String(), State: pr.state(), SentTotal: pr.sent, LostTotal: pr.lost}
	var sum time.Duration
	ok := 0
	for _, r := range pr.results {
		if r.ok {
			ok++
			sum += r.rtt
		}
	}
	if ok > 0 {
		st.ProbeRTT = sum / time.Duration(ok)
	}
	if n := len(pr.results); n > 0 {
		st.Loss = float64(n-ok) / float64(n)
	}
	if !pr.lastSuccess.IsZero() {
		st.LastSuccess = uint64(pr.lastSuccess.Unix())
	}
	return st
}

// Stat returns what is known of each destination, in the order of their addresses, and
// what keeps the probes from being sent ("": nothing).
func (p *Prober) Stat() ([]stat.PathProbeStat, string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	pairs := make([]*pair, 0, len(p.pairs))
	for _, pr := range p.pairs {
		pairs = append(pairs, pr)
	}
	sort.Slice(pairs, func(i, j int) bool { return pairs[i].path.dest.Less(pairs[j].path.dest) })
	var out []stat.PathProbeStat
	for _, pr := range pairs {
		out = append(out, pr.stat())
	}
	return out, p.problem
}
