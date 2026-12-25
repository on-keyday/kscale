package sourceblock

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
)

// Verdict blocks: single addresses the wasm modules of the popcache nodes asked to
// block. The control plane reads each node's full set (reconcile/sourceverdict.go)
// and pushes what passes the checks here together with the declared blocks.
//
// A popcache node faces the Internet, so it is trusted with little. Unless an
// administrator declared a module with can_block_sources, nothing it sends has any
// effect: the control plane goes by its own declarations, not by what the node says
// its modules may do. With such a module, a taken-over node can report in its name,
// and so stop a bounded number of single global addresses, outside
// --source-block-protect and what the l4_routes admit by address, for as long as it
// keeps asking and an hour after. It cannot change a declared block, take a place in
// the l4lb's map from one, or use up the places of the other nodes.
//
// The control plane keeps verdicts in memory only: the nodes hold them and are read
// again after its restart, and an attack does not turn into writes of the desired
// state. (Each l4lb writes the set it was pushed to its checkpoint, so how often a
// push may happen is bounded: SourceVerdicts' tick, and minExtension.)

const (
	// MaxVerdictLifetime is how far ahead a verdict may end.
	MaxVerdictLifetime = time.Hour
	// verdictClockSkew is how much further ahead it may look because the node's
	// clock is not the control plane's.
	verdictClockSkew = time.Minute
	// MaxVerdictsPerNode and MaxVerdicts bound what one node and all nodes may
	// have blocked at a time. MaxVerdicts leaves half of the l4lb's map free.
	MaxVerdictsPerNode = 128
	MaxVerdicts        = MaxBlocks / 2
	// minExtension: a verdict that would end less than this much later than the one
	// in force leaves that one as it is.
	minExtension = time.Minute
	// releaseHold is how long verdicts on an address are ignored after an
	// administrator released it. Every verdict from before the release has ended by
	// then; one a module gives anew during the hold takes effect after it.
	// A restart of the control plane forgets the hold.
	releaseHold = MaxVerdictLifetime + verdictClockSkew
	// MaxReported is how many of the verdicts a node sends are looked at. A node
	// holds no more than MaxVerdictsPerNode.
	MaxReported = 2 * MaxVerdictsPerNode
	// maxRefusedPerNode bounds the refusals kept per node.
	maxRefusedPerNode = 16
)

// Reported is one verdict as a node sent it: unchecked.
type Reported struct {
	Address  string
	Expires  time.Time
	ModuleID uint32
	Reason   string
}

type verdict struct {
	Block
	moduleID uint32
	reason   string
}

type nodeVerdicts struct {
	read     time.Time
	accepted map[netip.Prefix]verdict
	refused  []string
}

// Verdicts holds the accepted verdicts of every node. The zero value is not
// usable; a nil *Verdicts is an empty one.
type Verdicts struct {
	// protected is called without mu held, as permitted is.
	protected ProtectedFunc
	// permitted returns the ids of the modules declared now that may block. It is
	// called without mu held.
	permitted func() map[uint32]bool

	mu       sync.Mutex
	nodes    map[string]*nodeVerdicts
	held     map[netip.Prefix]time.Time // released by an administrator, until
	onChange []func()
}

// NewVerdicts returns an empty set. protected is what no verdict may block; permitted
// returns the declared modules that may block (wasmmodule.Handlers.SourceBlockers).
func NewVerdicts(protected ProtectedFunc, permitted func() map[uint32]bool) *Verdicts {
	return &Verdicts{protected: protected, permitted: permitted, nodes: map[string]*nodeVerdicts{}, held: map[netip.Prefix]time.Time{}}
}

// OnChange registers a callback for Release and Notify.
func (v *Verdicts) OnChange(f func()) {
	v.mu.Lock()
	v.onChange = append(v.onChange, f)
	v.mu.Unlock()
}

// Notify runs the callbacks. Set does not: its caller calls Notify once for all
// the nodes it read, so that the l4lbs get at most one push per round.
func (v *Verdicts) Notify() {
	v.mu.Lock()
	cbs := append([]func(){}, v.onChange...)
	v.mu.Unlock()
	for _, f := range cbs {
		f()
	}
}

// Set replaces node's verdicts with those of reported that pass the checks, and
// reports whether that changed them. declared are the stored source blocks.
//
// When a limit is reached, the addresses already blocked for the node keep their
// places: new ones cannot push them out.
func (v *Verdicts) Set(node string, reported []Reported, declared []*pbaccess.ResourceSourceBlockActionGetResponseDTO, now time.Time) (changed bool) {
	live, _ := Live(declared, now)
	permitted, protected := v.permitted(), v.protected.Now()
	reported = reported[:min(len(reported), MaxReported)]
	v.mu.Lock()
	defer v.mu.Unlock()
	for p, until := range v.held {
		if !until.After(now) {
			delete(v.held, p)
		}
	}
	old := v.nodes[node]
	if old == nil {
		old = &nodeVerdicts{}
	}
	others := 0
	for n, nv := range v.nodes {
		if n == node {
			continue
		}
		// Whatever a node not read for this long had has ended.
		if now.Sub(nv.read) > releaseHold {
			delete(v.nodes, n)
			continue
		}
		for _, o := range nv.accepted {
			if o.Expires.After(now) && permitted[o.moduleID] {
				others++
			}
		}
	}

	next := &nodeVerdicts{read: now, accepted: map[netip.Prefix]verdict{}}
	moreRefused := 0
	refuse := func(r Reported, err error) {
		if len(next.refused) == maxRefusedPerNode {
			moreRefused++
			return
		}
		next.refused = append(next.refused, fmt.Sprintf("%.64q by %s (module %d): %v", r.Address, node, r.ModuleID, err))
	}
	var fresh []verdict
	var freshReq []Reported
	for _, r := range reported {
		b, err := v.check(r, permitted, protected, live, now)
		if err != nil {
			refuse(r, err)
			continue
		}
		d := verdict{Block: b, moduleID: r.ModuleID, reason: cleanReason(r.Reason)}
		// An entry in force takes its place first.
		if o, ok := old.accepted[b.Prefix]; ok && o.Expires.After(now) {
			if ext := d.Expires.Sub(o.Expires); ext > 0 && ext < minExtension {
				d.Expires = o.Expires
			}
			next.accepted[b.Prefix] = d
			continue
		}
		fresh, freshReq = append(fresh, d), append(freshReq, r)
	}
	for i, d := range fresh {
		if _, ok := next.accepted[d.Prefix]; !ok {
			if len(next.accepted) >= MaxVerdictsPerNode {
				refuse(freshReq[i], fmt.Errorf("the node already has %d addresses blocked", MaxVerdictsPerNode))
				continue
			}
			if others+len(next.accepted) >= MaxVerdicts {
				refuse(freshReq[i], fmt.Errorf("the nodes already have %d addresses blocked", MaxVerdicts))
				continue
			}
		}
		next.accepted[d.Prefix] = d
	}
	if moreRefused > 0 {
		next.refused = append(next.refused, fmt.Sprintf("%d more by %s", moreRefused, node))
	}

	changed = len(next.accepted) != len(old.accepted)
	for p, d := range next.accepted {
		if o, ok := old.accepted[p]; !ok || !o.Expires.Equal(d.Expires) {
			changed = true
		}
	}
	if len(next.accepted) == 0 && len(next.refused) == 0 {
		delete(v.nodes, node)
	} else {
		v.nodes[node] = next
	}
	return changed
}

// check turns r into a block, or says why it may not be one. permitted are the
// modules that may block, live the declared blocks in force.
func (v *Verdicts) check(r Reported, permitted map[uint32]bool, protected Protected, live []Block, now time.Time) (Block, error) {
	if !permitted[r.ModuleID] {
		return Block{}, fmt.Errorf("no wasm_module %d with can_block_sources is declared", r.ModuleID)
	}
	p, err := ParsePrefix(r.Address)
	if err != nil {
		return Block{}, fmt.Errorf("not an address")
	}
	if !p.IsSingleIP() {
		return Block{}, fmt.Errorf("a verdict covers one address, not a /%d", p.Bits())
	}
	if err := CheckPrefix(p, protected); err != nil {
		return Block{}, err
	}
	if !r.Expires.After(now) {
		return Block{}, fmt.Errorf("already ended")
	}
	if r.Expires.Sub(now) > MaxVerdictLifetime+verdictClockSkew {
		return Block{}, fmt.Errorf("ends more than %s ahead", MaxVerdictLifetime)
	}
	if until, ok := v.held[p]; ok && until.After(now) {
		return Block{}, fmt.Errorf("released by an administrator; ignored until %s", until.UTC().Format(time.RFC3339))
	}
	for _, b := range live {
		if b.Prefix.Overlaps(p) {
			return Block{}, fmt.Errorf("already covered by the declared block %s", b.Prefix)
		}
	}
	return Block{Prefix: p, Expires: r.Expires}, nil
}

// cleanReason keeps a reason to one bounded line: it may quote what a client sent.
func cleanReason(s string) string {
	s = strings.Clone(s[:min(len(s), MaxReasonLen)]) // not a part of a huge message
	s = strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(s, "?"))
	if len(s) > MaxReasonLen {
		s = strings.ToValidUTF8(s[:MaxReasonLen], "")
	}
	return s
}

// Release drops every node's verdict on the single address p and ignores new ones
// for releaseHold: the nodes still hold theirs, and would block it again at once.
func (v *Verdicts) Release(p netip.Prefix, now time.Time) {
	if v == nil || !p.IsSingleIP() {
		return
	}
	v.mu.Lock()
	v.held[p] = now.Add(releaseHold)
	dropped := false
	for _, nv := range v.nodes {
		if _, ok := nv.accepted[p]; ok {
			delete(nv.accepted, p)
			dropped = true
		}
	}
	v.mu.Unlock()
	if dropped {
		v.Notify()
	}
}

// AddTo returns declared (Pushable's blocks) with the verdicts in force at now
// that no declared block overlaps, up to MaxBlocks in all: declared blocks come
// first, and the nodes take turns at the places left. An address several nodes
// reported is there once, until the last expiry. A verdict whose module lost the
// permission since, or whose address is protected since, is left out, also when its
// node can no longer be asked.
func (v *Verdicts) AddTo(declared []Block, now time.Time) []Block {
	if v == nil {
		return declared
	}
	permitted, protected := v.permitted(), v.protected.Now()
	last := map[netip.Prefix]time.Time{}
	v.mu.Lock()
	byNode := make([][]netip.Prefix, 0, len(v.nodes))
	for _, node := range slices.Sorted(maps.Keys(v.nodes)) {
		var ps []netip.Prefix
		for p, d := range v.nodes[node].accepted {
			if !d.Expires.After(now) || !permitted[d.moduleID] || overlapsAny(p, declared) || protected.check(p) != nil {
				continue
			}
			ps = append(ps, p)
			if d.Expires.After(last[p]) {
				last[p] = d.Expires
			}
		}
		slices.SortFunc(ps, comparePrefixes)
		byNode = append(byNode, ps)
	}
	v.mu.Unlock()
	var add []Block
	taken := map[netip.Prefix]bool{}
	for turn := 0; turn < MaxVerdictsPerNode; turn++ {
		for _, ps := range byNode {
			if turn < len(ps) && !taken[ps[turn]] && len(declared)+len(add) < MaxBlocks {
				taken[ps[turn]] = true
				add = append(add, Block{Prefix: ps[turn], Expires: last[ps[turn]]})
			}
		}
	}
	slices.SortFunc(add, func(a, b Block) int { return comparePrefixes(a.Prefix, b.Prefix) })
	return append(slices.Clone(declared), add...)
}

func comparePrefixes(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) }

func overlapsAny(p netip.Prefix, blocks []Block) bool {
	for _, b := range blocks {
		if b.Prefix.Overlaps(p) {
			return true
		}
	}
	return false
}

// describe lists the accepted verdicts in force and the refused ones. pushed is
// what AddTo returned: an accepted verdict that is not in it says so.
func (v *Verdicts) describe(pushed []Block, now time.Time) (entries, refused []string) {
	if v == nil {
		return nil, nil
	}
	permitted := v.permitted()
	in := map[netip.Prefix]bool{}
	for _, b := range pushed {
		in[b.Prefix] = true
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	for node, nv := range v.nodes {
		for p, d := range nv.accepted {
			if !d.Expires.After(now) || !permitted[d.moduleID] {
				continue
			}
			line := fmt.Sprintf("%s until %s by %s (module %d): %q", p.Addr(), d.Expires.UTC().Format(time.RFC3339), node, d.moduleID, d.reason)
			if !in[p] {
				line += " (not pushed: a declared block covers it, it is protected by now, or the l4lb's map is full)"
			}
			entries = append(entries, line)
		}
		refused = append(refused, nv.refused...)
	}
	sort.Strings(entries)
	sort.Strings(refused)
	return entries, refused
}
