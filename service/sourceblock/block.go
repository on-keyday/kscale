// Package sourceblock is the source_block resource: a source prefix whose
// VIP-destined packets every l4lb drops in XDP until an expiry. The generated
// store holds the declarations; this file checks them (shape, the bounds that
// keep a block from locking out the platform's own paths, the set's limits)
// and turns them into the set the reconcile loop (reconcile/sourceblock.go)
// pushes.
package sourceblock

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
)

// The widest prefixes a block may have (l4lbdrv.SourceBlockMinBits4/6, which the
// l4lb enforces as well; block_test.go checks the two agree).
const (
	MinBits4 = 16
	MinBits6 = 32
)

// MaxBlocks is the most blocks the l4lb takes: its trie's size
// (SOURCE_BLOCK_MAP_SIZE, l4lb/c/lb.c). Past it apply refuses a new block.
const MaxBlocks = 1024

// MaxLifetime is how far ahead an expiry may be. Every block ends by itself, so
// a forgotten or mistaken one does not stay; a lasting block is re-applied.
const MaxLifetime = 30 * 24 * time.Hour

// MaxReasonLen bounds the reason.
const MaxReasonLen = 256

// v4Mapped is ::ffff:0:0/96: IPv4 sources in the l4lb's trie.
var v4Mapped = netip.MustParsePrefix("::ffff:0:0/96")

// nonGlobal are ranges a block may not overlap: sources there are the
// platform's own (the lab LAN, nodes, pods, loopback) or cannot be a real
// Internet client, so blocking them can only cut off something of ours.
// Documentation ranges (RFC 5737, RFC 3849) are not listed: they are not
// routed, and tests use them.
var nonGlobal = mustPrefixes(
	"0.0.0.0/8",      // "this network"
	"10.0.0.0/8",     // RFC 1918
	"100.64.0.0/10",  // RFC 6598 shared address space (CGNAT)
	"127.0.0.0/8",    // loopback
	"169.254.0.0/16", // link-local
	"172.16.0.0/12",  // RFC 1918
	"192.168.0.0/16", // RFC 1918
	"224.0.0.0/4",    // multicast
	"240.0.0.0/4",    // reserved, broadcast
	"::/128",         // unspecified
	"::1/128",        // loopback
	"fc00::/7",       // unique local
	"fe80::/10",      // link-local
	"ff00::/8",       // multicast
)

func mustPrefixes(ss ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

// ParsePrefix reads a declared prefix: a CIDR, or a bare address (/32, /128).
// The result is canonical: masked, and an IPv4-mapped IPv6 prefix of /96 or
// longer written as IPv4 (the same key in the l4lb's trie).
func ParsePrefix(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	var p netip.Prefix
	if strings.Contains(s, "/") {
		var err error
		if p, err = netip.ParsePrefix(s); err != nil {
			return netip.Prefix{}, fmt.Errorf("prefix %q: %w", s, err)
		}
	} else {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("prefix %q: want a CIDR or an address", s)
		}
		if a.Zone() != "" {
			return netip.Prefix{}, fmt.Errorf("prefix %q: no zone allowed", s)
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	if a := p.Addr(); a.Is4In6() && p.Bits() >= 96 {
		p = netip.PrefixFrom(a.Unmap(), p.Bits()-96)
	}
	return p.Masked(), nil
}

// CheckPrefix refuses a prefix that is too wide, that covers IPv4 through the
// IPv4-mapped range, or that overlaps a non-global range or one of protected.
// p must be canonical (ParsePrefix).
func CheckPrefix(p netip.Prefix, protected []netip.Prefix) error {
	if p.Addr().Is4() {
		if p.Bits() < MinBits4 {
			return fmt.Errorf("%s: an IPv4 block must be /%d or narrower", p, MinBits4)
		}
	} else {
		if p.Bits() < MinBits6 {
			return fmt.Errorf("%s: an IPv6 block must be /%d or narrower", p, MinBits6)
		}
		if p.Overlaps(v4Mapped) {
			return fmt.Errorf("%s: covers the IPv4-mapped range %s (write IPv4 prefixes as IPv4)", p, v4Mapped)
		}
	}
	for _, n := range nonGlobal {
		if p.Overlaps(n) {
			return fmt.Errorf("%s: overlaps %s, which is not a global address range (the platform's own sources live there)", p, n)
		}
	}
	for _, n := range protected {
		if p.Overlaps(n) {
			return fmt.Errorf("%s: overlaps the protected range %s (--source-block-protect)", p, n)
		}
	}
	return nil
}

// ParseProtected reads --source-block-protect: comma-separated CIDRs or bare
// addresses.
func ParseProtected(s string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, f := range strings.Split(s, ",") {
		if f = strings.TrimSpace(f); f == "" {
			continue
		}
		p, err := ParsePrefix(f)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

// ParseExpiry reads expires_at: an RFC 3339 time, or a positive duration from
// now. It must lie after now and at most MaxLifetime ahead.
func ParseExpiry(s string, now time.Time) (time.Time, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, fmt.Errorf("expires_at is required (an RFC 3339 time, or a duration such as 24h)")
	}
	var t time.Time
	if d, err := time.ParseDuration(s); err == nil {
		if d <= 0 {
			return time.Time{}, fmt.Errorf("expires_at %q: the duration must be positive", s)
		}
		t = now.Add(d)
	} else if t, err = time.Parse(time.RFC3339, s); err != nil {
		return time.Time{}, fmt.Errorf("expires_at %q: want an RFC 3339 time or a duration such as 24h", s)
	}
	// Stored to the second: check what is stored.
	t = t.UTC().Truncate(time.Second)
	if !t.After(now) {
		return time.Time{}, fmt.Errorf("expires_at %s is not in the future", t.Format(time.RFC3339))
	}
	if t.Sub(now) > MaxLifetime {
		return time.Time{}, fmt.Errorf("expires_at %s is more than %s ahead", t.Format(time.RFC3339), MaxLifetime)
	}
	return t, nil
}

// Block is a stored declaration read back.
type Block struct {
	Prefix  netip.Prefix
	Expires time.Time
}

// Read reads a stored declaration (as Apply stored it: canonical prefix, RFC
// 3339 expiry).
func Read(it *pbaccess.ResourceSourceBlockActionGetResponseDTO) (Block, error) {
	p, err := ParsePrefix(it.Prefix)
	if err != nil {
		return Block{}, err
	}
	t, err := time.Parse(time.RFC3339, it.ExpiresAt)
	if err != nil {
		return Block{}, fmt.Errorf("source_block %s: expires_at %q: %w", it.Prefix, it.ExpiresAt, err)
	}
	return Block{Prefix: p, Expires: t}, nil
}

// ValidateSet refuses more than MaxBlocks blocks and two blocks that overlap:
// the l4lb's trie answers with the longest match only, so of two overlapping
// blocks the narrower one would hide the other (also after it expired), and a
// packet is counted against one block.
func ValidateSet(blocks []Block) error {
	if len(blocks) > MaxBlocks {
		return fmt.Errorf("%d source blocks: the l4lb takes at most %d", len(blocks), MaxBlocks)
	}
	sorted := append([]Block(nil), blocks...)
	// Sorted by (address, bits), a set without overlaps is a run of disjoint
	// ranges in address order, so a prefix can only overlap the one just
	// before it (one that contains it starts at or before it, and anything
	// between the two would lie inside the container already).
	sort.Slice(sorted, func(i, j int) bool {
		if c := sorted[i].Prefix.Addr().Compare(sorted[j].Prefix.Addr()); c != 0 {
			return c < 0
		}
		return sorted[i].Prefix.Bits() < sorted[j].Prefix.Bits()
	})
	for i := 1; i < len(sorted); i++ {
		o, b := sorted[i-1].Prefix, sorted[i].Prefix
		if o == b {
			return fmt.Errorf("source block %s is declared twice", b)
		}
		if o.Overlaps(b) {
			return fmt.Errorf("source blocks %s and %s overlap", o, b)
		}
	}
	return nil
}

// Live returns the declared blocks that have not expired at now, in a stable
// order, and the prefixes of those that have (or cannot be read).
func Live(items []*pbaccess.ResourceSourceBlockActionGetResponseDTO, now time.Time) (live []Block, expired []string) {
	for _, it := range items {
		b, err := Read(it)
		if err != nil || !b.Expires.After(now) {
			expired = append(expired, it.Prefix)
			continue
		}
		live = append(live, b)
	}
	sort.Slice(live, func(i, j int) bool { return live[i].Prefix.String() < live[j].Prefix.String() })
	sort.Strings(expired)
	return live, expired
}

// Pushable returns the blocks to push to the l4lbs at now, and one line per
// stored block it leaves out. Apply already refuses all of these, so this only
// matters for a set stored some other way: one restored from before a range
// was added to --source-block-protect (protected is re-checked here), or
// written by a version with other rules. Left out: an unreadable or expired
// entry (expired ones silently), one that fails CheckPrefix, one that overlaps
// a block before it in address order, and those past MaxBlocks. Without this an
// l4lb would refuse the whole set, and no block would change anywhere.
func Pushable(items []*pbaccess.ResourceSourceBlockActionGetResponseDTO, now time.Time, protected []netip.Prefix) (push []Block, skipped []string) {
	var cand []Block
	for _, it := range items {
		b, err := Read(it)
		if err != nil {
			skipped = append(skipped, fmt.Sprintf("%s: not pushed: unreadable: %v", it.Prefix, err))
			continue
		}
		if !b.Expires.After(now) {
			continue
		}
		if err := CheckPrefix(b.Prefix, protected); err != nil {
			skipped = append(skipped, fmt.Sprintf("%s: not pushed: %v", it.Prefix, err))
			continue
		}
		cand = append(cand, b)
	}
	sort.Slice(cand, func(i, j int) bool {
		if c := cand[i].Prefix.Addr().Compare(cand[j].Prefix.Addr()); c != 0 {
			return c < 0
		}
		return cand[i].Prefix.Bits() < cand[j].Prefix.Bits()
	})
	// The kept blocks are disjoint and in address order, so a candidate can
	// only overlap the last one kept (see ValidateSet).
	for _, b := range cand {
		if n := len(push); n > 0 && push[n-1].Prefix.Overlaps(b.Prefix) {
			skipped = append(skipped, fmt.Sprintf("%s: not pushed: overlaps %s", b.Prefix, push[n-1].Prefix))
			continue
		}
		if len(push) == MaxBlocks {
			skipped = append(skipped, fmt.Sprintf("%s: not pushed: past the %d blocks the l4lb takes", b.Prefix, MaxBlocks))
			continue
		}
		push = append(push, b)
	}
	sort.Strings(skipped)
	return push, skipped
}
