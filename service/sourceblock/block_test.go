package sourceblock

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/on-keyday/kscale/l4lb/l4lbdrv"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
)

// The control plane's bounds are the l4lb's: a set the CP accepts must not be
// refused by every l4lb.
func TestBoundsMatchTheL4lb(t *testing.T) {
	if MaxBlocks != l4lbdrv.SOURCE_BLOCK_MAP_SIZE {
		t.Fatalf("MaxBlocks = %d, lb.c SOURCE_BLOCK_MAP_SIZE = %d", MaxBlocks, l4lbdrv.SOURCE_BLOCK_MAP_SIZE)
	}
	if MinBits4 != l4lbdrv.SourceBlockMinBits4 || MinBits6 != l4lbdrv.SourceBlockMinBits6 {
		t.Fatalf("min bits %d/%d, l4lbdrv %d/%d", MinBits4, MinBits6, l4lbdrv.SourceBlockMinBits4, l4lbdrv.SourceBlockMinBits6)
	}
	// The l4lb caps a programmed deadline at the same lifetime, so clock skew on
	// a node cannot make a block outlive the limit Apply enforces here.
	if MaxLifetime != l4lbdrv.SourceBlockMaxLifetime {
		t.Fatalf("MaxLifetime = %v, l4lbdrv SourceBlockMaxLifetime = %v", MaxLifetime, l4lbdrv.SourceBlockMaxLifetime)
	}
}

func TestParsePrefix(t *testing.T) {
	for in, want := range map[string]string{
		"203.0.113.7":            "203.0.113.7/32",
		"203.0.113.77/24":        "203.0.113.0/24",
		" 2001:db8::1 ":          "2001:db8::1/128",
		"2001:db8:1:2::/48":      "2001:db8:1::/48",
		"::ffff:203.0.113.7":     "203.0.113.7/32",
		"::ffff:203.0.113.0/120": "203.0.113.0/24",
	} {
		p, err := ParsePrefix(in)
		if err != nil || p.String() != want {
			t.Errorf("ParsePrefix(%q) = %v, %v; want %s", in, p, err, want)
		}
	}
	for _, in := range []string{"", "x", "203.0.113.0/33", "fe80::1%eth0"} {
		if p, err := ParsePrefix(in); err == nil {
			t.Errorf("ParsePrefix(%q) = %v, want an error", in, p)
		}
	}
}

// CheckPrefix is the lockout guard: too wide, the IPv4-mapped range, a
// non-global range or a protected one (either containing the other) is refused.
func TestCheckPrefix(t *testing.T) {
	protected := Protected{Ranges: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("2001:db8:aa::/48")}}
	ok := []string{"203.0.113.7", "203.0.0.0/16", "2001:db8:1::/48", "192.0.2.0/24"}
	bad := map[string]string{
		"203.0.0.0/15":     "/16 or narrower",
		"2001:db8::/31":    "/32 or narrower",
		"::/32":            "IPv4-mapped",
		"::ffff:0:0/95":    "IPv4-mapped",
		"10.1.2.3":         "10.0.0.0/8",
		"172.20.0.0/16":    "172.16.0.0/12",
		"192.168.1.0/24":   "192.168.0.0/16",
		"100.64.1.1":       "100.64.0.0/10",
		"127.0.0.1":        "127.0.0.0/8",
		"169.254.1.1":      "169.254.0.0/16",
		"224.0.0.1":        "224.0.0.0/4",
		"fd00:1::/48":      "fc00::/7",
		"fe80::/64":        "fe80::/10",
		"ff02::1":          "ff00::/8",
		"198.51.100.9":     "protected range 198.51.100.0/24",
		"198.51.0.0/16":    "protected range 198.51.100.0/24",
		"2001:db8:aa:1::1": "protected range 2001:db8:aa::/48",
		"2001:db8::/32":    "protected range 2001:db8:aa::/48",
	}
	for _, s := range ok {
		p, _ := ParsePrefix(s)
		if err := CheckPrefix(p, protected); err != nil {
			t.Errorf("CheckPrefix(%s) = %v", p, err)
		}
	}
	for s, want := range bad {
		p, err := ParsePrefix(s)
		if err != nil {
			t.Fatal(err)
		}
		err = CheckPrefix(p, protected)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("CheckPrefix(%s) = %v, want %q", p, err, want)
		}
	}
	// Without protected ranges the IPv6 /32 is fine.
	if err := CheckPrefix(netip.MustParsePrefix("2001:db8::/32"), Protected{}); err != nil {
		t.Errorf("CheckPrefix(2001:db8::/32) = %v", err)
	}
}

func TestParseProtected(t *testing.T) {
	ps, err := ParseProtected(" 198.51.100.7, 2001:db8::/48,,")
	if err != nil || len(ps) != 2 || ps[0].String() != "198.51.100.7/32" || ps[1].String() != "2001:db8::/48" {
		t.Fatalf("ParseProtected = %v, %v", ps, err)
	}
	if _, err := ParseProtected("198.51.100.0/24,nope"); err == nil {
		t.Fatal("a bad entry was accepted")
	}
}

func TestParseExpiry(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 500, time.UTC)
	if got, err := ParseExpiry("24h", now); err != nil || !got.Equal(time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)) {
		t.Fatalf("24h = %v, %v", got, err)
	}
	if got, err := ParseExpiry("2026-12-05T09:00:00+09:00", now); err != nil || !got.Equal(time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC)) || got.Location() != time.UTC {
		t.Fatalf("RFC 3339 = %v, %v", got, err)
	}
	for _, s := range []string{"", "-1h", "0s", "2026-12-01T09:00:00Z", "721h", "2027-02-01T00:00:00Z", "tomorrow"} {
		if got, err := ParseExpiry(s, now); err == nil {
			t.Errorf("ParseExpiry(%q) = %v, want an error", s, got)
		}
	}
	if _, err := ParseExpiry("720h", now); err != nil {
		t.Errorf("720h (the limit) refused: %v", err)
	}
}

func blocks(ss ...string) []Block {
	var out []Block
	for _, s := range ss {
		out = append(out, Block{Prefix: netip.MustParsePrefix(s)})
	}
	return out
}

func TestValidateSet(t *testing.T) {
	if err := ValidateSet(blocks("203.0.113.0/25", "203.0.113.128/25", "198.51.100.7/32", "2001:db8::/48", "2001:db8:1::/48")); err != nil {
		t.Fatalf("disjoint set refused: %v", err)
	}
	for _, set := range [][]string{
		{"203.0.113.0/24", "203.0.113.7/32"},
		{"203.0.113.7/32", "198.51.100.0/24", "203.0.0.0/16"},
		{"2001:db8::/32", "2001:db8:5::1/128"},
		{"203.0.113.0/24", "203.0.113.0/24"},
		{"203.0.113.0/25", "198.51.100.0/24", "203.0.113.64/26", "203.0.113.200/32"},
	} {
		if err := ValidateSet(blocks(set...)); err == nil {
			t.Errorf("overlapping set %v accepted", set)
		}
	}
	many := make([]Block, MaxBlocks+1)
	for i := range many {
		many[i] = Block{Prefix: netip.PrefixFrom(netip.AddrFrom4([4]byte{203, 0, byte(i >> 8), byte(i)}), 32)}
	}
	if err := ValidateSet(many[:MaxBlocks]); err != nil {
		t.Fatalf("%d blocks refused: %v", MaxBlocks, err)
	}
	if err := ValidateSet(many); err == nil {
		t.Fatalf("%d blocks accepted", len(many))
	}
}

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func newService(t *testing.T, c *clock) *Service {
	t.Helper()
	return &Service{
		Handlers:  New(),
		Protected: Protect([]netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}, nil),
		Now:       c.now,
	}
}

func apply(s *Service, prefix, expires, reason string) error {
	_, err := s.Apply(context.Background(), &pbaccess.ResourceSourceBlockActionApplyArgsDTO{Prefix: prefix, ExpiresAt: expires, Reason: reason})
	return err
}

// Apply stores the canonical prefix and an absolute RFC 3339 expiry; refuses the
// guard's cases, a missing reason, and an overlap with a live block; an expired
// block neither overlaps nor counts; re-applying a prefix replaces it.
func TestServiceApply(t *testing.T) {
	ctx := context.Background()
	c := &clock{t: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}
	s := newService(t, c)

	if err := apply(s, "203.0.113.77/24", "1h", "SYN-only scanner"); err != nil {
		t.Fatal(err)
	}
	got, err := s.Get(ctx, &pbaccess.ResourceSourceBlockActionGetArgsDTO{Prefix: "203.0.113.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	if got.ExpiresAt != "2026-12-01T01:00:00Z" || got.Reason != "SYN-only scanner" {
		t.Fatalf("stored %+v", got)
	}

	for _, tc := range []struct{ prefix, expires, reason, want string }{
		{"203.0.113.7", "1h", "x", "203.0.113.0/24 and 203.0.113.7/32 overlap"},
		{"203.0.0.0/16", "1h", "x", "203.0.0.0/16 and 203.0.113.0/24 overlap"},
		{"198.51.100.1", "1h", "x", "protected"},
		{"10.0.0.1", "1h", "x", "not a global"},
		{"203.0.0.0/8", "1h", "x", "/16 or narrower"},
		{"192.0.2.1", "", "x", "expires_at is required"},
		{"192.0.2.1", "1000h", "x", "ahead"},
		{"192.0.2.1", "1h", "  ", "reason is required"},
		{"192.0.2.1", "1h", strings.Repeat("r", MaxReasonLen+1), "longer"},
	} {
		err := apply(s, tc.prefix, tc.expires, tc.reason)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("apply %s %q %q = %v, want %q", tc.prefix, tc.expires, tc.reason, err, tc.want)
		}
	}

	// Re-apply: new expiry and reason, same single entry.
	if err := apply(s, "203.0.113.0/24", "2h", "still scanning"); err != nil {
		t.Fatal(err)
	}
	list, _ := s.List(ctx, &pbaccess.ResourceSourceBlockActionListArgsDTO{})
	if len(list.Items) != 1 || list.Items[0].ExpiresAt != "2026-12-01T02:00:00Z" || list.Items[0].Reason != "still scanning" {
		t.Fatalf("after re-apply: %+v", list.Items)
	}

	// Once it has expired, a narrower block inside it is accepted, and Diff
	// reports the expired one until RemoveExpired deletes it.
	c.t = c.t.Add(3 * time.Hour)
	if err := apply(s, "203.0.113.7", "1h", "one host"); err != nil {
		t.Fatalf("narrower block after the wider one expired: %v", err)
	}
	d, _ := s.Diff(ctx, &pbaccess.ResourceSourceBlockActionDiffArgsDTO{})
	if len(d.Entries) != 1 || !strings.HasPrefix(d.Entries[0], "203.0.113.0/24: expired") {
		t.Fatalf("diff = %q", d.Entries)
	}
	if removed := RemoveExpired(ctx, s.Handlers, c.t); len(removed) != 1 || removed[0] != "203.0.113.0/24" {
		t.Fatalf("RemoveExpired = %v", removed)
	}
	list, _ = s.List(ctx, &pbaccess.ResourceSourceBlockActionListArgsDTO{})
	if len(list.Items) != 1 || list.Items[0].Prefix != "203.0.113.7/32" {
		t.Fatalf("after RemoveExpired: %+v", list.Items)
	}
	d, _ = s.Diff(ctx, &pbaccess.ResourceSourceBlockActionDiffArgsDTO{})
	if len(d.Entries) != 0 {
		t.Fatalf("diff = %q", d.Entries)
	}

	// A precondition on a non-canonical spelling is refused rather than
	// applied to another key.
	_, err = s.Apply(ctx, &pbaccess.ResourceSourceBlockActionApplyArgsDTO{Prefix: "203.0.113.7", ExpiresAt: "1h", Reason: "x", ExpectAbsent: true})
	if err == nil || !strings.Contains(err.Error(), "203.0.113.7/32") {
		t.Fatalf("precondition on a non-canonical prefix = %v", err)
	}
}

// The count limit counts live blocks only: a full set refuses one more, and an
// expired block frees its place.
func TestServiceApplyLimit(t *testing.T) {
	c := &clock{t: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}
	s := newService(t, c)
	for i := 0; i < MaxBlocks; i++ {
		expires := "2h"
		if i == 0 {
			expires = "1h"
		}
		if err := apply(s, fmt.Sprintf("203.0.%d.%d", i>>8, i&0xff), expires, "load"); err != nil {
			t.Fatalf("block %d: %v", i, err)
		}
	}
	if err := apply(s, "192.0.2.1", "1h", "one too many"); err == nil || !strings.Contains(err.Error(), "at most") {
		t.Fatalf("block %d = %v", MaxBlocks+1, err)
	}
	c.t = c.t.Add(90 * time.Minute) // the first one expires
	if err := apply(s, "192.0.2.1", "1h", "fits now"); err != nil {
		t.Fatalf("after an expiry: %v", err)
	}
}

func TestLive(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	items := []*pbaccess.ResourceSourceBlockActionGetResponseDTO{
		{Prefix: "203.0.113.0/24", ExpiresAt: "2026-12-01T01:00:00Z"},
		{Prefix: "198.51.100.7/32", ExpiresAt: "2026-12-01T00:00:00Z"}, // expires exactly now
		{Prefix: "2001:db8::/48", ExpiresAt: "2026-12-02T00:00:00Z"},
		{Prefix: "192.0.2.1/32", ExpiresAt: "garbage"},
	}
	live, expired := Live(items, now)
	if len(live) != 2 || live[0].Prefix.String() != "2001:db8::/48" || live[1].Prefix.String() != "203.0.113.0/24" {
		t.Fatalf("live = %v", live)
	}
	if len(expired) != 2 || expired[0] != "192.0.2.1/32" || expired[1] != "198.51.100.7/32" {
		t.Fatalf("expired = %v", expired)
	}
}

// Pushable leaves out what an l4lb would refuse, so one bad stored entry cannot
// stop every push: a block over a range protected after it was declared, the
// later of two overlapping blocks, an unreadable one; expired ones silently.
func TestPushable(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	later := "2026-12-01T01:00:00Z"
	items := []*pbaccess.ResourceSourceBlockActionGetResponseDTO{
		{Prefix: "203.0.113.0/24", ExpiresAt: later},
		{Prefix: "203.0.113.7/32", ExpiresAt: later},  // overlaps the /24
		{Prefix: "198.51.100.7/32", ExpiresAt: later}, // now protected
		{Prefix: "192.0.2.1/32", ExpiresAt: "2026-11-30T00:00:00Z"},
		{Prefix: "192.0.2.2/32", ExpiresAt: "bad"},
		{Prefix: "2001:db8:bad::/48", ExpiresAt: later},
	}
	push, skipped := Pushable(items, now, []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")})
	if len(push) != 2 || push[0].Prefix.String() != "203.0.113.0/24" || push[1].Prefix.String() != "2001:db8:bad::/48" {
		t.Fatalf("push = %v", push)
	}
	if len(skipped) != 3 || !strings.Contains(skipped[0], "192.0.2.2/32: not pushed: unreadable") || !strings.Contains(skipped[1], "198.51.100.7/32: not pushed: 198.51.100.7/32: overlaps the protected range") ||
		!strings.Contains(skipped[2], "203.0.113.7/32: not pushed: overlaps 203.0.113.0/24") {
		t.Fatalf("skipped = %q", skipped)
	}
	many := make([]*pbaccess.ResourceSourceBlockActionGetResponseDTO, MaxBlocks+2)
	for i := range many {
		many[i] = &pbaccess.ResourceSourceBlockActionGetResponseDTO{Prefix: fmt.Sprintf("203.0.%d.%d/32", i>>8, i&0xff), ExpiresAt: later}
	}
	if push, skipped := Pushable(many, now, nil); len(push) != MaxBlocks || len(skipped) != 2 {
		t.Fatalf("over the limit: %d pushed, %d skipped", len(push), len(skipped))
	}
}

// Get and Delete find an entry by any spelling of its prefix; an expiry that
// rounds down to now is refused rather than stored already expired.
func TestServiceCanonicalKeyAndExpiry(t *testing.T) {
	ctx := context.Background()
	c := &clock{t: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}
	s := newService(t, c)
	if err := apply(s, "203.0.113.7", "1h", "x"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(ctx, &pbaccess.ResourceSourceBlockActionGetArgsDTO{Prefix: "203.0.113.7"}); err != nil {
		t.Fatalf("get by address: %v", err)
	}
	if _, err := s.Delete(ctx, &pbaccess.ResourceSourceBlockActionDeleteArgsDTO{Prefix: "::ffff:203.0.113.7"}); err != nil {
		t.Fatalf("delete by mapped address: %v", err)
	}
	if list, _ := s.List(ctx, &pbaccess.ResourceSourceBlockActionListArgsDTO{}); len(list.Items) != 0 {
		t.Fatalf("after delete: %v", list.Items)
	}
	if err := apply(s, "203.0.113.7", "500ms", "x"); err == nil || !strings.Contains(err.Error(), "not in the future") {
		t.Fatalf("500ms = %v", err)
	}
}
