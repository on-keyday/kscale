package sourceblock

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/on-keyday/kscale/popcache/edge"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/service/wasmmodule"
)

const (
	nodeA = "a.popcache.dp.system.kscale.local"
	nodeB = "b.popcache.dp.system.kscale.local"
)

// newVerdictService is newService (198.51.100.0/24 is protected) with verdicts.
func newVerdictService(t *testing.T) (*Service, *clock) {
	t.Helper()
	c := &clock{t: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}
	s := newService(t, c)
	s.FromNodes = NewVerdicts(s.Protected, func() map[uint32]bool { return map[uint32]bool{3: true} })
	return s, c
}

func (s *Service) report(node string, rs ...Reported) bool {
	return s.FromNodes.Set(node, rs, s.Handlers.Desired(), s.now())
}

// pushed is what the l4lbs get.
func (s *Service) pushed() []string {
	declared, _ := Pushable(s.Handlers.Desired(), s.now(), s.Protected.Now().Ranges)
	var out []string
	for _, b := range s.FromNodes.AddTo(declared, s.now()) {
		out = append(out, b.Prefix.String()+"@"+b.Expires.UTC().Format("15:04"))
	}
	return out
}

func (s *Service) listed(t *testing.T) (entries, refused []string) {
	t.Helper()
	r, err := s.Verdicts(context.Background(), &pbaccess.ResourceSourceBlockActionVerdictsArgsDTO{})
	if err != nil {
		t.Fatal(err)
	}
	return r.Entries, r.Refused
}

func in(c *clock, addr string, d time.Duration) Reported {
	return Reported{Address: addr, Expires: c.t.Add(d), ModuleID: 3, Reason: "probe"}
}

func wantPushed(t *testing.T, s *Service, want ...string) {
	t.Helper()
	if got := s.pushed(); !slices.Equal(got, want) {
		t.Fatalf("pushed %v, want %v", got, want)
	}
}

// The bounds a node keeps itself are within what the control plane takes.
func TestVerdictBoundsMatchTheNodes(t *testing.T) {
	if edge.MaxSourceVerdicts > MaxVerdictsPerNode || edge.MaxSourceVerdictTTL > MaxVerdictLifetime || edge.MaxSourceVerdictReason > MaxReasonLen {
		t.Fatal("a popcache node may hold verdicts the control plane refuses")
	}
}

// Accepted verdicts join the declared blocks in the push, end by themselves, and
// go when the node no longer holds them. None is stored.
func TestVerdictsArePushed(t *testing.T) {
	s, c := newVerdictService(t)
	if err := apply(s, "192.0.2.0/24", "3h", "scanner"); err != nil {
		t.Fatal(err)
	}
	four, six := in(c, "203.0.113.7", time.Hour), in(c, "2001:db8::7", 10*time.Minute)
	if !s.report(nodeA, four, six) {
		t.Fatal("no change reported")
	}
	wantPushed(t, s, "192.0.2.0/24@03:00", "203.0.113.7/32@01:00", "2001:db8::7/128@00:10")
	if s.report(nodeA, six, four) {
		t.Error("the same set is reported as a change")
	}
	entries, refused := s.listed(t)
	if len(entries) != 2 || len(refused) != 0 || entries[1] != `203.0.113.7 until 2026-12-01T01:00:00Z by `+nodeA+` (module 3): "probe"` {
		t.Fatalf("entries %q refused %q", entries, refused)
	}
	if n := len(s.Handlers.Desired()); n != 1 {
		t.Fatalf("%d stored blocks, want the declared one only", n)
	}

	// Two nodes report one address: once, until the later expiry.
	s.report(nodeB, in(c, "::ffff:203.0.113.7", 30*time.Minute))
	wantPushed(t, s, "192.0.2.0/24@03:00", "203.0.113.7/32@01:00", "2001:db8::7/128@00:10")

	c.t = c.t.Add(10 * time.Minute)
	wantPushed(t, s, "192.0.2.0/24@03:00", "203.0.113.7/32@01:00")
	if !s.report(nodeA) {
		t.Error("an emptied set is not reported as a change")
	}
	wantPushed(t, s, "192.0.2.0/24@03:00", "203.0.113.7/32@00:30") // B's
	c.t = c.t.Add(20 * time.Minute)
	wantPushed(t, s, "192.0.2.0/24@03:00")
}

func TestVerdictsRefused(t *testing.T) {
	s, c := newVerdictService(t)
	if err := apply(s, "192.0.2.0/24", "3h", "scanner"); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		addr string
		d    time.Duration
		want string
	}{
		{"203.0.113.0/24", time.Minute, "one address"},
		{"203.0.113.6/31", time.Minute, "one address"},
		{"2001:db8::/64", time.Minute, "one address"},
		{"0.0.0.0/0", time.Minute, "one address"},
		{"example.com\n", time.Minute, "not an address"},
		{"10.0.0.1", time.Minute, "not a global"},
		{"::ffff:192.168.0.1", time.Minute, "not a global"},
		{"fd00::1", time.Minute, "not a global"},
		{"198.51.100.9", time.Minute, "protected range 198.51.100.0/24"},
		{"203.0.113.7", 2 * time.Hour, "more than 1h0m0s ahead"},
		{"203.0.113.7", 0, "already ended"},
		{"192.0.2.1", time.Minute, "declared block 192.0.2.0/24"},
	} {
		if s.report(nodeA, in(c, tc.addr, tc.d)) {
			t.Errorf("%s for %v changed the set", tc.addr, tc.d)
		}
		entries, refused := s.listed(t)
		if len(entries) != 0 || len(refused) != 1 || !strings.Contains(refused[0], tc.want) || strings.Contains(refused[0], "\n") {
			t.Errorf("%s for %v: entries %q, refused %q, want %q", tc.addr, tc.d, entries, refused, tc.want)
		}
	}
	wantPushed(t, s, "192.0.2.0/24@03:00")
	// One bad verdict does not take the good ones with it.
	s.report(nodeA, in(c, "10.0.0.1", time.Minute), in(c, "203.0.113.7", time.Minute))
	wantPushed(t, s, "192.0.2.0/24@03:00", "203.0.113.7/32@00:01")
}

func many(c *clock, net byte, n int) []Reported {
	var out []Reported
	for i := range n {
		out = append(out, in(c, fmt.Sprintf("203.%d.%d.%d", net, i>>8, i&0xff), time.Hour))
	}
	return out
}

// Limits: a node's, and all nodes' together. What is blocked keeps its place.
func TestVerdictLimits(t *testing.T) {
	s, c := newVerdictService(t)
	first := in(c, "192.0.2.1", time.Hour)
	s.report("n0", first)
	s.report("n0", append(many(c, 0, MaxVerdictsPerNode+50), first)...)
	entries, refused := s.listed(t)
	if len(entries) != MaxVerdictsPerNode || !strings.HasPrefix(entries[0], "192.0.2.1 ") {
		t.Fatalf("%d entries, first %q", len(entries), entries[0])
	}
	if len(refused) != maxRefusedPerNode+1 || !slices.ContainsFunc(refused, func(s string) bool { return strings.Contains(s, "already has 128") }) || !slices.Contains(refused, "35 more by n0") {
		t.Fatalf("refused %q", refused)
	}
	for i := 1; i < 6; i++ {
		s.report(fmt.Sprint("n", i), many(c, byte(i), MaxVerdictsPerNode)...)
	}
	if entries, refused = s.listed(t); len(entries) != MaxVerdicts || !strings.Contains(strings.Join(refused, "\n"), "nodes already have 512") {
		t.Fatalf("%d entries, refused %q", len(entries), refused)
	}
	// Places come back when the verdicts end.
	c.t = c.t.Add(time.Hour)
	if !s.report("n5", many(c, 5, 1)...) || len(s.pushed()) != 1 {
		t.Fatal("no place after the others ended")
	}
}

// Declared blocks come first: a verdict neither refuses an apply nor takes a
// place in the l4lb's map from one.
func TestDeclaredBlocksComeFirst(t *testing.T) {
	s, c := newVerdictService(t)
	s.report(nodeA, in(c, "203.0.113.7", time.Hour), in(c, "192.0.2.7", time.Hour))
	if err := apply(s, "203.0.113.0/24", "2h", "whole range"); err != nil {
		t.Fatalf("apply over a verdict: %v", err)
	}
	wantPushed(t, s, "203.0.113.0/24@02:00", "192.0.2.7/32@01:00")
	if err := ValidateSet(s.FromNodes.AddTo(blocks("203.0.113.0/24"), c.t)); err != nil {
		t.Fatalf("the l4lb would refuse the set: %v", err)
	}
	if entries, _ := s.listed(t); !strings.Contains(entries[1], "not pushed") {
		t.Fatalf("entries %q", entries)
	}

	declared := make([]Block, MaxBlocks-1)
	for i := range declared {
		declared[i] = Block{Prefix: netip.PrefixFrom(netip.AddrFrom4([4]byte{198, 18, byte(i >> 8), byte(i)}), 32)}
	}
	if got := s.FromNodes.AddTo(declared, c.t); len(got) != MaxBlocks || !slices.Equal(got[:len(declared)], declared) {
		t.Fatalf("%d blocks pushed", len(got))
	}

	// The nodes share the places left: one with many low addresses does not push
	// out what another reported.
	s.report(nodeA, many(c, 0, MaxVerdictsPerNode)...)
	s.report(nodeB, in(c, "203.0.114.9", time.Hour), in(c, "2001:db8::9", time.Hour))
	got := s.FromNodes.AddTo(declared[:MaxBlocks-10], c.t)
	if len(got) != MaxBlocks || !overlapsAny(netip.MustParsePrefix("203.0.114.9/32"), got) || !overlapsAny(netip.MustParsePrefix("2001:db8::9/128"), got) {
		t.Fatalf("%d blocks pushed, the last ones %v", len(got), got[MaxBlocks-10:])
	}
}

// A node that asks a little longer each time causes no push each time.
func TestVerdictExtension(t *testing.T) {
	s, c := newVerdictService(t)
	s.report(nodeA, in(c, "203.0.113.7", 10*time.Minute))
	if s.report(nodeA, in(c, "203.0.113.7", 10*time.Minute+30*time.Second)) {
		t.Error("30 s more is a change")
	}
	if !s.report(nodeA, in(c, "203.0.113.7", 11*time.Minute)) {
		t.Error("a minute more than what is in force is no change")
	}
	if !s.report(nodeA, in(c, "203.0.113.7", 5*time.Minute)) {
		t.Error("an earlier end is no change")
	}
	wantPushed(t, s, "203.0.113.7/32@00:05")
}

// The limit over all nodes holds for a node that comes back with what it had.
func TestVerdictLimitForReturningNode(t *testing.T) {
	s, c := newVerdictService(t)
	s.report("back", many(c, 99, MaxVerdictsPerNode)...)
	c.t = c.t.Add(time.Hour)
	for i := range MaxVerdicts / MaxVerdictsPerNode {
		s.report(fmt.Sprint("n", i), many(c, byte(i), MaxVerdictsPerNode)...)
	}
	s.report("back", many(c, 99, MaxVerdictsPerNode)...)
	if entries, _ := s.listed(t); len(entries) != MaxVerdicts {
		t.Fatalf("%d entries, want %d", len(entries), MaxVerdicts)
	}
}

// An administrator's delete lets the address through although the node still holds
// its verdict, until that has ended.
func TestDeleteReleasesVerdict(t *testing.T) {
	ctx := context.Background()
	s, c := newVerdictService(t)
	v := in(c, "203.0.113.7", time.Hour)
	s.report(nodeA, v)
	notified := 0
	s.FromNodes.OnChange(func() { notified++ })
	if _, err := s.Delete(ctx, &pbaccess.ResourceSourceBlockActionDeleteArgsDTO{Prefix: "203.0.113.7", ExpectRevision: 9}); err == nil || len(s.pushed()) != 1 {
		t.Fatalf("a delete whose precondition fails: %v, pushed %v", err, s.pushed())
	}
	if _, err := s.Delete(ctx, &pbaccess.ResourceSourceBlockActionDeleteArgsDTO{Prefix: "203.0.113.7"}); err != nil {
		t.Fatal(err)
	}
	if notified != 1 {
		t.Errorf("notified %d times", notified)
	}
	s.report(nodeA, v)
	wantPushed(t, s)
	if _, refused := s.listed(t); len(refused) != 1 || !strings.Contains(refused[0], "released") {
		t.Fatalf("refused %q", refused)
	}
	c.t = c.t.Add(releaseHold)
	s.report(nodeA, in(c, "203.0.113.7", time.Minute))
	wantPushed(t, s, "203.0.113.7/32@01:02")
}

// The control plane goes by its own declarations: without a declared module that
// may block, a node blocks nothing, whatever it says.
func TestVerdictsNeedADeclaredPermission(t *testing.T) {
	ctx := context.Background()
	s, c := newVerdictService(t)
	modules := wasmmodule.New()
	s.FromNodes = NewVerdicts(s.Protected, modules.SourceBlockers)
	declare := func(id uint32, may bool) {
		t.Helper()
		if _, err := modules.Apply(ctx, &pbaccess.ResourceWasmModuleActionApplyArgsDTO{ModuleId: id, CanBlockSources: may}); err != nil {
			t.Fatal(err)
		}
	}
	const covered, other = "203.0.113.7", "203.0.113.8"
	report := func() bool {
		a, b := in(c, covered, time.Hour), in(c, other, time.Hour)
		b.ModuleID = 4
		return s.report(nodeA, a, b)
	}
	refusedFor := func(ids ...int) {
		t.Helper()
		_, refused := s.listed(t)
		if len(refused) != len(ids) {
			t.Fatalf("refused %q, want those of %v", refused, ids)
		}
		for i, id := range ids {
			if !strings.Contains(refused[i], fmt.Sprintf("no wasm_module %d with can_block_sources", id)) {
				t.Errorf("refused %q, want module %d", refused[i], id)
			}
		}
	}

	if report() {
		t.Error("a report without any module changed the set")
	}
	wantPushed(t, s)
	refusedFor(3, 4)

	declare(3, false)
	declare(4, false)
	report()
	wantPushed(t, s)
	refusedFor(3, 4)

	declare(3, true) // and only its verdicts
	report()
	wantPushed(t, s, covered+"/32@01:00")
	refusedFor(4)

	// The permission goes: the block ends although the node is not read again.
	declare(3, false)
	wantPushed(t, s)
	if entries, _ := s.listed(t); len(entries) != 0 {
		t.Errorf("listed after the permission went: %q", entries)
	}
	declare(3, true)
	report()
	wantPushed(t, s, covered+"/32@01:00")
	if _, err := modules.Delete(ctx, &pbaccess.ResourceWasmModuleActionDeleteArgsDTO{ModuleId: 3}); err != nil {
		t.Fatal(err)
	}
	wantPushed(t, s)
}

// What a node that is gone left behind neither takes the others' places once its
// module lost the permission, nor stays listed for ever.
func TestVerdictsOfAGoneNode(t *testing.T) {
	s, c := newVerdictService(t)
	permitted := map[uint32]bool{3: true, 4: true}
	s.FromNodes = NewVerdicts(s.Protected, func() map[uint32]bool { return permitted })
	for i := range MaxVerdicts / MaxVerdictsPerNode {
		s.report(fmt.Sprint("gone", i), append(many(c, byte(i), MaxVerdictsPerNode), in(c, "10.0.0.1", time.Hour))...)
	}
	permitted = map[uint32]bool{4: true}
	v := in(c, "192.0.2.1", time.Hour)
	v.ModuleID = 4
	s.report(nodeA, v)
	wantPushed(t, s, "192.0.2.1/32@01:00")
	if _, refused := s.listed(t); len(refused) == 0 {
		t.Fatal("no refusals of the gone nodes to forget")
	}
	c.t = c.t.Add(releaseHold + time.Second)
	s.report(nodeA)
	if entries, refused := s.listed(t); len(entries) != 0 || len(refused) != 0 {
		t.Fatalf("still listed: %q, %q", entries, refused)
	}
}
