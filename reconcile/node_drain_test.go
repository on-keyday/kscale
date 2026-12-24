package reconcile

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/on-keyday/kscale/bgp/vipadvert"
	"github.com/on-keyday/kscale/consts"
	"github.com/on-keyday/kscale/dpbroker"
	"github.com/on-keyday/kscale/peer"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	pbstat "github.com/on-keyday/kscale/protobuf/proto/stat"
	"github.com/on-keyday/kscale/protobuf/wkt"
	"github.com/on-keyday/kscale/service/bgpspeaker"
	"github.com/on-keyday/kscale/service/expectednode"
	"github.com/on-keyday/kscale/service/vip"
)

const drainAt = "2026-01-02T03:04:05Z"

// newDrainFixture is prFixture with the maintenance declarations of a store.
func newDrainFixture(t *testing.T, selectors ...string) (*prFixture, *expectednode.Handlers) {
	f := newPRFixtureDrains(t, nil, selectors...)
	return f, f.nodes
}

// TestDrainPool: a node put into maintenance leaves the pool at once, inside the
// declaring call, and is back at once when it ends.
func TestDrainPool(t *testing.T) {
	f, nodes := newDrainFixture(t, "workload/g1", "workload/g2")
	f.join()
	f.pass()
	f.want("both", prBoth)

	nodes.SetDrained(map[string]string{prW2: "workload"}, drainAt)
	f.want("g2 drained", prBoth, prOne)
	if r := f.ready.Drains.Remaining(prW2, "workload"); len(r) != 0 {
		t.Errorf("remaining = %q", r)
	}
	nodes.SetDrained(map[string]string{prW2: "workload"}, "")
	f.want("g2 back", prBoth, prOne, prBoth)
}

// TestDrainPoolLast: the last node that is up stays in the pool and says so, until
// another one is up.
func TestDrainPoolLast(t *testing.T) {
	f, nodes := newDrainFixture(t, "workload/g1", "workload/g2")
	f.join()
	f.states[prW1] = "EXITED"
	f.pass()
	f.want("g2 alone", prTwo)
	nodes.SetDrained(map[string]string{prW2: "workload"}, drainAt)
	f.want("g2 drained, nobody else", prTwo)
	if r := f.ready.Drains.Remaining(prW2, "workload"); len(r) != 1 || !strings.Contains(r[0], "web (tcp:8081): no other node") {
		t.Errorf("remaining = %q", r)
	}
	f.states[prW1] = "RUNNING"
	f.pass()
	f.now = f.now.Add(portReadinessSettle)
	f.change()
	f.want("g1 is up", prTwo, prOne)
	if r := f.ready.Drains.Remaining(prW2, "workload"); len(r) != 0 {
		t.Errorf("remaining = %q", r)
	}
}

// TestDrainPoolReboot: a drained node that goes away is not held in the pool, and
// one that is back stays out until the maintenance ends.
func TestDrainPoolReboot(t *testing.T) {
	f, nodes := newDrainFixture(t, "workload/g1", "workload/g2")
	f.join()
	f.pass()
	nodes.SetDrained(map[string]string{prW2: "workload"}, drainAt)
	f.gone2()
	f.change()
	f.now = f.now.Add(time.Minute)
	f.back2()
	f.now = f.now.Add(time.Minute)
	f.change()
	f.want("g2 rebooted in maintenance", prBoth, prOne)
	nodes.SetDrained(map[string]string{prW2: "workload"}, "")
	f.now = f.now.Add(memberSettle)
	f.change()
	f.want("over", prBoth, prOne, prBoth)
}

// TestDrainStartup: after the control plane starts, a node in maintenance that is
// away does not hold the pools back, unless it may be the one that serves.
func TestDrainStartup(t *testing.T) {
	f := newPRFixtureDrains(t, map[string]string{prW2: "workload"}, "workload/g1", "workload/g2")
	f.cache[prW1] = l4Batch(1)
	f.b.Add("l4lb", l4Peer(t, prLB))
	f.want("no node yet")
	if r := f.ready.Drains.Remaining(prW2, "workload"); len(r) != 1 || !strings.Contains(r[0], "just started") {
		t.Errorf("remaining during the hold = %q", r)
	}
	f.b.Add("workload", l4Peer(t, prW1))
	f.pass()
	f.want("g1 is enough", prOne)

	f = newPRFixtureDrains(t, map[string]string{prW2: "workload"}, "workload/g1", "workload/g2")
	f.states[prW1] = "EXITED"
	f.cache[prW1] = l4Batch(1)
	f.b.Add("l4lb", l4Peer(t, prLB))
	f.b.Add("workload", l4Peer(t, prW1))
	f.pass()
	f.want("g1 is down, g2 may serve")
}

// bgpBatch is an l4lb's stats: running, announcing vips.
func bgpBatch(vips ...string) *pbstat.StatBatch {
	run := uint32(consts.AppStatusRunning)
	return &pbstat.StatBatch{Stats: []*pbstat.Stats{
		{CdnAppRealtime: &pbstat.CdnAppRealtimeStat{Appstat: &run}},
		{Bgp: &pbstat.BgpStat{BgpSession: "established since 2026-01-01T00:00:00Z", BgpAnnounced: &pbstat.StringList{Items: vips}}},
	}}
}

// withdrawn is the stats of an l4lb that did what the drain flag says.
func withdrawn() *pbstat.StatBatch {
	b := bgpBatch()
	b.Stats[1].Bgp.BgpLeftOut = &pbstat.StringList{Items: []string{"all VIPs: node is drained"}}
	return b
}

// TestDrainBgp: an l4lb in maintenance is told to withdraw while another one
// announces its VIPs, and only then; it takes them back when no other does for
// memberHold, and when the maintenance ends.
func TestDrainBgp(t *testing.T) {
	const s1, s2 = "s1.l4lb.dp.system.kscale.local", "s2.l4lb.dp.system.kscale.local"
	const v1, v2 = "203.0.113.10/32", "203.0.113.11/32"
	now := time.Unix(1000, 0)
	b := dpbroker.New()
	l1, l2 := &bgpL4lb{}, &bgpL4lb{}
	serveL4lb(t, b, s1, l1)
	serveL4lb(t, b, s2, l2)
	cache := l4Stats{s1: bgpBatch(v1), s2: bgpBatch()}
	nodes, speakers := expectednode.New(), bgpspeaker.New()
	d := NewNodeDrains(nodes, cache)
	vips := &vip.Handlers{Store: vip.NewStore()}
	for _, v := range []string{"203.0.113.10", "203.0.113.12", "2001:db8::10"} { // .12: no l4lb can announce it
		if _, err := vips.Apply(t.Context(), &pbaccess.ResourceVipActionApplyArgsDTO{Vip: v}); err != nil {
			t.Fatal(err)
		}
	}
	bgpSpeakersLoop(t.Context(), speakers, vips.Store, newBgpDrain(d, time.Minute, func() time.Time { return now }), b, NewStatus(), slog.New(slog.DiscardHandler), time.Hour)
	change := func() { // a round
		t.Helper()
		if _, err := (&bgpspeaker.Service{Handlers: speakers}).Apply(t.Context(), &pbaccess.ResourceBgpSpeakerActionApplyArgsDTO{Node: "l4lb/*", Peer: "198.51.100.1", LocalAs: 64497, PeerAs: 64496}); err != nil {
			t.Fatal(err)
		}
	}
	change()
	want := func(step string, f *bgpL4lb, drain bool, pushes int) {
		t.Helper()
		if !strings.Contains(f.last(), fmt.Sprintf("drain=%v ", drain)) || f.count() != pushes {
			t.Fatalf("%s: %d pushes, last %q; want %d, drain=%v", step, f.count(), f.last(), pushes, drain)
		}
	}
	n1, n2 := l1.count(), l2.count()

	nodes.SetDrained(map[string]string{s1: "l4lb"}, drainAt)
	want("startup hold: s2 is not known to announce", l1, false, n1)
	now = now.Add(time.Minute)
	change()
	want("s2 announces nothing", l1, false, n1)
	if r := d.Remaining(s1, "l4lb"); len(r) != 1 || !strings.Contains(r[0], "still announces "+v1) {
		t.Errorf("remaining = %q", r)
	}
	cache[s2] = bgpBatch(v2)
	change()
	want("s2 announces another VIP", l1, false, n1)
	cache[s1] = bgpBatch() // its session flaps: v1 is still its own
	change()
	want("s1 announces nothing for a moment", l1, false, n1)
	if r := d.Remaining(s1, "l4lb"); len(r) != 1 || !strings.Contains(r[0], "not told to withdraw") {
		t.Errorf("remaining = %q", r)
	}
	cache[s1] = bgpBatch(v1)
	cache[s2] = bgpBatch(v1)
	change()
	want("s2 stands in", l1, true, n1+1)
	cache[s1] = withdrawn()
	if r := d.Remaining(s1, "l4lb"); len(r) != 0 {
		t.Errorf("remaining = %q", r)
	}

	if r := d.Remaining("s9.l4lb", "l4lb"); len(r) != 1 || !strings.Contains(r[0], "not known") {
		t.Errorf("remaining of a node without stats = %q", r)
	}
	cache[s2] = &pbstat.StatBatch{}
	change()
	want("s2 has no stats for a moment", l1, true, n1+1)
	now = now.Add(memberHold)
	change()
	want("s2 is gone", l1, false, n1+2)
	cache[s2] = bgpBatch(v1)
	change()
	want("s2 is back", l1, true, n1+3)
	nodes.SetDrained(map[string]string{s2: "l4lb"}, drainAt)
	now = now.Add(memberHold)
	change()
	want("both drained: s1", l1, false, n1+4)
	want("both drained: s2", l2, false, n2)
	nodes.SetDrained(map[string]string{s2: "l4lb"}, "")
	want("s2 over", l1, true, n1+5)
	nodes.SetDrained(map[string]string{s1: "l4lb"}, "")
	want("s1 over", l1, false, n1+6)
	want("s2 untouched", l2, false, n2)
}

// TestDrainBgpStartup: a drained l4lb that connects right after the control plane
// started, before another is known to stand in, gets no push for startupGrace, so
// it does not take back the VIPs it withdrew.
func TestDrainBgpStartup(t *testing.T) {
	const s1, s2 = "s1.l4lb.dp.system.kscale.local", "s2.l4lb.dp.system.kscale.local"
	now := time.Unix(1000, 0)
	for _, back := range []bool{true, false} {
		b, l1 := dpbroker.New(), &bgpL4lb{}
		cache := l4Stats{s1: bgpBatch()}
		nodes, speakers, vips := expectednode.New(), bgpspeaker.New(), &vip.Handlers{Store: vip.NewStore()}
		nodes.SetDrained(map[string]string{s1: "l4lb"}, drainAt)
		if _, err := vips.Apply(t.Context(), &pbaccess.ResourceVipActionApplyArgsDTO{Vip: "203.0.113.10"}); err != nil {
			t.Fatal(err)
		}
		change := func() {
			if _, err := (&bgpspeaker.Service{Handlers: speakers}).Apply(t.Context(), &pbaccess.ResourceBgpSpeakerActionApplyArgsDTO{Node: "l4lb/*", Peer: "198.51.100.1", LocalAs: 64497, PeerAs: 64496}); err != nil {
				t.Fatal(err)
			}
		}
		change()
		clock := now
		bgpSpeakersLoop(t.Context(), speakers, vips.Store, newBgpDrain(NewNodeDrains(nodes, cache), time.Minute, func() time.Time { return clock }), b, NewStatus(), slog.New(slog.DiscardHandler), time.Hour)
		serveL4lb(t, b, s1, l1)
		change()
		if l1.count() != 0 {
			t.Fatalf("pushed %q during the hold", l1.last())
		}
		if back {
			serveL4lb(t, b, s2, &bgpL4lb{})
			cache[s2] = bgpBatch("203.0.113.10/32")
		} else {
			clock = clock.Add(time.Minute)
		}
		change()
		if l1.count() != 1 || !strings.Contains(l1.last(), fmt.Sprintf("drain=%v ", back)) {
			t.Fatalf("s2 back=%v: %d pushes, last %q", back, l1.count(), l1.last())
		}
	}
}

// TestDrainPoolHeld: a port is not handed over to a member that is only held, but
// one that has it keeps it while its agent is away for a moment.
func TestDrainPoolHeld(t *testing.T) {
	f, nodes := newDrainFixture(t, "workload/g1", "workload/g2")
	f.join()
	f.pass()
	f.gone2()
	f.change()
	nodes.SetDrained(map[string]string{prW1: "workload"}, drainAt)
	f.want("g2 may be dead", prBoth)
	f.back2()
	f.want("g2 is there", prBoth, prTwo)
	f.gone2()
	f.change()
	f.want("g2 away for a moment", prBoth, prTwo)
	f.now = f.now.Add(memberHold)
	f.change()
	f.want("g2 gone", prBoth, prTwo, prOne)
}

// TestDrainOnChange: only a change of the set of nodes in maintenance runs the
// loops.
func TestDrainOnChange(t *testing.T) {
	nodes := expectednode.New()
	n := 0
	NewNodeDrains(nodes, l4Stats{}).OnChange(func() { n++ })
	nodes.SetDesiredRun(map[string]string{"s1": "l4lb"}, "stopped")
	if n != 0 {
		t.Fatal("node stop ran the loops")
	}
	nodes.SetDrained(map[string]string{"s1": "l4lb"}, drainAt)
	if n != 1 {
		t.Fatalf("drain ran them %d times", n)
	}
	if _, err := nodes.Delete(t.Context(), &pbaccess.ResourceExpectedNodeActionDeleteArgsDTO{CommonName: "s1"}); err != nil || n != 2 {
		t.Fatalf("delete ran them %d times, %v", n, err)
	}
}

// TestDrainRemainingUncovered: the entrances drain does not cover are named.
func TestDrainRemainingUncovered(t *testing.T) {
	run := uint32(consts.AppStatusRunning)
	running := &pbstat.StatBatch{Stats: []*pbstat.Stats{nil, {CdnAppRealtime: &pbstat.CdnAppRealtimeStat{Appstat: &run}}}}
	off := uint32(consts.AppStatusStopped)
	stopped := &pbstat.StatBatch{Stats: []*pbstat.Stats{{CdnAppRealtime: &pbstat.CdnAppRealtimeStat{Appstat: &off}}}}
	d := NewNodeDrains(expectednode.New(), l4Stats{"up": running, "stopped": stopped})
	if r := d.Remaining("up", "workload"); len(r) != 1 || r[0] != drainPoolsNotYet {
		t.Errorf("before the first pass: %q", r)
	}
	d.setPools(drainSet{"up": "workload", "stopped": "workload"}, nil, "")
	for dpType, want := range map[string]string{"l4lb": "vip: ", "popcache": "popcache ring: ", "dns": "dns: "} {
		if r := d.Remaining("up", dpType); len(r) != 1 || !strings.HasPrefix(r[0], want) {
			t.Errorf("%s: %q", dpType, r)
		}
		if r := d.Remaining("stopped", dpType); len(r) != 0 {
			t.Errorf("%s, not running: %q", dpType, r)
		}
	}
	if r := d.Remaining("up", "workload"); len(r) != 0 {
		t.Errorf("workload: %q", r)
	}
	if r := d.Remaining("other", "workload"); len(r) != 1 {
		t.Errorf("drained after the last pass: %q", r)
	}
}

// TestDrainPushFailed: an l4lb that did not take the pools is named.
func TestDrainPushFailed(t *testing.T) {
	b, cache := dpbroker.New(), l4Stats{prW1: l4Batch(1), prW2: l4Batch(2)}
	nodes := expectednode.New()
	ready := NewPortReadiness(&peContainers{}, cache, b, slog.New(slog.DiscardHandler))
	ready.Drains = NewNodeDrains(nodes, cache)
	routes := &l4Store{items: []*pbaccess.ResourceL4RouteActionGetResponseDTO{{Name: "web", Port: "tcp:8081", Nodes: []string{"workload/g1", "workload/g2"}}}}
	var fail error
	var last []string
	push := func(_ context.Context, _ *peer.Peer, req *pb.DataplaneServiceSetFilteredPortRoutesRequest) error {
		if fail == nil {
			last = nil
			for _, r := range req.Routes {
				last = append(last, r.Dest.IpAddr)
			}
		}
		return fail
	}
	l4routeLoop(t.Context(), routes, cache, ready, b, NewStatus(), newStartupHold(time.Now(), 0, time.Now), push, time.Hour, slog.New(slog.DiscardHandler))
	b.Add("workload", l4Peer(t, prW1))
	b.Add("workload", l4Peer(t, prW2))
	b.Add("l4lb", l4Peer(t, prLB))
	fail = fmt.Errorf("unreachable")
	nodes.SetDrained(map[string]string{prW2: "workload"}, drainAt)
	if r := ready.Drains.Remaining(prW2, "workload"); len(r) != 1 || !strings.Contains(r[0], prLB) {
		t.Errorf("remaining = %q", r)
	}
	fail = nil
	routes.onChange()
	if r := ready.Drains.Remaining(prW2, "workload"); len(r) != 0 || !slices.Equal(last, prOne) {
		t.Errorf("remaining = %q, last push %v", r, last)
	}
	if _, err := nodes.Apply(t.Context(), &pbaccess.ResourceExpectedNodeActionApplyArgsDTO{CommonName: "lb9.l4lb.dp.system.kscale.local", DpType: "l4lb"}); err != nil {
		t.Fatal(err)
	}
	routes.onChange()
	if r := ready.Drains.Remaining(prW2, "workload"); len(r) != 1 || !strings.Contains(r[0], "lb9.") {
		t.Errorf("remaining with an l4lb away = %q", r)
	}
}

// TestDrainWhilePushing: from the declaration until every l4lb has the pools
// without the node, something remains, also for a second drain, which returns at
// once, and for a node drained while an earlier push still runs.
func TestDrainWhilePushing(t *testing.T) {
	const lb2 = "lb2.l4lb.dp.system.kscale.local"
	b, cache := dpbroker.New(), l4Stats{prW1: l4Batch(1), prW2: l4Batch(2), "g3.workload.dp.system.kscale.local": l4Batch(3)}
	const g3 = "g3.workload.dp.system.kscale.local"
	nodes := expectednode.New()
	ready := NewPortReadiness(&peContainers{}, cache, b, slog.New(slog.DiscardHandler))
	ready.Drains = NewNodeDrains(nodes, cache)
	routes := &l4Store{items: []*pbaccess.ResourceL4RouteActionGetResponseDTO{{Name: "web", Port: "tcp:8081", Nodes: []string{"workload/g1", "workload/g2", "workload/g3"}}}}
	block := false // read and written by pushes, one at a time, and before they start
	entered, release := make(chan string), make(chan struct{})
	push := func(_ context.Context, p *peer.Peer, _ *pb.DataplaneServiceSetFilteredPortRoutesRequest) error {
		if block {
			entered <- p.CommonName()
			<-release
		}
		return nil
	}
	l4routeLoop(t.Context(), routes, cache, ready, b, NewStatus(), newStartupHold(time.Now(), 0, time.Now), push, time.Hour, slog.New(slog.DiscardHandler))
	for _, cn := range []string{prW1, prW2, g3} {
		b.Add("workload", l4Peer(t, cn))
	}
	b.Add("l4lb", l4Peer(t, prLB))
	b.Add("l4lb", l4Peer(t, lb2))
	remains := func(step, cn string, want bool) {
		t.Helper()
		if r := ready.Drains.Remaining(cn, "workload"); (len(r) > 0) != want {
			t.Fatalf("%s: remaining = %q", step, r)
		}
	}
	block = true
	first, second := make(chan struct{}), make(chan struct{})
	go func() { nodes.SetDrained(map[string]string{prW2: "workload"}, drainAt); close(first) }()
	<-entered
	remains("the first l4lb has not answered", prW2, true)
	nodes.SetDrained(map[string]string{prW2: "workload"}, drainAt) // returns at once
	remains("a second drain", prW2, true)
	release <- struct{}{}
	<-entered
	remains("one l4lb has the pools", prW2, true)

	// g3 is drained during that push: its own pass comes after.
	go func() { nodes.SetDrained(map[string]string{g3: "workload"}, drainAt); close(second) }()
	for !ready.Drains.Drained(g3) {
		time.Sleep(time.Millisecond)
	}
	release <- struct{}{}
	<-entered
	remains("g3's pass has begun", g3, true)
	release <- struct{}{}
	<-entered
	release <- struct{}{}
	<-first
	<-second
	remains("done", prW2, false)
	remains("done", g3, false)
}

// TestDrainSeen: a pass that began before the drain does not speak for it, even when
// it has reached every l4lb.
func TestDrainSeen(t *testing.T) {
	nodes := expectednode.New()
	d := NewNodeDrains(nodes, l4Stats{})
	before := d.set()
	nodes.SetDrained(map[string]string{prW2: "workload"}, drainAt)
	d.setPools(before, nil, "")
	if r := d.Remaining(prW2, "workload"); len(r) != 1 || !strings.Contains(r[0], "not followed yet") {
		t.Errorf("remaining = %q", r)
	}
}

// TestDrainAwayUndeclared: an l4lb nobody declared is still named when it is gone
// with the pools of before, until a declaration of it comes and goes.
func TestDrainAwayUndeclared(t *testing.T) {
	nodes, b := expectednode.New(), dpbroker.New()
	d, known := NewNodeDrains(nodes, l4Stats{}), map[string]bool{prLB: false}
	if got := d.awayL4lbs(b, known); len(got) != 1 {
		t.Fatalf("away = %v", got)
	}
	nodes.SetDrained(map[string]string{prLB: "l4lb"}, drainAt)
	if got := d.awayL4lbs(b, known); len(got) != 1 {
		t.Fatalf("in maintenance: away = %v", got)
	}
	nodes.SetDrained(map[string]string{prLB: "l4lb"}, "")
	if got := d.awayL4lbs(b, known); len(got) != 1 {
		t.Fatalf("undrained: away = %v", got)
	}
	if _, err := nodes.Apply(t.Context(), &pbaccess.ResourceExpectedNodeActionApplyArgsDTO{CommonName: prLB, DpType: "l4lb"}); err != nil {
		t.Fatal(err)
	}
	if got := d.awayL4lbs(b, known); len(got) != 1 {
		t.Fatalf("declared: away = %v", got)
	}
	if _, err := nodes.Delete(t.Context(), &pbaccess.ResourceExpectedNodeActionDeleteArgsDTO{CommonName: prLB}); err != nil {
		t.Fatal(err)
	}
	if got := d.awayL4lbs(b, known); len(got) != 0 {
		t.Fatalf("deleted: away = %v", got)
	}
}

// blockedBgp is an l4lb that takes its session only when released, or refuses it.
type blockedBgp struct {
	bgpL4lb
	entered chan struct{}
	release chan error
	refuse  atomic.Bool // the pushes that do not drain
}

func (f *blockedBgp) SetBgpSpeaker(ctx context.Context, req *pb.DataplaneServiceSetBgpSpeakerRequest) (*wkt.Empty, error) {
	if req.Speaker != nil && req.Speaker.Drain {
		f.entered <- struct{}{}
		if err := <-f.release; err != nil {
			return nil, err
		}
	}
	if f.refuse.Load() && !req.Speaker.Drain {
		return nil, fmt.Errorf("refused")
	}
	return f.bgpL4lb.SetBgpSpeaker(ctx, req)
}

// TestDrainBgpWhilePushing: an l4lb whose session is down (it announces nothing) is
// not done before it took the push to withdraw: it would announce again.
func TestDrainBgpWhilePushing(t *testing.T) {
	const s1, s2 = "s1.l4lb.dp.system.kscale.local", "s2.l4lb.dp.system.kscale.local"
	b, l1 := dpbroker.New(), &blockedBgp{entered: make(chan struct{}), release: make(chan error)}
	cache := l4Stats{s1: bgpBatch(), s2: bgpBatch("203.0.113.10/32")}
	nodes, speakers, vips := expectednode.New(), bgpspeaker.New(), &vip.Handlers{Store: vip.NewStore()}
	if _, err := vips.Apply(t.Context(), &pbaccess.ResourceVipActionApplyArgsDTO{Vip: "203.0.113.10"}); err != nil {
		t.Fatal(err)
	}
	change := func() {
		t.Helper()
		if _, err := (&bgpspeaker.Service{Handlers: speakers}).Apply(t.Context(), &pbaccess.ResourceBgpSpeakerActionApplyArgsDTO{Node: "l4lb/*", Peer: "198.51.100.1", LocalAs: 64497, PeerAs: 64496}); err != nil {
			t.Fatal(err)
		}
	}
	change()
	d := NewNodeDrains(nodes, cache)
	drain := newBgpDrain(d, 0, time.Now)
	bgpSpeakersLoop(t.Context(), speakers, vips.Store, drain, b, NewStatus(), slog.New(slog.DiscardHandler), time.Hour)
	serveL4lb(t, b, s1, l1)
	serveL4lb(t, b, s2, &bgpL4lb{})
	remains := func(step string, want bool) {
		t.Helper()
		if r := d.Remaining(s1, "l4lb"); (len(r) > 0) != want {
			t.Fatalf("%s: remaining = %q", step, r)
		}
	}
	done := make(chan struct{})
	go func() { nodes.SetDrained(map[string]string{s1: "l4lb"}, drainAt); close(done) }()
	<-l1.entered
	remains("the push is under way", true)
	l1.release <- fmt.Errorf("refused")
	<-done
	remains("the push failed", true)
	done = make(chan struct{})
	go func() { change(); close(done) }()
	<-l1.entered
	l1.release <- nil
	<-done
	cache[s1] = bgpBatch()
	cache[s1].Stats[1].Bgp.BgpLeftOut = &pbstat.StringList{Items: []string{"203.0.113.10: not programmed in the balancer"}}
	remains("told, not done", true)
	cache[s1] = withdrawn()
	cache[s1].Stats[1].Bgp.BgpSession = "connecting"
	remains("the session is down: the router may keep the routes", true)
	cache[s1] = withdrawn()
	remains("withdrawn", false)

	// s2 is gone: s1 is told to announce again, and that push fails.
	cache[s2] = bgpBatch()
	l1.refuse.Store(true)
	drain.covered = map[string]map[string]time.Time{}
	change()
	remains("the push to announce again failed", true)
}

// TestDrainAgentRestart: after its agent restarted, a drained node that runs nothing
// yet is not done, unless it is stopped on purpose.
func TestDrainAgentRestart(t *testing.T) {
	const cn = "s1.x.dp.system.kscale.local"
	nodes, cache := expectednode.New(), l4Stats{}
	d := NewNodeDrains(nodes, cache)
	d.setPools(drainSet{cn: ""}, nil, "")
	for _, dpType := range []string{"l4lb", "popcache", "dns"} {
		for _, c := range []struct {
			name, run string
			status    consts.AppStatus
			reports   bool
			want      int
		}{
			{"no stats", RunStateRunning, 0, false, 1},
			{"no stats, stopped", RunStateStopped, 0, false, 1},
			{"about to start", RunStateRunning, consts.AppStatusInitialized, true, 1},
			{"about to start again", RunStateRunning, consts.AppStatusStopped, true, 1},
			{"stopped before the restart", RunStateStopped, consts.AppStatusInitialized, true, 0},
			{"stop under way", RunStateStopped, consts.AppStatusRunning, true, 1},
		} {
			nodes.SetDesiredRun(map[string]string{cn: dpType}, c.run)
			delete(cache, cn)
			if c.reports {
				cache[cn] = bgpBatch()
				st := uint32(c.status)
				cache[cn].Stats[0].CdnAppRealtime.Appstat = &st
			}
			if r := d.Remaining(cn, dpType); len(r) != c.want {
				t.Errorf("%s, %s: %q", dpType, c.name, r)
			}
		}
	}
}

// leavingOut is bgpBatch with the VIPs that are not announced, and why.
func leavingOut(why []string, vips ...string) *pbstat.StatBatch {
	b := bgpBatch(vips...)
	b.Stats[1].Bgp.BgpLeftOut = &pbstat.StringList{Items: why}
	return b
}

// TestDrainDecide: a drained l4lb withdraws the VIPs another one announces and keeps
// the others, of either family; which it had is taken from its reports before the
// maintenance, and without those it keeps every VIP that nobody else announces.
func TestDrainDecide(t *testing.T) {
	const s1, s2, s3 = "s1.l4lb.dp.system.kscale.local", "s2.l4lb.dp.system.kscale.local", "s3.l4lb.dp.system.kscale.local"
	const a4, a6 = "203.0.113.10", "2001:db8::10"
	const v4, v6 = a4 + "/32", a6 + "/128"
	all, only4, only6 := []string{a4, a6}, []string{a4}, []string{a6}
	for _, tc := range []struct {
		name     string
		before   *pbstat.StatBatch // s1 before the maintenance; nil: not seen
		again    *pbstat.StatBatch // and after that, if not nil
		s1, s2   *pbstat.StatBatch
		s3       *pbstat.StatBatch
		withdraw bool
		keep     []string
	}{
		{name: "s2 has both", before: bgpBatch(v4, v6), s1: bgpBatch(v4, v6), s2: bgpBatch(v4, v6), withdraw: true},
		{name: "s2 has the IPv4 VIP only", before: bgpBatch(v4, v6), s1: bgpBatch(v4, v6), s2: bgpBatch(v4), keep: only6},
		{name: "s2 has the IPv6 VIP only", before: bgpBatch(v4, v6), s1: bgpBatch(v4, v6), s2: bgpBatch(v6), keep: only4},
		{name: "s2 and s3 have one each", before: bgpBatch(v4, v6), s1: bgpBatch(v4, v6), s2: bgpBatch(v4), s3: bgpBatch(v6), withdraw: true},
		{name: "s1's agent restarted and has the IPv4 VIP back", before: bgpBatch(v4, v6), again: bgpBatch(v4), s1: bgpBatch(v4), s2: bgpBatch(v4), keep: only6},
		{name: "nobody has any", before: bgpBatch(v4, v6), s1: bgpBatch(v4, v6), s2: bgpBatch(), keep: all},
		{name: "s1 never announced the IPv6 VIP", before: bgpBatch(v4), s1: bgpBatch(v4), s2: bgpBatch(v4), withdraw: true},
		{name: "s1's session is down", before: bgpBatch(v4, v6), s1: bgpBatch(), s2: bgpBatch(v4), keep: only6},
		{name: "s1 already announces the IPv6 VIP alone", before: bgpBatch(v4, v6), s1: bgpBatch(v6), s2: bgpBatch(), keep: all},
		{name: "not known what s1 announced", s1: bgpBatch(), s2: bgpBatch(v4), keep: only6},
		{name: "not known, s2 has both", s1: bgpBatch(), s2: bgpBatch(v4, v6), withdraw: true},
		{name: "not known, s1 was told to keep the IPv6 VIP", s1: bgpBatch(v6), s2: bgpBatch(), keep: all},
	} {
		nodes, cache := expectednode.New(), l4Stats{s1: tc.before, s2: tc.s2}
		if tc.s3 != nil {
			cache[s3] = tc.s3
		}
		b := newBgpDrain(NewNodeDrains(nodes, cache), 0, func() time.Time { return time.Unix(1000, 0) })
		l4lbs := []string{s1, s2, s3}
		if tc.before != nil {
			if withdraw, keep, wait := b.decide(s1, l4lbs, all); withdraw || wait || !slices.Equal(keep, all) {
				t.Errorf("%s: before the maintenance: %v, %v, %v", tc.name, withdraw, keep, wait)
			}
		}
		if tc.again != nil {
			cache[s1] = tc.again
			b.decide(s1, l4lbs, all)
		}
		nodes.SetDrained(map[string]string{s1: "l4lb"}, drainAt)
		cache[s1] = tc.s1
		for range 2 { // the first decision does not change the next
			if withdraw, keep, _ := b.decide(s1, l4lbs, all); withdraw != tc.withdraw || !slices.Equal(keep, tc.keep) {
				t.Errorf("%s: withdraw %v, keep %v; want %v, %v", tc.name, withdraw, keep, tc.withdraw, tc.keep)
			}
		}
	}
}

// TestDrainBgpPartly: an l4lb whose IPv6 VIP no other one can announce withdraws the
// IPv4 one, says what keeps the other there, takes the IPv4 one back when nobody has it,
// and withdraws both once another announces both.
func TestDrainBgpPartly(t *testing.T) {
	const s1, s2 = "s1.l4lb.dp.system.kscale.local", "s2.l4lb.dp.system.kscale.local"
	const a4, a6 = "203.0.113.10", "2001:db8::10"
	const v4, v6 = a4 + "/32", a6 + "/128"
	const no6 = "all IPv6 VIPs: the node has no IPv6 next hop (an address on the bound interface)"
	for _, known := range []bool{true, false} { // whether s1 was seen before its maintenance
		now := time.Unix(1000, 0)
		b, l1 := dpbroker.New(), &bgpL4lb{}
		serveL4lb(t, b, s1, l1)
		serveL4lb(t, b, s2, &bgpL4lb{})
		cache := l4Stats{s1: bgpBatch(v4, v6), s2: leavingOut([]string{no6}, v4)}
		nodes, speakers, vips := expectednode.New(), bgpspeaker.New(), &vip.Handlers{Store: vip.NewStore()}
		for _, v := range []string{a4, a6} {
			if _, err := vips.Apply(t.Context(), &pbaccess.ResourceVipActionApplyArgsDTO{Vip: v}); err != nil {
				t.Fatal(err)
			}
		}
		if !known {
			nodes.SetDrained(map[string]string{s1: "l4lb"}, drainAt)
		}
		d := NewNodeDrains(nodes, cache)
		bgpSpeakersLoop(t.Context(), speakers, vips.Store, newBgpDrain(d, 0, func() time.Time { return now }), b, NewStatus(), slog.New(slog.DiscardHandler), time.Hour)
		change := func() {
			t.Helper()
			if _, err := (&bgpspeaker.Service{Handlers: speakers}).Apply(t.Context(), &pbaccess.ResourceBgpSpeakerActionApplyArgsDTO{Node: "l4lb/*", Peer: "198.51.100.1", LocalAs: 64497, PeerAs: 64496}); err != nil {
				t.Fatal(err)
			}
		}
		pushed := func(step string, drain bool, vips ...string) {
			t.Helper()
			if want := fmt.Sprintf("drain=%v vips=%s", drain, strings.Join(vips, ",")); !strings.HasSuffix(l1.last(), want) {
				t.Fatalf("known %v, %s: last push %q, want %q", known, step, l1.last(), want)
			}
		}
		remaining := func(step string, parts ...string) {
			t.Helper()
			r := d.Remaining(s1, "l4lb")
			ok := len(r) == min(len(parts), 1)
			for _, p := range parts {
				ok = ok && strings.Contains(r[0], p)
			}
			if !ok {
				t.Fatalf("known %v, %s: remaining = %q, want one with %q", known, step, r, parts)
			}
		}
		change()
		nodes.SetDrained(map[string]string{s1: "l4lb"}, drainAt)
		pushed("s2 has the IPv4 VIP", false, a6)
		cache[s1] = bgpBatch(v6)
		change()
		remaining("the IPv6 VIP stays", "still announces "+v6, s2+": "+no6)

		cache[s1] = bgpBatch()
		change()
		pushed("nothing announced for a moment", false, a6)
		remaining("nothing announced, and not said why", "all but "+a6)
		cache[s1] = leavingOut([]string{"all IPv4 VIPs: balancer does not drop undeclared ports", no6})
		remaining("a report from before the push", "all but "+a6)
		cache[s1] = leavingOut([]string{no6})
		remaining("s1 cannot announce it either: nothing to wait for")
		cache[s1].Stats[1].Bgp.BgpSession += "; " + vipadvert.SessionHoldsRoutes
		remaining("but the router may have its route from before a restart", vipadvert.SessionHoldsRoutes)
		cache[s1] = leavingOut([]string{"all VIPs: balancer is not running"})
		remaining("its balancer does not run")
		cache[s1] = bgpBatch(v6)

		cache[s2] = bgpBatch()
		now = now.Add(memberHold)
		change()
		if p := l1.last(); !strings.Contains(p, "drain=false ") || !strings.Contains(p, a4) || !strings.Contains(p, a6) {
			t.Fatalf("known %v, s2 has none: last push %q", known, p)
		}
		cache[s1] = bgpBatch()
		change()
		remaining("nobody has any, and s1 does not say why", "not told to withdraw")
		cache[s1] = leavingOut([]string{a4 + ": not programmed in the balancer", no6})
		remaining("s1 can announce nothing: nothing to wait for")
		cache[s2] = bgpBatch(v4, v6)
		change()
		if !strings.Contains(l1.last(), "drain=true ") {
			t.Fatalf("known %v, s2 has both: last push %q", known, l1.last())
		}
		cache[s1] = withdrawn()
		remaining("withdrawn")
		nodes.SetDrained(map[string]string{s1: "l4lb"}, "")
		if !strings.Contains(l1.last(), "drain=false ") || !strings.Contains(l1.last(), a4) || !strings.Contains(l1.last(), a6) {
			t.Fatalf("known %v, over: last push %q", known, l1.last())
		}
	}
}
