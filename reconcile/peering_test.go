package reconcile

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/on-keyday/kscale/consts"
	"github.com/on-keyday/kscale/dpbroker"
	"github.com/on-keyday/kscale/peer"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbstat "github.com/on-keyday/kscale/protobuf/proto/stat"
	"github.com/on-keyday/kscale/protobuf/wkt"
	"github.com/on-keyday/kscale/rpc"
	"github.com/on-keyday/kscale/stat"
)

const (
	peerL1  = "l1.l4lb.dp.system.example"
	peerL2  = "l2.l4lb.dp.system.example"
	peerPop = "p1.popcache.dp.system.example"
	peerNet = "p1.net.dp.system.example"
)

// peerStats is a stat cache the controllers' tickers may read while a test writes.
type peerStats struct {
	mu sync.Mutex
	m  map[string]*pbstat.StatBatch
}

func (s *peerStats) Get(cn string) *pbstat.StatBatch {
	s.mu.Lock()
	defer s.mu.Unlock()
	if b := s.m[cn]; b != nil {
		return b
	}
	return &pbstat.StatBatch{}
}

// report stores what node i's agent sends in the given state: the lifecycle entry, the
// VIP it was pushed, and only while it runs its identity (l4lb Controller.Stats).
func (s *peerStats) report(cn string, i int, st consts.AppStatus) {
	life, id := uint32(st), uint32(i)
	app := &pbstat.CdnAppRealtimeStat{Vip: &pbstat.StringList{Items: []string{"192.0.2.10"}}}
	if st == consts.AppStatusRunning {
		app.BoundIfaces, app.LbId, app.Appstat = &pbstat.StringList{Items: []string{"eth0"}}, &id, &life
	}
	b := &pbstat.StatBatch{Stats: []*pbstat.Stats{
		l4Batch(i).Stats[0],
		{CdnAppRealtime: &pbstat.CdnAppRealtimeStat{Appstat: &life}},
		{CdnAppRealtime: app},
	}}
	s.mu.Lock()
	s.m[cn] = b
	s.mu.Unlock()
}

func (s *peerStats) forget(cn string) {
	s.mu.Lock()
	delete(s.m, cn)
	s.mu.Unlock()
}

// peerAgent records the peering pushes it is sent, each as its server IDs.
type peerAgent struct {
	pb.UnimplementedDataplaneServiceServer
	mu     sync.Mutex
	pushes []string
}

func (a *peerAgent) add(ds []*pb.Destination) (*wkt.Empty, error) {
	var ids []string
	for _, d := range ds {
		ids = append(ids, fmt.Sprint(d.ServerId))
	}
	a.mu.Lock()
	a.pushes = append(a.pushes, strings.Join(ids, ","))
	a.mu.Unlock()
	return &wkt.Empty{}, nil
}
func (a *peerAgent) UpdateRemote(_ context.Context, r *pb.DataplaneServiceUpdateRemoteRequest) (*wkt.Empty, error) {
	return a.add(r.Remotes)
}
func (a *peerAgent) UpdateDestinations(_ context.Context, r *pb.DataplaneServiceUpdateDestinationsRequest) (*wkt.Empty, error) {
	return a.add(r.Dests)
}
func (a *peerAgent) want(t *testing.T, when string, pushes ...string) {
	t.Helper()
	a.mu.Lock()
	defer a.mu.Unlock()
	if !slices.Equal(a.pushes, pushes) {
		t.Fatalf("%s: pushes %q, want %q", when, a.pushes, pushes)
	}
}

func servePeeringAgent(t *testing.T, b *dpbroker.Broker, dpType, cn string, a *peerAgent) {
	t.Helper()
	servePeer(t, b, dpType, cn, func(mgr *rpc.RPCManager) { pb.RegisterDataplaneServiceServer(mgr, a) })
}

func l4Peers(t *testing.T, cns ...string) (out []*peer.Peer) {
	for _, cn := range cns {
		out = append(out, l4Peer(t, cn))
	}
	return out
}

// Over the restart of an l4lb's agent the nodes keep their tunnel to it, and the new
// agent has its destinations before it is started: with an empty table its program would
// drop the VIP's packets from the moment it replaces the earlier one. Once the l4lb
// reports Stopped the tunnel goes.
func TestPeeringOverAnL4lbAgentRestart(t *testing.T) {
	b, cache := dpbroker.New(), &peerStats{m: map[string]*pbstat.StatBatch{}}
	cache.report(peerL1, 1, consts.AppStatusRunning)
	cache.report(peerL2, 2, consts.AppStatusRunning) // stays: an empty set waits for the startup grace
	cache.report(peerPop, 7, consts.AppStatusRunning)
	StartPeerings(t.Context(), cache, b, "", slog.New(slog.NewTextHandler(io.Discard, nil)))
	// Every connect runs a pass of each controller before it returns.
	pass := func() { servePeeringAgent(t, b, "dns", "d1.dns.dp.system.example", &peerAgent{}) }
	leave := func(dpType, cn string) {
		p, ok := b.Find(cn)
		if !ok {
			t.Fatalf("%s is not connected", cn)
		}
		b.Remove(dpType, p)
	}

	first, second, net := &peerAgent{}, &peerAgent{}, &peerAgent{}
	servePeeringAgent(t, b, "popcache", peerPop, &peerAgent{})
	servePeeringAgent(t, b, "l4lb", peerL2, &peerAgent{})
	servePeeringAgent(t, b, "l4lb", peerL1, first)
	servePeeringAgent(t, b, "net", peerNet, net)
	first.want(t, "running", "1,7")
	net.want(t, "running", "1,2")

	leave("l4lb", peerL1)
	cache.forget(peerL1)
	pass()
	leave("dns", "d1.dns.dp.system.example")
	net.want(t, "the agent is gone", "1,2")

	servePeeringAgent(t, b, "l4lb", peerL1, second)
	second.want(t, "connected, no stats yet", "1,7")
	cache.report(peerL1, 1, consts.AppStatusInitialized)
	pass()
	leave("dns", "d1.dns.dp.system.example")
	cache.report(peerL1, 1, consts.AppStatusRunning)
	pass()
	leave("dns", "d1.dns.dp.system.example")
	second.want(t, "started", "1,7")
	net.want(t, "started", "1,2")

	cache.report(peerL1, 1, consts.AppStatusStopped)
	pass()
	net.want(t, "stopped", "1,2", "2")
}

// How long a member that no longer passes the gate stays.
func TestPeeringMembersHold(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	var cache *peerStats
	setup := func(t *testing.T) *peeringMembers {
		cache = &peerStats{m: map[string]*pbstat.StatBatch{}}
		m := newPeeringMembers(cache, "", slog.New(slog.NewTextHandler(io.Discard, nil)))
		m.now = func() time.Time { return now }
		cache.report(peerL1, 1, consts.AppStatusRunning)
		cache.report(peerPop, 7, consts.AppStatusRunning)
		if len(m.entries("l4lb", l4Peers(t, peerL1))) != 1 || len(m.entries("popcache", l4Peers(t, peerPop))) != 1 {
			t.Fatal("a running node is not a member")
		}
		return m
	}
	ids := func(es []stat.DestEntry) (out []uint32) {
		for _, e := range es {
			out = append(out, e.ServerID)
		}
		return out
	}

	t.Run("retired: gone for good", func(t *testing.T) {
		m := setup(t)
		cache.forget(peerL1)
		now = now.Add(peeringHold - time.Second)
		if got := ids(m.entries("l4lb", nil)); !slices.Equal(got, []uint32{1}) {
			t.Fatalf("within the hold: %v", got)
		}
		now = now.Add(time.Second)
		if got := m.entries("l4lb", nil); len(got) != 0 || len(m.last) != 0 {
			t.Fatalf("after the hold: %v, remembered %v", got, m.last)
		}
	})
	t.Run("connected but never started again", func(t *testing.T) {
		for _, st := range []consts.AppStatus{consts.AppStatusInitialized, consts.AppStatusError} {
			m := setup(t)
			cache.report(peerL1, 1, st)
			if got := ids(m.entries("l4lb", l4Peers(t, peerL1))); !slices.Equal(got, []uint32{1}) {
				t.Fatalf("%v, within the hold: %v", st, got)
			}
			now = now.Add(peeringHold)
			if got := m.entries("l4lb", l4Peers(t, peerL1)); len(got) != 0 {
				t.Fatalf("%v, after the hold: %v", st, got)
			}
		}
	})
	t.Run("stopped, then its agent restarts", func(t *testing.T) {
		m := setup(t)
		for _, st := range []consts.AppStatus{consts.AppStatusStopped, consts.AppStatusInitialized} {
			cache.report(peerL1, 1, st)
			if got := m.entries("l4lb", l4Peers(t, peerL1)); len(got) != 0 {
				t.Fatalf("%v: %v", st, got)
			}
		}
	})
	t.Run("another node has its address", func(t *testing.T) {
		m := setup(t)
		cache.forget(peerL1)
		cache.report(peerL2, 1, consts.AppStatusRunning)
		id := uint32(2)
		cache.m[peerL2].Stats[2].CdnAppRealtime.LbId = &id
		if got := ids(m.entries("l4lb", l4Peers(t, peerL2))); !slices.Equal(got, []uint32{2}) {
			t.Fatalf("got %v", got)
		}
		cache.report(peerL2, 1, consts.AppStatusInitialized) // now both would be held
		if got := ids(m.entries("l4lb", l4Peers(t, peerL2))); !slices.Equal(got, []uint32{2}) {
			t.Fatalf("while that node restarts: %v", got)
		}
	})
	t.Run("a popcache agent is the service itself", func(t *testing.T) {
		m := setup(t)
		cache.forget(peerPop)
		if got := m.entries("popcache", nil); len(got) != 0 {
			t.Fatalf("got %v", got)
		}
	})
}

// A popcache whose agent is about to end is no destination while another one serves, also
// after its agent is gone and its last stats remain; the last ones stay until they go.
func TestPeeringLeavingPopcache(t *testing.T) {
	const peerPop2 = "p2.popcache.dp.system.example"
	cache := &peerStats{m: map[string]*pbstat.StatBatch{}}
	m := newPeeringMembers(cache, "", slog.New(slog.NewTextHandler(io.Discard, nil)))
	peers := l4Peers(t, peerPop, peerPop2)
	leave := func(cn string) {
		leaving := true
		cache.m[cn].Stats[2].CdnAppRealtime.Leaving = &leaving
	}
	want := func(when string, want ...uint32) {
		t.Helper()
		var got []uint32
		for _, e := range m.entries("popcache", peers) {
			got = append(got, e.ServerID)
		}
		if !slices.Equal(got, want) {
			t.Fatalf("%s: %v, want %v", when, got, want)
		}
	}
	cache.report(peerPop, 7, consts.AppStatusRunning)
	cache.report(peerPop2, 8, consts.AppStatusRunning)
	want("both run", 7, 8)
	leave(peerPop)
	want("one leaves", 8)
	cache.report(peerPop, 7, consts.AppStatusInitialized)
	want("its next process has not started", 8)
	cache.report(peerPop, 7, consts.AppStatusRunning)
	want("it serves again", 7, 8)
	leave(peerPop)
	leave(peerPop2)
	want("both leave at once", 7, 8)
	cache.forget(peerPop2)
	want("the last one leaves", 7)

	now := time.Now()
	m.now = func() time.Time { return now }
	cache.report(peerPop, 7, consts.AppStatusRunning)
	cache.report(peerPop2, 8, consts.AppStatusRunning)
	want("both run again", 7, 8)
	leave(peerPop2)
	want("8 leaves", 7)
	now = now.Add(3 * time.Second)
	leave(peerPop)
	want("7 leaves 3s after it, and closes after it", 7)
	now = now.Add(3 * time.Second)
	want("both still leave", 7)
	cache.report(peerPop2, 8, consts.AppStatusRunning)
	want("8 serves again", 8)
	now = now.Add(3 * time.Second)
	leave(peerPop2)
	want("8 leaves again, now the later one", 8)
	cache.forget(peerPop2)
	want("8 is gone first all the same", 7)
}

// A target that the control plane has sent nothing yet, with no l4lb known: the empty set
// waits as long as a remembered l4lb is held, and then does go out.
func TestPeeringEmptySetReachesANewTarget(t *testing.T) {
	if g := peeringEmptyGrace("l4lb", nil); g != peeringHold {
		t.Errorf("l4lb, nothing sent: %v", g)
	}
	if g := peeringEmptyGrace("l4lb", &stat.DestManager{}); g != peeringStartupGrace {
		t.Errorf("l4lb, sent before: %v", g)
	}
	if g := peeringEmptyGrace("popcache", nil); g != peeringStartupGrace {
		t.Errorf("popcache: %v", g)
	}
	mgr, n := &stat.DestManager{}, 0
	for range 2 {
		if err := mgr.UpdateIfDiffer(nil, func([]stat.DestEntry) error { n++; return nil }); err != nil {
			t.Fatal(err)
		}
	}
	if n != 1 {
		t.Errorf("an empty first set was pushed %d times, want once", n)
	}
}

// The control plane restarts with two l4lbs. Of these one has reported when the first node
// connects, or none: the nodes are sent both, and lose neither their tunnel nor their
// allowlist entry. One that stopped is forgotten for good.
func TestPeeringOverAControlPlaneRestart(t *testing.T) {
	const peerWl = "p1.workload.dp.system.example"
	dir := t.TempDir()
	// start is a control plane's life: the l4lbs in running report before a node connects.
	start := func(running map[string]consts.AppStatus, want ...string) {
		t.Helper()
		ctx, stop := context.WithCancel(t.Context())
		defer stop()
		b, cache := dpbroker.New(), &peerStats{m: map[string]*pbstat.StatBatch{}}
		for cn, st := range running {
			cache.report(cn, map[string]int{peerL1: 1, peerL2: 2}[cn], st)
		}
		StartPeerings(ctx, cache, b, dir, slog.New(slog.NewTextHandler(io.Discard, nil)))
		for _, cn := range []string{peerL1, peerL2} {
			if _, ok := running[cn]; ok {
				servePeeringAgent(t, b, "l4lb", cn, &peerAgent{})
			}
		}
		net, wl := &peerAgent{}, &peerAgent{}
		servePeeringAgent(t, b, "net", peerNet, net)
		servePeeringAgent(t, b, "workload", peerWl, wl)
		net.want(t, fmt.Sprintf("net, %v", running), want...)
		wl.want(t, fmt.Sprintf("workload, %v", running), want...)
	}
	const run, stopped = consts.AppStatusRunning, consts.AppStatusStopped
	start(map[string]consts.AppStatus{peerL1: run, peerL2: run}, "1,2")
	start(map[string]consts.AppStatus{peerL1: run}, "1,2")
	start(nil, "1,2")
	start(map[string]consts.AppStatus{peerL1: run, peerL2: stopped}, "1")
	start(nil, "1")
}

// A file that cannot be used costs the memory, not the start; the next change replaces it.
func TestPeeringMembersFile(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	if p := peeringMembersPath("/d", "popcache", "l4lb"); p != "" {
		t.Errorf("popcache is not held, but has the file %s", p)
	}
	path := peeringMembersPath(t.TempDir(), "l4lb", "net")
	for _, c := range []struct {
		name, content string
		perm          os.FileMode
		members       int
	}{
		{"damaged", `{"version":1,`, 0o600, 0},
		{"another version", `{"version":2,"members":{"a":{"dp_type":"l4lb","server_id":1,"mac":"02:00:00:00:00:01","ip":"198.51.100.1"}}}`, 0o600, 0},
		{"one of two without a MAC", `{"version":1,"members":{"a":{"dp_type":"l4lb","server_id":2,"mac":"","ip":"198.51.100.2"},"` + peerL1 + `":{"dp_type":"l4lb","server_id":1,"mac":"02:00:00:00:00:01","ip":"198.51.100.1"}}}`, 0o600, 1},
		{"readable by others", `{"version":1,"members":{"a":{"dp_type":"l4lb","server_id":1,"mac":"02:00:00:00:00:01","ip":"198.51.100.1"}}}`, 0o644, 0},
	} {
		if err := os.WriteFile(path, []byte(c.content), c.perm); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, c.perm); err != nil {
			t.Fatal(err)
		}
		cache := &peerStats{m: map[string]*pbstat.StatBatch{}}
		m := newPeeringMembers(cache, path, logger)
		if len(m.last) != c.members {
			t.Errorf("%s: members %v, want %d", c.name, m.last, c.members)
		}
		cache.report(peerL1, 1, consts.AppStatusRunning)
		m.entries("l4lb", l4Peers(t, peerL1))
		if again := newPeeringMembers(cache, path, logger); len(again.last) != 1 {
			t.Errorf("%s: not replaced: %v", c.name, again.last)
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
}

// A member that no control plane has seen for peeringMaxAge is not held again: not after a
// long stop, nor from an old copy of the file, nor by control planes that restart again and
// again. One that is seen stays young in the file although nothing about it changes.
func TestPeeringMembersAge(t *testing.T) {
	path := peeringMembersPath(t.TempDir(), "l4lb", "net")
	logger := slog.New(slog.DiscardHandler)
	member := func(cn string, id int, seen string) string {
		return fmt.Sprintf(`%q:{"dp_type":"l4lb","server_id":%d,"mac":"02:00:00:00:00:%02x","ip":"198.51.100.%d"%s}`, cn, id, id, id, seen)
	}
	ago := func(d time.Duration) string {
		return fmt.Sprintf(`,"seen_at":%q`, time.Now().Add(-d).UTC().Format(time.RFC3339Nano))
	}
	write := func(members ...string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(`{"version":1,"members":{`+strings.Join(members, ",")+`}}`), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	seenAt := func() time.Time {
		t.Helper()
		m := newPeeringMembers(&peerStats{}, path, logger)
		return m.last[peerL1].seen
	}
	for _, c := range []struct {
		name string
		seen string
		held bool
	}{
		{"seen just now", ago(0), true},
		{"within the limit", ago(peeringMaxAge - time.Minute), true},
		{"too long ago", ago(peeringMaxAge + time.Minute), false},
		{"far in the future: a clock was wrong", ago(-peeringMaxAge - time.Minute), true},
		{"a file from before the time was kept", "", true},
	} {
		write(member(peerL1, 1, c.seen), member(peerL2, 2, ago(0)))
		m := newPeeringMembers(&peerStats{}, path, logger)
		if _, held := m.last[peerL1]; held != c.held {
			t.Errorf("%s: held %v, want %v", c.name, held, c.held)
		}
		if _, held := m.last[peerL2]; !held {
			t.Errorf("%s: the other member is not held", c.name)
		}
	}

	// A control plane that does not see it leaves the time as it is, also when it writes.
	write(member(peerL1, 1, ago(24*time.Hour)))
	before := seenAt()
	cache := &peerStats{m: map[string]*pbstat.StatBatch{}}
	cache.report(peerL2, 2, consts.AppStatusRunning)
	if got := newPeeringMembers(cache, path, logger).entries("l4lb", l4Peers(t, peerL2)); len(got) != 2 {
		t.Fatalf("members %v, want both", got)
	}
	if got := seenAt(); before.IsZero() || !got.Equal(before) {
		t.Errorf("seen at %v after a start that did not see it, want %v", got, before)
	}

	// One that does see it brings the file up to date, but not with every pass.
	cache.report(peerL1, 1, consts.AppStatusRunning)
	m := newPeeringMembers(cache, path, logger)
	now := time.Now()
	m.now = func() time.Time { return now }
	pass := func(after time.Duration, want time.Time) {
		t.Helper()
		now = now.Add(after)
		m.entries("l4lb", l4Peers(t, peerL1, peerL2))
		if got := seenAt(); !got.Equal(want) {
			t.Errorf("%v later: seen at %v, want %v", after, got, want)
		}
	}
	first := now
	pass(0, first)
	pass(peeringSeenRefresh-time.Second, first)
	pass(time.Second, first.Add(peeringSeenRefresh))
}
