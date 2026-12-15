package reconcile

import (
	"context"
	"errors"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/on-keyday/kscale/desiredstate"
	"github.com/on-keyday/kscale/dpbroker"
	"github.com/on-keyday/kscale/peer"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
)

// fakeContainerStore behaves like the generated store: a change bumps the generation
// under the lock, then the OnChange callbacks run synchronously in the caller.
type fakeContainerStore struct {
	mu    sync.Mutex
	items map[string]*pbaccess.ResourceContainerActionGetResponseDTO
	gen   uint64
	cbs   []func()
}

func (f *fakeContainerStore) Desired() []*pbaccess.ResourceContainerActionGetResponseDTO {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []*pbaccess.ResourceContainerActionGetResponseDTO
	for _, it := range f.items {
		out = append(out, it)
	}
	return out
}

func (f *fakeContainerStore) Generation() uint64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.gen
}

func (f *fakeContainerStore) OnChange(cb func()) { f.cbs = append(f.cbs, cb) }

// apply adds a container and runs the reconcile synchronously, like an apply RPC.
func (f *fakeContainerStore) apply(name string) uint64 {
	f.mu.Lock()
	f.items[name] = &pbaccess.ResourceContainerActionGetResponseDTO{Name: name, Node: "*"}
	f.gen = desiredstate.NextGeneration(f.gen)
	gen := f.gen
	f.mu.Unlock()
	for _, cb := range f.cbs {
		cb()
	}
	return gen
}

type fakeWorkloadNodes struct{ p *peer.Peer }

func (f *fakeWorkloadNodes) ForEachNode(fn func(string, *peer.Peer)) { fn("workload", f.p) }
func (f *fakeWorkloadNodes) OnConnect(func(string, *peer.Peer))      {}
func (f *fakeWorkloadNodes) MatchSpecificity(selector, dpType string, p *peer.Peer) int {
	return dpbroker.MatchSelector(selector, dpType, p.CommonName())
}

// TestContainerPushesDoNotLandOutOfOrder: two applies race, and the push for the
// first is slow. Before pushes were queued, the second apply's push (with both
// containers) finished first and the slow one (with only the first) landed last, so
// the node ended without the second container. The node must end with both.
func TestContainerPushesDoNotLandOutOfOrder(t *testing.T) {
	store := &fakeContainerStore{items: map[string]*pbaccess.ResourceContainerActionGetResponseDTO{}}
	nodes := &fakeWorkloadNodes{p: peer.NewPeer(nil, nil)}
	status := NewStatus()

	var (
		mu      sync.Mutex
		onNode  []string // the set the node holds: the last request it took
		calls   int
		release = make(chan struct{})
		blocked = make(chan struct{})
	)
	send := func(_ context.Context, _ *peer.Peer, req *pb.WorkloadServiceApplyContainersRequest) error {
		mu.Lock()
		calls++
		first := calls == 1
		mu.Unlock()
		if first {
			close(blocked)
			<-release // the slow RPC
		}
		var names []string
		for _, c := range req.Containers {
			names = append(names, c.Name)
		}
		sort.Strings(names)
		mu.Lock()
		onNode = names
		mu.Unlock()
		return nil
	}
	containerLoop(context.Background(), store, nil, nodes, status, slog.Default(), fakeAgent{send: send})

	aDone := make(chan struct{})
	go func() { store.apply("a"); close(aDone) }()
	<-blocked // a's push has read {a} and is in flight

	bDone := make(chan struct{})
	var genB uint64
	go func() { genB = store.apply("b"); close(bDone) }()
	select {
	case <-bDone: // unqueued: b's push went out beside a's
	case <-time.After(200 * time.Millisecond): // queued: b waits for a's push
	}
	close(release)
	<-aDone
	<-bDone

	mu.Lock()
	got := strings.Join(onNode, ",")
	mu.Unlock()
	if got != "a,b" {
		t.Fatalf("node holds [%s], want [a,b]: an older set landed after the newer one", got)
	}
	e, ok := status.Get("container", "")
	if !ok || !e.OK || e.Generation < genB {
		t.Fatalf("status = %+v (ok=%v), want OK at generation >= %d", e, ok, genB)
	}
}

// TestPushQueueCoalescesWaiters: calls that arrive while a push runs share ONE
// further push, and each returns only after a push that started after it.
func TestPushQueueCoalescesWaiters(t *testing.T) {
	var runs atomic.Int32
	release := make(chan struct{})
	started := make(chan struct{}, 10)
	q := newPushQueue("r", NewStatus(), func() uint64 { return 0 }, func(string, *peer.Peer) {
		runs.Add(1)
		started <- struct{}{}
		<-release
	})
	p := peer.NewPeer(nil, nil)

	first := make(chan struct{})
	go func() { q.Push("t", p); close(first) }()
	<-started

	var wg sync.WaitGroup
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); q.Push("t", p) }()
	}
	waitFor(t, func() bool {
		q.mu.Lock()
		defer q.mu.Unlock()
		return q.slots[p] != nil && q.slots[p].refs == 4
	})
	var returned atomic.Int32
	go func() { wg.Wait(); returned.Store(1) }()
	release <- struct{}{} // finish the first push
	<-first
	select {
	case <-started: // the one push the three waiters share
	case <-time.After(5 * time.Second):
		t.Fatal("no push started for the callers that arrived during the first")
	}
	time.Sleep(20 * time.Millisecond)
	if returned.Load() != 0 {
		t.Fatal("a waiter returned before the push that started after its call finished")
	}
	release <- struct{}{} // finish it
	wg.Wait()
	if n := runs.Load(); n != 2 {
		t.Fatalf("pushes run = %d, want 2 (the first + one shared by the three waiters)", n)
	}
	q.mu.Lock()
	left := len(q.slots)
	q.mu.Unlock()
	if left != 0 {
		t.Fatalf("slots left = %d, want 0", left)
	}
}

// TestPushQueueGivesUpWaitingButStillPushes: a caller stuck behind a slow push gives
// up after pushWaitLimit with the node marked not confirmed, and its change is still
// pushed once the slow push finishes.
func TestPushQueueGivesUpWaitingButStillPushes(t *testing.T) {
	save := pushWaitLimit
	pushWaitLimit = 50 * time.Millisecond
	t.Cleanup(func() { pushWaitLimit = save })

	var gen atomic.Uint64
	gen.Store(1)
	status := NewStatus()
	release := make(chan struct{})
	var runs atomic.Int32
	q := newPushQueue("r", status, gen.Load, func(_ string, p *peer.Peer) {
		g := gen.Load()
		if runs.Add(1) == 1 {
			<-release
		}
		status.Record("r", p.CommonName(), g, time.Now(), nil)
	})
	p := peer.NewPeer(nil, nil)

	first := make(chan struct{})
	go func() { q.Push("t", p); close(first) }()
	waitFor(t, func() bool { return runs.Load() == 1 })

	gen.Store(2)
	q.Push("t", p) // gives up after pushWaitLimit
	if err := status.ResourceErrorSince("r", 2); err == nil || !strings.Contains(err.Error(), "not confirmed") {
		t.Fatalf("err = %v, want the node reported not confirmed at generation 2", err)
	}
	close(release)
	<-first
	waitFor(t, func() bool { return runs.Load() == 2 })
	waitFor(t, func() bool { return status.ResourceErrorSince("r", 2) == nil })
	if e, _ := status.Get("r", ""); e.Generation != 2 || !e.OK {
		t.Fatalf("status = %+v, want OK at generation 2", e)
	}
}

// TestPushQueueKeepsWaitingOnceItsPushStarted: the wait limit applies only while the
// caller is behind an EARLIER push. When another caller has started the push that
// carries this caller's change, the caller keeps waiting for it: no "not confirmed"
// mark and no extra push.
func TestPushQueueKeepsWaitingOnceItsPushStarted(t *testing.T) {
	save := pushWaitLimit
	pushWaitLimit = 50 * time.Millisecond
	t.Cleanup(func() { pushWaitLimit = save })

	status := NewStatus()
	var runs atomic.Int32
	release1 := make(chan struct{})
	q := newPushQueue("r", status, func() uint64 { return 1 }, func(_ string, p *peer.Peer) {
		switch runs.Add(1) {
		case 1:
			<-release1
		case 2:
			time.Sleep(200 * time.Millisecond) // runs past both waiters' limit
		}
		status.Record("r", p.CommonName(), 1, time.Now(), nil)
	})
	p := peer.NewPeer(nil, nil)

	go q.Push("t", p)
	waitFor(t, func() bool { return runs.Load() == 1 })
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); q.Push("t", p) }()
	}
	waitFor(t, func() bool {
		q.mu.Lock()
		defer q.mu.Unlock()
		return q.slots[p] != nil && q.slots[p].refs == 3
	})
	close(release1) // push 2 starts now and outlasts the waiters' limit
	wg.Wait()
	time.Sleep(50 * time.Millisecond)
	if n := runs.Load(); n != 2 {
		t.Fatalf("pushes run = %d, want 2", n)
	}
	if e, _ := status.Get("r", ""); e.Unconfirmed || !e.OK {
		t.Fatalf("status = %+v, want the OK of push 2", e)
	}
}

// TestPushQueueClearsUnconfirmedWhenNothingIsPushed: a "not confirmed" mark is
// cleared by a later push even when that push records nothing (the node stopped
// being a target).
func TestPushQueueClearsUnconfirmedWhenNothingIsPushed(t *testing.T) {
	save := pushWaitLimit
	pushWaitLimit = 30 * time.Millisecond
	t.Cleanup(func() { pushWaitLimit = save })

	status := NewStatus()
	var gen atomic.Uint64
	gen.Store(1)
	release := make(chan struct{})
	var runs atomic.Int32
	q := newPushQueue("r", status, gen.Load, func(string, *peer.Peer) {
		if runs.Add(1) == 1 {
			<-release
		}
		// records nothing: the node is not a target
	})
	p := peer.NewPeer(nil, nil)
	go q.Push("t", p)
	waitFor(t, func() bool { return runs.Load() == 1 })
	gen.Store(2)
	q.Push("t", p) // gives up
	if e, ok := status.Get("r", ""); !ok || !e.Unconfirmed {
		t.Fatalf("status = %+v (ok=%v), want a not-confirmed mark", e, ok)
	}
	close(release)
	waitFor(t, func() bool { return runs.Load() == 2 })
	waitFor(t, func() bool { _, ok := status.Get("r", ""); return !ok })
}

// TestStatusKeepsTheNewestGeneration: a late result of an older push neither
// overwrites a newer one nor counts as the result of an apply made after it.
func TestStatusKeepsTheNewestGeneration(t *testing.T) {
	s := NewStatus()
	now := time.Now()
	s.Record("r", "n1", 5, now, nil)
	s.Record("r", "n1", 4, now, errors.New("stale failure"))
	if err := s.ResourceErrorSince("r", 0); err != nil {
		t.Fatalf("an older result overwrote a newer one: %v", err)
	}
	s.Record("r", "n2", 3, now, errors.New("old failure"))
	if err := s.ResourceErrorSince("r", 5); err != nil {
		t.Fatalf("apply at generation 5 got an error from generation 3: %v", err)
	}
	if err := s.ResourceErrorSince("r", 3); err == nil || !strings.Contains(err.Error(), "n2") {
		t.Fatalf("err = %v, want n2's failure", err)
	}
	s.Record("r", "n1", 5, now, errors.New("retry at the same generation"))
	if e, _ := s.Get("r", "n1"); e.OK {
		t.Fatal("a result of the same generation must replace the previous one (a retry)")
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not reached within 5s")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// fakeSecretStore behaves like the workload_secret store: a change bumps the
// generation under the lock, then the OnChange callbacks run synchronously.
type fakeSecretStore struct {
	mu  sync.Mutex
	gen uint64
	cbs []func()
}

func (f *fakeSecretStore) Lookup(string) (string, string, bool) { return "", "", false }
func (f *fakeSecretStore) OnChange(cb func())                   { f.cbs = append(f.cbs, cb) }
func (f *fakeSecretStore) Generation() uint64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.gen
}

func (f *fakeSecretStore) apply() uint64 {
	f.mu.Lock()
	f.gen = desiredstate.NextGeneration(f.gen)
	gen := f.gen
	f.mu.Unlock()
	for _, cb := range f.cbs {
		cb()
	}
	return gen
}

// TestSecretPushNotConfirmedIsReported: a secret apply whose push waits behind a
// stuck one past pushWaitLimit must not read as confirmed. A secret change does not
// move the container store's generation, so the "not confirmed" mark has to be
// stamped with the secret's; otherwise it is dropped and the node's earlier OK
// answers the apply. Once the stuck push ends, the owed push confirms it.
func TestSecretPushNotConfirmedIsReported(t *testing.T) {
	saved := pushWaitLimit
	pushWaitLimit = 50 * time.Millisecond
	defer func() { pushWaitLimit = saved }()

	store := &fakeContainerStore{items: map[string]*pbaccess.ResourceContainerActionGetResponseDTO{}}
	secrets := &fakeSecretStore{}
	nodes := &fakeWorkloadNodes{p: peer.NewPeer(nil, nil)}
	status := NewStatus()

	var calls atomic.Int32
	release := make(chan struct{})
	blocked := make(chan struct{})
	send := func(context.Context, *peer.Peer, *pb.WorkloadServiceApplyContainersRequest) error {
		if calls.Add(1) == 1 {
			close(blocked)
			<-release
		}
		return nil
	}
	containerLoop(context.Background(), store, secrets, nodes, status, slog.Default(), fakeAgent{send: send})

	aDone := make(chan struct{})
	go func() { store.apply("a"); close(aDone) }()
	<-blocked

	genS := secrets.apply() // waits behind the stuck push, gives up after pushWaitLimit
	if err := status.ResourceErrorSince("container", genS); err == nil {
		t.Fatal("secret apply confirmed while its push never ran")
	}

	close(release)
	<-aDone
	deadline := time.Now().Add(5 * time.Second)
	for {
		if e, ok := status.Get("container", ""); ok && e.OK && e.Generation >= genS {
			break
		}
		if time.Now().After(deadline) {
			e, ok := status.Get("container", "")
			t.Fatalf("status = %+v (ok=%v), want OK at generation >= %d after the owed push", e, ok, genS)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
