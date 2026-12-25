package reconcile

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/on-keyday/kscale/desiredstate"
	"github.com/on-keyday/kscale/peer"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/rpc"
	framewire "github.com/on-keyday/kscale/rpc/wire"
)

type confirmAgent struct {
	fakeAgent
	confirms chan uint64
	answer   chan error
}

func (c confirmAgent) confirm(_ context.Context, _ *peer.Peer, gen uint64) error {
	c.confirms <- gen
	return <-c.answer
}

type otherNodes struct{ fakeWorkloadNodes }

func (o *otherNodes) ForEachNode(fn func(string, *peer.Peer)) { fn("l4lb", o.p) }

// Each tick sends a workload node the generation as it is then. A node that has not
// answered yet gets no second confirmation; one that answered with an error does.
func TestConfirmLoop(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	agent := confirmAgent{confirms: make(chan uint64, 10), answer: make(chan error)}
	tick := make(chan time.Time) // unbuffered: a send returns once the loop is back at its select
	var gen atomic.Uint64
	gen.Store(7)
	go confirmLoop(ctx, tick, &fakeWorkloadNodes{p: peer.NewPeer(nil, nil)}, func(*peer.Peer) (uint64, bool) { return gen.Load(), true }, agent, newNodePushes(), nil, slog.New(slog.DiscardHandler))

	tick <- time.Time{}
	if got := <-agent.confirms; got != 7 {
		t.Fatalf("confirmed generation %d, want 7", got)
	}
	gen.Store(8)
	tick <- time.Time{}
	tick <- time.Time{}
	select {
	case got := <-agent.confirms:
		t.Fatalf("a second confirmation (%d) while the first is not answered", got)
	case <-time.After(50 * time.Millisecond):
	}
	agent.answer <- errors.New("stream reset")
	for deadline := time.After(10 * time.Second); ; {
		select {
		case tick <- time.Time{}:
			continue
		case got := <-agent.confirms:
			if got != 8 {
				t.Fatalf("confirmed generation %d, want 8", got)
			}
			return
		case <-deadline:
			t.Fatal("no confirmation after an error")
		}
	}
}

func TestConfirmLoopSkipsOtherNodes(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	agent := confirmAgent{confirms: make(chan uint64, 1)}
	tick := make(chan time.Time)
	go confirmLoop(ctx, tick, &otherNodes{fakeWorkloadNodes{p: peer.NewPeer(nil, nil)}}, func(*peer.Peer) (uint64, bool) { return 1, true }, agent, newNodePushes(), nil, slog.New(slog.DiscardHandler))
	tick <- time.Time{}
	tick <- time.Time{}
	select {
	case <-agent.confirms:
		t.Fatal("an l4lb node was sent a confirmation")
	case <-time.After(50 * time.Millisecond):
	}
}

type flakyAgent struct {
	confirmAgent
	applies chan uint64
	err     chan error
}

func (f flakyAgent) apply(_ context.Context, _ *peer.Peer, req *pb.WorkloadServiceApplyContainersRequest) error {
	f.applies <- req.Generation
	return <-f.err
}

// A push that was lost on a connection that stays up is sent again; one the agent
// answered with an error is not (the agent has the set), nor one the frame limit refused
// before it left (the same bytes are refused every time).
func TestLostPushIsRepeated(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for _, c := range []struct {
		name  string
		err   error
		again bool
	}{
		{"lost", errors.New("stream reset"), true},
		{"cut short", &rpc.RPCError{Status: framewire.RPCStatus_DeadlineExceeded}, true},
		{"answered", &rpc.RPCError{Status: framewire.RPCStatus_Unknown}, false},
		{"refused by the node", &rpc.RPCError{Status: framewire.RPCStatus_ResourceExhausted}, false},
		{"too large to send", &rpc.BodyTooLargeError{What: "request", Bytes: framewire.MAX_BODY_LEN + 1}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			agent := flakyAgent{confirmAgent{confirms: make(chan uint64, 1), answer: make(chan error, 1)}, make(chan uint64, 2), make(chan error, 2)}
			agent.err <- c.err
			agent.err <- nil
			agent.answer <- nil
			nodes := &fakeWorkloadNodes{p: peer.NewPeer(nil, nil)}
			store := &fakeContainerStore{items: map[string]*pbaccess.ResourceContainerActionGetResponseDTO{}}
			tick := make(chan time.Time, 1)
			push, _, _ := containerLoopTicked(ctx, store, nil, nodes, NewStatus(), slog.New(slog.DiscardHandler), agent, containerTiming{tick, pushWaitLimit, prepareLimit})
			push(nodes.p)
			tick <- time.Time{}
			<-agent.confirms
			<-agent.applies
			if c.again {
				<-agent.applies
				return
			}
			select {
			case <-agent.applies:
				t.Fatal("pushed again")
			case <-time.After(50 * time.Millisecond):
			}
		})
	}
}

// hungAgent answers no push until release is closed, as an agent whose runtime does not
// answer, and every confirmation at once.
type hungAgent struct {
	fakeAgent
	applies  chan uint64
	confirms chan uint64
	release  chan struct{}
	first    error // when set, what the first push gets, at once
	once     *sync.Once
}

func (h hungAgent) apply(_ context.Context, _ *peer.Peer, req *pb.WorkloadServiceApplyContainersRequest) (err error) {
	h.applies <- req.Generation
	if h.first != nil {
		h.once.Do(func() { err = h.first })
		if err != nil {
			return err
		}
	}
	<-h.release
	return nil
}

func (h hungAgent) confirm(_ context.Context, _ *peer.Peer, gen uint64) error {
	h.confirms <- gen
	return nil
}

func newHungAgent(t *testing.T, first error) hungAgent {
	h := hungAgent{applies: make(chan uint64, 10), confirms: make(chan uint64, 10), release: make(chan struct{}), first: first, once: new(sync.Once)}
	t.Cleanup(func() { close(h.release) })
	return h
}

func recv(t *testing.T, c <-chan uint64, what string) uint64 {
	t.Helper()
	select {
	case v := <-c:
		return v
	case <-time.After(10 * time.Second):
		t.Fatalf("no %s", what)
		return 0
	}
}

// tickUntil ticks until the agent hears a confirmation or a push on c (a tick while the
// last one is still being finished sends none).
func tickUntil(t *testing.T, tick chan<- time.Time, c <-chan uint64) uint64 {
	t.Helper()
	for deadline := time.After(10 * time.Second); ; {
		select {
		case gen := <-c:
			return gen
		case tick <- time.Time{}:
			time.Sleep(time.Millisecond)
		case <-deadline:
			t.Fatal("nothing heard")
		}
	}
}

// drain takes the confirmations that earlier ticks have caused.
func drain(c <-chan uint64) {
	for {
		select {
		case <-c:
		case <-time.After(50 * time.Millisecond):
			return
		}
	}
}

// change declares a container for the nodes that node selects, as an apply RPC that
// waits for its pushes.
func (f *fakeContainerStore) change(name, node string) {
	f.mu.Lock()
	f.items[name] = &pbaccess.ResourceContainerActionGetResponseDTO{Name: name, Node: node}
	f.gen = desiredstate.NextGeneration(f.gen)
	f.mu.Unlock()
	for _, cb := range f.cbs {
		go cb()
	}
}

// A push that the node does not answer holds back neither the confirmations of the set
// that it brought nor, when it was sent because an earlier one was lost, those after it.
func TestConfirmedWhilePushHangs(t *testing.T) {
	for name, first := range map[string]error{"first push": nil, "repeated push": errors.New("stream reset")} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			agent := newHungAgent(t, first)
			nodes := &fakeWorkloadNodes{p: peer.NewPeer(nil, nil)}
			store := &fakeContainerStore{items: map[string]*pbaccess.ResourceContainerActionGetResponseDTO{}}
			tick := make(chan time.Time)
			containerLoopTicked(ctx, store, nil, nodes, NewStatus(), slog.New(slog.DiscardHandler), agent, containerTiming{tick, pushWaitLimit, prepareLimit})
			store.change("a", "*")
			sent := recv(t, agent.applies, "push")
			if first != nil {
				// Not one tick: the first may come before the push is known to be lost.
				sent = tickUntil(t, tick, agent.applies)
				drain(agent.confirms)
			}
			for range 3 {
				if got := tickUntil(t, tick, agent.confirms); got != sent {
					t.Fatalf("confirmed generation %d, want %d", got, sent)
				}
			}

			// Changes for another node: their push to this one waits behind the one that
			// hangs, and the set this node was sent is still the current one.
			store.change("b", "workload/other")
			store.change("c", "workload/other")
			drain(agent.confirms)
			if got := tickUntil(t, tick, agent.confirms); got != sent {
				t.Fatalf("after changes for another node: confirmed generation %d, want %d", got, sent)
			}

			// A change for this node: what it was sent is not current any more.
			store.change("d", "*")
			drain(agent.confirms)
			tick <- time.Time{}
			tick <- time.Time{}
			select {
			case got := <-agent.confirms:
				t.Fatalf("generation %d confirmed although the set has changed", got)
			case <-time.After(50 * time.Millisecond):
			}
		})
	}
}

// slowPrepare is an agent that a push cannot be prepared for (the delivery of an identity
// waits for the runtime) while the test holds it.
type slowPrepare struct {
	hungAgent
	hold     *atomic.Bool
	prepares chan uint64
	sets     chan []string // the containers of each push
}

func newSlowPrepare(t *testing.T) slowPrepare {
	return slowPrepare{newHungAgent(t, nil), new(atomic.Bool), make(chan uint64, 10), make(chan []string, 10)}
}

func (s slowPrepare) prepare(ctx context.Context, _ *peer.Peer, req *pb.WorkloadServiceApplyContainersRequest) bool {
	hold := s.hold.Load()
	s.prepares <- req.Generation
	if hold {
		select {
		case <-ctx.Done():
		case <-s.release:
		}
	}
	return false
}

func (s slowPrepare) apply(_ context.Context, _ *peer.Peer, req *pb.WorkloadServiceApplyContainersRequest) error {
	var names []string
	for _, c := range req.Containers {
		names = append(names, c.Name)
	}
	s.applies <- req.Generation
	s.sets <- names
	return nil
}

// While a push is being prepared the agent has only the one before: that one is
// confirmed if the set is the same.
func TestConfirmedWhilePushIsPrepared(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	agent := newSlowPrepare(t)
	store := &fakeContainerStore{items: map[string]*pbaccess.ResourceContainerActionGetResponseDTO{}}
	tick := make(chan time.Time)
	containerLoopTicked(ctx, store, nil, &fakeWorkloadNodes{p: peer.NewPeer(nil, nil)}, NewStatus(), slog.New(slog.DiscardHandler), agent,
		containerTiming{tick, pushWaitLimit, time.Hour})
	store.change("a", "*")
	recv(t, agent.prepares, "preparation")
	sent := recv(t, agent.applies, "push")
	agent.hold.Store(true)
	store.change("b", "workload/other")
	recv(t, agent.prepares, "second preparation")
	drain(agent.confirms)
	if got := tickUntil(t, tick, agent.confirms); got != sent {
		t.Fatalf("confirmed generation %d, want %d, the last the agent got", got, sent)
	}
}

// A node that has just connected gets its push, and with it its confirmations, although
// the preparation does not end; and it gets the set as it is after the wait.
func TestPushDoesNotWaitForPrepare(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	agent := newSlowPrepare(t)
	agent.hold.Store(true)
	store := &fakeContainerStore{items: map[string]*pbaccess.ResourceContainerActionGetResponseDTO{}}
	tick := make(chan time.Time)
	nodes := &fakeWorkloadNodes{p: peer.NewPeer(nil, nil)}
	push, _, _ := containerLoopTicked(ctx, store, nil, nodes, NewStatus(), slog.New(slog.DiscardHandler), agent,
		containerTiming{tick, pushWaitLimit, 300 * time.Millisecond})
	go push(nodes.p) // connects
	recv(t, agent.prepares, "preparation")
	store.mu.Lock() // changed meanwhile; its own push does not matter here
	store.items["a"] = &pbaccess.ResourceContainerActionGetResponseDTO{Name: "a", Node: "*"}
	store.gen = desiredstate.NextGeneration(store.gen)
	want := store.gen
	store.mu.Unlock()
	if got := recv(t, agent.applies, "push"); got != want {
		t.Fatalf("pushed generation %d, want %d", got, want)
	}
	if set := <-agent.sets; len(set) != 1 {
		t.Fatalf("pushed %v, the set from before the wait", set)
	}
	if got := tickUntil(t, tick, agent.confirms); got != want {
		t.Fatalf("confirmed generation %d, want %d", got, want)
	}
}

// changingStore changes, once, right after its set was read.
type changingStore struct {
	fakeContainerStore
	changed bool
}

func (c *changingStore) Desired() []*pbaccess.ResourceContainerActionGetResponseDTO {
	c.mu.Lock()
	if !c.changed {
		c.changed = true
		defer func() {
			c.mu.Lock()
			c.items = nil
			c.gen = desiredstate.NextGeneration(c.gen)
			c.mu.Unlock()
		}()
	}
	c.mu.Unlock()
	return c.fakeContainerStore.Desired()
}

// A generation names one set: a change while the request is made is in it, or its
// generation is not.
func TestGenerationNamesOneSet(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	agent := newSlowPrepare(t)
	store := &changingStore{fakeContainerStore: fakeContainerStore{gen: 1, items: map[string]*pbaccess.ResourceContainerActionGetResponseDTO{"a": {Name: "a", Node: "*"}}}}
	nodes := &fakeWorkloadNodes{p: peer.NewPeer(nil, nil)}
	push, _, _ := containerLoopTicked(ctx, store, nil, nodes, NewStatus(), slog.New(slog.DiscardHandler), agent,
		containerTiming{nil, pushWaitLimit, prepareLimit})
	push(nodes.p)
	if first, sent, set := <-agent.prepares, <-agent.applies, <-agent.sets; first != store.Generation() || sent != first || len(set) != 0 {
		t.Fatalf("prepared for generation %d and pushed %v at %d, want the empty set at %d", first, set, sent, store.Generation())
	}
}

// lateNode is a node that connects, and is sent its set, right after the loop has listed
// the connected ones. A later listing has it.
type lateNode struct {
	fakeWorkloadNodes
	pushes *nodePushes
	late   *peer.Peer
	listed int
}

func (n *lateNode) ForEachNode(fn func(string, *peer.Peer)) {
	if n.listed++; n.listed == 1 {
		n.pushes.markSent(n.late, sentPush{})
		n.pushes.markLost(n.late)
		return
	}
	fn("workload", n.late)
}

// What is known of a node that connects during a tick is kept; of one that is gone, not.
func TestConfirmLoopForgetsOnlyGoneNodes(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pushes := newNodePushes()
	gone := peer.NewPeer(nil, nil)
	pushes.markSent(gone, sentPush{})
	pushes.markLost(gone)
	nodes := &lateNode{pushes: pushes, late: peer.NewPeer(nil, nil)}
	tick := make(chan time.Time)
	again := make(chan *peer.Peer, 10)
	go confirmLoop(ctx, tick, nodes, func(*peer.Peer) (uint64, bool) { return 0, false }, fakeAgent{}, pushes,
		func(p *peer.Peer) { again <- p }, slog.New(slog.DiscardHandler))
	for range 3 {
		tick <- time.Time{}
	}
	select {
	case p := <-again:
		if p != nodes.late {
			t.Fatal("a node that is gone was pushed to")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the lost push to the node that connected during a tick was forgotten")
	}
	if _, ok := pushes.lastSent(nodes.late); !ok {
		t.Fatal("the push to the node that connected during a tick was forgotten")
	}
	if len(pushes.peers()) != 1 {
		t.Fatal("a node that is gone is still known")
	}
}

// The order in which the store lists the containers is not a change.
func TestSameSetInAnotherOrder(t *testing.T) {
	a := &pbaccess.ResourceContainerActionGetResponseDTO{Name: "a", SecretEnv: []string{"X=s1"}}
	b := &pbaccess.ResourceContainerActionGetResponseDTO{Name: "b", SecretEnv: []string{"X=s2"}}
	all := func(*pbaccess.ResourceContainerActionGetResponseDTO) bool { return true }
	set := func(secrets fakeSecrets, items ...*pbaccess.ResourceContainerActionGetResponseDTO) *pb.WorkloadServiceApplyContainersRequest {
		req, _ := containerRequest(items, all, secrets, AllContainerSpecFields())
		return req
	}
	v := fakeSecrets{"s1": "1", "s2": "2"}
	if !sameSet(set(v, a, b), set(v, b, a)) {
		t.Error("another order is another set")
	}
	if sameSet(set(v, a, b), set(fakeSecrets{"s1": "1", "s2": "3"}, a, b)) {
		t.Error("another secret value is the same set")
	}
}

type twoNodes struct {
	fakeWorkloadNodes
	other *peer.Peer
}

func (n *twoNodes) ForEachNode(fn func(string, *peer.Peer)) {
	fn("workload", n.p)
	fn("workload", n.other)
}

// halfHung does not answer anything on the connection hung.
type halfHung struct {
	hungAgent
	hung *peer.Peer
}

func (h halfHung) apply(ctx context.Context, p *peer.Peer, req *pb.WorkloadServiceApplyContainersRequest) error {
	if p == h.hung {
		<-h.release
		return nil
	}
	h.applies <- req.Generation
	return nil
}

func (h halfHung) confirm(ctx context.Context, p *peer.Peer, gen uint64) error {
	if p == h.hung {
		<-h.release
		return nil
	}
	return h.hungAgent.confirm(ctx, p, gen)
}

// A node that answers nothing delays neither the pushes to the others nor their
// confirmations.
func TestHungNodeDoesNotDelayOthers(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	hung := peer.NewPeer(nil, nil) // comes first in ForEachNode
	agent := halfHung{newHungAgent(t, nil), hung}
	nodes := &twoNodes{fakeWorkloadNodes{p: hung}, peer.NewPeer(nil, nil)}
	store := &fakeContainerStore{items: map[string]*pbaccess.ResourceContainerActionGetResponseDTO{}}
	tick := make(chan time.Time)
	containerLoopTicked(ctx, store, nil, nodes, NewStatus(), slog.New(slog.DiscardHandler), agent, containerTiming{tick, pushWaitLimit, prepareLimit})
	for _, name := range []string{"a", "b"} {
		store.change(name, "*")
		sent := recv(t, agent.applies, "push to the other node")
		drain(agent.confirms)
		for range 3 {
			if got := tickUntil(t, tick, agent.confirms); got != sent {
				t.Fatalf("confirmed generation %d, want %d", got, sent)
			}
		}
	}
}

// An agent from before ConfirmContainers answers Unimplemented, which is not a problem
// to report; any other error is.
func TestConfirmToOlderAgent(t *testing.T) {
	for _, c := range []struct {
		status framewire.RPCStatus
		logged bool
	}{{framewire.RPCStatus_Unimplemented, false}, {framewire.RPCStatus_Internal, true}} {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		agent := confirmAgent{confirms: make(chan uint64, 1000), answer: make(chan error, 1)}
		agent.answer <- &rpc.RPCError{Status: c.status}
		var log syncBuffer
		tick := make(chan time.Time)
		go confirmLoop(ctx, tick, &fakeWorkloadNodes{p: peer.NewPeer(nil, nil)}, func(*peer.Peer) (uint64, bool) { return 1, true }, agent,
			newNodePushes(), nil, slog.New(slog.NewTextHandler(&log, nil)))
		tickUntil(t, tick, agent.confirms)
		tickUntil(t, tick, agent.confirms) // the first one is finished then
		if got := strings.Contains(log.String(), "not confirmed"); got != c.logged {
			t.Errorf("%v: logged %q, want a warning: %v", c.status, log.String(), c.logged)
		}
		close(agent.answer)
	}
}
