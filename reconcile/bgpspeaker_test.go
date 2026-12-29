package reconcile

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/on-keyday/kscale/dpbroker"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/protobuf/wkt"
	"github.com/on-keyday/kscale/rpc"
	"github.com/on-keyday/kscale/service/bgpspeaker"
	"github.com/on-keyday/kscale/service/vip"
)

// bgpL4lb serves SetBgpSpeaker and keeps the pushes as strings.
type bgpL4lb struct {
	pb.UnimplementedDataplaneServiceServer
	mu     sync.Mutex
	pushes []string
	keys   []string
}

// key is the TCP key of the last push.
func (f *bgpL4lb) key() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.keys) == 0 {
		return ""
	}
	return f.keys[len(f.keys)-1]
}

func (f *bgpL4lb) SetBgpSpeaker(_ context.Context, req *pb.DataplaneServiceSetBgpSpeakerRequest) (*wkt.Empty, error) {
	s := "none"
	if sp := req.Speaker; sp != nil {
		s = fmt.Sprintf("%s %d->%d med=%d drain=%v", sp.Peer, sp.LocalAs, sp.PeerAs, sp.Med, sp.Drain)
	}
	f.mu.Lock()
	if req.Speaker != nil {
		f.keys = append(f.keys, req.Speaker.TcpAuthKey)
	}
	f.pushes = append(f.pushes, s+" vips="+strings.Join(req.Vips, ","))
	f.mu.Unlock()
	return &wkt.Empty{}, nil
}

func (f *bgpL4lb) last() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.pushes) == 0 {
		return ""
	}
	return f.pushes[len(f.pushes)-1]
}

func (f *bgpL4lb) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.pushes)
}

// TestBgpSpeakersReconcile: each l4lb gets its most specific entry (or none)
// and the desired VIP set, on a change of either store, inside the apply call.
func TestBgpSpeakersReconcile(t *testing.T) {
	ctx := t.Context()
	b := dpbroker.New()
	s1, s2 := &bgpL4lb{}, &bgpL4lb{}
	serveL4lb(t, b, "s1.l4lb.dp.system.kscale.local", s1)
	serveL4lb(t, b, "s2.l4lb.dp.system.kscale.local", s2)

	store := bgpspeaker.New()
	svc := &bgpspeaker.Service{Handlers: store}
	vips := vip.NewStore()
	vipH := &vip.Handlers{Store: vips}
	vipPushes := 0
	vips.OnChange(func() { vipPushes++ }) // another subscriber (the UpdateVip loop) keeps its notification
	BgpSpeakers(ctx, store, vips, nil, b, NewStatus(), 0, slog.New(slog.NewTextHandler(io.Discard, nil)), time.Hour)

	apply := func(node, peerAddr string, med uint32, drain bool) {
		t.Helper()
		if _, err := svc.Apply(ctx, &pbaccess.ResourceBgpSpeakerActionApplyArgsDTO{Node: node, Peer: peerAddr, LocalAs: 64497, PeerAs: 64496, Med: med, Drain: drain}); err != nil {
			t.Fatal(err)
		}
	}
	// expect: the last push. Pushes on a bgp_speaker change run inside apply;
	// those on a VIP change run in the background, hence the wait.
	expect := func(step string, f *bgpL4lb, want string) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for f.last() != want {
			if time.Now().After(deadline) {
				t.Fatalf("%s: last push %q, want %q", step, f.last(), want)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}

	if _, err := vipH.Apply(ctx, &pbaccess.ResourceVipActionApplyArgsDTO{Vip: "203.0.113.10"}); err != nil {
		t.Fatal(err)
	}
	expect("vip only", s1, "none vips=203.0.113.10")
	if vipPushes != 1 { // its callback ran inside the apply
		t.Fatalf("the other vip subscriber was notified %d times", vipPushes)
	}

	apply("l4lb/*", "198.51.100.1", 0, false)
	expect("group entry", s1, "198.51.100.1:179 64497->64496 med=0 drain=false vips=203.0.113.10")
	expect("group entry", s2, "198.51.100.1:179 64497->64496 med=0 drain=false vips=203.0.113.10")

	apply("s2", "198.51.100.1:179", 10, true)
	expect("node entry wins", s2, "198.51.100.1:179 64497->64496 med=10 drain=true vips=203.0.113.10")
	n1, n2 := s1.count(), s2.count()
	apply("s2", "198.51.100.1", 10, true) // another spelling of the same peer: the same requests
	if s1.count() != n1 || s2.count() != n2 {
		t.Fatal("an unchanged request was pushed again")
	}

	// Two entries of equal specificity for s2: the smaller selector wins, on
	// every round.
	apply("l4lb/s2", "198.51.100.1", 30, false)
	expect("tie broken", s2, "198.51.100.1:179 64497->64496 med=30 drain=false vips=203.0.113.10")
	n2 = s2.count()
	for range 5 {
		apply("l4lb/*", "198.51.100.1", 0, false) // a store change: a reconcile round
	}
	if s2.count() != n2 {
		t.Fatalf("tie re-pushed: %q", s2.last())
	}
	if _, err := store.Delete(ctx, &pbaccess.ResourceBgpSpeakerActionDeleteArgsDTO{Node: "l4lb/s2"}); err != nil {
		t.Fatal(err)
	}
	expect("tie gone", s2, "198.51.100.1:179 64497->64496 med=10 drain=true vips=203.0.113.10")

	if _, err := vipH.Delete(ctx, &pbaccess.ResourceVipActionDeleteArgsDTO{Vip: "203.0.113.10"}); err != nil {
		t.Fatal(err)
	}
	expect("vip deleted", s1, "198.51.100.1:179 64497->64496 med=0 drain=false vips=")

	if _, err := store.Delete(ctx, &pbaccess.ResourceBgpSpeakerActionDeleteArgsDTO{Node: "l4lb/*"}); err != nil {
		t.Fatal(err)
	}
	expect("group entry deleted", s1, "none vips=")
	expect("node entry stays", s2, "198.51.100.1:179 64497->64496 med=10 drain=true vips=")
}

func TestBgpSpeakerApplyRefuses(t *testing.T) {
	svc := &bgpspeaker.Service{Handlers: bgpspeaker.New()}
	for name, req := range map[string]*pbaccess.ResourceBgpSpeakerActionApplyArgsDTO{
		"no node":        {Peer: "198.51.100.1", LocalAs: 64497, PeerAs: 64496},
		"host name peer": {Node: "l4lb/*", Peer: "router.example", LocalAs: 64497, PeerAs: 64496},
		"IPv6 peer":      {Node: "l4lb/*", Peer: "2001:db8::1", LocalAs: 64497, PeerAs: 64496},
		"4-octet AS":     {Node: "l4lb/*", Peer: "198.51.100.1", LocalAs: 4200000000, PeerAs: 64496},
		"no peer AS":     {Node: "l4lb/*", Peer: "198.51.100.1", LocalAs: 64497},
		"hold 1":         {Node: "l4lb/*", Peer: "198.51.100.1", LocalAs: 64497, PeerAs: 64496, HoldTime: 1},
		"bfd 20 ms":      {Node: "l4lb/*", Peer: "198.51.100.1", LocalAs: 64497, PeerAs: 64496, BfdInterval: 20},
		"gtsm 255 hops":  {Node: "l4lb/*", Peer: "198.51.100.1", LocalAs: 64497, PeerAs: 64496, GtsmHops: 255},
		"md5, no key":    {Node: "l4lb/*", Peer: "198.51.100.1", LocalAs: 64497, PeerAs: 64496, TcpAuth: "md5"},
		"key, no auth":   {Node: "l4lb/*", Peer: "198.51.100.1", LocalAs: 64497, PeerAs: 64496, TcpAuthKey: "k"},
		"unknown auth":   {Node: "l4lb/*", Peer: "198.51.100.1", LocalAs: 64497, PeerAs: 64496, TcpAuth: "tcp-ao", TcpAuthKey: "k"},
		"other dp type":  {Node: "popcache/*", Peer: "198.51.100.1", LocalAs: 64497, PeerAs: 64496},
		"spaces":         {Node: " s2", Peer: "198.51.100.1", LocalAs: 64497, PeerAs: 64496},
	} {
		if _, err := svc.Apply(context.Background(), req); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if items := svc.Desired(); len(items) != 0 {
		t.Fatalf("refused applies stored %v", items)
	}
}

// TestBgpSpeakerRequestBFD: the BFD timers reach the node, and a change of one alone is
// pushed.
func TestBgpSpeakerRequestBFD(t *testing.T) {
	seen := map[string]bool{}
	for _, tc := range [][2]uint32{{0, 0}, {300, 0}, {300, 5}, {500, 5}} {
		it := &pbaccess.ResourceBgpSpeakerActionGetResponseDTO{Node: "s2", Peer: "198.51.100.1:179", BfdInterval: tc[0], BfdDetectMult: tc[1]}
		req := bgpSpeakerRequest([]*pbaccess.ResourceBgpSpeakerActionGetResponseDTO{it}, nil, func(string) int { return 3 })
		if req.Speaker.BfdInterval != tc[0] || req.Speaker.BfdDetectMult != tc[1] {
			t.Errorf("%v: request %+v", tc, req.Speaker)
		}
		seen[bgpSpeakerFingerprint(req)] = true
	}
	if len(seen) != 4 {
		t.Errorf("4 declarations have %d fingerprints: %v", len(seen), seen)
	}
}

// TestBgpSpeakerRequestProtection: the protection reaches the node, a change of any part
// of it is pushed, and a key that is stored with tcp_auth off is not.
func TestBgpSpeakerRequestProtection(t *testing.T) {
	seen := map[string]bool{}
	for _, it := range []pbaccess.ResourceBgpSpeakerActionGetResponseDTO{
		{}, {GtsmHops: 1}, {TcpAuth: "md5", TcpAuthKey: "a"}, {TcpAuth: "md5", TcpAuthKey: "b"}, {TcpAuthKey: "b"},
	} {
		it.Node = "s2"
		sp := bgpSpeakerRequest([]*pbaccess.ResourceBgpSpeakerActionGetResponseDTO{&it}, nil, func(string) int { return 3 }).Speaker
		wantKey := it.TcpAuthKey
		if it.TcpAuth == "" {
			wantKey = ""
		}
		if sp.GtsmHops != it.GtsmHops || sp.TcpAuth != it.TcpAuth || sp.TcpAuthKey != wantKey {
			t.Errorf("%+v: request %+v", it, sp)
		}
		seen[bgpSpeakerFingerprint(&pb.DataplaneServiceSetBgpSpeakerRequest{Speaker: sp})] = true
	}
	if len(seen) != 4 { // the first and the last are the same to the node
		t.Errorf("%d fingerprints, want 4", len(seen))
	}
}

// TestBgpSpeakersKeyNotShown: the key is pushed to the node and is in no response, log
// record or node status, whether the push works or not.
func TestBgpSpeakersKeyNotShown(t *testing.T) {
	const key = "s3cret-Key"
	ctx := t.Context()
	b := dpbroker.New()
	node := &bgpL4lb{}
	serveL4lb(t, b, "s1.l4lb.dp.system.kscale.local", node)
	serveL4lb(t, b, "s2.l4lb.dp.system.kscale.local", &pb.UnimplementedDataplaneServiceServer{}) // its push fails
	store := bgpspeaker.New()
	svc := &bgpspeaker.Service{Handlers: store}
	status := NewStatus()
	var log strings.Builder // written under the loop's lock, inside apply
	BgpSpeakers(ctx, store, vip.NewStore(), nil, b, status, 0, slog.New(slog.NewJSONHandler(&log, &slog.HandlerOptions{Level: slog.LevelDebug})), time.Hour)

	args := pbaccess.ResourceBgpSpeakerActionApplyArgsDTO{Node: "l4lb/*", Peer: "198.51.100.1", LocalAs: 64497, PeerAs: 64496, GtsmHops: 1, TcpAuth: "md5", TcpAuthKey: key}
	applied, err := svc.Apply(ctx, &args)
	if err != nil {
		t.Fatal(err)
	}
	if got := node.key(); got != key {
		t.Fatalf("the node got the key %q", got)
	}
	// Blank keeps the stored key.
	args.TcpAuthKey, args.Med = "", 10
	if _, err := svc.Apply(ctx, &args); err != nil {
		t.Fatal(err)
	}
	if got := node.key(); got != key {
		t.Fatalf("after an apply with a blank key the node got %q", got)
	}
	// Not for another peer; the same one in another spelling is no change.
	for peer, refused := range map[string]bool{"203.0.113.9": true, "198.51.100.1:179": false} {
		other := args
		other.Peer = peer
		if _, err := svc.Apply(ctx, &other); (err != nil) != refused || refused && !strings.Contains(err.Error(), "peer changes") {
			t.Fatalf("peer %s with a blank key: %v, want refused %v", peer, err, refused)
		}
	}
	// With tcp_auth off too, and there the error names a way out that is not refused as well.
	off := args
	off.TcpAuth = ""
	if _, err := svc.Apply(ctx, &off); err != nil {
		t.Fatal(err)
	}
	off.Peer = "203.0.113.9"
	if _, err := svc.Apply(ctx, &off); err == nil || !strings.Contains(err.Error(), "tcp_auth is off") || strings.Contains(err.Error(), key) {
		t.Fatalf("another peer with tcp_auth off and a stored key: %v", err)
	}
	wayOut := off
	wayOut.TcpAuth, wayOut.TcpAuthKey = "md5", "another"
	if _, err := svc.Apply(ctx, &wayOut); err != nil {
		t.Fatalf("with a new key: %v", err)
	}
	if _, err := svc.Delete(ctx, &pbaccess.ResourceBgpSpeakerActionDeleteArgsDTO{Node: off.Node}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Apply(ctx, &off); err != nil {
		t.Fatalf("after a delete: %v", err)
	}
	back := args
	back.TcpAuthKey = key
	if _, err := svc.Apply(ctx, &back); err != nil {
		t.Fatal(err)
	}
	got, err := svc.Get(ctx, &pbaccess.ResourceBgpSpeakerActionGetArgsDTO{Node: "l4lb/*"})
	if err != nil || got.TcpAuth != "md5" || got.GtsmHops != 1 {
		t.Fatalf("get: %+v, %v", got, err)
	}
	list, err := svc.List(ctx, &pbaccess.ResourceBgpSpeakerActionListArgsDTO{})
	if err != nil {
		t.Fatal(err)
	}
	failed := status.ResourceErrorSince("bgp_speaker", 0)
	if failed == nil {
		t.Fatal("the push to s2 did not fail")
	}
	if shown := fmt.Sprintf("%+v %+v %+v %v %s", applied, got, list.Items[0], failed, log.String()); strings.Contains(shown, key) {
		t.Errorf("the key is shown: %s", shown)
	}
	args.TcpAuthKey = key + "\n"
	if _, err := svc.Apply(ctx, &args); err == nil || strings.Contains(err.Error(), key) {
		t.Errorf("a key with a newline: %v", err)
	}
}

// TestBgpSpeakerRequestTieBreak: of two entries equally specific for a node,
// the smaller selector wins whatever order the store lists them in.
func TestBgpSpeakerRequestTieBreak(t *testing.T) {
	a := &pbaccess.ResourceBgpSpeakerActionGetResponseDTO{Node: "l4lb/s2", Peer: "198.51.100.1:179", Med: 30}
	b := &pbaccess.ResourceBgpSpeakerActionGetResponseDTO{Node: "s2", Peer: "198.51.100.1:179", Med: 10}
	spec := func(string) int { return 3 }
	for _, items := range [][]*pbaccess.ResourceBgpSpeakerActionGetResponseDTO{{a, b}, {b, a}} {
		if req := bgpSpeakerRequest(items, nil, spec); req.Speaker == nil || req.Speaker.Med != 30 {
			t.Fatalf("order %s,%s: picked %+v", items[0].Node, items[1].Node, req.Speaker)
		}
	}
}

// stuckBgp is an l4lb that answers no push before release has its answer.
type stuckBgp struct {
	pb.UnimplementedDataplaneServiceServer
	entered chan struct{}
	release chan error
}

func (f *stuckBgp) SetBgpSpeaker(context.Context, *pb.DataplaneServiceSetBgpSpeakerRequest) (*wkt.Empty, error) {
	f.entered <- struct{}{}
	return &wkt.Empty{}, <-f.release
}

// TestBgpSpeakersStuckNode: an l4lb that does not answer holds up neither the connect of
// another one nor its pushes, on a change or a tick; and once it has reconnected, the late
// failure of the push on its old connection is not taken for the new one's.
func TestBgpSpeakersStuckNode(t *testing.T) {
	const s1, s2 = "s1.l4lb.dp.system.kscale.local", "s2.l4lb.dp.system.kscale.local"
	b, status := dpbroker.New(), NewStatus()
	stuck := &stuckBgp{entered: make(chan struct{}, 8), release: make(chan error, 1)}
	serveL4lb(t, b, s1, stuck)
	vips := &vip.Handlers{Store: vip.NewStore()}
	failed := make(chan struct{}, 8)
	logger := slog.New(slog.NewTextHandler(writerFunc(func(p []byte) (int, error) {
		if strings.Contains(string(p), "SetBgpSpeaker failed") && strings.Contains(string(p), "node="+s1) {
			failed <- struct{}{}
		}
		return len(p), nil
	}), nil))
	BgpSpeakers(t.Context(), bgpspeaker.New(), vips.Store, nil, b, status, 0, logger, 50*time.Millisecond)
	apply := func(v string) {
		t.Helper()
		if _, err := vips.Apply(t.Context(), &pbaccess.ResourceVipActionApplyArgsDTO{Vip: v}); err != nil {
			t.Fatal(err)
		}
	}
	apply("203.0.113.10")
	<-stuck.entered

	start := time.Now()
	node2 := &bgpL4lb{}
	serveL4lb(t, b, s2, node2) // returns when every connect callback has
	if node2.count() != 1 {
		t.Fatalf("%d pushes when the connect was over, want 1", node2.count())
	}
	apply("203.0.113.11")
	for node2.last() != "none vips=203.0.113.10,203.0.113.11" {
		if time.Since(start) > bgpSpeakerPushTimeout/2 {
			t.Fatalf("held up by the other node: last push %q", node2.last())
		}
		time.Sleep(5 * time.Millisecond)
	}
	if took := time.Since(start); took > bgpSpeakerPushTimeout/2 {
		t.Fatalf("held up by the other node for %v", took)
	}

	refusing := &refusingBgp{}
	serveL4lb(t, b, "s3.l4lb.dp.system.kscale.local", refusing)
	for refusing.calls.Load() < 3 { // its connect, then ticks
		if time.Since(start) > bgpSpeakerPushTimeout/2 {
			t.Fatal("the ticks are held up by the other node")
		}
		time.Sleep(5 * time.Millisecond)
	}

	again := &bgpL4lb{}
	serveL4lb(t, b, s1, again)
	if again.count() != 1 {
		t.Fatalf("%d pushes on the new connection, want 1", again.count())
	}
	stuck.release <- fmt.Errorf("refused")
	<-failed
	time.Sleep(200 * time.Millisecond) // the rest of that push, and several ticks
	if err := status.NodeError("bgp_speaker", s1); err != nil {
		t.Fatalf("the old connection's failure is the node's status: %v", err)
	}
	if again.count() != 1 || node2.count() != 2 {
		t.Fatalf("unchanged requests were pushed again: %d and %d pushes", again.count(), node2.count())
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

// TestBgpSpeakersOldAgent: an agent from before SetBgpSpeaker is in no error while no
// session is declared for it, and in one while one is. A failed push is tried again.
func TestBgpSpeakersOldAgent(t *testing.T) {
	const s1, s2 = "s1.l4lb.dp.system.kscale.local", "s2.l4lb.dp.system.kscale.local"
	b, status, store := dpbroker.New(), NewStatus(), bgpspeaker.New()
	BgpSpeakers(t.Context(), store, vip.NewStore(), nil, b, status, 0, slog.New(slog.DiscardHandler), 20*time.Millisecond)
	servePeer(t, b, "l4lb", s1, func(*rpc.RPCManager) {}) // no method registered: Unimplemented
	if e, ok := status.Get("bgp_speaker", s1); !ok || !e.OK {
		t.Fatalf("nothing declared: %+v (recorded %v)", e, ok)
	}
	refusing := &refusingBgp{}
	serveL4lb(t, b, s2, refusing)
	if err := status.NodeError("bgp_speaker", s2); err == nil {
		t.Fatal("nothing declared, and another error than Unimplemented: not recorded")
	}
	for deadline := time.Now().Add(5 * time.Second); refusing.calls.Load() < 3; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("a failed push was not tried again")
		}
	}
	if _, err := (&bgpspeaker.Service{Handlers: store}).Apply(t.Context(), &pbaccess.ResourceBgpSpeakerActionApplyArgsDTO{Node: "s1", Peer: "198.51.100.1", LocalAs: 64497, PeerAs: 64496}); err != nil {
		t.Fatal(err)
	}
	if err := status.NodeError("bgp_speaker", s1); err == nil || !strings.Contains(err.Error(), "Unimplemented") {
		t.Fatalf("a session the agent cannot run: %v", err)
	}
}

// refusingBgp is an l4lb that refuses every push.
type refusingBgp struct {
	pb.UnimplementedDataplaneServiceServer
	calls atomic.Int32
}

func (f *refusingBgp) SetBgpSpeaker(context.Context, *pb.DataplaneServiceSetBgpSpeakerRequest) (*wkt.Empty, error) {
	f.calls.Add(1)
	return nil, fmt.Errorf("refused")
}

// TestBgpSpeakersApplyOverReconnect: an apply during which a node reconnects answers with
// the outcome of the push on the new connection.
func TestBgpSpeakersApplyOverReconnect(t *testing.T) {
	const s1 = "s1.l4lb.dp.system.kscale.local"
	b, status, store := dpbroker.New(), NewStatus(), bgpspeaker.New()
	store.ConfirmPush = func(gen uint64) error { return status.ResourceErrorSince("bgp_speaker", gen) }
	old := &stuckBgp{entered: make(chan struct{}, 1), release: make(chan error, 1)}
	serveL4lb(t, b, s1, old)
	BgpSpeakers(t.Context(), store, vip.NewStore(), nil, b, status, 0, slog.New(slog.DiscardHandler), time.Hour)
	applied := make(chan error, 1)
	go func() {
		_, err := (&bgpspeaker.Service{Handlers: store}).Apply(t.Context(), &pbaccess.ResourceBgpSpeakerActionApplyArgsDTO{Node: "s1", Peer: "198.51.100.1", LocalAs: 64497, PeerAs: 64496})
		applied <- err
	}()
	<-old.entered
	next := &stuckBgp{entered: make(chan struct{}, 2), release: make(chan error, 2)}
	connected := make(chan struct{})
	go func() { defer close(connected); serveL4lb(t, b, s1, next) }()
	<-next.entered // the push of its connect
	old.release <- nil
	select {
	case err := <-applied:
		t.Fatalf("answered (%v) before the new connection's push", err)
	case <-time.After(200 * time.Millisecond):
	}
	next.release <- fmt.Errorf("refused")
	next.release <- fmt.Errorf("refused")
	if err := <-applied; err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("apply = %v, want the new connection's failure", err)
	}
	<-connected
}

// loopingBgp is an l4lb that is back on a new connection before it answers any push,
// which it refuses, until stop.
type loopingBgp struct {
	pb.UnimplementedDataplaneServiceServer
	reconnect func()
	conns     atomic.Int32
	stop      atomic.Bool
}

func (f *loopingBgp) SetBgpSpeaker(context.Context, *pb.DataplaneServiceSetBgpSpeakerRequest) (*wkt.Empty, error) {
	if !f.stop.Load() {
		f.conns.Add(1)
		f.reconnect()
	}
	return nil, fmt.Errorf("refused")
}

// applyBgp applies a session for every l4lb in the background, as an operator does.
func applyBgp(t *testing.T, store *bgpspeaker.Handlers) chan error {
	applied := make(chan error, 1)
	go func() {
		_, err := (&bgpspeaker.Service{Handlers: store}).Apply(t.Context(), &pbaccess.ResourceBgpSpeakerActionApplyArgsDTO{Node: "l4lb/*", Peer: "198.51.100.1", LocalAs: 64497, PeerAs: 64496})
		applied <- err
	}()
	return applied
}

// TestBgpSpeakersApplyEnds: an apply comes back, with an error, while a node reconnects
// during every push.
func TestBgpSpeakersApplyEnds(t *testing.T) {
	const s1 = "s1.l4lb.dp.system.kscale.local"
	b, status, store := dpbroker.New(), NewStatus(), bgpspeaker.New()
	store.ConfirmPush = func(gen uint64) error { return status.ResourceErrorSince("bgp_speaker", gen) }
	node := &loopingBgp{}
	var serving sync.WaitGroup
	node.reconnect = func() {
		was := b.List("l4lb")[0]
		serving.Go(func() { serveL4lb(t, b, s1, node) })
		for b.List("l4lb")[0] == was {
			time.Sleep(time.Millisecond)
		}
	}
	serveL4lb(t, b, s1, node)
	BgpSpeakers(t.Context(), store, vip.NewStore(), nil, b, status, 0, slog.New(slog.DiscardHandler), time.Hour)
	defer serving.Wait()
	defer node.stop.Store(true)
	applied := applyBgp(t, store)
	for deadline := time.Now().Add(10 * time.Second); node.conns.Load() < 30 && time.Now().Before(deadline); {
		time.Sleep(time.Millisecond)
	}
	select {
	case err := <-applied:
		if err == nil {
			t.Fatal("OK, and no push was confirmed")
		}
		if strings.Count(err.Error(), s1) != 1 {
			t.Fatalf("one node, one error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("no answer after %d connections", node.conns.Load())
	}
}

// goneBgp is an l4lb whose connection is gone before it answers, or right after.
type goneBgp struct {
	pb.UnimplementedDataplaneServiceServer
	gone func()
	err  error
}

func (f *goneBgp) SetBgpSpeaker(context.Context, *pb.DataplaneServiceSetBgpSpeakerRequest) (*wkt.Empty, error) {
	f.gone()
	return &wkt.Empty{}, f.err
}

// TestBgpSpeakersApplyNodeGone: an apply is not OK when a node went away without having
// confirmed the push, before or after the push ended; the next connect settles it.
func TestBgpSpeakersApplyNodeGone(t *testing.T) {
	const s1, s2 = "s1.l4lb.dp.system.kscale.local", "s2.l4lb.dp.system.kscale.local"
	for _, tc := range []struct {
		name  string
		err   error // of the push during which the connection is lost
		after bool  // lost once the push ended, while another node's still runs
		ok    bool
	}{
		{name: "during the push", err: fmt.Errorf("connection lost")},
		{name: "after a failed push", err: fmt.Errorf("refused"), after: true},
		{name: "after it took the push", after: true, ok: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, status, store := dpbroker.New(), NewStatus(), bgpspeaker.New()
			store.ConfirmPush = func(gen uint64) error {
				status.ClearNode(s1) // the control plane does on a disconnect, at the latest now
				return status.ResourceErrorSince("bgp_speaker", gen)
			}
			BgpSpeakers(t.Context(), store, vip.NewStore(), nil, b, status, 0, slog.New(slog.DiscardHandler), time.Hour)
			node := &goneBgp{gone: func() {}}
			serveL4lb(t, b, s1, node)
			p := b.List("l4lb")[0]
			var slow *stuckBgp
			node.err = tc.err
			if tc.after {
				slow = &stuckBgp{entered: make(chan struct{}, 2), release: make(chan error, 2)}
				slow.release <- nil // the push of its connect
				serveL4lb(t, b, s2, slow)
				<-slow.entered
			} else {
				node.gone = func() { b.Remove("l4lb", p) }
			}
			applied := applyBgp(t, store)
			if tc.after {
				<-slow.entered
				for {
					if e, _ := status.Get("bgp_speaker", s1); e.Generation == store.Generation() {
						break
					}
					time.Sleep(time.Millisecond)
				}
				b.Remove("l4lb", p)
				slow.release <- nil
			}
			if err := <-applied; (err == nil) != tc.ok || err != nil && !strings.Contains(err.Error(), s1) {
				t.Fatalf("apply = %v, want OK %v", err, tc.ok)
			}
			if errs := status.ErrorsForNode(s1); len(errs) > 0 {
				t.Fatalf("an error of a node that is gone: %v", errs)
			}
			serveL4lb(t, b, s1, &bgpL4lb{})
			if err := status.ResourceErrorSince("bgp_speaker", 0); err != nil {
				t.Fatalf("connected again and pushed: %v", err)
			}
		})
	}
}
