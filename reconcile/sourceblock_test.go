package reconcile

import (
	"context"
	"io"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/on-keyday/kscale/access"
	"github.com/on-keyday/kscale/dpbroker"
	"github.com/on-keyday/kscale/peer"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/protobuf/wkt"
	"github.com/on-keyday/kscale/rpc"
	"github.com/on-keyday/kscale/service/sourceblock"
	"github.com/on-keyday/objtrsf/objproto"
	"github.com/on-keyday/objtrsf/trsf"
	"github.com/on-keyday/objtrsf/trsf/mock"
)

// fakeL4lb serves SetSourceBlocks over a real in-process transport and keeps
// every set it was pushed.
type fakeL4lb struct {
	pb.UnimplementedDataplaneServiceServer
	mu     sync.Mutex
	pushes [][]string
}

func (f *fakeL4lb) SetSourceBlocks(_ context.Context, req *pb.DataplaneServiceSetSourceBlocksRequest) (*wkt.Empty, error) {
	var set []string
	for _, b := range req.Blocks {
		set = append(set, b.Prefix+"@"+time.Unix(b.ExpiresUnix, 0).UTC().Format(time.RFC3339))
	}
	f.mu.Lock()
	f.pushes = append(f.pushes, set)
	f.mu.Unlock()
	return &wkt.Empty{}, nil
}

func (f *fakeL4lb) last() ([]string, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.pushes) == 0 {
		return nil, 0
	}
	return f.pushes[len(f.pushes)-1], len(f.pushes)
}

type muxClient struct {
	conn *l4Conn
	mux  trsf.Multiplexer
}

func (c muxClient) Connection() objproto.Connection { return c.conn }
func (c muxClient) Streams() trsf.Multiplexer       { return c.mux }

// serveL4lb registers an l4lb peer whose RPCs reach impl.
func serveL4lb(t *testing.T, b *dpbroker.Broker, cn string, impl pb.DataplaneServiceServer) {
	t.Helper()
	servePeer(t, b, "l4lb", cn, func(mgr *rpc.RPCManager) { pb.RegisterDataplaneServiceServer(mgr, impl) })
}

// servePeer registers a dpType peer that serves what register puts on its manager.
func servePeer(t *testing.T, b *dpbroker.Broker, dpType, cn string, register func(*rpc.RPCManager)) {
	t.Helper()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	clientT, serverT := mock.SetupClientServerEx(t, slog.LevelWarn)
	mock.BackgroundIO(t, clientT, serverT)
	mgr := rpc.NewRPCManager()
	register(mgr)
	go func() {
		for {
			conn, err := serverT.AcceptBidirectionalStream(t.Context())
			if err != nil {
				return
			}
			go func() {
				magic, err := rpc.DecodeMagic(t.Context(), conn)
				if err != nil || magic != rpc.StreamMagicRPCS {
					conn.CloseBoth()
					return
				}
				mgr.HandleService(t.Context(), logger, conn)
			}()
		}
	}()
	fc := &l4Conn{done: make(chan struct{})}
	t.Cleanup(func() { close(fc.done) })
	b.Add(dpType, peer.NewPeer(muxClient{conn: fc, mux: clientT}, access.NewContextCollector().CollectUser(access.NewUserContext(access.NewRootAuthority(cn), nil))))
}

// TestSourceBlocksReconcile: an apply reaches the l4lb as the full live set in
// the same call (ConfirmPush sees the push), a re-apply pushes the new expiry,
// and once a block expires the tick deletes it from the store and pushes the
// set without it.
func TestSourceBlocksReconcile(t *testing.T) {
	ctx := t.Context()
	var clockMu sync.Mutex
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	clock := func() time.Time { clockMu.Lock(); defer clockMu.Unlock(); return now }
	advance := func(d time.Duration) { clockMu.Lock(); now = now.Add(d); clockMu.Unlock() }

	b := dpbroker.New()
	l4 := &fakeL4lb{}
	serveL4lb(t, b, "s1.l4lb.dp.system.kscale.local", l4)

	store := sourceblock.New()
	status := NewStatus()
	store.ConfirmPush = func(gen uint64) error { return status.ResourceErrorSince("source_block", gen) }
	svc := &sourceblock.Service{Handlers: store, Now: clock, Protected: sourceblock.Protect([]netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}, nil)}
	var changes changeRecorder
	SourceBlocks(ctx, store, nil, svc.Protected, b, status, &changes, slog.New(slog.NewTextHandler(io.Discard, nil)), clock, 20*time.Millisecond)

	apply := func(prefix, expires string) error {
		_, err := svc.Apply(ctx, &pbaccess.ResourceSourceBlockActionApplyArgsDTO{Prefix: prefix, ExpiresAt: expires, Reason: "test"})
		return err
	}
	if err := apply("203.0.113.0/24", "1h"); err != nil {
		t.Fatal(err)
	}
	// The push ran inside apply (the store's notify).
	if got, n := l4.last(); n == 0 || len(got) != 1 || got[0] != "203.0.113.0/24@2026-12-01T01:00:00Z" {
		t.Fatalf("after apply: last push %v (%d pushes)", got, n)
	}
	if err := apply("2001:db8:bad::/48", "3h"); err != nil {
		t.Fatal(err)
	}
	if got, _ := l4.last(); len(got) != 2 || got[0] != "203.0.113.0/24@2026-12-01T01:00:00Z" || got[1] != "2001:db8:bad::/48@2026-12-01T03:00:00Z" {
		t.Fatalf("after the second apply: %v", got)
	}
	// Re-applying a prefix pushes its new expiry (one entry, not two).
	if err := apply("203.0.113.9/24", "2h"); err != nil {
		t.Fatal(err)
	}
	if got, _ := l4.last(); len(got) != 2 || got[0] != "203.0.113.0/24@2026-12-01T02:00:00Z" {
		t.Fatalf("after the re-apply: %v", got)
	}
	// A refused declaration pushes nothing.
	_, n := l4.last()
	if err := apply("198.51.100.7", "1h"); err == nil {
		t.Fatal("a block over the protected range was accepted")
	}
	if _, n2 := l4.last(); n2 != n {
		t.Fatalf("a refused apply pushed (%d -> %d)", n, n2)
	}

	// The /24 expires: the tick deletes it and pushes the set without it.
	advance(150 * time.Minute)
	deadline := time.Now().Add(5 * time.Second)
	for {
		got, _ := l4.last()
		list, _ := store.List(ctx, &pbaccess.ResourceSourceBlockActionListArgsDTO{})
		if len(got) == 1 && got[0] == "2001:db8:bad::/48@2026-12-01T03:00:00Z" && len(list.Items) == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("after the expiry: last push %v, stored %v", got, list.Items)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := status.ResourceError("source_block"); err != nil {
		t.Fatalf("status: %v", err)
	}
	for len(changes.lines()) == 0 && time.Now().Before(deadline) { // written after the deletion
		time.Sleep(10 * time.Millisecond)
	}
	if got := changes.lines(); !slices.Equal(got, []string{"delete 203.0.113.0/24 allowed"}) {
		t.Errorf("recorded %q", got)
	}
}

// An l4lb that refuses the set is recorded, and apply returns the error.
func TestSourceBlocksPushErrorReachesApply(t *testing.T) {
	ctx := t.Context()
	b := dpbroker.New()
	serveL4lb(t, b, "s1.l4lb.dp.system.kscale.local", &pb.UnimplementedDataplaneServiceServer{})
	store := sourceblock.New()
	status := NewStatus()
	store.ConfirmPush = func(gen uint64) error { return status.ResourceErrorSince("source_block", gen) }
	svc := &sourceblock.Service{Handlers: store}
	SourceBlocks(ctx, store, nil, svc.Protected, b, status, nil, slog.New(slog.NewTextHandler(io.Discard, nil)), nil, time.Hour)
	_, err := svc.Apply(ctx, &pbaccess.ResourceSourceBlockActionApplyArgsDTO{Prefix: "203.0.113.7", ExpiresAt: "1h", Reason: "test"})
	if err == nil {
		t.Fatal("apply succeeded although the l4lb refused the push")
	}
}

// An l4lb agent that predates SetSourceBlocks blocks nothing: right while nothing is
// declared (the error would keep node_run from starting it), an error once something is.
func TestSourceBlocksOldAgent(t *testing.T) {
	ctx := t.Context()
	b := dpbroker.New()
	const cn = "old.l4lb.dp.system.kscale.local"
	servePeer(t, b, "l4lb", cn, func(*rpc.RPCManager) {}) // no method registered: Unimplemented
	store := sourceblock.New()
	status := NewStatus()
	store.ConfirmPush = func(gen uint64) error { return status.ResourceErrorSince("source_block", gen) }
	svc := &sourceblock.Service{Handlers: store}
	SourceBlocks(ctx, store, nil, svc.Protected, b, status, nil, slog.New(slog.DiscardHandler), nil, 10*time.Millisecond)
	recorded := func() bool {
		status.mu.Lock()
		defer status.mu.Unlock()
		_, ok := status.m[statusKey{"source_block", cn}]
		return ok
	}
	for deadline := time.Now().Add(5 * time.Second); !recorded(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the empty set was never pushed")
		}
	}
	if err := status.ResourceError("source_block"); err != nil {
		t.Fatalf("nothing blocked, old agent: %v", err)
	}
	if _, err := svc.Apply(ctx, &pbaccess.ResourceSourceBlockActionApplyArgsDTO{Prefix: "203.0.113.7", ExpiresAt: "1h", Reason: "test"}); err == nil || !strings.Contains(err.Error(), "Unimplemented") {
		t.Fatalf("a block the old agent cannot enforce: got %v, want its Unimplemented", err)
	}
}
