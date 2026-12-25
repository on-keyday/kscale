package reconcile

import (
	"context"
	"io"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/on-keyday/kscale/dpbroker"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	"github.com/on-keyday/kscale/protobuf/wkt"
	"github.com/on-keyday/kscale/rpc"
	"github.com/on-keyday/kscale/service/sourceblock"
)

// verdictPopcache answers SourceVerdicts over a real in-process transport.
type verdictPopcache struct {
	pb.UnimplementedPopcacheControlServiceServer
	mu       sync.Mutex
	verdicts []*pb.SourceVerdict
}

func (f *verdictPopcache) set(vs ...*pb.SourceVerdict) {
	f.mu.Lock()
	f.verdicts = vs
	f.mu.Unlock()
}

func (f *verdictPopcache) SourceVerdicts(context.Context, *wkt.Empty) (*pb.PopcacheControlServiceSourceVerdictsResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return &pb.PopcacheControlServiceSourceVerdictsResponse{Verdicts: f.verdicts}, nil
}

// A verdict a popcache node holds reaches the l4lb, a refused one does not, and it
// goes when the node drops it. A node whose agent lacks the RPC disturbs nothing.
func TestSourceVerdictsReachTheL4lb(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	b := dpbroker.New()
	l4, pop := &fakeL4lb{}, &verdictPopcache{}
	serveL4lb(t, b, "s1.l4lb.dp.system.kscale.local", l4)
	for cn, impl := range map[string]pb.PopcacheControlServiceServer{
		"s2.popcache.dp.system.kscale.local":  pop,
		"old.popcache.dp.system.kscale.local": &pb.UnimplementedPopcacheControlServiceServer{},
	} {
		servePeer(t, b, "popcache", cn, func(m *rpc.RPCManager) { pb.RegisterPopcacheControlServiceServer(m, impl) })
	}

	store := sourceblock.New()
	protected := sourceblock.Protect([]netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}, nil)
	verdicts := sourceblock.NewVerdicts(protected, func() map[uint32]bool { return map[uint32]bool{1: true} })
	SourceBlocks(ctx, store, verdicts, protected, b, NewStatus(), nil, logger, clock, 10*time.Millisecond)
	SourceVerdicts(ctx, verdicts, store, b, logger, clock, 10*time.Millisecond)

	wait := func(want ...string) {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for {
			got, _ := l4.last()
			if slices.Equal(got, want) {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("the l4lb has %v, want %v", got, want)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	until := now.Add(30 * time.Minute).Unix()
	pop.set(
		&pb.SourceVerdict{Address: "203.0.113.7", ExpiresUnix: until, ModuleId: 1, Reason: "probe"},
		&pb.SourceVerdict{Address: "198.51.100.7", ExpiresUnix: until, ModuleId: 1, Reason: "protected"},
	)
	wait("203.0.113.7/32@2026-12-01T00:30:00Z")
	_, n := l4.last()
	time.Sleep(100 * time.Millisecond) // about ten more reads of the same set
	if _, n2 := l4.last(); n2 != n {
		t.Errorf("an unchanged set was pushed again (%d -> %d)", n, n2)
	}
	pop.set()
	wait()

	// A node that goes away leaves its verdicts in force until they end.
	pop.set(&pb.SourceVerdict{Address: "203.0.113.8", ExpiresUnix: until, ModuleId: 1})
	wait("203.0.113.8/32@2026-12-01T00:30:00Z")
	_, n = l4.last()
	for _, p := range b.List("popcache") {
		b.Remove("popcache", p)
	}
	// Both loops go around about twenty times; lifting the block would be a push.
	time.Sleep(200 * time.Millisecond)
	if got, n2 := l4.last(); n2 != n {
		t.Errorf("after the node left, the l4lb was pushed %v", got)
	}
	// They did run on: what a node that joins now reports is read and pushed, next to
	// what the first one left.
	late := &verdictPopcache{}
	late.set(&pb.SourceVerdict{Address: "203.0.113.9", ExpiresUnix: until, ModuleId: 1})
	servePeer(t, b, "popcache", "s3.popcache.dp.system.kscale.local", func(m *rpc.RPCManager) { pb.RegisterPopcacheControlServiceServer(m, late) })
	wait("203.0.113.8/32@2026-12-01T00:30:00Z", "203.0.113.9/32@2026-12-01T00:30:00Z")
}
