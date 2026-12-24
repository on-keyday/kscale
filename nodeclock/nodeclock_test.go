package nodeclock

import (
	"context"
	"log/slog"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	pb "github.com/on-keyday/kscale/protobuf/proto"
	"github.com/on-keyday/kscale/protobuf/wkt"
	"github.com/on-keyday/kscale/rpc"
	"github.com/on-keyday/objtrsf/trsf"
	"github.com/on-keyday/objtrsf/trsf/mock"
)

const node = "s1.l4lb.dp.system.example"

// fakeNode is a node whose clock is off by skew, and whose question and answer take a while.
type fakeNode struct {
	pb.UnimplementedDataplaneServiceServer
	mu        sync.Mutex
	skew      time.Duration
	out, back time.Duration
	kernel    *pb.KernelClock
}

func (n *fakeNode) GetClock(ctx context.Context, _ *wkt.Empty) (*pb.DataplaneServiceGetClockResponse, error) {
	n.mu.Lock()
	skew, out, back := n.skew, n.out, n.back
	n.mu.Unlock()
	if err := sleep(ctx, out); err != nil {
		return nil, err
	}
	at := time.Now().Add(skew).UnixNano()
	if err := sleep(ctx, back); err != nil {
		return nil, err
	}
	return &pb.DataplaneServiceGetClockResponse{UnixNano: at, Kernel: n.kernel}, nil
}

func sleep(ctx context.Context, d time.Duration) error {
	select {
	case <-time.After(d):
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// set changes the skew and how long the answer takes.
func (n *fakeNode) set(skew, back time.Duration) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.skew, n.back = skew, back
}

func TestOffsetIsWithinHalfOfTheRoundTrip(t *testing.T) {
	const ms = time.Millisecond
	for _, skew := range []time.Duration{0, -10 * time.Minute, 10 * time.Minute, -90 * ms, 24 * 365 * time.Hour} {
		for _, path := range [][2]time.Duration{{0, 0}, {20 * ms, 20 * ms}, {2 * time.Second, 0}, {0, 2 * time.Second}} {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				r, err := New(slog.New(slog.DiscardHandler)).measure(t.Context(), &fakeNode{skew: skew, out: path[0], back: path[1]})
				if err != nil {
					t.Fatal(err)
				}
				roundTrip := path[0] + path[1]
				if r.Error != roundTrip/2 || (r.Offset-skew).Abs() > r.Error {
					t.Errorf("skew %s, path %v: offset %s ± %s", skew, path, r.Offset, r.Error)
				}
				if path[0] == path[1] && r.Offset != skew {
					t.Errorf("skew %s, path %v: offset %s", skew, path, r.Offset)
				}
				if !r.At.Equal(start.Add(roundTrip)) {
					t.Errorf("measured at %s, want %s", r.At, start.Add(roundTrip))
				}
			})
		}
	}
}

func TestSlowAnswerIsNotUsed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := New(slog.New(slog.DiscardHandler))
		n := &fakeNode{skew: time.Hour, back: maxRoundTrip + time.Second}
		done := make(chan struct{})
		defer close(done)
		go c.Follow(t.Context(), node, n, done)
		time.Sleep(interval - time.Second)
		if r, ok := c.Get(node); ok {
			t.Fatalf("reading %+v", r)
		}
		n.set(time.Hour, 0) // and the next one is
		time.Sleep(2 * time.Second)
		if r, ok := c.Get(node); !ok || r.Offset != time.Hour {
			t.Errorf("reading %+v, %v", r, ok)
		}
	})
}

func TestReadingsFollowTheConnection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := New(slog.New(slog.DiscardHandler))
		follow := func(n *fakeNode) (done chan struct{}) {
			done = make(chan struct{})
			go c.Follow(t.Context(), node, n, done)
			synctest.Wait()
			return done
		}
		wantOffset := func(when string, want time.Duration) {
			t.Helper()
			if r, ok := c.Get(node); !ok || r.Offset != want {
				t.Errorf("%s: %+v, %v, want offset %s", when, r, ok, want)
			}
		}
		first := &fakeNode{skew: time.Minute}
		old := follow(first)
		wantOffset("at once", time.Minute)
		first.set(2*time.Minute, 0)
		time.Sleep(interval + time.Second)
		wantOffset("after an interval", 2*time.Minute)

		newer := follow(&fakeNode{skew: 3 * time.Minute})
		close(old)
		synctest.Wait()
		wantOffset("the old connection ended", 3*time.Minute)
		close(newer)
		synctest.Wait()
		if r, ok := c.Get(node); ok {
			t.Errorf("disconnected: %+v", r)
		}
	})
}

// A node that stops answering keeps its last reading, which is then old.
func TestOldReading(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := New(slog.New(slog.DiscardHandler))
		n := &fakeNode{}
		done := make(chan struct{})
		defer close(done)
		go c.Follow(t.Context(), node, n, done)
		synctest.Wait()
		if len(c.Fresh()) != 1 {
			t.Fatal("no reading")
		}
		n.set(0, time.Minute)
		time.Sleep(maxAge + time.Second)
		if r, ok := c.Get(node); !ok || r.Fresh(time.Now()) || len(c.Fresh()) != 0 {
			t.Errorf("reading %+v, %v, fresh ones: %v", r, ok, c.Fresh())
		}
	})
}

func TestKernelSynced(t *testing.T) {
	for _, c := range []struct {
		name   string
		kernel pb.KernelClock
		want   bool
	}{
		{"synchronized", pb.KernelClock{MaxErrorUs: 250_000}, true},
		{"no time daemon since the start, or for nine hours", pb.KernelClock{Unsynced: true, MaxErrorUs: 16_000_000}, false},
		{"a daemon that leaves the flag set", pb.KernelClock{Unsynced: true, MaxErrorUs: 40_000}, true},
	} {
		r, err := New(slog.New(slog.DiscardHandler)).measure(t.Context(), &fakeNode{kernel: &c.kernel})
		if err != nil || r.Kernel == nil || r.Kernel.Synced != c.want {
			t.Errorf("%s: %+v, %v", c.name, r.Kernel, err)
		}
	}
	if r, err := New(slog.New(slog.DiscardHandler)).measure(t.Context(), &fakeNode{}); err != nil || r.Kernel != nil {
		t.Errorf("not told: %+v, %v", r.Kernel, err)
	}
}

// withoutGetClock registers a DataplaneService as an agent built before GetClock does: the
// dispatcher answers the method Unimplemented.
type withoutGetClock struct{ *rpc.RPCManager }

func (r withoutGetClock) RegisterMethod(service, method string, h rpc.MethodHandler) {
	if method != "GetClock" {
		r.RPCManager.RegisterMethod(service, method, h)
	}
}

func (n *fakeNode) GetLogLevel(context.Context, *wkt.Empty) (*pb.DataplaneServiceGetLogLevelResponse, error) {
	return &pb.DataplaneServiceGetLogLevelResponse{Level: "INFO"}, nil
}

// serve connects a client to n over the real transport.
func serve(t *testing.T, register func(*rpc.RPCManager)) pb.DataplaneServiceClient {
	t.Helper()
	logger := slog.New(slog.DiscardHandler)
	cp, agent := mock.SetupClientServerEx(t, slog.LevelError)
	mock.BackgroundIO(t, cp, agent)
	mgr := rpc.NewRPCManager()
	register(mgr)
	go func() {
		for {
			conn, err := agent.AcceptBidirectionalStream(t.Context())
			if err != nil {
				return
			}
			go func(conn trsf.BidirectionalStream) {
				if magic, err := rpc.DecodeMagic(t.Context(), conn); err == nil && magic == rpc.StreamMagicRPCS {
					mgr.HandleService(t.Context(), logger, conn)
				}
			}(conn)
		}
	}()
	return pb.NewDataplaneServiceClient(rpc.NewTrsfStreamSource(cp, logger))
}

func TestOverTheTransport(t *testing.T) {
	const skew = -7 * time.Minute
	n := &fakeNode{skew: skew, kernel: &pb.KernelClock{Unsynced: true, MaxErrorUs: 16_000_000}}
	r, err := New(slog.New(slog.DiscardHandler)).measure(t.Context(), serve(t, func(m *rpc.RPCManager) { pb.RegisterDataplaneServiceServer(m, n) }))
	if err != nil {
		t.Fatal(err)
	}
	if (r.Offset-skew).Abs() > r.Error || r.Kernel == nil || r.Kernel.Synced || r.Kernel.MaxError != 16*time.Second {
		t.Errorf("%+v, kernel %+v", r, r.Kernel)
	}
}

// An agent from before GetClock is asked once, has no reading, and its connection goes on.
func TestOlderAgent(t *testing.T) {
	client := serve(t, func(m *rpc.RPCManager) { pb.RegisterDataplaneServiceServer(withoutGetClock{m}, &fakeNode{}) })
	c := New(slog.New(slog.DiscardHandler))
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		c.Follow(t.Context(), node, client, nil)
	}()
	select {
	case <-ended:
	case <-time.After(10 * time.Second):
		t.Fatal("still asks the older agent")
	}
	if r, ok := c.Get(node); ok {
		t.Errorf("reading %+v", r)
	}
	if resp, err := client.GetLogLevel(t.Context(), &wkt.Empty{}); err != nil || resp.Level != "INFO" {
		t.Errorf("another call afterwards: %+v, %v", resp, err)
	}
}
