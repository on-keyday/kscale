package main

import (
	"context"
	"errors"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	criapi "github.com/on-keyday/kscale/protobuf/proto/cri"
	"github.com/on-keyday/kscale/workload"
)

// recordCalls is a recordEngine that answers Restore with restored / err and
// counts the calls.
type recordCalls struct {
	restored bool
	err      error
	restores []time.Duration
	confirms chan uint64
}

func (r *recordCalls) Restore(_ context.Context, maxAge time.Duration) (bool, error) {
	r.restores = append(r.restores, maxAge)
	return r.restored, r.err
}

func (r *recordCalls) ConfirmRecord(conn uint64) { r.confirms <- conn }

// The restore waits for its time, and the datapath sync runs only after a
// restore (also one whose first converge failed: the restored part is live).
func TestRestoreWhenDue(t *testing.T) {
	logger := slog.New(slog.DiscardHandler)
	for _, tc := range []struct {
		name     string
		restored bool
		err      error
		synced   int
	}{
		{"restored", true, nil, 1},
		{"restored, converge failed", true, errors.New("runtime down"), 1},
		{"the control plane's set arrived, or no record", false, nil, 0},
		{"record refused", false, errors.New("too old"), 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			eng := &recordCalls{restored: tc.restored, err: tc.err}
			due := make(chan time.Time, 1)
			due <- time.Time{}
			synced := 0
			restoreWhenDue(context.Background(), eng, due, time.Hour, func(context.Context) { synced++ }, logger)
			if len(eng.restores) != 1 || eng.restores[0] != time.Hour {
				t.Fatalf("Restore calls = %v", eng.restores)
			}
			if synced != tc.synced {
				t.Fatalf("synced %d times, want %d", synced, tc.synced)
			}
		})
	}

	// An agent that stops before the time restores nothing.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	eng := &recordCalls{restored: true}
	restoreWhenDue(ctx, eng, make(chan time.Time), time.Hour, func(context.Context) { t.Fatal("synced") }, logger)
	if len(eng.restores) != 0 {
		t.Fatal("restored after the agent stopped")
	}
}

// The record is confirmed for its connection while that connection is up, and
// no longer once it ends.
func TestConfirmWhileConnected(t *testing.T) {
	eng := &recordCalls{confirms: make(chan uint64)}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		confirmWhileConnected(ctx, eng, 3, time.Millisecond)
	}()
	for i := 0; i < 2; i++ {
		select {
		case conn := <-eng.confirms:
			if conn != 3 {
				t.Fatalf("confirmed connection %d, want 3", conn)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("no confirm while connected")
		}
	}
	cancel()
	select {
	case <-done:
	case <-eng.confirms: // one already under way when the connection ended
		<-done
	case <-time.After(5 * time.Second):
		t.Fatal("still confirming after the connection ended")
	}
}

// endpointSync keeps what a taken-over datapath holds between nodes only
// while it syncs a restored set that the datapath had been synced with. For
// the control plane's own set, and for a set that was recorded but never
// synced (the agent stopped in between: it may have withdrawn a peer the
// datapath still lets in), it drops the hold before the sync.
func TestEndpointSyncHoldsOnlyForSyncedRestoredSet(t *testing.T) {
	ctx := context.Background()
	logger := slog.New(slog.DiscardHandler)
	start := func(path string) (*workload.Engine, *gateDatapath, *endpointSync) {
		rt := &gateRuntime{pods: map[string]*criapi.PodSandbox{}, ctrs: map[string]*criapi.Container{}}
		dp := &gateDatapath{}
		engine := newEngine(rt, dp, nil, workload.WithRecord(path))
		t.Cleanup(engine.Close)
		return engine, dp, &endpointSync{engine: engine, dp: dp, logger: logger}
	}

	// Recorded and synced, then the agent restarts without the control plane.
	path := filepath.Join(t.TempDir(), "record.json")
	engine, dp, sync := start(path)
	if err := engine.Apply(ctx, nil); err != nil {
		t.Fatal(err)
	}
	sync.run(ctx)
	if dp.dropped != 1 || dp.synced == nil {
		t.Fatalf("the control plane's set: dropped %d times, synced %v; want the hold dropped before the sync", dp.dropped, dp.synced != nil)
	}
	engine.Close()
	engine, dp, sync = start(path)
	if restored, err := engine.Restore(ctx, time.Hour); !restored || err != nil {
		t.Fatalf("Restore = %v, %v", restored, err)
	}
	sync.run(ctx)
	sync.run(ctx)
	if dp.dropped != 0 || dp.synced == nil {
		t.Fatalf("a restored set the datapath was synced with: dropped %d times, synced %v; want the hold kept", dp.dropped, dp.synced != nil)
	}
	// The control plane's set arrives: the hold goes.
	if err := engine.Apply(ctx, nil); err != nil {
		t.Fatal(err)
	}
	sync.run(ctx)
	if dp.dropped != 1 {
		t.Fatalf("after the control plane's set: dropped %d times, want 1", dp.dropped)
	}
	engine.Close()

	// Recorded, but the agent stopped before the datapath sync.
	path = filepath.Join(t.TempDir(), "record.json")
	engine, _, _ = start(path)
	if err := engine.Apply(ctx, nil); err != nil {
		t.Fatal(err)
	}
	engine.Close()
	engine, dp, sync = start(path)
	if restored, err := engine.Restore(ctx, time.Hour); !restored || err != nil {
		t.Fatalf("Restore = %v, %v", restored, err)
	}
	sync.run(ctx)
	if dp.dropped != 1 || dp.synced == nil {
		t.Fatalf("a restored set never synced: dropped %d times, synced %v; want the hold dropped before the sync", dp.dropped, dp.synced != nil)
	}
}
