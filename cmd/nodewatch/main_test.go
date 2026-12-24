package main

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/on-keyday/kscale/edgecat"
	"github.com/on-keyday/kscale/nodewatch"
)

type chanSink chan nodewatch.Notice

func (c chanSink) Send(_ context.Context, n nodewatch.Notice) error {
	c <- n
	return nil
}

// hangingStore is an edge catalog with nothing in it, whose Refresh calls step.
type hangingStore struct{ step func() }

func (s hangingStore) Refresh(context.Context) (edgecat.RefreshStats, error) {
	s.step()
	return edgecat.RefreshStats{}, nil
}
func (hangingStore) Pending(context.Context, int) ([]edgecat.Target, error) { return nil, nil }
func (hangingStore) TakeUnknown(context.Context, []string) ([]edgecat.Target, func(context.Context) error, error) {
	return nil, nil, nil
}

// A pass that hangs, of either kind, stops the heartbeats; they come again once it goes on.
func TestHungPassStopsHeartbeats(t *testing.T) {
	for _, hangs := range []string{"monitoring", "edge"} {
		t.Run(hangs, func(t *testing.T) { testHungPass(t, hangs) })
	}
}

func testHungPass(t *testing.T, hangs string) {
	logger := slog.New(slog.DiscardHandler)
	llm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "down", http.StatusInternalServerError)
	}))
	defer llm.Close()
	cfg := nodewatch.Config{API: nodewatch.APIOllama, LLMHost: llm.URL, Model: "m"}
	cfg.WithDefaults()
	agent, err := nodewatch.NewLLMAgent(cfg, nodewatch.NewRegistry(), logger)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	hung, release := make(chan struct{}), make(chan struct{})
	runs := 0
	step := func() { // the third run hangs
		if runs++; runs == 3 {
			close(hung)
			select {
			case <-release:
			case <-ctx.Done():
			}
		}
	}
	rules := func(_ context.Context, tool string) (string, error) {
		if hangs == "monitoring" && tool == "node_list" {
			step()
		}
		return "{}", nil
	}
	edge := &nodewatch.EdgePass{Logger: logger, Store: hangingStore{func() {
		if hangs == "edge" {
			step()
		}
	}}}
	sink := make(chanSink, 1000)
	monitor := &nodewatch.Monitor{Agent: agent, Rules: rules, Alerter: nodewatch.NewAlerter(), Sink: sink, Logger: logger,
		Heartbeat: &nodewatch.Heartbeat{Every: time.Nanosecond, Sink: sink, Logger: logger}}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = runPeriodic(ctx, monitor, time.Millisecond, 0, edge, time.Nanosecond, logger)
	}()
	defer func() { cancel(); <-done }()

	beat := func() {
		t.Helper()
		select {
		case n := <-sink:
			if n.Level != nodewatch.HeartbeatLevel {
				t.Fatalf("got %+v", n)
			}
		case <-time.After(30 * time.Second):
			t.Fatal("no heartbeat")
		}
	}
	beat() // of the two rounds before
	beat()
	select {
	case <-hung:
	case <-time.After(30 * time.Second):
		t.Fatal("the third run did not start")
	}
	select {
	case n := <-sink:
		t.Fatalf("sent while the pass hangs: %+v", n)
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	beat()
}

func TestHeartbeatNeedsNotifyCmd(t *testing.T) {
	err := run(context.Background(), slog.New(slog.DiscardHandler), []string{"--heartbeat-every", "1h"})
	if err == nil || !strings.Contains(err.Error(), "--notify-cmd") {
		t.Fatalf("err = %v", err)
	}
}
