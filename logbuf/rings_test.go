package logbuf

import (
	"io"
	"log/slog"
	"testing"
)

// However often a peer makes the process log, the other lines stay, and an errors-only
// tail still shows them.
func TestPeersDoNotPushOutOtherRecords(t *testing.T) {
	b := &Buffer{}
	logger := slog.New(NewHandler(slog.NewTextHandler(io.Discard, nil), b))
	logger.Error("own error")
	Changes(logger).Info("change")
	// As the control plane derives it: With after FromPeers keeps the ring.
	peers := FromPeers(logger).With("common_name", "c")
	for range 10 * MaxTail {
		peers.Error("refused")
	}
	logger.Info("last")

	all := b.Tail(0, false, "", 0)
	if want := ringLimits[ringPeers] + 3; len(all) != want {
		t.Fatalf("%d records retained, want %d", len(all), want)
	}
	// In the order they were logged, whatever ring they are in.
	if all[0].Message != "own error" || all[1].Message != "change" || all[2].Message != "refused" || all[len(all)-1].Message != "last" {
		t.Errorf("order: %q, %q, %q ... %q", all[0].Message, all[1].Message, all[2].Message, all[len(all)-1].Message)
	}
	for _, n := range []int{50, MaxTail} {
		if errs := b.Tail(slog.LevelError, true, "", n); errs[0].Message != "own error" {
			t.Errorf("the oldest error in a tail of %d is %q", n, errs[0].Message)
		}
	}
	// Nothing else to show: the peers' lines fill the tail.
	if got := len(b.Tail(0, false, "refused", 50)); got != 50 {
		t.Errorf("%d of the peers' lines in a tail of 50", got)
	}
}

// A subscriber gets every ring's backlog: the limits together fit its channel.
func TestBacklogOfFullRingsFitsASubscriber(t *testing.T) {
	b := &Buffer{}
	total := 0
	for r, n := range ringLimits {
		total += n
		for range n + 1 {
			b.dispatch(&Record{}, ring(r))
		}
	}
	if total >= subBuffer {
		t.Fatalf("the rings hold %d records, a subscriber %d", total, subBuffer)
	}
	ch, cancel := b.Subscribe()
	defer cancel()
	if len(ch) != total {
		t.Errorf("%d records replayed, want %d", len(ch), total)
	}
}

func TestNotRetainedIsStillStreamed(t *testing.T) {
	b := &Buffer{}
	ch, cancel := b.Subscribe()
	defer cancel()
	NotRetained(slog.New(NewHandler(slog.NewTextHandler(io.Discard, nil), b))).Info("x")
	if len(ch) != 1 || len(b.Tail(0, false, "", 0)) != 0 {
		t.Errorf("%d streamed, %d retained; want 1, 0", len(ch), len(b.Tail(0, false, "", 0)))
	}
}
