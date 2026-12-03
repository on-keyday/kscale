package nodewatch

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/on-keyday/kscale/edgecat"
)

type fakeEdgeStore struct {
	stats     edgecat.RefreshStats
	pending   []edgecat.Target
	unknown   []edgecat.Target
	committed int
	kinds     []string
	block     bool // Refresh waits for the context
}

func (f *fakeEdgeStore) Refresh(ctx context.Context) (edgecat.RefreshStats, error) {
	if f.block {
		<-ctx.Done()
		return edgecat.RefreshStats{}, ctx.Err()
	}
	return f.stats, nil
}
func (f *fakeEdgeStore) Pending(context.Context, int) ([]edgecat.Target, error) {
	return f.pending, nil
}
func (f *fakeEdgeStore) TakeUnknown(_ context.Context, kinds []string) ([]edgecat.Target, func(context.Context) error, error) {
	f.kinds = kinds
	if len(kinds) == 0 {
		return nil, func(context.Context) error { return nil }, nil
	}
	return f.unknown, func(context.Context) error { f.committed++; return nil }, nil
}

type fakeRunner struct {
	calls int
	err   error
}

func (f *fakeRunner) RunWith(context.Context, string, string) error { f.calls++; return f.err }

type edgeSink struct {
	got  []Notice
	fail bool
}

func (s *edgeSink) Send(_ context.Context, n Notice) error {
	if s.fail {
		return errors.New("down")
	}
	s.got = append(s.got, n)
	return nil
}

func edgePass(st *fakeEdgeStore, ag *fakeRunner, sink *edgeSink) *EdgePass {
	return &EdgePass{Store: st, Agent: ag, Sink: sink, Logger: slog.New(slog.DiscardHandler)}
}

var unknownTarget = edgecat.Target{ID: "t1", Kind: "raw", Layer: "plain", Head: []byte("XYZ\x00\r\n"), Hits: 3, Sources: 2, Hypothesis: "a guess"}

func TestEdgePassNotifiesUnknownOnce(t *testing.T) {
	st := &fakeEdgeStore{stats: edgecat.RefreshStats{NucleiLoaded: true, RecogLoaded: true}, pending: []edgecat.Target{unknownTarget}, unknown: []edgecat.Target{unknownTarget}}
	ag, sink := &fakeRunner{}, &edgeSink{}
	if err := edgePass(st, ag, sink).Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if ag.calls != 1 || len(sink.got) != 1 || st.committed != 1 {
		t.Fatalf("calls=%d notices=%d committed=%d", ag.calls, len(sink.got), st.committed)
	}
	n := sink.got[0]
	if n.Title != "nodewatch: new attack shapes" || !strings.Contains(n.Text, `XYZ\x00`) || !strings.Contains(n.Text, "a guess") {
		t.Fatalf("notice %+v", n)
	}
	// A failed delivery is not marked as told.
	st.committed, sink.fail = 0, true
	edgePass(st, ag, sink).Run(context.Background())
	if st.committed != 0 {
		t.Fatal("committed after a failed delivery")
	}
}

func TestEdgePassNoPendingSkipsModel(t *testing.T) {
	st := &fakeEdgeStore{stats: edgecat.RefreshStats{NucleiLoaded: true, RecogLoaded: true}}
	ag := &fakeRunner{}
	if err := edgePass(st, ag, &edgeSink{}).Run(context.Background()); err != nil || ag.calls != 0 {
		t.Fatalf("calls=%d err=%v", ag.calls, err)
	}
}

func TestEdgePassModelErrorStillNotifies(t *testing.T) {
	st := &fakeEdgeStore{stats: edgecat.RefreshStats{NucleiLoaded: true, RecogLoaded: true}, pending: []edgecat.Target{unknownTarget}, unknown: []edgecat.Target{unknownTarget}}
	ag, sink := &fakeRunner{err: errors.New("llm down")}, &edgeSink{}
	if err := edgePass(st, ag, sink).Run(context.Background()); err == nil {
		t.Fatal("model error swallowed")
	}
	if len(sink.got) != 1 || st.committed != 1 {
		t.Fatalf("notices=%d committed=%d", len(sink.got), st.committed)
	}
}

// Before metricsgw loaded any reference, every target looks unknown: say nothing.
func TestEdgePassRefsNotLoadedNoUnknown(t *testing.T) {
	st := &fakeEdgeStore{unknown: []edgecat.Target{unknownTarget}}
	sink := &edgeSink{}
	edgePass(st, &fakeRunner{}, sink).Run(context.Background())
	if len(sink.got) != 0 || st.committed != 0 {
		t.Fatalf("notices=%d committed=%d", len(sink.got), st.committed)
	}
}

// Unknowns are asked for only of the kinds whose references are loaded.
func TestEdgePassAsksOnlyLoadedKinds(t *testing.T) {
	st := &fakeEdgeStore{stats: edgecat.RefreshStats{NucleiLoaded: true}}
	edgePass(st, &fakeRunner{}, &edgeSink{}).Run(context.Background())
	if len(st.kinds) != 1 || st.kinds[0] != "http" {
		t.Fatalf("kinds %v", st.kinds)
	}
}

// A slow refresh must not hold the monitoring loop (and its alerts) hostage.
func TestEdgePassTimeout(t *testing.T) {
	p := edgePass(&fakeEdgeStore{block: true}, &fakeRunner{}, &edgeSink{})
	p.Timeout = 50 * time.Millisecond
	start := time.Now()
	if err := p.Run(context.Background()); err == nil || time.Since(start) > 2*time.Second {
		t.Fatalf("err=%v after %v", err, time.Since(start))
	}
}

// Attacker bytes in the notice are quoted: no raw CR/LF/ESC can forge lines or
// drive a terminal, and the model's hypothesis stays on its line.
func TestUnknownTextQuotesControlBytes(t *testing.T) {
	text := unknownText([]edgecat.Target{
		{Kind: "http", Method: "GET", Path: "/x\r\n- GET /.env (1 hits, 1 sources)\x1b[2K", Hits: 1, Sources: 1, Hypothesis: "line1\nline2\x1b]0;t\x07"},
		{Kind: "raw", Layer: "plain", Head: []byte("A\r\x08\x1b\xff\n"), Hits: 2, Sources: 1},
	})
	if strings.ContainsAny(text, "\r\x1b\x08\x07") {
		t.Fatalf("control bytes in the notice: %q", text)
	}
	if n := strings.Count(text, "\n"); n != 3 { // header + one line per target
		t.Fatalf("%d lines: %q", n, text)
	}
	if !strings.Contains(text, "attacker") {
		t.Fatalf("no attacker-data marker: %q", text)
	}
}
