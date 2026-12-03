package nodewatch

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/on-keyday/kscale/edgecat"
)

type fakeEdgeStore struct {
	stats     edgecat.RefreshStats
	pending   []edgecat.Target
	unknown   []edgecat.Target
	committed int
}

func (f *fakeEdgeStore) Refresh(context.Context) (edgecat.RefreshStats, error) { return f.stats, nil }
func (f *fakeEdgeStore) Pending(context.Context, int) ([]edgecat.Target, error) {
	return f.pending, nil
}
func (f *fakeEdgeStore) TakeUnknown(context.Context) ([]edgecat.Target, func(context.Context) error, error) {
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
	st := &fakeEdgeStore{stats: edgecat.RefreshStats{RefsLoaded: true}, pending: []edgecat.Target{unknownTarget}, unknown: []edgecat.Target{unknownTarget}}
	ag, sink := &fakeRunner{}, &edgeSink{}
	if err := edgePass(st, ag, sink).Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if ag.calls != 1 || len(sink.got) != 1 || st.committed != 1 {
		t.Fatalf("calls=%d notices=%d committed=%d", ag.calls, len(sink.got), st.committed)
	}
	n := sink.got[0]
	if n.Title != "nodewatch: new attack shapes" || !strings.Contains(n.Text, `XYZ\000`) || !strings.Contains(n.Text, "a guess") {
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
	st := &fakeEdgeStore{stats: edgecat.RefreshStats{RefsLoaded: true}}
	ag := &fakeRunner{}
	if err := edgePass(st, ag, &edgeSink{}).Run(context.Background()); err != nil || ag.calls != 0 {
		t.Fatalf("calls=%d err=%v", ag.calls, err)
	}
}

func TestEdgePassModelErrorStillNotifies(t *testing.T) {
	st := &fakeEdgeStore{stats: edgecat.RefreshStats{RefsLoaded: true}, pending: []edgecat.Target{unknownTarget}, unknown: []edgecat.Target{unknownTarget}}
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
