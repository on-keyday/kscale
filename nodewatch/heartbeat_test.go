package nodewatch

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/on-keyday/kscale/edgecat"
)

const nodeDown = `{"items":[{"common_name":"s2","app_status":"NotConnected"}]}`

// levelSink refuses the levels in refuse and records the rest.
type levelSink struct {
	refuse map[string]error
	got    []Notice
	tried  []string
}

func (s *levelSink) Send(_ context.Context, n Notice) error {
	s.tried = append(s.tried, n.Level)
	if err := s.refuse[n.Level]; err != nil {
		return err
	}
	s.got = append(s.got, n)
	return nil
}

func (s *levelSink) beats() (out []Notice) {
	for _, n := range s.got {
		if n.Level == HeartbeatLevel {
			out = append(out, n)
		}
	}
	return out
}

// withHeartbeat gives m a heartbeat on a clock the test moves.
func withHeartbeat(m *Monitor, sink NoticeSink, every time.Duration) *time.Time {
	clock := t0
	m.Now = func() time.Time { return clock }
	m.Heartbeat = &Heartbeat{Every: every, Sink: sink, Redact: m.Redact, Logger: testLogger(), Now: m.Now}
	return &clock
}

func wantLines(t *testing.T, text string, lines ...string) {
	t.Helper()
	have := strings.Split(text, "\n")
next:
	for _, l := range lines {
		for _, h := range have {
			if h == l {
				continue next
			}
		}
		t.Errorf("no line %q in:\n%s", l, text)
	}
}

func TestHeartbeatOncePerEvery(t *testing.T) {
	sink := &levelSink{}
	m, _ := newTestMonitor(&mockModel{}, nil, sink)
	clock := withHeartbeat(m, sink, 30*time.Minute)
	var at []time.Duration
	for i := 0; i < 10; i++ { // passes at 0, 10, … 90 minutes
		*clock = t0.Add(time.Duration(i) * 10 * time.Minute)
		_ = m.RunPass(context.Background())
		before := len(sink.beats())
		m.Heartbeat.Beat(context.Background())
		if len(sink.beats()) > before {
			at = append(at, clock.Sub(t0))
		}
	}
	want := []time.Duration{0, 30 * time.Minute, 60 * time.Minute, 90 * time.Minute}
	if len(at) != len(want) {
		t.Fatalf("heartbeats at %v, want %v", at, want)
	}
	for i := range want {
		if at[i] != want[i] {
			t.Fatalf("heartbeats at %v, want %v", at, want)
		}
	}
}

func TestHeartbeatTellsOfTheLastPass(t *testing.T) {
	sink := &levelSink{}
	m, _ := newTestMonitor(errModel{}, nil, sink)
	clock := withHeartbeat(m, sink, time.Hour)
	m.Rules = func(_ context.Context, tool string) (string, error) {
		switch tool {
		case "node_list": // the pass takes a while
			*clock = clock.Add(90 * time.Second)
		case "vip_list":
			return "", errors.New("denied")
		}
		return "{}", nil
	}
	if err := m.RunPass(context.Background()); err == nil {
		t.Fatal("want the model error")
	}
	m.Heartbeat.Beat(context.Background())
	b := sink.beats()
	if len(b) != 1 {
		t.Fatalf("heartbeats %+v", b)
	}
	wantLines(t, b[0].Text,
		"last pass: "+t0.Add(90*time.Second).UTC().Format(time.RFC3339)+", took 1m30s",
		"failed checks: 1",
		"model: failed",
		"undelivered notices: 0",
		"failed deliveries since the last heartbeat: 0")
}

// Notices the channel keeps refusing while heartbeats get through.
func TestHeartbeatTellsOfUndeliveredNotices(t *testing.T) {
	sink := &levelSink{refuse: map[string]error{"warn": errors.New("body too long\nforged: line")}}
	m, _ := newTestMonitor(&mockModel{}, map[string]string{"node_list": nodeDown}, sink)
	clock := withHeartbeat(m, sink, 30*time.Minute)
	pass := func() {
		_ = m.RunPass(context.Background())
		m.Heartbeat.Beat(context.Background())
		*clock = clock.Add(10 * time.Minute)
	}
	for i := 0; i < 4; i++ {
		pass()
	}
	b := sink.beats()
	if len(b) != 2 {
		t.Fatalf("want 2 heartbeats, got %+v", b)
	}
	failed := func(n string, at time.Time) string {
		return "failed deliveries since the last heartbeat: " + n + ", last " + at.UTC().Format(time.RFC3339) + `: "body too long\nforged: line"`
	}
	// One notice, however often it was tried.
	wantLines(t, b[0].Text, "undelivered notices: 1", failed("1", t0))
	wantLines(t, b[1].Text, "undelivered notices: 1", failed("3", t0.Add(30*time.Minute)))

	sink.refuse = nil
	for i := 0; i < 3; i++ {
		pass()
	}
	b = sink.beats()
	wantLines(t, b[len(b)-1].Text, "undelivered notices: 0")
}

// A notice given up because the anomaly went away is not undelivered any more.
func TestHeartbeatForgetsWithdrawnNotice(t *testing.T) {
	sink := &levelSink{refuse: map[string]error{"warn": errors.New("no")}}
	rules := map[string]string{"node_list": nodeDown}
	m, _ := newTestMonitor(&mockModel{}, rules, sink)
	withHeartbeat(m, sink, time.Nanosecond)
	_ = m.RunPass(context.Background())
	delete(rules, "node_list")
	_ = m.RunPass(context.Background())
	m.Heartbeat.Beat(context.Background())
	wantLines(t, sink.beats()[0].Text, "undelivered notices: 0")
}

// Heartbeats that fail do not stop the notices, are retried after every pass, and are
// told of by the first that gets through.
func TestHeartbeatFailureLeavesNoticesAlone(t *testing.T) {
	sink := &levelSink{refuse: map[string]error{HeartbeatLevel: errors.New("unknown level")}}
	rules := map[string]string{}
	m, _ := newTestMonitor(&mockModel{}, rules, sink)
	clock := withHeartbeat(m, sink, time.Hour)
	for i := 0; i < 2; i++ {
		_ = m.RunPass(context.Background())
		m.Heartbeat.Beat(context.Background())
		*clock = clock.Add(10 * time.Minute)
		rules["node_list"] = nodeDown
	}
	if got := strings.Join(sink.tried, ","); got != "heartbeat,warn,heartbeat" {
		t.Fatalf("tried %s", got)
	}
	if len(sink.got) != 1 || !strings.Contains(sink.got[0].Text, "node s2 is NotConnected") {
		t.Fatalf("want the rule notice delivered, got %+v", sink.got)
	}
	sink.refuse = nil
	m.Heartbeat.Beat(context.Background())
	b := sink.beats()
	if len(b) != 1 {
		t.Fatalf("heartbeats %+v", b)
	}
	wantLines(t, b[0].Text, "undelivered notices: 0")
	if !strings.Contains(b[0].Text, `since the last heartbeat: 2, last `) || !strings.Contains(b[0].Text, "unknown level") {
		t.Errorf("failed heartbeats missing:\n%s", b[0].Text)
	}
}

func TestHeartbeatCountsMemoryAndEdgeNotices(t *testing.T) {
	sink := &levelSink{refuse: map[string]error{"info": errors.New("no")}}
	m, _ := newTestMonitor(&mockModel{}, nil, sink)
	withHeartbeat(m, sink, time.Nanosecond)
	m.Memory = &Memory{}
	m.Memory.putBack([]string{"remembered agent/x"})
	edge := edgePass(&fakeEdgeStore{stats: edgecat.RefreshStats{NucleiLoaded: true, RecogLoaded: true}, unknown: []edgecat.Target{unknownTarget}}, &fakeRunner{}, nil)
	edge.Sink, edge.Heartbeat = sink, m.Heartbeat
	round := func() string {
		_ = m.RunPass(context.Background())
		_ = edge.Run(context.Background())
		m.Heartbeat.sent = time.Time{}
		m.Heartbeat.Beat(context.Background())
		b := sink.beats()
		return b[len(b)-1].Text
	}
	wantLines(t, round(), "undelivered notices: 2")
	// Without its references the edge pass looks for nothing: its notice is still unsent.
	st := edge.Store.(*fakeEdgeStore)
	unknown := st.unknown
	st.stats, st.unknown = edgecat.RefreshStats{}, nil
	wantLines(t, round(), "undelivered notices: 2")
	st.stats, st.unknown = edgecat.RefreshStats{NucleiLoaded: true, RecogLoaded: true}, unknown
	sink.refuse = nil
	wantLines(t, round(), "undelivered notices: 0", "failed deliveries since the last heartbeat: 0")
}

// Errors are redacted whole, also where the cut falls inside an address, and the body
// keeps to its cap.
func TestHeartbeatRedactsAndCaps(t *testing.T) {
	const src = "203.0.113.45"
	for pad := heartbeatErrBytes - 20; pad < heartbeatErrBytes+5; pad++ {
		m := &Monitor{sources: []string{src}}
		h := &Heartbeat{Redact: m.Redact, passEnd: t0, passStart: t0, MaxBytes: 300}
		h.DeliveryFailed(errors.New(strings.Repeat("x", pad) + src + strings.Repeat("あ", 500)))
		text := h.text()
		if strings.Contains(text, "203") {
			t.Fatalf("pad %d: address in:\n%s", pad, text)
		}
		if len(text) > 300 {
			t.Fatalf("%d bytes, cap 300", len(text))
		}
	}
}

func TestNoHeartbeat(t *testing.T) {
	var h *Heartbeat
	h.DeliveryFailed(errors.New("x"))
	h.Beat(context.Background())

	// nodewatch is stopping: nothing is sent.
	sink := &levelSink{}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	(&Heartbeat{Sink: sink, Logger: testLogger()}).Beat(ctx)
	if len(sink.tried) != 0 {
		t.Fatalf("sent %v", sink.tried)
	}
}
