package nodewatch

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

// recordSink records delivered notices; failing makes Send return an error.
type recordSink struct {
	got     []Notice
	failing bool
}

func (s *recordSink) Send(ctx context.Context, n Notice) error {
	if s.failing {
		return errors.New("channel down")
	}
	s.got = append(s.got, n)
	return nil
}

// errModel fails every chat call (an LLM server that is down).
type errModel struct{}

func (errModel) chat(ctx context.Context, msgs []chatMessage, tools []toolSpec, onDelta deltaFunc) (chatMessage, error) {
	return chatMessage{}, errors.New("llm unreachable")
}

func notifyTurn(severity, msg string) chatMessage {
	args, _ := json.Marshal(map[string]string{"severity": severity, "message": msg})
	return chatMessage{Role: "assistant", ToolCalls: []toolCall{{Function: toolCallFunc{Name: "notify", Arguments: args}}}}
}

func newTestMonitor(model chatModel, rules map[string]string, sink NoticeSink) (*Monitor, *Alerter) {
	alerter := NewAlerter()
	reg := NewRegistry()
	reg.Add(RecordingNotifyTool(testLogger(), func(sev, msg string) { alerter.RecordLLM(t0, sev, msg) }))
	return &Monitor{
		Agent:   NewAgent(model, reg, 5, testLogger()),
		Rules:   fakeCaller(rules, nil),
		Alerter: alerter,
		Sink:    sink,
		Logger:  testLogger(),
		Now:     func() time.Time { return t0 },
	}, alerter
}

// One pass: rules decide, the model's notify text rides along, the sink gets one notice.
func TestMonitorPassSendsRuleFindingWithModelJudgement(t *testing.T) {
	sink := &recordSink{}
	m, _ := newTestMonitor(&mockModel{turns: []chatMessage{
		notifyTurn("warning", "s2 is gone"),
		{Role: "assistant", Content: "done"},
	}}, map[string]string{"node_list": `{"items":[{"common_name":"s2","app_status":"NotConnected"}]}`}, sink)

	if err := m.RunPass(context.Background()); err != nil {
		t.Fatalf("RunPass: %v", err)
	}
	if len(sink.got) != 1 {
		t.Fatalf("want 1 notice, got %+v", sink.got)
	}
	txt := sink.got[0].Text
	if !strings.Contains(txt, "node s2 is NotConnected") || !strings.Contains(txt, "LLM (may be wrong): s2 is gone") {
		t.Fatalf("notice text %q", txt)
	}
}

// The model being down must not stop a rule alert; the pass still reports the error.
func TestMonitorPassAlertsWhenModelFails(t *testing.T) {
	sink := &recordSink{}
	m, _ := newTestMonitor(errModel{}, map[string]string{"node_list": `{"items":[{"common_name":"s2","app_status":"NotConnected"}]}`}, sink)
	if err := m.RunPass(context.Background()); err == nil {
		t.Fatal("want the model error returned")
	}
	if len(sink.got) != 1 || !strings.Contains(sink.got[0].Text, "node s2 is NotConnected") {
		t.Fatalf("want the rule notice anyway, got %+v", sink.got)
	}
}

// A failed delivery is not recorded as sent: the next pass tries again.
func TestMonitorPassRetriesFailedDelivery(t *testing.T) {
	sink := &recordSink{failing: true}
	rules := map[string]string{"node_list": `{"items":[{"common_name":"s2","app_status":"NotConnected"}]}`}
	m, _ := newTestMonitor(&mockModel{}, rules, sink)
	_ = m.RunPass(context.Background())
	sink.failing = false
	_ = m.RunPass(context.Background())
	if len(sink.got) != 1 {
		t.Fatalf("want the notice delivered on the retry, got %+v", sink.got)
	}
}

func TestRegistryCallerReturnsErrors(t *testing.T) {
	reg := NewRegistry()
	reg.Add(&recordTool{name: "node_list"})
	call := reg.Caller()
	if out, err := call(context.Background(), "node_list"); err != nil || out != "tool-result" {
		t.Fatalf("node_list: %q, %v", out, err)
	}
	if _, err := call(context.Background(), "nope"); err == nil {
		t.Fatal("unknown tool must be an error, not a result string")
	}
}
