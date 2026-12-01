package nodewatch

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func notifyArgs(sev, msg string) json.RawMessage {
	b, _ := json.Marshal(map[string]string{"severity": sev, "message": msg})
	return b
}

// An over-budget message is refused with the sizes, so the model can shorten it;
// it is not recorded. A message within budget is.
func TestNotifyRejectsOverBudget(t *testing.T) {
	var got []string
	tool := LimitedNotifyTool(testLogger(), 20, func(sev, msg string) { got = append(got, msg) })
	if !strings.Contains(tool.Description(), "20 bytes") {
		t.Fatalf("description should state the limit up front: %q", tool.Description())
	}

	_, err := tool.Exec(context.Background(), notifyArgs("warning", strings.Repeat("x", 30)))
	if err == nil || !strings.Contains(err.Error(), "30 bytes") || !strings.Contains(err.Error(), "20 bytes") {
		t.Fatalf("want a size error naming 30 and 20 bytes, got %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("over-budget message recorded: %v", got)
	}
	if _, err := tool.Exec(context.Background(), notifyArgs("warning", "short")); err != nil {
		t.Fatalf("within budget: %v", err)
	}
	if len(got) != 1 || got[0] != "short" {
		t.Fatalf("recorded %v, want [short]", got)
	}
}

// The model gets to rewrite a refused notify even on its last step: a retryable
// tool error grants extra steps.
func TestRetryableToolErrorExtendsSteps(t *testing.T) {
	var got []string
	reg := NewRegistry()
	reg.Add(LimitedNotifyTool(testLogger(), 20, func(sev, msg string) { got = append(got, msg) }))
	model := &mockModel{turns: []chatMessage{
		notifyTurn("warning", strings.Repeat("x", 30)), // refused on the only regular step
		notifyTurn("warning", "short"),
		{Role: "assistant", Content: "done"},
	}}
	if err := NewAgent(model, reg, 1, testLogger()).Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0] != "short" {
		t.Fatalf("recorded %v, want the rewritten message", got)
	}
	// One refusal earns one step: the rewrite. No final answer is needed after it.
	if model.calls != 2 {
		t.Fatalf("model calls = %d, want 2 (1 step + 1 granted for the rewrite)", model.calls)
	}
}

// The extension is bounded: a model that never fits does not loop forever.
func TestRetryBonusIsCapped(t *testing.T) {
	reg := NewRegistry()
	reg.Add(LimitedNotifyTool(testLogger(), 20, func(string, string) {}))
	long := notifyTurn("warning", strings.Repeat("x", 30))
	model := &mockModel{turns: []chatMessage{long, long, long, long, long, long}}
	if err := NewAgent(model, reg, 1, testLogger()).Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if model.calls != 1+MaxRetrySteps {
		t.Fatalf("model calls = %d, want %d", model.calls, 1+MaxRetrySteps)
	}
}

func TestAlertLLMBudgetDerivesFromMax(t *testing.T) {
	a := NewAlerter()
	if a.MaxBytes != MaxNoticeBytes || a.LLMBudget() != MaxNoticeBytes*3/4 {
		t.Fatalf("MaxBytes %d, LLMBudget %d", a.MaxBytes, a.LLMBudget())
	}
}

// Rule lines fold into "…and N more" so the model's (budgeted) text survives whole.
func TestAlertFoldsRuleLinesToFit(t *testing.T) {
	a := NewAlerter()
	a.MaxBytes = 200
	var f []Finding
	for i := 0; i < 20; i++ {
		f = append(f, Finding{Key: "node:n" + string(rune('a'+i)), Text: "node n" + string(rune('a'+i)) + " is NotConnected"})
	}
	a.RecordLLM(t0, "warning", "two nodes down")
	ns := a.Plan(t0, f)
	if len(ns) != 1 {
		t.Fatalf("got %+v", ns)
	}
	txt := ns[0].Text
	if len(txt) > 200 {
		t.Fatalf("text is %d bytes, cap 200:\n%s", len(txt), txt)
	}
	if !strings.Contains(txt, "LLM (may be wrong): two nodes down") {
		t.Fatalf("model text not kept whole:\n%s", txt)
	}
	if !strings.Contains(txt, "node na is NotConnected") || !strings.Contains(txt, "more") {
		t.Fatalf("want the first findings and a count of the rest:\n%s", txt)
	}
}

// Last resort only: text that still does not fit is cut with an explicit marker.
func TestAlertOverlongTextIsMarkedTruncated(t *testing.T) {
	a := NewAlerter()
	a.MaxBytes = 100
	a.RecordLLM(t0, "warning", strings.Repeat("y", 500))
	ns := a.Plan(t0, nil)
	if len(ns) != 1 {
		t.Fatalf("got %+v", ns)
	}
	if txt := ns[0].Text; len(txt) > 100 || !strings.HasSuffix(txt, "…(truncated)") {
		t.Fatalf("text (%d bytes) = %q", len(txt), txt)
	}
}
