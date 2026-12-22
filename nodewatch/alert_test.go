package nodewatch

import (
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

var t0 = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

func fs(kv ...string) []Finding {
	var out []Finding
	for i := 0; i+1 < len(kv); i += 2 {
		out = append(out, Finding{Key: kv[i], Text: kv[i+1]})
	}
	return out
}

// deliverAll marks every planned notice delivered and returns them.
func deliverAll(a *Alerter, ns []Notice) []Notice {
	for _, n := range ns {
		a.Delivered(n)
	}
	return ns
}

func TestAlertQuietWhenHealthy(t *testing.T) {
	a := NewAlerter()
	if ns := a.Plan(t0, nil); len(ns) != 0 {
		t.Fatalf("want no notice, got %+v", ns)
	}
}

func TestAlertNewFindingIsWarnWithLLMSummary(t *testing.T) {
	a := NewAlerter()
	a.RecordLLM(t0, "warning", "s2 looks down")
	ns := a.Plan(t0, fs("node:s2", "node s2 is NotConnected"))
	if len(ns) != 1 {
		t.Fatalf("want 1 notice, got %+v", ns)
	}
	n := ns[0]
	if n.Level != "warn" {
		t.Fatalf("level = %q, want warn", n.Level)
	}
	if !strings.Contains(n.Text, "node s2 is NotConnected") {
		t.Fatalf("text %q lacks the finding", n.Text)
	}
	if !strings.Contains(n.Text, "s2 looks down") {
		t.Fatalf("text %q lacks the LLM summary", n.Text)
	}
	if strings.Contains(n.Text, "may be wrong") {
		t.Fatalf("text %q still carries the LLM disclaimer", n.Text)
	}
}

func TestAlertUnchangedFindingsStayQuiet(t *testing.T) {
	a := NewAlerter()
	deliverAll(a, a.Plan(t0, fs("node:s2", "x")))
	if ns := a.Plan(t0.Add(10*time.Minute), fs("node:s2", "x (detail changed)")); len(ns) != 0 {
		t.Fatalf("want no notice for an unchanged key set, got %+v", ns)
	}
}

// A notice that was not delivered must be planned again next pass.
func TestAlertUndeliveredIsRetried(t *testing.T) {
	a := NewAlerter()
	if ns := a.Plan(t0, fs("node:s2", "x")); len(ns) != 1 {
		t.Fatalf("first plan: %+v", ns)
	}
	if ns := a.Plan(t0.Add(10*time.Minute), fs("node:s2", "x")); len(ns) != 1 {
		t.Fatalf("undelivered notice not retried: %+v", ns)
	}
}

func TestAlertResolvedIsInfo(t *testing.T) {
	a := NewAlerter()
	deliverAll(a, a.Plan(t0, fs("node:s2", "node s2 is NotConnected")))
	ns := a.Plan(t0.Add(10*time.Minute), nil)
	if len(ns) != 1 || ns[0].Level != "info" {
		t.Fatalf("want one info notice, got %+v", ns)
	}
	if !strings.Contains(ns[0].Text, "node:s2") {
		t.Fatalf("text %q should name what resolved", ns[0].Text)
	}
}

func TestAlertAddedWhileOthersPersistListsOnlyNew(t *testing.T) {
	a := NewAlerter()
	deliverAll(a, a.Plan(t0, fs("node:s2", "old one")))
	ns := a.Plan(t0.Add(10*time.Minute), fs("node:s2", "old one", "vip:x", "new one"))
	if len(ns) != 1 || ns[0].Level != "warn" {
		t.Fatalf("want one warn notice, got %+v", ns)
	}
	if !strings.Contains(ns[0].Text, "new one") || strings.Contains(ns[0].Text, "old one") {
		t.Fatalf("text %q should list only the new finding", ns[0].Text)
	}
	if !strings.Contains(ns[0].Text, "1 still open") {
		t.Fatalf("text %q should count the persisting finding", ns[0].Text)
	}
}

func TestAlertRemindsAfter24h(t *testing.T) {
	a := NewAlerter()
	deliverAll(a, a.Plan(t0, fs("node:s2", "x")))
	if ns := a.Plan(t0.Add(23*time.Hour), fs("node:s2", "x")); len(ns) != 0 {
		t.Fatalf("reminded too early: %+v", ns)
	}
	ns := deliverAll(a, a.Plan(t0.Add(24*time.Hour), fs("node:s2", "x")))
	if len(ns) != 1 || ns[0].Level != "warn" || !strings.Contains(ns[0].Text, "x") {
		t.Fatalf("want one warn reminder listing the finding, got %+v", ns)
	}
	if ns := a.Plan(t0.Add(25*time.Hour), fs("node:s2", "x")); len(ns) != 0 {
		t.Fatalf("reminder repeated within a day: %+v", ns)
	}
}

func TestAlertLLMOnlyWarningIsDailyDigest(t *testing.T) {
	a := NewAlerter()
	a.RecordLLM(t0, "warning", "wasm fetch blocked")
	ns := deliverAll(a, a.Plan(t0, nil))
	if len(ns) != 1 || ns[0].Level != "warn" || !strings.Contains(ns[0].Text, "wasm fetch blocked") {
		t.Fatalf("want one digest notice, got %+v", ns)
	}
	a.RecordLLM(t0.Add(10*time.Minute), "warning", "wasm fetch blocked again")
	if ns := a.Plan(t0.Add(10*time.Minute), nil); len(ns) != 0 {
		t.Fatalf("digest repeated within a day: %+v", ns)
	}
	a.RecordLLM(t0.Add(24*time.Hour), "warning", "still blocked")
	if ns := a.Plan(t0.Add(24*time.Hour), nil); len(ns) != 1 || !strings.Contains(ns[0].Text, "still blocked") {
		t.Fatalf("want the next day's digest with the latest text, got %+v", ns)
	}
}

func TestAlertLLMWarningOlderThanADayIsNotDigested(t *testing.T) {
	a := NewAlerter()
	a.RecordLLM(t0, "warning", "old")
	deliverAll(a, a.Plan(t0, nil))
	a.RecordLLM(t0.Add(30*time.Hour), "info", "all clear")
	if ns := a.Plan(t0.Add(49*time.Hour), nil); len(ns) != 0 {
		t.Fatalf("stale warning digested again: %+v", ns)
	}
}

func TestAlertLLMInfoIsNotDigested(t *testing.T) {
	a := NewAlerter()
	a.RecordLLM(t0, "info", "all clear")
	if ns := a.Plan(t0, nil); len(ns) != 0 {
		t.Fatalf("info should not be sent, got %+v", ns)
	}
}

func TestAlertTextCappedOnRuneBoundary(t *testing.T) {
	a := NewAlerter()
	a.RecordLLM(t0, "warning", strings.Repeat("あ", 1000))
	ns := a.Plan(t0, fs("node:s2", strings.Repeat("い", 1000)))
	if len(ns) != 1 {
		t.Fatalf("got %+v", ns)
	}
	if len(ns[0].Text) > MaxNoticeBytes {
		t.Fatalf("text is %d bytes, cap %d", len(ns[0].Text), MaxNoticeBytes)
	}
	if !utf8.ValidString(ns[0].Text) {
		t.Fatal("text cut inside a rune")
	}
}

// DigestEvery 0 turns the LLM-only daily digest off: the model's own findings reach
// the operator through memory notices instead, and rule alerts are unaffected.
func TestAlertDigestOff(t *testing.T) {
	a := NewAlerter()
	a.DigestEvery = 0
	a.RecordLLM(t0, "warning", "something no rule covers")
	if ns := a.Plan(t0, nil); len(ns) != 0 {
		t.Fatalf("digest sent with DigestEvery=0: %+v", ns)
	}
	a.RecordLLM(t0, "warning", "s2 looks down")
	ns := a.Plan(t0, []Finding{{Key: "node:s2", Text: "node s2 is NotConnected"}})
	if len(ns) != 1 || !strings.Contains(ns[0].Text, "s2 looks down") {
		t.Fatalf("rule alert lost its LLM text: %+v", ns)
	}
}

// A flooding NIC is in the notice whatever else is: before the other findings, and
// before the model's text when both do not fit.
func TestAlertEgressIsAlwaysVisible(t *testing.T) {
	const line = "egress: node s1.net NIC eth0 sends 900.0 Mbps / 90000 pps; its baseline is 1.0 Mbps / 100 pps"
	var f []Finding
	for i := range 40 {
		f = append(f, Finding{Key: fmt.Sprintf("container:c%02d", i), Text: "container drift: " + strings.Repeat("x", 60)})
	}
	f = append(f, Finding{Key: "check:egress:s2.net", Text: "check egress: s2.net"},
		Finding{Key: "egress:s1.net/eth0", Text: line}, Finding{Key: "egress:s3.net/eth0", Text: strings.Replace(line, "s1", "s3", 1)})
	for _, llm := range []string{"", "short judgement", strings.Repeat("あ", MaxNoticeBytes/4), strings.Repeat("y", 2*MaxNoticeBytes)} {
		a := NewAlerter()
		a.RecordLLM(t0, "warning", llm)
		news := deliverAll(a, a.Plan(t0, f))
		a.RecordLLM(t0, "warning", llm)
		reminder := a.Plan(t0.Add(24*time.Hour), f)
		for what, ns := range map[string][]Notice{"new": news, "reminder": reminder} {
			if len(ns) != 1 {
				t.Fatalf("%s: got %+v", what, ns)
			}
			txt := ns[0].Text
			if len(txt) > MaxNoticeBytes || !utf8.ValidString(txt) {
				t.Errorf("%s: %d bytes, valid %v", what, len(txt), utf8.ValidString(txt))
			}
			if !strings.Contains(txt, "node s1.net NIC eth0") || !strings.Contains(txt, "node s3.net NIC eth0") || !strings.Contains(txt, "more") {
				t.Errorf("%s with %d bytes of model text: a flood is not shown:\n%s", what, len(llm), txt)
			}
			if llm != "" && !strings.Contains(txt, llm[:9]) {
				t.Errorf("%s: the model text is gone though there was room:\n%s", what, txt)
			}
		}
	}
}

// An open flood that grows is told again, and it is listed in every notice about
// something else.
func TestAlertEgressWorse(t *testing.T) {
	a := NewAlerter()
	flood := Finding{Key: "egress:s1.net/eth0", Text: "sends 12 Mbps", Level: 1}
	deliverAll(a, a.Plan(t0, []Finding{flood}))
	if a.Urgent([]Finding{flood}) || len(a.Plan(t0, []Finding{flood})) != 0 {
		t.Fatal("an unchanged flood is told again")
	}
	flood.Text, flood.Level = "sends 900 Mbps", 4
	if !a.Urgent([]Finding{flood}) {
		t.Fatal("a flood that grew is not urgent")
	}
	ns := deliverAll(a, a.Plan(t0, []Finding{flood}))
	if len(ns) != 1 || ns[0].Level != "warn" || !strings.Contains(ns[0].Text, "900 Mbps") {
		t.Fatalf("a flood that grew: got %+v", ns)
	}
	ns = a.Plan(t0, append(fs("node:s2", "node s2 is NotConnected"), flood))
	if len(ns) != 1 || !strings.HasPrefix(ns[0].Text, "still: sends 900 Mbps\n+ node s2") {
		t.Fatalf("a new finding beside an open flood: got %+v", ns)
	}
}

// A new flood is not folded behind bigger ones that were told before.
func TestAlertNewEgressBeforeOpenOnes(t *testing.T) {
	a := NewAlerter()
	var f []Finding
	for i := range 12 {
		f = append(f, Finding{Key: fmt.Sprintf("egress:a%02d/eth0", i), Text: strings.Repeat("x", 120), Level: 5})
	}
	deliverAll(a, a.Plan(t0, f))
	ns := a.Plan(t0, append(f, Finding{Key: "egress:z/eth0", Text: "node z floods", Level: 1}))
	if len(ns) != 1 || !strings.HasPrefix(ns[0].Text, "+ node z floods") {
		t.Fatalf("got %+v", ns)
	}
}
